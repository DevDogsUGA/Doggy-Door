import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  Watchdog,
  loadConfig,
  type TunnelHandle,
  type WatchdogConfig,
  type WatchdogDeps,
} from "../src/watchdog.ts";
import type { AskSignIn, PortalMessage, SignInStatus, VpnSession } from "../src/signin-protocol.ts";
import type { VpnStatus } from "../src/types.ts";
import { startWebServer } from "../src/web.ts";

const BASE_MS = Date.parse("2026-12-17T12:00:00Z");
const EIGHT_HOURS_SEC = 8 * 3600;
const PHONE = "100.64.0.10";

class FakeTunnel implements TunnelHandle {
  up = true;
  expiry: number | null;
  stopCalls = 0;
  readonly connects: boolean;

  constructor(expiry: number | null, connects = true) {
    this.expiry = expiry;
    this.connects = connects;
  }

  alive(): boolean {
    return this.up;
  }

  async waitConnected(): Promise<boolean> {
    return this.connects;
  }

  async stop(): Promise<void> {
    this.stopCalls += 1;
    this.up = false;
  }
}

function at<T>(items: T[], index: number): T {
  const item = items[index];
  if (item === undefined) throw new Error(`no item at index ${index}`);
  return item;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate: () => boolean, label: string): Promise<void> {
  const deadline = Date.now() + 2_000;
  while (!predicate()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${label}`);
    await delay(5);
  }
}

/** Answers the socket messages like the sign-in process does. */
class FakeSignIn {
  readonly messages: PortalMessage[] = [];
  offline = false;
  session: VpnSession | null = null;
  status: SignInStatus = {
    ready: true,
    attempt: {
      active: false, automatic: false, tier: null, stage: "idle", username: null, pushSentAt: null, duoCode: null,
      error: null, startedAt: null, recording: false, sessionReady: false,
    },
    pause: { reason: null, waitUntil: null, ignoredAt: [] },
  };

  readonly ask = (async (message: PortalMessage) => {
    if (this.offline) throw new Error("offline");
    this.messages.push(message);
    if (message.type === "status") return structuredClone(this.status);
    if (message.type !== "session") return { ok: true, error: null };
    await delay(5);
    const { session } = this;
    this.session = null;
    Object.assign(this.status.attempt, { active: false, stage: "succeeded", sessionReady: false });
    return { session };
  }) as AskSignIn;

  begin(startedAt = BASE_MS): void {
    Object.assign(this.status.attempt, { active: true, stage: "tier2_duo_wait", username: "tester", duoCode: "0482", startedAt });
  }

  finish(token: string): void {
    this.session = { token, method: "SAML (automated)" };
    Object.assign(this.status.attempt, { active: true, stage: "connecting_tunnel", duoCode: null, sessionReady: true });
  }

  count(type: PortalMessage["type"]): number {
    return this.messages.filter((message) => message.type === type).length;
  }
}

function makeHarness(configOverrides: Partial<WatchdogConfig> = {}, depOverrides: Partial<WatchdogDeps> = {}) {
  const clock = { ms: BASE_MS };
  const logs: string[] = [];
  const tunnels: FakeTunnel[] = [];
  const tokens: string[] = [];
  const keepalives: string[] = [];
  const signIn = new FakeSignIn();
  const watchdog = new Watchdog({ ...loadConfig({}), ...configOverrides }, {
    ask: signIn.ask,
    createTunnel: (token) => {
      tokens.push(token);
      const tunnel = new FakeTunnel(Math.floor(clock.ms / 1000) + EIGHT_HOURS_SEC);
      tunnels.push(tunnel);
      return tunnel;
    },
    sendKeepalive: async (host, port) => {
      keepalives.push(`${host}:${port}`);
    },
    setCaptivePortal: async (active) => active,
    now: () => clock.ms,
    log: (message) => logs.push(message),
    ...depOverrides,
  });
  const connect = async (token: string): Promise<void> => {
    signIn.begin(clock.ms);
    signIn.finish(token);
    // The second poll still sees the session, because the first request for it is on its way.
    await watchdog.poll();
    await watchdog.poll();
    await waitFor(() => tokens.includes(token), "the tunnel to start");
    await delay(5);
    assert.equal((await watchdog.getStatus()).connected, true);
  };
  return { watchdog, logs, tunnels, tokens, keepalives, signIn, clock, connect };
}

describe("loadConfig", () => {
  it("uses the app name for new and existing installs and preserves custom titles", () => {
    assert.equal(loadConfig({}).appTitle, "Doggy Door");
    assert.equal(loadConfig({ APP_TITLE: "Doggy-Door" }).appTitle, "Doggy Door");
    assert.equal(loadConfig({ APP_TITLE: "Campus VPN" }).appTitle, "Campus VPN");
  });

  it("applies defaults for Doggy Door, captive portal and sign-in socket", () => {
    const config = loadConfig({
      APP_TITLE: "Doggy Door",
      WEB_PORT: "9090",
      CAPTIVE_PORTAL_PORT: "8088",
      CAPTIVE_PORTAL_ENABLED: "false",
      IDLE_KEEPALIVE_MIN: "0",
    });
    assert.equal(config.appTitle, "Doggy Door");
    assert.equal(config.vpnServer, "https://remote.uga.edu/");
    assert.equal(config.vpnUserDomain, "uga.edu");
    assert.equal(config.vpnRoutes, "128.192.0.0/16");
    assert.equal(config.webPort, 9090);
    assert.equal(config.captivePortalEnabled, false);
    assert.equal(config.captivePortalPort, 8088);
    assert.equal(config.signInSocket, "/run/doggy-door/signin.sock");
    assert.equal(config.renewBeforeSec, 20 * 60);
    assert.equal(config.idleKeepaliveMs, 0);
    assert.equal(config.idleKeepaliveHost, "128.192.0.1");
    assert.equal(config.idleKeepalivePort, 53);
  });
});

describe("Watchdog sign-in", () => {
  it("shows the running sign-in, takes the session once and opens the tunnel", async () => {
    const h = makeHarness();
    try {
      await h.watchdog.init();
      let status = await h.watchdog.getStatus();
      assert.equal(status.captivePortalActive, true);
      assert.equal(status.signIn, "ready");

      h.signIn.begin();
      status = await h.watchdog.getStatus();
      assert.deepEqual([status.attempt.active, status.attempt.duoCode, status.attempt.username], [true, "0482", "tester"]);

      await h.connect("SECRET-SESSION");
      status = await h.watchdog.getStatus();
      assert.equal(status.captivePortalActive, false);
      assert.equal(status.method, "SAML (automated)");
      assert.equal(status.attempt.active, false);
      assert.deepEqual(h.tokens, ["SECRET-SESSION"]);
      assert.equal(h.signIn.count("session"), 1);
      assert.ok(!h.logs.join().includes("SECRET-SESSION"));
    } finally {
      await h.watchdog.stop();
    }
  });

  it("never puts the session token in the page's status", async () => {
    let release = (): void => undefined;
    const h = makeHarness({}, {
      createTunnel: () => {
        const tunnel = new FakeTunnel(null);
        tunnel.waitConnected = () => new Promise((resolve) => (release = () => resolve(true)));
        return tunnel;
      },
    });
    const web = await startWebServer({ controller: h.watchdog, host: "127.0.0.1", port: 0 });
    const read = async (): Promise<{ text: string; status: VpnStatus }> => {
      const text = await (await fetch(`http://127.0.0.1:${web.port}/api/status`)).text();
      return { text, status: JSON.parse(text) as VpnStatus };
    };
    try {
      h.signIn.begin();
      h.signIn.finish("SECRET-SESSION");
      const texts: string[] = [];
      for (let i = 0; i < 5; i += 1) {
        const { text, status } = await read();
        texts.push(text);
        assert.deepEqual([status.attempt.active, status.attempt.stage], [true, "connecting_tunnel"]);
      }
      release();
      await waitFor(() => h.logs.some((line) => line.startsWith("VPN connected")), "the tunnel");
      const last = await read();
      assert.equal(last.status.connected, true);
      assert.ok(![...texts, last.text].some((text) => text.includes("SECRET-SESSION") || text.includes("sessionReady")));
    } finally {
      await web.close();
      await h.watchdog.stop();
    }
  });

  it("shows why the tunnel did not start until the next sign-in", async () => {
    const h = makeHarness({}, { createTunnel: () => new FakeTunnel(null, false) });
    try {
      h.signIn.begin();
      h.signIn.finish("token");
      await h.watchdog.poll();
      await waitFor(() => h.logs.length > 0, "the failure");
      await delay(5);
      let status = await h.watchdog.getStatus();
      assert.deepEqual([status.connected, status.attempt.active], [false, false]);
      assert.equal(status.attempt.error, "The VPN tunnel did not connect in time.");
      h.signIn.begin(BASE_MS + 1);
      status = await h.watchdog.getStatus();
      assert.equal(status.attempt.error, null);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("reports blocked sites only while sites are blocked, and remembers the last one", async () => {
    const h = makeHarness();
    try {
      await h.watchdog.reportIntercept({ peerIp: PHONE, host: "elc.uga.edu" });
      await h.watchdog.reportIntercept({ peerIp: PHONE, host: null });
      assert.deepEqual(h.signIn.messages, [
        { type: "intercept", peerIp: PHONE, host: "elc.uga.edu" },
        { type: "intercept", peerIp: PHONE, host: null },
      ]);
      assert.equal(h.watchdog.getPendingTarget(PHONE)?.host, "elc.uga.edu");
      assert.equal(h.watchdog.getPendingTarget("100.64.0.99"), null);
      h.clock.ms += 11 * 60_000;
      assert.equal(h.watchdog.getPendingTarget(PHONE), null);
      await h.connect("token");
      await h.watchdog.reportIntercept({ peerIp: PHONE, host: "elc.uga.edu" });
      assert.equal(h.signIn.count("intercept"), 2);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("passes actions on and says when the sign-in process is gone", async () => {
    const h = makeHarness();
    try {
      assert.deepEqual(await h.watchdog.useRemoteBrowser(), { ok: true });
      assert.deepEqual(await h.watchdog.cancelSignIn(), { ok: true });
      assert.deepEqual(h.signIn.messages, [{ type: "remote_browser" }, { type: "cancel" }]);
      h.signIn.status.ready = false;
      assert.equal((await h.watchdog.getStatus()).signIn, "no-login-page");
      h.signIn.offline = true;
      assert.equal((await h.watchdog.getStatus()).signIn, "offline");
      assert.equal((await h.watchdog.cancelSignIn()).ok, false);
      await h.watchdog.reportIntercept({ peerIp: PHONE, host: null });
    } finally {
      await h.watchdog.stop();
    }
  });
});

describe("Watchdog monitor tick", () => {
  it("reuses a valid cookie when the tunnel drops without enabling the captive portal", async () => {
    const h = makeHarness();
    try {
      await h.watchdog.init();
      await h.connect("cookie-a");
      at(h.tunnels, 0).up = false;
      await h.watchdog.tick();
      const status = await h.watchdog.getStatus();
      assert.equal(status.connected, true);
      assert.equal(status.captivePortalActive, false);
      assert.deepEqual(h.tokens, ["cookie-a", "cookie-a"]);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("enables the captive portal when the session expires without starting a sign-in", async () => {
    const h = makeHarness();
    try {
      await h.watchdog.init();
      await h.connect("cookie-b");
      const tunnel = at(h.tunnels, 0);
      tunnel.up = false;
      tunnel.expiry = Math.floor(h.clock.ms / 1000) - 60;
      await h.watchdog.tick();
      assert.equal((await h.watchdog.getStatus()).captivePortalActive, true);
      assert.deepEqual(h.tokens, ["cookie-b"], "an expired session must not attempt cookie reuse");
      assert.equal(h.signIn.count("intercept"), 0);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("sends a keepalive after the idle interval", async () => {
    const h = makeHarness();
    try {
      await h.connect("cookie-c");
      await h.watchdog.tick();
      assert.deepEqual(h.keepalives, [], "no keepalive before the idle interval");
      h.clock.ms += 15 * 60_000;
      await h.watchdog.tick();
      assert.deepEqual(h.keepalives, ["128.192.0.1:53"]);
      await h.watchdog.tick();
      assert.equal(h.keepalives.length, 1, "the keepalive timer restarts after each send");
    } finally {
      await h.watchdog.stop();
    }
  });
});
