import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  Watchdog,
  loadConfig,
  type TunnelHandle,
  type WatchdogConfig,
  type WatchdogDeps,
} from "../src/watchdog.ts";
import { LoginError, type PasswordLoginOptions } from "../src/anyconnect.ts";
import type { RunSamlAuthOptions } from "../src/browser-auth.ts";
import type { StoredCredentials } from "../src/credentials.ts";
import { startWebServer } from "../src/web.ts";
import type {
  PlaybookSummary,
  SamlLoginSession,
  SavedCredentialsSummary,
  VpnStatus,
} from "../src/types.ts";

const BASE_MS = Date.parse("2026-12-17T12:00:00Z");
const EIGHT_HOURS_SEC = 8 * 3600;
const USERNAME = "tester";
const PASSWORD = "not-a-real-password";

const TWO_STEP_PLAYBOOK: PlaybookSummary = {
  exists: true,
  stepCount: 2,
  updatedAt: "2026-12-17T12:00:00.000Z",
  steps: [
    { urlMatch: "https://login.example.test/", action: "fill", selector: "#user", valueRef: "$MYID" },
    { urlMatch: "https://login.example.test/", action: "click", selector: "button[type=submit]" },
  ],
};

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

function fakeSession(finishedCookie: string, finished: string[]): SamlLoginSession {
  return {
    server: "https://vpn.example.test/",
    loginUrl: "https://vpn.example.test/saml/start",
    finalUrl: "https://vpn.example.test/",
    tokenCookie: "acSamlv2Token",
    errorCookie: "acSamlv2Error",
    group: "01 Default",
    startedAt: BASE_MS,
    async finish(token: string): Promise<string> {
      finished.push(token);
      return finishedCookie;
    },
  };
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

function settled(watchdog: Watchdog): boolean {
  const status = watchdog.getStatus();
  return status.connected && !status.attempt.active;
}

function waitForAbort(signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve) => {
    if (signal === undefined || signal.aborted) {
      resolve();
      return;
    }
    signal.addEventListener("abort", () => resolve(), { once: true });
  });
}

interface Harness {
  watchdog: Watchdog;
  logs: string[];
  tunnels: FakeTunnel[];
  tokens: string[];
  keepalives: string[];
  portalStates: boolean[];
  savedStore: { creds: StoredCredentials | null; ensured: number };
  clock: { ms: number };
}

function makeHarness(
  configOverrides: Partial<WatchdogConfig> = {},
  depOverrides: Partial<WatchdogDeps> = {},
): Harness {
  const clock = { ms: BASE_MS };
  const logs: string[] = [];
  const tunnels: FakeTunnel[] = [];
  const tokens: string[] = [];
  const keepalives: string[] = [];
  const portalStates: boolean[] = [];
  const config: WatchdogConfig = { ...loadConfig({}), ...configOverrides };
  const savedStore: { creds: StoredCredentials | null; ensured: number } = {
    creds: null,
    ensured: 0,
  };
  const summary = (): SavedCredentialsSummary => ({
    enabled: true,
    saved: savedStore.creds !== null,
    username: savedStore.creds?.username ?? null,
    duoMode: savedStore.creds?.duoMode ?? "push",
    updatedAt: savedStore.creds?.updatedAt ?? null,
  });

  const deps: WatchdogDeps = {
    loginPassword: async () => {
      throw new LoginError("unexpected loginPassword call");
    },
    startSamlSession: async () => {
      throw new Error("unexpected startSamlSession call");
    },
    runSamlAuth: async () => {
      throw new Error("unexpected runSamlAuth call");
    },
    createTunnel: (token) => {
      tokens.push(token);
      const tunnel = new FakeTunnel(Math.floor(clock.ms / 1000) + EIGHT_HOURS_SEC);
      tunnels.push(tunnel);
      return tunnel;
    },
    sendKeepalive: async (host, port) => {
      keepalives.push(`${host}:${port}`);
    },
    getPlaybookSummary: async () => ({ exists: false, stepCount: 0, updatedAt: null, steps: [] }),
    resetPlaybookFile: async () => {},
    ensureCredentialKey: async () => {
      savedStore.ensured += 1;
    },
    loadSavedCredentials: async () => savedStore.creds,
    saveCredentials: async ({ username, password, duoMode }) => {
      savedStore.creds = { username, password, duoMode: duoMode ?? "push", updatedAt: new Date(clock.ms).toISOString() };
      return summary();
    },
    clearCredentials: async () => {
      savedStore.creds = null;
      return summary();
    },
    getSavedCredentialsSummary: async () => summary(),
    setCaptivePortal: async (active) => {
      portalStates.push(active);
      return active;
    },
    now: () => clock.ms,
    log: (message) => {
      logs.push(message);
    },
    ...depOverrides,
  };
  return {
    watchdog: new Watchdog(config, deps),
    logs,
    tunnels,
    tokens,
    keepalives,
    portalStates,
    savedStore,
    clock,
  };
}

describe("loadConfig", () => {
  it("uses the app name for new and existing installs and preserves custom titles", () => {
    assert.equal(loadConfig({}).appTitle, "Doggy Door");
    assert.equal(loadConfig({ APP_TITLE: "Doggy-Door" }).appTitle, "Doggy Door");
    assert.equal(loadConfig({ APP_TITLE: "Campus VPN" }).appTitle, "Campus VPN");
  });

  it("applies defaults for Doggy Door, captive portal, and credential store", () => {
    const config = loadConfig({
      APP_TITLE: "Doggy Door",
      WEB_PORT: "9090",
      CAPTIVE_PORTAL_PORT: "8088",
      CAPTIVE_PORTAL_ENABLED: "false",
      CREDENTIAL_KEY_FILE: "/run/secrets/cred.key",
      IDLE_KEEPALIVE_MIN: "0",
    });
    assert.equal(config.appTitle, "Doggy Door");
    assert.equal(config.vpnServer, "https://remote.uga.edu/");
    assert.equal(config.vpnGroup, "01 Default");
    assert.equal(config.vpnUserDomain, "uga.edu");
    assert.equal(config.vpnRoutes, "128.192.0.0/16");
    assert.equal(config.cdpUrl, "http://127.0.0.1:9222");
    assert.deepEqual(config.signInHosts, ["uga.edu", "duosecurity.com"]);
    assert.equal(config.webPort, 9090);
    assert.equal(config.captivePortalEnabled, false);
    assert.equal(config.captivePortalPort, 8088);
    assert.equal(config.credentialKeyFile, "/run/secrets/cred.key");
    assert.equal(config.credentialsPath, "/data/credentials.enc");
    assert.equal(config.renewBeforeSec, 20 * 60);
    assert.equal(config.idleKeepaliveMs, 0);
    assert.equal(config.idleKeepaliveHost, "128.192.0.1");
    assert.equal(config.idleKeepalivePort, 53);
  });
});

describe("Watchdog sign-in pipeline", () => {
  it("Tier 1 password login records push timestamp, disables captive portal, and saves credentials only on success", async () => {
    let samlCalls = 0;
    let seenPushSentAt: number | null = null;
    const passwordCalls: PasswordLoginOptions[] = [];
    const h = makeHarness(
      { credentialKeyFile: "/run/secrets/cred.key" },
      {
        loginPassword: async (options) => {
          passwordCalls.push(options);
          seenPushSentAt = h.watchdog.getStatus().attempt.pushSentAt;
          return { sessionToken: "cookie-1", tunnelGroup: "DefaultWEBVPNGroup" };
        },
        runSamlAuth: async () => {
          samlCalls += 1;
          throw new Error("SAML must not run after a successful password login");
        },
      },
    );
    try {
      await h.watchdog.init();
      assert.equal(h.watchdog.getStatus().captivePortalActive, true);

      assert.deepEqual(
        h.watchdog.startLogin({ username: USERNAME, password: PASSWORD, saveCredentials: true }),
        { ok: true },
      );
      await waitFor(() => settled(h.watchdog), "tunnel connected");

      const status = h.watchdog.getStatus();
      assert.equal(status.connected, true);
      assert.equal(status.captivePortalActive, false);
      assert.equal(status.method, "Non-SAML (DefaultWEBVPNGroup)");
      assert.equal(status.attempt.stage, "succeeded");
      assert.equal(seenPushSentAt, BASE_MS);
      assert.equal(status.savedCredentials.saved, true);
      assert.equal(status.savedCredentials.username, USERNAME);
      assert.equal(samlCalls, 0);
      assert.equal(passwordCalls.length, 1);
      assert.deepEqual(h.tokens, ["cookie-1"]);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("supports re-authenticating with saved credentials and forgetting them", async () => {
    const passwordCalls: PasswordLoginOptions[] = [];
    const h = makeHarness(
      { credentialKeyFile: "/run/secrets/cred.key" },
      {
        loginPassword: async (options) => {
          passwordCalls.push(options);
          return { sessionToken: `cookie-${passwordCalls.length}`, tunnelGroup: "DefaultWEBVPNGroup" };
        },
      },
    );
    try {
      await h.watchdog.init();
      assert.equal(h.watchdog.startLogin({ useSaved: true }).ok, false);

      assert.deepEqual(
        h.watchdog.startLogin({ username: USERNAME, password: PASSWORD, saveCredentials: true }),
        { ok: true },
      );
      await waitFor(() => settled(h.watchdog), "first connect");

      assert.deepEqual(h.watchdog.startLogin({ useSaved: true }), { ok: true });
      await waitFor(() => passwordCalls.length === 2 && settled(h.watchdog), "saved reconnect");
      assert.equal(at(passwordCalls, 1).username, USERNAME);
      assert.equal(at(passwordCalls, 1).password, PASSWORD);

      const forgotten = await h.watchdog.forgetCredentials();
      assert.deepEqual(forgotten, { ok: true });
      assert.equal(h.watchdog.getStatus().savedCredentials.saved, false);
      assert.equal(h.watchdog.startLogin({ useSaved: true }).ok, false);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("falls through to Tier 2 SAML when the password login fails", async () => {
    const finished: string[] = [];
    const session = fakeSession("session-cookie", finished);
    const samlCalls: RunSamlAuthOptions[] = [];
    const h = makeHarness(
      loadConfig({ SIGN_IN_HOSTS: "sso.uga.edu" }),
      {
        loginPassword: async () => {
          throw new LoginError("VPN server did not accept the sign-in");
        },
        startSamlSession: async () => session,
        runSamlAuth: async (options) => {
          samlCalls.push(options);
          return { token: "saml-token", session, usedTier: 2, recordedSteps: 0 };
        },
      },
    );
    try {
      assert.deepEqual(h.watchdog.startLogin({ username: USERNAME, password: PASSWORD }), { ok: true });
      await waitFor(() => settled(h.watchdog), "tunnel connected");

      assert.equal(samlCalls.length, 1);
      assert.deepEqual([samlCalls[0]?.signInHosts, samlCalls[0]?.playbook], [["sso.uga.edu"], null]);
      assert.deepEqual(finished, ["saml-token"]);
      assert.deepEqual(h.tokens, ["session-cookie"]);
      const status = h.watchdog.getStatus();
      assert.equal(status.method, "SAML (automated)");
      assert.equal(status.connected, true);
      assert.equal(h.logs.some((line) => line.includes(PASSWORD)), false);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("verified_push goes straight to SAML and moves to the remote browser on fallback", async () => {
    const finished: string[] = [];
    const session = fakeSession("session-cookie", finished);
    const passwordCalls: PasswordLoginOptions[] = [];
    const samlCalls: RunSamlAuthOptions[] = [];
    let summaryLoads = 0;
    const browserUrl = "https://browser.example.test/";
    const h = makeHarness(
      { browserUrl },
      {
        loginPassword: async (options) => {
          passwordCalls.push(options);
          throw new LoginError("unexpected loginPassword call");
        },
        startSamlSession: async () => session,
        runSamlAuth: async (options) => {
          samlCalls.push(options);
          options.onUpdate({ tier: 2, stage: "tier2_automated", message: "Entering your username." });
          await waitForAbort(options.fallbackSignal);
          options.onUpdate({
            tier: 3,
            stage: "tier3_fallback",
            message: "Complete sign-in in the remote browser.",
            recording: true,
          });
          return { token: "saml-token", session, usedTier: 3, recordedSteps: 2 };
        },
        getPlaybookSummary: async () => {
          summaryLoads += 1;
          return TWO_STEP_PLAYBOOK;
        },
      },
    );
    try {
      const started = h.watchdog.startLogin({ username: USERNAME, password: PASSWORD, duoMode: "verified_push" });
      assert.deepEqual(started, { ok: true });
      await waitFor(() => h.watchdog.getStatus().attempt.tier === 2, "Tier 2 start");

      assert.deepEqual(h.watchdog.triggerFallback(), { ok: true });
      await waitFor(() => settled(h.watchdog), "SAML tunnel connected");

      assert.equal(passwordCalls.length, 0);
      assert.equal(at(samlCalls, 0).fallbackSignal?.aborted, true);
      assert.deepEqual(finished, ["saml-token"]);
      assert.deepEqual(h.tokens, ["session-cookie"]);
      assert.ok(summaryLoads >= 1);

      const status = h.watchdog.getStatus();
      assert.equal(status.playbook.stepCount, 2);
      assert.equal(status.method, "SAML (remote browser)");
      assert.equal(status.connected, true);
    } finally {
      await h.watchdog.stop();
    }
  });
});

describe("Watchdog Duo mode", () => {
  function modeHarness(during: (h: Harness) => Promise<void> = async () => {}): {
    h: Harness;
    count: { direct: number; saml: number };
    codes: (string | null)[];
  } {
    const count = { direct: 0, saml: 0 };
    const codes: (string | null)[] = [];
    const session = fakeSession("session-cookie", []);
    const h = makeHarness(
      {},
      {
        loginPassword: async () => {
          count.direct += 1;
          return { sessionToken: "direct-cookie", tunnelGroup: "DefaultWEBVPNGroup" };
        },
        startSamlSession: async () => session,
        runSamlAuth: async (options) => {
          options.onUpdate({ tier: 2, stage: "tier2_duo_wait", message: "Enter code.", duoCode: "482913" });
          codes.push(h.watchdog.getStatus().attempt.duoCode);
          await during(h);
          count.saml += 1;
          return { token: "saml-token", session, usedTier: 2, recordedSteps: 0 };
        },
      },
    );
    return { h, count, codes };
  }

  it("saves verified_push, shows the code, and reuses the mode for saved sign-ins", async () => {
    const { h, count, codes } = modeHarness();
    try {
      await h.watchdog.init();
      h.watchdog.startLogin({
        username: USERNAME,
        password: PASSWORD,
        saveCredentials: true,
        duoMode: "verified_push",
      });
      await waitFor(() => h.savedStore.creds !== null, "credentials saved");
      assert.equal(h.watchdog.getStatus().savedCredentials.duoMode, "verified_push");

      h.watchdog.startLogin({ useSaved: true });
      await waitFor(() => count.saml === 2 && settled(h.watchdog), "saved sign-in");
      assert.equal(count.direct, 0, "a code sign-in never sends a plain push");
      assert.deepEqual(codes, ["482913", "482913"]);
      assert.equal(h.watchdog.getStatus().attempt.duoCode, null);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("remembers a changed mode, but not after the credentials are forgotten", async () => {
    let forget = false;
    const { h, count } = modeHarness(async (harness) => {
      if (forget) await harness.watchdog.forgetCredentials();
    });
    h.savedStore.creds = { username: USERNAME, password: PASSWORD, duoMode: "push", updatedAt: "" };
    try {
      await h.watchdog.init();
      h.watchdog.startLogin({ useSaved: true, duoMode: "verified_push" });
      await waitFor(() => h.savedStore.creds?.duoMode === "verified_push", "mode saved");
      await waitFor(() => settled(h.watchdog), "connected");

      h.savedStore.creds = { username: USERNAME, password: PASSWORD, duoMode: "push", updatedAt: "" };
      forget = true;
      h.watchdog.startLogin({ useSaved: true, duoMode: "verified_push" });
      await waitFor(() => count.saml === 2 && settled(h.watchdog), "second sign-in");
      await delay(10);
      assert.equal(h.savedStore.creds, null);
    } finally {
      await h.watchdog.stop();
    }
  });
});

describe("Watchdog monitor tick", () => {
  it("reuses a valid cookie when the tunnel drops without enabling the captive portal", async () => {
    const h = makeHarness(
      {},
      {
        loginPassword: async () => ({ sessionToken: "cookie-a", tunnelGroup: "DefaultWEBVPNGroup" }),
      },
    );
    try {
      await h.watchdog.init();
      h.watchdog.startLogin({ username: USERNAME, password: PASSWORD });
      await waitFor(() => settled(h.watchdog), "first connect");
      assert.equal(h.watchdog.getStatus().captivePortalActive, false);

      at(h.tunnels, 0).up = false;
      await h.watchdog.tick();

      assert.equal(h.watchdog.getStatus().connected, true);
      assert.equal(h.watchdog.getStatus().captivePortalActive, false);
      assert.deepEqual(h.tokens, ["cookie-a", "cookie-a"]);
    } finally {
      await h.watchdog.stop();
    }
  });

  it("enables the captive portal when the session expires without firing a background push", async () => {
    let loginCalls = 0;
    const h = makeHarness(
      { credentialKeyFile: "/run/secrets/cred.key" },
      {
        loginPassword: async () => {
          loginCalls += 1;
          return { sessionToken: "cookie-b", tunnelGroup: "DefaultWEBVPNGroup" };
        },
      },
    );
    try {
      await h.watchdog.init();
      h.watchdog.startLogin({ username: USERNAME, password: PASSWORD, saveCredentials: true });
      await waitFor(() => settled(h.watchdog), "first connect");
      assert.equal(h.watchdog.getStatus().captivePortalActive, false);

      const tunnel = at(h.tunnels, 0);
      tunnel.up = false;
      tunnel.expiry = Math.floor(h.clock.ms / 1000) - 60;

      await h.watchdog.tick();
      assert.equal(h.watchdog.getStatus().captivePortalActive, true);
      assert.equal(loginCalls, 1, "expired tunnel must not trigger an unsolicited background push");
      assert.deepEqual(h.tokens, ["cookie-b"], "an expired session must not attempt cookie reuse");
    } finally {
      await h.watchdog.stop();
    }
  });

  it("sends a keepalive after the idle interval", async () => {
    const h = makeHarness(
      {},
      {
        loginPassword: async () => ({ sessionToken: "cookie-c", tunnelGroup: "DefaultWEBVPNGroup" }),
      },
    );
    try {
      h.watchdog.startLogin({ username: USERNAME, password: PASSWORD });
      await waitFor(() => settled(h.watchdog), "first connect");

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

describe("Watchdog over HTTP", () => {
  it("POST /api/login then GET /api/status shows the tunnel connected", async () => {
    const h = makeHarness(
      {},
      {
        loginPassword: async () => ({ sessionToken: "e2e-cookie", tunnelGroup: "DefaultWEBVPNGroup" }),
      },
    );
    await h.watchdog.init();
    const web = await startWebServer({ controller: h.watchdog, host: "127.0.0.1", port: 0 });
    try {
      const base = `http://127.0.0.1:${web.port}`;
      const login = await fetch(`${base}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: USERNAME, password: PASSWORD }),
      });
      assert.equal(login.status, 202);
      assert.deepEqual(await login.json(), { ok: true });

      let status: VpnStatus | null = null;
      const deadline = Date.now() + 2_000;
      while (Date.now() < deadline) {
        const response = await fetch(`${base}/api/status`);
        status = (await response.json()) as VpnStatus;
        if (status.connected && !status.attempt.active) break;
        await delay(10);
      }
      assert.equal(status?.connected, true);
      assert.equal(status?.captivePortalActive, false);
      assert.equal(status?.method, "Non-SAML (DefaultWEBVPNGroup)");
      assert.equal(status?.attempt.active, false);
    } finally {
      await web.close();
      await h.watchdog.stop();
    }
  });
});
