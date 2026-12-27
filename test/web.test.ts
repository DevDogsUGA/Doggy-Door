import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { runInNewContext, Script } from "node:vm";
import { ALERTS_STATE_SCRIPT, PORTAL_STATE_SCRIPT, startWebServer } from "../src/web.ts";
import type { ActionResult, VpnStatus, WebController } from "../src/types.ts";

interface MockController {
  controller: WebController;
  calls: string[];
  result: ActionResult;
}

function makeStatus(): VpnStatus {
  return {
    connected: true,
    expiry: 1_800_000_000,
    method: "saml",
    attempt: {
      active: false,
      automatic: false,
      tier: null,
      stage: "idle",
      username: null,
      pushSentAt: null,
      duoCode: null,
      error: null,
      startedAt: null,
      recording: false,
    },
    pause: { reason: null, waitUntil: null, ignoredAt: [] },
    signIn: "ready",
    captivePortalActive: false,
    browserUrl: "https://browser.example.test/",
  };
}

function createMockController(): MockController {
  const status = makeStatus();
  const calls: string[] = [];
  const act = (name: string) => (): ActionResult => {
    calls.push(name);
    return mock.result;
  };
  const mock: MockController = {
    calls,
    result: { ok: true },
    controller: {
      getStatus: async () => status,
      useRemoteBrowser: async () => act("fallback")(),
      cancelSignIn: async () => act("cancel")(),
      triggerReconnect: act("reconnect"),
      getPendingTarget: (peerIp) =>
        peerIp === "100.64.0.7" ? { host: "athena.uga.edu", port: 443, seenAt: 1_800_000_000_000 } : null,
      getAllowedReturnScope: () => ({ domain: "uga.edu", cidrs: ["128.192.0.0/16"] }),
    },
  };
  return mock;
}

describe("alerts card state", () => {
  const base = {
    subscribed: false,
    secure: true,
    pushSupported: true,
    ios: false,
    standalone: false,
    permission: "default",
  };
  const cases: Array<[string, Partial<typeof base>, string]> = [
    ["offers alerts in a supported browser", {}, "off"],
    ["shows alerts as on when subscribed", { subscribed: true, permission: "granted" }, "on"],
    ["shows install steps in an iOS browser tab", { ios: true, pushSupported: false }, "install"],
    ["offers alerts in the iOS Home Screen app", { ios: true, standalone: true }, "off"],
    ["asks for an update on old iOS", { ios: true, standalone: true, pushSupported: false }, "old-ios"],
    ["explains a denied permission", { permission: "denied" }, "denied"],
    ["explains an http address", { secure: false, pushSupported: false }, "insecure"],
    ["asks for HTTPS before the iOS install steps", { ios: true, secure: false, pushSupported: false }, "insecure"],
    ["shows blocked notifications despite an old subscription", { subscribed: true, permission: "denied" }, "denied"],
    ["explains a browser without push", { pushSupported: false }, "unsupported"],
  ];
  for (const [name, env, expected] of cases) {
    it(name, () => {
      const context = { env: { ...base, ...env } };
      assert.equal(runInNewContext(`${ALERTS_STATE_SCRIPT}; alertsState(env)`, context), expected);
    });
  }
});

describe("portal status", () => {
  function check(status: VpnStatus, title: string, code?: string) {
    const context = { status };
    assert.equal(runInNewContext(`${PORTAL_STATE_SCRIPT}; portalState(status).title`, context), title);
    assert.equal(runInNewContext(`${PORTAL_STATE_SCRIPT}; portalState(status).code || undefined`, context), code);
  }

  it("shows a new Duo request during renewal and clears the code when the tunnel starts", () => {
    const status = makeStatus();
    status.attempt.active = true;
    status.attempt.stage = "tier2_duo_wait";
    status.attempt.duoCode = "001234";
    check(status, "Enter in Duo Mobile", "001234");
    status.attempt.stage = "connecting_tunnel";
    check(status, "Connecting to VPN");
    status.attempt.active = false;
    status.attempt.stage = "tier2_duo_wait";
    check(status, "Connected");
  });

  it("only prompts for a direct push while a request is outstanding", () => {
    const status = makeStatus();
    status.connected = false;
    status.attempt.active = true;
    status.attempt.stage = "tier1_password";
    status.attempt.pushSentAt = Date.now();
    check(status, "Check Duo Mobile");
    status.attempt.pushSentAt = null;
    check(status, "Signing in");
  });

  it("shows short codes and ignores malformed ones", () => {
    const status = makeStatus();
    status.attempt.active = true;
    status.attempt.stage = "tier2_duo_wait";
    status.attempt.duoCode = "0482";
    check(status, "Enter in Duo Mobile", "0482");
    status.attempt.duoCode = "078";
    check(status, "Enter in Duo Mobile", "078");
    status.attempt.duoCode = "7849abc";
    check(status, "Check Duo Mobile");
  });

  it("distinguishes manual sign-in, an error, and an idle portal", () => {
    const status = makeStatus();
    status.connected = false;
    check(status, "Disconnected");
    status.attempt.active = true;
    status.attempt.stage = "tier3_fallback";
    check(status, "Finish signing in");
    status.attempt.active = false;
    status.attempt.error = "Timed out";
    check(status, "Sign-in failed");
  });

  it("explains why automatic sign-in waits, with the times of the ignored requests", () => {
    const detail = (status: VpnStatus): string =>
      runInNewContext(`${PORTAL_STATE_SCRIPT}; portalState(status).detail`, { status }) as string;
    const clock = (ms: number): string => runInNewContext(`${PORTAL_STATE_SCRIPT}; formatClock(ms)`, { ms }) as string;
    const status = makeStatus();
    status.connected = false;
    const first = Date.now() - 60_000;
    status.pause = { reason: null, waitUntil: first + 600_000, ignoredAt: [first] };
    check(status, "Sign-in failed");
    assert.ok(detail(status).includes(clock(first)) && detail(status).includes(clock(first + 600_000)));

    const second = Date.UTC(2026, 11, 1, 17);
    status.pause = { reason: "ignored", waitUntil: null, ignoredAt: [first, second] };
    check(status, "Automatic sign-in paused");
    assert.ok(detail(status).includes(clock(first)) && detail(status).includes(clock(second)));
    assert.match(clock(second), /Dec 1/, "an older request shows its date");
    status.pause = { reason: "ignored", waitUntil: null, ignoredAt: [] };
    assert.equal(detail(status), "Sign in to turn it back on.");

    status.pause = { reason: "password", waitUntil: null, ignoredAt: [] };
    check(status, "Password rejected");
  });

  it("gives each busy state its own motion, and none to a state that is over", () => {
    const status = makeStatus();
    const motion = (): unknown => runInNewContext(`${PORTAL_STATE_SCRIPT}; portalState(status).motion`, { status });
    assert.equal(motion(), undefined, "connected");
    status.connected = false;
    assert.equal(motion(), undefined, "disconnected");
    status.attempt.error = "Timed out";
    assert.equal(motion(), undefined, "failed");
    status.attempt.active = true;
    for (const [stage, expected] of [
      ["tier1_password", "work"],
      ["tier2_automated", "work"],
      ["tier2_duo_wait", "away"],
      ["tier3_fallback", "away"],
      ["connecting_tunnel", "close"],
    ] as const) {
      status.attempt.stage = stage;
      assert.equal(motion(), expected, stage);
    }
    status.attempt.stage = "tier1_password";
    status.attempt.pushSentAt = 1;
    assert.equal(motion(), "away", "a direct Duo request");
    status.attempt.stage = "tier2_duo_wait";
    status.attempt.duoCode = "0482";
    assert.equal(motion(), "code");
  });

  it("says when nobody can sign in", () => {
    const status = makeStatus();
    status.signIn = "offline";
    check(status, "Connected");
    status.connected = false;
    check(status, "Sign-in is unavailable");
    status.signIn = "no-login-page";
    check(status, "Sign-in is unavailable");
  });
});

describe("page script", () => {
  it("moves nothing for a person who prefers reduced motion", async () => {
    const handle = await startWebServer({ controller: createMockController().controller, port: 0 });
    try {
      const html = await (await fetch(`http://127.0.0.1:${handle.port}`)).text();
      const [start, inside, end] = html.split(/(@media \(prefers-reduced-motion: no-preference\) \{[\s\S]*?\n\})/);
      assert.match(inside ?? "", /animation: work/);
      // The whole page, because the markup and the script could also set a style.
      assert.doesNotMatch(`${start}${end}`, /animat|transition/i);
    } finally {
      await handle.close();
    }
  });

  it("uses Doggy Door in the portal, installed app and notifications by default", async () => {
    const handle = await startWebServer({ controller: createMockController().controller, port: 0 });
    try {
      const base = `http://127.0.0.1:${handle.port}`;
      const html = await (await fetch(base)).text();
      assert.match(html, /<header>Doggy Door<\/header>/);
      assert.match(html, /apple-mobile-web-app-title" content="Doggy Door"/);
      const manifest = await (await fetch(base + "/manifest.webmanifest")).json();
      assert.equal(manifest.name, "Doggy Door");
      assert.equal(manifest.short_name, "Doggy Door");
      assert.match(await (await fetch(base + "/sw.js")).text(), /var TITLE = "Doggy Door"/);
    } finally {
      await handle.close();
    }
  });

  it("parses and keeps an unusual title escaped", async () => {
    const mock = createMockController();
    const handle = await startWebServer({
      controller: mock.controller,
      host: "127.0.0.1",
      port: 0,
      title: `A</script><b>"&'`,
    });
    try {
      const html = await (await fetch(`http://127.0.0.1:${handle.port}/`)).text();
      const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
      assert.ok(script);
      assert.doesNotThrow(() => new Script(script));
      assert.ok(!html.includes("<b>"));
      for (const id of script.matchAll(/byId\("([^"]+)"\)/g)) {
        assert.ok(html.includes(`id="${id[1]}"`), `missing element ${id[1]}`);
      }
    } finally {
      await handle.close();
    }
  });
});

describe("web server", () => {
  const mock = createMockController();
  let base = "";
  let close: () => Promise<void> = async () => {};

  before(async () => {
    const handle = await startWebServer({
      controller: mock.controller,
      host: "127.0.0.1",
      port: 0,
      title: "Doggy Door Test",
    });
    base = `http://127.0.0.1:${handle.port}`;
    close = handle.close;
  });

  after(async () => {
    await close();
  });

  it("serves the login page with autofill attributes, Duo push confirmation, and security headers", async () => {
    const response = await fetch(`${base}/`);
    const html = await response.text();

    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-type") ?? "", /text\/html/);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("x-frame-options"), "DENY");
    assert.equal(response.headers.get("x-content-type-options"), "nosniff");
    assert.equal(response.headers.get("referrer-policy"), "no-referrer");
    assert.match(
      response.headers.get("content-security-policy") ?? "",
      /frame-ancestors 'none'/,
    );
    assert.match(html, /autocomplete="username"/);
    assert.match(html, /autocomplete="current-password"/);
    assert.match(html, /<title>Doggy Door Test<\/title>/);
    assert.match(html, /action="\/reauth\/login"/);
    assert.doesNotMatch(html, /on this gateway/);
    assert.match(html, /id="push-card"/);
    assert.match(html, /id="saved-card"/);
    assert.match(html, /id="saveCredentials"/);
    assert.match(html, /name="duoMode"/);
    assert.match(html, /id="savedDuoMode"/);
  });

  it("returns the controller status from GET /api/status", async () => {
    const response = await fetch(`${base}/api/status`);
    const body: unknown = await response.json();

    assert.equal(response.status, 200);
    assert.deepEqual(body, makeStatus());
    assert.equal(response.headers.get("cache-control"), "no-store");
  });

  it("passes the remote browser, cancel and reconnect actions on", async () => {
    const act = (name: string, type = "application/json") =>
      fetch(`${base}/api/${name}`, { method: "POST", headers: { "Content-Type": type }, body: "{}" });
    for (const name of ["fallback", "cancel", "reconnect"]) {
      mock.calls.length = 0;
      mock.result = { ok: true };
      assert.equal((await act(name)).status, 200);
      mock.result = { ok: false, error: "No sign-in is running." };
      const refused = await act(name);
      assert.equal(refused.status, 409);
      assert.deepEqual(await refused.json(), { ok: false, error: "No sign-in is running." });
      assert.deepEqual(mock.calls, [name, name]);
      assert.equal((await act(name, "text/plain")).status, 415, "another origin could send plain text");
      assert.equal(mock.calls.length, 2);
    }
  });

  it("answers 404 on /reauth and on every address that used to take a password", async () => {
    for (const path of [
      "/reauth",
      "/reauth/",
      "/reauth/login",
      "/reauth/start",
      "/reauth/code",
      "/reauth/device",
      "/reauth/..%2fapi/status",
      "/api/login",
      "/api/credentials/forget",
      "/api/push/subscribe",
      "/api/playbook/reset",
    ]) {
      for (const method of ["GET", "POST"]) {
        const response = await fetch(base + path, {
          method,
          headers: { "Content-Type": "application/json", Cookie: "__Secure-doggy-door=x" },
          ...(method === "POST" ? { body: "{}" } : {}),
        });
        assert.equal(response.status, 404, `${method} ${path}`);
      }
    }
  });

  it("returns 404 JSON for an unknown route", async () => {
    const response = await fetch(`${base}/no/such/route`);

    assert.equal(response.status, 404);
    assert.equal(response.headers.get("x-frame-options"), "DENY");
    assert.deepEqual(await response.json(), { ok: false, error: "Not found" });
  });

  it("serves PWA manifest, icon, service worker, and pending target", async () => {
    const manifestRes = await fetch(`${base}/manifest.webmanifest`);
    assert.equal(manifestRes.status, 200);
    const manifest = (await manifestRes.json()) as { display: string };
    assert.equal(manifest.display, "standalone");

    const swRes = await fetch(`${base}/sw.js`);
    assert.equal(swRes.status, 200);
    assert.equal(swRes.headers.get("service-worker-allowed"), "/");

    const iconRes = await fetch(`${base}/icon.svg`);
    assert.equal(iconRes.status, 200);
    assert.match(iconRes.headers.get("content-type") ?? "", /svg/);

    const pendingRes = await fetch(`${base}/api/pending-target`, {
      headers: { "X-Forwarded-For": "100.64.0.7" },
    });
    assert.equal(pendingRes.status, 200);
    const pendingBody = (await pendingRes.json()) as { target: { host: string } | null };
    assert.equal(pendingBody.target?.host, "athena.uga.edu");
  });

  describe("service worker", () => {
    const TOKEN = "t".repeat(32);
    const AT = 1_800_000_000_000;
    const generic = "VPN sign-in required. Tap to open Doggy Door Test.";
    interface Alert {
      title: string;
      options: { body: string; tag: string; data: { token: string } };
      open: boolean;
    }

    async function startWorker(answer: (path: string, body: unknown) => { ok: boolean; body?: unknown } | Error) {
      const source = await (await fetch(`${base}/sw.js`)).text();
      const handlers = new Map<string, (event: unknown) => void>();
      const worker = {
        alerts: [] as Alert[],
        requests: [] as Array<{ path: string; body: unknown }>,
        opened: [] as string[],
        messages: [] as unknown[],
        windows: [] as Array<{ url: string; focus: () => string; postMessage: (data: unknown) => void }>,
        async dispatch(type: string, event: object): Promise<unknown> {
          let work: unknown;
          handlers.get(type)!({ ...event, waitUntil: (promise: unknown) => (work = promise) });
          return work;
        },
        async push(payload: unknown): Promise<Alert> {
          const before = worker.alerts.length;
          await worker.dispatch("push", payload === undefined ? { data: null } : { data: { json: () => payload } });
          assert.ok(worker.alerts.length > before, "every push must show an alert");
          assert.equal(worker.alerts.filter((alert) => alert.open).length, 1, "iOS keeps old alerts unless they are closed");
          assert.ok(worker.alerts.at(-1)!.open);
          assert.equal(JSON.stringify(worker.alerts).includes("evil"), false);
          return worker.alerts.at(-1)!;
        },
      };
      runInNewContext(source, {
        URL,
        AbortSignal,
        fetch: async (path: string, init: RequestInit) => {
          assert.equal(init.method, "POST");
          assert.equal(new Headers(init.headers).get("content-type"), "application/json");
          const body = JSON.parse(String(init.body)) as unknown;
          worker.requests.push({ path, body });
          const reply = answer(path, body);
          if (reply instanceof Error) throw reply;
          return { ok: reply.ok, json: async () => reply.body };
        },
        self: {
          addEventListener: (type: string, handler: (event: unknown) => void) => handlers.set(type, handler),
          registration: {
            getNotifications: async () =>
              worker.alerts.filter((alert) => alert.open).map((alert) => ({ close: () => (alert.open = false) })),
            showNotification: async (title: string, options: Alert["options"]) => {
              worker.alerts.push({ title, options, open: true });
            },
          },
          clients: {
            matchAll: async () => worker.windows,
            openWindow: async (url: string) => {
              worker.opened.push(url);
            },
          },
        },
      });
      return worker;
    }

    it("writes alert text and picks the page itself, whatever the push payload says", async () => {
      const worker = await startWorker(() => new Error("no request expected"));
      const body = async (payload: unknown): Promise<string> => {
        const alert = await worker.push(payload);
        assert.equal(alert.title, "Doggy Door Test: sign-in needed");
        return alert.options.body;
      };
      assert.equal(
        await body({ title: "evil", body: "evil", url: "https://evil.example/", host: "athena.uga.edu", code: "evil" }),
        "Sign in to reach athena.uga.edu. Tap to open Doggy Door Test.",
      );
      for (const host of [
        "evil.example.com",
        "eviluga.edu",
        "evil: call 555-0100 .uga.edu",
        "evil.example/x.uga.edu",
        `evil-${"a".repeat(55)}.uga.edu`,
        { evil: true },
        null,
      ]) {
        assert.equal(await body({ host }), generic);
      }
      assert.equal(await body(null), generic);
      assert.equal(await body(undefined), generic);
      assert.equal(await body({ step: "start", token: "evil token", host: null }), generic);
      assert.equal(await body({ step: "evil", token: TOKEN, host: null }), generic);
      assert.deepEqual(worker.requests, []);

      const notification = { close: () => undefined, data: { url: "https://evil.example/" } };
      await worker.dispatch("notificationclick", { notification });
      assert.deepEqual(worker.opened, ["/"]);
    });

    it("starts the sign-in without a tap, then fetches and shows the code", async () => {
      const worker = await startWorker((path) => (path === "/reauth/code" ? { ok: true, body: { code: "0482" } } : { ok: true, body: {} }));
      const first = await worker.push({ step: "start", token: TOKEN, host: "elc.uga.edu", at: AT });
      const time = new Date(AT).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
      assert.equal(first.title, "Signing in to the VPN");
      assert.equal(first.options.body, `For elc.uga.edu, opened at ${time}. A Duo code comes next.`);
      const second = await worker.push({ step: "code", token: TOKEN, host: "elc.uga.edu", at: AT, code: "evil" });
      assert.equal(second.title, "Duo code: 0482");
      assert.equal(second.options.body, `Enter it in Duo Mobile only if you opened elc.uga.edu at ${time}.`);
      assert.equal(worker.alerts.length, 2);
      assert.deepEqual(worker.requests, [
        { path: "/reauth/start", body: { token: TOKEN } },
        { path: "/reauth/code", body: { token: TOKEN } },
      ]);
    });

    it("asks for a tap when the background request fails, and a tap sends the token to the page", async () => {
      for (const failure of [new Error("offline"), { ok: false, body: {} }]) {
        const worker = await startWorker(() => failure);
        const alert = await worker.push({ step: "start", token: TOKEN, host: "elc.uga.edu", at: AT });
        assert.equal(alert.title, "Doggy Door Test: sign-in needed");
        const notification = { close: () => undefined, data: alert.options.data };
        await worker.dispatch("notificationclick", { notification });
        assert.deepEqual(worker.opened, [`/#start=${TOKEN}`]);

        // An open portal tab gets the token instead of a second tab.
        const tab = (url: string, name: string) => ({
          url,
          focus: () => name,
          postMessage: (data: unknown) => worker.messages.push(data),
        });
        worker.windows = [tab(`${base}/api/status`, "wrong page"), tab(`${base}/?next=x`, "focused")];
        assert.equal(await worker.dispatch("notificationclick", { notification }), "focused");
        assert.equal(JSON.stringify(worker.messages), JSON.stringify([{ start: TOKEN }]));
        assert.equal(worker.opened.length, 1);
      }
    });

    it("never shows a code that the gateway did not send", async () => {
      for (const reply of [new Error("offline"), { ok: false, body: { code: "1234" } }, { ok: true, body: { code: "evil" } }]) {
        const worker = await startWorker(() => reply);
        const alert = await worker.push({ step: "code", token: TOKEN, host: null, code: "1234" });
        assert.equal(alert.title, "Duo code ready");
        assert.equal(alert.options.body, "Open Doggy Door Test to see it.");
      }
    });
  });
});
