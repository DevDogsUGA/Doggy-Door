import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { runInNewContext, Script } from "node:vm";
import { ALERTS_STATE_SCRIPT, PORTAL_STATE_SCRIPT, startWebServer } from "../src/web.ts";
import type {
  ActionResult,
  LoginRequest,
  VpnStatus,
  WebController,
} from "../src/types.ts";

interface MockCalls {
  login: LoginRequest[];
  fallback: number;
  reconnect: number;
  resetPlaybook: number;
  forgetCredentials: number;
}

interface MockController {
  controller: WebController;
  calls: MockCalls;
  results: {
    login: ActionResult;
    fallback: ActionResult;
    reconnect: ActionResult;
    resetPlaybook: ActionResult;
    forgetCredentials: ActionResult;
  };
}

function makeStatus(): VpnStatus {
  return {
    connected: true,
    expiry: 1_800_000_000,
    method: "saml",
    attempt: {
      active: false,
      tier: null,
      stage: "idle",
      message: "",
      username: null,
      pushSentAt: null,
      duoCode: null,
      error: null,
      startedAt: null,
      browserUrl: "https://browser.example.test/",
      recording: false,
    },
    playbook: {
      exists: true,
      stepCount: 1,
      updatedAt: "2026-12-17T12:00:00.000Z",
      steps: [
        {
          urlMatch: "login.example.test",
          action: "fill",
          selector: "#user",
          valueRef: "$MYID",
        },
      ],
    },
    savedCredentials: {
      enabled: true,
      saved: true,
      username: "myid",
      duoMode: "push",
      updatedAt: "2026-12-25T12:00:00.000Z",
    },
    captivePortalActive: false,
    webPush: {
      enabled: true,
      publicKey: "BTestPublicKey",
    },
    browserUrl: "https://browser.example.test/",
  };
}

function createMockController(): MockController {
  const calls: MockCalls = {
    login: [],
    fallback: 0,
    reconnect: 0,
    resetPlaybook: 0,
    forgetCredentials: 0,
  };
  const results: MockController["results"] = {
    login: { ok: true },
    fallback: { ok: true },
    reconnect: { ok: true },
    resetPlaybook: { ok: true },
    forgetCredentials: { ok: true },
  };
  const status = makeStatus();
  const controller: WebController = {
    getStatus: () => status,
    startLogin: (req) => {
      calls.login.push(req);
      return results.login;
    },
    triggerFallback: () => {
      calls.fallback += 1;
      return results.fallback;
    },
    triggerReconnect: () => {
      calls.reconnect += 1;
      return results.reconnect;
    },
    resetPlaybook: () => {
      calls.resetPlaybook += 1;
      return results.resetPlaybook;
    },
    forgetCredentials: async () => {
      calls.forgetCredentials += 1;
      return results.forgetCredentials;
    },
    getPendingTarget: (peerIp) =>
      peerIp === "100.64.0.7" ? { host: "athena.uga.edu", port: 443, seenAt: 1_800_000_000_000 } : null,
    subscribePush: async () => ({ ok: true }),
    unsubscribePush: async () => ({ ok: true }),
    getAllowedReturnScope: () => ({ domain: "uga.edu", cidrs: ["128.192.0.0/16"] }),
  };
  return { controller, calls, results };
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
});

describe("page script", () => {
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
    assert.match(html, /action="\/api\/login"/);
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

  it("starts a login from a JSON body with saveCredentials and returns 202", async () => {
    mock.calls.login.length = 0;
    const response = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: " myid ",
        password: "secret",
        saveCredentials: true,
        duoMode: "verified_push",
      }),
    });

    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), { ok: true });
    assert.deepEqual(mock.calls.login, [
      { username: "myid", password: "secret", saveCredentials: true, duoMode: "verified_push" },
    ]);
  });

  it("starts a login with saved credentials without requiring username or password", async () => {
    mock.calls.login.length = 0;
    const response = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ useSaved: true, duoMode: "push" }),
    });

    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), { ok: true });
    assert.deepEqual(mock.calls.login, [{ useSaved: true, duoMode: "push" }]);
  });

  it("rejects a JSON login with no password and does not call startLogin", async () => {
    mock.calls.login.length = 0;
    const response = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "myid" }),
    });

    assert.equal(response.status, 400);
    const body = (await response.json()) as { ok: boolean; error: string };
    assert.equal(body.ok, false);
    assert.equal(mock.calls.login.length, 0);
  });

  it("rejects an unknown duoMode and does not call startLogin", async () => {
    mock.calls.login.length = 0;
    const response = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "myid", password: "pw", duoMode: "carrier-pigeon" }),
    });

    assert.equal(response.status, 400);
    assert.equal(mock.calls.login.length, 0);
  });

  it("accepts a form-urlencoded login and reads saveCredentials and duoMode", async () => {
    mock.calls.login.length = 0;
    const form = new URLSearchParams({
      username: "myid",
      password: "pw",
      saveCredentials: "on",
      duoMode: "verified_push",
    });
    const response = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form,
    });

    assert.equal(response.status, 202);
    assert.deepEqual(mock.calls.login, [
      { username: "myid", password: "pw", saveCredentials: true, duoMode: "verified_push" },
    ]);
  });

  it("treats unchecked form checkboxes as false", async () => {
    mock.calls.login.length = 0;
    const form = new URLSearchParams({ username: "myid", password: "pw" });
    const response = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form,
    });

    assert.equal(response.status, 202);
    assert.deepEqual(mock.calls.login, [
      { username: "myid", password: "pw", saveCredentials: false },
    ]);
  });

  it("returns 409 with the controller error when startLogin fails", async () => {
    mock.calls.login.length = 0;
    mock.results.login = { ok: false, error: "Attempt already running" };
    try {
      const response = await fetch(`${base}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "myid", password: "pw" }),
      });

      assert.equal(response.status, 409);
      assert.deepEqual(await response.json(), {
        ok: false,
        error: "Attempt already running",
      });
      assert.equal(mock.calls.login.length, 1);
    } finally {
      mock.results.login = { ok: true };
    }
  });

  it("returns 413 when the login body exceeds 16 KB", async () => {
    mock.calls.login.length = 0;
    const oversized = JSON.stringify({ username: "myid", password: "x".repeat(17 * 1024) });
    const response = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: oversized,
    });

    assert.equal(response.status, 413);
    assert.equal(mock.calls.login.length, 0);
  });

  it("calls forgetCredentials from POST /api/credentials/forget", async () => {
    mock.calls.forgetCredentials = 0;
    const response = await fetch(`${base}/api/credentials/forget`, { method: "POST" });

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
    assert.equal(mock.calls.forgetCredentials, 1);
  });

  it("calls triggerFallback from POST /api/fallback", async () => {
    mock.calls.fallback = 0;
    const response = await fetch(`${base}/api/fallback`, { method: "POST" });

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
    assert.equal(mock.calls.fallback, 1);
  });

  it("returns 409 when the fallback cannot start", async () => {
    mock.calls.fallback = 0;
    mock.results.fallback = { ok: false, error: "No attempt is running" };
    try {
      const response = await fetch(`${base}/api/fallback`, { method: "POST" });

      assert.equal(response.status, 409);
      assert.deepEqual(await response.json(), {
        ok: false,
        error: "No attempt is running",
      });
      assert.equal(mock.calls.fallback, 1);
    } finally {
      mock.results.fallback = { ok: true };
    }
  });

  it("calls triggerReconnect from POST /api/reconnect", async () => {
    mock.calls.reconnect = 0;
    const response = await fetch(`${base}/api/reconnect`, { method: "POST" });

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
    assert.equal(mock.calls.reconnect, 1);
  });

  it("returns 409 when the reconnect is rejected", async () => {
    mock.calls.reconnect = 0;
    mock.results.reconnect = { ok: false, error: "Login already in progress" };
    try {
      const response = await fetch(`${base}/api/reconnect`, { method: "POST" });

      assert.equal(response.status, 409);
      assert.equal(mock.calls.reconnect, 1);
    } finally {
      mock.results.reconnect = { ok: true };
    }
  });

  it("calls resetPlaybook from POST /api/playbook/reset", async () => {
    mock.calls.resetPlaybook = 0;
    const response = await fetch(`${base}/api/playbook/reset`, { method: "POST" });

    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
    assert.equal(mock.calls.resetPlaybook, 1);
  });

  it("returns 500 when the playbook reset fails", async () => {
    mock.calls.resetPlaybook = 0;
    mock.results.resetPlaybook = { ok: false, error: "Disk write failed" };
    try {
      const response = await fetch(`${base}/api/playbook/reset`, { method: "POST" });

      assert.equal(response.status, 500);
      assert.deepEqual(await response.json(), { ok: false, error: "Disk write failed" });
      assert.equal(mock.calls.resetPlaybook, 1);
    } finally {
      mock.results.resetPlaybook = { ok: true };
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

  it("writes alert text and picks the page itself, whatever the push payload says", async () => {
    const source = await (await fetch(`${base}/sw.js`)).text();
    const handlers = new Map<string, (event: unknown) => void>();
    const shown: Array<{ title: string; options: { body: string } }> = [];
    const opened: string[] = [];
    let windows: Array<{ url: string; focus: () => string }> = [];
    runInNewContext(source, {
      URL,
      self: {
        addEventListener: (type: string, handler: (event: unknown) => void) => handlers.set(type, handler),
        registration: {
          showNotification: async (title: string, options: { body: string }) => {
            shown.push({ title, options });
          },
        },
        clients: {
          matchAll: async () => windows,
          openWindow: async (url: string) => {
            opened.push(url);
          },
        },
      },
    });
    const dispatch = async (type: string, event: object): Promise<unknown> => {
      let work: unknown;
      handlers.get(type)!({ ...event, waitUntil: (promise: unknown) => (work = promise) });
      return work;
    };
    const push = async (payload: unknown): Promise<string> => {
      const before = shown.length;
      await dispatch("push", payload === undefined ? { data: null } : { data: { json: () => payload } });
      assert.equal(shown.length, before + 1, "every push must show an alert");
      const last = shown.at(-1)!;
      assert.equal(last.title, "Doggy Door Test: sign-in needed");
      assert.equal(JSON.stringify(last.options).includes("evil"), false);
      return last.options.body;
    };

    const generic = "VPN sign-in required. Tap to open Doggy Door Test.";
    assert.equal(
      await push({ title: "evil", body: "evil", url: "https://evil.example/", host: "athena.uga.edu" }),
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
      assert.equal(await push({ host }), generic);
    }
    assert.equal(await push(null), generic);
    assert.equal(await push(undefined), generic);

    const notification = { close: () => undefined, data: { url: "https://evil.example/" } };
    await dispatch("notificationclick", { notification });
    assert.deepEqual(opened, ["/"]);

    // An open portal tab is focused instead of opening a second one.
    windows = [
      { url: `${base}/api/status`, focus: () => "wrong page" },
      { url: `${base}/?next=x`, focus: () => "focused" },
    ];
    assert.equal(await dispatch("notificationclick", { notification }), "focused");
    assert.deepEqual(opened, ["/"]);
  });
});
