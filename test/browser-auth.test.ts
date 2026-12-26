import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { runInNewContext } from "node:vm";
import {
  BrowserAuthError,
  CdpClient,
  extractDuoCode,
  getPlaybookSummary,
  loadPlaybook,
  playbookFileOf,
  PasswordRejectedError,
  relaxCookies,
  resetPlaybook,
  runSamlAuth,
  sanitizeRecordedEvents,
  savePlaybook,
} from "../src/browser-auth.ts";
import { isSignInPage, parseSignInHosts } from "../src/signin-hosts.ts";
import type {
  CdpEventHandler,
  CdpSocket,
  CdpTransport,
  RawRecordedEvent,
} from "../src/browser-auth.ts";
import type { AuthProgressUpdate, Playbook, SamlLoginSession } from "../src/types.ts";

const TOKEN_COOKIE = "acSamlv2Token";
const ERROR_COOKIE = "acSamlv2Error";
const LOGIN_URL = "https://sso.example.test/login";
const PASSWORD_URL = "https://sso.example.test/password";
const OWNER = "casey@github";
const HOSTS = ["example.test"];
const DUO_URL = "https://sso.example.test/duo";

const CREDS = {
  username: "tester",
  email: "tester@example.test",
  myid: "tester",
  password: "correct-horse-test",
};

function makeSession(): SamlLoginSession {
  return {
    server: "https://vpn.example.test/group",
    loginUrl: LOGIN_URL,
    finalUrl: "https://vpn.example.test/+CSCOE+/saml/sp/acs",
    tokenCookie: TOKEN_COOKIE,
    errorCookie: ERROR_COOKIE,
    group: "default",
    startedAt: Date.now(),
    finish: async (token: string) => token,
  };
}

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "browser-auth-test-"));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

interface FakePage {
  text?: string;
  verificationCode?: string;
  hasEmail?: boolean;
  hasPassword?: boolean;
  hasTrust?: boolean;
  next?: string;
  /** The page set Object.prototype.then. It never answers, or it answers with this value. */
  then?: "never" | Record<string, unknown>;
}

interface FakeCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  sameSite?: string;
  httpOnly?: boolean;
  session?: boolean;
  expires?: number;
}

interface FakeAction {
  kind: "fill" | "click";
  url: string;
  args: Record<string, unknown>;
}

function parseArgs(expression: string): Record<string, unknown> {
  const start = expression.lastIndexOf(")(") + 2;
  return JSON.parse(expression.slice(start, -1)) as Record<string, unknown>;
}

// Answers the CDP calls the module makes. In-page scripts are recognised by their uga: marker.
// Fills and clicks run the real script against one element that matches every selector.
class FakeBrowser implements CdpTransport {
  readonly pages: Record<string, FakePage>;
  readonly tokenWhen: (browser: FakeBrowser) => boolean;
  readonly recorderEvents: RawRecordedEvent[];
  cookies: FakeCookie[] = [];
  readonly calls: string[] = [];
  readonly actions: FakeAction[] = [];
  readonly setCookieParams: Record<string, unknown>[] = [];
  readonly snapshots = new Map<string, number>();
  readonly listeners = new Map<string, CdpEventHandler[]>();
  onSnapshot: ((url: string, count: number) => void) | null = null;
  /** Runs after the last check in Node and before the script runs in the page. */
  beforeAction: ((args: Record<string, unknown>) => void) | null = null;
  recorderOrigin = new URL(LOGIN_URL).origin;
  /** A method or a uga: marker whose answer comes after this promise. */
  slow: { name: string; until: Promise<unknown> } | null = null;
  /** What the fill and click scripts returned. */
  readonly results: unknown[] = [];
  url: string;
  recorderInstalled = false;
  cookieReads = 0;
  tabClosed = false;
  closed = false;

  constructor(
    pages: Record<string, FakePage>,
    start: string,
    tokenWhen: (browser: FakeBrowser) => boolean,
    recorderEvents: RawRecordedEvent[] = [],
  ) {
    this.pages = pages;
    this.url = start;
    this.tokenWhen = tokenWhen;
    this.recorderEvents = recorderEvents;
  }

  snapshotsOn(url: string): number {
    return this.snapshots.get(url) ?? 0;
  }

  async call<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<T> {
    this.calls.push(method);
    if (this.slow !== null && `${method} ${String(params.expression)}`.includes(this.slow.name)) await this.slow.until;
    return this.respond(method, params) as T;
  }

  onEvent(method: string, handler: CdpEventHandler): void {
    this.listeners.set(method, [...(this.listeners.get(method) ?? []), handler]);
  }

  close(): void {
    this.closed = true;
  }

  private respond(method: string, params: Record<string, unknown>): unknown {
    switch (method) {
      case "Target.createTarget":
        return { targetId: "tab-1" };
      case "Target.attachToTarget":
        return { sessionId: "sid-1" };
      case "Target.getTargetInfo":
        return { targetInfo: { url: this.url } };
      case "Target.closeTarget":
        this.tabClosed = true;
        return { success: true };
      case "Page.navigate":
        this.url = String(params.url);
        return { frameId: "frame-1" };
      case "Page.addScriptToEvaluateOnNewDocument":
        return { identifier: "script-1" };
      case "Network.deleteCookies":
        this.cookies = this.cookies.filter((c) => c.name !== params.name);
        return {};
      case "Storage.getCookies":
        return { cookies: this.cookies.map((c) => ({ ...c })) };
      case "Storage.setCookies":
        return this.setCookies(params);
      case "Network.getCookies":
        return this.networkCookies();
      case "Runtime.evaluate":
        return this.evaluate(String(params.expression), params.awaitPromise === true);
      default:
        return {};
    }
  }

  private setCookies(params: Record<string, unknown>): unknown {
    const list: unknown[] = Array.isArray(params.cookies) ? params.cookies : [];
    for (const item of list) {
      if (typeof item !== "object" || item === null) continue;
      const param = item as Record<string, unknown>;
      this.setCookieParams.push(param);
      const cookie = this.cookies.find((c) => c.name === param.name);
      if (cookie) cookie.sameSite = "None";
    }
    return {};
  }

  private networkCookies(): unknown {
    this.cookieReads += 1;
    const hasToken = this.cookies.some((c) => c.name === TOKEN_COOKIE);
    if (!hasToken && this.tokenWhen(this)) {
      this.cookies.push({ name: TOKEN_COOKIE, value: "good-token", domain: "vpn.example.test", path: "/" });
    }
    return { cookies: this.cookies.map((c) => ({ name: c.name, value: c.value })) };
  }

  private evaluate(expression: string, awaitPromise: boolean): unknown {
    // Chromium looks up `then` on every result, also on a plain object, when it has to wait for a promise.
    const then = awaitPromise ? this.pages[this.url]?.then : undefined;
    if (then === "never") return new Promise(() => undefined);
    if (then !== undefined) return { result: { value: then } };
    if (expression.includes("uga:recorder")) {
      this.recorderInstalled = true;
      const context = { id: 1, origin: this.recorderOrigin };
      this.emit("Runtime.executionContextCreated", { context }, "sid-1");
      for (const event of this.recorderEvents) {
        queueMicrotask(() => {
          this.emit(
            "Runtime.bindingCalled",
            { name: "__ugaRecord", payload: JSON.stringify(event), executionContextId: 1 },
            "sid-1",
          );
        });
      }
      return { result: {} };
    }
    if (expression.includes("uga:snapshot")) {
      const count = this.snapshotsOn(this.url) + 1;
      this.snapshots.set(this.url, count);
      this.onSnapshot?.(this.url, count);
      const page = this.pages[this.url] ?? {};
      return {
        result: {
          value: {
            url: this.url,
            text: page.text ?? "",
            verificationCode: page.verificationCode ?? null,
            hasEmail: page.hasEmail === true,
            hasPassword: page.hasPassword === true,
            hasTrust: page.hasTrust === true,
          },
        },
      };
    }
    if (expression.includes("uga:fill") || expression.includes("uga:click")) {
      const kind = expression.includes("uga:fill") ? "fill" : "click";
      this.beforeAction?.(parseArgs(expression));
      return this.runInPage(kind, expression);
    }
    return { result: {} };
  }

  private runInPage(kind: FakeAction["kind"], expression: string): unknown {
    const { protocol, hostname } = new URL(this.url);
    const seen = { value: null as string | null, clicked: false };
    class HTMLInputElement {
      readonly textContent = "Sign in";
      get value(): string {
        return seen.value ?? "";
      }
      set value(value: string) {
        seen.value = value;
      }
      getClientRects(): number[] {
        return [1];
      }
      dispatchEvent(): void {}
      click(): void {
        seen.clicked = true;
      }
    }
    const element = new HTMLInputElement();
    const value: unknown = runInNewContext(expression, {
      location: { protocol, hostname },
      document: { querySelectorAll: () => [element] },
      getComputedStyle: () => ({ visibility: "visible" }),
      setTimeout: (done: () => void) => done(),
      Event: class {},
      HTMLInputElement,
      HTMLTextAreaElement: class {},
    });
    if (seen.value !== null || seen.clicked) this.actions.push({ kind, url: this.url, args: parseArgs(expression) });
    this.results.push(value);
    const next = this.pages[this.url]?.next;
    if (seen.clicked && next !== undefined) this.url = next;
    return { result: { value } };
  }

  private emit(method: string, params: Record<string, unknown>, sessionId: string): void {
    for (const handler of this.listeners.get(method) ?? []) {
      handler(params, sessionId);
    }
  }
}

// Loopback socket: answers every request with its method name and emits one event.
class LoopbackSocket implements CdpSocket {
  private messageHandler: ((data: string) => void) | null = null;
  private closeHandler: ((reason: string) => void) | null = null;

  send(data: string): void {
    const request = JSON.parse(data) as { id: number; method: string };
    queueMicrotask(() => {
      this.messageHandler?.(JSON.stringify({ id: request.id, result: { echoed: request.method } }));
      this.messageHandler?.(JSON.stringify({ method: "Page.loadEventFired", params: { ok: 1 }, sessionId: "s1" }));
    });
  }

  close(): void {
    this.closeHandler?.("closed by client");
  }

  onOpen(handler: () => void): void {
    handler();
  }

  onMessage(handler: (data: string) => void): void {
    this.messageHandler = handler;
  }

  onClose(handler: (reason: string) => void): void {
    this.closeHandler = handler;
  }
}

describe("sanitizeRecordedEvents", () => {
  it("replaces credentials with placeholders and drops every other fill value", () => {
    const events: RawRecordedEvent[] = [
      { url: "https://sso.example.test/login?RelayState=abc#top", action: "fill", selector: "#user", value: "TESTER@example.test" },
      { url: "https://sso.example.test/login", action: "fill", selector: "#user", value: "tester" },
      { url: PASSWORD_URL, action: "fill", selector: "#pw", value: "correct-horse-test" },
      { url: PASSWORD_URL, action: "fill", selector: "#pw", value: "correct-horse-tes" },
      { url: PASSWORD_URL, action: "fill", selector: "#search", value: "random search text" },
    ];
    const steps = sanitizeRecordedEvents(events, CREDS, HOSTS);
    assert.deepEqual(
      steps.map((step) => [step.urlMatch, step.selector, step.valueRef]),
      [
        ["https://sso.example.test/login", "#user", "$MYID"],
        [PASSWORD_URL, "#pw", "$PASSWORD"],
      ],
    );
  });

  it("strips query strings, collapses duplicate clicks, and never leaks the password", () => {
    const events: RawRecordedEvent[] = [
      { url: "https://sso.example.test/login?state=abc123", action: "fill", selector: "#user", value: CREDS.email },
      { url: PASSWORD_URL, action: "fill", selector: "#pw", value: CREDS.password },
      { url: PASSWORD_URL, action: "fill", selector: "#pw", value: CREDS.password },
      {
        url: PASSWORD_URL,
        action: "click",
        selector: "#signin",
        fallbacks: ['input[name="signin"]'],
        text: "Sign in tester@example.test",
      },
      { url: PASSWORD_URL, action: "click", selector: "#signin", fallbacks: ['input[name="signin"]'], text: "Sign in" },
      { url: PASSWORD_URL, action: "click", selector: "#signin", fallbacks: ['input[name="signin"]'], text: "Sign in" },
    ];
    const steps = sanitizeRecordedEvents(events, CREDS, HOSTS);
    assert.equal(steps.length, 4);
    assert.equal(steps[0]?.urlMatch, "https://sso.example.test/login");
    assert.equal(steps[1]?.valueRef, "$PASSWORD");
    assert.equal(steps[2]?.text, undefined, "click text holding a credential is removed");
    assert.equal(steps[3]?.text, "Sign in");
    const serialized = JSON.stringify(steps);
    assert.ok(!serialized.includes(CREDS.password));
    assert.ok(!serialized.includes(CREDS.email));
    assert.ok(!serialized.includes("state=abc123"));
  });
});

describe("playbook persistence", () => {
  const playbook: Playbook = {
    version: 1,
    updatedAt: "2026-12-17T00:00:00.000Z",
    steps: [{ urlMatch: LOGIN_URL, action: "fill", selector: "#username", valueRef: "$EMAIL" }],
  };

  it("saves, loads, summarizes, and resets the steps of one login", () =>
    withTempDir(async (dir) => {
      const mine = playbookFileOf(join(dir, "nested"), OWNER)!;
      const other = playbookFileOf(join(dir, "nested"), "other@github")!;
      assert.equal(await loadPlaybook(mine), null);
      await savePlaybook(mine, playbook);
      assert.deepEqual(await loadPlaybook(mine), playbook);
      assert.equal((await getPlaybookSummary(mine)).stepCount, 1);

      assert.equal(await loadPlaybook(other), null);
      assert.equal((await getPlaybookSummary(other)).exists, false);
      await resetPlaybook(other);
      assert.equal((await getPlaybookSummary(mine)).exists, true, "another login's reset changes nothing");

      await writeFile(mine.path, "{not json", "utf8");
      assert.equal(await loadPlaybook(mine), null);
      await resetPlaybook(mine);
      await resetPlaybook(mine);
      assert.equal((await getPlaybookSummary(mine)).exists, false);
    }));

  it("does not load a file that names another login or none", () =>
    withTempDir(async (dir) => {
      const mine = playbookFileOf(dir, OWNER)!;
      for (const owner of ["other@github", "", null, undefined]) {
        await writeFile(mine.path, JSON.stringify({ owner, ...playbook }));
        assert.equal(await loadPlaybook(mine), null, String(owner));
      }
    }));

  it("never puts a login in a file name, and has no file without a login", async () => {
    for (const owner of ["../../etc/passwd", "a/b@github", ".."]) {
      assert.match(playbookFileOf("/state/playbooks", owner)!.path, /^\/state\/playbooks\/[0-9a-f]{64}\.json$/);
    }
    assert.notEqual(playbookFileOf("/x", "A@github")!.path, playbookFileOf("/x", "a@github")!.path);
    assert.equal(playbookFileOf("/x", null), null);
    assert.equal(await loadPlaybook(null), null);
    assert.equal((await getPlaybookSummary(null)).exists, false);
    await resetPlaybook(null);
  });
});

describe("relaxCookies", () => {
  it("rewrites host-only and dot-domain cookies to SameSite=None and skips the rest", async () => {
    const browser = new FakeBrowser({}, LOGIN_URL, () => false);
    browser.cookies.push(
      { name: "host_only", value: "a", domain: "vpn.example.test", path: "/", sameSite: "Lax", httpOnly: true, session: true },
      { name: "dotted", value: "b", domain: ".vpn.example.test", path: "/app", sameSite: "Lax", session: false, expires: 2_000_000_000 },
      { name: "already", value: "c", domain: "vpn.example.test", path: "/", sameSite: "None" },
      { name: "other", value: "d", domain: "other.example.test", path: "/", sameSite: "Lax" },
    );
    const fixed = new Set<string>();
    await relaxCookies(browser, "vpn.example.test", fixed);
    assert.equal(browser.setCookieParams.length, 2);

    const hostOnly = browser.setCookieParams[0];
    assert.deepEqual(hostOnly, {
      name: "host_only",
      value: "a",
      path: "/",
      secure: true,
      httpOnly: true,
      sameSite: "None",
      url: "https://vpn.example.test/",
    });

    const dotted = browser.setCookieParams[1];
    assert.equal(dotted?.domain, ".vpn.example.test");
    assert.equal(dotted?.expires, 2_000_000_000);
    assert.equal(dotted?.url, undefined);

    await relaxCookies(browser, "vpn.example.test", fixed);
    assert.equal(browser.setCookieParams.length, 2, "a second pass adds nothing");
  });
});

describe("CdpClient", () => {
  it("matches responses by id, routes events by method and session, and rejects after close", async () => {
    const client = new CdpClient(new LoopbackSocket());
    const seen: string[] = [];
    client.onEvent("Page.loadEventFired", (params, sessionId) => {
      seen.push(`${String(params.ok)}@${String(sessionId)}`);
    });
    const reply = await client.call<{ echoed: string }>("Page.navigate", { url: LOGIN_URL }, "s1");
    assert.equal(reply.echoed, "Page.navigate");
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(seen, ["1@s1"]);

    client.close();
    await assert.rejects(client.call("Page.enable"), BrowserAuthError);
  });
});

describe("extractDuoCode", () => {
  it("reads codes of 3 to 6 digits from the element or the page text", () => {
    assert.equal(extractDuoCode("", "482"), "482");
    assert.equal(extractDuoCode("", " 482 913 "), "482913");
    assert.equal(extractDuoCode("Enter this code in Duo Mobile\n4821\nOther options", null), "4821");
    assert.equal(extractDuoCode("Verification code: 482913", null), "482913");
  });

  it("ignores phone hints, passcode options, and numbers of the wrong length", () => {
    assert.equal(extractDuoCode("We sent a code to (***-***-1234)", null), null);
    assert.equal(extractDuoCode("We sent a code to 555-1234", null), null);
    assert.equal(extractDuoCode("Text message passcode sent to 1234", null), null);
    assert.equal(extractDuoCode("Check for a Duo Push", null), null);
    assert.equal(extractDuoCode("Enter this code 12", "1234567"), null);
  });
});

describe("runSamlAuth", () => {
  it("replays the saved playbook, reads the Duo code, and returns the Tier 2 token", () =>
    withTempDir(async (dir) => {
      const playbook = playbookFileOf(dir, OWNER)!;
      await savePlaybook(playbook, {
        version: 1,
        updatedAt: "2026-12-17T00:00:00.000Z",
        steps: [
          { urlMatch: LOGIN_URL, action: "fill", selector: "#username", valueRef: "$EMAIL" },
          { urlMatch: LOGIN_URL, action: "click", selector: "#next", text: "Next" },
          { urlMatch: PASSWORD_URL, action: "fill", selector: "#password", valueRef: "$PASSWORD" },
          { urlMatch: PASSWORD_URL, action: "click", selector: "#signin", text: "Sign in" },
        ],
      });

      const browser = new FakeBrowser(
        {
          [LOGIN_URL]: { hasEmail: true, next: PASSWORD_URL },
          [PASSWORD_URL]: { hasPassword: true, next: DUO_URL },
          [DUO_URL]: {
            text: "Check for a Duo Push.\nEnter this code 482 in Duo Mobile to approve.",
            next: undefined,
          },
        },
        LOGIN_URL,
        (b) => b.snapshotsOn(DUO_URL) >= 2,
      );
      const updates: AuthProgressUpdate[] = [];

      const result = await runSamlAuth({
        startSession: async () => makeSession(),
        username: CREDS.username,
        password: CREDS.password,
        signInHosts: HOSTS,
        userDomain: "example.test",
        cdpUrl: "http://unused.example.test:9222",
        playbook,
        onUpdate: (update) => updates.push(update),
        tier2StallMs: 5_000,
        pollIntervalMs: 1,
        createCdp: async () => browser,
      });

      assert.equal(result.token, "good-token");
      assert.equal(result.usedTier, 2);
      assert.equal(result.recordedSteps, 0);
      assert.equal(result.session.loginUrl, LOGIN_URL);
      assert.ok(
        updates.some((update) => update.stage === "tier2_duo_wait" && update.duoCode === "482"),
        "Duo code 482 is reported",
      );
      assert.ok(!JSON.stringify(updates).includes(CREDS.password), "updates never carry the password");

      const filled = browser.actions.filter((a) => a.kind === "fill");
      assert.equal(filled[0]?.args.value, CREDS.email);
      assert.equal(filled[1]?.args.value, CREDS.password);
      assert.equal(browser.actions.filter((a) => a.kind === "click").length, 2);
      assert.equal(browser.tabClosed, true);
      assert.equal(browser.closed, true);
    }));

  it("falls back to Tier 3, records the user's steps, and saves a placeholder-only playbook", () =>
    withTempDir(async (dir) => {
      const playbook = playbookFileOf(join(dir, "data"), OWNER)!;
      const controller = new AbortController();
      const recorderEvents: RawRecordedEvent[] = [
        { url: `${LOGIN_URL}?state=abc123`, action: "fill", selector: "#username", fallbacks: ['input[name="username"]'], value: CREDS.email },
        { url: LOGIN_URL, action: "click", selector: "#next", text: "Next" },
        { url: `${PASSWORD_URL}#frag`, action: "fill", selector: "#password", value: "correct-horse-tes" },
        { url: PASSWORD_URL, action: "fill", selector: "#password", value: CREDS.password },
        { url: PASSWORD_URL, action: "fill", selector: "#password", value: CREDS.password },
        { url: PASSWORD_URL, action: "fill", selector: "#search", value: "random search text" },
        { url: PASSWORD_URL, action: "click", selector: "#signin", text: `Sign in as Tester ${CREDS.email}` },
        { url: PASSWORD_URL, action: "click", selector: "#signin", text: `Sign in as Tester ${CREDS.email}` },
      ];

      const browser = new FakeBrowser(
        { [LOGIN_URL]: { hasEmail: true } },
        LOGIN_URL,
        (b) => b.recorderInstalled && b.cookieReads >= 2,
        recorderEvents,
      );
      browser.onSnapshot = (_url, count) => {
        if (count === 2) controller.abort();
      };
      const updates: AuthProgressUpdate[] = [];

      const result = await runSamlAuth({
        startSession: async () => makeSession(),
        username: CREDS.username,
        password: CREDS.password,
        signInHosts: HOSTS,
        userDomain: "example.test",
        playbook,
        onUpdate: (update) => updates.push(update),
        fallbackSignal: controller.signal,
        tier2StallMs: 5_000,
        pollIntervalMs: 1,
        createCdp: async () => browser,
      });

      assert.equal(result.token, "good-token");
      assert.equal(result.usedTier, 3);
      assert.equal(result.recordedSteps, 4);
      assert.ok(
        updates.some((update) => update.tier === 3 && update.stage === "tier3_fallback" && update.recording === true),
        "the recorder announces itself",
      );

      const saved = await readFile(playbook.path, "utf8");
      assert.ok(saved.includes("$EMAIL"));
      assert.ok(saved.includes("$PASSWORD"));
      assert.ok(!saved.includes(CREDS.password), "no raw password on disk");
      assert.ok(!saved.includes(CREDS.email), "no raw email on disk");
      assert.ok(!saved.includes(CREDS.username), "no raw username on disk");
      assert.ok(!saved.includes("random search text"));
      assert.equal(browser.tabClosed, true);
    }));

  it("aborts a Tier 2 attempt when cancelSignal fires and still closes the tab", () =>
    withTempDir(async (dir) => {
      const controller = new AbortController();
      const browser = new FakeBrowser({ [LOGIN_URL]: {} }, LOGIN_URL, () => false);
      browser.onSnapshot = (_url, count) => {
        if (count === 2) controller.abort();
      };
      await assert.rejects(
        runSamlAuth({
          startSession: async () => makeSession(),
          username: CREDS.username,
          password: CREDS.password,
        signInHosts: HOSTS,
          playbook: playbookFileOf(dir, OWNER),
          onUpdate: () => undefined,
          cancelSignal: controller.signal,
          tier2StallMs: 60_000,
          pollIntervalMs: 1,
          createCdp: async () => browser,
        }),
        BrowserAuthError,
      );
      assert.equal(browser.tabClosed, true);
      assert.equal(browser.closed, true);
    }));
});

describe("runSamlAuth without a Tailscale login", () => {
  it("signs in through the remote browser without recording", () =>
    withTempDir(async (dir) => {
      const event: RawRecordedEvent = { url: LOGIN_URL, action: "click", selector: "#next" };
      const browser = new FakeBrowser({ [LOGIN_URL]: {} }, LOGIN_URL, (b) => b.cookieReads >= 3, [event]);
      const updates: AuthProgressUpdate[] = [];
      const result = await runSamlAuth({
        startSession: async () => makeSession(),
        username: CREDS.username,
        password: CREDS.password,
        signInHosts: HOSTS,
        playbook: playbookFileOf(dir, null),
        onUpdate: (update) => updates.push(update),
        fallbackSignal: AbortSignal.abort(),
        pollIntervalMs: 1,
        createCdp: async () => browser,
      });
      assert.deepEqual([result.token, result.usedTier, result.recordedSteps], ["good-token", 3, 0]);
      assert.equal(browser.recorderInstalled, false);
      assert.equal(updates.some((update) => update.recording === true), false);
      assert.deepEqual(await readdir(dir), []);
    }));
});

describe("runSamlAuth without a person watching", () => {
  const PAGES: Record<string, FakePage> = {
    [LOGIN_URL]: { hasEmail: true, next: PASSWORD_URL },
    [PASSWORD_URL]: { hasPassword: true, next: DUO_URL },
    [DUO_URL]: { text: "Enter this code 0482 in Duo Mobile" },
  };

  async function run(
    browser: FakeBrowser,
    options: Partial<Parameters<typeof runSamlAuth>[0]> = {},
  ): Promise<{ error: unknown; sessions: number; passwords: number; rejected: number; stages: string[] }> {
    return withTempDir(async (dir) => {
      const seen = { sessions: 0, rejected: 0, stages: [] as string[] };
      const error = await runSamlAuth({
        startSession: async () => {
          seen.sessions += 1;
          return makeSession();
        },
        username: CREDS.username,
        password: CREDS.password,
        signInHosts: HOSTS,
        playbook: playbookFileOf(dir, OWNER),
        automatic: true,
        onPasswordRejected: () => (seen.rejected += 1),
        onUpdate: (update) => seen.stages.push(update.stage),
        tier2StallMs: 40,
        duoWaitMs: 20,
        tier3WaitMs: 40,
        pollIntervalMs: 1,
        createCdp: async () => browser,
        ...options,
      }).then(() => null, (err: unknown) => err);
      const passwords = browser.actions.filter((action) => action.args.value === CREDS.password).length;
      return { ...seen, error, passwords };
    });
  }

  it("fails instead of waiting in the remote browser when nobody answers Duo", async () => {
    const browser = new FakeBrowser(PAGES, LOGIN_URL, () => false);
    const result = await run(browser);
    assert.ok(result.error instanceof BrowserAuthError && !(result.error instanceof PasswordRejectedError));
    assert.match(result.error.message, /Duo/);
    assert.equal(result.rejected, 0);
    assert.equal(result.stages.includes("tier3_fallback"), false);
    assert.equal(browser.tabClosed, true);

    const manual = await run(new FakeBrowser(PAGES, LOGIN_URL, () => false), { automatic: false });
    assert.ok(manual.stages.includes("tier3_fallback"), "a person still gets the remote browser");
  });

  it("still opens the remote browser when a person asks for it", async () => {
    const result = await run(new FakeBrowser(PAGES, LOGIN_URL, () => false), { fallbackSignal: AbortSignal.abort() });
    assert.ok(result.stages.includes("tier3_fallback"));
  });

  it("reports a rejected password when the form shows a new error or comes back", async () => {
    const stays = new FakeBrowser({ ...PAGES, [PASSWORD_URL]: { hasPassword: true } }, LOGIN_URL, () => false);
    stays.onSnapshot = (url, count) => {
      if (url === PASSWORD_URL && count === 3) stays.pages[PASSWORD_URL]!.text = "Incorrect username or password.";
    };
    const reloads = new FakeBrowser({ ...PAGES, [PASSWORD_URL]: { hasPassword: true } }, LOGIN_URL, () => false);
    reloads.onSnapshot = (url, count) => {
      if (url === PASSWORD_URL) reloads.pages[PASSWORD_URL]!.hasPassword = count !== 3;
    };
    for (const browser of [stays, reloads]) {
      const result = await run(browser);
      assert.ok(result.error instanceof PasswordRejectedError);
      assert.equal(result.rejected, 1);
      assert.equal(result.passwords, 1);
    }
  });

  it("does not call an unclear failure a rejected password", async () => {
    const form = { hasPassword: true };
    const quiet = new FakeBrowser({ ...PAGES, [PASSWORD_URL]: form }, LOGIN_URL, () => false);
    const wordy = new FakeBrowser(
      { ...PAGES, [PASSWORD_URL]: { ...form, text: "Never share an invalid link" } },
      LOGIN_URL,
      () => false,
    );
    const afterDuo = new FakeBrowser({ ...PAGES }, LOGIN_URL, () => false);
    afterDuo.onSnapshot = (url, count) => {
      if (url === DUO_URL && count === 3) afterDuo.url = PASSWORD_URL;
    };
    for (const browser of [quiet, wordy, afterDuo]) {
      const result = await run(browser);
      assert.ok(result.error instanceof BrowserAuthError && !(result.error instanceof PasswordRejectedError));
      assert.equal(result.rejected, 0);
      assert.equal(result.passwords, 1, "the password is sent once");
    }
  });

  it("does not start over after a validation failure", async () => {
    const failure = { "https://vpn.example.test/": { text: "Validation failed" } };
    const page = { ...PAGES, [PASSWORD_URL]: { hasPassword: true, next: "https://vpn.example.test/" }, ...failure };
    const automatic = await run(new FakeBrowser(page, LOGIN_URL, () => false));
    assert.equal(automatic.sessions, 1);
    const manual = await run(new FakeBrowser(page, LOGIN_URL, () => false), { automatic: false });
    assert.equal(manual.sessions, 3);
  });
});

describe("sign-in sites", () => {
  const LOOKALIKES = [
    "https://example.test.evil.test/password",
    "https://notexample.test/password",
    "https://sso.exampie.test/password",
    "https://example.test@evil.test/password",
    "https://evil.test/?example.test",
    "http://sso.example.test/password",
  ];

  it("accepts https pages on a listed host or its real subdomains", () => {
    for (const url of ["https://example.test/", "https://a.b.example.test:8443/x", "https://SSO.Example.TEST/"]) {
      assert.equal(isSignInPage(url, HOSTS), true, url);
    }
    for (const url of [...LOOKALIKES, "https://uga.edu.example.com/", "about:blank", "", "not a url"]) {
      assert.equal(isSignInPage(url, [...HOSTS, "uga.edu"]), false, url);
    }
  });

  it("reads the list and refuses an entry that is not a host name", () => {
    assert.deepEqual(parseSignInHosts(""), ["uga.edu", "duosecurity.com"]);
    assert.deepEqual(parseSignInHosts(" SSO.uga.edu, api-1.duosecurity.com "), ["sso.uga.edu", "api-1.duosecurity.com"]);
    for (const text of ["edu", "*.uga.edu", ".uga.edu", "https://uga.edu", "uga.edu:443", "127.0.0.1", "uga.edu,b_d"]) {
      assert.throws(() => parseSignInHosts(text), /SIGN_IN_HOSTS/, text);
    }
  });

  async function run(
    browser: FakeBrowser,
    options: Partial<Parameters<typeof runSamlAuth>[0]> = {},
  ): Promise<{ error: unknown; tier3: boolean }> {
    let tier3 = false;
    const error = await runSamlAuth({
      startSession: async () => makeSession(),
      username: CREDS.username,
      password: CREDS.password,
      userDomain: "example.test",
      signInHosts: HOSTS,
      playbook: null,
      automatic: true,
      onUpdate: (update) => (tier3 ||= update.tier === 3),
      tier2StallMs: 40,
      tier3WaitMs: 20,
      pollIntervalMs: 1,
      createCdp: async () => browser,
      ...options,
    }).then(() => null, (err: unknown) => err);
    return { error, tier3 };
  }

  const sentTo = (browser: FakeBrowser) =>
    browser.actions
      .filter((action) => [CREDS.password, CREDS.email].includes(String(action.args.value)))
      .map((action) => action.url);

  it("stops an automatic attempt and opens the remote browser for a person when another site asks", async (t) => {
    const warn = t.mock.method(console, "warn", () => undefined);
    for (const url of LOOKALIKES) {
      for (const field of [{ hasPassword: true }, { hasEmail: true }]) {
        const pages = { [LOGIN_URL]: { hasEmail: true, next: url }, [url]: field };
        const automatic = new FakeBrowser(pages, LOGIN_URL, () => false);
        const result = await run(automatic);
        assert.ok(result.error instanceof BrowserAuthError);
        assert.match(result.error.message, /not a known sign-in site/);
        assert.ok(result.error.message.includes(new URL(url).origin), "the error names the site");
        assert.deepEqual([result.tier3, sentTo(automatic)], [false, [LOGIN_URL]]);

        const manual = new FakeBrowser(pages, LOGIN_URL, () => false);
        assert.equal((await run(manual, { automatic: false })).tier3, true);
        assert.deepEqual(sentTo(manual), [LOGIN_URL]);
      }
    }
    assert.equal(warn.mock.callCount(), LOOKALIKES.length * 2);
  });

  it("does not click a trust button on another site", async () => {
    const url = "https://evil.test/trust";
    const browser = new FakeBrowser({ [LOGIN_URL]: { hasEmail: true, next: url }, [url]: { hasTrust: true } }, LOGIN_URL, () => false);
    await run(browser);
    assert.deepEqual(browser.actions.map((action) => action.url), [LOGIN_URL]);
  });

  it("sends nothing when the page moves between the check and the fill", async () => {
    for (const secret of [CREDS.email, CREDS.password]) {
      for (const url of LOOKALIKES) {
        const browser = new FakeBrowser(
          { [LOGIN_URL]: { hasEmail: true, next: PASSWORD_URL }, [PASSWORD_URL]: { hasPassword: true } },
          LOGIN_URL,
          () => false,
        );
        browser.beforeAction = (args) => {
          if (args.value === secret) browser.url = url;
        };
        await run(browser);
        assert.deepEqual(sentTo(browser), secret === CREDS.email ? [] : [LOGIN_URL], url);
      }
    }
  });

  it("does not record or replay steps on another site", () =>
    withTempDir(async (dir) => {
      const evil = "https://evil.test/password";
      const events: RawRecordedEvent[] = [
        { url: LOGIN_URL, action: "click", selector: "#next" },
        ...[evil, ...LOOKALIKES].flatMap((url): RawRecordedEvent[] => [
          { url, action: "click", selector: "#go" },
          { url, action: "fill", selector: "#pw", value: CREDS.password },
        ]),
      ];
      assert.deepEqual(sanitizeRecordedEvents(events, CREDS, HOSTS).map((step) => step.urlMatch), [LOGIN_URL]);

      // A recorded click leads to a site that has a recorded password step but no visible field.
      const playbook = playbookFileOf(dir, OWNER)!;
      await savePlaybook(playbook, {
        version: 1,
        updatedAt: "2026-12-25T00:00:00.000Z",
        steps: [
          { urlMatch: LOGIN_URL, action: "click", selector: "#next" },
          { urlMatch: evil, action: "fill", selector: "#pw", valueRef: "$PASSWORD" },
          { urlMatch: evil, action: "click", selector: "#go" },
        ],
      });
      const browser = new FakeBrowser({ [LOGIN_URL]: { next: evil }, [evil]: {} }, LOGIN_URL, () => false);
      const attempted: unknown[] = [];
      browser.beforeAction = (args) => attempted.push(args.selectors);
      await run(browser, { playbook });
      assert.deepEqual(browser.actions.map((action) => action.url), [LOGIN_URL]);
      assert.deepEqual(attempted, [["#next"]], "the password never reaches the other page");
    }));

  it("ignores a recorded step when a page names a site that is not its own", () =>
    withTempDir(async (dir) => {
      const playbook = playbookFileOf(dir, OWNER)!;
      const event: RawRecordedEvent = { url: LOGIN_URL, action: "click", selector: "#next" };
      for (const [origin, saved] of [["https://evil.test", 0], [new URL(LOGIN_URL).origin, 1]] as const) {
        const browser = new FakeBrowser({}, LOGIN_URL, (b) => b.recorderInstalled && b.cookieReads >= 3, [event]);
        browser.recorderOrigin = origin;
        await run(browser, { playbook, automatic: false, fallbackSignal: AbortSignal.abort() });
        assert.equal((await getPlaybookSummary(playbook)).stepCount, saved, origin);
      }
    }));
});

describe("a browser that does not answer", { timeout: 10_000 }, () => {
  const PAGES: Record<string, FakePage> = {
    [LOGIN_URL]: { hasEmail: true, next: PASSWORD_URL },
    [PASSWORD_URL]: { hasPassword: true },
  };
  const never = new Promise<never>(() => undefined);

  function run(options: Partial<Parameters<typeof runSamlAuth>[0]>): Promise<Error> {
    return runSamlAuth({
      startSession: async () => makeSession(),
      username: CREDS.username,
      password: CREDS.password,
      userDomain: "example.test",
      signInHosts: HOSTS,
      playbook: null,
      automatic: true,
      onUpdate: () => undefined,
      tier2StallMs: 60,
      pollIntervalMs: 1,
      ...options,
    }).then(() => assert.fail("it signed in"), (err: unknown) => err as Error);
  }

  it("ends the attempt after the time limit of a call", async () => {
    const socket = { send: () => undefined, close: () => undefined, onOpen: () => undefined, onMessage: () => undefined, onClose: () => undefined };
    const error = await run({ createCdp: async () => new CdpClient(socket, 20) });
    assert.ok(error instanceof BrowserAuthError);
    assert.equal(error.message, "The browser did not answer Target.createTarget in time.");
  });

  it("ends the attempt at once when it is cancelled, whatever it waits for", async () => {
    for (const name of ["Target.attachToTarget", "Page.navigate", "Storage.getCookies", "uga:snapshot", "uga:fill"]) {
      const cancel = new AbortController();
      const browser = new FakeBrowser(PAGES, LOGIN_URL, () => false);
      browser.slow = { name, until: never };
      setTimeout(() => cancel.abort(), 30);
      const started = performance.now();
      const error = await run({ createCdp: async () => browser, cancelSignal: cancel.signal });
      assert.equal(error.message, "The sign-in was cancelled.", name);
      assert.ok(performance.now() - started < 1_000, name);
      assert.deepEqual([browser.tabClosed, browser.closed], [true, true], name);
    }
    for (const options of [{ startSession: () => never }, { createCdp: () => never }]) {
      const error = await run({ createCdp: () => never, ...options, cancelSignal: AbortSignal.timeout(30) });
      assert.equal(error.message, "The sign-in was cancelled.");
    }
  });

  it("closes a tab or a connection that arrives after the cancellation", async () => {
    const later = (): Promise<unknown> => new Promise((resolve) => setTimeout(resolve, 60));
    const tab = new FakeBrowser(PAGES, LOGIN_URL, () => false);
    tab.slow = { name: "Target.createTarget", until: later() };
    await run({ createCdp: async () => tab, cancelSignal: AbortSignal.timeout(20) });
    assert.deepEqual([tab.tabClosed, tab.closed], [true, true]);

    const stuck = new FakeBrowser(PAGES, LOGIN_URL, () => false);
    stuck.slow = { name: "Target.createTarget", until: never };
    await run({ createCdp: async () => stuck, cancelSignal: AbortSignal.timeout(20) });
    assert.deepEqual([stuck.tabClosed, stuck.closed], [false, true], "a tab that never opens holds nothing up");

    const connection = new FakeBrowser(PAGES, LOGIN_URL, () => false);
    await run({ createCdp: () => later().then(() => connection), cancelSignal: AbortSignal.timeout(20) });
    await later();
    assert.equal(connection.closed, true);
  });

  it("is not needed to notice a stalled page when the clock goes back", async (t) => {
    let time = Date.now();
    t.mock.method(Date, "now", () => (time -= 1_000));
    const error = await run({ createCdp: async () => new FakeBrowser({}, LOGIN_URL, () => false) });
    assert.equal(error.message, "The sign-in page stopped responding.");
  });

  it("cannot be simulated by a page that sets Object.prototype.then", async () => {
    const evil = "https://evil.test/";
    const faked = { url: PASSWORD_URL, hasPassword: true, hasEmail: true, ok: true };
    for (const then of ["never", faked] as const) {
      const other = new FakeBrowser({ [LOGIN_URL]: { hasEmail: true, next: evil }, [evil]: { hasPassword: true, then } }, LOGIN_URL, () => false);
      assert.match((await run({ createCdp: async () => other })).message, /evil\.test asks for a sign-in/);
      assert.deepEqual(other.actions.map((action) => action.url), [LOGIN_URL]);

      const moved = new FakeBrowser({ ...PAGES, [evil]: { then } }, LOGIN_URL, () => false);
      moved.beforeAction = (args) => {
        if (args.value === CREDS.password) moved.url = evil;
      };
      assert.equal((await run({ createCdp: async () => moved })).message, "The sign-in page stopped responding.");
      assert.deepEqual(moved.actions.map((action) => action.url), [LOGIN_URL]);
      assert.deepEqual(moved.results, [true, false], "the scripts return primitives");
    }
  });
});
