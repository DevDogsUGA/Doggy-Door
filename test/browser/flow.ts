// Runs the whole sign-in in Chromium: the portal page, the service worker, both
// processes and the Serve routes are real. UGA, Duo, the push service and the VPN
// tunnel are local stand-ins. Run it with CHROME_PATH set: npm run test:browser

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { loginPassword, SamlLogin } from "../../src/anyconnect.ts";
import { runSamlAuth } from "../../src/browser-auth.ts";
import { connectToSignIn } from "../../src/signin-protocol.ts";
import { loadConfig, Watchdog, type TunnelHandle } from "../../src/watchdog.ts";
import { startWebServer } from "../../src/web.ts";
import { startChromium, Tab, type Chromium } from "../helpers/chromium.ts";
import { identifyServe, routeServe, type ServeHandlers } from "../helpers/serve.ts";
import { HOST, OWNER, PASSWORD, PHONE, USERNAME, waitFor, World, type FakeDevice, type SentPush } from "../helpers/signin.ts";
import { FakeUga, LOOKALIKE_HOST, SIGN_IN_HOST } from "../helpers/uga.ts";

const NAME = "uga-gw.example.ts.net";
const COOKIE = "__Secure-doggy-door";
const MINUTE = 60_000;

interface Seen {
  port: "8080" | "8082" | "3000";
  path: string;
  cookie: string;
  body: string;
  status: number;
}

class FakeTunnel implements TunnelHandle {
  up = true;
  expiry: number | null;
  constructor(expiry: number) {
    this.expiry = expiry;
  }
  alive(): boolean {
    return this.up;
  }
  async waitConnected(): Promise<boolean> {
    return true;
  }
  async stop(): Promise<void> {
    this.up = false;
  }
}

/** Everything between the phone's browser and the simulated UGA. */
class Gateway {
  offset = 0;
  readonly seen: Seen[] = [];
  readonly tunnels: FakeTunnel[] = [];
  /** Every step that the browser automation reported. */
  readonly stages: string[] = [];
  readonly uga = new FakeUga(PASSWORD);
  /** Paths whose next request does not reach its process. Chromium repeats a request after a lost connection. */
  readonly broken = new Set<string>();
  world!: World;
  watchdog!: Watchdog;
  remote!: Chromium;
  phone!: Chromium;
  device!: FakeDevice;
  /** The Tailscale login of the phone, as Serve knows it. */
  login: string | null = OWNER;
  origin = "";
  desktopOrigin = "";
  #dir = "";
  readonly #closers: Array<() => Promise<unknown>> = [];

  now = (): number => Date.now() + this.offset;

  async start(): Promise<void> {
    this.#dir = await mkdtemp(join(tmpdir(), "doggy-flow-"));
    this.#closers.push(() => rm(this.#dir, { recursive: true, force: true }));
    this.remote = await startChromium(SIGN_IN_HOST, LOOKALIKE_HOST);
    this.#closers.push(() => this.remote.close());
    this.phone = await startChromium(NAME);
    this.#closers.push(() => this.phone.close());

    const key = join(this.#dir, "key.pem");
    const cert = join(this.#dir, "cert.pem");
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", `/CN=${NAME}`,
      "-addext", `subjectAltName=DNS:${NAME}`, "-keyout", key, "-out", cert,
    ], { stdio: "ignore" });
    const tls = { key: await readFile(key), cert: await readFile(cert) };
    await this.uga.start(tls);
    this.#closers.push(() => this.uga.stop());
    const serve = JSON.parse(await readFile(new URL("../../tailscale/serve.json", import.meta.url), "utf8")) as {
      Web: Record<string, { Handlers: ServeHandlers }>;
    };
    const desktop = http.createServer((_req, res) => res.writeHead(200, { "Content-Type": "text/html" }).end("Desktop"));
    const desktopPort = await this.#listen(desktop);
    let webPort = 0;
    const ports = (): Record<Seen["port"], number> => ({ 8080: webPort, 8082: this.world.process.port, 3000: desktopPort });
    const front = (port: string): https.Server =>
      https.createServer(tls, (req, res) => {
        this.#proxy(serve.Web[`\${TS_CERT_DOMAIN}:${port}`]!.Handlers, ports(), req, res).catch(() => res.destroy());
      });
    this.origin = `https://${NAME}:${await this.#listen(front("443"))}`;
    this.desktopOrigin = `https://${NAME}:${await this.#listen(front("8443"))}`;

    this.world = await World.start(this.env, {
      now: this.now,
      elapsed: this.now,
      loginPassword,
      startSamlSession: (options) => SamlLogin.start(options),
      runSamlAuth: (options) =>
        runSamlAuth({
          ...options,
          pollIntervalMs: 100,
          duoWaitMs: 2_000,
          onUpdate: (update) => {
            this.stages.push(update.stage);
            options.onUpdate(update);
          },
        }),
    });
    this.#closers.push(() => this.world.stop());
    this.device = this.world.device(PHONE, "phone");
    this.watchdog = new Watchdog(loadConfig({ BROWSER_URL: `${this.desktopOrigin}/` }), {
      ask: connectToSignIn(join(this.world.dir, "signin.sock")),
      createTunnel: () => {
        const tunnel = new FakeTunnel(Math.floor(this.now() / 1000) + 8 * 3600);
        this.tunnels.push(tunnel);
        return tunnel;
      },
      setCaptivePortal: async (active) => active,
      sendKeepalive: async () => undefined,
      now: this.now,
      log: (message) => this.world.logs.push(message),
    });
    await this.watchdog.init();
    this.#closers.push(() => this.watchdog.stop());
    const web = await startWebServer({ controller: this.watchdog, host: "127.0.0.1", port: 0 });
    webPort = web.port;
    this.#closers.push(() => web.close());
  }

  get env(): NodeJS.ProcessEnv {
    const { origin, uga, remote } = this;
    return { LOGIN_PAGE_URL: `${origin}/`, VPN_SERVER: uga.url, CDP_URL: remote.cdpUrl, SIGN_IN_HOSTS: "uga.test" };
  }

  async stop(): Promise<void> {
    for (const close of this.#closers.reverse()) await close();
  }

  /** The tunnel ends and its session expires. */
  async disconnect(): Promise<void> {
    this.offset += 9 * 60 * MINUTE;
    for (const tunnel of this.tunnels) tunnel.up = false;
    await this.watchdog.tick();
    assert.equal((await this.watchdog.getStatus()).connected, false);
  }

  /** The phone opens a blocked site. Returns the push that follows. */
  async block(): Promise<SentPush> {
    const index = this.world.pushes.length;
    await this.watchdog.reportIntercept({ peerIp: PHONE, host: HOST });
    return this.world.push(index);
  }

  requests(path: string): Seen[] {
    return this.seen.filter((request) => request.path === path);
  }

  async idle(): Promise<void> {
    await waitFor(async () => !(await this.watchdog.getStatus()).attempt.active, "the attempt to end", 15_000);
  }

  async #listen(server: http.Server | https.Server): Promise<number> {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    this.#closers.push(async () => {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    });
    return (server.address() as AddressInfo).port;
  }

  async #proxy(
    handlers: ServeHandlers,
    ports: Record<Seen["port"], number>,
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const path = req.url ?? "/";
    const chunks: Buffer[] = [];
    for await (const chunk of req as AsyncIterable<Buffer>) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    if (this.broken.delete(path)) {
      res.writeHead(502).end();
      return;
    }
    const route = routeServe(handlers, path);
    if (route?.handler.Proxy === undefined) {
      res.writeHead(route === null ? 404 : 200).end(route?.handler.Text ?? "");
      return;
    }
    const target = new URL(route.target);
    const port = target.port as Seen["port"];
    const seen: Seen = { port, path, cookie: req.headers.cookie ?? "", body: body.toString("utf8"), status: 0 };
    this.seen.push(seen);
    const upstream = http.request({
      host: "127.0.0.1",
      port: ports[port],
      path: route.target.slice(target.origin.length),
      method: req.method,
      headers: { ...identifyServe(req.headers, this.login), "x-forwarded-for": PHONE },
    });
    upstream.on("error", () => res.destroy());
    upstream.on("response", (reply) => {
      seen.status = reply.statusCode ?? 0;
      res.writeHead(seen.status, reply.headers);
      reply.pipe(res);
    });
    upstream.end(body);
  }
}

// Chromium cannot reach a push service here, so the page gets a fixed subscription.
function pushStub(device: FakeDevice): string {
  const { p256dh, auth } = device.subscriber;
  return `(() => {
    if (!window.PushManager) return;
    const endpoint = ${JSON.stringify(device.endpoint)};
    const sub = () => ({
      endpoint,
      toJSON: () => ({ endpoint, keys: ${JSON.stringify({ p256dh, auth })} }),
      unsubscribe: async () => { localStorage.removeItem("sub"); return true; },
    });
    PushManager.prototype.getSubscription = async () => localStorage.getItem("sub") ? sub() : null;
    PushManager.prototype.subscribe = async () => { localStorage.setItem("sub", "1"); return sub(); };
    window.confirm = () => true;
  })()`;
}

describe("the whole sign-in in Chromium", { timeout: 180_000 }, () => {
  const gateway = new Gateway();
  /** A tab that is not the portal. It reads alerts while the portal is closed. */
  let observer: Tab;
  let page: Tab;
  let registrationId = "";
  let delivered = 0;
  /** Titles of the alerts that Chromium displayed. */
  const displayed: string[] = [];
  let checked = 0;
  let running = true;
  /** Set to hold pushes back, like a phone without a connection. */
  let holdPushes = false;

  const openPortal = async (hash = ""): Promise<void> => {
    page = await Tab.open(gateway.phone.cdp, pushStub(gateway.device));
    await page.goto(`${gateway.origin}/`, hash);
  };
  const visibleText = (): Promise<string> => page.run<string>("document.querySelector('main').innerText");
  const title = (text: string): Promise<unknown> =>
    waitFor(async () => (await page.run<string>("document.getElementById('banner-title').textContent.replaceAll('\\u2060', '')")) === text, `"${text}"`, 15_000);
  const shows = (text: string): Promise<unknown> =>
    waitFor(async () => (await visibleText()).includes(text), `the page to say "${text}"`, 15_000);
  const click = (id: string): Promise<unknown> =>
    waitFor(
      () => page.run<boolean>(`(() => { const el = document.getElementById(${JSON.stringify(id)});
        if (!el.getClientRects().length || el.disabled) return false; el.click(); return true; })()`),
      `#${id} to be ready`,
      15_000,
    );
  const alerts = (): Promise<Array<{ title: string; body: string; data: { token: string } }>> =>
    observer.run(`navigator.serviceWorker.getRegistration("/").then((r) => r.getNotifications())
      .then((list) => list.map(({ title, body, data }) => ({ title, body, data })))`);
  /** Waits for a new alert, which must be the only one left. */
  const alert = async (text: string): Promise<{ title: string; body: string; data: { token: string } }> => {
    await waitFor(() => displayed.includes(text, checked), `the alert "${text}"`, 15_000);
    checked = displayed.indexOf(text, checked) + 1;
    // Read the list only now. Reading it while Chromium displays an alert can remove that alert.
    await new Promise((resolve) => setTimeout(resolve, 100));
    const list = await alerts();
    assert.deepEqual(list.map((item) => item.title), [text]);
    return list[0]!;
  };
  const post = (path: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }> =>
    page.run(`fetch(${JSON.stringify(path)}, { method: "POST", headers: { "Content-Type": "application/json" },
      body: ${JSON.stringify(JSON.stringify(body))} }).then(async (r) => ({ status: r.status, body: await r.json() }))`);
  const deviceCookies = async (): Promise<Array<Record<string, unknown>>> => {
    const reply = await page.call<{ cookies: Array<Record<string, unknown>> }>("Network.getCookies", {
      urls: [`${gateway.origin}/reauth/device`],
    });
    return reply.cookies.filter((cookie) => cookie.name === COOKIE);
  };
  const signInByHand = async (password: string, save: boolean): Promise<void> => {
    await page.run(`(() => {
      username.value = ${JSON.stringify(USERNAME)};
      password.value = ${JSON.stringify(password)};
      saveCredentials.checked = ${save};
      duoMode.value = "verified_push";
    })()`);
    await click("submit");
    await title("Enter in Duo Mobile");
  };
  /** The first alert starts a sign-in without a tap, and the second one shows the code. */
  const automatic = async (): Promise<void> => {
    const start = await gateway.block();
    assert.equal(start.payload.step, "start");
    await alert("Duo code: 0482");
  };

  before(async () => {
    await gateway.start();
    await gateway.phone.cdp.call("Browser.grantPermissions", { origin: gateway.origin, permissions: ["notifications"] });
    observer = await Tab.open(gateway.phone.cdp);
    gateway.phone.cdp.onEvent("ServiceWorker.workerRegistrationUpdated", (params) => {
      const list = params.registrations as Array<{ registrationId: string; scopeURL: string }>;
      for (const item of list) if (item.scopeURL.startsWith(gateway.origin)) registrationId = item.registrationId;
    });
    await observer.goto(`${gateway.origin}/icon.svg`);
    await observer.call("ServiceWorker.enable");
    gateway.phone.cdp.onEvent("BackgroundService.backgroundServiceEventReceived", (params) => {
      const event = params.backgroundServiceEvent as { eventName: string; eventMetadata: Array<{ key: string; value: string }> };
      const text = event.eventMetadata.find((item) => item.key === "Title")?.value;
      if (event.eventName === "Notification displayed" && text !== undefined) displayed.push(text);
    });
    await observer.call("BackgroundService.setRecording", { shouldRecord: true, service: "notifications" });
    await observer.call("BackgroundService.startObserving", { service: "notifications" });
    void (async () => {
      while (running) {
        const push = holdPushes ? undefined : gateway.world.pushes[delivered];
        if (push !== undefined && registrationId !== "") {
          delivered += 1;
          await observer.call("ServiceWorker.deliverPushMessage", {
            origin: gateway.origin,
            registrationId,
            data: JSON.stringify(push.payload),
          });
        }
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    })().catch((err: unknown) => {
      if (running) throw err;
    });
  });

  after(async () => {
    running = false;
    await gateway.stop();
  });

  it("turns on alerts and saves the password on the device after a sign-in by hand", async () => {
    await openPortal();
    await title("Disconnected");
    await page.run("more.open = true");
    await click("alerts-toggle");
    await shows("Alerts are on for this device.");
    await signInByHand(PASSWORD, true);
    assert.equal(await page.run("document.getElementById('duo-code').textContent"), "0482");
    gateway.uga.approves = true;
    await title("Connected");
    await page.run("more.open = true");
    await shows("Alerts are on. Opening a blocked site starts a sign-in.");

    const [cookie, ...others] = await deviceCookies();
    assert.equal(others.length, 0);
    assert.deepEqual(
      [cookie?.httpOnly, cookie?.secure, cookie?.sameSite, cookie?.path, cookie?.domain],
      [true, true, "Strict", "/reauth", NAME],
    );
    assert.equal(await page.run("document.cookie"), "");
    await page.close();
  });

  it("signs in after a blocked site without a tap, and shows the code in the second alert", async () => {
    await gateway.disconnect();
    gateway.uga.approves = false;
    const start = await gateway.block();
    assert.equal(start.payload.step, "start");
    const code = await alert("Duo code: 0482");
    assert.match(code.body, /^Enter it in Duo Mobile only if you opened elc\.uga\.edu at /);
    assert.equal(gateway.world.pushes.some((push) => JSON.stringify(push.payload).includes("0482")), false);
    gateway.uga.approves = true;
    await waitFor(async () => (await gateway.watchdog.getStatus()).connected, "the tunnel", 10_000);
    await openPortal();
    await title("Connected");
    const reused = await post("/reauth/start", { token: start.payload.token });
    assert.equal(reused.status, 410);
  });

  it("asks for a tap when the background request fails, and the tap starts the sign-in", async () => {
    await page.close();
    await gateway.disconnect();
    gateway.uga.approves = true;
    gateway.broken.add("/reauth/start");
    await gateway.block();
    const { data } = await alert("Doggy Door: sign-in needed");
    await openPortal(`#start=${data.token}`);
    await title("Connected");
    assert.equal(await page.run("location.hash"), "", "the token leaves the address bar");
  });

  it("refuses a sign-in without the cookie", async () => {
    await gateway.disconnect();
    const [cookie] = await deviceCookies();
    await page.call("Network.deleteCookies", { name: COOKIE, domain: NAME, path: "/reauth" });
    const before = gateway.uga.passwords.length;
    await gateway.block();
    await alert("Doggy Door: sign-in needed");
    assert.equal(gateway.requests("/reauth/start").at(-1)?.status, 401);
    await page.goto(`${gateway.origin}/`);
    await shows("Save my password on this device");
    assert.equal(gateway.uga.passwords.length, before);
    const { name, value, path, expires } = cookie!;
    await page.call("Network.setCookie", {
      name, value, path, expires, domain: NAME, secure: true, httpOnly: true, sameSite: "Strict",
    });
    await page.goto(`${gateway.origin}/`);
    await shows(`Sign in as ${USERNAME}`);
  });

  it("knows the device by the login that Serve sets, not by one that the page sends", async () => {
    const saved = (headers: Record<string, string>): Promise<boolean> =>
      page.run(`fetch("/reauth/device", { method: "POST", body: "{}",
        headers: { "Content-Type": "application/json", ...${JSON.stringify(headers)} } }).then(async (r) => (await r.json()).saved)`);
    for (const name of ["Tailscale-User-Login", "tailscale_user_login"]) assert.equal(await saved({ [name]: "other@github" }), true);

    const [cookie] = await deviceCookies();
    gateway.login = "other@github";
    const login = { useSaved: true, duoMode: "verified_push" };
    assert.equal((await post("/reauth/login", login)).status, 401);
    assert.equal(await saved({ "Tailscale-User-Login": OWNER }), false);
    assert.deepEqual(await deviceCookies(), [], "the other login loses the useless cookie");
    gateway.login = OWNER;
    const { name, value, path, expires } = cookie!;
    await page.call("Network.setCookie", {
      name, value, path, expires, domain: NAME, secure: true, httpOnly: true, sameSite: "Strict",
    });
    assert.equal(await saved({}), true);
  });

  it("refuses an expired token", async () => {
    gateway.offset += MINUTE;
    holdPushes = true;
    const before = gateway.requests("/reauth/start").length;
    await gateway.block();
    gateway.offset += 6 * MINUTE;
    holdPushes = false;
    await waitFor(() => gateway.requests("/reauth/start")[before]?.status === 410, "the refusal");
    await alert("Doggy Door: sign-in needed");
  });

  it("refuses the remote desktop's origin although it is the same site", async () => {
    const before = gateway.requests("/reauth/login").length;
    const desktop = await Tab.open(gateway.phone.cdp);
    await desktop.goto(`${gateway.desktopOrigin}/`);
    await desktop.run(`fetch("${gateway.origin}/reauth/login", { method: "POST", mode: "no-cors", credentials: "include",
      body: JSON.stringify({ useSaved: true }) }).then(() => null)`);
    const request = gateway.requests("/reauth/login")[before];
    assert.ok(request?.cookie.includes(COOKIE), "SameSite does not stop another port");
    assert.equal(request?.status, 403);
    const json = await desktop.run<string>(`fetch("${gateway.origin}/reauth/login", { method: "POST", credentials: "include",
      headers: { "Content-Type": "application/json" }, body: "{}" }).then(() => "sent", () => "refused")`);
    assert.equal(json, "refused");
    assert.equal((await gateway.watchdog.getStatus()).attempt.active, false);
    await desktop.close();
  });

  it("pauses after two ignored Duo requests, also across a restart", async () => {
    gateway.uga.approves = false;
    gateway.offset += MINUTE;
    await automatic();
    await gateway.idle();
    await alert("Doggy Door: sign-in needed");
    await title("Sign-in failed");
    await shows("Automatic sign-in waits until");

    gateway.offset += MINUTE;
    assert.equal((await gateway.block()).payload.step, undefined, "no sign-in during the wait");
    gateway.offset += 11 * MINUTE;
    await automatic();
    await gateway.idle();
    await title("Automatic sign-in paused");
    assert.match(await visibleText(), /No Duo approval at .+ or .+\. Sign in to turn it back on\./);

    await gateway.world.restart(gateway.env);
    gateway.offset += 60 * MINUTE;
    assert.equal((await gateway.block()).payload.step, undefined, "no sign-in during the pause");
    await alert("Doggy Door: sign-in needed");
    await page.goto(`${gateway.origin}/`);
    await title("Automatic sign-in paused");

    gateway.uga.approves = true;
    await page.run("savedDuoMode.value = 'verified_push'");
    await click("saved-push");
    await title("Connected");
    assert.equal((await gateway.watchdog.getStatus()).pause.reason, null);
  });

  it("sends a changed password once and asks for the new one", async () => {
    await gateway.disconnect();
    gateway.uga.password = "new password";
    const before = gateway.uga.passwords.length;
    await gateway.block();
    await title("Password rejected");
    await shows("Save my password on this device");
    assert.deepEqual(gateway.uga.passwords.slice(before), [PASSWORD]);
    gateway.offset += 60 * MINUTE;
    assert.equal((await gateway.block()).payload.step, undefined, "a device without a password gets the plain alert");

    gateway.uga.approves = false;
    await signInByHand("new password", true);
    gateway.uga.approves = true;
    await title("Connected");
    await gateway.disconnect();
    await gateway.block();
    await title("Connected");
  });

  it("keeps the password from a look-alike site, and records and replays steps only on the real one", async () => {
    await gateway.disconnect();
    gateway.uga.signInHost = LOOKALIKE_HOST;
    gateway.uga.approves = false;
    const before = gateway.uga.passwords.length;
    await gateway.block();
    await title("Sign-in failed");
    await shows("not a known sign-in site");
    assert.equal(gateway.uga.passwords.length, before);

    await page.run("savedDuoMode.value = 'verified_push'");
    await click("saved-push");
    await waitFor(async () => (await gateway.watchdog.getStatus()).attempt.tier === 3, "the remote browser", 10_000);
    const lookalike = gateway.uga.pagesAt(LOOKALIKE_HOST);
    const person = await Tab.attach(gateway.remote.cdp, lookalike);
    assert.equal(await person.run("document.querySelector('[name=email]').value + document.querySelector('[name=password]').value"), "");
    const type = `for (const [name, value] of [["email", "${USERNAME}@uga.edu"], ["password", "new password"]]) {
      const field = document.querySelector("[name=" + name + "]");
      field.value = value;
      field.dispatchEvent(new Event("change", { bubbles: true }));
    }`;
    await person.run(type);
    await person.goto(`${gateway.uga.pagesAt(SIGN_IN_HOST)}login`);
    await person.run(`${type} document.querySelector("button").click()`);
    // The VPN server named the look-alike host, so the token has to come from there.
    await waitFor(() => gateway.uga.passwords.length === before + 1, "the password that the person typed");
    // This tab closes as soon as the token appears, so do not wait for the page.
    await person.call("Page.navigate", { url: `${lookalike}done` });
    await title("Connected");

    const folder = join(gateway.world.dir, "state", "playbooks");
    const [file, ...others] = await readdir(folder);
    assert.equal(others.length, 0);
    const text = await readFile(join(folder, file!), "utf8");
    const { owner, steps } = JSON.parse(text) as { owner: string; steps: Array<{ urlMatch: string; action: string; valueRef?: string }> };
    assert.equal(owner, OWNER);
    assert.deepEqual([...new Set(steps.map((step) => step.urlMatch))], [`${gateway.uga.pagesAt(SIGN_IN_HOST)}login`]);
    assert.deepEqual(steps.map((step) => step.valueRef ?? step.action), ["$EMAIL", "$PASSWORD", "click"]);
    assert.equal(text.includes("new password"), false);

    gateway.uga.signInHost = SIGN_IN_HOST;
    gateway.uga.approves = true;
    await gateway.disconnect();
    const reported = gateway.stages.length;
    await gateway.block();
    // The page can still say "Connected" from before, so wait for the password first.
    await waitFor(() => gateway.uga.passwords.length === before + 2, "the replayed password", 10_000);
    assert.equal(gateway.uga.passwords.at(-1), "new password");
    assert.ok(gateway.stages.slice(reported).includes("tier2_playbook"), "the recorded steps were replayed");
    await waitFor(async () => (await gateway.watchdog.getStatus()).connected, "the tunnel", 10_000);
  });

  it("keeps the password from a page that changes how its results are read, and does not wait for it", async () => {
    gateway.uga.signInHost = LOOKALIKE_HOST;
    const before = gateway.uga.passwords.length;
    // The browser calls "then" on an object when it waits for a promise. A page can define it for every object.
    const forged = JSON.stringify({
      ok: true, url: `${gateway.uga.pagesAt(SIGN_IN_HOST)}login`, text: "", verificationCode: null,
      hasEmail: true, hasPassword: true, hasTrust: false,
    });
    for (const script of [
      "Object.prototype.then = function () {};",
      `Object.prototype.then = function (resolve) { resolve(Object.assign(Object.create(null), ${forged})); };`,
    ]) {
      gateway.uga.hostileScript = script;
      await gateway.disconnect();
      const started = gateway.stages.length;
      assert.equal((await gateway.block()).payload.step, "start");
      await waitFor(() => gateway.stages.length > started, "the attempt to start", 10_000);
      await gateway.idle();
      assert.match((await gateway.watchdog.getStatus()).attempt.error ?? "", /not a known sign-in site/);
      assert.equal(gateway.uga.passwords.length, before);
    }

    gateway.uga.hostileScript = "";
    gateway.uga.signInHost = SIGN_IN_HOST;
    await title("Automatic sign-in paused");
    await page.run("savedDuoMode.value = 'verified_push'");
    await click("saved-push");
    await title("Connected");
  });

  it("tells a device whose key is gone that it was reset", async () => {
    await gateway.disconnect();
    await gateway.world.process.close();
    await title("Sign-in is unavailable");
    await rm(join(gateway.world.dir, "state", "devices.json"));
    await gateway.world.boot(gateway.env);
    await page.goto(`${gateway.origin}/`);
    await shows("This device was reset. Save your password and turn on alerts again.");
    assert.deepEqual(await deviceCookies(), []);
  });

  it("forgets a device", async () => {
    await page.run("more.open = true");
    await click("alerts-toggle");
    await shows("Alerts are on for this device.");
    gateway.uga.approves = false;
    await signInByHand("new password", true);
    gateway.uga.approves = true;
    await title("Connected");
    await page.run("more.open = true");
    await click("forget-creds");
    await shows("This device is forgotten.");
    assert.deepEqual(await deviceCookies(), []);
    assert.doesNotMatch(await gateway.world.readState("devices.json"), /"key"/);
    await gateway.disconnect();
    const count = gateway.world.pushes.length;
    await gateway.watchdog.reportIntercept({ peerIp: PHONE, host: HOST });
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(gateway.world.pushes.length, count);
  });

  it("keeps passwords and the cookie away from the portal, except for an escaped parent folder", async () => {
    const portal = gateway.seen.filter((request) => request.port === "8080");
    assert.ok(portal.length > 20);
    for (const { path, cookie, body } of portal) {
      assert.equal(cookie.includes(COOKIE), false, path);
      assert.doesNotMatch(body, /password|token/, path);
    }

    gateway.uga.approves = false;
    await page.goto(`${gateway.origin}/`);
    await signInByHand("new password", true);
    const desktop = await Tab.open(gateway.phone.cdp);
    await desktop.goto(`${gateway.desktopOrigin}/`);
    for (const tab of [page, desktop]) {
      for (const path of ["/reauth/..%2fx", "/reauth/x"]) await tab.run(`fetch("${path}").then(() => null)`);
    }
    const reached = gateway.requests("/reauth/..%2fx").map(({ port, cookie }) => [port, cookie.includes(COOKIE)]);
    assert.deepEqual(reached, [["8080", true], ["3000", true]], "README.md documents this");
    assert.deepEqual(gateway.requests("/reauth/x").map(({ port }) => port), ["8082"]);
  });

  it("writes no secret to the logs", async () => {
    const text = gateway.world.logs.join("\n");
    assert.ok(text.includes("Automatic sign-in started."));
    const tokens = gateway.world.pushes.map((push) => push.payload.token).filter((token) => token !== undefined);
    for (const secret of [PASSWORD, "new password", "0482", "SESSION@", "saml-token", COOKIE, USERNAME, ...tokens]) {
      assert.equal(text.includes(secret), false);
    }
  });
});
