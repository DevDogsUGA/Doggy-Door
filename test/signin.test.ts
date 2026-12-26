import assert from "node:assert/strict";
import { readdir, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import { inspect } from "node:util";
import { LoginError } from "../src/anyconnect.ts";
import { BrowserAuthError, PasswordRejectedError, savePlaybook } from "../src/browser-auth.ts";
import { portalOriginOf } from "../src/signin-http.ts";
import type { SignInDeps } from "../src/signin-service.ts";
import { createStateFile } from "../src/state-file.ts";
import { ensureVapidKeys, generateVapidKeys } from "../src/web-push.ts";
import { HOST, ORIGIN, OWNER, PASSWORD, PHONE, SESSION_TOKEN, USERNAME, waitFor, World, type FakeDevice } from "./helpers/signin.ts";

const MINUTE = 60_000;
const worlds: World[] = [];

async function start(env: NodeJS.ProcessEnv = {}, overrides: Partial<SignInDeps> = {}): Promise<World> {
  const world = await World.start(env, overrides);
  worlds.push(world);
  return world;
}

afterEach(async () => {
  for (const world of worlds.splice(0)) await world.stop();
});

const pauseOf = async (world: World) => (await world.ask({ type: "status" })).pause;

/** One automatic attempt whose Duo request nobody answers. */
async function ignore(world: World, phone: FakeDevice): Promise<void> {
  const attempt = await world.automatic(phone);
  const pushes = world.pushes.length;
  attempt.fail();
  assert.deepEqual((await world.push(pushes)).payload, { host: HOST }, "a failed attempt asks for a tap");
  await world.idle();
}

describe("browser requests", () => {
  const paths = ["device", "login", "start", "code", "subscribe", "unsubscribe", "forget", "playbook/reset"];

  it("need the portal's exact origin, JSON and POST on every path", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const cookie = phone.cookie;
    const refused = async (status: number, init: RequestInit): Promise<void> => {
      for (const path of paths) {
        const response = await phone.raw(`/reauth/${path}`, init);
        assert.equal(response.status, status, `${path} with ${JSON.stringify(init)}`);
        assert.equal(response.headers.get("set-cookie"), null);
        assert.equal(response.headers.get("access-control-allow-origin"), null);
      }
    };
    const json = { "Content-Type": "application/json" };
    // The remote desktop on port 8443 is the same site, and the browser sends it the cookie.
    for (const origin of [`${ORIGIN}:8443`, "https://evil.example.ts.net", "http://uga-gw.example.ts.net", "null"]) {
      await refused(403, { method: "POST", headers: { ...json, Origin: origin }, body: "{}" });
    }
    await refused(403, { method: "POST", headers: json, body: "{}" });
    await refused(415, { method: "POST", headers: { "Content-Type": "text/plain", Origin: ORIGIN }, body: "{}" });
    await refused(415, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: ORIGIN },
      body: "username=a",
    });
    await refused(400, { method: "POST", headers: { ...json, Origin: ORIGIN }, body: "[]" });
    await refused(413, { method: "POST", headers: { ...json, Origin: ORIGIN }, body: `"${"x".repeat(17_000)}"` });
    await refused(405, { method: "GET", headers: { Origin: ORIGIN } });
    assert.equal(phone.cookie, cookie);
    assert.equal((await phone.device()).saved, true, "nothing changed");
    assert.equal(world.attempts.length, 1);
    assert.equal((await phone.post("/reauth/other")).status, 404);
  });

  it("are all refused, and no push starts a sign-in, when LOGIN_PAGE_URL is missing or not https", async () => {
    assert.equal(portalOriginOf("https://uga-gw.example.ts.net/path?x"), ORIGIN);
    const world = await start();
    const phone = await world.device().setUp();
    for (const url of ["", "http://uga-gw.example.ts.net/", "not a url"]) {
      assert.equal(portalOriginOf(url), null);
      await world.restart({ LOGIN_PAGE_URL: url });
      assert.equal((await world.ask({ type: "status" })).ready, false);
      assert.deepEqual((await world.intercept()).payload, { host: HOST }, "only a plain alert goes out");
      for (const path of paths) assert.equal((await phone.post(`/reauth/${path}`)).status, 503);
      assert.equal((await phone.post("/reauth/login", {}, { Origin: "null" })).status, 503);
    }
  });

  it("only subscribe to known push services", async () => {
    const world = await start();
    const phone = world.device();
    const keys = { p256dh: phone.subscriber.p256dh, auth: phone.subscriber.auth };
    for (const endpoint of [
      "https://evil.example/push",
      "https://fcm.googleapis.com.evil.example/x",
      "https://fcm.googleapis.com:8443/x",
      "https://user@fcm.googleapis.com/x",
      "http://fcm.googleapis.com/x",
    ]) {
      assert.equal((await phone.post("/reauth/subscribe", { subscription: { endpoint, keys } })).status, 400);
    }
    assert.equal(phone.cookie, null);
  });
});

describe("untrusted fields in a browser request", () => {
  const paths = ["device", "login", "start", "code", "subscribe", "unsubscribe", "forget", "playbook/reset"];

  it("never become the reply", async () => {
    const world = await start();
    const phone = world.device();
    for (const status of [201, 999_999]) {
      const forged = { ok: true, status, reply: { status }, body: { spoofed: true }, cookie: "evil=1; Path=/" };
      for (const path of paths) {
        const answer = await phone.post(`/reauth/${path}`, forged);
        assert.ok([200, 400].includes(answer.status), `${path}: ${answer.status}`);
        assert.equal("spoofed" in answer.body, false, path);
        assert.doesNotMatch(answer.setCookie ?? "", /evil/, path);
      }
    }
  });

  it("do not include a login that is too long, which must not count as a tagged device", async () => {
    const world = await start();
    const phone = world.device();
    phone.owner = "a".repeat(512);
    await phone.setUp();
    assert.equal(world.attempts[0]!.options.playbook?.owner, phone.owner);
    phone.owner += "a";
    for (const path of paths) assert.equal((await phone.post(`/reauth/${path}`)).status, 403, path);
    assert.equal((await phone.subscribe()).status, 403);
    assert.equal((JSON.parse(await world.readState("devices.json")) as unknown[]).length, 1);
  });
});

describe("saving a password", () => {
  it("gives the device a private cookie and keeps only the key", async () => {
    const world = await start();
    const phone = world.device();
    const login = { username: ` ${USERNAME} `, password: PASSWORD, save: true, duoMode: "verified_push" };
    const answer = await phone.post("/reauth/login", login);
    assert.match(
      answer.setCookie ?? "",
      /^__Secure-doggy-door=[\w-]{22}\.[\w-]{16}\.[\w-]+; Max-Age=34560000; Path=\/reauth; HttpOnly; Secure; SameSite=Strict$/,
    );
    assert.equal((await phone.device()).saved, false, "not before UGA accepts it");
    const attempt = await world.saml();
    assert.equal(attempt.options.username, USERNAME);
    assert.equal(attempt.options.password, PASSWORD);
    assert.equal(attempt.options.automatic, false);
    attempt.approve();
    await waitFor(async () => (await phone.device()).saved, "the password to be saved");
    assert.deepEqual((await phone.device()).username, USERNAME);
    for (const name of ["devices.json", "limits.json"]) {
      const text = await world.readState(name);
      assert.ok(!text.includes(USERNAME) && !text.includes("Pa$$"), `${name} holds the login`);
    }

    await world.restart();
    assert.equal((await phone.device()).saved, true, "a restart keeps the key");
  });

  it("works without saving, and then sets no cookie", async () => {
    const world = await start();
    const phone = world.device();
    const answer = await phone.post("/reauth/login", { username: USERNAME, password: PASSWORD, duoMode: "verified_push" });
    assert.equal(answer.status, 202);
    assert.equal(answer.setCookie, null);
    (await world.saml()).approve();
    const { session } = await waitFor(async () => {
      const reply = await world.ask({ type: "session" });
      return reply.session && reply;
    }, "the session");
    assert.deepEqual(session, { token: SESSION_TOKEN, method: "SAML (automated)" });
    assert.equal((await world.ask({ type: "session" })).session, null);
  });

  it("does not save a password that UGA rejected, even if the remote browser then signs in", async () => {
    const world = await start();
    const phone = world.device();
    await phone.subscribe();
    await phone.post("/reauth/login", { username: USERNAME, password: "wrong", save: true, duoMode: "verified_push" });
    const cookie = phone.cookie;
    const attempt = await world.saml();
    attempt.options.onPasswordRejected?.();
    attempt.approve();
    await waitFor(async () => (await world.ask({ type: "session" })).session, "the session");
    assert.equal((await phone.device()).saved, false);
    assert.notEqual(phone.cookie, cookie, "the copy of the wrong password is replaced");
    assert.equal((await phone.device()).alerts, true, "alerts stay on");
  });

  it("remembers another Duo method for the saved password", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    assert.equal((await phone.device()).duoMode, "verified_push");
    for (const [duoMode, changed] of [["push", true], ["push", false], ["verified_push", true]] as const) {
      const answer = await phone.post("/reauth/login", { useSaved: true, duoMode });
      assert.equal(answer.status, 202);
      assert.equal(answer.setCookie !== null, changed, `a new cookie for ${duoMode}`);
      (await world.saml()).approve();
      await waitFor(async () => (await world.ask({ type: "session" })).session, "the session");
      const status = await phone.device();
      assert.deepEqual([status.saved, status.username, status.duoMode], [true, USERNAME, duoMode]);
    }
  });

  it("uses the direct sign-in for a plain push and falls back to the browser", async () => {
    let direct: "works" | "fails" = "works";
    const world = await start({}, {
      loginPassword: async ({ password }) => {
        if (direct === "fails") throw new LoginError(`VPN server did not accept the sign-in (${password})`);
        return { sessionToken: "DIRECT", tunnelGroup: "Default" };
      },
    });
    const phone = world.device();
    const login = { username: USERNAME, password: PASSWORD, duoMode: "push" };
    await phone.post("/reauth/login", login);
    const first = await waitFor(async () => (await world.ask({ type: "session" })).session, "the direct session");
    assert.deepEqual(first, { token: "DIRECT", method: "Non-SAML (Default)" });
    direct = "fails";
    await phone.post("/reauth/login", login);
    (await world.saml()).approve();
    await waitFor(async () => (await world.ask({ type: "session" })).session, "the browser session");
    assert.ok(world.logs.some((line) => line.includes("[removed]")));
  });
});

describe("automatic sign-in", () => {
  it("goes from a blocked site to a connected session without a tap", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const { payload } = await world.intercept();
    assert.deepEqual({ ...payload, token: "" }, { step: "start", token: "", host: HOST, at: world.clock.ms });
    assert.equal(world.attempts.length, 1, "the push alone starts nothing");

    assert.equal((await phone.post("/reauth/start", { token: payload.token })).status, 202);
    const attempt = await world.saml();
    assert.equal(attempt.options.automatic, true);
    assert.equal(attempt.options.password, PASSWORD);
    const before = world.pushes.length;
    attempt.showCode(null);
    attempt.showCode("0482");
    attempt.showCode("0482");
    const code = await world.push(before);
    assert.equal(code.payload.step, "code");
    assert.equal(JSON.stringify(code.payload).includes("0482"), false, "a code never travels in a push");
    assert.notEqual(code.payload.token, payload.token);
    const answer = await phone.post("/reauth/code", { token: code.payload.token });
    assert.deepEqual(answer.body, { ok: true, code: "0482" });
    assert.equal((await phone.post("/reauth/code", { token: code.payload.token })).status, 410, "once only");

    attempt.approve();
    const session = await waitFor(async () => (await world.ask({ type: "session" })).session, "the session");
    assert.equal(session.token, SESSION_TOKEN);
    assert.equal(world.pushes.length, before + 1, "one push per code");
    await world.ask({ type: "intercept", peerIp: PHONE, host: HOST });
    await world.idle();
    assert.equal(world.pushes.length, before + 1, "no new sign-in while the tunnel starts");
  });

  it("refuses a used, old, unknown or misdirected token", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const laptop = await world.device("100.64.0.11", "laptop").setUp();
    const first = (await world.intercept()).payload.token;

    assert.equal((await laptop.post("/reauth/start", { token: first })).status, 401, "another device");
    assert.equal((await phone.post("/reauth/code", { token: first })).status, 410, "the wrong step");
    assert.equal((await phone.post("/reauth/start", { token: "guess" })).status, 410);
    assert.equal((await phone.post("/reauth/start", {})).status, 400);
    world.clock.ms += 5 * MINUTE;
    assert.equal((await phone.post("/reauth/start", { token: first })).status, 410, "expired");

    const second = (await world.intercept()).payload.token;
    world.clock.ms += MINUTE;
    const third = (await world.intercept()).payload.token;
    assert.equal((await phone.post("/reauth/start", { token: second })).status, 410, "replaced by a newer one");
    assert.equal(world.attempts.length, 2, "only the two manual sign-ins ran");
    assert.equal((await phone.post("/reauth/start", { token: third })).status, 202);
    (await world.saml()).fail();
    await world.idle();
    world.clock.ms += 11 * MINUTE;
    assert.equal((await phone.post("/reauth/start", { token: third })).status, 410, "used");
    assert.equal(world.attempts.length, 3);
  });

  it("needs the cookie, and lets a tap send the same token again", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const { token } = (await world.intercept()).payload;
    const cookie = phone.cookie;
    phone.cookie = null;
    assert.equal((await phone.post("/reauth/start", { token })).status, 401);
    phone.cookie = `${cookie!.slice(0, -2)}AA`;
    assert.equal((await phone.post("/reauth/start", { token })).status, 401, "a changed cookie");
    assert.equal(world.attempts.length, 1);
    phone.cookie = cookie;
    assert.equal((await phone.post("/reauth/start", { token })).status, 202);
  });

  it("sends a plain alert to a device without a saved password", async () => {
    const world = await start();
    const phone = world.device();
    await phone.subscribe();
    assert.deepEqual((await world.intercept()).payload, { host: HOST });
    world.clock.ms += MINUTE;
    assert.deepEqual((await world.intercept(PHONE, "evil.example.com")).payload, { host: null });
    assert.equal(world.attempts.length, 0);
    await world.ask({ type: "intercept", peerIp: "100.64.0.99", host: HOST });
    await world.ask({ type: "intercept", peerIp: PHONE, host: HOST });
    assert.equal(world.pushes.length, 2, "nothing for a stranger or within 20 seconds");
  });

  it("alerts another login on the same address, but gives it no token", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const tablet = world.device(PHONE, "tablet");
    await tablet.subscribe();
    const others = [world.device(PHONE, "guest"), world.device(PHONE, "tagged")];
    others[0]!.owner = "other@github";
    others[1]!.owner = null;
    for (const device of others) await device.subscribe();
    await world.intercept();
    await waitFor(() => world.pushes.length === 3, "three pushes");
    const sent = (device: FakeDevice) => world.pushes.filter((push) => push.device === device).map((push) => push.payload);
    assert.equal(sent(phone)[0]?.step, "start");
    for (const device of others) assert.deepEqual(sent(device), [{ host: HOST }]);
    assert.deepEqual(sent(tablet), [], "the same login gets one alert");
  });

  it("runs one sign-in at a time for the whole gateway", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const laptop = await world.device("100.64.0.11", "laptop").setUp();
    const mine = (await world.intercept()).payload.token;
    const other = (await world.intercept("100.64.0.11")).payload.token;
    await phone.post("/reauth/start", { token: mine });
    const attempt = await world.saml();
    await laptop.post("/reauth/start", { token: other });
    const login = { username: USERNAME, password: PASSWORD, save: true };
    const cookie = laptop.cookie;
    assert.equal((await laptop.post("/reauth/login", login)).status, 409);
    assert.equal(laptop.cookie, cookie, "a refused sign-in keeps the saved password");
    assert.equal(world.attempts.length, 3);
    attempt.fail();
    await world.idle();
  });
});

describe("Tailscale logins", () => {
  const OTHER = "other@github";
  const byHand = { username: USERNAME, password: PASSWORD, duoMode: "verified_push" };

  it("see, replay and reset only their own recorded steps", async () => {
    const world = await start();
    const phone = world.device();
    const guest = world.device("100.64.0.11", "guest");
    guest.owner = OTHER;
    const tagged = world.device("100.64.0.12", "tagged");
    tagged.owner = null;

    const attempts = [];
    for (const device of [phone, guest, tagged]) {
      assert.equal((await device.post("/reauth/login", byHand)).status, 202);
      const attempt = await world.saml();
      attempts.push(attempt);
      attempt.fail();
      await world.idle();
    }
    const [mine, theirs, none] = attempts.map((attempt) => attempt.options.playbook);
    assert.deepEqual([mine?.owner, theirs?.owner, none], [OWNER, OTHER, null]);
    assert.notEqual(mine!.path, theirs!.path);

    const steps = [{ urlMatch: "https://sso.uga.edu/login", action: "click" as const, selector: "#next" }];
    await savePlaybook(mine!, { version: 1, updatedAt: "2026-12-25T00:00:00.000Z", steps });
    const seen = async (): Promise<number[]> =>
      Promise.all([phone, guest, tagged].map(async (device) => (await device.device()).playbook.stepCount));
    assert.deepEqual(await seen(), [1, 0, 0]);
    for (const device of [guest, tagged]) assert.equal((await device.post("/reauth/playbook/reset")).status, 200);
    assert.deepEqual(await seen(), [1, 0, 0]);
    await phone.post("/reauth/playbook/reset");
    assert.deepEqual(await seen(), [0, 0, 0]);
  });

  it("cannot use a device cookie that another login or a tagged device made", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const { token } = (await world.intercept()).payload;
    const cookie = phone.cookie;
    for (const owner of [OTHER, OWNER.toUpperCase(), null]) {
      phone.owner = owner;
      phone.cookie = cookie;
      assert.equal((await phone.post("/reauth/start", { token })).status, 401);
      assert.equal((await phone.post("/reauth/login", { useSaved: true, duoMode: "verified_push" })).status, 401);
      const status = await phone.device();
      assert.deepEqual([status.saved, status.username, status.alerts, status.reset], [false, null, false, true]);
      assert.equal(phone.cookie, null);
    }
    assert.equal(world.attempts.length, 1, "only the first sign-in ran");

    phone.owner = OWNER;
    phone.cookie = cookie;
    assert.equal((await phone.post("/reauth/start", { token })).status, 202);
    assert.equal((await world.saml()).options.playbook?.owner, OWNER, "an automatic attempt uses the login of its request");
  });

  it("are not needed to save a password, and an old record without one is dropped", async () => {
    const world = await start();
    const tagged = world.device();
    tagged.owner = null;
    await tagged.setUp();
    await world.restart();
    const { token } = (await world.intercept()).payload;
    assert.equal((await tagged.post("/reauth/start", { token })).status, 202);
    assert.equal((await world.saml()).options.playbook, null);

    const path = join(world.dir, "state", "devices.json");
    const records = JSON.parse(await world.readState("devices.json")) as Array<Record<string, unknown>>;
    await world.process.close();
    await writeFile(path, JSON.stringify(records.map(({ owner: _, ...record }) => record)));
    await world.boot();
    assert.equal((await tagged.device()).reset, true);
    await world.device("100.64.0.11", "laptop").subscribe();
    assert.equal((JSON.parse(await world.readState("devices.json")) as unknown[]).length, 1, "the old record is gone");
  });

  it("keep an encoded login as it is", async () => {
    const world = await start();
    const phone = world.device();
    phone.owner = "=?utf-8?q?ren=C3=A9@example.com?=";
    await phone.setUp();
    assert.equal(world.attempts[0]!.options.playbook?.owner, phone.owner);
    assert.ok(!world.logs.join().includes("example.com?="));
  });
});

describe("a full store", () => {
  type Saved = Array<{ owner: string | null; seenAt: number }>;
  const saved = async (world: World): Promise<Saved> => JSON.parse(await world.readState("devices.json")) as Saved;

  it("drops the oldest record of the login with the most", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    for (const owner of ["other@github", null]) {
      for (let index = 0; index < 34; index += 1) {
        world.clock.ms += 1_000;
        const guest = world.device("100.64.0.20", `${owner}-${index}`);
        guest.owner = owner;
        assert.equal((await guest.subscribe()).status, 200);
      }
      // The clock went back, so the new device looks like the oldest one.
      world.jump(-60 * MINUTE);
      const late = world.device("100.64.0.20", `${owner}-late`);
      late.owner = owner;
      await late.subscribe();
      assert.equal((await late.device()).alerts, true, "the new device stays");
      world.jump(60 * MINUTE);
      const records = await saved(world);
      assert.equal(records.length, 32);
      assert.equal((await phone.device()).saved, true, `${owner} cannot push it out`);
    }
    const counts = new Map<string | null, number>();
    for (const { owner } of await saved(world)) counts.set(owner, (counts.get(owner) ?? 0) + 1);
    // Both reach half of the room that the first login leaves.
    assert.deepEqual([counts.get(OWNER), counts.get("other@github"), counts.get(null)], [1, 15, 16]);
  });

  it("knows a device in daily use, and does not write the file on every visit", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const file = join(world.dir, "state", "devices.json");
    const seenAt = async (): Promise<number> => (await saved(world))[0]!.seenAt;
    const { ino } = await stat(file);
    const first = await seenAt();
    world.clock.ms += 23 * 60 * MINUTE;
    for (let visit = 0; visit < 3; visit += 1) await phone.device();
    assert.deepEqual([(await stat(file)).ino, await seenAt()], [ino, first]);

    world.clock.ms += 2 * 60 * MINUTE;
    const { token } = (await world.intercept()).payload;
    await phone.post("/reauth/start", { token });
    assert.equal(await seenAt(), world.clock.ms, "an automatic sign-in counts as a visit");
    world.jump(-48 * 60 * MINUTE);
    await phone.device();
    assert.equal(await seenAt(), world.clock.ms, "a time in the future is replaced");
  });
});

describe("a clock that jumps", () => {
  const HOUR = 60 * MINUTE;

  it("does not stretch or shorten the limits in memory", async () => {
    for (const jump of [-HOUR, HOUR]) {
      const world = await start();
      const phone = await world.device().setUp();
      const old = (await world.intercept()).payload.token;
      world.jump(jump);
      world.clock.ms += 19_000;
      await world.ask({ type: "intercept", peerIp: PHONE, host: HOST });
      assert.equal(world.pushes.length, 1, "one alert in 20 seconds");
      world.clock.ms += 5 * MINUTE - 19_000;
      assert.equal((await phone.post("/reauth/start", { token: old })).status, 410, "a token lasts five minutes");

      const { token } = (await world.intercept()).payload;
      world.jump(jump);
      world.clock.ms += 4 * MINUTE;
      assert.equal((await phone.post("/reauth/start", { token })).status, 202);
      (await world.saml()).approve();
      await waitFor(async () => (await world.ask({ type: "session" })).session, "the session");
      world.jump(jump);
      world.clock.ms += MINUTE;
      await world.ask({ type: "intercept", peerIp: PHONE, host: HOST });
      assert.equal(world.pushes.length, 2, "quiet while the tunnel starts");
      world.clock.ms += MINUTE;
      assert.equal((await world.intercept()).payload.step, "start", "and not longer");
    }
  });

  it("does not change the length of a running wait", async () => {
    for (const jump of [-HOUR, HOUR]) {
      const world = await start();
      const phone = await world.device().setUp();
      await ignore(world, phone);
      world.clock.ms += MINUTE;
      world.jump(jump);
      const waitUntil = world.clock.ms + 9 * MINUTE;
      assert.equal((await pauseOf(world)).waitUntil, waitUntil);
      world.clock.ms += 8 * MINUTE;
      assert.equal((await pauseOf(world)).waitUntil, waitUntil, "a read does not start it again");
      assert.deepEqual((await world.intercept()).payload, { host: HOST });
      world.clock.ms += MINUTE;
      assert.equal((await pauseOf(world)).waitUntil, null);
    }
  });

  it("limits a saved wait to 10 minutes from the restart that notices it", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    await ignore(world, phone);
    world.jump(-HOUR);
    await world.restart();
    const waitUntil = world.clock.ms + 10 * MINUTE;
    for (let minute = 0; minute < 10; minute += 3) {
      assert.equal((await pauseOf(world)).waitUntil, waitUntil);
      await world.restart();
      world.clock.ms += 3 * MINUTE;
    }
    assert.equal((await pauseOf(world)).waitUntil, null);
    assert.equal((await world.intercept()).payload.step, "start");
  });

  it("allows one extra request at most when it goes forward during a restart", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    await ignore(world, phone);
    for (let day = 0; day < 3; day += 1) {
      world.jump(24 * HOUR);
      await world.restart();
      world.clock.ms += MINUTE;
      if (day === 0) await ignore(world, phone);
      else assert.deepEqual((await world.intercept()).payload, { host: HOST });
    }
    assert.equal((await pauseOf(world)).reason, "ignored");
  });
});

describe("the push key", () => {
  it("is created in one step and never replaced", async () => {
    const world = await start();
    const key = await world.readState("vapid.json");
    await world.restart();
    assert.equal(await world.readState("vapid.json"), key);
    assert.deepEqual((await readdir(join(world.dir, "state"))).filter((name) => name.includes("tmp")), []);
    const path = join(world.dir, "state", "vapid.json");
    assert.equal(await createStateFile(path, { other: true }), false);
    assert.equal(await world.readState("vapid.json"), key);
    // Two processes that start together must agree on one key.
    const fresh = join(world.dir, "state", "fresh.json");
    const keys = await Promise.all([1, 2, 3, 4].map(() => ensureVapidKeys(fresh)));
    assert.equal(new Set(keys.map((item) => item.publicKey)).size, 1);
  });

  it("stops the process when it is damaged, with a message that holds nothing from the file", async () => {
    const world = await start();
    const path = join(world.dir, "state", "vapid.json");
    const good = JSON.parse(await world.readState("vapid.json")) as { publicKey: string; privateKeyPem: string };
    const other = generateVapidKeys();
    const pem = good.privateKeyPem;
    await world.process.close();
    for (const text of [
      "",
      "null",
      pem,
      JSON.stringify(good).slice(0, 150),
      JSON.stringify({ ...good, publicKey: other.publicKey }),
      JSON.stringify({ ...good, privateKeyPem: `${pem.slice(0, 60)}\n-----END PRIVATE KEY-----\n` }),
    ]) {
      await writeFile(path, text);
      const error = await world.boot().then(() => null, (err: unknown) => err as Error);
      assert.ok(error !== null, `started with ${text.slice(0, 20)}`);
      assert.equal(error.message.includes(path), true);
      assert.match(error.message, /^The push key file \S+ is damaged\. Restore it, or delete it/);
      assert.equal(error.cause, undefined);
      for (const part of [pem.slice(28, 38), "BEGIN"]) assert.equal(inspect(error).includes(part), false);
      assert.equal(await world.readState("vapid.json"), text, "the file is left as it was");
    }
    await writeFile(path, JSON.stringify(good));
    await world.boot();
  });
});

describe("limits on automatic sign-in", () => {
  it("wait 10 minutes after one ignored request and pause after two", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const firstAt = world.clock.ms;
    await ignore(world, phone);
    assert.deepEqual(await pauseOf(world), { reason: null, waitUntil: firstAt + 10 * MINUTE, ignoredAt: [firstAt] });

    world.clock.ms += 9 * MINUTE;
    assert.deepEqual((await world.intercept()).payload, { host: HOST }, "only an alert during the wait");
    world.clock.ms += 2 * MINUTE;
    const secondAt = world.clock.ms;
    await ignore(world, phone);
    world.clock.ms += 24 * 60 * MINUTE;
    assert.deepEqual(await pauseOf(world), { reason: "ignored", waitUntil: null, ignoredAt: [firstAt, secondAt] });
    assert.deepEqual((await world.intercept()).payload, { host: HOST });

    await world.restart();
    assert.equal((await pauseOf(world)).reason, "ignored", "a restart keeps the pause");
    world.clock.ms += MINUTE;
    assert.deepEqual((await world.intercept()).payload, { host: HOST });

    await phone.post("/reauth/login", { useSaved: true, duoMode: "verified_push" });
    (await world.saml()).approve();
    await waitFor(async () => (await world.ask({ type: "session" })).session, "the manual session");
    assert.deepEqual(await pauseOf(world), { reason: null, waitUntil: null, ignoredAt: [] });
    world.clock.ms += 3 * MINUTE;
    assert.equal((await world.intercept()).payload.step, "start");
  });

  it("apply to a token that was sent before the pause", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const laptop = await world.device("100.64.0.11", "laptop").setUp();
    const { token } = (await world.intercept("100.64.0.11")).payload;
    await ignore(world, phone);
    assert.equal((await laptop.post("/reauth/start", { token })).status, 409);
    assert.equal(world.attempts.length, 3);
  });

  it("survive a restart in the middle of the wait and of an attempt", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    await ignore(world, phone);
    const { waitUntil } = await pauseOf(world);
    await world.restart();
    assert.equal((await pauseOf(world)).waitUntil, waitUntil);

    world.clock.ms += 11 * MINUTE;
    await world.automatic(phone);
    const limits = await world.readState("limits.json");
    assert.match(limits, /"startedAt":\d+/);
    await world.process.close();
    // A crash writes nothing more, so put the file back as it was during the attempt.
    await writeFile(join(world.dir, "state", "limits.json"), limits);
    await world.boot();
    assert.equal((await pauseOf(world)).reason, "ignored", "an attempt that vanished counts as ignored");
  });

  it("stay on when their file is damaged, and refuse an attempt they cannot save", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const { token } = (await world.intercept()).payload;
    const path = join(world.dir, "state", "limits.json");
    await world.process.close();
    await writeFile(path, "{damaged");
    await world.boot();
    assert.equal((await pauseOf(world)).reason, "ignored");
    assert.equal((await phone.post("/reauth/start", { token })).status, 410, "a restart voids tokens");
  });

  it("pause at once after a rejected password and forget it", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const attempt = await world.automatic(phone);
    attempt.options.onPasswordRejected?.();
    attempt.fail(new PasswordRejectedError());
    await world.idle();
    const status = await world.ask({ type: "status" });
    assert.equal(status.pause.reason, "password");
    assert.equal(status.attempt.error, "UGA did not accept the password.");
    assert.equal((await phone.device()).saved, false);
    assert.equal((await phone.device()).alerts, true);
    world.clock.ms += 24 * 60 * MINUTE;
    assert.deepEqual((await world.intercept()).payload, { host: HOST });

    await phone.save("new password");
    assert.equal((await pauseOf(world)).reason, null);
    assert.equal((await world.intercept()).payload.step, "start");
  });

  it("count every unclear end as an ignored request", async () => {
    for (const error of [new BrowserAuthError("Browser DevTools not reachable"), new LoginError("HTTP 500"), new Error("bug")]) {
      const world = await start();
      const phone = await world.device().setUp();
      (await world.automatic(phone)).fail(error);
      await world.idle();
      const pause = await pauseOf(world);
      assert.equal(pause.ignoredAt.length, 1);
      assert.notEqual(pause.waitUntil, null);
    }
  });

  it("count a cancelled attempt, also after a move to the remote browser", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const attempt = await world.automatic(phone);
    attempt.showCode("0482");
    const { token } = (await world.push(1)).payload;
    assert.deepEqual(await world.ask({ type: "remote_browser" }), { ok: true, error: null });
    assert.equal(attempt.options.fallbackSignal?.aborted, true);
    assert.deepEqual(await world.ask({ type: "cancel" }), { ok: true, error: null });
    await world.idle();
    assert.equal((await pauseOf(world)).ignoredAt.length, 1);
    assert.equal((await world.ask({ type: "cancel" })).ok, false);
    assert.equal((await phone.post("/reauth/start", { token })).status, 410, "a code token starts nothing");
    assert.equal((await phone.post("/reauth/code", { token })).status, 410, "the code ended with its attempt");
  });

  it("do not count a failed sign-in that a person started", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    await phone.post("/reauth/login", { useSaved: true, duoMode: "verified_push" });
    (await world.saml()).fail();
    await world.idle();
    assert.deepEqual(await pauseOf(world), { reason: null, waitUntil: null, ignoredAt: [] });
    assert.equal((await phone.device()).saved, true);
  });
});

describe("forgetting, changing and losing a password", () => {
  it("deletes the key and subscription of a forgotten device", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const cookie = phone.cookie;
    const { token } = (await world.intercept()).payload;
    assert.match((await phone.post("/reauth/forget")).setCookie ?? "", /Max-Age=0; Path=\/reauth; HttpOnly; Secure; SameSite=Strict$/);
    assert.equal(await world.readState("devices.json"), "[]\n");
    phone.cookie = cookie;
    assert.equal((await phone.post("/reauth/start", { token })).status, 410);
    const status = await phone.device();
    assert.deepEqual([status.saved, status.alerts, status.reset], [false, false, true]);
    assert.equal(phone.cookie, null, "the useless copy is removed");
    assert.equal((await phone.device()).reset, false);
    await world.ask({ type: "intercept", peerIp: PHONE, host: HOST });
    assert.equal(world.pushes.length, 1);
  });

  it("stops an attempt that uses the forgotten password and never saves it again", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const attempt = await world.automatic(phone);
    await phone.post("/reauth/forget");
    await world.idle();
    assert.equal(attempt.options.cancelSignal?.aborted, true);
    assert.equal(await world.readState("devices.json"), "[]\n");
  });

  it("makes the old copy useless after a password change", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    const old = phone.cookie;
    await phone.save("new password");
    const current = phone.cookie;
    phone.cookie = old;
    assert.equal((await phone.post("/reauth/login", { useSaved: true })).status, 401);
    phone.cookie = current;
    assert.equal((await phone.device()).alerts, true, "alerts survive the change");
    await world.automatic(phone);
    assert.equal(world.attempts.at(-1)?.options.password, "new password");
  });

  it("reports a device whose key is gone", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    await world.process.close();
    await writeFile(join(world.dir, "state", "devices.json"), "[]");
    await world.boot();
    const status = await phone.device();
    assert.deepEqual([status.saved, status.alerts, status.reset], [false, false, true]);
    assert.equal((await phone.post("/reauth/login", { useSaved: true })).status, 401);
  });

  it("keeps the password when alerts are turned off or expire, and the alerts-only device goes away", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    await phone.post("/reauth/unsubscribe");
    let status = await phone.device();
    assert.deepEqual([status.saved, status.alerts], [true, false]);
    await phone.subscribe();
    world.pushStatus = 410;
    await world.intercept();
    status = await waitFor(async () => {
      const latest = await phone.device();
      return latest.alerts ? null : latest;
    }, "the expired subscription to go");
    assert.equal(status.saved, true);

    const laptop = world.device("100.64.0.11", "laptop");
    await laptop.subscribe();
    await laptop.post("/reauth/unsubscribe");
    assert.equal(laptop.cookie, null);
    assert.equal((JSON.parse(await world.readState("devices.json")) as unknown[]).length, 1);
  });

  it("follows a device to a new IPv4 address and ignores its IPv6 address", async () => {
    const world = await start();
    const phone = await world.device().setUp();
    for (const address of ["100.64.0.77", "fd7a:115c:a1e0::1"]) {
      const moved = world.device(address, "elsewhere");
      moved.cookie = phone.cookie;
      assert.equal((await moved.device()).saved, true);
    }
    assert.equal((await world.intercept("100.64.0.77")).payload.step, "start");
  });

  it("ends a session that the portal does not take", async (context) => {
    context.mock.timers.enable({ apis: ["setTimeout"] });
    const world = await start();
    const phone = world.device();
    await phone.post("/reauth/login", { username: USERNAME, password: PASSWORD, duoMode: "verified_push" });
    while (world.attempts.length === 0) await new Promise((resolve) => setImmediate(resolve));
    world.attempts[0]!.approve();
    while (!world.process.service.status.attempt.sessionReady) await new Promise((resolve) => setImmediate(resolve));
    context.mock.timers.tick(MINUTE);
    const { attempt } = world.process.service.status;
    assert.deepEqual([attempt.active, attempt.sessionReady, attempt.error], [false, false, "The VPN tunnel did not start."]);
  });
});

describe("sign-in sites", () => {
  it("gives the browser the listed sites, and does not start with a bad list", async () => {
    for (const [setting, expected] of [["", ["uga.edu", "duosecurity.com"]], ["sso.uga.edu", ["sso.uga.edu"]]] as const) {
      const world = await World.start({ SIGN_IN_HOSTS: setting });
      try {
        await world.device().post("/reauth/login", { username: USERNAME, password: PASSWORD, duoMode: "verified_push" });
        assert.deepEqual((await world.saml()).options.signInHosts, expected);
      } finally {
        await world.stop();
      }
    }
    await assert.rejects(World.start({ SIGN_IN_HOSTS: "https://uga.edu/" }), /SIGN_IN_HOSTS/);
  });
});
