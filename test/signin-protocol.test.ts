import assert from "node:assert/strict";
import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import * as net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { BrowserAuthError } from "../src/browser-auth.ts";
import {
  connectToSignIn,
  parsePortalMessage,
  parsePortalReply,
  PORTAL_MESSAGES,
  startPortalSocket,
  type PortalMessage,
  type PortalMessageType,
  type PortalReply,
} from "../src/signin-protocol.ts";
import { HOST, PASSWORD, PHONE, SESSION_TOKEN, USERNAME, waitFor, World } from "./helpers/signin.ts";

// A new message type does not compile until it is listed here.
const EVERY_MESSAGE: Record<PortalMessageType, PortalMessage> = {
  intercept: { type: "intercept", peerIp: PHONE, host: HOST },
  status: { type: "status" },
  session: { type: "session" },
  remote_browser: { type: "remote_browser" },
  cancel: { type: "cancel" },
};

/** Sends one raw line and returns the raw answer. */
function sendRaw(path: string, line: string): Promise<string> {
  return new Promise((resolve) => {
    let received = "";
    const socket = net.createConnection(path, () => socket.write(`${line}\n`));
    socket.on("data", (chunk) => (received += chunk.toString("utf8")));
    socket.on("error", () => undefined);
    socket.on("close", () => resolve(received));
  });
}

describe("replies to the portal", () => {
  it("hold no password, cookie, key or push token for any message in any state", async () => {
    const world = await World.start();
    const socketPath = join(world.dir, "signin.sock");
    const replies: Array<{ type: PortalMessageType; text: string }> = [];
    const askAll = async (types: readonly PortalMessageType[] = PORTAL_MESSAGES): Promise<void> => {
      for (const type of types) {
        const text = await sendRaw(socketPath, JSON.stringify(EVERY_MESSAGE[type]));
        assert.notEqual(text, "", `no reply to ${type}`);
        replies.push({ type, text });
      }
    };
    const watching = PORTAL_MESSAGES.filter((type) => type !== "cancel" && type !== "session");
    try {
      const phone = world.device();
      await askAll();
      await phone.subscribe();
      const login = { username: USERNAME, password: PASSWORD, save: true, duoMode: "verified_push" };
      await phone.post("/reauth/login", login);
      const first = await world.saml();
      first.showCode("0482");
      await askAll(watching);
      first.approve();
      await waitFor(async () => (await world.ask({ type: "status" })).attempt.sessionReady, "the session");
      await askAll(["status", "session", "session"]);
      await phone.device();
      const cookie = phone.cookie!;
      world.clock.ms += 5 * 60_000;

      const second = await world.automatic(phone);
      second.showCode("0319");
      await askAll(watching);
      // A server message can repeat what was sent to it.
      second.fail(new BrowserAuthError(`Refused ${PASSWORD} and ${encodeURIComponent(PASSWORD)} for the cookie`));
      await world.idle();
      await askAll();

      const keys = JSON.parse(await world.readState("devices.json")) as Array<{ key: string }>;
      const vapid = JSON.parse(await world.readState("vapid.json")) as { privateKeyPem: string };
      const secrets = [
        PASSWORD,
        JSON.stringify(PASSWORD).slice(1, -1),
        encodeURIComponent(PASSWORD),
        Buffer.from(PASSWORD).toString("base64"),
        ...cookie.split("=")[1]!.split("."),
        ...keys.map((device) => device.key),
        vapid.privateKeyPem.split("\n")[1]!,
        ...world.pushes.map((push) => push.payload.token).filter((token) => token !== undefined),
      ];
      assert.ok(secrets.length >= 11 && secrets.every((secret) => secret.length >= 16));
      for (const { type, text } of replies) {
        for (const secret of secrets) assert.ok(!text.includes(secret), `${type} leaked a secret`);
      }
      for (const line of world.logs) {
        for (const secret of [...secrets, SESSION_TOKEN, "0482", "0319"]) {
          assert.ok(!line.includes(secret), "a log line leaked a secret");
        }
      }

      const withSession = replies.filter((reply) => reply.text.includes(SESSION_TOKEN));
      assert.deepEqual(withSession.map((reply) => reply.type), ["session"], "the session token is handed over once");
      assert.ok(replies.some((reply) => reply.text.includes("0482")), "the portal can show the Duo code");
    } finally {
      await world.stop();
    }
  });

  it("drop fields that are not part of the protocol", async () => {
    const dir = await mkdtemp(join(tmpdir(), "doggy-socket-"));
    const path = join(dir, "signin.sock");
    const session = { token: "abc", method: "SAML", password: PASSWORD };
    const answers: Record<PortalMessageType, unknown> = {
      intercept: { ok: true, error: null, password: PASSWORD },
      remote_browser: { ok: true, error: null, password: PASSWORD },
      cancel: { ok: true, error: null, password: PASSWORD },
      session: { session, password: PASSWORD },
      status: {
        password: PASSWORD,
        ready: true,
        attempt: {
          active: false, automatic: false, tier: null, stage: "idle", username: null, pushSentAt: null, duoCode: null,
          error: null, startedAt: null, recording: false, sessionReady: false, password: PASSWORD,
        },
        pause: { reason: null, waitUntil: null, ignoredAt: [], password: PASSWORD },
      },
    };
    const server = await startPortalSocket({
      path,
      handler: (message) => answers[message.type] as PortalReply,
      log: () => undefined,
    });
    try {
      for (const type of PORTAL_MESSAGES) {
        const text = await sendRaw(path, JSON.stringify(EVERY_MESSAGE[type]));
        assert.notEqual(text, "");
        assert.equal(text.includes("password"), false, `${type} passed an extra field`);
        // The portal's side applies the same rule to what it receives.
        assert.equal(JSON.stringify(parsePortalReply(type, answers[type])).includes("password"), false);
      }
    } finally {
      await server.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("portal messages", () => {
  let world: World;
  before(async () => (world = await World.start()));
  after(() => world.stop());

  it("are refused unless they have exactly the listed fields", async () => {
    const bad: unknown[] = [
      null,
      [],
      {},
      { type: "password" },
      { type: "toString" },
      { type: "status", device: "x" },
      { type: "intercept" },
      { type: "intercept", peerIp: "not-an-ip", host: null },
      { type: "intercept", peerIp: PHONE, host: "evil/../x" },
      { type: "intercept", peerIp: PHONE, host: 7 },
      { type: "intercept", peerIp: PHONE, host: "a".repeat(254) },
    ];
    for (const message of bad) {
      assert.equal(parsePortalMessage(message), null);
      assert.equal(await sendRaw(join(world.dir, "signin.sock"), JSON.stringify(message)), "");
    }
    assert.equal(await sendRaw(join(world.dir, "signin.sock"), "x".repeat(5000)), "");
    assert.equal((await world.ask({ type: "status" })).ready, true, "the socket still works");
  });

  it("fail when the answer is malformed or missing", async () => {
    const path = join(world.dir, "broken.sock");
    const answers = ['{"session":{"token":"two\\nlines","method":"x"}}', '{"session":{"token":"a b","method":"x"}}', "[]", "nonsense"];
    const server = net.createServer((socket) => socket.end(`${answers.shift() ?? ""}\n`));
    await new Promise<void>((resolve) => server.listen(path, resolve));
    try {
      while (answers.length > 0) await assert.rejects(connectToSignIn(path)({ type: "session" }));
      await assert.rejects(connectToSignIn(join(world.dir, "absent.sock"))({ type: "status" }));
    } finally {
      server.close();
    }
  });

  it("reach a socket that only its owner and group can open, and state that only its owner can read", async () => {
    const mode = async (name: string): Promise<number> => (await stat(join(world.dir, name))).mode & 0o777;
    assert.equal(await mode("signin.sock"), 0o660);
    assert.equal(await mode("state"), 0o700);
    await world.device().subscribe();
    for (const name of ["devices.json", "vapid.json"]) assert.equal(await mode(`state/${name}`), 0o600);
  });

  it("are answered while other peers keep their side open, and closing waits for nobody", async (t) => {
    const dir = await mkdtemp(join(tmpdir(), "doggy-socket-"));
    const path = join(dir, "signin.sock");
    const server = await startPortalSocket({ path, handler: () => ({ ok: true, error: null }), log: () => undefined });
    const peers: net.Socket[] = [];
    const connect = (line: string): Promise<string> =>
      new Promise((resolve) => {
        const socket = net.createConnection({ path, allowHalfOpen: true }, () => socket.write(line));
        peers.push(socket);
        socket.on("error", () => undefined);
        socket.on("data", (chunk) => resolve(chunk.toString("utf8")));
        socket.on("close", () => resolve(""));
      });
    try {
      for (let count = 0; count < 40; count += 1) {
        assert.equal(await connect('{"type":"cancel"}\n'), '{"ok":true,"error":null}\n', `connection ${count + 1}`);
      }
      const concat = t.mock.method(Buffer, "concat");
      assert.notEqual(await connect(`{"type":"cancel"}\n${"x".repeat(4_000_000)}`), "");
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.equal(concat.mock.callCount(), 1, "nothing is kept after the first line");

      void connect("no line yet");
      await new Promise((resolve) => setTimeout(resolve, 50));
      const started = performance.now();
      await server.close();
      assert.ok(performance.now() - started < 1_000, "an open peer does not hold up the end");
    } finally {
      for (const socket of peers) socket.destroy();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("work again after a crash that left the old socket, but never replace another file", async () => {
    const dir = await mkdtemp(join(tmpdir(), "doggy-socket-"));
    const path = join(dir, "signin.sock");
    const options = { path, handler: (): PortalReply => ({ ok: true, error: null }), log: () => undefined };
    try {
      const first = await startPortalSocket(options);
      const second = await startPortalSocket(options);
      assert.deepEqual(await connectToSignIn(path)({ type: "cancel" }), { ok: true, error: null });
      await first.close();
      await second.close();
      await writeFile(join(dir, "file"), "keep");
      await assert.rejects(startPortalSocket({ ...options, path: join(dir, "file") }));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
