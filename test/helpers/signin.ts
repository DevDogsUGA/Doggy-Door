// Runs the real sign-in process on a temporary folder with a simulated UGA,
// Duo and push service. Nothing here opens a connection outside this computer.

import assert from "node:assert/strict";
import { createDecipheriv, createECDH, hkdfSync, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BrowserAuthError, type RunSamlAuthOptions, type RunSamlAuthResult } from "../../src/browser-auth.ts";
import { loadSignInConfig, startSignIn, type SignInProcess } from "../../src/signin.ts";
import { DEVICE_COOKIE } from "../../src/signin-devices.ts";
import type { DeviceStatus } from "../../src/signin-http.ts";
import { connectToSignIn, type AskSignIn } from "../../src/signin-protocol.ts";
import type { PushPayload, SignInDeps } from "../../src/signin-service.ts";
import { base64UrlDecode, base64UrlEncode } from "../../src/web-push.ts";

export const ORIGIN = "https://uga-gw.example.ts.net";
export const PASSWORD = `Pa$$ "wörd" <&> 100%`;
export const USERNAME = "tester";
export const SESSION_TOKEN = "SESSION@1@TOKEN";
export const PHONE = "100.64.0.10";
export const HOST = "elc.uga.edu";
export const OWNER = "casey@github";

export function makeSubscriber() {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const auth = randomBytes(16);
  return { ecdh, authBuf: auth, p256dh: base64UrlEncode(ecdh.getPublicKey()), auth: base64UrlEncode(auth) };
}

export function decryptPush(encrypted: Buffer, subscriber: ReturnType<typeof makeSubscriber>): Buffer {
  const salt = encrypted.subarray(0, 16);
  const keyLength = encrypted.readUInt8(20);
  const senderKey = encrypted.subarray(21, 21 + keyLength);
  const body = encrypted.subarray(21 + keyLength);
  const info = Buffer.concat([Buffer.from("WebPush: info\0"), subscriber.ecdh.getPublicKey(), senderKey]);
  const secret = subscriber.ecdh.computeSecret(senderKey);
  const ikm = Buffer.from(hkdfSync("sha256", secret, subscriber.authBuf, info, 32));
  const key = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16));
  const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12));
  const decipher = createDecipheriv("aes-128-gcm", key, nonce).setAuthTag(body.subarray(-16));
  const plain = Buffer.concat([decipher.update(body.subarray(0, -16)), decipher.final()]);
  assert.equal(plain.at(-1), 0x02);
  return plain.subarray(0, -1);
}

export async function waitFor<T>(read: () => T | Promise<T>, label: string, ms = 3_000): Promise<NonNullable<T>> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await read();
    if (value) return value as NonNullable<T>;
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** One running browser sign-in that a test steers. */
export interface FakeSaml {
  options: RunSamlAuthOptions;
  showCode(code: string | null): void;
  approve(): void;
  fail(error?: Error): void;
}

interface Answer {
  status: number;
  body: { ok: boolean; error?: string; code?: string };
  setCookie: string | null;
}

/** A browser on one tailnet device, with a cookie jar and push keys. */
export class FakeDevice {
  cookie: string | null = null;
  /** The login that Serve adds. Null for a tagged device. */
  owner: string | null = OWNER;
  readonly subscriber = makeSubscriber();
  readonly endpoint: string;
  readonly peerIp: string;
  readonly #world: World;

  constructor(world: World, peerIp: string, name: string) {
    this.#world = world;
    this.peerIp = peerIp;
    this.endpoint = `https://fcm.googleapis.com/fcm/send/${name}`;
    world.devices.set(this.endpoint, this);
  }

  async raw(path: string, init: RequestInit): Promise<Response> {
    const headers = new Headers(init.headers);
    headers.set("X-Forwarded-For", this.peerIp);
    if (this.owner !== null) headers.set("Tailscale-User-Login", this.owner);
    if (this.cookie !== null) headers.set("Cookie", this.cookie);
    return fetch(`http://127.0.0.1:${this.#world.process.port}${path}`, { ...init, headers });
  }

  async post(path: string, body: unknown = {}, headers: Record<string, string> = {}): Promise<Answer> {
    const response = await this.raw(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: ORIGIN, ...headers },
      body: JSON.stringify(body),
    });
    const setCookie = response.headers.get("set-cookie");
    if (setCookie !== null) {
      const pair = setCookie.split(";")[0]!;
      this.cookie = pair === `${DEVICE_COOKIE}=` ? null : pair;
    }
    return { status: response.status, body: (await response.json()) as Answer["body"], setCookie };
  }

  async device(): Promise<DeviceStatus> {
    return (await this.post("/reauth/device", { endpoint: this.endpoint })).body as unknown as DeviceStatus;
  }

  subscribe(): Promise<Answer> {
    const keys = { p256dh: this.subscriber.p256dh, auth: this.subscriber.auth };
    return this.post("/reauth/subscribe", { subscription: { endpoint: this.endpoint, keys } });
  }

  /** Signs in by hand and leaves the password saved on this device. */
  async save(password = PASSWORD): Promise<void> {
    const login = { username: USERNAME, password, save: true, duoMode: "verified_push" };
    assert.equal((await this.post("/reauth/login", login)).status, 202);
    (await this.#world.saml()).approve();
    await waitFor(async () => (await this.#world.ask({ type: "session" })).session, "the saved session");
    this.#world.clock.ms += 3 * 60_000;
    assert.equal((await this.device()).saved, true);
  }

  /** Alerts on and a saved password. */
  async setUp(): Promise<this> {
    assert.equal((await this.subscribe()).status, 200);
    await this.save();
    return this;
  }
}

export interface SentPush {
  device: FakeDevice;
  payload: PushPayload & { step?: string; token?: string };
}

export class World {
  /** Raise ms to let time pass. Use jump() to change only the time of day. */
  readonly clock = { ms: 1_800_000_000_000, jumped: 0 };
  readonly logs: string[] = [];
  readonly pushes: SentPush[] = [];
  readonly devices = new Map<string, FakeDevice>();
  readonly attempts: FakeSaml[] = [];
  pushStatus = 201;
  overrides: Partial<SignInDeps> = {};
  dir = "";
  process!: SignInProcess;
  ask!: AskSignIn;
  #seen = 0;

  static async start(env: NodeJS.ProcessEnv = {}, overrides: Partial<SignInDeps> = {}): Promise<World> {
    const world = new World();
    world.dir = await mkdtemp(join(tmpdir(), "doggy-signin-"));
    world.overrides = overrides;
    await world.boot(env);
    return world;
  }

  /** Starts the process, also after a restart on the same folder. */
  async boot(env: NodeJS.ProcessEnv = {}): Promise<void> {
    const config = loadSignInConfig({
      LOGIN_PAGE_URL: `${ORIGIN}/`,
      SIGNIN_STATE_DIR: join(this.dir, "state"),
      SIGNIN_SOCKET: join(this.dir, "signin.sock"),
      SIGNIN_PORT: "0",
      ...env,
    });
    this.process = await startSignIn(config, {
      now: () => this.clock.ms,
      elapsed: () => this.clock.ms - this.clock.jumped,
      log: (message) => this.logs.push(message),
      fetchImpl: ((url: string, init: RequestInit) => this.#receivePush(url, init)) as typeof fetch,
      loginPassword: async () => {
        throw new Error("unexpected direct sign-in");
      },
      startSamlSession: async () => {
        throw new Error("unexpected SAML session");
      },
      runSamlAuth: (options) => this.#runSaml(options),
      ...this.overrides,
    });
    this.ask = connectToSignIn(config.socketPath);
  }

  jump(ms: number): void {
    this.clock.ms += ms;
    this.clock.jumped += ms;
  }

  async restart(env: NodeJS.ProcessEnv = {}): Promise<void> {
    await this.process.close();
    await this.boot(env);
  }

  async stop(): Promise<void> {
    await this.process.close();
    await rm(this.dir, { recursive: true, force: true });
  }

  readState(name: string): Promise<string> {
    return readFile(join(this.dir, "state", name), "utf8");
  }

  device(peerIp = PHONE, name = "phone"): FakeDevice {
    return new FakeDevice(this, peerIp, name);
  }

  /** The next browser sign-in that has started. */
  async saml(): Promise<FakeSaml> {
    const attempt = await waitFor(() => this.attempts[this.#seen], "a browser sign-in");
    this.#seen += 1;
    return attempt;
  }

  async push(index = this.pushes.length): Promise<SentPush> {
    return waitFor(() => this.pushes[index], `push ${index + 1}`);
  }

  /** Reports a blocked site and returns the push that follows. */
  async intercept(peerIp = PHONE, host: string | null = HOST): Promise<SentPush> {
    const index = this.pushes.length;
    await this.ask({ type: "intercept", peerIp, host });
    return this.push(index);
  }

  /** Runs one automatic attempt up to the code, then lets the test end it. */
  async automatic(device: FakeDevice): Promise<FakeSaml> {
    const { payload } = await this.intercept(device.peerIp);
    assert.equal(payload.step, "start");
    assert.equal((await device.post("/reauth/start", { token: payload.token })).status, 202);
    return this.saml();
  }

  async idle(): Promise<void> {
    await waitFor(async () => !(await this.ask({ type: "status" })).attempt.active, "the attempt to end");
  }

  async #receivePush(url: string, init: RequestInit): Promise<Response> {
    const device = this.devices.get(url);
    assert.ok(device, `unexpected request to ${url}`);
    const text = decryptPush(Buffer.from(init.body as Uint8Array), device.subscriber).toString("utf8");
    this.pushes.push({ device, payload: JSON.parse(text) as SentPush["payload"] });
    return new Response(null, { status: this.pushStatus });
  }

  #runSaml(options: RunSamlAuthOptions): Promise<RunSamlAuthResult> {
    return new Promise((resolve, reject) => {
      const session = { finish: async () => SESSION_TOKEN } as unknown as RunSamlAuthResult["session"];
      options.cancelSignal?.addEventListener("abort", () => reject(new BrowserAuthError("The sign-in was cancelled.")));
      this.attempts.push({
        options,
        showCode: (duoCode) => options.onUpdate({ tier: 2, stage: "tier2_duo_wait", message: "", duoCode }),
        approve: () => resolve({ token: "saml-token", session, usedTier: 2, recordedSteps: 0 }),
        fail: (error = new BrowserAuthError("The Duo request was not approved in time.")) => reject(error),
      });
    });
  }
}
