import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  base64UrlDecode,
  base64UrlEncode,
  buildVapidAuthHeader,
  encryptWebPushPayload,
  ensureVapidKeys,
  generateVapidKeys,
  isKnownPushService,
  sendWebPush,
} from "../src/web-push.ts";
import { decryptPush, makeSubscriber } from "./helpers/signin.ts";

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "doggy-door-push-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) await rm(dir, { recursive: true, force: true });
  }
});

describe("Web Push crypto", () => {
  it("auto-generates VAPID keys at mode 0600 and signs valid ES256 JWTs", async () => {
    const dir = await makeTempDir();
    const keyFile = join(dir, "vapid.json");
    const keys = await ensureVapidKeys(keyFile);
    const info = await stat(keyFile);
    assert.equal(info.mode & 0o777, 0o600);
    assert.equal(base64UrlDecode(keys.publicKey).length, 65);

    const auth = buildVapidAuthHeader("https://push.example.test/sub/123", keys, 1_800_000_000);
    const match = /^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=(.+)$/.exec(auth);
    assert.ok(match);
    const [, h, p, sigB64, k] = match;
    assert.equal(k, keys.publicKey);
    const claims = JSON.parse(base64UrlDecode(p!).toString("utf8")) as { aud: string; exp: number };
    assert.equal(claims.aud, "https://push.example.test");
    assert.equal(claims.exp, 1_800_000_000 + 12 * 3600);

    const rawPub = base64UrlDecode(keys.publicKey);
    const jwk = {
      kty: "EC",
      crv: "P-256",
      x: base64UrlEncode(rawPub.subarray(1, 33)),
      y: base64UrlEncode(rawPub.subarray(33, 65)),
    };
    const verified = verify(
      "sha256",
      Buffer.from(`${h}.${p}`, "utf8"),
      { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" },
      base64UrlDecode(sigB64!),
    );
    assert.equal(verified, true);
  });

  it("encrypts payloads per RFC 8291 aes128gcm so a subscriber can decrypt them", () => {
    const subscriber = makeSubscriber();
    const message = Buffer.from(JSON.stringify({ host: "athena.uga.edu", title: "Doggy Door" }), "utf8");
    const encrypted = encryptWebPushPayload(message, subscriber.p256dh, subscriber.auth);
    const decrypted = decryptPush(encrypted, subscriber);
    assert.deepEqual(decrypted, message);
  });
});

describe("sendWebPush", () => {
  it("sends one encrypted push and follows no redirect", async () => {
    const phone = makeSubscriber();
    const subscription = { endpoint: "https://web.push.apple.com/x", keys: { p256dh: phone.p256dh, auth: phone.auth } };
    let sent: RequestInit = {};
    const status = await sendWebPush(generateVapidKeys(), subscription, { host: "elc.uga.edu" }, (async (_url, init) => {
      sent = init ?? {};
      return new Response(null, { status: 201 });
    }) as typeof fetch);
    assert.equal(status, 201);
    assert.equal(sent.redirect, "error");
    assert.equal(decryptPush(Buffer.from(sent.body as Uint8Array), phone).toString("utf8"), '{"host":"elc.uga.edu"}');
  });

  it("knows the push services of the supported browsers", () => {
    for (const host of [
      "web.push.apple.com",
      "fcm.googleapis.com",
      "updates.push.services.mozilla.com",
      "wns2-bl2p.notify.windows.com",
    ]) {
      assert.equal(isKnownPushService(`https://${host}/send/1`), true, host);
    }
    for (const host of ["notify.windows.com.evil.example", "127.0.0.1", "evil.example"]) {
      assert.equal(isKnownPushService(`https://${host}/send/1`), false, host);
    }
  });
});
