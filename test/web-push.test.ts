import assert from "node:assert/strict";
import { createDecipheriv, createECDH, createPublicKey, hkdfSync, randomBytes, verify } from "node:crypto";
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
  WebPushManager,
} from "../src/web-push.ts";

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

function makeSubscriberKeypair(): {
  ecdh: ReturnType<typeof createECDH>;
  p256dh: string;
  auth: string;
  authBuf: Buffer;
} {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const authBuf = randomBytes(16);
  return {
    ecdh,
    p256dh: base64UrlEncode(ecdh.getPublicKey()),
    auth: base64UrlEncode(authBuf),
    authBuf,
  };
}

function decryptAes128Gcm(
  encrypted: Buffer,
  subscriber: ReturnType<typeof makeSubscriberKeypair>,
): Buffer {
  const salt = encrypted.subarray(0, 16);
  const idlen = encrypted.readUInt8(20);
  const asPublic = encrypted.subarray(21, 21 + idlen);
  const body = encrypted.subarray(21 + idlen);
  const ciphertext = body.subarray(0, body.length - 16);
  const tag = body.subarray(body.length - 16);

  const shared = subscriber.ecdh.computeSecret(asPublic);
  const uaPublic = subscriber.ecdh.getPublicKey();
  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPublic, asPublic]);
  const ikm = Buffer.from(hkdfSync("sha256", shared, subscriber.authBuf, keyInfo, 32));
  const cek = Buffer.from(
    hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16),
  );
  const nonce = Buffer.from(
    hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12),
  );

  const decipher = createDecipheriv("aes-128-gcm", cek, nonce);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  assert.equal(plain[plain.length - 1], 0x02);
  return plain.subarray(0, plain.length - 1);
}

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
    const subscriber = makeSubscriberKeypair();
    const message = Buffer.from(JSON.stringify({ host: "athena.uga.edu", title: "Doggy Door" }), "utf8");
    const encrypted = encryptWebPushPayload(message, subscriber.p256dh, subscriber.auth);
    const decrypted = decryptAes128Gcm(encrypted, subscriber);
    assert.deepEqual(decrypted, message);
  });
});

describe("WebPushManager", () => {
  it("routes alerts by Tailscale peer IP, deduplicates bursts, and drops 410 subscriptions", async () => {
    const dir = await makeTempDir();
    let clockMs = 1_800_000_000_000;
    const requests: Array<{ url: string; body: Uint8Array }> = [];
    let nextStatus = 201;

    const manager = new WebPushManager({
      vapidKeyFile: join(dir, "vapid.json"),
      subscriptionsPath: join(dir, "subs.json"),
      cooldownMs: 20_000,
      now: () => clockMs,
      log: () => undefined,
      fetchImpl: (async (input, init) => {
        requests.push({ url: String(input), body: init?.body as Uint8Array });
        return new Response(null, { status: nextStatus });
      }) as typeof fetch,
    });
    await manager.init();

    const phone = makeSubscriberKeypair();
    await manager.subscribe("100.64.0.10", {
      endpoint: "https://web.push.example.test/phone",
      keys: { p256dh: phone.p256dh, auth: phone.auth },
    });

    // Different peer IP receives nothing.
    assert.equal(await manager.notifyIntercept("100.64.0.99", "internal.uga.edu"), 0);
    assert.equal(requests.length, 0);

    // Matching peer IP receives an encrypted push and records the pending target.
    assert.equal(await manager.notifyIntercept("100.64.0.10", "athena.uga.edu"), 1);
    assert.equal(requests.length, 1);
    assert.equal(manager.getPendingTarget("100.64.0.10")?.host, "athena.uga.edu");

    const decrypted = JSON.parse(
      decryptAes128Gcm(Buffer.from(requests[0]!.body), phone).toString("utf8"),
    ) as unknown;
    assert.deepEqual(decrypted, { host: "athena.uga.edu" });

    // Second intercept within cooldown is suppressed.
    clockMs += 5_000;
    assert.equal(await manager.notifyIntercept("100.64.0.10", "elc.uga.edu"), 0);
    assert.equal(requests.length, 1);
    assert.equal(manager.getPendingTarget("100.64.0.10")?.host, "elc.uga.edu");

    // With no usable hostname, the alert still goes out and the earlier target stays.
    clockMs += 25_000;
    assert.equal(await manager.notifyIntercept("100.64.0.10", null), 1);
    assert.deepEqual(
      JSON.parse(decryptAes128Gcm(Buffer.from(requests[1]!.body), phone).toString("utf8")),
      { host: null },
    );
    assert.equal(manager.getPendingTarget("100.64.0.10")?.host, "elc.uga.edu");

    // 410 Gone removes the expired subscription.
    clockMs += 25_000;
    nextStatus = 410;
    assert.equal(await manager.notifyIntercept("100.64.0.10", "elc.uga.edu"), 0);
    assert.equal(manager.hasSubscriptionForPeer("100.64.0.10"), false);
  });
});
