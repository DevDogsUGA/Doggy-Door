import {
  createCipheriv,
  createECDH,
  createPrivateKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

const DEFAULT_VAPID_SUBJECT = "https://github.com/DevDogsUGA/Doggy-Door";
const PUSH_TIMEOUT_MS = 10_000;
const RECORD_SIZE = 4096;

export interface VapidKeys {
  publicKey: string;
  privateKeyPem: string;
  subject: string;
}

export interface PushSubscriptionInput {
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
}

function isErrnoCode(err: unknown, code: string): boolean {
  return typeof err === "object" && err !== null && "code" in err && err.code === code;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function base64UrlEncode(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(text: string): Buffer {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

export function normalizePeerIp(raw: string | undefined): string {
  if (raw === undefined) return "";
  const first = raw.split(",")[0]?.trim() ?? "";
  return first.startsWith("::ffff:") ? first.slice(7) : first;
}

export function generateVapidKeys(subject = DEFAULT_VAPID_SUBJECT): VapidKeys {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string; y?: string };
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("Failed to export P-256 public key coordinates.");
  }
  const rawPub = Buffer.concat([Buffer.from([0x04]), base64UrlDecode(jwk.x), base64UrlDecode(jwk.y)]);
  const privateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  return {
    publicKey: base64UrlEncode(rawPub),
    privateKeyPem,
    subject,
  };
}

export async function ensureVapidKeys(
  keyFile: string,
  subject = DEFAULT_VAPID_SUBJECT,
): Promise<VapidKeys> {
  try {
    const text = await readFile(keyFile, "utf8");
    const parsed = JSON.parse(text) as Partial<VapidKeys>;
    if (
      typeof parsed.publicKey === "string" &&
      parsed.publicKey.length > 0 &&
      typeof parsed.privateKeyPem === "string" &&
      parsed.privateKeyPem.includes("PRIVATE KEY")
    ) {
      return {
        publicKey: parsed.publicKey,
        privateKeyPem: parsed.privateKeyPem,
        subject: typeof parsed.subject === "string" && parsed.subject.length > 0 ? parsed.subject : subject,
      };
    }
    throw new Error("VAPID key file has an invalid format.");
  } catch (err: unknown) {
    if (!isErrnoCode(err, "ENOENT")) {
      throw err instanceof Error ? err : new Error("Could not read VAPID key file.");
    }
  }

  const keys = generateVapidKeys(subject);
  await mkdir(dirname(keyFile), { recursive: true, mode: 0o700 });
  try {
    await writeFile(keyFile, `${JSON.stringify(keys, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    await chmod(keyFile, 0o600);
    return keys;
  } catch (err: unknown) {
    if (isErrnoCode(err, "EEXIST")) {
      return ensureVapidKeys(keyFile, subject);
    }
    throw new Error("Could not create VAPID key file.");
  }
}

/** Builds an RFC 8292 VAPID Authorization header using ES256 (IEEE P1363 signature). */
export function buildVapidAuthHeader(
  endpoint: string,
  keys: VapidKeys,
  nowSec = Math.floor(Date.now() / 1000),
): string {
  const audience = new URL(endpoint).origin;
  const header = base64UrlEncode(Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256" }), "utf8"));
  const payload = base64UrlEncode(
    Buffer.from(
      JSON.stringify({
        aud: audience,
        exp: nowSec + 12 * 3600,
        sub: keys.subject,
      }),
      "utf8",
    ),
  );
  const signingInput = `${header}.${payload}`;
  const privateKey: KeyObject = createPrivateKey(keys.privateKeyPem);
  const sig = cryptoSign("sha256", Buffer.from(signingInput, "utf8"), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `vapid t=${signingInput}.${base64UrlEncode(sig)}, k=${keys.publicKey}`;
}

/** Encrypts a Web Push payload per RFC 8291 and RFC 8188 (aes128gcm). */
export function encryptWebPushPayload(
  plaintext: Buffer,
  p256dhB64Url: string,
  authB64Url: string,
): Buffer {
  const uaPublic = base64UrlDecode(p256dhB64Url);
  const authSecret = base64UrlDecode(authB64Url);
  if (uaPublic.length !== 65 || uaPublic[0] !== 0x04) {
    throw new Error("Invalid subscription p256dh public key.");
  }
  if (authSecret.length !== 16) {
    throw new Error("Invalid subscription auth secret.");
  }

  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey();
  const sharedSecret = ecdh.computeSecret(uaPublic);
  const salt = randomBytes(16);

  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPublic, asPublic]);
  const ikm = Buffer.from(hkdfSync("sha256", sharedSecret, authSecret, keyInfo, 32));

  const cek = Buffer.from(
    hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16),
  );
  const nonce = Buffer.from(
    hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12),
  );

  const paddedPlaintext = Buffer.concat([plaintext, Buffer.from([0x02])]);
  const cipher = createCipheriv("aes-128-gcm", cek, nonce);
  const ciphertext = Buffer.concat([cipher.update(paddedPlaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const header = Buffer.alloc(16 + 4 + 1 + asPublic.length);
  salt.copy(header, 0);
  header.writeUInt32BE(RECORD_SIZE, 16);
  header.writeUInt8(asPublic.length, 20);
  asPublic.copy(header, 21);

  return Buffer.concat([header, ciphertext, tag]);
}

export function validatePushSubscription(input: unknown): PushSubscriptionInput {
  if (!isPlainObject(input)) {
    throw new Error("Push subscription must be a JSON object.");
  }
  const endpoint = typeof input.endpoint === "string" ? input.endpoint.trim() : "";
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(endpoint);
  } catch {
    throw new Error("Push subscription endpoint must be a valid HTTPS URL.");
  }
  if (parsedUrl.protocol !== "https:") {
    throw new Error("Push subscription endpoint must use HTTPS.");
  }
  if (!isPlainObject(input.keys)) {
    throw new Error("Push subscription keys are required.");
  }
  const p256dh = typeof input.keys.p256dh === "string" ? input.keys.p256dh.trim() : "";
  const auth = typeof input.keys.auth === "string" ? input.keys.auth.trim() : "";
  const rawPub = base64UrlDecode(p256dh);
  const rawAuth = base64UrlDecode(auth);
  if (rawPub.length !== 65 || rawPub[0] !== 0x04) {
    throw new Error("Push subscription p256dh key is invalid.");
  }
  if (rawAuth.length !== 16) {
    throw new Error("Push subscription auth secret is invalid.");
  }
  return { endpoint, keys: { p256dh, auth } };
}

// The endpoint comes from the browser, so the server may only contact known push services.
const PUSH_SERVICES =
  /^(?:web\.push\.apple\.com|fcm\.googleapis\.com|jmt17\.google\.com|updates\.push\.services\.mozilla\.com|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.notify\.windows\.com)$/;

export function isKnownPushService(endpoint: string): boolean {
  const url = new URL(endpoint);
  return url.port === "" && url.username === "" && url.password === "" && PUSH_SERVICES.test(url.hostname);
}

/** Encrypts and sends one push. Returns the HTTP status of the push service. */
export async function sendWebPush(
  keys: VapidKeys,
  subscription: PushSubscriptionInput,
  payload: unknown,
  fetchImpl: typeof fetch = fetch,
  nowMs = Date.now(),
): Promise<number> {
  const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
  const encrypted = encryptWebPushPayload(plaintext, subscription.keys.p256dh, subscription.keys.auth);
  const response = await fetchImpl(subscription.endpoint, {
    method: "POST",
    headers: {
      Authorization: buildVapidAuthHeader(subscription.endpoint, keys, Math.floor(nowMs / 1000)),
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: "60",
      Urgency: "high",
    },
    body: new Uint8Array(encrypted),
    redirect: "error",
    signal: AbortSignal.timeout(PUSH_TIMEOUT_MS),
  });
  await response.body?.cancel();
  return response.status;
}
