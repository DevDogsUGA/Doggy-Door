import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { chmod, mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { DEFAULT_DUO_MODE, isDuoMode, type DuoMode, type SavedCredentialsSummary } from "./types.ts";

const ENVELOPE_VERSION = 1;
const ALGORITHM = "aes-256-gcm";
const AAD = Buffer.from("doggy-door:credentials:v1", "utf8");
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export const DEFAULT_CREDENTIAL_KEY_FILE = "/run/secrets/cred.key";

export interface StoredCredentials {
  username: string;
  password: string;
  duoMode: DuoMode;
  updatedAt: string;
}

interface EncryptedEnvelope {
  version: number;
  alg: string;
  iv: string;
  tag: string;
  ciphertext: string;
  updatedAt: string;
}

export interface CredentialStoreOptions {
  keyFile: string;
  credentialsPath: string;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return typeof err === "object" && err !== null && "code" in err && err.code === code;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Parses a 32-byte encryption key from raw bytes, 64 hex characters, or base64. */
export function parseCredentialKey(raw: Buffer): Buffer {
  if (raw.length === KEY_BYTES) {
    return Buffer.from(raw);
  }
  const text = raw.toString("utf8").trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    return Buffer.from(text, "hex");
  }
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
    const decoded = Buffer.from(text, "base64");
    if (decoded.length === KEY_BYTES) {
      return decoded;
    }
  }
  throw new Error("Credential key file must contain 32 raw bytes, 64 hex characters, or 32-byte base64.");
}

export async function loadCredentialKey(keyFile: string): Promise<Buffer> {
  let raw: Buffer;
  try {
    raw = await readFile(keyFile);
  } catch (err: unknown) {
    const code = typeof err === "object" && err !== null && "code" in err ? String(err.code) : "ERR";
    throw new Error(`Could not read credential key file (${code}).`);
  }
  return parseCredentialKey(raw);
}

/** Loads the key file if present, or creates a new 32-byte mode 0600 key once when absent. */
export async function ensureCredentialKey(keyFile: string): Promise<Buffer> {
  try {
    const raw = await readFile(keyFile);
    return parseCredentialKey(raw);
  } catch (err: unknown) {
    if (!isErrnoCode(err, "ENOENT")) {
      const code = typeof err === "object" && err !== null && "code" in err ? String(err.code) : "ERR";
      throw new Error(`Could not read credential key file (${code}).`);
    }
  }

  const key = randomBytes(KEY_BYTES);
  const dir = dirname(keyFile);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  try {
    await writeFile(keyFile, `${key.toString("hex")}\n`, { flag: "wx", mode: 0o600 });
    await chmod(keyFile, 0o600);
    return key;
  } catch (err: unknown) {
    if (isErrnoCode(err, "EEXIST")) {
      return loadCredentialKey(keyFile);
    }
    const code = typeof err === "object" && err !== null && "code" in err ? String(err.code) : "ERR";
    throw new Error(`Could not create credential key file (${code}).`);
  }
}

export class CredentialStore {
  readonly #keyFile: string;
  readonly #credentialsPath: string;

  constructor(options: CredentialStoreOptions) {
    const keyFile = options.keyFile.trim();
    const credentialsPath = options.credentialsPath.trim();
    if (keyFile.length === 0) {
      throw new Error("CREDENTIAL_KEY_FILE must not be empty.");
    }
    if (credentialsPath.length === 0) {
      throw new Error("CREDENTIALS_PATH must not be empty.");
    }
    this.#keyFile = keyFile;
    this.#credentialsPath = credentialsPath;
  }

  async ensureKey(): Promise<void> {
    await ensureCredentialKey(this.#keyFile);
  }

  async load(): Promise<StoredCredentials | null> {
    let text: string;
    try {
      text = await readFile(this.#credentialsPath, "utf8");
    } catch (err: unknown) {
      if (isErrnoCode(err, "ENOENT")) return null;
      throw new Error("Could not read saved credentials file.");
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      throw new Error("Saved credentials file is not valid JSON.");
    }
    if (!isPlainObject(parsed)) {
      throw new Error("Saved credentials file has an invalid format.");
    }

    const envelope = parsed as Partial<EncryptedEnvelope>;
    if (
      envelope.version !== ENVELOPE_VERSION ||
      envelope.alg !== ALGORITHM ||
      typeof envelope.iv !== "string" ||
      typeof envelope.tag !== "string" ||
      typeof envelope.ciphertext !== "string" ||
      typeof envelope.updatedAt !== "string"
    ) {
      throw new Error("Saved credentials file has an unsupported envelope.");
    }

    const iv = Buffer.from(envelope.iv, "base64");
    const tag = Buffer.from(envelope.tag, "base64");
    const ciphertext = Buffer.from(envelope.ciphertext, "base64");
    if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
      throw new Error("Saved credentials envelope has an invalid IV or authentication tag.");
    }

    const key = await loadCredentialKey(this.#keyFile);
    let plaintext: string;
    try {
      const decipher = createDecipheriv(ALGORITHM, key, iv);
      decipher.setAAD(AAD);
      decipher.setAuthTag(tag);
      const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      plaintext = decrypted.toString("utf8");
    } catch {
      throw new Error("Could not decrypt saved credentials.");
    }

    let payload: unknown;
    try {
      payload = JSON.parse(plaintext) as unknown;
    } catch {
      throw new Error("Decrypted credentials payload is invalid.");
    }
    if (
      !isPlainObject(payload) ||
      typeof payload.username !== "string" ||
      typeof payload.password !== "string" ||
      payload.username.trim().length === 0 ||
      payload.password.length === 0
    ) {
      throw new Error("Decrypted credentials payload is missing required fields.");
    }

    return {
      username: payload.username.trim(),
      password: payload.password,
      // Files saved before Duo modes existed have no duoMode field.
      duoMode: isDuoMode(payload.duoMode) ? payload.duoMode : DEFAULT_DUO_MODE,
      updatedAt: envelope.updatedAt,
    };
  }

  async save(credentials: {
    username: string;
    password: string;
    duoMode?: DuoMode;
  }): Promise<SavedCredentialsSummary> {
    const duoMode = credentials.duoMode ?? DEFAULT_DUO_MODE;
    const username = credentials.username.trim();
    const password = credentials.password;
    if (username.length === 0 || password.length === 0) {
      throw new Error("Username and password are required to save credentials.");
    }

    const key = await ensureCredentialKey(this.#keyFile);
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(ALGORITHM, key, iv);
    cipher.setAAD(AAD);
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify({ username, password, duoMode }), "utf8"),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();
    const updatedAt = new Date().toISOString();

    const envelope: EncryptedEnvelope = {
      version: ENVELOPE_VERSION,
      alg: ALGORITHM,
      iv: iv.toString("base64"),
      tag: tag.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      updatedAt,
    };

    const dir = dirname(this.#credentialsPath);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const tempPath = `${this.#credentialsPath}.tmp.${randomBytes(6).toString("hex")}`;
    await writeFile(tempPath, `${JSON.stringify(envelope, null, 2)}\n`, { mode: 0o600 });
    try {
      await chmod(tempPath, 0o600);
      await rename(tempPath, this.#credentialsPath);
    } catch (err: unknown) {
      await unlink(tempPath).catch(() => undefined);
      throw err;
    }

    return {
      enabled: true,
      saved: true,
      username,
      duoMode,
      updatedAt,
    };
  }

  async clear(): Promise<SavedCredentialsSummary> {
    try {
      await unlink(this.#credentialsPath);
    } catch (err: unknown) {
      if (!isErrnoCode(err, "ENOENT")) {
        throw new Error("Could not remove saved credentials file.");
      }
    }
    return {
      enabled: true,
      saved: false,
      username: null,
      duoMode: DEFAULT_DUO_MODE,
      updatedAt: null,
    };
  }

  async getSummary(): Promise<SavedCredentialsSummary> {
    const loaded = await this.load();
    if (loaded === null) {
      return { enabled: true, saved: false, username: null, duoMode: DEFAULT_DUO_MODE, updatedAt: null };
    }
    return {
      enabled: true,
      saved: true,
      username: loaded.username,
      duoMode: loaded.duoMode,
      updatedAt: loaded.updatedAt,
    };
  }
}
