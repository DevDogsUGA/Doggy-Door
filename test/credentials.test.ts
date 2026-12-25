import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import { CredentialStore, ensureCredentialKey, parseCredentialKey } from "../src/credentials.ts";

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "doggy-door-creds-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      await rm(dir, { recursive: true, force: true });
    }
  }
});

describe("parseCredentialKey", () => {
  it("accepts 32 raw bytes, 64 hex chars, and 32-byte base64", () => {
    const raw = randomBytes(32);
    assert.deepEqual(parseCredentialKey(raw), raw);
    assert.deepEqual(parseCredentialKey(Buffer.from(`${raw.toString("hex")}\n`, "utf8")), raw);
    assert.deepEqual(parseCredentialKey(Buffer.from(`${raw.toString("base64")}\n`, "utf8")), raw);
  });

  it("rejects short or malformed keys", () => {
    assert.throws(() => parseCredentialKey(Buffer.from("too-short", "utf8")));
  });
});

describe("ensureCredentialKey", () => {
  it("generates a 32-byte hex key at mode 0600 on first call and keeps it unchanged", async () => {
    const dir = await makeTempDir();
    const keyFile = join(dir, "secrets", "cred.key");

    const first = await ensureCredentialKey(keyFile);
    assert.equal(first.length, 32);
    const info = await stat(keyFile);
    assert.equal(info.mode & 0o777, 0o600);

    const second = await ensureCredentialKey(keyFile);
    assert.deepEqual(second, first);
  });

  it("reads an existing key without modifying it", async () => {
    const dir = await makeTempDir();
    const keyFile = join(dir, "cred.key");
    const preset = randomBytes(32);
    await writeFile(keyFile, preset, { mode: 0o600 });

    const loaded = await ensureCredentialKey(keyFile);
    assert.deepEqual(loaded, preset);
  });
});

describe("CredentialStore", () => {
  it("rejects empty keyFile or credentialsPath", () => {
    assert.throws(() => new CredentialStore({ keyFile: "", credentialsPath: "/tmp/c.enc" }));
    assert.throws(() => new CredentialStore({ keyFile: "/tmp/k", credentialsPath: "" }));
  });

  it("auto-generates the key on startup, encrypts credentials at mode 0600, and stores no plaintext", async () => {
    const dir = await makeTempDir();
    const keyFile = join(dir, "secrets", "cred.key");
    const credentialsPath = join(dir, "data", "credentials.enc");

    const store = new CredentialStore({ keyFile, credentialsPath });
    await store.ensureKey();
    assert.deepEqual(await store.getSummary(), {
      enabled: true,
      saved: false,
      username: null,
      duoMode: "push",
      updatedAt: null,
    });

    const summary = await store.save({ username: "alice@example.test", password: "correct-horse-battery" });
    assert.equal(summary.enabled, true);
    assert.equal(summary.saved, true);
    assert.equal(summary.username, "alice@example.test");
    assert.ok(summary.updatedAt);

    const onDisk = await readFile(credentialsPath, "utf8");
    assert.equal(onDisk.includes("correct-horse-battery"), false);
    assert.equal(onDisk.includes("alice@example.test"), false);

    const info = await stat(credentialsPath);
    assert.equal(info.mode & 0o777, 0o600);

    const loaded = await store.load();
    assert.equal(loaded?.username, "alice@example.test");
    assert.equal(loaded?.password, "correct-horse-battery");
  });

  it("round-trips the Duo mode and defaults to push", async () => {
    const dir = await makeTempDir();
    const store = new CredentialStore({
      keyFile: join(dir, "cred.key"),
      credentialsPath: join(dir, "credentials.enc"),
    });
    await store.save({ username: "alice", password: "pw", duoMode: "verified_push" });
    assert.equal((await store.load())?.duoMode, "verified_push");
    assert.equal((await store.getSummary()).duoMode, "verified_push");
    await store.save({ username: "alice", password: "pw" });
    assert.equal((await store.load())?.duoMode, "push");
  });

  it("rejects tampered ciphertext and wrong keys without leaking secrets", async () => {
    const dir = await makeTempDir();
    const keyFile = join(dir, "cred.key");
    const wrongKeyFile = join(dir, "wrong.key");
    const credentialsPath = join(dir, "credentials.enc");
    await writeFile(keyFile, randomBytes(32), { mode: 0o600 });
    await writeFile(wrongKeyFile, randomBytes(32), { mode: 0o600 });

    const store = new CredentialStore({ keyFile, credentialsPath });
    await store.save({ username: "alice", password: "super-secret-password" });

    const wrongStore = new CredentialStore({ keyFile: wrongKeyFile, credentialsPath });
    await assert.rejects(
      () => wrongStore.load(),
      (err: unknown) => err instanceof Error && !err.message.includes("super-secret-password"),
    );

    const parsed = JSON.parse(await readFile(credentialsPath, "utf8")) as Record<string, string>;
    const rawCipher = Buffer.from(parsed.ciphertext ?? "", "base64");
    rawCipher[0] = (rawCipher[0] ?? 0) ^ 0xff;
    parsed.ciphertext = rawCipher.toString("base64");
    await writeFile(credentialsPath, JSON.stringify(parsed), { mode: 0o600 });

    await assert.rejects(() => store.load(), /decrypt/i);
  });

  it("clears saved credentials cleanly even when already absent", async () => {
    const dir = await makeTempDir();
    const keyFile = join(dir, "cred.key");
    const credentialsPath = join(dir, "credentials.enc");

    const store = new CredentialStore({ keyFile, credentialsPath });
    await store.save({ username: "alice", password: "pw" });
    const cleared = await store.clear();
    assert.deepEqual(cleared, { enabled: true, saved: false, username: null, duoMode: "push", updatedAt: null });
    assert.equal(await store.load(), null);

    const clearedAgain = await store.clear();
    assert.equal(clearedAgain.saved, false);
  });
});
