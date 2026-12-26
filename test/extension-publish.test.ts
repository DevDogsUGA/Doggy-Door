import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createPublicKey, createVerify, generateKeyPairSync, createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { FIREFOX_ID, Redactor, SETTINGS } from "../scripts/extension-publish.ts";
import type { Store } from "../scripts/extension-publish.ts";

// Runs the real script in its own process against a local server that plays the store.
const SCRIPT = fileURLToPath(new URL("../scripts/extension-publish.ts", import.meta.url));
const VERSION = "1.2.3";
const PACKAGE = Buffer.from("PK package bytes");
const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
});
const ACCESS_TOKEN = "ya29.stub-access-token-0123456789";
const ENV = {
  CHROME_SERVICE_ACCOUNT_EMAIL: "release@stub-project.iam.gserviceaccount.com",
  CHROME_PRIVATE_KEY: privateKey,
  CHROME_PUBLISHER_ID: "publisher-1",
  CHROME_EXTENSION_ID: "abcdefghijklmnopabcdefghijklmnop",
  EDGE_CLIENT_ID: "edge-client-6f1d2c3b4a59",
  EDGE_API_KEY: "edge-key/with+signs=0123456789",
  EDGE_PRODUCT_ID: "d34f98f5-f9b7-42b1-bebb-98707202b21d",
  EDGE_EXTENSION_ID: "ponmlkjihgfedcbaponmlkjihgfedcba",
  AMO_JWT_ISSUER: "user:12345678:901",
  AMO_JWT_SECRET: "amo-secret-0123456789abcdef0123456789abcdef",
};

interface Seen {
  route: string;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}
interface Reply {
  status?: number;
  json?: unknown;
  text?: string;
  location?: string;
  hang?: boolean;
}
/** A list answers one call after the other and repeats its last entry. */
type Route = Reply | Reply[] | ((seen: Seen) => Reply);
type Routes = Record<string, Route>;

const CHROME = `/chrome/v2/publishers/${ENV.CHROME_PUBLISHER_ID}/items/${ENV.CHROME_EXTENSION_ID}`;
const CHROME_UPLOAD = `POST ${CHROME.replace("/chrome/", "/chrome/upload/")}:upload`;
const CHROME_STATUS = `GET ${CHROME}:fetchStatus`;
const CHROME_PUBLISH = `POST ${CHROME}:publish`;
const EDGE = `/edge/v1/products/${ENV.EDGE_PRODUCT_ID}/submissions`;
const EDGE_UPLOAD = `POST ${EDGE}/draft/package`;
const EDGE_PUBLISH = `POST ${EDGE}`;
const EDGE_UPLOAD_STATUS = `GET ${EDGE}/draft/package/operations/op-1`;
const EDGE_PUBLISH_STATUS = `GET ${EDGE}/operations/op-2`;
const EDGE_VERSION = "GET /edge-updates";
const AMO = `/firefox/api/v5/addons/addon/${encodeURIComponent(FIREFOX_ID)}/versions/`;
const AMO_VERSION = `GET ${AMO}v${VERSION}/`;
const AMO_UPLOAD = "POST /firefox/api/v5/addons/upload/";
const AMO_CHECK = "GET /firefox/api/v5/addons/upload/uuid-1/";
const AMO_CREATE = `POST ${AMO}`;

const revision = (state: string, crxVersion: string): object => ({ state, distributionChannels: [{ deployPercentage: 100, crxVersion }] });
const gupdate = (version: string): string =>
  `<gupdate protocol="2.0"><app appid="${ENV.EDGE_EXTENSION_ID}" status="ok"><updatecheck status="ok" codebase="http://x/?a=1" version="${version}" /></app></gupdate>`;
const edgeFailure = (errorCode: string, message = "Error Message."): Reply => ({ json: { status: "Failed", message, errorCode, errors: ["detail"] } });

/** The answers of a store that accepts a new version. */
const SUCCESS: Record<Store, Routes> = {
  chrome: {
    "POST /google": { json: { access_token: ACCESS_TOKEN, expires_in: 3600 } },
    [CHROME_STATUS]: [
      { json: { publishedItemRevisionStatus: revision("PUBLISHED", "1.2.2") } },
      { json: { lastAsyncUploadState: "IN_PROGRESS" } },
      { json: { lastAsyncUploadState: "SUCCEEDED" } },
    ],
    [CHROME_UPLOAD]: { json: { uploadState: "IN_PROGRESS" } },
    [CHROME_PUBLISH]: { json: { state: "PENDING_REVIEW" } },
  },
  edge: {
    [EDGE_VERSION]: { text: gupdate("1.2.2") },
    [EDGE_UPLOAD]: { status: 202, location: "op-1" },
    [EDGE_UPLOAD_STATUS]: [{ json: { status: "InProgress" } }, { json: { status: "Succeeded" } }],
    [EDGE_PUBLISH]: { status: 202, location: "op-2" },
    [EDGE_PUBLISH_STATUS]: { json: { status: "Succeeded" } },
  },
  firefox: {
    [AMO_VERSION]: { status: 404, json: { detail: "Not found." } },
    [AMO_UPLOAD]: { status: 201, json: { uuid: "uuid-1", processed: false } },
    [AMO_CHECK]: [{ json: { processed: false } }, { json: { processed: true, valid: true } }],
    [AMO_CREATE]: { status: 201, json: { version: VERSION, file: { status: "unreviewed" } } },
  },
};

const SECRETS = [...Object.values(SETTINGS).flatMap(({ secrets }) => secrets).map((name) => ENV[name]), ACCESS_TOKEN]
  // The first and last line of a PEM key are the same in every key.
  .map((secret) => secret.replace(/-----[A-Z ]+-----/g, ""));
/** Every 16 characters of a credential count as a leak, so a cut or wrapped copy fails too. */
function leaks({ output, summary, seen }: { output: string; summary: string; seen: Seen[] }): boolean {
  const signed = seen.flatMap(({ headers, body }) => [
    headers.authorization?.split(" ")[1] ?? "",
    new URLSearchParams(body.toString()).get("assertion") ?? "",
  ]);
  return [...SECRETS, ...signed].some((secret) =>
    [secret, JSON.stringify(secret), encodeURIComponent(secret), Buffer.from(secret).toString("base64")].some((form) =>
      Array.from({ length: form.length - 15 }, (_, i) => form.slice(i, i + 16)).some((piece) => (output + summary).includes(piece)),
    ),
  );
}

let dir = "";
before(() => {
  dir = mkdtempSync(join(tmpdir(), "extension-publish-"));
  writeFileSync(join(dir, "package.zip"), PACKAGE);
});
after(() => rmSync(dir, { recursive: true, force: true }));

let runs = 0;
async function run(
  store: Store,
  changes: Routes = {},
  { env = ENV, script = SCRIPT, options = {} }: { env?: NodeJS.ProcessEnv; script?: string; options?: Record<string, unknown> } = {},
): Promise<{ code: number | null; output: string; summary: string; seen: Seen[] }> {
  const routes = { ...SUCCESS[store], ...changes };
  const seen: Seen[] = [];
  const counts = new Map<string, number>();
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const route = `${req.method} ${req.url?.split("?")[0]}`;
      const entry: Seen = { route, headers: req.headers, body: Buffer.concat(chunks) };
      seen.push(entry);
      const count = counts.get(route) ?? 0;
      counts.set(route, count + 1);
      const rule = routes[route];
      const reply = typeof rule === "function" ? rule(entry) : Array.isArray(rule) ? rule[Math.min(count, rule.length - 1)] : rule;
      if (reply?.hang) return;
      res.writeHead(reply ? (reply.status ?? 200) : 418, reply?.location ? { Location: reply.location } : {});
      res.end(reply ? (reply.text ?? JSON.stringify(reply.json ?? {})) : `no route for ${route}`);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(typeof address === "object" && address !== null);
  const base = `http://127.0.0.1:${address.port}`;
  const overrides = {
    chrome: `${base}/chrome`,
    google: `${base}/google`,
    edge: `${base}/edge`,
    edgeUpdates: `${base}/edge-updates`,
    firefox: `${base}/firefox`,
    pollMs: 1,
    ...options,
  };
  const summaryFile = join(dir, `summary-${runs++}`);
  writeFileSync(summaryFile, "");
  const args = JSON.stringify([store, VERSION, join(dir, "package.zip")]);
  const code = `const { main } = await import(${JSON.stringify(script)}); process.exitCode = await main(${args}, process.env, ${JSON.stringify(overrides)});`;
  try {
    const child = spawn(process.execPath, ["--input-type=module", "-e", code], {
      env: { PATH: process.env.PATH, HOME: dir, GITHUB_STEP_SUMMARY: summaryFile, ...env },
    });
    let output = "";
    child.stdout.on("data", (chunk) => (output += String(chunk)));
    child.stderr.on("data", (chunk) => (output += String(chunk)));
    const exit = await new Promise<number | null>((resolve) => child.on("close", resolve));
    return { code: exit, output, summary: readFileSync(summaryFile, "utf8"), seen };
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

async function expect(kind: RegExp, code: number, ...args: Parameters<typeof run>): Promise<Awaited<ReturnType<typeof run>>> {
  const result = await run(...args);
  assert.match(result.output, kind);
  assert.equal(result.code, code, result.output);
  assert.equal(leaks(result), false, "the output holds a credential");
  assert.match(result.summary, /^- [\w -]+: [\w ]+\. `[^`]+`\n$/, "the text from the store is code");
  assert.match(result.summary.replaceAll("`", ""), kind);
  assert.doesNotMatch(result.output, /\n\s+at |UnhandledPromise/, "the script must not crash");
  return result;
}

const posts = (seen: Seen[]): string[] => seen.map(({ route }) => route).filter((route) => route.startsWith("POST") && route !== "POST /google");
function claims(token: string): { input: string; signature: Buffer; payload: Record<string, unknown> } {
  const [head = "", body = "", signature = ""] = token.split(".");
  return { input: `${head}.${body}`, signature: Buffer.from(signature, "base64url"), payload: JSON.parse(Buffer.from(body, "base64url").toString()) };
}

describe("publishing the extension", { concurrency: true }, () => {
  it("submits a new version to Chrome", async () => {
    const { seen } = await expect(/Chrome Web Store: submitted\. Version 1\.2\.3 is submitted, state PENDING_REVIEW/, 0, "chrome");
    assert.deepEqual(posts(seen), [CHROME_UPLOAD, CHROME_PUBLISH]);
    const upload = seen.find(({ route }) => route === CHROME_UPLOAD);
    assert.ok(upload);
    assert.ok(upload.body.equals(PACKAGE));
    assert.equal(upload.headers.authorization, `Bearer ${ACCESS_TOKEN}`);

    const grant = new URLSearchParams(seen[0]?.body.toString());
    assert.equal(grant.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
    const { input, signature, payload } = claims(grant.get("assertion") ?? "");
    assert.ok(createVerify("sha256").update(input).verify(createPublicKey(publicKey), signature));
    assert.equal(payload.iss, ENV.CHROME_SERVICE_ACCOUNT_EMAIL);
    assert.equal(payload.scope, "https://www.googleapis.com/auth/chromewebstore");
    assert.equal(payload.aud, "https://oauth2.googleapis.com/token");
  });

  it("accepts a Chrome key with written-out line breaks", async () => {
    await expect(/submitted/, 0, "chrome", {}, { env: { ...ENV, CHROME_PRIVATE_KEY: privateKey.replaceAll("\n", "\\n") } });
  });

  it("submits a new version to Edge", async () => {
    const { seen } = await expect(/Microsoft Edge Add-ons: submitted/, 0, "edge");
    assert.deepEqual(posts(seen), [EDGE_UPLOAD, EDGE_PUBLISH]);
    const upload = seen.find(({ route }) => route === EDGE_UPLOAD);
    assert.ok(upload);
    assert.ok(upload.body.equals(PACKAGE));
    assert.equal(upload.headers.authorization, `ApiKey ${ENV.EDGE_API_KEY}`);
    assert.equal(upload.headers["x-clientid"], ENV.EDGE_CLIENT_ID);
    assert.equal(upload.headers["content-type"], "application/zip");
    const submission = seen.find(({ route }) => route === EDGE_PUBLISH);
    assert.ok(submission);
    assert.equal(submission.headers.authorization, `ApiKey ${ENV.EDGE_API_KEY}`);
    assert.equal(submission.headers["x-clientid"], ENV.EDGE_CLIENT_ID);
    assert.equal(submission.headers["content-type"], "application/json");
    const body: unknown = JSON.parse(submission.body.toString());
    assert.ok(typeof body === "object" && body !== null && "notes" in body);
    assert.deepEqual(Object.keys(body), ["notes"]);
    assert.match(String(body.notes), /DevDogsUGA\/Doggy-Door/);
    const lookup = seen.find(({ route }) => route === EDGE_VERSION);
    assert.equal(lookup?.headers.authorization, undefined, "the public lookup gets no credential");
  });

  it("submits to Edge when the published version is unknown", async () => {
    await expect(/submitted/, 0, "edge", { [EDGE_VERSION]: { status: 500 } });
  });

  it("submits a new version to Firefox", async () => {
    const { seen } = await expect(/Firefox Add-ons: submitted\. Version 1\.2\.3 is submitted, state unreviewed/, 0, "firefox");
    assert.deepEqual(posts(seen), [AMO_UPLOAD, AMO_CREATE]);
    const upload = seen.find(({ route }) => route === AMO_UPLOAD);
    assert.ok(upload);
    assert.ok(upload.body.includes(PACKAGE));
    assert.match(upload.body.toString(), /name="channel"\r\n\r\nlisted\r\n/);
    assert.equal(JSON.parse(String(seen.at(-1)?.body)).upload, "uuid-1");
    const tokens = seen.map(({ headers }) => String(headers.authorization).replace(/^JWT /, ""));
    assert.equal(new Set(tokens.map((token) => claims(token).payload.jti)).size, seen.length);
    for (const token of tokens) {
      const { input, signature, payload } = claims(token);
      assert.ok(createHmac("sha256", ENV.AMO_JWT_SECRET).update(input).digest().equals(signature));
      assert.equal(payload.iss, ENV.AMO_JWT_ISSUER);
      assert.ok(Number(payload.exp) - Number(payload.iat) <= 300);
    }
  });

  const published: [string, Store, Routes][] = [
    ["Chrome has published", "chrome", { [CHROME_STATUS]: { json: { publishedItemRevisionStatus: revision("PUBLISHED", VERSION) } } }],
    ["Chrome is reviewing", "chrome", { [CHROME_STATUS]: { json: { submittedItemRevisionStatus: revision("PENDING_REVIEW", VERSION) } } }],
    ["Edge has published", "edge", { [EDGE_VERSION]: { text: gupdate(VERSION) } }],
    ["Firefox has published", "firefox", { [AMO_VERSION]: { json: { version: VERSION, file: { status: "public" } } } }],
    ["Firefox is reviewing", "firefox", { [AMO_VERSION]: { json: { version: VERSION, file: { status: "unreviewed" } } } }],
  ];
  for (const [name, store, routes] of published) {
    it(`uploads nothing when ${name} the version`, async () => {
      const { seen } = await expect(/nothing to do/, 0, store, routes);
      assert.deepEqual(posts(seen), []);
    });
  }

  it("does not fail when Edge says that the package is unchanged", async () => {
    await expect(/nothing to do/, 0, "edge", { [EDGE_PUBLISH_STATUS]: edgeFailure("NoModulesUpdated") });
  });

  it("asks for a check when Edge is reviewing a submission that it does not name", async () => {
    for (const route of [EDGE_UPLOAD_STATUS, EDGE_PUBLISH_STATUS]) {
      const { output } = await expect(/check by hand/, 0, "edge", { [route]: edgeFailure("InProgressSubmission") });
      assert.match(output, /^::warning::/m);
    }
  });

  it("sends a version again after Chrome rejected it", async () => {
    await expect(/submitted/, 0, "chrome", {
      [CHROME_STATUS]: { json: { submittedItemRevisionStatus: revision("REJECTED", VERSION) } },
      [CHROME_UPLOAD]: { json: { uploadState: "SUCCEEDED", crxVersion: VERSION } },
    });
  });

  const rejected: [string, Store, Routes, RegExp][] = [
    ["Chrome refuses the upload", "chrome", { [CHROME_UPLOAD]: { status: 400, json: { error: { message: "Invalid manifest" } } } }, /HTTP 400.*Invalid manifest/],
    ["Chrome fails the upload", "chrome", { [CHROME_UPLOAD]: { json: { uploadState: "FAILED" } } }, /rejected the package, upload state FAILED/],
    [
      "Chrome fails the upload later", "chrome",
      { [CHROME_STATUS]: [{ json: {} }, { json: { lastAsyncUploadState: "IN_PROGRESS" } }, { json: { lastAsyncUploadState: "FAILED", itemId: "last answer" } }] },
      /upload state FAILED\. The store said: .*last answer/,
    ],
    ["Chrome rejects the submission", "chrome", { [CHROME_PUBLISH]: { json: { state: "REJECTED" } } }, /state REJECTED/],
    ["Chrome cancels the submission", "chrome", { [CHROME_PUBLISH]: { json: { state: "CANCELLED" } } }, /state CANCELLED/],
    [
      "Chrome has the version in an unknown state", "chrome",
      { [CHROME_STATUS]: { json: { submittedItemRevisionStatus: revision("ITEM_STATE_UNSPECIFIED", VERSION) } } },
      /unknown state ITEM_STATE_UNSPECIFIED/,
    ],
    ["Edge only mentions another error code in its text", "edge", { [EDGE_UPLOAD_STATUS]: edgeFailure("BadPackage", "Not InProgressSubmission") }, /BadPackage/],
    ["Edge only mentions an unchanged package in its text", "edge", { [EDGE_PUBLISH_STATUS]: edgeFailure("Other", "Not NoModulesUpdated") }, /Other/],
    ["Firefox disables the new version", "firefox", { [AMO_CREATE]: { status: 201, json: { file: { status: "disabled" } } } }, /Raise the version/],
    ["Firefox refuses the submission", "firefox", { [AMO_CREATE]: { status: 400, json: { version: ["Too low"] } } }, /HTTP 400.*Too low/],
    ["Edge rejects the package", "edge", { [EDGE_UPLOAD_STATUS]: edgeFailure("BadPackage", "Bad manifest") }, /rejected the package.*Bad manifest/],
    ["Edge refuses the submission", "edge", { [EDGE_PUBLISH_STATUS]: edgeFailure("SubmissionValidationError") }, /SubmissionValidationError/],
    [
      "Firefox rejects the package", "firefox",
      { [AMO_CHECK]: { json: { processed: true, valid: false, validation: { messages: [{ type: "warning", message: "W1" }, { type: "error", message: "Bad ID" }] } } } },
      /rejected the package: Bad ID/,
    ],
    ["Firefox has rejected the version before", "firefox", { [AMO_VERSION]: { json: { file: { status: "disabled" } } } }, /Raise the version/],
  ];
  for (const [name, store, routes, reason] of rejected) {
    it(`fails when ${name}`, async () => {
      const { output } = await expect(/FAILED/, 1, store, routes);
      assert.match(output, reason);
      assert.match(output, /^::error::/m);
      assert.doesNotMatch(output, /may have reached/, "a clear refusal needs no check");
    });
  }

  // The store took the request or may have taken it, but its answer does not say so.
  const doubtful: [string, Store, Routes][] = [
    ["Chrome answers with an unspecified state", "chrome", { [CHROME_PUBLISH]: { json: { state: "ITEM_STATE_UNSPECIFIED" } } }],
    ["Chrome answers without a state", "chrome", { [CHROME_PUBLISH]: { json: {} } }],
    ["Chrome answers with a page", "chrome", { [CHROME_PUBLISH]: { text: "<html>Hello</html>" } }],
    ["Chrome has a server error", "chrome", { [CHROME_PUBLISH]: { status: 503, text: "busy" } }],
    ["Edge has a server error", "edge", { [EDGE_PUBLISH]: { status: 500 } }],
    ["Edge does not name the operation", "edge", { [EDGE_PUBLISH]: { status: 202 } }],
    ["Edge does not show the result", "edge", { [EDGE_PUBLISH_STATUS]: { status: 401 } }],
    ["Edge answers without a status", "edge", { [EDGE_PUBLISH_STATUS]: { json: { id: "op-2", message: "Please contact support" } } }],
    ["Firefox answers without a state", "firefox", { [AMO_CREATE]: { status: 201, json: { version: VERSION } } }],
    ["Firefox answers with an unknown state", "firefox", { [AMO_CREATE]: { status: 201, json: { file: { status: "nominated" } } } }],
    ["Firefox answers with a page", "firefox", { [AMO_CREATE]: { text: "<html>Hello</html>" } }],
  ];
  for (const [name, store, routes] of doubtful) {
    it(`fails and asks for a check of the store when ${name}`, async () => {
      await expect(/FAILED.*The submission may have reached the store\. Check the store/, 1, store, routes);
    });
  }
  for (const [store, route] of [["chrome", CHROME_PUBLISH], ["edge", EDGE_PUBLISH], ["firefox", AMO_CREATE]] as const) {
    it(`asks for a check of the store when the answer to a submission to ${store} is lost`, async () => {
      // The limit also counts for the requests before, so it leaves room for a busy machine.
      await expect(/FAILED.*no answer within 3 seconds.*may have reached the store/, 1, store, { [route]: { hang: true } }, { options: { requestMs: 3000 } });
    });
  }

  for (const [name, reply] of [
    ["a page", { text: "<html>Maintenance</html>" }],
    ["no state", { json: { version: VERSION } }],
    ["an unknown state", { json: { file: { status: "nominated" } } }],
  ] satisfies [string, Reply][]) {
    it(`uploads nothing and fails when Firefox answers the version lookup with ${name}`, async () => {
      const { seen, output } = await expect(/FAILED/, 1, "firefox", { [AMO_VERSION]: reply });
      assert.deepEqual(posts(seen), []);
      assert.doesNotMatch(output, /may have reached/);
    });
  }

  it("hides the email of the service account but not other text with parts of it", () => {
    const redactor = new Redactor();
    redactor.add(ENV.CHROME_SERVICE_ACCOUNT_EMAIL, false);
    redactor.add(ENV.EDGE_API_KEY);
    const help = "https://console.cloud.google.com/iam-admin/serviceaccounts";
    assert.equal(redactor.clean(`${ENV.CHROME_SERVICE_ACCOUNT_EMAIL} see ${help}`), `[redacted] see ${help}`);
    assert.equal(redactor.clean(`key ${ENV.EDGE_API_KEY.slice(3, 20)}`), "key [redacted]");
  });

  it("keeps harmless Google addresses in its output", async () => {
    const help = "https://console.cloud.google.com/iam-admin/serviceaccounts";
    const { output } = await expect(/FAILED/, 1, "chrome", { [CHROME_STATUS]: { status: 403, text: `See ${help}` } });
    assert.ok(output.includes(help));
  });

  it("shows links and images from a store only as code", async () => {
    const text = "[Rotate](https://evil.example/a) `![x](https://evil.example/b.png)`";
    const { summary } = await expect(/FAILED/, 1, "chrome", { [CHROME_UPLOAD]: { status: 400, text } });
    assert.match(summary, /^- Chrome Web Store: FAILED\. `[^`]*\[Rotate\]\(https:\/\/evil\.example\/a\)[^`]*!\[x\][^`]*`\n$/);
  });

  /** Answers as a careless server would: with every credential of the store. */
  const echo = (store: Store) => ({ headers, body }: Seen): Reply => ({
    status: 401,
    json: {
      error: "expired",
      sent: headers.authorization ?? new URLSearchParams(body.toString()).get("assertion"),
      settings: SETTINGS[store].secrets.map((name) => ENV[name].slice(0, 200)),
      encoded: SETTINGS[store].secrets.map((name) => encodeURIComponent(ENV[name].slice(-60))),
    },
  });
  const expired: [Store, string][] = [
    ["chrome", "POST /google"],
    ["chrome", CHROME_STATUS],
    ["edge", EDGE_UPLOAD],
    ["firefox", AMO_VERSION],
  ];
  for (const [store, route] of expired) {
    it(`hides the credentials that an answer to ${store} repeats at ${route.split("/").at(-1)}`, async () => {
      const { output } = await expect(/FAILED/, 1, store, { [route]: echo(store) });
      assert.match(output, /HTTP 401\. The credential is wrong, expired or has no access\./);
      assert.match(output, /\[redacted\]/);
    });
  }

  it("finds the leak when the protection is removed", async () => {
    const source = readFileSync(SCRIPT, "utf8");
    const open = source.replace("const line = this.#redact(text)", "const line = text");
    assert.notEqual(open, source);
    const script = join(dir, "no-redaction.ts");
    writeFileSync(script, open);
    for (const [store, route] of expired) {
      assert.ok(leaks(await run(store, { [route]: echo(store) }, { script })), `${store} ${route}`);
    }
  });

  it("does not let an answer write workflow commands", async () => {
    const { output } = await expect(/FAILED/, 1, "chrome", { [CHROME_UPLOAD]: { status: 400, text: "x\n::set-env name=A::b\r##[error]c %0A::set-env" } });
    assert.equal(output.match(/::/g)?.length, 2, output);
    assert.doesNotMatch(output, /##\[/);
    assert.match(output, /^::error::.*%250A/m);
  });

  const silent: [Store, string][] = [["chrome", CHROME_UPLOAD], ["edge", EDGE_UPLOAD], ["firefox", AMO_UPLOAD]];
  for (const [store, route] of silent) {
    it(`stops when ${store} does not answer`, async () => {
      await expect(/FAILED.*no answer within 0\.3 seconds/, 1, store, { [route]: { hang: true } }, { options: { requestMs: 300 } });
    });
  }
  const slow: [Store, string, unknown][] = [
    ["chrome", CHROME_STATUS, { lastAsyncUploadState: "IN_PROGRESS" }],
    ["edge", EDGE_UPLOAD_STATUS, { status: "InProgress" }],
    ["firefox", AMO_CHECK, { processed: false }],
  ];
  for (const [store, route, json] of slow) {
    it(`stops when ${store} never finishes the package`, async () => {
      await expect(/FAILED.*did not finish within 0\.05 seconds/, 1, store, { [route]: { json } }, { options: { processingMs: 50 } });
    });
  }

  it("does not follow a redirect with a credential", async () => {
    const { seen } = await expect(/FAILED/, 1, "edge", { [EDGE_UPLOAD]: { status: 307, location: "/elsewhere" } });
    assert.ok(seen.every(({ route }) => !route.includes("elsewhere")));
  });

  for (const store of ["chrome", "edge", "firefox"] as const) {
    it(`skips ${store} and names each missing setting`, async () => {
      for (const name of [...SETTINGS[store].secrets, ...SETTINGS[store].ids]) {
        const { output, seen } = await expect(/skipped/, 0, store, {}, { env: { ...ENV, [name]: " " } });
        assert.match(output, new RegExp(`Not set in the environment extension-release: ${name}\\.`));
        assert.deepEqual(seen, []);
      }
    });
  }

  it("does not print a Chrome key that it cannot read", async () => {
    await expect(/FAILED.*CHROME_PRIVATE_KEY is not a private key/, 1, "chrome", {}, { env: { ...ENV, CHROME_PRIVATE_KEY: privateKey.slice(0, 900) } });
  });
});
