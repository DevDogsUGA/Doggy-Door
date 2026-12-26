// Uploads one extension package to one store and submits it for review.
// Usage: node scripts/extension-publish.ts <chrome|edge|firefox> <version> <zip>
//
// The release job runs this file with store credentials in its environment. It must not
// import anything outside Node, and every text it prints must go through Redactor.clean.
import { createHmac, createPrivateKey, randomUUID, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";

export const FIREFOX_ID = "doggy-door@devdogsuga.org";
const NOTES = "Update from the public repository github.com/DevDogsUGA/Doggy-Door. The test steps are the same as for the first submission.";

export const SETTINGS = {
  chrome: {
    secrets: ["CHROME_SERVICE_ACCOUNT_EMAIL", "CHROME_PRIVATE_KEY"],
    ids: ["CHROME_PUBLISHER_ID", "CHROME_EXTENSION_ID"],
  },
  edge: { secrets: ["EDGE_CLIENT_ID", "EDGE_API_KEY"], ids: ["EDGE_PRODUCT_ID", "EDGE_EXTENSION_ID"] },
  firefox: { secrets: ["AMO_JWT_ISSUER", "AMO_JWT_SECRET"], ids: [] },
} as const satisfies Record<string, { secrets: readonly string[]; ids: readonly string[] }>;

export type Store = keyof typeof SETTINGS;
const NAMES: Record<Store, string> = { chrome: "Chrome Web Store", edge: "Microsoft Edge Add-ons", firefox: "Firefox Add-ons" };

const isStore = (value: string | undefined): value is Store => value !== undefined && Object.hasOwn(SETTINGS, value);

/** "unclear" means that the store refused because of an earlier submission and does not name its version. */
type Outcome = { kind: "submitted" | "present" | "unclear" | "skipped" | "failed"; text: string };

export interface Options {
  chrome: string;
  google: string;
  edge: string;
  edgeUpdates: string;
  firefox: string;
  requestMs: number;
  pollMs: number;
  processingMs: number;
}

const DEFAULTS: Options = {
  chrome: "https://chromewebstore.googleapis.com",
  google: "https://oauth2.googleapis.com/token",
  edge: "https://api.addons.microsoftedge.microsoft.com",
  edgeUpdates: "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
  firefox: "https://addons.mozilla.org",
  requestMs: 60_000,
  pollMs: 5_000,
  processingMs: 600_000,
};

/** An expected failure. Its text can hold text from a store, so it still needs Redactor.clean. */
class StoreError extends Error {}

export class Redactor {
  readonly #secrets: string[] = [];

  add(secret: string): string {
    const forms = [
      secret,
      JSON.stringify(secret).slice(1, -1),
      encodeURIComponent(secret),
      Buffer.from(secret).toString("base64"),
      Buffer.from(secret).toString("base64url"),
    ];
    this.#secrets.push(...forms.filter((form) => form !== ""));
    this.#secrets.sort((a, b) => b.length - a.length);
    return secret;
  }

  /** Removes every known secret, and every piece of one that has 12 characters or more. */
  #redact(text: string): string {
    for (const secret of this.#secrets) text = text.replaceAll(secret, "[redacted]");
    return text.replace(/[^\s"'<>\\,;()]{12,}/g, (run) => {
      for (let i = 0; i + 12 <= run.length; i++) {
        const piece = run.slice(i, i + 12);
        if (this.#secrets.some((secret) => secret.includes(piece))) return "[redacted]";
      }
      return run;
    });
  }

  /** One line without secrets, workflow commands or markup. */
  clean(text: string): string {
    const line = this.#redact(text)
      .replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, " ")
      .replace(/::|##\[|[<>|`]/g, " ")
      .trim();
    return line.length > 600 ? line.slice(0, 600) + "..." : line;
  }
}

interface Job {
  version: string;
  data: Buffer<ArrayBuffer>;
  /** Returns a setting that main() already found to be present. */
  setting: (name: string) => string;
  redactor: Redactor;
  options: Options;
}

/** Reads a nested field of a JSON answer. A missing step gives undefined. */
function field(value: unknown, ...path: (string | number)[]): unknown {
  for (const key of path) {
    if (typeof value !== "object" || value === null) return undefined;
    value = Reflect.get(value, key);
  }
  return value;
}
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

interface Answer {
  status: number;
  headers: Headers;
  text: string;
  json: unknown;
}

async function request(job: Job, what: string, url: string | URL, init: RequestInit = {}): Promise<Answer> {
  let response: Response;
  let text: string;
  try {
    // A redirect could carry a credential header to another host.
    response = await fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(job.options.requestMs) });
    text = await response.text();
  } catch (err) {
    if (err instanceof Error && err.name === "TimeoutError") {
      throw new StoreError(`${what}: no answer within ${job.options.requestMs / 1000} seconds. Run the workflow again.`);
    }
    const code = field(err, "cause", "code");
    throw new StoreError(`${what}: the connection failed${typeof code === "string" ? ` (${code})` : ""}. Run the workflow again.`);
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: response.status, headers: response.headers, text, json };
}

function refuse(what: string, answer: Answer): never {
  const hint =
    answer.status === 401 || answer.status === 403
      ? " The credential is wrong, expired or has no access."
      : answer.status === 429
        ? " The store limits requests. Try again later."
        : "";
  throw new StoreError(`${what}: HTTP ${answer.status}.${hint} The store said: ${answer.text || "nothing"}`);
}

async function call(job: Job, what: string, url: string | URL, init: RequestInit = {}): Promise<Answer> {
  const answer = await request(job, what, url, init);
  if (answer.status < 200 || answer.status > 299) refuse(what, answer);
  return answer;
}

/** Calls `check` until it returns a value. */
async function poll<T>(job: Job, what: string, check: () => Promise<T | undefined>): Promise<T> {
  const end = Date.now() + job.options.processingMs;
  for (;;) {
    const result = await check();
    if (result !== undefined) return result;
    if (Date.now() >= end) {
      throw new StoreError(`${what}: the store did not finish within ${job.options.processingMs / 1000} seconds. Run the workflow again.`);
    }
    await sleep(job.options.pollMs);
  }
}

function jwt(job: Job, alg: "RS256" | "HS256", claims: Record<string, unknown>, signer: (input: string) => Buffer): string {
  const part = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const iat = Math.floor(Date.now() / 1000);
  const input = `${part({ alg, typ: "JWT" })}.${part({ ...claims, iat, exp: iat + 240 })}`;
  return job.redactor.add(`${input}.${signer(input).toString("base64url")}`);
}

// Chrome Web Store API v2: https://developer.chrome.com/docs/webstore/using-api
async function chrome(job: Job): Promise<Outcome> {
  const { version, options } = job;

  let key: KeyObject;
  try {
    key = createPrivateKey(job.setting("CHROME_PRIVATE_KEY").replaceAll("\\n", "\n"));
  } catch {
    throw new StoreError("CHROME_PRIVATE_KEY is not a private key in PEM form.");
  }
  const claims = {
    iss: job.setting("CHROME_SERVICE_ACCOUNT_EMAIL"),
    scope: "https://www.googleapis.com/auth/chromewebstore",
    aud: "https://oauth2.googleapis.com/token",
  };
  const assertion = jwt(job, "RS256", claims, (input) => sign("sha256", Buffer.from(input), key));
  const grant = await call(job, "Google sign-in", options.google, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }),
  });
  const token = field(grant.json, "access_token");
  if (typeof token !== "string") throw new StoreError("Google sign-in: the answer has no access token.");
  const headers = { Authorization: `Bearer ${job.redactor.add(token)}` };

  const item = `v2/publishers/${encodeURIComponent(job.setting("CHROME_PUBLISHER_ID"))}/items/${encodeURIComponent(job.setting("CHROME_EXTENSION_ID"))}`;
  const fetchStatus = async (): Promise<unknown> =>
    (await call(job, "Reading the item status", `${options.chrome}/${item}:fetchStatus`, { headers })).json;

  const status = await fetchStatus();
  for (const revision of ["publishedItemRevisionStatus", "submittedItemRevisionStatus"]) {
    const state = field(status, revision, "state");
    // The store keeps a rejected or cancelled revision, but a new upload may replace it.
    if (state === "REJECTED" || state === "CANCELLED") continue;
    const channels = list(field(status, revision, "distributionChannels"));
    if (channels.some((channel) => field(channel, "crxVersion") === version)) {
      return { kind: "present", text: `The store already has version ${version}, state ${String(state)}.` };
    }
  }

  const upload = await call(job, "Upload", `${options.chrome}/upload/${item}:upload`, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/zip" },
    body: job.data,
  });
  let uploadState = field(upload.json, "uploadState");
  // The reference uses both names for the same state.
  const pending: unknown[] = ["IN_PROGRESS", "UPLOAD_IN_PROGRESS", "NOT_FOUND"];
  if (pending.includes(uploadState)) {
    uploadState = await poll(job, "Upload", async () => {
      const state = field(await fetchStatus(), "lastAsyncUploadState");
      return state === undefined || pending.includes(state) ? undefined : state;
    });
  }
  if (uploadState !== "SUCCEEDED") {
    throw new StoreError(`The store rejected the package, upload state ${String(uploadState)}. The store said: ${upload.text}`);
  }

  const publish = await call(job, "Submission", `${options.chrome}/${item}:publish`, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: "{}",
  });
  const state = String(field(publish.json, "state"));
  if (state === "REJECTED" || state === "CANCELLED") throw new StoreError(`Submission: the store answered with state ${state}.`);
  const warnings = list(field(publish.json, "warningInfo", "warnings")).map((warning) => String(field(warning, "description")));
  return {
    kind: "submitted",
    text: `Version ${version} is submitted, state ${state}.${warnings.length > 0 ? ` Warnings: ${warnings.join(" ")}` : ""}`,
  };
}

// Edge Add-ons API v1.1: https://learn.microsoft.com/en-us/microsoft-edge/extensions/update/api/using-addons-api
async function edge(job: Job): Promise<Outcome> {
  const { version, options } = job;
  if ((await edgePublishedVersion(job)) === version) {
    return { kind: "present", text: `The store already offers version ${version}.` };
  }

  const headers = { Authorization: `ApiKey ${job.setting("EDGE_API_KEY")}`, "X-ClientID": job.setting("EDGE_CLIENT_ID") };
  const submissions = `${options.edge}/v1/products/${encodeURIComponent(job.setting("EDGE_PRODUCT_ID"))}/submissions`;

  const run = async (what: string, url: string, contentType: string, body: BodyInit): Promise<unknown> => {
    const accepted = await call(job, what, url, { method: "POST", headers: { ...headers, "Content-Type": contentType }, body });
    const operation = accepted.headers.get("location")?.split("/").at(-1);
    if (!operation) throw new StoreError(`${what}: the answer has no operation ID.`);
    return poll(job, what, async () => {
      const { json } = await call(job, `${what} status`, `${url}/operations/${encodeURIComponent(operation)}`, { headers });
      return field(json, "status") === "InProgress" ? undefined : json;
    });
  };
  const problem = (result: unknown): string | undefined =>
    field(result, "status") === "Succeeded" ? undefined : JSON.stringify(result) ?? "no details";
  // The API does not say which version is in review, so this can be an older one.
  const inReview: Outcome = {
    kind: "unclear",
    text: `Another submission is in review, and Edge does not say which version it has. If it is not ${version}, version ${version} is not submitted: run the workflow again after the review.`,
  };

  const upload = problem(await run("Upload", `${submissions}/draft/package`, "application/zip", job.data));
  if (upload?.includes("InProgressSubmission")) return inReview;
  if (upload) throw new StoreError(`The store rejected the package: ${upload}`);

  const publish = problem(await run("Submission", submissions, "application/json", JSON.stringify({ notes: NOTES })));
  if (publish?.includes("InProgressSubmission")) return inReview;
  if (publish?.includes("NoModulesUpdated")) return { kind: "present", text: "The store already has this package." };
  if (publish) throw new StoreError(`The store refused the submission: ${publish}`);
  return { kind: "submitted", text: `Version ${version} is submitted for certification.` };
}

/** Asks the address that Edge uses for extension updates. It knows only published versions, and any problem counts as unknown. */
async function edgePublishedVersion(job: Job): Promise<string | undefined> {
  const url = new URL(job.options.edgeUpdates);
  url.search = new URLSearchParams({
    response: "updatecheck",
    prod: "chromiumcrx",
    prodversion: "140.0",
    x: `id=${job.setting("EDGE_EXTENSION_ID")}&v=0&uc`,
  }).toString();
  try {
    const { text } = await call(job, "Reading the published version", url);
    return /<updatecheck\b[^>]*\sversion="([\d.]+)"/.exec(text)?.[1];
  } catch (err) {
    if (err instanceof StoreError) return undefined;
    throw err;
  }
}

// AMO API v5: https://mozilla.github.io/addons-server/topics/api/addons.html
async function firefox(job: Job): Promise<Outcome> {
  const { version, options } = job;
  const issuer = job.setting("AMO_JWT_ISSUER");
  const secret = job.setting("AMO_JWT_SECRET");
  // Each token is for one request.
  const auth = (): Record<string, string> => ({
    Authorization: `JWT ${jwt(job, "HS256", { iss: issuer, jti: randomUUID() }, (input) => createHmac("sha256", secret).update(input).digest())}`,
  });
  const api = `${options.firefox}/api/v5/addons`;
  const versions = `${api}/addon/${encodeURIComponent(FIREFOX_ID)}/versions/`;

  // Without the "v", the store reads a version without a dot as an internal number.
  const existing = await request(job, "Reading the version", `${versions}v${version}/`, { headers: auth() });
  if (existing.status === 200) {
    const state = String(field(existing.json, "file", "status"));
    if (state === "disabled") {
      throw new StoreError(`The store has version ${version}, but it is rejected or disabled. Raise the version in extension/manifest.json.`);
    }
    return { kind: "present", text: `The store already has version ${version}, state ${state}.` };
  }
  if (existing.status !== 404) refuse("Reading the version", existing);

  const form = new FormData();
  form.set("upload", new Blob([job.data], { type: "application/zip" }), `doggy-door-${version}.zip`);
  form.set("channel", "listed");
  const upload = await call(job, "Upload", `${api}/upload/`, { method: "POST", headers: auth(), body: form });
  const uuid = field(upload.json, "uuid");
  if (typeof uuid !== "string") throw new StoreError("Upload: the answer has no upload ID.");

  const checked = await poll(job, "Validation", async () => {
    const { json } = await call(job, "Validation", `${api}/upload/${encodeURIComponent(uuid)}/`, { headers: auth() });
    return field(json, "processed") === true ? json : undefined;
  });
  if (field(checked, "valid") !== true) {
    const errors = list(field(checked, "validation", "messages"))
      .filter((message) => field(message, "type") === "error")
      .map((message) => String(field(message, "message")));
    throw new StoreError(`The store rejected the package: ${errors.join(" ") || JSON.stringify(field(checked, "validation"))}`);
  }

  const created = await call(job, "Submission", versions, {
    method: "POST",
    headers: { ...auth(), "Content-Type": "application/json" },
    body: JSON.stringify({ upload: uuid, approval_notes: NOTES }),
  });
  return { kind: "submitted", text: `Version ${version} is submitted, state ${String(field(created.json, "file", "status"))}.` };
}

const STORES: Record<Store, (job: Job) => Promise<Outcome>> = { chrome, edge, firefox };
const LABELS: Record<Outcome["kind"], string> = {
  submitted: "submitted",
  present: "nothing to do",
  unclear: "check by hand",
  skipped: "skipped",
  failed: "FAILED",
};

/** Returns the exit code. */
export async function main(args: string[], env: NodeJS.ProcessEnv, overrides: Partial<Options> = {}): Promise<number> {
  const [store, version, file] = args;
  if (!isStore(store) || !version || !/^\d+(\.\d+){0,3}$/.test(version) || !file) {
    console.error("Usage: node scripts/extension-publish.ts <chrome|edge|firefox> <version> <zip>");
    return 2;
  }

  const { secrets, ids } = SETTINGS[store];
  const setting = (name: string): string => env[name]?.trim() ?? "";
  const missing = [...secrets, ...ids].filter((name) => setting(name) === "");
  const redactor = new Redactor();
  for (const name of secrets) redactor.add(setting(name));

  let outcome: Outcome;
  if (missing.length > 0) {
    outcome = { kind: "skipped", text: `Not set in the environment extension-release: ${missing.join(", ")}.` };
  } else {
    try {
      const data = Buffer.from(readFileSync(file));
      outcome = await STORES[store]({ version, data, setting, redactor, options: { ...DEFAULTS, ...overrides } });
    } catch (err) {
      outcome = { kind: "failed", text: err instanceof Error ? err.message : "Unknown error." };
    }
  }

  const line = `${NAMES[store]}: ${LABELS[outcome.kind]}. ${redactor.clean(outcome.text)}`;
  console.log(line);
  if (outcome.kind !== "submitted" && outcome.kind !== "present") {
    console.log(`::${outcome.kind === "failed" ? "error" : "warning"}::${line.replaceAll("%", "%25")}`);
  }
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `- ${line}\n`);
  return outcome.kind === "failed" ? 1 : 0;
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2), process.env);
