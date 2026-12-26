import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { DEFAULT_SIGN_IN_HOSTS, IN_PAGE_SIGN_IN_CHECK, isSignInPage } from "./signin-hosts.ts";
import type {
  AuthProgressUpdate,
  Playbook,
  PlaybookStep,
  PlaybookSummary,
  PlaybookValueRef,
  SamlLoginSession,
} from "./types.ts";

export class RetryLoginError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RetryLoginError";
  }
}

export class BrowserAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BrowserAuthError";
  }
}

/** The sign-in page asked for the password again after it was sent. */
export class PasswordRejectedError extends BrowserAuthError {
  constructor() {
    super("UGA rejected the password.");
    this.name = "PasswordRejectedError";
  }
}

const DEFAULT_USER_DOMAIN = "uga.edu";
const DEFAULT_CDP_URL = "http://127.0.0.1:9222";
const DEFAULT_CDP_WAIT_MS = 60_000;
const DEFAULT_TIER2_STALL_MS = 25_000;
const DEFAULT_DUO_WAIT_MS = 120_000;
const DEFAULT_TIER3_WAIT_MS = 15 * 60_000;
const DEFAULT_POLL_INTERVAL_MS = 1_500;
const DEVTOOLS_OPEN_TIMEOUT_MS = 10_000;
/** Longer than a slow page needs, because opening an address waits for the first answer of its server. */
const DEFAULT_CALL_TIMEOUT_MS = 30_000;
const CLOSE_TAB_TIMEOUT_MS = 2_000;
const MAX_VALIDATION_RETRIES = 2;
const MAX_RECORDED_EVENTS = 1_000;
const RECORD_BINDING = "__ugaRecord";

const EMAIL_SELECTOR =
  'input[type="email"], input[autocomplete="username"], input[name*="email" i], input[name*="user" i]';
const PASSWORD_SELECTOR = 'input[type="password"]';
const TRUST_SELECTOR = "#trust-browser-button";
const TRUST_PATTERN = "yes,\\s*this is my device|trust browser";
const SUBMIT_PATTERN = "next|sign.?in|log.?in|submit|continue|verify";
const REJECTED_PATTERN = /\b(?:incorrect|invalid|wrong|not recognized|does(?:n't| not) match)\b/i;
const DUO_PATTERN = /check for a duo push|enter this code|verification code|duo mobile|approve/i;

export type CdpEventHandler = (params: Record<string, unknown>, sessionId?: string) => void;

export interface CdpTransport {
  call<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
    sessionId?: string,
  ): Promise<T>;
  onEvent(method: string, handler: CdpEventHandler): void;
  close(): void;
}

export interface CdpSocket {
  send(data: string): void;
  close(): void;
  onOpen(handler: () => void): void;
  onMessage(handler: (data: string) => void): void;
  onClose(handler: (reason: string) => void): void;
}

export type CdpSocketFactory = (url: string) => CdpSocket;

export interface CdpConnectOptions {
  waitMs?: number;
  fetchFn?: typeof fetch;
  createSocket?: CdpSocketFactory;
}

interface PendingCall {
  method: string;
  timer: NodeJS.Timeout;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
}

export class CdpClient implements CdpTransport {
  private readonly socket: CdpSocket;
  private readonly pending = new Map<number, PendingCall>();
  private readonly listeners = new Map<string, CdpEventHandler[]>();
  private nextId = 1;
  private closed = false;
  private readonly callTimeoutMs: number;

  constructor(socket: CdpSocket, callTimeoutMs = DEFAULT_CALL_TIMEOUT_MS) {
    this.socket = socket;
    this.callTimeoutMs = callTimeoutMs;
    socket.onMessage((data) => this.handleMessage(data));
    socket.onClose(() => this.handleClosed());
  }

  static async connect(cdpUrl: string, options: CdpConnectOptions = {}): Promise<CdpClient> {
    const fetchFn = options.fetchFn ?? fetch;
    const createSocket = options.createSocket ?? defaultSocketFactory;
    const deadline = performance.now() + (options.waitMs ?? DEFAULT_CDP_WAIT_MS);
    const wsUrl = await discoverWebSocketUrl(cdpUrl, fetchFn, deadline);
    return new CdpClient(await openSocket(createSocket, wsUrl));
  }

  call<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<T> {
    if (this.closed) {
      return Promise.reject(new BrowserAuthError("The DevTools connection is closed."));
    }
    const id = this.nextId;
    this.nextId += 1;
    const message: Record<string, unknown> = { id, method, params };
    if (sessionId !== undefined) message.sessionId = sessionId;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new BrowserAuthError(`The browser did not answer ${method} in time.`));
      }, this.callTimeoutMs);
      this.pending.set(id, { method, timer, resolve: (value) => resolve(value as T), reject });
      try {
        this.socket.send(JSON.stringify(message));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(toError(err));
      }
    });
  }

  onEvent(method: string, handler: CdpEventHandler): void {
    this.listeners.set(method, [...(this.listeners.get(method) ?? []), handler]);
  }

  close(): void {
    if (this.closed) return;
    this.handleClosed();
    this.socket.close();
  }

  private handleMessage(data: string): void {
    const parsed = parseJson(data);
    if (!isRecord(parsed)) return;
    if (typeof parsed.id === "number") {
      const entry = this.pending.get(parsed.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      this.pending.delete(parsed.id);
      if (isRecord(parsed.error)) {
        const detail = String(parsed.error.message ?? "unknown error");
        entry.reject(new BrowserAuthError(`DevTools ${entry.method} failed: ${detail}`));
      } else {
        entry.resolve(isRecord(parsed.result) ? parsed.result : {});
      }
      return;
    }
    if (typeof parsed.method !== "string") return;
    const params = isRecord(parsed.params) ? parsed.params : {};
    const sessionId = typeof parsed.sessionId === "string" ? parsed.sessionId : undefined;
    for (const handler of this.listeners.get(parsed.method) ?? []) {
      try {
        handler(params, sessionId);
      } catch {
        // A failing listener must not drop the shared DevTools connection.
      }
    }
  }

  private handleClosed(): void {
    this.closed = true;
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new BrowserAuthError("The DevTools connection closed."));
    }
    this.pending.clear();
  }
}

function defaultSocketFactory(url: string): CdpSocket {
  const ws = new WebSocket(url);
  return {
    send: (data) => ws.send(data),
    close: () => ws.close(),
    onOpen: (handler) => ws.addEventListener("open", () => handler()),
    onMessage: (handler) =>
      ws.addEventListener("message", (event) => {
        handler(typeof event.data === "string" ? event.data : String(event.data));
      }),
    onClose: (handler) => ws.addEventListener("close", (event) => handler(event.reason)),
  };
}

async function discoverWebSocketUrl(
  cdpUrl: string,
  fetchFn: typeof fetch,
  deadline: number,
): Promise<string> {
  let lastError = "no response";
  for (;;) {
    try {
      const response = await fetchFn(`${cdpUrl.replace(/\/$/, "")}/json/version`, {
        signal: AbortSignal.timeout(5_000),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const body: unknown = await response.json();
      if (isRecord(body) && typeof body.webSocketDebuggerUrl === "string") {
        return body.webSocketDebuggerUrl;
      }
      throw new Error("response has no webSocketDebuggerUrl");
    } catch (err) {
      lastError = toError(err).message;
    }
    if (performance.now() >= deadline) {
      throw new BrowserAuthError(`Browser DevTools not reachable at ${cdpUrl} (${lastError}).`);
    }
    await delay(500);
  }
}

function openSocket(factory: CdpSocketFactory, url: string): Promise<CdpSocket> {
  return new Promise((resolve, reject) => {
    const socket = factory(url);
    const timer = setTimeout(() => {
      reject(new BrowserAuthError("Timed out opening the DevTools WebSocket."));
    }, DEVTOOLS_OPEN_TIMEOUT_MS);
    socket.onOpen(() => {
      clearTimeout(timer);
      resolve(socket);
    });
    socket.onClose(() => {
      clearTimeout(timer);
      reject(new BrowserAuthError("The DevTools WebSocket closed before it opened."));
    });
  });
}

// Playbook persistence

const VALUE_REFS: readonly string[] = ["$EMAIL", "$MYID", "$USERNAME", "$PASSWORD"];

/** Where one Tailscale login keeps its recorded steps. */
export interface PlaybookFile {
  owner: string;
  path: string;
}

/**
 * The steps of one person never replay with the password of another. Without a
 * login there is no file, so nothing is recorded or replayed.
 */
export function playbookFileOf(dir: string, owner: string | null): PlaybookFile | null {
  if (owner === null) return null;
  // A login can contain a slash or dots, so only its hash becomes a file name.
  return { owner, path: join(dir, `${createHash("sha256").update(owner, "utf8").digest("hex")}.json`) };
}

export async function loadPlaybook(file: PlaybookFile | null): Promise<Playbook | null> {
  if (file === null) return null;
  let text: string;
  try {
    text = await readFile(file.path, "utf8");
  } catch {
    return null;
  }
  const raw = parseJson(text);
  return isRecord(raw) && raw.owner === file.owner ? parsePlaybook(raw) : null;
}

export async function getPlaybookSummary(file: PlaybookFile | null): Promise<PlaybookSummary> {
  const exists = file !== null && (await pathExists(file.path));
  const playbook = await loadPlaybook(file);
  return {
    exists,
    stepCount: playbook?.steps.length ?? 0,
    updatedAt: playbook?.updatedAt ?? null,
    steps: playbook?.steps ?? [],
  };
}

export async function savePlaybook(file: PlaybookFile, playbook: Playbook): Promise<void> {
  await mkdir(dirname(file.path), { recursive: true, mode: 0o700 });
  const tempPath = `${file.path}.${randomUUID()}.tmp`;
  try {
    await writeFile(tempPath, `${JSON.stringify({ owner: file.owner, ...playbook }, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    await rename(tempPath, file.path);
  } catch (err) {
    await rm(tempPath, { force: true });
    throw err;
  }
}

export async function resetPlaybook(file: PlaybookFile | null): Promise<void> {
  if (file !== null) await rm(file.path, { force: true });
}

function parsePlaybook(raw: unknown): Playbook | null {
  if (!isRecord(raw) || raw.version !== 1 || typeof raw.updatedAt !== "string") return null;
  if (!Array.isArray(raw.steps)) return null;
  const steps: PlaybookStep[] = [];
  for (const item of raw.steps) {
    const step = parseStep(item);
    if (step === null) return null;
    steps.push(step);
  }
  return { version: 1, updatedAt: raw.updatedAt, steps };
}

function parseStep(raw: unknown): PlaybookStep | null {
  if (!isRecord(raw)) return null;
  const { urlMatch, action, selector, fallbacks, valueRef, text } = raw;
  if (typeof urlMatch !== "string" || typeof selector !== "string") return null;
  if (action !== "fill" && action !== "click") return null;
  const step: PlaybookStep = { urlMatch, action, selector };
  if (fallbacks !== undefined) {
    if (!isStringArray(fallbacks)) return null;
    step.fallbacks = fallbacks;
  }
  if (action === "fill") {
    if (!isValueRef(valueRef)) return null;
    step.valueRef = valueRef;
  }
  if (text !== undefined) {
    if (typeof text !== "string") return null;
    step.text = text;
  }
  return step;
}

function isValueRef(value: unknown): value is PlaybookValueRef {
  return typeof value === "string" && VALUE_REFS.includes(value);
}

async function pathExists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

// Recorded event sanitization

export interface RawRecordedEvent {
  url: string;
  action: "fill" | "click";
  selector: string;
  fallbacks?: string[];
  value?: string;
  text?: string;
}

interface Credentials {
  username: string;
  email: string;
  myid: string;
  password: string;
}

interface CredentialRef {
  ref: PlaybookValueRef;
  value: string;
  foldCase: boolean;
}

export function sanitizeRecordedEvents(
  events: RawRecordedEvent[],
  credentials: { username: string; email: string; myid: string; password: string },
  hosts: readonly string[],
): PlaybookStep[] {
  const refs = credentialRefs(credentials);
  const secrets = refs.map((entry) => entry.value).filter((value) => value !== "");
  const steps: PlaybookStep[] = [];
  for (const event of events) {
    const urlMatch = toUrlMatch(event.url);
    if (urlMatch === null || event.selector === "") continue;
    if (!isSignInPage(event.url, hosts)) continue;
    if (containsSecret(event.selector, secrets)) continue;
    const fallbacks = (event.fallbacks ?? []).filter(
      (fallback) => fallback !== "" && !containsSecret(fallback, secrets),
    );
    const last = steps[steps.length - 1];
    if (event.action === "fill") {
      // Security invariant: only values equal to a credential are persisted.
      const valueRef = matchCredential(event.value, refs);
      if (valueRef === null) continue;
      const step: PlaybookStep = { urlMatch, action: "fill", selector: event.selector, valueRef };
      if (fallbacks.length > 0) step.fallbacks = fallbacks;
      if (last?.action === "fill" && last.urlMatch === urlMatch && last.selector === step.selector) {
        steps[steps.length - 1] = step;
      } else {
        steps.push(step);
      }
      continue;
    }
    const step: PlaybookStep = { urlMatch, action: "click", selector: event.selector };
    if (fallbacks.length > 0) step.fallbacks = fallbacks;
    if (event.text && !containsSecret(event.text, secrets)) step.text = event.text;
    if (last && isSameClick(last, step)) continue;
    steps.push(step);
  }
  return steps;
}

function credentialRefs(credentials: Credentials): CredentialRef[] {
  return [
    { ref: "$PASSWORD", value: credentials.password, foldCase: false },
    { ref: "$EMAIL", value: credentials.email, foldCase: true },
    { ref: "$MYID", value: credentials.myid, foldCase: true },
    { ref: "$USERNAME", value: credentials.username, foldCase: true },
  ];
}

function matchCredential(value: string | undefined, refs: CredentialRef[]): PlaybookValueRef | null {
  if (value === undefined || value === "") return null;
  for (const entry of refs) {
    if (entry.value === "") continue;
    const same = entry.foldCase
      ? value.toLowerCase() === entry.value.toLowerCase()
      : value === entry.value;
    if (same) return entry.ref;
  }
  return null;
}

function containsSecret(text: string, secrets: string[]): boolean {
  const lower = text.toLowerCase();
  return secrets.some((secret) => lower.includes(secret.toLowerCase()));
}

function isSameClick(previous: PlaybookStep, next: PlaybookStep): boolean {
  return (
    previous.action === "click" &&
    previous.urlMatch === next.urlMatch &&
    previous.selector === next.selector &&
    previous.text === next.text &&
    JSON.stringify(previous.fallbacks ?? []) === JSON.stringify(next.fallbacks ?? [])
  );
}

function toUrlMatch(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return null;
  }
}

// Cookie relaxation

interface CdpCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  expires?: number;
  httpOnly?: boolean;
  session?: boolean;
  sameSite?: string;
}

export async function relaxCookies(
  cdp: CdpTransport,
  serverHost: string,
  fixed: Set<string>,
): Promise<void> {
  const reply = await cdp.call<{ cookies?: CdpCookie[] }>("Storage.getCookies");
  for (const cookie of reply.cookies ?? []) {
    if (cookie.domain.replace(/^\./, "") !== serverHost || cookie.sameSite === "None") continue;
    const key = `${cookie.name}|${cookie.domain}|${cookie.path}|${cookie.value}`;
    if (fixed.has(key)) continue;
    const param: Record<string, unknown> = {
      name: cookie.name,
      value: cookie.value,
      path: cookie.path,
      secure: true,
      httpOnly: cookie.httpOnly ?? false,
      sameSite: "None",
    };
    if (cookie.domain.startsWith(".")) {
      param.domain = cookie.domain;
    } else {
      param.url = `https://${serverHost}${cookie.path}`;
    }
    if (cookie.session !== true && cookie.expires !== undefined && cookie.expires > 0) {
      param.expires = cookie.expires;
    }
    await cdp.call("Storage.setCookies", { cookies: [param] });
    fixed.add(key);
  }
}

// Browser automation

export interface RunSamlAuthOptions {
  startSession: () => Promise<SamlLoginSession>;
  username: string;
  password: string;
  userDomain?: string;
  /** The only sites that receive the username, the password or a recorded step. */
  signInHosts?: readonly string[];
  cdpUrl?: string;
  /** The recorded steps of the person who signs in. Null records and replays nothing. */
  playbook: PlaybookFile | null;
  onUpdate: (update: AuthProgressUpdate) => void;
  /**
   * Nobody is watching. The attempt sends the password once, never retries, and
   * fails instead of waiting in the remote browser. It still opens the remote
   * browser when fallbackSignal fires, because a person asked for that.
   */
  automatic?: boolean;
  onPasswordRejected?: () => void;
  fallbackSignal?: AbortSignal;
  cancelSignal?: AbortSignal;
  tier2StallMs?: number;
  duoWaitMs?: number;
  tier3WaitMs?: number;
  pollIntervalMs?: number;
  createCdp?: (cdpUrl: string) => Promise<CdpTransport>;
}

export interface RunSamlAuthResult {
  token: string;
  session: SamlLoginSession;
  usedTier: 2 | 3;
  recordedSteps: number;
}

interface Settings {
  hosts: readonly string[];
  cdpUrl: string;
  playbook: PlaybookFile | null;
  onUpdate: (update: AuthProgressUpdate) => void;
  automatic: boolean;
  onPasswordRejected: () => void;
  fallbackSignal: AbortSignal | undefined;
  cancelSignal: AbortSignal | undefined;
  tier2StallMs: number;
  duoWaitMs: number;
  tier3WaitMs: number;
  pollIntervalMs: number;
  createCdp: (cdpUrl: string) => Promise<CdpTransport>;
  credentials: Credentials;
}

interface AttemptContext {
  cdp: CdpTransport;
  settings: Settings;
  session: SamlLoginSession;
  serverHost: string;
  targetId: string;
  sid: string;
  fixed: Set<string>;
  recorded: RawRecordedEvent[];
  /** The site of each script context, as Chromium reports it. */
  origins: Map<unknown, unknown>;
  recording: boolean;
  lastReport: string;
}

interface PageSnapshot {
  /** The address of the page that has these fields. */
  url: string;
  text: string;
  verificationCode: string | null;
  hasEmail: boolean;
  hasPassword: boolean;
  hasTrust: boolean;
}

const EMPTY_SNAPSHOT: PageSnapshot = {
  url: "",
  text: "",
  verificationCode: null,
  hasEmail: false,
  hasPassword: false,
  hasTrust: false,
};

export async function runSamlAuth(options: RunSamlAuthOptions): Promise<RunSamlAuthResult> {
  const settings = resolveSettings(options);
  let retries = 0;
  for (;;) {
    throwIfCancelled(settings.cancelSignal);
    const session = await untilCancelled(options.startSession(), settings.cancelSignal);
    try {
      return await runAttempt(session, settings);
    } catch (err) {
      if (!(err instanceof RetryLoginError) || settings.automatic) throw err;
      if (retries >= MAX_VALIDATION_RETRIES) {
        throw new BrowserAuthError(
          `VPN server rejected the sign-in ${retries + 1} times: ${err.message}`,
        );
      }
      retries += 1;
      settings.onUpdate({
        tier: 2,
        stage: "tier2_init",
        message: "VPN server reported a validation failure. Starting a fresh sign-in.",
      });
    }
  }
}

function resolveSettings(options: RunSamlAuthOptions): Settings {
  const userDomain = options.userDomain ?? DEFAULT_USER_DOMAIN;
  const email = options.username.includes("@")
    ? options.username
    : `${options.username}@${userDomain}`;
  const myid = options.username.split("@")[0] ?? options.username;
  return {
    hosts: options.signInHosts ?? DEFAULT_SIGN_IN_HOSTS,
    cdpUrl: options.cdpUrl ?? DEFAULT_CDP_URL,
    playbook: options.playbook,
    onUpdate: options.onUpdate,
    automatic: options.automatic === true,
    onPasswordRejected: options.onPasswordRejected ?? (() => undefined),
    fallbackSignal: options.fallbackSignal,
    cancelSignal: options.cancelSignal,
    tier2StallMs: options.tier2StallMs ?? DEFAULT_TIER2_STALL_MS,
    duoWaitMs: options.duoWaitMs ?? DEFAULT_DUO_WAIT_MS,
    tier3WaitMs: options.tier3WaitMs ?? DEFAULT_TIER3_WAIT_MS,
    pollIntervalMs: options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS,
    createCdp: options.createCdp ?? ((url: string) => CdpClient.connect(url)),
    credentials: { username: options.username, email, myid, password: options.password },
  };
}

async function runAttempt(session: SamlLoginSession, settings: Settings): Promise<RunSamlAuthResult> {
  const connecting = settings.createCdp(settings.cdpUrl);
  const cdp = await untilCancelled(connecting, settings.cancelSignal).catch((err: unknown) => {
    // A connection that arrives after the cancellation has no other owner.
    void connecting.then((late) => late.close(), () => undefined);
    throw err;
  });
  let opening: Promise<{ targetId: string }> | null = null;
  const ctx: AttemptContext = {
    cdp: {
      call: (method, params, sessionId) => untilCancelled(cdp.call(method, params, sessionId), settings.cancelSignal),
      onEvent: (method, handler) => cdp.onEvent(method, handler),
      close: () => cdp.close(),
    },
    settings,
    session,
    serverHost: hostOf(session.server),
    targetId: "",
    sid: "",
    fixed: new Set<string>(),
    recorded: [],
    origins: new Map<unknown, unknown>(),
    recording: false,
    lastReport: "",
  };
  try {
    cdp.onEvent("Runtime.bindingCalled", (params, sessionId) => {
      onBindingCalled(ctx, params, sessionId);
    });
    cdp.onEvent("Runtime.executionContextCreated", (params, sessionId) => {
      const { context } = params;
      if (sessionId === ctx.sid && isRecord(context)) ctx.origins.set(context.id, context.origin);
    });
    opening = cdp.call<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
    ctx.targetId = (await untilCancelled(opening, settings.cancelSignal)).targetId;
    const attached = await ctx.cdp.call<{ sessionId: string }>("Target.attachToTarget", {
      targetId: ctx.targetId,
      flatten: true,
    });
    ctx.sid = attached.sessionId;
    await ctx.cdp.call("Page.enable", {}, ctx.sid);
    await ctx.cdp.call("Runtime.enable", {}, ctx.sid);
    for (const name of [session.tokenCookie, session.errorCookie]) {
      await ctx.cdp.call("Network.deleteCookies", { name, url: session.finalUrl }, ctx.sid);
    }
    await ctx.cdp.call("Page.navigate", { url: session.loginUrl }, ctx.sid);
    report(ctx, { tier: 2, stage: "tier2_init", message: "Opening the SSO sign-in page." });

    const tier2Token = await runTier2(ctx);
    if (tier2Token !== null) {
      report(ctx, { tier: 2, stage: "connecting_tunnel", message: "SSO sign-in complete. Connecting tunnel." });
      return { token: tier2Token, session, usedTier: 2, recordedSteps: 0 };
    }

    const token = await runTier3(ctx);
    const steps = sanitizeRecordedEvents(ctx.recorded, settings.credentials, settings.hosts);
    let recordedSteps = 0;
    if (steps.length > 0 && settings.playbook !== null) {
      try {
        await savePlaybook(settings.playbook, {
          version: 1,
          updatedAt: new Date().toISOString(),
          steps,
        });
        recordedSteps = steps.length;
      } catch (err: unknown) {
        console.warn("browser-auth: failed to save playbook:", toError(err).message);
      }
    }
    report(ctx, { tier: 3, stage: "connecting_tunnel", message: "SSO sign-in complete. Connecting tunnel." });
    return { token, session, usedTier: 3, recordedSteps };
  } finally {
    if (opening !== null) await closeTab(cdp, opening);
    cdp.close();
  }
}

async function runTier2(ctx: AttemptContext): Promise<string | null> {
  const { settings, session } = ctx;
  const playbook = await loadPlaybook(settings.playbook);
  const steps = (playbook?.steps ?? []).filter((step) => isSignInPage(step.urlMatch, settings.hosts));
  const done = new Set<string>();
  let page = "";
  let lastProgress = performance.now();
  let duoSince: number | null = null;
  // Tells a rejected password from every other failure. See passwordRejected below.
  let sent: SentPassword | null = null;

  for (;;) {
    if (settings.fallbackSignal?.aborted) return null;
    await sleep(settings.pollIntervalMs, settings.cancelSignal);
    await relaxCookies(ctx.cdp, ctx.serverHost, ctx.fixed);

    const cookies = await readCookies(ctx);
    const token = cookies.get(session.tokenCookie);
    if (token) return token;
    const error = cookies.get(session.errorCookie);
    if (error) throw new BrowserAuthError(`VPN sign-in error: ${error}`);

    const url = await currentUrl(ctx);
    const pageKey = toUrlMatch(url) ?? url;
    if (pageKey !== page) {
      page = pageKey;
      done.clear();
      lastProgress = performance.now();
    }

    const snap = parseSnapshot(await evaluate(ctx, callPage(SNAPSHOT_FN, {
      emailSelector: EMAIL_SELECTOR,
      passwordSelector: PASSWORD_SELECTOR,
      trustSelector: TRUST_SELECTOR,
      trustPattern: TRUST_PATTERN,
    })));
    if (pageHost(url) === ctx.serverHost && snap.text.toLowerCase().includes("validation fail")) {
      throw new RetryLoginError(`VPN server showed a validation failure at ${pageKey}`);
    }
    if ((snap.hasPassword || snap.hasEmail) && !isSignInPage(snap.url, settings.hosts)) {
      const problem = `The page at ${originOf(snap.url)} asks for a sign-in, but it is not a known sign-in site.`;
      if (settings.automatic) throw new BrowserAuthError(problem);
      console.warn(`browser-auth: ${problem} SIGN_IN_HOSTS lists the known sites.`);
      return null;
    }

    if (sent !== null && !sent.settled) {
      if (detectDuo(snap) !== null) {
        sent.settled = true;
      } else if (passwordRejected(sent, pageKey, snap)) {
        sent.settled = true;
        settings.onPasswordRejected();
        if (settings.automatic) throw new PasswordRejectedError();
      } else if (!snap.hasPassword) {
        sent.left = true;
      }
    }
    const mayEnterPassword = sent === null || !settings.automatic;

    const pendingIndex = steps.findIndex(
      (step, index) => step.urlMatch === pageKey && !done.has(String(index)),
    );
    const pendingStep = pendingIndex >= 0 ? steps[pendingIndex] : undefined;
    const isPassword = pendingStep?.valueRef === "$PASSWORD";
    if (pendingStep !== undefined && (mayEnterPassword || !isPassword) && (await applyPlaybookStep(ctx, pendingStep))) {
      if (isPassword) sent = sentPassword(pageKey, snap);
      done.add(String(pendingIndex));
      lastProgress = performance.now();
      report(ctx, {
        tier: 2,
        stage: "tier2_playbook",
        message: `Replaying saved sign-in step ${pendingIndex + 1} of ${steps.length}.`,
      });
      continue;
    }

    if (snap.hasTrust && !done.has("trust")) {
      if (await clickElement(ctx, [TRUST_SELECTOR], null, TRUST_PATTERN)) {
        done.add("trust");
        lastProgress = performance.now();
        report(ctx, { tier: 2, stage: "tier2_automated", message: "Confirming this browser as trusted." });
        continue;
      }
    }

    if (snap.hasEmail && !done.has("email")) {
      const submitEmail = snap.hasPassword ? null : SUBMIT_PATTERN;
      if (await fillElement(ctx, [EMAIL_SELECTOR], settings.credentials.email, submitEmail)) {
        done.add("email");
        lastProgress = performance.now();
        report(ctx, { tier: 2, stage: "tier2_automated", message: "Entering your username." });
        continue;
      }
    }

    if (snap.hasPassword && !done.has("password") && mayEnterPassword) {
      if (await fillElement(ctx, [PASSWORD_SELECTOR], settings.credentials.password, SUBMIT_PATTERN)) {
        sent = sentPassword(pageKey, snap);
        done.add("password");
        lastProgress = performance.now();
        report(ctx, { tier: 2, stage: "tier2_automated", message: "Entering your password." });
        continue;
      }
    }

    const duo = detectDuo(snap);
    if (duo !== null) {
      const now = performance.now();
      if (duoSince === null) duoSince = now;
      if (now - duoSince > settings.duoWaitMs) {
        if (settings.automatic) throw new BrowserAuthError("The Duo request was not approved in time.");
        return null;
      }
      // Duo approval time does not count against the stall timer.
      lastProgress = now;
      report(ctx, {
        tier: 2,
        stage: "tier2_duo_wait",
        duoCode: duo.code,
        message:
          duo.code === null
            ? "Waiting for Duo. Approve the push on your phone, or wait for a code to appear here."
            : `Enter code ${duo.code} in Duo Mobile to approve the sign-in.`,
      });
      continue;
    }
    duoSince = null;

    if (performance.now() - lastProgress > settings.tier2StallMs) {
      if (settings.automatic) throw new BrowserAuthError("The sign-in page stopped responding.");
      return null;
    }
    report(ctx, { tier: 2, stage: "tier2_automated", message: "Waiting for the SSO sign-in page to respond." });
  }
}

interface SentPassword {
  page: string;
  /** The page already used words like "invalid" before the password was sent. */
  hadRejectedText: boolean;
  /** A later snapshot had no password field. */
  left: boolean;
  /** Duo appeared or the rejection was reported, so nothing more can be learned. */
  settled: boolean;
}

function sentPassword(page: string, snap: PageSnapshot): SentPassword {
  return { page, hadRejectedText: REJECTED_PATTERN.test(snap.text), left: false, settled: false };
}

// The page reports no reason, so this accepts only two clear signs: the same page
// asks for the password again after it had gone, or it shows a new error next to
// the field. Callers must treat every other failure as an unanswered Duo request.
function passwordRejected(sent: SentPassword, page: string, snap: PageSnapshot): boolean {
  if (page !== sent.page || !snap.hasPassword) return false;
  return sent.left || (!sent.hadRejectedText && REJECTED_PATTERN.test(snap.text));
}

async function runTier3(ctx: AttemptContext): Promise<string> {
  const { settings, session } = ctx;
  ctx.recording = settings.playbook !== null;
  await ctx.cdp.call("Target.activateTarget", { targetId: ctx.targetId });
  if (ctx.recording) {
    await ctx.cdp.call("Runtime.addBinding", { name: RECORD_BINDING }, ctx.sid);
    await ctx.cdp.call("Page.addScriptToEvaluateOnNewDocument", { source: RECORDER_SCRIPT }, ctx.sid);
    await evaluate(ctx, RECORDER_SCRIPT);
  }
  report(ctx, {
    tier: 3,
    stage: "tier3_fallback",
    recording: ctx.recording,
    message: "Complete sign-in in the remote browser.",
  });

  const deadline = performance.now() + settings.tier3WaitMs;
  for (;;) {
    throwIfCancelled(settings.cancelSignal);
    if (performance.now() >= deadline) {
      throw new BrowserAuthError("The remote browser sign-in timed out before the token cookie appeared.");
    }
    await sleep(settings.pollIntervalMs, settings.cancelSignal);
    await relaxCookies(ctx.cdp, ctx.serverHost, ctx.fixed);
    const cookies = await readCookies(ctx);
    const token = cookies.get(session.tokenCookie);
    if (token) return token;
    const error = cookies.get(session.errorCookie);
    if (error) throw new BrowserAuthError(`VPN sign-in error: ${error}`);
  }
}

function onBindingCalled(ctx: AttemptContext, params: Record<string, unknown>, sessionId?: string): void {
  if (!ctx.recording || sessionId !== ctx.sid || params.name !== RECORD_BINDING) return;
  if (ctx.recorded.length >= MAX_RECORDED_EVENTS) return;
  const event = parseRecordedEvent(params.payload);
  // Any page can call the recorder and name another site, so the site must be the caller's own.
  if (event === null || ctx.origins.get(params.executionContextId) !== originOf(event.url)) return;
  ctx.recorded.push(event);
}

function parseRecordedEvent(payload: unknown): RawRecordedEvent | null {
  const value = typeof payload === "string" ? parseJson(payload) : payload;
  if (!isRecord(value)) return null;
  const { url, action, selector, fallbacks, text, value: fieldValue } = value;
  if (typeof url !== "string" || typeof selector !== "string") return null;
  if (action !== "fill" && action !== "click") return null;
  const event: RawRecordedEvent = { url, action, selector };
  if (isStringArray(fallbacks)) event.fallbacks = fallbacks;
  if (typeof text === "string") event.text = text;
  if (typeof fieldValue === "string") event.value = fieldValue;
  return event;
}

async function applyPlaybookStep(ctx: AttemptContext, step: PlaybookStep): Promise<boolean> {
  const selectors = [step.selector, ...(step.fallbacks ?? [])];
  if (step.action === "click") {
    return clickElement(ctx, selectors, step.text ?? null, null);
  }
  const value = valueFor(step.valueRef, ctx.settings.credentials);
  if (value === null) return false;
  return fillElement(ctx, selectors, value, null);
}

function valueFor(ref: PlaybookValueRef | undefined, credentials: Credentials): string | null {
  switch (ref) {
    case "$EMAIL":
      return credentials.email;
    case "$MYID":
      return credentials.myid;
    case "$USERNAME":
      return credentials.username;
    case "$PASSWORD":
      return credentials.password;
    default:
      return null;
  }
}

async function fillElement(
  ctx: AttemptContext,
  selectors: string[],
  value: string,
  submitPattern: string | null,
): Promise<boolean> {
  return (await evaluate(ctx, callPage(FILL_FN, { hosts: ctx.settings.hosts, selectors, value, submitPattern }))) === true;
}

async function clickElement(
  ctx: AttemptContext,
  selectors: string[],
  text: string | null,
  pattern: string | null,
): Promise<boolean> {
  return (await evaluate(ctx, callPage(CLICK_FN, { hosts: ctx.settings.hosts, selectors, text, pattern }))) === true;
}

function detectDuo(snap: PageSnapshot): { code: string | null } | null {
  if (snap.hasEmail || snap.hasPassword || !DUO_PATTERN.test(snap.text)) return null;
  return { code: extractDuoCode(snap.text, snap.verificationCode) };
}

// Duo policy allows Verified Push codes of 3 to 6 digits. The text match stops at
// phone-mask characters, so "code sent to (***-***-1234)" is not read as a code.
export function extractDuoCode(text: string, verificationCode: string | null): string | null {
  const displayed = verificationCode?.replace(/\s+/g, "") ?? "";
  if (/^\d{3,6}$/.test(displayed)) return displayed;
  const match = /\bcode[^\d*•+()-]{0,40}?\b(\d{3,6})\b(?!-)/i.exec(text);
  return match?.[1] ?? null;
}

function parseSnapshot(value: unknown): PageSnapshot {
  if (!isRecord(value)) return EMPTY_SNAPSHOT;
  return {
    url: typeof value.url === "string" ? value.url : "",
    text: typeof value.text === "string" ? value.text : "",
    verificationCode: typeof value.verificationCode === "string" ? value.verificationCode : null,
    hasEmail: value.hasEmail === true,
    hasPassword: value.hasPassword === true,
    hasTrust: value.hasTrust === true,
  };
}

async function readCookies(ctx: AttemptContext): Promise<Map<string, string>> {
  const reply = await ctx.cdp.call<{ cookies?: Array<{ name?: unknown; value?: unknown }> }>(
    "Network.getCookies",
    { urls: [ctx.session.finalUrl, `https://${ctx.serverHost}/`] },
    ctx.sid,
  );
  const values = new Map<string, string>();
  for (const cookie of reply.cookies ?? []) {
    if (typeof cookie.name === "string" && typeof cookie.value === "string") {
      values.set(cookie.name, cookie.value);
    }
  }
  return values;
}

async function currentUrl(ctx: AttemptContext): Promise<string> {
  const reply = await ctx.cdp.call<{ targetInfo?: { url?: unknown } }>("Target.getTargetInfo", {
    targetId: ctx.targetId,
  });
  const url = reply.targetInfo?.url;
  return typeof url === "string" ? url : "";
}

// Never set awaitPromise. A page can define Object.prototype.then, and then Chromium
// waits for that function even when a script returns a plain object.
async function evaluate(ctx: AttemptContext, expression: string): Promise<unknown> {
  const reply = await ctx.cdp.call<{ result?: { value?: unknown } }>(
    "Runtime.evaluate",
    { expression, returnByValue: true },
    ctx.sid,
  );
  return reply.result?.value;
}

/** Also closes a tab that was still opening when the attempt was cancelled. */
function closeTab(cdp: CdpTransport, opening: Promise<{ targetId: string }>): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, CLOSE_TAB_TIMEOUT_MS);
    void opening
      .then(({ targetId }) => cdp.call("Target.closeTarget", { targetId }))
      .catch(() => undefined)
      .finally(() => {
        clearTimeout(timer);
        resolve();
      });
  });
}

function report(ctx: AttemptContext, update: AuthProgressUpdate): void {
  const key = JSON.stringify(update);
  if (key === ctx.lastReport) return;
  ctx.lastReport = key;
  ctx.settings.onUpdate(update);
}

function callPage(fn: string, args: Record<string, unknown>): string {
  return `(${fn})(${JSON.stringify(args)})`;
}

function pageHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

function originOf(url: string): string {
  return URL.canParse(url) ? new URL(url).origin : "an unknown address";
}

function hostOf(server: string): string {
  try {
    return new URL(server).host;
  } catch {
    return server;
  }
}

function throwIfCancelled(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new BrowserAuthError("The sign-in was cancelled.");
}

/** Stops waiting when the attempt is cancelled. The work itself may go on. */
function untilCancelled<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  return new Promise((resolve, reject) => {
    const onAbort = (): void => reject(new BrowserAuthError("The sign-in was cancelled."));
    if (signal?.aborted) onAbort();
    signal?.addEventListener("abort", onAbort, { once: true });
    void work.then(resolve, reject).finally(() => signal?.removeEventListener("abort", onAbort));
  });
}

function sleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new BrowserAuthError("The sign-in was cancelled."));
      return;
    }
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(new BrowserAuthError("The sign-in was cancelled."));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

// In-page scripts. Each script is an arrow function that receives one JSON argument.
// The "uga:" marker comments identify the script in browser traces.

const PAGE_HELPERS = `
  const visible = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
  const CLICKABLE = 'button, a, input[type="submit"], input[type="button"], [role="button"]';
  const labelOf = (el) => (el.textContent || el.value || "").trim();
  const firstVisible = (selectors) => {
    for (const selector of selectors) {
      const hit = Array.from(document.querySelectorAll(selector)).find(visible);
      if (hit) return hit;
    }
    return null;
  };
  const byPattern = (source) => {
    const re = new RegExp(source, "i");
    return Array.from(document.querySelectorAll(CLICKABLE)).find((el) => visible(el) && re.test(labelOf(el))) || null;
  };
`;

const SNAPSHOT_FN = `/*uga:snapshot*/ (a) => {${PAGE_HELPERS}
  const code = document.querySelector(".verification-code");
  const trust = firstVisible([a.trustSelector]) || byPattern(a.trustPattern);
  return {
    url: location.href,
    text: document.body ? document.body.innerText.slice(0, 4000) : "",
    verificationCode: code && code.textContent ? code.textContent.trim() : null,
    hasEmail: firstVisible([a.emailSelector]) !== null,
    hasPassword: firstVisible([a.passwordSelector]) !== null,
    hasTrust: trust !== null
  };
}`;

const FILL_FN = `/*uga:fill*/ (a) => {${IN_PAGE_SIGN_IN_CHECK}
  if (!onSignInPage()) return false;
${PAGE_HELPERS}
  const el = firstVisible(a.selectors);
  if (!el) return false;
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, "value").set.call(el, a.value);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  if (a.submitPattern === null) return true;
  setTimeout(() => {
    const submit = firstVisible(['button[type="submit"]', 'input[type="submit"]']) || byPattern(a.submitPattern);
    if (submit) submit.click();
  }, 250);
  return true;
}`;

const CLICK_FN = `/*uga:click*/ (a) => {${IN_PAGE_SIGN_IN_CHECK}
  if (!onSignInPage()) return false;
${PAGE_HELPERS}
  let el = firstVisible(a.selectors);
  if (!el && a.text !== null) {
    el = Array.from(document.querySelectorAll(CLICKABLE)).find((c) => visible(c) && labelOf(c) === a.text) || null;
  }
  if (!el && a.pattern !== null) el = byPattern(a.pattern);
  if (!el) return false;
  el.click();
  return true;
}`;

const RECORDER_SCRIPT = `/*uga:recorder*/ (() => {
  if (window.__ugaRecorderInstalled) return;
  Object.defineProperty(window, "__ugaRecorderInstalled", { value: true });
  const CLICKABLE = 'button, a, input[type="submit"], input[type="button"], [role="button"]';
  const send = (event) => {
    if (typeof window.__ugaRecord === "function") window.__ugaRecord(JSON.stringify(event));
  };
  const tag = (el) => el.tagName.toLowerCase();
  const attrSelectors = (el) => ["data-testid", "name", "type", "autocomplete"]
    .filter((name) => el.getAttribute(name))
    .map((name) => tag(el) + "[" + name + "=" + JSON.stringify(el.getAttribute(name)) + "]");
  const structural = (el) => {
    const parts = [];
    let node = el;
    while (node.parentElement && parts.length < 8) {
      const same = Array.from(node.parentElement.children).filter((c) => c.tagName === node.tagName);
      parts.unshift(tag(node) + (same.length > 1 ? ":nth-of-type(" + (same.indexOf(node) + 1) + ")" : ""));
      node = node.parentElement;
    }
    return parts.join(" > ");
  };
  const describe = (el) => {
    const candidates = [];
    if (el.id) candidates.push("#" + CSS.escape(el.id));
    candidates.push(...attrSelectors(el));
    const all = candidates.concat([structural(el)]).filter((s, i, arr) => s && arr.indexOf(s) === i);
    return { selector: all[0], fallbacks: all.slice(1) };
  };
  const isField = (el) => el instanceof HTMLInputElement &&
    ["text", "email", "password", "tel", "search", "url", "number"].includes(el.type);
  const onField = (event) => {
    const el = event.target;
    if (!isField(el)) return;
    send(Object.assign({ url: location.href, action: "fill", value: el.value }, describe(el)));
  };
  const onClick = (event) => {
    const target = event.target instanceof Element ? event.target.closest(CLICKABLE) : null;
    if (!target) return;
    const text = (target.innerText || target.value || "").trim().slice(0, 80);
    send(Object.assign({ url: location.href, action: "click", text }, describe(target)));
  };
  document.addEventListener("change", onField, true);
  document.addEventListener("blur", onField, true);
  document.addEventListener("click", onClick, true);
})();`;
