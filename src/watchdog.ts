// Keeps the VPN tunnel up. Run directly, this file starts a supervisor
// that owns a worker child. SIGHUP (./reload.sh) restarts the worker so that
// edited src/*.ts files load while the container and its network namespace stay.

import { spawn, type ChildProcess, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomInt } from "node:crypto";
import { createSocket, type Socket } from "node:dgram";
import { resolve as resolvePath } from "node:path";
import { createInterface } from "node:readline";
import { clearInterval, clearTimeout, setInterval, setTimeout } from "node:timers";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_SERVER,
  loginPassword,
  SamlLogin,
  USER_AGENT,
  type PasswordLoginOptions,
  type PasswordLoginResult,
  type SamlLoginOptions,
} from "./anyconnect.ts";
import {
  getPlaybookSummary,
  resetPlaybook as resetPlaybookFile,
  runSamlAuth,
  type RunSamlAuthOptions,
  type RunSamlAuthResult,
} from "./browser-auth.ts";
import { CaptivePortal, parseRouteList } from "./captive-portal.ts";
import {
  CredentialStore,
  DEFAULT_CREDENTIAL_KEY_FILE,
  type StoredCredentials,
} from "./credentials.ts";
import { DEFAULT_HTTPS_PORTAL_PORT } from "./sni-listener.ts";
import { startWebServer } from "./web.ts";
import {
  DEFAULT_PUSH_SUBSCRIPTIONS_PATH,
  DEFAULT_VAPID_KEY_FILE,
  WebPushManager,
} from "./web-push.ts";
import type {
  ActionResult,
  AttemptStatus,
  AuthProgressUpdate,
  LoginRequest,
  PendingTargetInfo,
  PlaybookSummary,
  ReturnScope,
  SamlLoginSession,
  SavedCredentialsSummary,
  VpnStatus,
  WebController,
} from "./types.ts";
import { DEFAULT_DUO_MODE, type DuoMode } from "./types.ts";

export interface WatchdogConfig {
  appTitle: string;
  vpnServer: string;
  vpnGroup: string;
  vpnUserDomain: string;
  vpnRoutes: string;
  cdpUrl: string;
  playbookPath: string;
  credentialKeyFile: string;
  credentialsPath: string;
  vapidKeyFile: string;
  pushSubscriptionsPath: string;
  webHost: string;
  webPort: number;
  loginPageUrl: string;
  browserUrl: string;
  captivePortalEnabled: boolean;
  captivePortalHost: string;
  captivePortalPort: number;
  httpsCaptivePort: number;
  captivePortalIface: string;
  renewBeforeSec: number;
  idleKeepaliveMs: number;
  idleKeepaliveHost: string;
  idleKeepalivePort: number;
  monitorIntervalMs: number;
  tunnelConnectTimeoutMs: number;
}

const DEFAULT_MONITOR_MS = 15_000;
const DEFAULT_TUNNEL_CONNECT_MS = 60_000;
const KEEPALIVE_TIMEOUT_MS = 1_500;
const TUNNEL_STOP_GRACE_MS = 15_000;
const SUPERVISOR_RESTART_MS = 3_000;
const WORKER_STOP_TIMEOUT_MS = 30_000;
const SESSION_EXPIRY_PATTERN = /Session authentication will expire at (.+)$/;
const CONNECTED_PREFIX = "Configured as";
const DNS_HEADER_BYTES = 12;

function textEnv(env: NodeJS.ProcessEnv, name: string, fallback: string): string {
  const raw = env[name];
  if (raw === undefined) return fallback;
  const value = raw.trim();
  return value === "" ? fallback : value;
}

function intEnv(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = textEnv(env, name, "");
  if (raw === "") return fallback;
  if (!/^\d+$/.test(raw)) throw new Error(`${name} must be a whole number.`);
  return Number.parseInt(raw, 10);
}

function boolEnv(env: NodeJS.ProcessEnv, name: string, fallback: boolean): boolean {
  const raw = textEnv(env, name, "").toLowerCase();
  if (raw === "") return fallback;
  if (["1", "true", "yes", "on"].includes(raw)) return true;
  if (["0", "false", "no", "off"].includes(raw)) return false;
  throw new Error(`${name} must be true or false.`);
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): WatchdogConfig {
  const vpnServer = textEnv(env, "VPN_SERVER", DEFAULT_SERVER);
  try {
    new URL(vpnServer);
  } catch {
    throw new Error("VPN_SERVER must be an absolute URL.");
  }
  const appTitle = textEnv(env, "APP_TITLE", "Doggy Door");
  return {
    // Older .env files contain the repository name as the default title.
    appTitle: appTitle === "Doggy-Door" ? "Doggy Door" : appTitle,
    vpnServer,
    vpnGroup: textEnv(env, "VPN_GROUP", "01 Default"),
    vpnUserDomain: textEnv(env, "VPN_USER_DOMAIN", "uga.edu"),
    vpnRoutes: textEnv(env, "VPN_ROUTES", "128.192.0.0/16"),
    cdpUrl: textEnv(env, "CDP_URL", "http://127.0.0.1:9222"),
    playbookPath: textEnv(env, "PLAYBOOK_PATH", "/data/saml_playbook.json"),
    credentialKeyFile: textEnv(env, "CREDENTIAL_KEY_FILE", DEFAULT_CREDENTIAL_KEY_FILE),
    credentialsPath: textEnv(env, "CREDENTIALS_PATH", "/data/credentials.enc"),
    vapidKeyFile: textEnv(env, "VAPID_KEY_FILE", DEFAULT_VAPID_KEY_FILE),
    pushSubscriptionsPath: textEnv(env, "PUSH_SUBSCRIPTIONS_PATH", DEFAULT_PUSH_SUBSCRIPTIONS_PATH),
    webHost: textEnv(env, "WEB_HOST", "127.0.0.1"),
    webPort: intEnv(env, "WEB_PORT", 8080),
    loginPageUrl: textEnv(env, "LOGIN_PAGE_URL", ""),
    browserUrl: textEnv(env, "BROWSER_URL", ""),
    captivePortalEnabled: boolEnv(env, "CAPTIVE_PORTAL_ENABLED", true),
    captivePortalHost: textEnv(env, "CAPTIVE_PORTAL_HOST", "0.0.0.0"),
    captivePortalPort: intEnv(env, "CAPTIVE_PORTAL_PORT", 8081),
    httpsCaptivePort: intEnv(env, "HTTPS_CAPTIVE_PORT", DEFAULT_HTTPS_PORTAL_PORT),
    captivePortalIface: textEnv(env, "CAPTIVE_PORTAL_IFACE", "tailscale0"),
    renewBeforeSec: intEnv(env, "RENEW_BEFORE_MIN", 20) * 60,
    idleKeepaliveMs: intEnv(env, "IDLE_KEEPALIVE_MIN", 15) * 60_000,
    idleKeepaliveHost: textEnv(env, "IDLE_KEEPALIVE_HOST", "128.192.0.1"),
    idleKeepalivePort: intEnv(env, "IDLE_KEEPALIVE_PORT", 53),
    monitorIntervalMs: DEFAULT_MONITOR_MS,
    tunnelConnectTimeoutMs: DEFAULT_TUNNEL_CONNECT_MS,
  };
}

function logLine(message: string): void {
  console.log(`${new Date().toISOString()} ${message}`);
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : "unknown error";
}

// Resolves true when the promise settles within ms, false on timeout.
function waitWithTimeout(work: Promise<void>, ms: number): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => resolve(false), ms);
    void work.then(() => {
      clearTimeout(timer);
      resolve(true);
    });
  });
}

export interface TunnelHandle {
  readonly expiry: number | null;
  alive(): boolean;
  waitConnected(timeoutMs: number): Promise<boolean>;
  stop(): Promise<void>;
}

export class OpenConnectTunnel implements TunnelHandle {
  readonly #child: ChildProcessWithoutNullStreams;
  readonly #exitedPromise: Promise<void>;
  readonly #waiters = new Set<() => void>();
  #expiry: number | null = null;
  #connected = false;
  #finished = false;

  constructor(cookie: string, config: Pick<WatchdogConfig, "vpnServer" | "vpnRoutes">) {
    const serverHost = new URL(config.vpnServer).host;
    const child = spawn(
      "openconnect",
      [
        "--protocol=anyconnect",
        `--useragent=${USER_AGENT}`,
        "--os=win",
        "--cookie-on-stdin",
        `--script=vpn-slice --route-splits ${config.vpnRoutes}`,
        serverHost,
      ],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    this.#child = child;
    this.#exitedPromise = new Promise<void>((resolve) => {
      child.once("exit", () => resolve());
      child.once("error", () => resolve());
    });
    child.on("exit", (code, signal) => {
      logLine(`openconnect exited (code ${code ?? "none"}, signal ${signal ?? "none"})`);
      this.#settle();
    });
    child.on("error", (err) => {
      logLine(`openconnect failed: ${err.message}`);
      this.#settle();
    });
    child.stdin.on("error", (err) => logLine(`openconnect stdin: ${err.message}`));
    child.stdin.end(`${cookie}\n`);
    for (const stream of [child.stdout, child.stderr]) {
      stream.on("error", (err) => logLine(`openconnect stream: ${err.message}`));
      createInterface({ input: stream, crlfDelay: Infinity }).on("line", (line) => {
        this.#onLine(line);
      });
    }
  }

  get expiry(): number | null {
    return this.#expiry;
  }

  alive(): boolean {
    return !this.#finished && this.#child.exitCode === null && this.#child.signalCode === null;
  }

  waitConnected(timeoutMs: number): Promise<boolean> {
    if (this.#connected) return Promise.resolve(true);
    if (this.#finished) return Promise.resolve(false);
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.#waiters.delete(settle);
        resolve(false);
      }, timeoutMs);
      const settle = (): void => {
        clearTimeout(timer);
        this.#waiters.delete(settle);
        resolve(this.#connected);
      };
      this.#waiters.add(settle);
    });
  }

  async stop(): Promise<void> {
    if (!this.alive()) return;
    this.#child.kill("SIGTERM");
    const exited = await waitWithTimeout(this.#exitedPromise, TUNNEL_STOP_GRACE_MS);
    if (!exited) {
      this.#child.kill("SIGKILL");
      await this.#exitedPromise;
    }
  }

  #onLine(line: string): void {
    logLine(`openconnect: ${line}`);
    const expiry = SESSION_EXPIRY_PATTERN.exec(line)?.[1];
    if (expiry !== undefined) {
      const ms = Date.parse(expiry.trim());
      if (!Number.isNaN(ms)) this.#expiry = Math.floor(ms / 1000);
    }
    if (line.startsWith(CONNECTED_PREFIX)) {
      this.#connected = true;
      this.#notifyWaiters();
    }
  }

  #settle(): void {
    this.#finished = true;
    this.#notifyWaiters();
  }

  #notifyWaiters(): void {
    for (const waiter of [...this.#waiters]) waiter();
  }
}

// Sends a minimal DNS query for the root NS record. Never throws.
export async function sendKeepalivePacket(host: string, port: number): Promise<void> {
  const packet = Buffer.alloc(DNS_HEADER_BYTES + 5);
  packet.writeUInt16BE(randomInt(0x10000), 0);
  packet.writeUInt16BE(0x0100, 2); // recursion desired
  packet.writeUInt16BE(1, 4); // one question
  packet.writeUInt8(0, 12); // root name
  packet.writeUInt16BE(2, 13); // QTYPE NS
  packet.writeUInt16BE(1, 15); // QCLASS IN

  await new Promise<void>((resolve) => {
    let socket: Socket | undefined;
    let timer: NodeJS.Timeout | undefined;
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket?.close();
      resolve();
    };
    try {
      socket = createSocket("udp4");
      socket.once("message", finish);
      socket.once("error", finish);
      timer = setTimeout(finish, KEEPALIVE_TIMEOUT_MS);
      socket.send(packet, port, host, (err) => {
        if (err) finish();
      });
    } catch {
      finish();
    }
  });
}

export interface WatchdogDeps {
  loginPassword: (options: PasswordLoginOptions) => Promise<PasswordLoginResult>;
  startSamlSession: (options: SamlLoginOptions) => Promise<SamlLoginSession>;
  runSamlAuth: (options: RunSamlAuthOptions) => Promise<RunSamlAuthResult>;
  createTunnel: (sessionToken: string) => TunnelHandle;
  sendKeepalive: (host: string, port: number) => Promise<void>;
  getPlaybookSummary: (playbookPath: string) => Promise<PlaybookSummary>;
  resetPlaybookFile: (playbookPath: string) => Promise<void>;
  ensureCredentialKey: () => Promise<void>;
  loadSavedCredentials: () => Promise<StoredCredentials | null>;
  saveCredentials: (creds: { username: string; password: string; duoMode?: DuoMode }) => Promise<SavedCredentialsSummary>;
  clearCredentials: () => Promise<SavedCredentialsSummary>;
  getSavedCredentialsSummary: () => Promise<SavedCredentialsSummary>;
  setCaptivePortal: (active: boolean) => Promise<boolean>;
  webPush?: WebPushManager | null;
  now: () => number;
  log: (message: string) => void;
}

function defaultDeps(config: WatchdogConfig): WatchdogDeps {
  const credentials = new CredentialStore({
    keyFile: config.credentialKeyFile,
    credentialsPath: config.credentialsPath,
  });
  return {
    loginPassword,
    startSamlSession: (options) => SamlLogin.start(options),
    runSamlAuth,
    createTunnel: (sessionToken) => new OpenConnectTunnel(sessionToken, config),
    sendKeepalive: sendKeepalivePacket,
    getPlaybookSummary,
    resetPlaybookFile,
    ensureCredentialKey: () => credentials.ensureKey(),
    loadSavedCredentials: () => credentials.load(),
    saveCredentials: (creds) => credentials.save(creds),
    clearCredentials: () => credentials.clear(),
    getSavedCredentialsSummary: () => credentials.getSummary(),
    setCaptivePortal: async () => false,
    now: () => Date.now(),
    log: logLine,
  };
}

function idleAttempt(browserUrl: string): AttemptStatus {
  return {
    active: false,
    tier: null,
    stage: "idle",
    message: "",
    username: null,
    pushSentAt: null,
    duoCode: null,
    error: null,
    startedAt: null,
    browserUrl,
    recording: false,
  };
}

function emptyPlaybook(): PlaybookSummary {
  return { exists: false, stepCount: 0, updatedAt: null, steps: [] };
}

function emptySavedCredentials(): SavedCredentialsSummary {
  return { enabled: true, saved: false, username: null, duoMode: DEFAULT_DUO_MODE, updatedAt: null };
}

function throwIfCancelled(signal: AbortSignal): void {
  if (signal.aborted) throw new Error("The sign-in was cancelled.");
}

export class Watchdog implements WebController {
  readonly #config: WatchdogConfig;
  readonly #deps: WatchdogDeps;
  #attempt: AttemptStatus;
  #playbookSummary: PlaybookSummary = emptyPlaybook();
  #savedCredentials: SavedCredentialsSummary;
  #captivePortalActive = false;
  #tunnel: TunnelHandle | null = null;
  #cookie: string | null = null;
  #method: string | null = null;
  #fallbackController: AbortController | null = null;
  #cancelController: AbortController | null = null;
  #monitorTimer: NodeJS.Timeout | null = null;
  #ticking = false;
  #stopped = false;
  #lastKeepaliveAt = 0;

  constructor(config: WatchdogConfig, deps: Partial<WatchdogDeps> = {}) {
    this.#config = config;
    this.#deps = { ...defaultDeps(config), ...deps };
    this.#attempt = idleAttempt(config.browserUrl);
    this.#savedCredentials = emptySavedCredentials();
  }

  async init(): Promise<void> {
    await this.#ensureCredentialKey();
    await this.#refreshPlaybook();
    await this.#refreshSavedCredentials();
    if (this.#deps.webPush != null) {
      try {
        await this.#deps.webPush.init();
      } catch (err: unknown) {
        this.#deps.log(`Web Push init failed: ${errorMessage(err)}`);
      }
    }
    await this.#syncCaptivePortal(true);
    if (this.#monitorTimer !== null) clearInterval(this.#monitorTimer);
    this.#monitorTimer = setInterval(() => {
      void this.tick();
    }, this.#config.monitorIntervalMs);
    this.#monitorTimer.unref();
  }

  async stop(): Promise<void> {
    this.#stopped = true;
    if (this.#monitorTimer !== null) {
      clearInterval(this.#monitorTimer);
      this.#monitorTimer = null;
    }
    this.#cancelController?.abort();
    const tunnel = this.#tunnel;
    this.#tunnel = null;
    if (tunnel !== null) await tunnel.stop();
    await this.#syncCaptivePortal(false, true);
  }

  getStatus(): VpnStatus {
    const tunnel = this.#tunnel;
    const publicKey = this.#deps.webPush?.publicKey ?? null;
    return {
      connected: tunnel !== null && tunnel.alive(),
      expiry: tunnel?.expiry ?? null,
      method: this.#method,
      attempt: { ...this.#attempt },
      playbook: { ...this.#playbookSummary, steps: [...this.#playbookSummary.steps] },
      savedCredentials: { ...this.#savedCredentials },
      captivePortalActive: this.#captivePortalActive,
      webPush: {
        enabled: publicKey !== null,
        publicKey,
      },
      browserUrl: this.#config.browserUrl,
    };
  }

  getPendingTarget(peerIp: string): PendingTargetInfo | null {
    return this.#deps.webPush?.getPendingTarget(peerIp) ?? null;
  }

  async subscribePush(peerIp: string, subscription: unknown, muted = false): Promise<ActionResult> {
    if (this.#deps.webPush == null) {
      return { ok: false, error: "Web Push alerts are not enabled." };
    }
    try {
      await this.#deps.webPush.subscribe(peerIp, subscription, muted);
      return { ok: true };
    } catch (err: unknown) {
      return { ok: false, error: errorMessage(err) };
    }
  }

  async unsubscribePush(endpoint: string): Promise<ActionResult> {
    if (this.#deps.webPush == null) {
      return { ok: false, error: "Web Push alerts are not enabled." };
    }
    try {
      await this.#deps.webPush.unsubscribe(endpoint);
      return { ok: true };
    } catch (err: unknown) {
      return { ok: false, error: errorMessage(err) };
    }
  }

  getAllowedReturnScope(): ReturnScope {
    return {
      domain: this.#config.vpnUserDomain,
      cidrs: parseRouteList(this.#config.vpnRoutes),
    };
  }

  startLogin(req: LoginRequest): ActionResult {
    if (this.#stopped) return { ok: false, error: "The watchdog is stopping." };
    if (this.#attempt.active) {
      return { ok: false, error: "A sign-in attempt is already in progress." };
    }
    if (req.useSaved === true) {
      if (!this.#savedCredentials.enabled || !this.#savedCredentials.saved) {
        return { ok: false, error: "No saved credentials are available." };
      }
    } else {
      const username = (req.username ?? "").trim();
      const password = req.password ?? "";
      if (username.length === 0 || password.length === 0) {
        return { ok: false, error: "Username and password are required." };
      }
    }

    const fallbackController = new AbortController();
    const cancelController = new AbortController();
    this.#fallbackController = fallbackController;
    this.#cancelController = cancelController;
    const displayUser = req.useSaved === true ? this.#savedCredentials.username : (req.username ?? "").trim();
    this.#attempt = {
      ...this.#attempt,
      active: true,
      tier: null,
      stage: "idle",
      message: "Starting sign-in.",
      username: displayUser,
      pushSentAt: null,
      duoCode: null,
      error: null,
      startedAt: this.#deps.now(),
      recording: false,
    };
    void this.#runAuth(req, fallbackController, cancelController);
    return { ok: true };
  }

  triggerFallback(): ActionResult {
    if (!this.#attempt.active) return { ok: false, error: "No sign-in attempt is running." };
    if (this.#attempt.tier === 3) return { ok: true };
    this.#fallbackController?.abort();
    return { ok: true };
  }

  triggerReconnect(): ActionResult {
    if (this.#attempt.active) {
      return { ok: false, error: "A sign-in attempt is already in progress." };
    }
    void this.tick();
    return { ok: true };
  }

  resetPlaybook(): ActionResult {
    this.#playbookSummary = emptyPlaybook();
    void this.#resetPlaybookFile();
    return { ok: true };
  }

  async forgetCredentials(): Promise<ActionResult> {
    try {
      this.#savedCredentials = await this.#deps.clearCredentials();
      this.#deps.log("Cleared saved credentials.");
      return { ok: true };
    } catch (err: unknown) {
      const reason = errorMessage(err);
      this.#deps.log(`Clearing saved credentials failed: ${reason}`);
      return { ok: false, error: reason };
    }
  }

  async tick(): Promise<void> {
    if (this.#ticking || this.#stopped || this.#attempt.active) return;
    this.#ticking = true;
    try {
      await this.#checkTunnel();
    } catch (err: unknown) {
      this.#deps.log(`Monitor check failed: ${errorMessage(err)}`);
    } finally {
      this.#ticking = false;
    }
  }

  // Sign-in pipeline: tier 1 (direct password + Duo push), then tier 2
  // (automated Chrome), then tier 3 (remote browser with recording).
  async #runAuth(
    req: LoginRequest,
    fallbackController: AbortController,
    cancelController: AbortController,
  ): Promise<void> {
    const cancelSignal = cancelController.signal;
    try {
      const creds = await this.#resolveCredentials(req, cancelSignal);
      this.#patchAttempt({ username: creds.username });
      const duoMode = req.duoMode ?? creds.duoMode;

      let connected = false;
      if (duoMode !== "verified_push") {
        const direct = await this.#tryPasswordLogin(creds, cancelSignal);
        if (direct !== null) {
          await this.#connectTunnel(direct.sessionToken, `Non-SAML (${direct.tunnelGroup})`, cancelSignal);
          connected = true;
        }
      }
      if (!connected) {
        await this.#runSamlFlow(creds, fallbackController, cancelSignal);
      }

      // A saved sign-in rewrites the file only to remember a changed Duo mode, and
      // only if the credentials were not forgotten while the sign-in ran.
      const shouldSave =
        req.useSaved === true
          ? this.#savedCredentials.saved && duoMode !== creds.duoMode
          : req.saveCredentials === true && this.#savedCredentials.enabled;
      if (shouldSave) {
        await this.#persistCredentials({ ...creds, duoMode });
      }
    } catch (err: unknown) {
      this.#finishAfterError(err, cancelSignal);
    }
  }

  async #resolveCredentials(
    req: LoginRequest,
    cancelSignal: AbortSignal,
  ): Promise<{ username: string; password: string; duoMode: DuoMode }> {
    if (req.useSaved === true) {
      const saved = await this.#deps.loadSavedCredentials();
      throwIfCancelled(cancelSignal);
      if (saved === null) {
        throw new Error("No saved credentials are available.");
      }
      return { username: saved.username, password: saved.password, duoMode: saved.duoMode };
    }
    const username = (req.username ?? "").trim();
    const password = req.password ?? "";
    if (username.length === 0 || password.length === 0) {
      throw new Error("Username and password are required.");
    }
    return { username, password, duoMode: DEFAULT_DUO_MODE };
  }

  async #tryPasswordLogin(
    creds: { username: string; password: string },
    cancelSignal: AbortSignal,
  ): Promise<PasswordLoginResult | null> {
    const pushSentAt = this.#deps.now();
    this.#patchAttempt({
      tier: 1,
      stage: "tier1_password",
      pushSentAt,
      message: `Duo push requested for ${creds.username}. Verify the timestamp before approving on your phone.`,
    });
    try {
      const result = await this.#deps.loginPassword({
        username: creds.username,
        password: creds.password,
        server: this.#config.vpnServer,
      });
      throwIfCancelled(cancelSignal);
      return result;
    } catch (err: unknown) {
      throwIfCancelled(cancelSignal);
      const reason = errorMessage(err);
      this.#deps.log(`Direct non-SAML sign-in failed: ${reason}`);
      this.#patchAttempt({
        pushSentAt: null,
        message: `Direct non-SAML failed (${reason}). Falling back to automated Chrome SSO.`,
      });
      return null;
    }
  }

  async #runSamlFlow(
    creds: { username: string; password: string },
    fallbackController: AbortController,
    cancelSignal: AbortSignal,
  ): Promise<void> {
    this.#patchAttempt({ tier: 2, stage: "tier2_init", message: "Opening the SSO sign-in page." });
    const result = await this.#deps.runSamlAuth({
      startSession: () =>
        this.#deps.startSamlSession({ group: this.#config.vpnGroup, server: this.#config.vpnServer }),
      username: creds.username,
      password: creds.password,
      userDomain: this.#config.vpnUserDomain,
      cdpUrl: this.#config.cdpUrl,
      playbookPath: this.#config.playbookPath,
      fallbackSignal: fallbackController.signal,
      cancelSignal,
      onUpdate: (update) => this.#onAuthUpdate(update),
    });
    throwIfCancelled(cancelSignal);
    const sessionToken = await result.session.finish(result.token);
    throwIfCancelled(cancelSignal);
    await this.#refreshPlaybook();
    const method = result.usedTier === 2 ? "SAML (automated)" : "SAML (remote browser)";
    await this.#connectTunnel(sessionToken, method, cancelSignal);
  }

  #onAuthUpdate(update: AuthProgressUpdate): void {
    const pushSentAt =
      update.stage === "tier2_duo_wait"
        ? (this.#attempt.pushSentAt ?? this.#deps.now())
        : update.tier === 3
          ? null
          : this.#attempt.pushSentAt;
    this.#patchAttempt({
      tier: update.tier,
      stage: update.stage,
      message: update.message,
      pushSentAt,
      duoCode: update.duoCode ?? null,
      recording: update.recording ?? this.#attempt.recording,
    });
  }

  async #connectTunnel(sessionToken: string, method: string, cancelSignal: AbortSignal): Promise<void> {
    this.#patchAttempt({ stage: "connecting_tunnel", message: "Starting VPN tunnel..." });
    const previous = this.#tunnel;
    this.#tunnel = null;
    if (previous !== null) await previous.stop();
    throwIfCancelled(cancelSignal);

    this.#cookie = sessionToken;
    const tunnel = this.#deps.createTunnel(sessionToken);
    const connected = await tunnel.waitConnected(this.#config.tunnelConnectTimeoutMs);
    if (cancelSignal.aborted) {
      await tunnel.stop();
      throwIfCancelled(cancelSignal);
    }
    if (!connected) {
      await tunnel.stop();
      throw new Error("The VPN tunnel did not connect in time.");
    }

    this.#tunnel = tunnel;
    this.#method = method;
    this.#lastKeepaliveAt = this.#deps.now();
    this.#deps.webPush?.clearPendingTargets();
    await this.#syncCaptivePortal(false, true);
    this.#patchAttempt({
      active: false,
      stage: "succeeded",
      message: "VPN connected.",
      pushSentAt: null,
      duoCode: null,
      error: null,
      recording: false,
    });
    this.#deps.log(`VPN connected via ${method}.`);
  }

  async #persistCredentials(creds: { username: string; password: string; duoMode: DuoMode }): Promise<void> {
    try {
      this.#savedCredentials = await this.#deps.saveCredentials(creds);
      this.#deps.log("Saved encrypted credentials for future sign-ins.");
    } catch (err: unknown) {
      this.#deps.log(`Saving credentials failed: ${errorMessage(err)}`);
    }
  }

  #finishAfterError(err: unknown, cancelSignal: AbortSignal): void {
    if (cancelSignal.aborted) {
      this.#patchAttempt({
        active: false,
        stage: "idle",
        message: "Sign-in cancelled.",
        pushSentAt: null,
        duoCode: null,
        error: null,
        recording: false,
      });
      return;
    }
    const message = errorMessage(err);
    this.#deps.log(`Sign-in failed: ${message}`);
    this.#patchAttempt({
      active: false,
      stage: "failed",
      message: "Sign-in failed.",
      error: message,
      pushSentAt: null,
      duoCode: null,
      recording: false,
    });
  }

  async #checkTunnel(): Promise<void> {
    const nowMs = this.#deps.now();
    const nowSec = Math.floor(nowMs / 1000);
    const tunnel = this.#tunnel;

    if (tunnel === null) {
      await this.#syncCaptivePortal(true);
      return;
    }
    if (!tunnel.alive()) {
      if (await this.#reuseCookie(tunnel, nowSec)) return;
      if (this.#attempt.active || this.#stopped) return;
      await this.#syncCaptivePortal(true);
      return;
    }

    if (this.#captivePortalActive) {
      await this.#syncCaptivePortal(false);
    }

    if (this.#config.idleKeepaliveMs > 0 && nowMs - this.#lastKeepaliveAt >= this.#config.idleKeepaliveMs) {
      this.#lastKeepaliveAt = nowMs;
      try {
        await this.#deps.sendKeepalive(this.#config.idleKeepaliveHost, this.#config.idleKeepalivePort);
      } catch (err: unknown) {
        this.#deps.log(`Keepalive failed: ${errorMessage(err)}`);
      }
    }
  }

  // Returns true when a tunnel with the saved cookie connected and replaced dead.
  // Otherwise returns false, and the caller enables the captive portal.
  async #reuseCookie(dead: TunnelHandle, nowSec: number): Promise<boolean> {
    const cookie = this.#cookie;
    if (cookie === null || dead.expiry === null) return false;
    if (nowSec >= dead.expiry - this.#config.renewBeforeSec) return false;

    const retry = this.#deps.createTunnel(cookie);
    const connected = await retry.waitConnected(this.#config.tunnelConnectTimeoutMs);
    const stillCurrent = this.#tunnel === dead && !this.#attempt.active && !this.#stopped;
    if (connected && retry.alive() && stillCurrent) {
      this.#tunnel = retry;
      this.#lastKeepaliveAt = this.#deps.now();
      await this.#syncCaptivePortal(false, true);
      this.#deps.log("Reconnected with the existing session.");
      return true;
    }

    await retry.stop();
    if (!connected || !retry.alive()) {
      if (this.#cookie === cookie) this.#cookie = null;
    }
    return false;
  }

  async #syncCaptivePortal(active: boolean, force = false): Promise<void> {
    if (!force && active === this.#captivePortalActive) return;
    try {
      this.#captivePortalActive = await this.#deps.setCaptivePortal(active);
    } catch (err: unknown) {
      this.#captivePortalActive = false;
      this.#deps.log(`Captive portal update failed: ${errorMessage(err)}`);
    }
  }

  async #refreshPlaybook(): Promise<void> {
    try {
      this.#playbookSummary = await this.#deps.getPlaybookSummary(this.#config.playbookPath);
    } catch (err: unknown) {
      this.#deps.log(`Playbook refresh failed: ${errorMessage(err)}`);
    }
  }

  async #resetPlaybookFile(): Promise<void> {
    try {
      await this.#deps.resetPlaybookFile(this.#config.playbookPath);
    } catch (err: unknown) {
      this.#deps.log(`Playbook reset failed: ${errorMessage(err)}`);
    }
  }

  async #ensureCredentialKey(): Promise<void> {
    try {
      await this.#deps.ensureCredentialKey();
    } catch (err: unknown) {
      this.#deps.log(`Credential key startup check failed: ${errorMessage(err)}`);
    }
  }

  async #refreshSavedCredentials(): Promise<void> {
    try {
      this.#savedCredentials = await this.#deps.getSavedCredentialsSummary();
    } catch (err: unknown) {
      this.#savedCredentials = emptySavedCredentials();
      this.#deps.log(`Saved credentials check failed: ${errorMessage(err)}`);
    }
  }

  #patchAttempt(patch: Partial<AttemptStatus>): void {
    this.#attempt = { ...this.#attempt, ...patch };
  }
}

// Supervisor and worker

const SELF_PATH = fileURLToPath(import.meta.url);

function isMainEntry(): boolean {
  const entry = process.argv[1];
  return entry !== undefined && resolvePath(entry) === SELF_PATH;
}

function runSupervisor(): void {
  let child: ChildProcess | null = null;
  let shuttingDown = false;
  let reloading = false;
  let restartTimer: NodeJS.Timeout | null = null;
  let killTimer: NodeJS.Timeout | null = null;

  const spawnWorker = (): void => {
    if (restartTimer !== null) {
      clearTimeout(restartTimer);
      restartTimer = null;
    }
    const started = spawn(process.execPath, [SELF_PATH], {
      env: { ...process.env, WATCHDOG_CHILD: "1" },
      stdio: "inherit",
    });
    child = started;
    started.on("error", (err) => logLine(`supervisor: worker failed to start: ${err.message}`));
    started.on("exit", (code, signal) => {
      if (child === started) child = null;
      if (killTimer !== null) {
        clearTimeout(killTimer);
        killTimer = null;
      }
      if (shuttingDown) {
        process.exit(0);
      }
      if (reloading) {
        reloading = false;
        logLine("supervisor: starting the reloaded worker");
        spawnWorker();
        return;
      }
      logLine(`supervisor: worker exited (code ${code ?? "none"}, signal ${signal ?? "none"}), restarting in 3 s`);
      restartTimer = setTimeout(spawnWorker, SUPERVISOR_RESTART_MS);
    });
  };

  process.on("SIGHUP", () => {
    if (shuttingDown || reloading) return;
    logLine("supervisor: SIGHUP, reloading the worker");
    const current = child;
    if (current === null) {
      spawnWorker();
      return;
    }
    reloading = true;
    killTimer = setTimeout(() => {
      logLine("supervisor: worker did not exit in time, sending SIGKILL");
      current.kill("SIGKILL");
    }, WORKER_STOP_TIMEOUT_MS);
    current.kill("SIGTERM");
  });

  process.on("SIGUSR1", () => {
    child?.kill("SIGUSR1");
  });

  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (restartTimer !== null) {
      clearTimeout(restartTimer);
      restartTimer = null;
    }
    const current = child;
    if (current === null) {
      process.exit(0);
      return;
    }
    logLine(`supervisor: ${signal}, stopping the worker`);
    current.kill(signal);
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  spawnWorker();
}

async function runWorker(): Promise<void> {
  const config = loadConfig();
  const routes = parseRouteList(config.vpnRoutes);
  const webPush = new WebPushManager({
    vapidKeyFile: config.vapidKeyFile,
    subscriptionsPath: config.pushSubscriptionsPath,
    log: logLine,
  });

  const captivePortal = new CaptivePortal({
    enabled: config.captivePortalEnabled,
    loginPageUrl: config.loginPageUrl,
    host: config.captivePortalHost,
    port: config.captivePortalPort,
    httpsPort: config.httpsCaptivePort,
    title: config.appTitle,
    iface: config.captivePortalIface,
    routes,
    allowedDomain: config.vpnUserDomain,
    vpnServerHost: new URL(config.vpnServer).hostname,
    onHttpsIntercept: (event) => {
      void webPush.notifyIntercept(event.peerIp, event.host);
    },
    log: logLine,
  });
  await captivePortal.start();
  if (captivePortal.port !== null) {
    logLine(
      `captive-portal: HTTP redirect on ${config.captivePortalHost}:${captivePortal.port}, HTTPS listener on ${captivePortal.httpsPort ?? "off"}`,
    );
  }

  const watchdog = new Watchdog(config, {
    setCaptivePortal: (active) => captivePortal.setTunnelConnected(!active),
    webPush,
  });
  await watchdog.init();
  const web = await startWebServer({
    controller: watchdog,
    host: config.webHost,
    port: config.webPort,
    title: config.appTitle,
  });
  logLine(`web: listening on ${web.host}:${web.port}`);

  process.on("SIGUSR1", () => {
    const result = watchdog.triggerReconnect();
    logLine(result.ok ? "reconnect requested" : `reconnect not started: ${result.error ?? "unknown error"}`);
  });

  const shutdown = (): void => {
    void (async () => {
      logLine("shutting down");
      try {
        await web.close();
      } catch (err: unknown) {
        logLine(`web close failed: ${errorMessage(err)}`);
      }
      await watchdog.stop();
      try {
        await captivePortal.stop();
      } catch (err: unknown) {
        logLine(`captive portal close failed: ${errorMessage(err)}`);
      }
      process.exit(0);
    })();
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}

if (isMainEntry()) {
  if (process.env.WATCHDOG_CHILD === "1") {
    runWorker().catch((err: unknown) => {
      logLine(`worker failed: ${errorMessage(err)}`);
      process.exit(1);
    });
  } else {
    runSupervisor();
  }
}
