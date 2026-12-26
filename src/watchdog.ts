// Keeps the VPN tunnel up and serves the portal. src/signin.ts signs in and hands
// over a session token, so this process never holds a password. Run directly, this file starts a supervisor
// that owns a worker child. SIGHUP (./reload.sh) restarts the worker so that
// edited src/*.ts files load while the container and its network namespace stay.

import { spawn, type ChildProcess, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomInt } from "node:crypto";
import { createSocket, type Socket } from "node:dgram";
import { resolve as resolvePath } from "node:path";
import { createInterface } from "node:readline";
import { clearInterval, clearTimeout, setInterval, setTimeout } from "node:timers";
import { fileURLToPath } from "node:url";
import { DEFAULT_SERVER, USER_AGENT } from "./anyconnect.ts";
import { CaptivePortal, parseRouteList } from "./captive-portal.ts";
import { boolEnv, intEnv, textEnv } from "./env.ts";
import {
  connectToSignIn,
  DEFAULT_SIGNIN_SOCKET,
  type AskSignIn,
  type SignInAttempt,
  type SignInStatus,
  type SocketResult,
  type VpnSession,
} from "./signin-protocol.ts";
import { DEFAULT_HTTPS_PORTAL_PORT, type InterceptEvent } from "./sni-listener.ts";
import { startWebServer } from "./web.ts";
import type { ActionResult, PendingTargetInfo, ReturnScope, VpnStatus, WebController } from "./types.ts";

export interface WatchdogConfig {
  appTitle: string;
  vpnServer: string;
  vpnUserDomain: string;
  vpnRoutes: string;
  signInSocket: string;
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
const SIGN_IN_POLL_MS = 1_000;
const PENDING_TARGET_TTL_MS = 10 * 60_000;
const DEFAULT_TUNNEL_CONNECT_MS = 60_000;
const KEEPALIVE_TIMEOUT_MS = 1_500;
const TUNNEL_STOP_GRACE_MS = 15_000;
const SUPERVISOR_RESTART_MS = 3_000;
const WORKER_STOP_TIMEOUT_MS = 30_000;
const SESSION_EXPIRY_PATTERN = /Session authentication will expire at (.+)$/;
const CONNECTED_PREFIX = "Configured as";
const DNS_HEADER_BYTES = 12;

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
    vpnUserDomain: textEnv(env, "VPN_USER_DOMAIN", "uga.edu"),
    vpnRoutes: textEnv(env, "VPN_ROUTES", "128.192.0.0/16"),
    signInSocket: textEnv(env, "SIGNIN_SOCKET", DEFAULT_SIGNIN_SOCKET),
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
  ask: AskSignIn;
  createTunnel: (sessionToken: string) => TunnelHandle;
  sendKeepalive: (host: string, port: number) => Promise<void>;
  setCaptivePortal: (active: boolean) => Promise<boolean>;
  now: () => number;
  log: (message: string) => void;
}

function defaultDeps(config: WatchdogConfig): WatchdogDeps {
  return {
    ask: connectToSignIn(config.signInSocket),
    createTunnel: (sessionToken) => new OpenConnectTunnel(sessionToken, config),
    sendKeepalive: sendKeepalivePacket,
    setCaptivePortal: async () => false,
    now: () => Date.now(),
    log: logLine,
  };
}

const NO_ATTEMPT: SignInAttempt = {
  active: false,
  automatic: false,
  tier: null,
  stage: "idle",
  username: null,
  pushSentAt: null,
  duoCode: null,
  error: null,
  startedAt: null,
  recording: false,
  sessionReady: false,
};

export class Watchdog implements WebController {
  readonly #config: WatchdogConfig;
  readonly #deps: WatchdogDeps;
  readonly #pendingTargets = new Map<string, PendingTargetInfo>();
  /** The last answer of the sign-in process, or null while it does not answer. */
  #signIn: SignInStatus | null = null;
  #polling: Promise<void> | null = null;
  #connecting = false;
  /** Why the tunnel did not start after the last sign-in. */
  #tunnelError: { startedAt: number | null; message: string } | null = null;
  #captivePortalActive = false;
  #tunnel: TunnelHandle | null = null;
  #cookie: string | null = null;
  #method: string | null = null;
  readonly #timers: NodeJS.Timeout[] = [];
  #ticking = false;
  #stopped = false;
  #lastKeepaliveAt = 0;

  constructor(config: WatchdogConfig, deps: Partial<WatchdogDeps> = {}) {
    this.#config = config;
    this.#deps = { ...defaultDeps(config), ...deps };
  }

  async init(): Promise<void> {
    await this.#syncCaptivePortal(true);
    this.#timers.push(
      setInterval(() => void this.tick(), this.#config.monitorIntervalMs),
      setInterval(() => void this.poll(), SIGN_IN_POLL_MS),
    );
    for (const timer of this.#timers) timer.unref();
  }

  async stop(): Promise<void> {
    this.#stopped = true;
    for (const timer of this.#timers.splice(0)) clearInterval(timer);
    const tunnel = this.#tunnel;
    this.#tunnel = null;
    if (tunnel !== null) await tunnel.stop();
    await this.#syncCaptivePortal(false, true);
  }

  async getStatus(): Promise<VpnStatus> {
    await this.poll();
    const tunnel = this.#tunnel;
    const signIn = this.#signIn;
    // The session token stays in this process. The page does not learn that one is waiting.
    const { sessionReady: _, ...attempt } = signIn?.attempt ?? NO_ATTEMPT;
    if (this.#connecting) {
      Object.assign(attempt, { active: true, stage: "connecting_tunnel", duoCode: null, pushSentAt: null, error: null });
    } else if (this.#tunnelError !== null && !attempt.active) {
      Object.assign(attempt, { stage: "failed", error: this.#tunnelError.message });
    }
    return {
      connected: tunnel !== null && tunnel.alive(),
      expiry: tunnel?.expiry ?? null,
      method: this.#method,
      attempt,
      pause: signIn?.pause ?? { reason: null, waitUntil: null, ignoredAt: [] },
      signIn: signIn === null ? "offline" : signIn.ready ? "ready" : "no-login-page",
      captivePortalActive: this.#captivePortalActive,
      browserUrl: this.#config.browserUrl,
    };
  }

  getPendingTarget(peerIp: string): PendingTargetInfo | null {
    const target = this.#pendingTargets.get(peerIp);
    if (target === undefined || this.#deps.now() - target.seenAt > PENDING_TARGET_TTL_MS) return null;
    return { ...target };
  }

  getAllowedReturnScope(): ReturnScope {
    return {
      domain: this.#config.vpnUserDomain,
      cidrs: parseRouteList(this.#config.vpnRoutes),
    };
  }

  /** A device opened a blocked site. The sign-in process decides whether to send an alert. */
  async reportIntercept({ peerIp, host }: InterceptEvent): Promise<void> {
    if (host !== null) this.#pendingTargets.set(peerIp, { host, port: 443, seenAt: this.#deps.now() });
    if (this.#connecting || this.#tunnel?.alive() === true) return;
    await this.#request({ type: "intercept", peerIp, host });
  }

  useRemoteBrowser(): Promise<ActionResult> {
    return this.#request({ type: "remote_browser" });
  }

  cancelSignIn(): Promise<ActionResult> {
    return this.#request({ type: "cancel" });
  }

  triggerReconnect(): ActionResult {
    if (this.#connecting || this.#signIn?.attempt.active === true) {
      return { ok: false, error: "A sign-in attempt is already in progress." };
    }
    void this.tick();
    return { ok: true };
  }

  async #request(message: Parameters<AskSignIn>[0]): Promise<ActionResult> {
    try {
      const { ok, error } = (await this.#deps.ask(message)) as SocketResult;
      return error === null ? { ok } : { ok, error };
    } catch {
      return { ok: false, error: "The sign-in service is not running." };
    }
  }

  /** Reads the sign-in status and starts the tunnel when a session is ready. */
  poll(): Promise<void> {
    this.#polling ??= this.#readSignIn().finally(() => {
      this.#polling = null;
    });
    return this.#polling;
  }

  async #readSignIn(): Promise<void> {
    const before = this.#signIn;
    try {
      this.#signIn = await this.#deps.ask({ type: "status" });
    } catch {
      this.#signIn = null;
      if (before !== null) this.#deps.log("The sign-in service does not answer.");
      return;
    }
    const { startedAt, sessionReady } = this.#signIn.attempt;
    if (this.#tunnelError?.startedAt !== startedAt) this.#tunnelError = null;
    if (sessionReady && !this.#connecting && !this.#stopped) void this.#takeSession(startedAt);
  }

  async #takeSession(startedAt: number | null): Promise<void> {
    this.#connecting = true;
    try {
      const { session } = await this.#deps.ask({ type: "session" });
      if (session !== null) await this.#connectTunnel(session);
    } catch (err: unknown) {
      const message = errorMessage(err);
      this.#deps.log(`The tunnel did not start: ${message}`);
      this.#tunnelError = { startedAt, message };
    } finally {
      this.#connecting = false;
    }
  }

  async tick(): Promise<void> {
    if (this.#ticking || this.#stopped || this.#connecting) return;
    this.#ticking = true;
    try {
      await this.#checkTunnel();
    } catch (err: unknown) {
      this.#deps.log(`Monitor check failed: ${errorMessage(err)}`);
    } finally {
      this.#ticking = false;
    }
  }

  async #connectTunnel(session: VpnSession): Promise<void> {
    const previous = this.#tunnel;
    this.#tunnel = null;
    if (previous !== null) await previous.stop();

    this.#cookie = session.token;
    const tunnel = this.#deps.createTunnel(session.token);
    const connected = await tunnel.waitConnected(this.#config.tunnelConnectTimeoutMs);
    if (!connected || this.#stopped) {
      await tunnel.stop();
      throw new Error("The VPN tunnel did not connect in time.");
    }

    this.#tunnel = tunnel;
    this.#method = session.method;
    this.#lastKeepaliveAt = this.#deps.now();
    this.#pendingTargets.clear();
    await this.#syncCaptivePortal(false, true);
    this.#deps.log(`VPN connected via ${session.method}.`);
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
      if (this.#connecting || this.#stopped) return;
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
    const stillCurrent = this.#tunnel === dead && !this.#connecting && !this.#stopped;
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
      void watchdog.reportIntercept(event);
    },
    log: logLine,
  });
  const watchdog = new Watchdog(config, {
    setCaptivePortal: (active) => captivePortal.setTunnelConnected(!active),
  });
  await captivePortal.start();
  if (captivePortal.port !== null) {
    logLine(
      `captive-portal: HTTP redirect on ${config.captivePortalHost}:${captivePortal.port}, HTTPS listener on ${captivePortal.httpsPort ?? "off"}`,
    );
  }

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
