// Runs every sign-in. It is the only code that holds a password, and it drops
// the password when the attempt ends.

import { randomBytes } from "node:crypto";
import { LoginError, type PasswordLoginOptions, type PasswordLoginResult, type SamlLoginOptions } from "./anyconnect.ts";
import { BrowserAuthError, playbookFileOf, type RunSamlAuthOptions, type RunSamlAuthResult } from "./browser-auth.ts";
import type { Device, DeviceStore, KnownDevice, Peer, SavedLogin } from "./signin-devices.ts";
import type { SignInLimits } from "./signin-limits.ts";
import {
  isVpnSessionToken,
  type PortalMessage,
  type PortalReply,
  type SignInAttempt,
  type SignInStatus,
  type SocketResult,
  type VpnSession,
} from "./signin-protocol.ts";
import { isHostInScope } from "./sni-listener.ts";
import type { AuthProgressUpdate, SamlLoginSession } from "./types.ts";
import type { PushSubscriptionInput } from "./web-push.ts";

const TOKEN_TTL_MS = 5 * 60_000;
const PUSH_COOLDOWN_MS = 20_000;
/** How long the portal has to take the session token. */
const SESSION_TTL_MS = 60_000;
/** The tunnel needs time to start, and sites stay blocked until then. */
const AFTER_SUCCESS_MS = 2 * 60_000;

/**
 * What a push carries. It never holds a code or a password.
 * No step: a plain alert. start: begin a sign-in. code: fetch the Duo code.
 */
export type PushPayload =
  | { host: string | null }
  | { step: "start" | "code"; token: string; host: string | null; at: number };

export interface SignInConfig {
  /** Null when LOGIN_PAGE_URL is missing. Then no sign-in can start. */
  portalOrigin: string | null;
  vpnServer: string;
  vpnGroup: string;
  vpnUserDomain: string;
  allowedCidrs: readonly string[];
  cdpUrl: string;
  /** The only sites that receive a username or a password in the browser. */
  signInHosts: readonly string[];
  /** One file of recorded steps per Tailscale login. */
  playbookDir: string;
}

export interface SignInDeps {
  loginPassword: (options: PasswordLoginOptions) => Promise<PasswordLoginResult>;
  startSamlSession: (options: SamlLoginOptions) => Promise<SamlLoginSession>;
  runSamlAuth: (options: RunSamlAuthOptions) => Promise<RunSamlAuthResult>;
  /** Returns the HTTP status of the push service. */
  sendPush: (subscription: PushSubscriptionInput, payload: PushPayload) => Promise<number>;
  /** The time of day, which can jump. */
  now: () => number;
  /** Milliseconds on a clock that never jumps. Every time limit in memory uses it. */
  elapsed: () => number;
  log: (message: string) => void;
}

export interface Refusal {
  ok: false;
  status: 401 | 409 | 410;
  error: string;
}
export type ActionReply = { ok: true } | Refusal;

interface Grant {
  deviceId: string;
  step: "start" | "code";
  /** On the clock that never jumps. */
  expiresAt: number;
  host: string | null;
  openedAt: number;
  /** A code belongs to one attempt. */
  job: Job | null;
}

interface Job {
  automatic: boolean;
  /** The Tailscale login that started this attempt. */
  owner: string | null;
  deviceId: string | null;
  host: string | null;
  openedAt: number;
  login: SavedLogin | null;
  /** The device whose new cookie becomes valid when UGA accepts the password. */
  saveTo: Device | null;
  usedSaved: boolean;
  rejected: boolean;
  lastCode: string | null;
  cancel: AbortController;
  remoteBrowser: AbortController;
}

const IDLE: SignInAttempt = {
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

const BUSY: Refusal = { ok: false, status: 409, error: "A sign-in is already running." };
const NOT_READY: Refusal = { ok: false, status: 409, error: "Set LOGIN_PAGE_URL on the gateway first." };
const BAD_TOKEN: Refusal = { ok: false, status: 410, error: "This alert was already used or is too old." };

/** Text that may leave the process. Server messages could repeat what was sent to them. */
export function describeError(err: unknown, secrets: readonly string[]): string {
  if (!(err instanceof LoginError) && !(err instanceof BrowserAuthError)) return "The sign-in failed.";
  let text = err.message;
  for (const secret of secrets.filter((item) => item !== "")) {
    const forms = [secret, encodeURIComponent(secret), JSON.stringify(secret).slice(1, -1), secret.trim()];
    for (const form of forms) if (form !== "") text = text.replaceAll(form, "[removed]");
  }
  return text.replace(/[^\x20-\x7e]+/g, " ").slice(0, 200);
}

export class SignInService {
  readonly #config: SignInConfig;
  readonly #devices: DeviceStore;
  readonly #limits: SignInLimits;
  readonly #deps: SignInDeps;
  readonly #grants = new Map<string, Grant>();
  readonly #pushedAt = new Map<string, number>();
  #attempt: SignInAttempt = IDLE;
  #job: Job | null = null;
  #running: Promise<void> = Promise.resolve();
  #session: VpnSession | null = null;
  #sessionTimer: NodeJS.Timeout | null = null;
  #succeededAt: number | null = null;

  constructor(config: SignInConfig, devices: DeviceStore, limits: SignInLimits, deps: SignInDeps) {
    this.#config = config;
    this.#devices = devices;
    this.#limits = limits;
    this.#deps = deps;
  }

  get status(): SignInStatus {
    return {
      ready: this.#config.portalOrigin !== null,
      attempt: { ...this.#attempt },
      pause: this.#limits.pause,
    };
  }

  // The portal's messages

  handle(message: PortalMessage): PortalReply {
    switch (message.type) {
      case "status":
        return this.status;
      case "intercept":
        void this.intercept(message.peerIp, message.host);
        return { ok: true, error: null };
      case "session":
        return { session: this.#takeSession() };
      case "remote_browser":
        return this.#useRemoteBrowser();
      case "cancel":
        return this.cancel();
    }
  }

  /** A device opened a blocked site. */
  async intercept(peerIp: string, rawHost: string | null): Promise<void> {
    if (this.#attempt.active || this.#justSucceeded()) return;
    const now = this.#deps.now();
    const devices = this.#devices.forPeer(peerIp).filter((device) => device.subscription !== null);
    const elapsed = this.#deps.elapsed();
    if (devices.length === 0 || elapsed - (this.#pushedAt.get(peerIp) ?? -Infinity) < PUSH_COOLDOWN_MS) return;
    this.#pushedAt.set(peerIp, elapsed);

    const { vpnUserDomain, allowedCidrs } = this.#config;
    const host = rawHost !== null && isHostInScope(rawHost, vpnUserDomain, allowedCidrs) ? rawHost : null;
    const saved = devices.find((device) => device.saved);
    if (saved !== undefined && this.#config.portalOrigin !== null && !this.#limits.blocked) {
      // The address may have changed hands. Another login gets an alert, but never the token.
      const others = devices.filter((device) => device.owner !== saved.owner);
      await Promise.all([
        this.#pushToken(saved, "start", host, now, null),
        ...others.map((device) => this.#push(device, { host })),
      ]);
      return;
    }
    await Promise.all(devices.map((device) => this.#push(device, { host })));
  }

  #useRemoteBrowser(): SocketResult {
    if (!this.#attempt.active || this.#job === null) return { ok: false, error: "No sign-in is running." };
    this.#job.remoteBrowser.abort();
    return { ok: true, error: null };
  }

  cancel(): SocketResult {
    if (!this.#attempt.active) return { ok: false, error: "No sign-in is running." };
    if (this.#session !== null) this.#endSession(null);
    this.#job?.cancel.abort();
    return { ok: true, error: null };
  }

  #takeSession(): VpnSession | null {
    const session = this.#session;
    if (session !== null) this.#endSession(null);
    return session;
  }

  #endSession(error: string | null): void {
    if (this.#sessionTimer !== null) clearTimeout(this.#sessionTimer);
    this.#sessionTimer = null;
    this.#session = null;
    this.#attempt = {
      ...this.#attempt,
      active: false,
      stage: error === null ? "succeeded" : "failed",
      error,
      sessionReady: false,
    };
  }

  // Requests from a device's browser

  /** Starts a sign-in for a person on the portal. Returns a cookie when the password should be saved. */
  async startManual(
    input: { login: SavedLogin | null; save: boolean; duoMode: SavedLogin["duoMode"] },
    known: KnownDevice | null,
    peer: Peer,
  ): Promise<ActionReply & { cookie?: string }> {
    if (this.#config.portalOrigin === null) return NOT_READY;
    if (this.#attempt.active) return BUSY;
    const saved = known?.device.saved === true ? known.login : null;
    const source = input.login ?? saved;
    if (source === null) return { ok: false, status: 401, error: "This device has no saved password." };
    // A copy, because the caller compares its own login with the new Duo method.
    const login: SavedLogin = { ...source, duoMode: input.duoMode };

    const job = this.#reserve({ automatic: false, owner: peer.owner, deviceId: known?.device.id ?? null, host: null, login });
    job.usedSaved = input.login === null;
    let cookie: string | undefined;
    if (input.login !== null && input.save) {
      try {
        const issued = await this.#devices.issue(known?.device ?? null, peer, login);
        job.saveTo = issued.device;
        job.deviceId = issued.device.id;
        cookie = issued.cookie;
      } catch (err: unknown) {
        this.#release(job);
        throw err;
      }
    }
    this.#running = this.#run(job);
    return cookie === undefined ? { ok: true } : { ok: true, cookie };
  }

  /** Starts a sign-in from a push. The token works once, and only with its own device's cookie. */
  async startAutomatic(token: string, known: KnownDevice | null): Promise<ActionReply> {
    const grant = this.#redeem(token, "start", known);
    if ("error" in grant) return grant;
    if (this.#config.portalOrigin === null) return NOT_READY;
    // Another alert from the same page load may have won.
    if (this.#attempt.active) return { ok: true };
    if (this.#justSucceeded()) return { ok: true };
    if (this.#limits.blocked) return { ok: false, status: 409, error: "Automatic sign-in is paused." };
    if (known === null || known.login === null || !known.device.saved) {
      return { ok: false, status: 401, error: "This device has no saved password." };
    }

    // The store opened the cookie only because this request has the login of the device.
    const { id: deviceId, owner } = known.device;
    const job = this.#reserve({ automatic: true, owner, deviceId, host: grant.host, login: known.login });
    job.openedAt = grant.openedAt;
    try {
      await this.#limits.begin();
    } catch {
      this.#release(job);
      this.#deps.log("Automatic sign-in did not start, because its limits could not be saved.");
      return { ok: false, status: 409, error: "The gateway could not save its limits." };
    }
    this.#deps.log("Automatic sign-in started.");
    this.#running = this.#run(job);
    return { ok: true };
  }

  /** Returns the current Duo code to the device that started the attempt. */
  readCode(token: string, known: KnownDevice | null): ActionReply & { code?: string } {
    const grant = this.#redeem(token, "code", known);
    if ("error" in grant) return grant;
    const code = this.#attempt.duoCode;
    if (grant.job === null || grant.job !== this.#job || code === null) return BAD_TOKEN;
    return { ok: true, code };
  }

  /** Deletes the device's key and subscription, and stops an attempt that uses its password. */
  async forget(device: Device): Promise<void> {
    for (const [token, grant] of this.#grants) if (grant.deviceId === device.id) this.#grants.delete(token);
    if (this.#job?.deviceId === device.id) this.cancel();
    await this.#devices.remove(device.id);
  }

  isSaving(deviceId: string): boolean {
    return this.#job?.saveTo?.id === deviceId;
  }

  /** Stops the running attempt and waits until its limits are saved. */
  async stop(): Promise<void> {
    if (this.#sessionTimer !== null) clearTimeout(this.#sessionTimer);
    this.#job?.cancel.abort();
    await this.#running;
  }

  // One-time tokens

  #issueToken(device: Device, step: Grant["step"], job: Job | null, host: string | null, openedAt: number): string {
    const now = this.#deps.elapsed();
    for (const [token, grant] of this.#grants) {
      if (grant.expiresAt <= now || (grant.deviceId === device.id && grant.step === step)) this.#grants.delete(token);
    }
    const token = randomBytes(24).toString("base64url");
    this.#grants.set(token, { deviceId: device.id, step, expiresAt: now + TOKEN_TTL_MS, job, host, openedAt });
    return token;
  }

  #redeem(token: string, step: Grant["step"], known: KnownDevice | null): Grant | Refusal {
    const grant = this.#grants.get(token);
    if (grant === undefined || grant.step !== step) return BAD_TOKEN;
    if (this.#deps.elapsed() >= grant.expiresAt) {
      this.#grants.delete(token);
      return BAD_TOKEN;
    }
    // The token stays valid here, so that a tap on the alert can try again with the cookie.
    if (known === null || known.device.id !== grant.deviceId) {
      return { ok: false, status: 401, error: "This device has no saved password." };
    }
    this.#grants.delete(token);
    return grant;
  }

  // One attempt

  #reserve(input: Pick<Job, "automatic" | "owner" | "deviceId" | "host" | "login">): Job {
    const now = this.#deps.now();
    const job: Job = {
      ...input,
      openedAt: now,
      saveTo: null,
      usedSaved: input.automatic,
      rejected: false,
      lastCode: null,
      cancel: new AbortController(),
      remoteBrowser: new AbortController(),
    };
    this.#job = job;
    this.#attempt = {
      ...IDLE,
      active: true,
      automatic: input.automatic,
      username: input.login?.username ?? null,
      startedAt: now,
    };
    return job;
  }

  #release(job: Job): void {
    job.login = null;
    this.#job = null;
    this.#attempt = IDLE;
  }

  async #run(job: Job): Promise<void> {
    const login = job.login;
    if (login === null) return;
    // From here on, only this function's locals hold the password.
    job.login = null;
    try {
      const session = await this.#signIn(job, login);
      if (job.cancel.signal.aborted) throw new BrowserAuthError("The sign-in was cancelled.");
      if (!isVpnSessionToken(session.token)) throw new LoginError("The VPN server sent an unusable session.");
      await this.#onSuccess(job, session);
    } catch (err: unknown) {
      await this.#onFailure(job, describeError(err, [login.password, login.username]));
    }
  }

  async #signIn(job: Job, login: SavedLogin): Promise<VpnSession> {
    const { username, password } = login;
    const { vpnServer: server, vpnGroup: group } = this.#config;
    const cancelSignal = job.cancel.signal;

    if (!job.automatic && login.duoMode === "push") {
      this.#patch({ tier: 1, stage: "tier1_password", pushSentAt: this.#deps.now() });
      try {
        const result = await this.#deps.loginPassword({ username, password, server, signal: cancelSignal });
        return { token: result.sessionToken, method: `Non-SAML (${result.tunnelGroup})`.slice(0, 100) };
      } catch (err: unknown) {
        if (cancelSignal.aborted) throw err;
        this.#deps.log(`Direct sign-in failed: ${describeError(err, [password, username])}`);
        this.#patch({ pushSentAt: null });
      }
    }

    this.#patch({ tier: 2, stage: "tier2_init" });
    const result = await this.#deps.runSamlAuth({
      startSession: () => this.#deps.startSamlSession({ group, server }),
      username,
      password,
      userDomain: this.#config.vpnUserDomain,
      signInHosts: this.#config.signInHosts,
      cdpUrl: this.#config.cdpUrl,
      playbook: playbookFileOf(this.#config.playbookDir, job.owner),
      automatic: job.automatic,
      fallbackSignal: job.remoteBrowser.signal,
      cancelSignal,
      onPasswordRejected: () => {
        job.rejected = true;
      },
      onUpdate: (update) => this.#onUpdate(job, update),
    });
    const token = await result.session.finish(result.token);
    return { token, method: result.usedTier === 2 ? "SAML (automated)" : "SAML (remote browser)" };
  }

  #onUpdate(job: Job, update: AuthProgressUpdate): void {
    if (job !== this.#job) return;
    const duoCode = update.stage === "tier2_duo_wait" ? (update.duoCode ?? null) : null;
    let { pushSentAt } = this.#attempt;
    if (update.stage === "tier2_duo_wait") pushSentAt ??= this.#deps.now();
    else if (update.tier === 3) pushSentAt = null;
    this.#patch({
      tier: update.tier,
      // The attempt is not finished before the VPN server accepts the token.
      stage: update.stage === "connecting_tunnel" ? "tier2_automated" : update.stage,
      pushSentAt,
      duoCode,
      recording: update.recording ?? this.#attempt.recording,
    });
    if (!job.automatic || duoCode === null || duoCode === job.lastCode || job.deviceId === null) return;
    job.lastCode = duoCode;
    const device = this.#devices.get(job.deviceId);
    if (device !== null) void this.#pushToken(device, "code", job.host, job.openedAt, job);
  }

  async #onSuccess(job: Job, session: VpnSession): Promise<void> {
    // Save first. While the job is set, a device check does not clear the new cookie.
    await this.#keep("limits", this.#limits.succeeded());
    if (job.rejected && job.usedSaved && job.deviceId !== null) {
      // A person typed another password into the remote browser.
      await this.#keep("devices", this.#devices.unsave(job.deviceId));
    } else if (!job.rejected && job.saveTo !== null) {
      await this.#keep("devices", this.#devices.confirm(job.saveTo));
    }

    this.#job = null;
    this.#grants.clear();
    if (job.cancel.signal.aborted) {
      this.#attempt = IDLE;
      return;
    }
    this.#succeededAt = this.#deps.elapsed();
    this.#session = session;
    this.#sessionTimer = setTimeout(() => {
      this.#endSession("The VPN tunnel did not start.");
    }, SESSION_TTL_MS);
    this.#sessionTimer.unref();
    this.#patch({ stage: "connecting_tunnel", pushSentAt: null, duoCode: null, recording: false, sessionReady: true });
    this.#deps.log(`Signed in with ${session.method}.`);
  }

  async #onFailure(job: Job, reason: string): Promise<void> {
    const cancelled = job.cancel.signal.aborted;
    const error = job.rejected ? "UGA did not accept the password." : reason;
    this.#deps.log(cancelled ? "Sign-in cancelled." : `Sign-in failed: ${error}`);

    // Update the limits before another attempt can start.
    if (job.rejected && job.usedSaved) {
      await this.#keep("limits", this.#limits.rejected());
      if (job.deviceId !== null) await this.#keep("devices", this.#devices.unsave(job.deviceId));
    } else if (job.automatic) {
      await this.#keep("limits", this.#limits.ignored());
    }

    this.#job = null;
    this.#attempt = {
      ...IDLE,
      automatic: job.automatic,
      username: this.#attempt.username,
      stage: cancelled ? "idle" : "failed",
      error: cancelled ? null : error,
    };
    if (!job.automatic || job.deviceId === null || cancelled) return;
    const device = this.#devices.get(job.deviceId);
    if (device !== null) await this.#push(device, { host: job.host });
  }

  async #keep(what: string, saving: Promise<unknown>): Promise<void> {
    try {
      await saving;
    } catch {
      this.#deps.log(`Could not save the ${what} file.`);
    }
  }

  #justSucceeded(): boolean {
    return this.#succeededAt !== null && this.#deps.elapsed() - this.#succeededAt < AFTER_SUCCESS_MS;
  }

  #patch(patch: Partial<SignInAttempt>): void {
    this.#attempt = { ...this.#attempt, ...patch };
  }

  // Pushes

  async #pushToken(device: Device, step: Grant["step"], host: string | null, at: number, job: Job | null): Promise<void> {
    await this.#push(device, { step, token: this.#issueToken(device, step, job, host, at), host, at });
  }

  async #push(device: Device, payload: PushPayload): Promise<void> {
    if (device.subscription === null) return;
    try {
      const status = await this.#deps.sendPush(device.subscription, payload);
      if (status === 404 || status === 410) {
        this.#deps.log("Removed an expired alert subscription.");
        await this.#dropSubscription(device.id);
      } else if (status < 200 || status >= 300) {
        this.#deps.log(`The push service answered HTTP ${status}.`);
      }
    } catch (err: unknown) {
      this.#deps.log(`A push could not be sent (${err instanceof Error ? err.name : "unknown error"}).`);
    }
  }

  async #dropSubscription(id: string): Promise<void> {
    const device = this.#devices.get(id);
    if (device === null) return;
    if (device.saved || this.isSaving(id)) await this.#devices.setSubscription(id, null);
    else await this.#devices.remove(id);
  }
}
