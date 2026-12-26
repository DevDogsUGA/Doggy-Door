import type { SignInAttempt, SignInPause } from "./signin-protocol.ts";

export type AuthTier = 1 | 2 | 3;

// "push": approve a plain Duo push, sent by the direct RADIUS sign-in.
// "verified_push": enter a displayed code in Duo Mobile. Only the browser
// sign-in can show that code, so this mode skips the direct sign-in.
export const DUO_MODES = ["push", "verified_push"] as const;
export type DuoMode = (typeof DUO_MODES)[number];
export const DEFAULT_DUO_MODE: DuoMode = "push";

export function isDuoMode(value: unknown): value is DuoMode {
  return DUO_MODES.some((mode) => mode === value);
}

export type AttemptStage =
  | "idle"
  | "tier1_password"
  | "tier2_init"
  | "tier2_playbook"
  | "tier2_automated"
  | "tier2_duo_wait"
  | "tier3_fallback"
  | "connecting_tunnel"
  | "succeeded"
  | "failed";

export type PlaybookValueRef = "$EMAIL" | "$MYID" | "$USERNAME" | "$PASSWORD";

export interface PlaybookStep {
  urlMatch: string;
  action: "fill" | "click";
  selector: string;
  fallbacks?: string[];
  valueRef?: PlaybookValueRef;
  text?: string;
}

export interface Playbook {
  version: 1;
  updatedAt: string;
  steps: PlaybookStep[];
}

export interface PlaybookSummary {
  exists: boolean;
  stepCount: number;
  updatedAt: string | null;
  steps: PlaybookStep[];
}

export interface PendingTargetInfo {
  host: string;
  port: number;
  seenAt: number;
}

export interface ReturnScope {
  domain: string;
  cidrs: string[];
}

export interface VpnStatus {
  connected: boolean;
  expiry: number | null;
  method: string | null;
  /** Without the session token or a hint that one is waiting. */
  attempt: Omit<SignInAttempt, "sessionReady">;
  pause: SignInPause;
  /** no-login-page: LOGIN_PAGE_URL is missing or not https, so nobody can sign in. */
  signIn: "ready" | "offline" | "no-login-page";
  captivePortalActive: boolean;
  browserUrl: string;
}

export interface ActionResult {
  ok: boolean;
  error?: string;
}

export interface WebController {
  getStatus(): Promise<VpnStatus>;
  useRemoteBrowser(): Promise<ActionResult>;
  cancelSignIn(): Promise<ActionResult>;
  triggerReconnect(): ActionResult;
  getPendingTarget(peerIp: string): PendingTargetInfo | null;
  getAllowedReturnScope(): ReturnScope;
}

export interface AuthProgressUpdate {
  tier: AuthTier;
  stage: AttemptStage;
  message: string;
  duoCode?: string | null;
  recording?: boolean;
}

export interface SamlLoginSession {
  server: string;
  loginUrl: string;
  finalUrl: string;
  tokenCookie: string;
  errorCookie: string;
  group: string;
  startedAt: number;
  finish(token: string): Promise<string>;
}
