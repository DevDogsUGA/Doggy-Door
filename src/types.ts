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

export interface AttemptStatus {
  active: boolean;
  tier: AuthTier | null;
  stage: AttemptStage;
  message: string;
  username: string | null;
  pushSentAt: number | null;
  duoCode: string | null;
  error: string | null;
  startedAt: number | null;
  browserUrl: string;
  recording: boolean;
}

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

export interface SavedCredentialsSummary {
  enabled: boolean;
  saved: boolean;
  username: string | null;
  duoMode: DuoMode;
  updatedAt: string | null;
}

export interface WebPushStatus {
  enabled: boolean;
  publicKey: string | null;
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
  attempt: AttemptStatus;
  playbook: PlaybookSummary;
  savedCredentials: SavedCredentialsSummary;
  captivePortalActive: boolean;
  webPush: WebPushStatus;
  browserUrl: string;
}

export interface LoginRequest {
  username?: string;
  password?: string;
  useSaved?: boolean;
  saveCredentials?: boolean;
  duoMode?: DuoMode;
}

export interface ActionResult {
  ok: boolean;
  error?: string;
}

export interface WebController {
  getStatus(): VpnStatus;
  startLogin(req: LoginRequest): ActionResult;
  triggerFallback(): ActionResult;
  triggerReconnect(): ActionResult;
  resetPlaybook(): ActionResult;
  forgetCredentials(): Promise<ActionResult> | ActionResult;
  getPendingTarget?(peerIp: string): PendingTargetInfo | null;
  subscribePush?(peerIp: string, subscription: unknown, muted?: boolean): Promise<ActionResult>;
  unsubscribePush?(endpoint: string): Promise<ActionResult>;
  getAllowedReturnScope?(): ReturnScope;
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
