// The Unix socket between the portal and the sign-in process. This is the
// security boundary: the portal never receives a password, a device cookie, a
// device key or the push key, and no message here can ask for one.
//
// One connection carries one JSON line each way. Both sides rebuild every
// message from the fields listed here, so an extra field never crosses.

import { chmod, lstat, unlink } from "node:fs/promises";
import * as net from "node:net";
import type { AttemptStage, AuthTier } from "./types.ts";

export const DEFAULT_SIGNIN_SOCKET = "/run/doggy-door/signin.sock";

/**
 * intercept: a device opened a blocked site.
 * status: what the portal page shows.
 * session: takes the VPN session token once, after a success. The tunnel needs it.
 * remote_browser: move the running sign-in to the remote browser.
 * cancel: stop the running sign-in.
 */
export const PORTAL_MESSAGES = ["intercept", "status", "session", "remote_browser", "cancel"] as const;
export type PortalMessageType = (typeof PORTAL_MESSAGES)[number];

export type PortalMessage =
  | { type: "intercept"; peerIp: string; host: string | null }
  | { type: "status" }
  | { type: "session" }
  | { type: "remote_browser" }
  | { type: "cancel" };

export interface SignInAttempt {
  active: boolean;
  /** Started by a push, not by a person on the portal. */
  automatic: boolean;
  tier: AuthTier | null;
  stage: AttemptStage;
  username: string | null;
  pushSentAt: number | null;
  duoCode: string | null;
  error: string | null;
  startedAt: number | null;
  recording: boolean;
  /** The session token waits for the portal's session message. */
  sessionReady: boolean;
}

export type PauseReason = "ignored" | "password";

/** Why automatic sign-in waits. All times are in milliseconds. */
export interface SignInPause {
  reason: PauseReason | null;
  waitUntil: number | null;
  ignoredAt: number[];
}

export interface SignInStatus {
  /** False when LOGIN_PAGE_URL is missing, so no sign-in can start. */
  ready: boolean;
  attempt: SignInAttempt;
  pause: SignInPause;
}

export interface VpnSession {
  token: string;
  method: string;
}

export interface SocketResult {
  ok: boolean;
  error: string | null;
}

export interface PortalReplies {
  intercept: SocketResult;
  status: SignInStatus;
  session: { session: VpnSession | null };
  remote_browser: SocketResult;
  cancel: SocketResult;
}

export type PortalReply<T extends PortalMessageType = PortalMessageType> = PortalReplies[T];
export type PortalMessageHandler = (message: PortalMessage) => PortalReply;

const MAX_MESSAGE_BYTES = 1024;
const MAX_REPLY_BYTES = 16 * 1024;
const TIMEOUT_MS = 3_000;
/** How long a peer has to take the reply. */
const FLUSH_MS = 1_000;
const MAX_CONNECTIONS = 32;
const SOCKET_MODE = 0o660;
const HOSTNAME = /^[a-z0-9.-]{1,253}$/;
const TOKEN = /^[\x21-\x7e]{1,4096}$/;
const STAGES: readonly AttemptStage[] = [
  "idle",
  "tier1_password",
  "tier2_init",
  "tier2_playbook",
  "tier2_automated",
  "tier2_duo_wait",
  "tier3_fallback",
  "connecting_tunnel",
  "succeeded",
  "failed",
];

type Fields = Record<string, unknown>;

function check(condition: boolean): asserts condition {
  if (!condition) throw new Error("The message has the wrong form.");
}

function fields(value: unknown): Fields {
  check(typeof value === "object" && value !== null && !Array.isArray(value));
  return value as Fields;
}

function text(value: unknown, max: number): string {
  check(typeof value === "string" && value.length <= max);
  return value;
}

function flag(value: unknown): boolean {
  check(typeof value === "boolean");
  return value;
}

function time(value: unknown): number {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
  return value;
}

function orNull<T>(value: unknown, read: (value: unknown) => T): T | null {
  return value === null ? null : read(value);
}

export function isVpnSessionToken(value: string): boolean {
  return TOKEN.test(value);
}

export function parsePortalMessage(value: unknown): PortalMessage | null {
  try {
    const raw = fields(value);
    const type = PORTAL_MESSAGES.find((name) => name === raw.type);
    check(type !== undefined);
    check(Object.keys(raw).length === (type === "intercept" ? 3 : 1));
    if (type !== "intercept") return { type };
    const peerIp = text(raw.peerIp, 45);
    check(net.isIP(peerIp) !== 0);
    const host = orNull(raw.host, (item) => text(item, 253));
    check(host === null || HOSTNAME.test(host));
    return { type, peerIp, host };
  } catch {
    return null;
  }
}

function parseResult(value: unknown): SocketResult {
  const raw = fields(value);
  return { ok: flag(raw.ok), error: orNull(raw.error, (item) => text(item, 300)) };
}

function parseStatus(value: unknown): SignInStatus {
  const raw = fields(value);
  const attempt = fields(raw.attempt);
  const pause = fields(raw.pause);
  const stage = STAGES.find((name) => name === attempt.stage);
  check(stage !== undefined);
  check(attempt.tier === null || attempt.tier === 1 || attempt.tier === 2 || attempt.tier === 3);
  check(pause.reason === null || pause.reason === "ignored" || pause.reason === "password");
  check(Array.isArray(pause.ignoredAt) && pause.ignoredAt.length <= 10);
  const duoCode = orNull(attempt.duoCode, (item) => text(item, 6));
  check(duoCode === null || /^\d{3,6}$/.test(duoCode));
  return {
    ready: flag(raw.ready),
    attempt: {
      active: flag(attempt.active),
      automatic: flag(attempt.automatic),
      tier: attempt.tier,
      stage,
      username: orNull(attempt.username, (item) => text(item, 128)),
      pushSentAt: orNull(attempt.pushSentAt, time),
      duoCode,
      error: orNull(attempt.error, (item) => text(item, 300)),
      startedAt: orNull(attempt.startedAt, time),
      recording: flag(attempt.recording),
      sessionReady: flag(attempt.sessionReady),
    },
    pause: {
      reason: pause.reason,
      waitUntil: orNull(pause.waitUntil, time),
      ignoredAt: pause.ignoredAt.map(time),
    },
  };
}

function parseSession(value: unknown): { session: VpnSession | null } {
  const session = orNull(fields(value).session, fields);
  if (session === null) return { session: null };
  const token = text(session.token, 4096);
  check(isVpnSessionToken(token));
  return { session: { token, method: text(session.method, 100) } };
}

/** Builds a reply from its listed fields only. Throws when one is missing or has the wrong form. */
export function parsePortalReply<T extends PortalMessageType>(type: T, value: unknown): PortalReply<T> {
  const reply = type === "status" ? parseStatus(value) : type === "session" ? parseSession(value) : parseResult(value);
  return reply as PortalReply<T>;
}

function parseLine(line: Buffer): unknown {
  try {
    return JSON.parse(line.toString("utf8")) as unknown;
  } catch {
    return undefined;
  }
}

/** Resolves with the first line, or null when it is too long, late or missing. */
function readLine(socket: net.Socket, maxBytes: number): Promise<Buffer | null> {
  return new Promise((resolve) => {
    let received = Buffer.alloc(0);
    // A timer, not an idle timeout: a slow writer must not hold the connection.
    const timer = setTimeout(() => finish(null), TIMEOUT_MS);
    const onData = (chunk: Buffer): void => {
      received = Buffer.concat([received, chunk]);
      const end = received.indexOf(0x0a);
      if (end > maxBytes || (end === -1 && received.length > maxBytes)) finish(null);
      else if (end !== -1) finish(received.subarray(0, end));
    };
    const finish = (line: Buffer | null): void => {
      clearTimeout(timer);
      // Keep reading, but drop everything after the first line.
      socket.off("data", onData).resume();
      resolve(line);
    };
    // This listener stays, because an error without one would stop the process.
    socket.on("error", () => finish(null));
    socket.once("close", () => finish(null));
    socket.on("data", onData);
  });
}

async function removeOldSocket(path: string): Promise<void> {
  try {
    if ((await lstat(path)).isSocket()) await unlink(path);
  } catch (err: unknown) {
    if (!(typeof err === "object" && err !== null && "code" in err && err.code === "ENOENT")) throw err;
  }
}

/**
 * Listens for the portal. The socket's group gets access, because the portal
 * runs as another user and may lack the capability to ignore file modes.
 */
export async function startPortalSocket(options: {
  path: string;
  handler: PortalMessageHandler;
  log: (message: string) => void;
}): Promise<{ close: () => Promise<void> }> {
  await removeOldSocket(options.path);
  const open = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    open.add(socket);
    socket.once("close", () => open.delete(socket));
    void (async () => {
      const line = await readLine(socket, MAX_MESSAGE_BYTES);
      const message = line === null ? null : parsePortalMessage(parseLine(line));
      if (message === null) {
        socket.destroy();
        return;
      }
      const reply = parsePortalReply(message.type, options.handler(message));
      // end() alone waits for the peer to close its side too.
      const late = setTimeout(() => socket.destroy(), FLUSH_MS);
      socket.once("close", () => clearTimeout(late));
      socket.end(`${JSON.stringify(reply)}\n`, () => socket.destroy());
    })().catch((err: unknown) => {
      options.log(`signin: a portal message failed (${err instanceof Error ? err.name : "unknown error"})`);
      socket.destroy();
    });
  });
  server.maxConnections = MAX_CONNECTIONS;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    // listen() creates the socket at once, so the narrow umask covers only that.
    const umask = process.umask(0o777 & ~SOCKET_MODE);
    try {
      server.listen(options.path, () => {
        server.off("error", reject);
        resolve();
      });
    } finally {
      process.umask(umask);
    }
  });
  await chmod(options.path, SOCKET_MODE);
  return {
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        for (const socket of open) socket.destroy();
      }),
  };
}

export type AskSignIn = <T extends PortalMessageType>(
  message: Extract<PortalMessage, { type: T }>,
) => Promise<PortalReply<T>>;

/** The portal's side of the socket. Rejects when the sign-in process does not answer correctly. */
export function connectToSignIn(path: string): AskSignIn {
  return async <T extends PortalMessageType>(message: Extract<PortalMessage, { type: T }>) => {
    const valid = parsePortalMessage(message);
    if (valid === null) throw new Error("The message to the sign-in process has the wrong form.");
    const socket = net.createConnection(path);
    try {
      const reading = readLine(socket, MAX_REPLY_BYTES);
      socket.write(`${JSON.stringify(valid)}\n`);
      const line = await reading;
      if (line === null) throw new Error("The sign-in process did not answer.");
      return parsePortalReply(message.type as T, parseLine(line));
    } finally {
      socket.destroy();
    }
  };
}
