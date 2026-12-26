// Limits on automatic sign-in for the whole gateway. They are saved before each
// attempt, so a restart can neither lift a pause nor hide an unanswered Duo request.

import type { PauseReason, SignInPause } from "./signin-protocol.ts";
import { readStateFile, writeStateFile } from "./state-file.ts";

const WAIT_MS = 10 * 60_000;
const MAX_IGNORED = 2;

interface LimitState extends SignInPause {
  /** Set while an automatic attempt runs. */
  startedAt: number | null;
}

const NO_LIMITS: LimitState = { reason: null, waitUntil: null, ignoredAt: [], startedAt: null };

function isTime(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function parseState(value: unknown): LimitState | null {
  if (typeof value !== "object" || value === null) return null;
  const raw = value as Record<string, unknown>;
  const { reason, waitUntil, ignoredAt, startedAt } = raw;
  if (reason !== null && reason !== "ignored" && reason !== "password") return null;
  if (waitUntil !== null && !isTime(waitUntil)) return null;
  if (startedAt !== null && !isTime(startedAt)) return null;
  if (!Array.isArray(ignoredAt) || ignoredAt.length > MAX_IGNORED || !ignoredAt.every(isTime)) return null;
  return { reason, waitUntil, ignoredAt, startedAt };
}

export class SignInLimits {
  readonly #path: string;
  readonly #now: () => number;
  readonly #elapsed: () => number;
  #state: LimitState = NO_LIMITS;
  /** The end of the wait on the clock that never jumps. The file has the time of day instead. */
  #waitEnds: number | null = null;

  constructor(path: string, now: () => number = Date.now, elapsed: () => number = () => performance.now()) {
    this.#path = path;
    this.#now = now;
    this.#elapsed = elapsed;
  }

  async load(): Promise<void> {
    const saved = await readStateFile(this.#path);
    // An unreadable file may have held a pause, so assume that it did.
    this.#state = saved === undefined ? NO_LIMITS : (parseState(saved) ?? { ...NO_LIMITS, reason: "ignored" });
    // The process stopped during an attempt, so nobody knows how it ended.
    // A failed write here still leaves the wait in memory.
    if (this.#state.startedAt !== null) {
      await this.ignored().catch(() => undefined);
      return;
    }
    if (this.#state.waitUntil === null) return;
    const left = this.#state.waitUntil - this.#now();
    this.#waitEnds = this.#elapsed() + Math.min(left, WAIT_MS);
    // The clock went back. Save the shorter wait, or the next restart would start it again.
    if (left > WAIT_MS) await this.#save({ ...this.#state, waitUntil: this.#now() + WAIT_MS }).catch(() => undefined);
  }

  get pause(): SignInPause {
    const { reason, waitUntil, ignoredAt } = this.#state;
    const left = this.#waitEnds === null ? 0 : this.#waitEnds - this.#elapsed();
    if (waitUntil === null || left <= 0) return { reason, waitUntil: null, ignoredAt: [...ignoredAt] };
    // Show the saved time, unless the clock jumped since then.
    const shown = Math.round(this.#now() + left);
    return { reason, waitUntil: Math.abs(shown - waitUntil) < 1_000 ? waitUntil : shown, ignoredAt: [...ignoredAt] };
  }

  get blocked(): boolean {
    const { reason, waitUntil } = this.pause;
    return reason !== null || waitUntil !== null;
  }

  /** Call before an automatic attempt. When this throws, the attempt must not start. */
  async begin(): Promise<void> {
    this.#waitEnds = null;
    await this.#save({ ...this.#state, waitUntil: null, startedAt: this.#now() });
  }

  /** The Duo request was ignored or denied, or the attempt failed for an unclear reason. */
  async ignored(): Promise<void> {
    const ignoredAt = [...this.#state.ignoredAt, this.#state.startedAt ?? this.#now()].slice(-MAX_IGNORED);
    const reason: PauseReason | null = this.#state.reason ?? (ignoredAt.length >= MAX_IGNORED ? "ignored" : null);
    this.#waitEnds = this.#elapsed() + WAIT_MS;
    await this.#save({ reason, ignoredAt, waitUntil: this.#now() + WAIT_MS, startedAt: null });
  }

  async rejected(): Promise<void> {
    await this.#save({ ...this.#state, reason: "password", startedAt: null });
  }

  /** Any success ends the row of ignored requests. Only a person can succeed while automatic sign-in is paused. */
  async succeeded(): Promise<void> {
    this.#waitEnds = null;
    await this.#save(NO_LIMITS);
  }

  async #save(state: LimitState): Promise<void> {
    // Keep the new state in memory even when the disk is full.
    this.#state = state;
    await writeStateFile(this.#path, state);
  }
}
