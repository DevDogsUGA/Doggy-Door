// Each device keeps its own encrypted MyID and password in a cookie. This file
// keeps only the key for it, so neither half is useful alone.

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readStateFile, writeStateFile } from "./state-file.ts";
import { isDuoMode, type DuoMode } from "./types.ts";
import { base64UrlDecode, base64UrlEncode, validatePushSubscription, type PushSubscriptionInput } from "./web-push.ts";

export const DEVICE_COOKIE = "__Secure-doggy-door";
const COOKIE_ATTRIBUTES = "Path=/reauth; HttpOnly; Secure; SameSite=Strict";
// Browsers cap a cookie's age at 400 days.
const COOKIE_MAX_AGE_SEC = 400 * 24 * 3600;
const COOKIE_VALUE = /^([\w-]{22})\.([\w-]{16})\.([\w-]{22,3900})$/;
const MAX_DEVICES = 32;
const DAY_MS = 24 * 3600_000;
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export interface SavedLogin {
  username: string;
  password: string;
  duoMode: DuoMode;
}

/** Who sends a request, as Tailscale Serve reports it. */
export interface Peer {
  readonly ip: string;
  /** The Tailscale login. Null for a tagged device, because Serve sends none. */
  readonly owner: string | null;
}

export interface Device {
  readonly id: string;
  /** The Tailscale login that made this record. No other login can use its cookie. */
  readonly owner: string | null;
  readonly key: Buffer;
  /** True only after UGA accepted the password in this device's cookie. */
  readonly saved: boolean;
  readonly peerIp: string;
  readonly subscription: PushSubscriptionInput | null;
  readonly seenAt: number;
}

export interface KnownDevice {
  device: Device;
  /** What the cookie holds. Null for a device that only gets alerts. */
  login: SavedLogin | null;
}

function parseLogin(text: string): SavedLogin | null {
  const raw = JSON.parse(text) as Record<string, unknown> | null;
  if (raw === null) return null;
  const { username, password, duoMode } = raw;
  if (typeof username !== "string" || typeof password !== "string" || !isDuoMode(duoMode)) {
    throw new Error("The device cookie has the wrong form.");
  }
  return { username, password, duoMode };
}

function additionalData(id: string): Buffer {
  return Buffer.from(`doggy-door:device:v1:${id}`, "utf8");
}

/** Builds the Set-Cookie value that gives a device its encrypted copy. */
export function sealCookie(device: Pick<Device, "id" | "key">, login: SavedLogin | null): string {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", device.key, iv).setAAD(additionalData(device.id));
  const sealed = Buffer.concat([cipher.update(JSON.stringify(login), "utf8"), cipher.final(), cipher.getAuthTag()]);
  const value = [device.id, base64UrlEncode(iv), base64UrlEncode(sealed)].join(".");
  return `${DEVICE_COOKIE}=${value}; Max-Age=${COOKIE_MAX_AGE_SEC}; ${COOKIE_ATTRIBUTES}`;
}

export const CLEAR_COOKIE = `${DEVICE_COOKIE}=; Max-Age=0; ${COOKIE_ATTRIBUTES}`;

function openCookie(device: Device, iv: string, sealed: string): SavedLogin | null {
  const bytes = base64UrlDecode(sealed);
  const decipher = createDecipheriv("aes-256-gcm", device.key, base64UrlDecode(iv), { authTagLength: TAG_BYTES })
    .setAAD(additionalData(device.id))
    .setAuthTag(bytes.subarray(-TAG_BYTES));
  const text = Buffer.concat([decipher.update(bytes.subarray(0, -TAG_BYTES)), decipher.final()]).toString("utf8");
  return parseLogin(text);
}

function cookieValues(header: string | undefined): string[] {
  return (header ?? "")
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(`${DEVICE_COOKIE}=`))
    .map((part) => part.slice(DEVICE_COOKIE.length + 1));
}

export function hasDeviceCookie(header: string | undefined): boolean {
  return cookieValues(header).length > 0;
}

function parseDevice(value: unknown): Device | null {
  if (typeof value !== "object" || value === null) return null;
  const raw = value as Record<string, unknown>;
  if (typeof raw.id !== "string" || !/^[\w-]{22}$/.test(raw.id)) return null;
  if (typeof raw.key !== "string" || typeof raw.peerIp !== "string" || typeof raw.seenAt !== "number") return null;
  if (raw.owner !== null && typeof raw.owner !== "string") return null;
  const key = Buffer.from(raw.key, "base64");
  if (key.length !== KEY_BYTES) return null;
  try {
    const subscription = raw.subscription === null ? null : validatePushSubscription(raw.subscription);
    const { id, owner, peerIp, seenAt } = raw as unknown as Device;
    return { id, owner, key, saved: raw.saved === true, peerIp, subscription, seenAt };
  } catch {
    return null;
  }
}

// Sites are blocked by IPv4 address, so a device's IPv6 address would never match one.
function usefulPeerIp(current: string, latest: string): string {
  return current !== "" && latest.includes(":") ? current : latest;
}

export class DeviceStore {
  readonly #path: string;
  readonly #now: () => number;
  readonly #devices = new Map<string, Device>();
  #writing: Promise<void> = Promise.resolve();

  constructor(path: string, now: () => number = Date.now) {
    this.#path = path;
    this.#now = now;
  }

  async load(): Promise<void> {
    const saved = await readStateFile(this.#path);
    this.#devices.clear();
    for (const item of Array.isArray(saved) ? saved : []) {
      const device = parseDevice(item);
      if (device !== null) this.#devices.set(device.id, device);
    }
  }

  get(id: string): Device | null {
    return this.#devices.get(id) ?? null;
  }

  /** Finds the device whose key opens the cookie, if the same Tailscale login made it. */
  open(cookieHeader: string | undefined, owner: string | null): KnownDevice | null {
    for (const value of cookieValues(cookieHeader)) {
      const [, id = "", iv = "", sealed = ""] = COOKIE_VALUE.exec(value) ?? [];
      const device = this.#devices.get(id);
      if (device === undefined || device.owner !== owner) continue;
      try {
        return { device, login: openCookie(device, iv, sealed) };
      } catch {
        // Another key made this cookie, or something changed it.
      }
    }
    return null;
  }

  forPeer(peerIp: string): Device[] {
    return [...this.#devices.values()]
      .filter((device) => device.peerIp === peerIp)
      .sort((a, b) => b.seenAt - a.seenAt);
  }

  /**
   * Gives a device a new key and returns its cookie. The old cookie stops
   * working. A password counts as saved only after confirm().
   */
  async issue(
    device: Device | null,
    peer: Peer,
    login: SavedLogin | null,
    subscription: PushSubscriptionInput | null = device?.subscription ?? null,
  ): Promise<{ device: Device; cookie: string }> {
    const next: Device = {
      id: device?.id ?? base64UrlEncode(randomBytes(16)),
      owner: peer.owner,
      key: randomBytes(KEY_BYTES),
      saved: false,
      peerIp: usefulPeerIp(device?.peerIp ?? "", peer.ip),
      subscription,
      seenAt: this.#now(),
    };
    await this.#put(next);
    return { device: next, cookie: sealCookie(next, login) };
  }

  /** Marks the password as saved, unless the device was removed or got a newer key meanwhile. */
  async confirm(device: Device): Promise<boolean> {
    const current = this.#devices.get(device.id);
    if (current === undefined || !current.key.equals(device.key)) return false;
    await this.#put({ ...current, saved: true });
    return true;
  }

  async unsave(id: string): Promise<void> {
    const device = this.#devices.get(id);
    if (device !== undefined) await this.#put({ ...device, saved: false });
  }

  async setSubscription(id: string, subscription: PushSubscriptionInput | null): Promise<void> {
    const device = this.#devices.get(id);
    if (device !== undefined) await this.#put({ ...device, subscription });
  }

  async seen(id: string, latest: string): Promise<void> {
    const device = this.#devices.get(id);
    if (device === undefined) return;
    const peerIp = usefulPeerIp(device.peerIp, latest);
    const now = this.#now();
    // Once a day is enough to tell a device in use from an old one. A time in the future is wrong, so replace it too.
    if (peerIp !== device.peerIp || Math.abs(now - device.seenAt) > DAY_MS) await this.#put({ ...device, peerIp, seenAt: now });
  }

  async remove(id: string): Promise<void> {
    if (this.#devices.delete(id)) await this.#save();
  }

  async #put(device: Device): Promise<void> {
    this.#devices.set(device.id, device);
    const endpoint = device.subscription?.endpoint;
    for (const other of [...this.#devices.values()]) {
      // A browser that lost its cookie subscribes again under a new ID.
      if (other.id !== device.id && endpoint !== undefined && other.subscription?.endpoint === endpoint) {
        this.#devices.delete(other.id);
      }
    }
    while (this.#devices.size > MAX_DEVICES) this.#devices.delete(this.#leastNeeded(device.id));
    await this.#save();
  }

  /** The oldest record of the login that has the most, so that no login can push out the devices of others. */
  #leastNeeded(newest: string): string {
    const all = [...this.#devices.values()];
    const count = (owner: string | null): number => all.filter((device) => device.owner === owner).length;
    const [first] = all
      .filter((device) => device.id !== newest)
      .sort((a, b) => count(b.owner) - count(a.owner) || a.seenAt - b.seenAt);
    return first?.id ?? newest;
  }

  #save(): Promise<void> {
    const write = this.#writing.then(() =>
      writeStateFile(
        this.#path,
        [...this.#devices.values()].map((device) => ({ ...device, key: device.key.toString("base64") })),
      ),
    );
    this.#writing = write.catch(() => undefined);
    return write;
  }
}
