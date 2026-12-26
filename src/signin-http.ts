// The browser's side of the sign-in process. Tailscale Serve sends /reauth here,
// so the portal never sees these requests.

import * as http from "node:http";
import { isIP } from "node:net";
import { getPlaybookSummary, playbookFileOf, resetPlaybook } from "./browser-auth.ts";
import { CLEAR_COOKIE, hasDeviceCookie, sealCookie, type DeviceStore, type Peer, type SavedLogin } from "./signin-devices.ts";
import type { ActionReply, SignInService } from "./signin-service.ts";
import { DEFAULT_DUO_MODE, isDuoMode, type PlaybookSummary } from "./types.ts";
import { isKnownPushService, normalizePeerIp, validatePushSubscription } from "./web-push.ts";

const MAX_BODY_BYTES = 16 * 1024;
const MAX_OWNER = 512;
const MAX_USERNAME = 128;
const MAX_PASSWORD = 256;

const HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Content-Type": "application/json; charset=utf-8",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
};

/** What the portal page shows about this device. */
export interface DeviceStatus {
  ok: true;
  publicKey: string;
  saved: boolean;
  username: string | null;
  duoMode: SavedLogin["duoMode"];
  /** This browser's subscription is the one that gets alerts. */
  alerts: boolean;
  /** The device had a cookie that no longer works. */
  reset: boolean;
  playbook: PlaybookSummary;
}

export interface SignInHttpOptions {
  service: SignInService;
  devices: DeviceStore;
  portalOrigin: string | null;
  publicKey: string;
  playbookDir: string;
  log: (message: string) => void;
}

interface Reply {
  status: number;
  body: unknown;
  cookie?: string;
}

type Body = Record<string, unknown>;
type Route = (req: http.IncomingMessage, body: Body) => Promise<Reply>;

const OK: Reply = { status: 200, body: { ok: true } };

function refuse(status: number, error: string): Reply {
  return { status, body: { ok: false, error } };
}

function fromAction(reply: ActionReply & { cookie?: string }): Reply {
  if (!reply.ok) return refuse(reply.status, reply.error);
  return { status: 202, body: { ok: true }, cookie: reply.cookie };
}

/**
 * The origin that may call /reauth. It comes from LOGIN_PAGE_URL, because the
 * remote desktop on port 8443 is the same site and SameSite does not stop it.
 */
export function portalOriginOf(loginPageUrl: string): string | null {
  try {
    const url = new URL(loginPageUrl);
    return url.protocol === "https:" ? url.origin : null;
  } catch {
    return null;
  }
}

/** Tagged, because the client chooses every field of the body. */
type Read = { ok: true; body: Body } | { ok: false; reply: Reply };

async function readJson(req: http.IncomingMessage): Promise<Read> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) return { ok: false, reply: refuse(413, "The request is too large.") };
    chunks.push(chunk);
  }
  try {
    const body: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (typeof body === "object" && body !== null && !Array.isArray(body)) return { ok: true, body: body as Body };
  } catch {
    // Answered below.
  }
  return { ok: false, reply: refuse(400, "The request must be a JSON object.") };
}

export function createSignInHttpServer(options: SignInHttpOptions): http.Server {
  const { service, devices } = options;
  // Serve removes a login that the client sent. It sets none for tagged devices.
  // It encodes a login with other characters as ASCII, so compare the text as it is.
  const ownerOf = (req: http.IncomingMessage): string | null => {
    const login = req.headers["tailscale-user-login"];
    return typeof login === "string" && login !== "" ? login : null;
  };
  const known = (req: http.IncomingMessage) => devices.open(req.headers.cookie, ownerOf(req));
  const playbookOf = (req: http.IncomingMessage) => playbookFileOf(options.playbookDir, ownerOf(req));
  // Serve replaces this header with the address of the tailnet device.
  const peerOf = (req: http.IncomingMessage): Peer => {
    const forwarded = req.headers["x-forwarded-for"];
    const ip = normalizePeerIp(typeof forwarded === "string" ? forwarded : req.socket.remoteAddress);
    return { ip: isIP(ip) === 0 ? "" : ip, owner: ownerOf(req) };
  };

  const routes: Record<string, Route> = {
    "/reauth/device": async (req, body) => {
      const found = known(req);
      let cookie: string | undefined;
      if (found === null && hasDeviceCookie(req.headers.cookie)) cookie = CLEAR_COOKIE;
      const saved = found?.device.saved === true && found.login !== null;
      if (found !== null && !saved && found.login !== null && !service.isSaving(found.device.id)) {
        // UGA never accepted this password, so replace the copy with an empty one.
        cookie =
          found.device.subscription === null
            ? CLEAR_COOKIE
            : (await devices.issue(found.device, { ip: found.device.peerIp, owner: found.device.owner }, null)).cookie;
        if (found.device.subscription === null) await devices.remove(found.device.id);
      }
      const status: DeviceStatus = {
        ok: true,
        publicKey: options.publicKey,
        saved,
        username: saved ? (found?.login?.username ?? null) : null,
        duoMode: saved ? (found?.login?.duoMode ?? DEFAULT_DUO_MODE) : DEFAULT_DUO_MODE,
        alerts: typeof body.endpoint === "string" && found?.device.subscription?.endpoint === body.endpoint,
        reset: found === null && cookie !== undefined,
        playbook: await getPlaybookSummary(playbookOf(req)),
      };
      return { status: 200, body: status, cookie };
    },

    "/reauth/login": async (req, body) => {
      const duoMode = body.duoMode ?? DEFAULT_DUO_MODE;
      if (!isDuoMode(duoMode)) return refuse(400, "Choose a Duo method.");
      const found = known(req);
      if (body.useSaved === true) {
        const reply = await service.startManual({ login: null, save: false, duoMode }, found, peerOf(req));
        // Remember the Duo method for the next time.
        const changed = found?.login?.duoMode === duoMode ? undefined : found;
        if (!reply.ok || !changed?.login) return fromAction(reply);
        return fromAction({ ...reply, cookie: sealCookie(changed.device, { ...changed.login, duoMode }) });
      }
      const username = typeof body.username === "string" ? body.username.trim() : "";
      const password = typeof body.password === "string" ? body.password : "";
      if (username === "" || password === "") return refuse(400, "Enter your MyID and password.");
      if (username.length > MAX_USERNAME || password.length > MAX_PASSWORD) {
        return refuse(400, "The MyID or password is too long.");
      }
      const input = { login: { username, password, duoMode }, save: body.save === true, duoMode };
      return fromAction(await service.startManual(input, found, peerOf(req)));
    },

    "/reauth/start": async (req, body) => {
      if (typeof body.token !== "string") return refuse(400, "A token is required.");
      return fromAction(await service.startAutomatic(body.token, known(req)));
    },

    "/reauth/code": async (req, body) => {
      if (typeof body.token !== "string") return refuse(400, "A token is required.");
      const reply = service.readCode(body.token, known(req));
      return reply.ok ? { status: 200, body: { ok: true, code: reply.code } } : fromAction(reply);
    },

    "/reauth/subscribe": async (req, body) => {
      const peer = peerOf(req);
      if (peer.ip === "") return refuse(400, "The gateway could not see this device's address.");
      let subscription;
      try {
        subscription = validatePushSubscription(body.subscription);
      } catch (err: unknown) {
        return refuse(400, err instanceof Error ? err.message : "The subscription is invalid.");
      }
      if (!isKnownPushService(subscription.endpoint)) return refuse(400, "This browser's push service is not supported.");
      const found = known(req);
      if (found === null) {
        const { cookie } = await devices.issue(null, peer, null, subscription);
        return { ...OK, cookie };
      }
      await devices.setSubscription(found.device.id, subscription);
      return OK;
    },

    "/reauth/unsubscribe": async (req) => {
      const found = known(req);
      if (found === null) return OK;
      if (found.device.saved || service.isSaving(found.device.id)) {
        await devices.setSubscription(found.device.id, null);
        return OK;
      }
      await service.forget(found.device);
      return { ...OK, cookie: CLEAR_COOKIE };
    },

    "/reauth/forget": async (req) => {
      const found = known(req);
      if (found !== null) await service.forget(found.device);
      return { ...OK, cookie: CLEAR_COOKIE };
    },

    "/reauth/playbook/reset": async (req) => {
      await resetPlaybook(playbookOf(req));
      return OK;
    },
  };

  async function answer(req: http.IncomingMessage): Promise<Reply> {
    const { pathname } = new URL(req.url ?? "/", "http://localhost");
    const route = Object.hasOwn(routes, pathname) ? routes[pathname] : undefined;
    if (route === undefined) return refuse(404, "Not found");
    if (req.method !== "POST") return refuse(405, "Use POST.");
    if (options.portalOrigin === null) return refuse(503, "Set LOGIN_PAGE_URL on the gateway first.");
    if (req.headers.origin !== options.portalOrigin) return refuse(403, "Open Doggy Door at its own address.");
    const mediaType = (req.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase();
    if (mediaType !== "application/json") return refuse(415, "Send JSON.");
    // Never shorten it or leave it out. Without a login, a request counts as a tagged device.
    if ((ownerOf(req) ?? "").length > MAX_OWNER) return refuse(403, "This Tailscale login is too long.");
    const read = await readJson(req);
    if (!read.ok) return read.reply;
    const found = known(req);
    if (found !== null) {
      await devices.seen(found.device.id, peerOf(req).ip).catch(() => {
        options.log("signin: could not save the last visit of a device");
      });
    }
    return route(req, read.body);
  }

  return http.createServer((req, res) => {
    answer(req)
      .catch((err: unknown) => {
        // Never log the request. It can hold a password, a token or the cookie.
        options.log(`signin: a browser request failed (${err instanceof Error ? err.name : "unknown error"})`);
        return refuse(500, "The sign-in service failed.");
      })
      .then((reply) => {
        const text = JSON.stringify(reply.body);
        res.writeHead(reply.status, {
          ...HEADERS,
          "Content-Length": Buffer.byteLength(text),
          ...(reply.cookie === undefined ? {} : { "Set-Cookie": reply.cookie }),
          ...(reply.status === 413 ? { Connection: "close" } : {}),
        });
        res.end(text);
      })
      .catch(() => res.destroy());
  });
}
