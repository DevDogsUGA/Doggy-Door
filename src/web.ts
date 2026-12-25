import * as http from "node:http";
import { DUO_MODES, isDuoMode, type LoginRequest, type ReturnScope, type WebController } from "./types.ts";
import { normalizePeerIp } from "./web-push.ts";

export interface WebServerOptions {
  controller: WebController;
  host?: string;
  port?: number;
  title?: string;
}

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 8080;
const DEFAULT_TITLE = "Doggy-Door";
const MAX_BODY_BYTES = 16 * 1024;

const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'",
};

class BodyTooLargeError extends Error {
  constructor() {
    super("Request body exceeds 16 KB");
    this.name = "BodyTooLargeError";
  }
}

export function createWebServer(options: WebServerOptions): http.Server {
  const controller = options.controller;
  const title = options.title ?? DEFAULT_TITLE;
  const scope = controller.getAllowedReturnScope?.() ?? { domain: "", cidrs: [] };
  const page = renderPage(title, scope);
  const manifest = renderManifest(title);
  const serviceWorker = renderServiceWorker(title, scope.domain);

  return http.createServer((req, res) => {
    route(controller, page, manifest, serviceWorker, req, res).catch((err: unknown) => {
      // Log the method, path and error name only. Request bodies are never logged.
      const name = err instanceof Error ? err.name : "UnknownError";
      console.error(`web: ${req.method ?? "?"} ${req.url ?? "?"} failed: ${name}`);
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: "Internal server error" });
      }
    });
  });
}

export async function startWebServer(options: WebServerOptions): Promise<{
  server: http.Server;
  host: string;
  port: number;
  close: () => Promise<void>;
}> {
  const host = options.host ?? DEFAULT_HOST;
  const requestedPort = options.port ?? DEFAULT_PORT;
  const server = createWebServer(options);

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => {
      reject(err);
    };
    server.once("error", onError);
    server.listen(requestedPort, host, () => {
      server.off("error", onError);
      resolve();
    });
  });

  const address = server.address();
  if (address === null || typeof address === "string") {
    server.close();
    throw new Error("Web server did not bind to a TCP port");
  }

  const close = (): Promise<void> =>
    new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      });
      server.closeAllConnections();
    });

  return { server, host, port: address.port, close };
}

function getClientPeerIp(req: http.IncomingMessage): string {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim().length > 0) {
    return normalizePeerIp(xff);
  }
  return normalizePeerIp(req.socket.remoteAddress);
}

async function route(
  controller: WebController,
  page: string,
  manifest: string,
  serviceWorker: string,
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<void> {
  const method = req.method ?? "GET";
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;

  if (method === "GET" && path === "/") {
    sendHtml(res, page);
    return;
  }
  if (method === "GET" && path === "/manifest.webmanifest") {
    send(res, 200, "application/manifest+json; charset=utf-8", manifest);
    return;
  }
  if (method === "GET" && path === "/icon.svg") {
    send(res, 200, "image/svg+xml; charset=utf-8", ICON_SVG);
    return;
  }
  if (method === "GET" && path === "/sw.js") {
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "Content-Type": "application/javascript; charset=utf-8",
      "Content-Length": Buffer.byteLength(serviceWorker),
      "Service-Worker-Allowed": "/",
    });
    res.end(serviceWorker);
    return;
  }
  if (method === "GET" && path === "/api/status") {
    sendJson(res, 200, controller.getStatus());
    return;
  }
  if (method === "GET" && path === "/api/pending-target") {
    const peerIp = getClientPeerIp(req);
    const target = controller.getPendingTarget?.(peerIp) ?? null;
    sendJson(res, 200, { target });
    return;
  }
  if (method === "POST" && path === "/api/push/subscribe") {
    await handlePushSubscribe(controller, req, res);
    return;
  }
  if (method === "POST" && path === "/api/push/unsubscribe") {
    await handlePushUnsubscribe(controller, req, res);
    return;
  }
  if (method === "POST" && path === "/api/login") {
    await handleLogin(controller, req, res);
    return;
  }
  if (method === "POST" && path === "/api/credentials/forget") {
    const result = await controller.forgetCredentials();
    sendActionResult(res, result, 200, 500);
    return;
  }
  if (method === "POST" && path === "/api/fallback") {
    sendActionResult(res, controller.triggerFallback(), 200, 409);
    return;
  }
  if (method === "POST" && path === "/api/reconnect") {
    sendActionResult(res, controller.triggerReconnect(), 200, 409);
    return;
  }
  if (method === "POST" && path === "/api/playbook/reset") {
    sendActionResult(res, controller.resetPlaybook(), 200, 500);
    return;
  }

  sendJson(res, 404, { ok: false, error: "Not found" });
}

async function readJsonObject(
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<Record<string, unknown> | null> {
  let raw: string;
  try {
    raw = await readBody(req);
  } catch (err: unknown) {
    if (err instanceof BodyTooLargeError) {
      res.setHeader("Connection", "close");
      sendJson(res, 413, { ok: false, error: "Request body too large" });
      return null;
    }
    throw err;
  }
  const parsed = parseJson(raw);
  if (!isPlainObject(parsed)) {
    sendJson(res, 400, { ok: false, error: "Body must be a JSON object" });
    return null;
  }
  return parsed;
}

async function handlePushSubscribe(
  controller: WebController,
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<void> {
  if (controller.subscribePush === undefined) {
    sendJson(res, 404, { ok: false, error: "Web Push is not available" });
    return;
  }
  const body = await readJsonObject(req, res);
  if (body === null) return;
  const subscription = body.subscription ?? body;
  const muted = isTruthyFlag(body.muted);
  const result = await controller.subscribePush(getClientPeerIp(req), subscription, muted);
  sendActionResult(res, result, 200, 400);
}

async function handlePushUnsubscribe(
  controller: WebController,
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<void> {
  if (controller.unsubscribePush === undefined) {
    sendJson(res, 404, { ok: false, error: "Web Push is not available" });
    return;
  }
  const body = await readJsonObject(req, res);
  if (body === null) return;
  const endpoint = typeof body.endpoint === "string" ? body.endpoint.trim() : "";
  if (endpoint.length === 0) {
    sendJson(res, 400, { ok: false, error: "endpoint is required" });
    return;
  }
  const result = await controller.unsubscribePush(endpoint);
  sendActionResult(res, result, 200, 400);
}

async function handleLogin(
  controller: WebController,
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<void> {
  let raw: string;
  try {
    raw = await readBody(req);
  } catch (err: unknown) {
    if (err instanceof BodyTooLargeError) {
      res.setHeader("Connection", "close");
      sendJson(res, 413, { ok: false, error: "Request body too large" });
      return;
    }
    throw err;
  }

  const [mediaType = ""] = (req.headers["content-type"] ?? "").split(";");
  const type = mediaType.trim().toLowerCase();

  let fields: Record<string, unknown>;
  if (type === "application/json") {
    const parsed: unknown = parseJson(raw);
    if (!isPlainObject(parsed)) {
      sendJson(res, 400, { ok: false, error: "Body must be a JSON object" });
      return;
    }
    fields = parsed;
  } else if (type === "application/x-www-form-urlencoded") {
    fields = Object.fromEntries(new URLSearchParams(raw).entries());
  } else {
    sendJson(res, 415, {
      ok: false,
      error: "Content-Type must be application/json or application/x-www-form-urlencoded",
    });
    return;
  }

  const useSaved = isTruthyFlag(fields.useSaved);
  const duoMode = fields.duoMode;
  if (duoMode !== undefined && !isDuoMode(duoMode)) {
    sendJson(res, 400, { ok: false, error: `duoMode must be one of: ${DUO_MODES.join(", ")}` });
    return;
  }

  let login: LoginRequest;
  if (useSaved) {
    login = { useSaved: true };
  } else {
    const username = typeof fields.username === "string" ? fields.username.trim() : "";
    const password = typeof fields.password === "string" ? fields.password : "";
    if (username.length === 0) {
      sendJson(res, 400, { ok: false, error: "username is required" });
      return;
    }
    if (password.length === 0) {
      sendJson(res, 400, { ok: false, error: "password is required" });
      return;
    }
    login = {
      username,
      password,
      saveCredentials: isTruthyFlag(fields.saveCredentials),
    };
  }

  if (duoMode !== undefined) login.duoMode = duoMode;

  const result = controller.startLogin(login);
  if (result.ok) {
    sendJson(res, 202, { ok: true });
  } else {
    sendJson(res, 409, { ok: false, error: result.error ?? "Login could not start" });
  }
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk: Buffer) => {
      if (settled) {
        return;
      }
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        reject(new BodyTooLargeError());
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString("utf8"));
      }
    });
    req.on("error", (err: Error) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isTruthyFlag(value: unknown): boolean {
  if (value === true) {
    return true;
  }
  return typeof value === "string" && ["on", "true", "1"].includes(value.toLowerCase());
}

function sendActionResult(
  res: http.ServerResponse,
  result: { ok: boolean; error?: string },
  successStatus: number,
  failureStatus: number,
): void {
  if (result.ok) {
    sendJson(res, successStatus, { ok: true });
  } else {
    sendJson(res, failureStatus, { ok: false, error: result.error ?? "Action failed" });
  }
}

function send(
  res: http.ServerResponse,
  status: number,
  contentType: string,
  body: string,
): void {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": contentType,
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  send(res, status, "application/json; charset=utf-8", JSON.stringify(body));
}

function sendHtml(res: http.ServerResponse, page: string): void {
  send(res, 200, "text/html; charset=utf-8", page);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderManifest(title: string): string {
  return JSON.stringify(
    {
      name: title,
      short_name: title,
      start_url: "/",
      scope: "/",
      display: "standalone",
      background_color: "#0e1116",
      theme_color: "#1d4ed8",
      icons: [
        {
          src: "/icon.svg",
          sizes: "any",
          type: "image/svg+xml",
          purpose: "any",
        },
      ],
    },
    null,
    2,
  );
}

const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
<rect width="128" height="128" rx="28" fill="#1d4ed8"/>
<rect x="26" y="22" width="76" height="84" rx="14" fill="#ffffff"/>
<path d="M44 96V64a20 20 0 0 1 40 0v32z" fill="#1d4ed8"/>
<circle cx="88" cy="64" r="5" fill="#1d4ed8"/>
</svg>`;

function renderServiceWorker(title: string, allowedDomain: string): string {
  const domain = allowedDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  return `"use strict";
var TITLE = ${JSON.stringify(title)};
var DOMAIN = ${JSON.stringify(domain)};
var HOSTNAME = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// A leaked push key lets someone else send alerts. The alert text and the page
// it opens are therefore fixed here. The payload can only name a VPN hostname,
// kept short so a phone's preview shows the whole name including the domain.
function allowedHost(value) {
  if (typeof value !== "string" || value.length > 60 || !DOMAIN) { return ""; }
  var host = value.toLowerCase();
  if (!HOSTNAME.test(host)) { return ""; }
  return host === DOMAIN || host.endsWith("." + DOMAIN) ? host : "";
}

self.addEventListener("install", function () {
  self.skipWaiting();
});
self.addEventListener("activate", function (event) {
  event.waitUntil(self.clients.claim());
});
self.addEventListener("push", function (event) {
  var host = "";
  try {
    host = allowedHost(event.data.json().host);
  } catch (err) {
    host = "";
  }
  // Always call showNotification so iOS Safari never revokes the push subscription.
  event.waitUntil(
    self.registration.showNotification(TITLE + ": sign-in needed", {
      body: host
        ? "Sign in to reach " + host + ". Tap to open " + TITLE + "."
        : "VPN sign-in required. Tap to open " + TITLE + ".",
      icon: "/icon.svg",
      badge: "/icon.svg",
      tag: "doggy-door-reauth",
      renotify: true
    })
  );
});
self.addEventListener("notificationclick", function (event) {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (list) {
      for (var i = 0; i < list.length; i += 1) {
        if (new URL(list[i].url).pathname === "/" && "focus" in list[i]) {
          return list[i].focus();
        }
      }
      return self.clients.openWindow("/");
    })
  );
});
`;
}

function renderPage(title: string, scope: ReturnScope): string {
  const safeTitle = escapeHtml(title);
  const safeScopeJson = JSON.stringify(scope).replace(/</g, "\\u003c");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="${safeTitle}">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<title>${safeTitle}</title>
<style>
${PAGE_CSS}
</style>
</head>
<body>
<main>
<header>
<h1>${safeTitle}</h1>
</header>

<section id="banner" class="banner" role="status" aria-live="polite">
<p id="banner-title" class="banner-title">Checking status</p>
<p id="banner-detail" class="muted"></p>
<p id="portal-note" class="muted hidden"></p>
</section>

<section id="return-card" class="card hidden" role="status" aria-live="polite">
<p id="return-text" class="label"></p>
<a id="return-link" class="button secondary">Open destination</a>
</section>

<section class="card" aria-live="polite" id="progress-card">
<div class="row">
<h2>Sign-in progress</h2>
<span id="tier-badge" class="badge hidden"></span>
</div>
<p id="stage" class="muted">No sign-in in progress.</p>
<p id="attempt-error" class="msg error hidden" role="alert"></p>

<div id="push-card" class="push hidden">
<p class="label">Duo push requested from ${safeTitle}</p>
<p id="push-account" class="push-detail"></p>
<p id="push-time" class="push-time"></p>
<p id="push-hint" class="muted">Verify this request matches before tapping Approve on your phone.</p>
</div>

<div id="duo-card" class="duo hidden">
<p class="label">Enter this code in Duo Mobile</p>
<p id="duo-code" class="code" aria-label="Duo verification code"></p>
<button type="button" id="copy-duo">Copy code</button>
</div>

<div id="fallback-card" class="stack hidden">
<div class="actions">
<a id="fallback-open" class="button" target="_blank" rel="noopener">Open Remote Browser</a>
<button type="button" id="fallback-switch" class="secondary hidden">Switch to Remote Browser</button>
</div>
</div>

<p id="recording-note" class="note hidden">Recording steps to automate future logins.</p>
</section>

<section id="saved-card" class="card hidden">
<div class="stack">
<h2>Saved credentials</h2>
<p id="saved-account" class="muted"></p>
<label for="savedDuoMode">Duo method</label>
<select id="savedDuoMode">
<option value="push">Push: tap Approve</option>
<option value="verified_push">Push with code: enter a code in Duo Mobile</option>
</select>
<div class="actions">
<button type="button" id="saved-push" class="primary">Send Duo Push &amp; Connect</button>
<button type="button" id="forget-creds" class="secondary">Forget Saved Credentials</button>
</div>
<p id="saved-message" class="msg hidden" role="status"></p>
</div>
</section>

<section class="card">
<h2 id="login-heading">Sign in</h2>
<form id="login-form" method="post" action="/api/login">
<div class="stack">
<label for="username">Username</label>
<input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required placeholder="MyID or myid@uga.edu">

<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required placeholder="Password">

<label id="save-creds-row" class="check hidden" for="saveCredentials">
<input id="saveCredentials" name="saveCredentials" type="checkbox">
<span>Save credentials securely on this gateway</span>
</label>

<label for="duoMode">Duo method</label>
<select id="duoMode" name="duoMode">
<option value="push">Push: tap Approve</option>
<option value="verified_push">Push with code: enter a code in Duo Mobile</option>
</select>

<button type="submit" id="submit" class="primary">Sign in &amp; Connect</button>
<p id="form-message" class="msg hidden" role="status"></p>
</div>
</form>
</section>

<section id="alerts-card" class="card hidden">
<div class="stack">
<h2>Browser sign-in alerts</h2>
<p id="alerts-detail" class="muted"></p>
<ol id="alerts-install" class="steps hidden">
<li>Tap Share in the browser. It may be inside the menu button.</li>
<li>Tap Add to Home Screen, then Add.</li>
<li>Open ${safeTitle} from the Home Screen and enable alerts there.</li>
</ol>
<div id="alerts-actions" class="actions hidden">
<button type="button" id="alerts-toggle" class="secondary">Enable Browser Alerts</button>
</div>
<p id="alerts-message" class="msg hidden" role="status"></p>
</div>
</section>

<section id="actions-card" class="card">
<div class="actions">
<button type="button" id="reconnect" class="secondary">Reuse Session</button>
<a id="browser-link" class="button secondary hidden" target="_blank" rel="noopener">Open Remote Browser</a>
</div>
<p id="action-message" class="msg hidden" role="status"></p>
</section>

<details class="card">
<summary>Learned SAML playbook</summary>
<div class="stack">
<p id="playbook-summary" class="muted"></p>
<p class="muted">Last updated: <span id="playbook-updated">never</span></p>
<ol id="playbook-steps" class="steps"></ol>
<button type="button" id="reset-playbook" class="secondary">Reset Playbook</button>
</div>
</details>
</main>
<script>
window.__DOGGY_DOOR_SCOPE__ = ${safeScopeJson};
${PAGE_SCRIPT}
</script>
</body>
</html>
`;
}

// Decides what the alerts card shows. It is separate from the page script so
// that tests can run it without a browser.
export const ALERTS_STATE_SCRIPT = `
  function alertsState(env) {
    // Check HTTPS first, so nobody installs the http address on the Home Screen.
    if (!env.secure) { return "insecure"; }
    // iOS offers push only to pages opened from the Home Screen.
    if (env.ios && !env.standalone) { return "install"; }
    if (!env.pushSupported) { return env.ios ? "old-ios" : "unsupported"; }
    // A browser can keep a subscription after the user blocks notifications.
    if (env.permission === "denied") { return "denied"; }
    return env.subscribed ? "on" : "off";
  }
`;

const PAGE_CSS = `
:root {
  color-scheme: light dark;
  --bg: #f4f6f9;
  --card: #ffffff;
  --text: #1b2330;
  --muted: #5b6678;
  --accent: #1d4ed8;
  --ok: #15803d;
  --busy: #b45309;
  --err: #b91c1c;
  --border: #d9dee7;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1116;
    --card: #171c24;
    --text: #e8ecf2;
    --muted: #9aa5b5;
    --accent: #6ea8ff;
    --ok: #4ade80;
    --busy: #fbbf24;
    --err: #f87171;
    --border: #2a3240;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font: 17px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
}
main {
  max-width: 36rem;
  margin: 0 auto;
  padding: 1rem;
  display: grid;
  gap: 1rem;
}
header h1 { font-size: 1.6rem; margin: 0.5rem 0 0; }
h2 { font-size: 1.1rem; margin: 0 0 0.5rem; }
p { margin: 0; }
.card, .banner {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 1rem;
}
.banner { border-left: 6px solid var(--muted); display: grid; gap: 0.25rem; }
.banner.ok { border-left-color: var(--ok); }
.banner.busy { border-left-color: var(--busy); }
.banner.off { border-left-color: var(--err); }
.banner-title { font-size: 1.25rem; font-weight: 700; }
.muted { color: var(--muted); }
.label { font-weight: 600; }
.note { color: var(--busy); font-weight: 600; }
.row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  margin-bottom: 0.5rem;
}
.row h2 { margin: 0; }
.stack { display: grid; gap: 0.75rem; }
.actions { display: flex; flex-wrap: wrap; gap: 0.5rem; }
.actions > * { flex: 1 1 10rem; }
.badge {
  display: inline-block;
  padding: 0.25rem 0.7rem;
  border-radius: 999px;
  background: var(--border);
  font-size: 0.9rem;
  font-weight: 600;
  white-space: nowrap;
}
.hidden { display: none !important; }
.msg { font-weight: 600; }
.msg.error { color: var(--err); }
.msg.ok { color: var(--ok); }
.push, .duo {
  margin-top: 1rem;
  display: grid;
  gap: 0.4rem;
  justify-items: center;
  text-align: center;
  padding: 1rem;
  border: 2px solid var(--busy);
  border-radius: 14px;
}
.duo { border-style: dashed; border-color: var(--accent); }
.push-detail { font-weight: 700; font-size: 1.05rem; }
.push-time { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 1.1rem; font-weight: 700; color: var(--busy); }
.code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: clamp(2.2rem, 11vw, 3rem);
  font-weight: 700;
  letter-spacing: 0.3em;
}
label { font-weight: 600; margin-top: 0.25rem; }
input[type="text"], input[type="password"], select {
  width: 100%;
  min-height: 3rem;
  font-size: 1.05rem;
  padding: 0.6rem 0.8rem;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--bg);
  color: var(--text);
}
.check {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  min-height: 3rem;
  font-weight: 400;
}
input[type="checkbox"] { width: 1.4rem; height: 1.4rem; flex: 0 0 auto; }
button, .button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 3rem;
  padding: 0.6rem 1rem;
  font: inherit;
  font-weight: 600;
  text-decoration: none;
  border-radius: 10px;
  border: 1px solid var(--accent);
  background: var(--accent);
  color: #ffffff;
  cursor: pointer;
}
button.secondary, .button.secondary {
  background: transparent;
  color: var(--accent);
}
button:disabled { opacity: 0.6; cursor: wait; }
details summary {
  min-height: 3rem;
  display: flex;
  align-items: center;
  font-weight: 700;
  cursor: pointer;
}
.steps { padding-left: 1.25rem; margin: 0; display: grid; gap: 0.5rem; }
.steps code { overflow-wrap: anywhere; font-size: 0.9rem; }
.steps li > div { color: var(--text); }
`;

const PAGE_SCRIPT = `
(function () {
  "use strict";

  var POLL_ACTIVE_MS = 1500;
  var POLL_IDLE_MS = 10000;
  var SCOPE = window.__DOGGY_DOOR_SCOPE__ || { domain: "", cidrs: [] };
  var TIER_LABELS = {
    1: "Tier 1: Non-SAML",
    2: "Tier 2: Automated Chrome",
    3: "Tier 3: Remote Browser"
  };

  function byId(id) { return document.getElementById(id); }

  var el = {
    banner: byId("banner"),
    bannerTitle: byId("banner-title"),
    bannerDetail: byId("banner-detail"),
    portalNote: byId("portal-note"),
    returnCard: byId("return-card"),
    returnText: byId("return-text"),
    returnLink: byId("return-link"),
    tierBadge: byId("tier-badge"),
    stage: byId("stage"),
    attemptError: byId("attempt-error"),
    pushCard: byId("push-card"),
    pushAccount: byId("push-account"),
    pushTime: byId("push-time"),
    pushHint: byId("push-hint"),
    duoCard: byId("duo-card"),
    duoCode: byId("duo-code"),
    copyDuo: byId("copy-duo"),
    fallbackCard: byId("fallback-card"),
    fallbackOpen: byId("fallback-open"),
    fallbackSwitch: byId("fallback-switch"),
    recordingNote: byId("recording-note"),
    savedCard: byId("saved-card"),
    savedAccount: byId("saved-account"),
    savedDuoMode: byId("savedDuoMode"),
    savedPush: byId("saved-push"),
    forgetCreds: byId("forget-creds"),
    savedMessage: byId("saved-message"),
    loginHeading: byId("login-heading"),
    form: byId("login-form"),
    username: byId("username"),
    password: byId("password"),
    saveCredsRow: byId("save-creds-row"),
    saveCredentials: byId("saveCredentials"),
    duoMode: byId("duoMode"),
    submit: byId("submit"),
    formMessage: byId("form-message"),
    alertsCard: byId("alerts-card"),
    alertsDetail: byId("alerts-detail"),
    alertsInstall: byId("alerts-install"),
    alertsActions: byId("alerts-actions"),
    progressCard: byId("progress-card"),
    actionsCard: byId("actions-card"),
    alertsToggle: byId("alerts-toggle"),
    alertsMessage: byId("alerts-message"),
    reconnect: byId("reconnect"),
    browserLink: byId("browser-link"),
    actionMessage: byId("action-message"),
    playbookSummary: byId("playbook-summary"),
    playbookUpdated: byId("playbook-updated"),
    playbookSteps: byId("playbook-steps"),
    resetPlaybook: byId("reset-playbook")
  };

  var pollTimer = null;
  var busy = false;
  var currentDuoCode = null;
  var savedDuoModeTouched = false;
  var redirectedToNext = false;
  var vapidPublicKey = null;
  var currentPushSub = null;
  var pushStateKnown = false;
  var signInUnderway = false;
  var alertsBusy = false;
  var alertsMovedUp = false;
  var unsavedEndpoint = null;

  function isSafeHttpUrl(value) {
    return typeof value === "string" && /^https?:\\/\\//i.test(value);
  }

  function ipv4ToInt(ip) {
    var parts = ip.split(".");
    if (parts.length !== 4) { return null; }
    var out = 0;
    for (var i = 0; i < 4; i += 1) {
      if (!/^\\d{1,3}$/.test(parts[i])) { return null; }
      var n = parseInt(parts[i], 10);
      if (n < 0 || n > 255) { return null; }
      out = ((out << 8) | n) >>> 0;
    }
    return out >>> 0;
  }

  function hostInAllowedScope(hostname) {
    var host = (hostname || "").toLowerCase().replace(/\\.$/, "");
    if (!host) { return false; }
    var ipInt = ipv4ToInt(host);
    if (ipInt !== null) {
      var cidrs = Array.isArray(SCOPE.cidrs) ? SCOPE.cidrs : [];
      for (var i = 0; i < cidrs.length; i += 1) {
        var pair = String(cidrs[i]).split("/");
        var netInt = ipv4ToInt(pair[0] || "");
        var bits = parseInt(pair[1] || "", 10);
        if (netInt === null || isNaN(bits) || bits < 0 || bits > 32) { continue; }
        var mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
        if (((ipInt & mask) >>> 0) === ((netInt & mask) >>> 0)) { return true; }
      }
      return false;
    }
    var domain = String(SCOPE.domain || "").toLowerCase().replace(/^\\.+|\\.+$/g, "");
    if (!domain) { return false; }
    return host === domain || host.slice(-domain.length - 1) === ("." + domain);
  }

  function parseReturnUrl() {
    try {
      var params = new URLSearchParams(window.location.search);
      var raw = params.get("next");
      if (!raw) { return null; }
      var parsed = new URL(raw);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") { return null; }
      if (parsed.username || parsed.password || !parsed.hostname) { return null; }
      if (parsed.origin === window.location.origin) { return null; }
      if (!hostInAllowedScope(parsed.hostname)) { return null; }
      return parsed;
    } catch (err) {
      return null;
    }
  }

  var returnTarget = parseReturnUrl();
  function showReturnTarget(urlObj, label) {
    el.returnCard.className = "card stack";
    el.returnText.textContent = label;
    el.returnLink.href = urlObj.toString();
  }
  if (returnTarget) {
    showReturnTarget(returnTarget, "After sign-in, you will return to " + returnTarget.host + ".");
  }

  function formatDuration(totalSeconds) {
    if (totalSeconds <= 0) { return "expired"; }
    var hours = Math.floor(totalSeconds / 3600);
    var mins = Math.floor((totalSeconds % 3600) / 60);
    if (hours > 0) { return hours + "h " + mins + "m"; }
    return Math.max(1, mins) + "m";
  }

  function formatEpochSeconds(seconds) {
    var date = new Date(seconds * 1000);
    return isNaN(date.getTime()) ? String(seconds) : date.toLocaleString();
  }

  function formatTimeMs(ms) {
    var date = new Date(ms);
    return isNaN(date.getTime()) ? String(ms) : date.toLocaleTimeString();
  }

  function formatIso(value) {
    if (!value) { return "never"; }
    var date = new Date(value);
    return isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function showMessage(node, text, kind) {
    if (!text) {
      node.textContent = "";
      node.className = "msg hidden";
      return;
    }
    node.textContent = text;
    node.className = "msg " + kind;
  }

  function setBanner(kind, title, detail) {
    el.banner.className = "banner " + kind;
    el.bannerTitle.textContent = title;
    el.bannerDetail.textContent = detail;
  }

  function urlBase64ToUint8Array(base64String) {
    var pad = "=".repeat((4 - (base64String.length % 4)) % 4);
    var base64 = (base64String + pad).replace(/-/g, "+").replace(/_/g, "/");
    var raw = window.atob(base64);
    var output = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i += 1) { output[i] = raw.charCodeAt(i); }
    return output;
  }

${ALERTS_STATE_SCRIPT}
  var ALERTS_TEXT = {
    on: "This device gets an alert when a blocked HTTPS site needs VPN sign-in.",
    off: "Get an alert on this device when a blocked HTTPS site needs VPN sign-in.",
    install: "To get an alert when a blocked HTTPS site needs VPN sign-in, add this page to your Home Screen first.",
    insecure: "Alerts need HTTPS. Open this page at its https:// address.",
    "old-ios": "Alerts need iOS or iPadOS 16.4 or later.",
    unsupported: "This browser does not support alerts. Open this page in another browser.",
    denied: "Notifications are blocked for this page. Allow them in your browser or device settings, then reload."
  };

  function pushSupported() {
    return "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
  }

  function currentAlertsState() {
    return alertsState({
      subscribed: Boolean(currentPushSub),
      secure: window.isSecureContext,
      pushSupported: pushSupported(),
      // iPadOS reports itself as a Mac, but no Mac has a touch screen.
      ios: /iPhone|iPad|iPod/.test(navigator.userAgent) ||
        (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1),
      standalone: navigator.standalone === true || window.matchMedia("(display-mode: standalone)").matches,
      permission: "Notification" in window ? Notification.permission : "default"
    });
  }

  function renderAlerts() {
    if (!vapidPublicKey || !pushStateKnown) {
      el.alertsCard.className = "card hidden";
      return;
    }
    var state = currentAlertsState();
    el.alertsDetail.textContent = ALERTS_TEXT[state];
    el.alertsInstall.className = state === "install" ? "steps" : "steps hidden";
    el.alertsActions.className = state === "on" || state === "off" ? "actions" : "actions hidden";
    el.alertsToggle.textContent = state === "on" ? "Disable Browser Alerts" : "Enable Browser Alerts";

    // Offer alerts near the top while the user waits for Duo or is connected.
    // The card moves at most once per page load and never while the user is
    // typing, so nothing shifts under a finger. A later poll retries the move.
    var offer = signInUnderway && (state === "off" || state === "install");
    if (offer && !alertsMovedUp && !alertsBusy && !userIsEditing()) {
      alertsMovedUp = true;
      el.alertsCard.parentNode.insertBefore(el.alertsCard, el.progressCard.nextElementSibling);
    }
    el.alertsCard.className = "card";
  }

  function userIsEditing() {
    var active = document.activeElement;
    return Boolean(active) && (/^(INPUT|SELECT)$/.test(active.tagName) || el.alertsCard.contains(active));
  }

  function syncPushState() {
    var lookup = pushSupported()
      ? navigator.serviceWorker.getRegistration("/").then(function (reg) {
          return reg && reg.pushManager ? reg.pushManager.getSubscription() : null;
        })
      : Promise.resolve(null);
    return lookup.catch(function () { return null; }).then(function (sub) {
      // A subscription the gateway refused does not count as on.
      currentPushSub = sub && sub.endpoint !== unsavedEndpoint ? sub : null;
      pushStateKnown = true;
      renderAlerts();
    });
  }

  function refreshPendingTarget() {
    if (returnTarget) { return; }
    fetch("/api/pending-target", { cache: "no-store", headers: { Accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) {
        if (!data || !data.target || !data.target.host) { return; }
        var host = String(data.target.host);
        if (!hostInAllowedScope(host)) { return; }
        var urlObj = new URL("https://" + host + "/");
        showReturnTarget(
          urlObj,
          "Your device tried to open " + host + " at " + formatTimeMs(data.target.seenAt) + "."
        );
      })
      .catch(function () {});
  }

  function renderStatus(status) {
    var attempt = status.attempt || {};
    var saved = status.savedCredentials || {};
    var push = status.webPush || {};

    vapidPublicKey = push.enabled && push.publicKey ? push.publicKey : null;
    signInUnderway = Boolean(status.connected || attempt.active);
    renderAlerts();

    if (status.connected) {
      var detail = "Session expiry unknown";
      var kind = "ok";
      if (status.expiry) {
        var remaining = Math.floor(status.expiry - Date.now() / 1000);
        detail = "Expires in " + formatDuration(remaining) + " (" + formatEpochSeconds(status.expiry) + ")";
        if (remaining <= 1800) { kind = "busy"; }
      }
      if (status.method) { detail += " via " + status.method; }
      setBanner(kind, "Connected", detail);
      if (returnTarget && !redirectedToNext && !attempt.active) {
        redirectedToNext = true;
        el.returnText.textContent = "Connected. Returning to " + returnTarget.host + "...";
        setTimeout(function () { window.location.assign(returnTarget.toString()); }, 1200);
      }
    } else if (attempt.active) {
      setBanner("busy", "Signing in", attempt.message || "Working on the sign-in.");
    } else {
      setBanner("off", "Disconnected", attempt.error ? "Last attempt failed." : "No active session.");
      refreshPendingTarget();
    }

    if (!status.connected && status.captivePortalActive) {
      el.portalNote.textContent = "Captive portal active for VPN routes.";
      el.portalNote.className = "muted";
    } else {
      el.portalNote.textContent = "";
      el.portalNote.className = "muted hidden";
    }

    if (attempt.tier) {
      el.tierBadge.textContent = TIER_LABELS[attempt.tier] || ("Tier " + attempt.tier);
      el.tierBadge.className = "badge";
    } else {
      el.tierBadge.className = "badge hidden";
    }

    el.stage.textContent = attempt.message || (attempt.active ? "Starting." : "No sign-in in progress.");
    showMessage(el.attemptError, attempt.error || "", "error");

    if (attempt.active && attempt.pushSentAt) {
      el.pushAccount.textContent = attempt.username ? ("Account: " + attempt.username) : "Account: saved credentials";
      el.pushTime.textContent = "Requested at " + formatTimeMs(attempt.pushSentAt);
      el.pushCard.className = "push";
    } else {
      el.pushAccount.textContent = "";
      el.pushTime.textContent = "";
      el.pushCard.className = "push hidden";
    }

    el.pushHint.textContent = attempt.duoCode
      ? "Verify this request matches, then enter the code below in Duo Mobile."
      : "Verify this request matches before approving on your phone.";

    if (attempt.duoCode) {
      currentDuoCode = String(attempt.duoCode);
      el.duoCode.textContent = currentDuoCode;
      el.duoCard.className = "duo";
    } else {
      currentDuoCode = null;
      el.duoCode.textContent = "";
      el.duoCard.className = "duo hidden";
    }

    if (saved.saved) {
      el.savedCard.className = "card";
      el.savedAccount.textContent = "Saved account: " + (saved.username || "configured");
      if (!savedDuoModeTouched && saved.duoMode) { el.savedDuoMode.value = saved.duoMode; }
      el.savedPush.textContent = status.connected
        ? "Renew Session (Send Duo Push)"
        : "Send Duo Push & Connect";
      el.loginHeading.textContent = "Sign in with different credentials";
    } else {
      el.savedCard.className = "card hidden";
      el.savedAccount.textContent = "";
      el.loginHeading.textContent = "Sign in";
    }
    el.saveCredsRow.className = saved.enabled !== false ? "check" : "check hidden";

    var browserUrl = status.browserUrl || "";
    var hasBrowser = isSafeHttpUrl(browserUrl);
    if (hasBrowser) {
      el.fallbackOpen.href = browserUrl;
      el.browserLink.href = browserUrl;
    }

    var showFallback = Boolean(attempt.active && hasBrowser);
    el.fallbackCard.className = showFallback ? "stack" : "stack hidden";
    el.fallbackSwitch.className = (attempt.active && attempt.tier === 2) ? "secondary" : "secondary hidden";
    el.recordingNote.className = attempt.recording ? "note" : "note hidden";
    el.browserLink.className = hasBrowser ? "button secondary" : "button secondary hidden";

    renderPlaybook(status.playbook || {});
  }

  function appendField(item, label, value) {
    var row = document.createElement("div");
    var key = document.createElement("span");
    key.className = "muted";
    key.textContent = label + ": ";
    var val = document.createElement("code");
    val.textContent = value === undefined || value === null || value === "" ? "-" : String(value);
    row.appendChild(key);
    row.appendChild(val);
    item.appendChild(row);
  }

  function renderPlaybook(playbook) {
    var steps = Array.isArray(playbook.steps) ? playbook.steps : [];
    el.playbookSummary.textContent = playbook.exists
      ? "Playbook saved with " + (playbook.stepCount || steps.length) + " step(s)."
      : "No playbook learned yet.";
    el.playbookUpdated.textContent = formatIso(playbook.updatedAt);

    while (el.playbookSteps.firstChild) {
      el.playbookSteps.removeChild(el.playbookSteps.firstChild);
    }
    steps.forEach(function (step) {
      var item = document.createElement("li");
      appendField(item, "urlMatch", step.urlMatch);
      appendField(item, "action", step.action);
      appendField(item, "selector", step.selector);
      appendField(item, "valueRef", step.valueRef);
      el.playbookSteps.appendChild(item);
    });
  }

  function schedule(ms) {
    if (pollTimer !== null) { clearTimeout(pollTimer); }
    pollTimer = setTimeout(refresh, ms);
  }

  function refresh() {
    pollTimer = null;
    return fetch("/api/status", { cache: "no-store", headers: { Accept: "application/json" } })
      .then(function (response) {
        if (!response.ok) { throw new Error("Status request failed: " + response.status); }
        return response.json();
      })
      .then(function (status) {
        renderStatus(status);
        schedule(status.attempt && status.attempt.active ? POLL_ACTIVE_MS : POLL_IDLE_MS);
      })
      .catch(function () {
        setBanner("off", "Status unavailable", "Retrying. The gateway may be restarting.");
        schedule(POLL_IDLE_MS);
      });
  }

  function postJson(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    }).then(function (response) {
      return response.json().catch(function () {
        return { ok: false, error: "Unexpected response from the gateway." };
      }).then(function (json) {
        return { httpOk: response.ok, status: response.status, body: json };
      });
    });
  }

  function setBusy(value) {
    busy = value;
    el.submit.disabled = value;
    el.savedPush.disabled = value;
  }

  function finishAlertsChange() {
    return syncPushState().then(function () {
      alertsBusy = false;
      el.alertsToggle.disabled = false;
    });
  }

  // Alerts can change in another tab or in the device settings.
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && !alertsBusy) { syncPushState(); }
  });

  el.alertsToggle.addEventListener("click", function () {
    if (alertsBusy) { return; }
    var publicKey = vapidPublicKey;
    if (!publicKey) {
      showMessage(el.alertsMessage, "Push key not ready yet.", "error");
      return;
    }
    alertsBusy = true;
    el.alertsToggle.disabled = true;
    showMessage(el.alertsMessage, "", "");
    if (currentPushSub) {
      var endpoint = currentPushSub.endpoint;
      currentPushSub.unsubscribe().then(function () {
        return postJson("/api/push/unsubscribe", { endpoint: endpoint });
      }).then(function () {
        showMessage(el.alertsMessage, "Browser alerts disabled.", "ok");
      }).catch(function () {
        showMessage(el.alertsMessage, "Could not disable browser alerts.", "error");
      }).then(finishAlertsChange);
      return;
    }
    Notification.requestPermission().then(function (perm) {
      if (perm !== "granted") {
        throw new Error("Notification permission was not granted.");
      }
      return navigator.serviceWorker.register("/sw.js", { scope: "/" });
    }).then(function () {
      return navigator.serviceWorker.ready;
    }).then(function (reg) {
      return reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(publicKey)
      });
    }).then(function (sub) {
      return postJson("/api/push/subscribe", { subscription: sub.toJSON() }).then(function (result) {
        if (!(result.httpOk && result.body && result.body.ok)) {
          throw new Error((result.body && result.body.error) || "Subscription failed.");
        }
        unsavedEndpoint = null;
      }).catch(function (err) {
        // The gateway did not save it, so the page must not show alerts as on,
        // even if the browser then fails to remove it.
        unsavedEndpoint = sub.endpoint;
        return sub.unsubscribe().catch(function () {}).then(function () { throw err; });
      });
    }).then(function () {
      showMessage(el.alertsMessage, "Browser alerts enabled for this device.", "ok");
    }).catch(function (err) {
      showMessage(el.alertsMessage, (err && err.message) || "Could not enable alerts.", "error");
    }).then(finishAlertsChange);
  });

  el.savedDuoMode.addEventListener("change", function () { savedDuoModeTouched = true; });

  el.savedPush.addEventListener("click", function () {
    if (busy) { return; }
    var mode = el.savedDuoMode.value;
    setBusy(true);
    showMessage(el.savedMessage, "", "");
    postJson("/api/login", { useSaved: true, duoMode: mode })
      .then(function (result) {
        if (result.httpOk && result.body && result.body.ok) {
          showMessage(el.savedMessage, mode === "verified_push"
            ? "Sign-in started. Your code appears above when Duo shows it."
            : "Duo push requested. Confirm the time above on your phone.", "ok");
        } else {
          var error = (result.body && result.body.error) || ("Request failed with status " + result.status + ".");
          showMessage(el.savedMessage, error, "error");
        }
      })
      .catch(function () {
        showMessage(el.savedMessage, "Could not reach the gateway.", "error");
      })
      .then(function () {
        setBusy(false);
        return refresh();
      });
  });

  el.forgetCreds.addEventListener("click", function () {
    if (!window.confirm("Remove saved credentials from this gateway?")) { return; }
    showMessage(el.savedMessage, "", "");
    postJson("/api/credentials/forget", {})
      .then(function (result) {
        if (result.httpOk && result.body && result.body.ok) {
          showMessage(el.savedMessage, "Saved credentials removed.", "ok");
        } else {
          var error = (result.body && result.body.error) || ("status " + result.status);
          showMessage(el.savedMessage, "Could not remove saved credentials: " + error, "error");
        }
      })
      .catch(function () {
        showMessage(el.savedMessage, "Could not reach the gateway.", "error");
      })
      .then(refresh);
  });

  el.form.addEventListener("submit", function (event) {
    event.preventDefault();
    if (busy) { return; }
    // Closes the phone keyboard and lets the alerts card move up.
    if (document.activeElement) { document.activeElement.blur(); }

    var body = {
      username: el.username.value.trim(),
      password: el.password.value,
      saveCredentials: el.saveCredentials.checked,
      duoMode: el.duoMode.value
    };

    setBusy(true);
    showMessage(el.formMessage, "", "");
    postJson("/api/login", body)
      .then(function (result) {
        el.password.value = "";
        if (result.httpOk && result.body && result.body.ok) {
          showMessage(el.formMessage, "Sign-in started. Progress appears below.", "ok");
        } else {
          var error = (result.body && result.body.error) || ("Request failed with status " + result.status + ".");
          showMessage(el.formMessage, error, "error");
        }
      })
      .catch(function () {
        el.password.value = "";
        showMessage(el.formMessage, "Could not reach the gateway.", "error");
      })
      .then(function () {
        setBusy(false);
        return refresh();
      });
  });

  function runAction(path, failurePrefix) {
    showMessage(el.actionMessage, "", "");
    return postJson(path, {})
      .then(function (result) {
        if (result.httpOk && result.body && result.body.ok) {
          showMessage(el.actionMessage, "Done.", "ok");
        } else {
          var error = (result.body && result.body.error) || ("status " + result.status);
          showMessage(el.actionMessage, failurePrefix + ": " + error, "error");
        }
      })
      .catch(function () {
        showMessage(el.actionMessage, failurePrefix + ": could not reach the gateway.", "error");
      })
      .then(refresh);
  }

  el.reconnect.addEventListener("click", function () {
    runAction("/api/reconnect", "Reconnect failed");
  });

  el.fallbackSwitch.addEventListener("click", function () {
    runAction("/api/fallback", "Switch failed");
  });

  el.resetPlaybook.addEventListener("click", function () {
    if (!window.confirm("Reset the learned SAML playbook?")) { return; }
    runAction("/api/playbook/reset", "Reset failed");
  });

  function copyWithTextarea(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (err) { ok = false; }
    document.body.removeChild(area);
    return ok;
  }

  el.copyDuo.addEventListener("click", function () {
    if (!currentDuoCode) { return; }
    var code = currentDuoCode;
    var done = function (ok) {
      el.copyDuo.textContent = ok ? "Copied" : "Copy failed";
      setTimeout(function () { el.copyDuo.textContent = "Copy code"; }, 2000);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(code).then(function () { done(true); }, function () {
        done(copyWithTextarea(code));
      });
    } else {
      done(copyWithTextarea(code));
    }
  });

  syncPushState();
  refresh();
})();
`;
