import * as http from "node:http";
import type { ActionResult, ReturnScope, WebController } from "./types.ts";
import { normalizePeerIp } from "./web-push.ts";

export interface WebServerOptions {
  controller: WebController;
  host?: string;
  port?: number;
  title?: string;
}

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 8080;
const DEFAULT_TITLE = "Doggy Door";

const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'",
};

export function createWebServer(options: WebServerOptions): http.Server {
  const controller = options.controller;
  const title = options.title ?? DEFAULT_TITLE;
  const scope = controller.getAllowedReturnScope();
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
    sendJson(res, 200, await controller.getStatus());
    return;
  }
  if (method === "GET" && path === "/api/pending-target") {
    const peerIp = getClientPeerIp(req);
    const target = controller.getPendingTarget(peerIp);
    sendJson(res, 200, { target });
    return;
  }
  const action = method === "POST" ? actionFor(controller, path) : null;
  if (action !== null) {
    // A page on another origin needs a preflight to send JSON, and this server never answers one.
    if ((req.headers["content-type"] ?? "").split(";")[0]?.trim() !== "application/json") {
      sendJson(res, 415, { ok: false, error: "Send JSON." });
      return;
    }
    const result = await action();
    sendJson(res, result.ok ? 200 : 409, result.ok ? { ok: true } : { ok: false, error: result.error ?? "Action failed" });
    return;
  }

  // Tailscale Serve sends /reauth to the sign-in process. If a request for it
  // arrives here, the routing is wrong and this process must not handle it.
  sendJson(res, 404, { ok: false, error: "Not found" });
}

function actionFor(controller: WebController, path: string): (() => Promise<ActionResult> | ActionResult) | null {
  switch (path) {
    case "/api/fallback":
      return () => controller.useRemoteBrowser();
    case "/api/cancel":
      return () => controller.cancelSignIn();
    case "/api/reconnect":
      return () => controller.triggerReconnect();
    default:
      return null;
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
      background_color: "#ffffff",
      theme_color: "#141615",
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

const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><path fill="#141615" d="M0 0h128v128H0z"/><path fill="#fff" d="M30 18h68v92H30z"/><path fill="#141615" d="M44 58h40v52H44z"/><path fill="#fff" d="M50 64h28v36H50z"/></svg>`;

function renderServiceWorker(title: string, allowedDomain: string): string {
  const domain = allowedDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  return `"use strict";
var TITLE = ${JSON.stringify(title)};
var DOMAIN = ${JSON.stringify(domain)};
var HOSTNAME = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// A leaked push key lets someone else send alerts. The alert text and the page
// it opens are therefore fixed here. The payload can only name a VPN hostname,
// kept short so a phone's preview shows the whole name including the domain,
// a time and a one-time token. A Duo code comes only from the gateway.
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
function readMessage(event) {
  var data = null;
  try { data = event.data.json(); } catch (err) { data = null; }
  data = data || {};
  return {
    step: data.step === "start" || data.step === "code" ? data.step : "",
    token: typeof data.token === "string" && /^[\\w-]{20,64}$/.test(data.token) ? data.token : "",
    host: allowedHost(data.host),
    time: typeof data.at === "number" && data.at > 0
      ? new Date(data.at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })
      : ""
  };
}

function show(title, body, token) {
  // iOS keeps the earlier alert despite the same tag, so close it here.
  return self.registration.getNotifications()
    .then(function (list) { list.forEach(function (item) { item.close(); }); })
    .catch(function () {})
    .then(function () {
      return self.registration.showNotification(title, {
        body: body,
        icon: "/icon.svg",
        badge: "/icon.svg",
        tag: "doggy-door-reauth",
        renotify: true,
        data: { token: token || "" }
      });
    });
}

function showSignInNeeded(message) {
  return show(
    TITLE + ": sign-in needed",
    message.host
      ? "Sign in to reach " + message.host + ". Tap to open " + TITLE + "."
      : "VPN sign-in required. Tap to open " + TITLE + ".",
    message.step === "start" ? message.token : ""
  );
}

// The browser adds the device cookie. No script can read it.
function post(path, token) {
  return fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: token }),
    signal: AbortSignal.timeout(8000)
  }).then(function (response) {
    if (!response.ok) { throw new Error("The gateway refused the request."); }
    return response.json();
  });
}

function onStart(message) {
  // Show an alert first. iOS stops push for apps that stay silent.
  return show(
    "Signing in to the VPN",
    "For " + (message.host || "a VPN site") + (message.time ? ", opened at " + message.time : "") + ". A Duo code comes next."
  ).then(function () {
    return post("/reauth/start", message.token);
  }).catch(function () {
    return showSignInNeeded(message);
  });
}

function onCode(message) {
  return post("/reauth/code", message.token).then(function (reply) {
    if (!/^[0-9]{3,6}$/.test(reply.code)) { throw new Error("The gateway sent no code."); }
    return show(
      "Duo code: " + reply.code,
      "Enter it in Duo Mobile only if you opened " + (message.host || "a VPN site") +
        (message.time ? " at " + message.time : "") + "."
    );
  }).catch(function () {
    return show("Duo code ready", "Open " + TITLE + " to see it.");
  });
}

self.addEventListener("push", function (event) {
  var message = readMessage(event);
  event.waitUntil(
    message.step === "start" && message.token ? onStart(message)
      : message.step === "code" && message.token ? onCode(message)
      : showSignInNeeded(message)
  );
});
self.addEventListener("notificationclick", function (event) {
  var token = (event.notification.data && event.notification.data.token) || "";
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (list) {
      for (var i = 0; i < list.length; i += 1) {
        if (new URL(list[i].url).pathname === "/" && "focus" in list[i]) {
          if (token) { list[i].postMessage({ start: token }); }
          return list[i].focus();
        }
      }
      return self.clients.openWindow(token ? "/#start=" + token : "/");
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
<header>${safeTitle}</header>
<section id="banner" class="banner" role="status" aria-atomic="true">
<div id="mark" class="mark" aria-hidden="true">
<i class="panel left"><i></i></i>
<i class="panel right"><i></i></i>
<i class="token cut"><i></i></i>
<i class="token"><i></i></i>
<i class="cross"></i>
</div>
<div>
<h1 id="banner-title">Checking VPN status</h1>
<p id="duo-code" class="code"></p>
<p id="banner-detail"></p>
</div>
</section>
<p id="attempt-error" class="msg hidden" role="alert"></p>
<section id="return-card" class="hidden">
<p id="return-text"></p>
<a id="return-link" class="primary hidden"></a>
</section>

<section id="push-card" class="hidden">
<div class="row"><span>Account</span><strong id="push-account"></strong></div>
<div class="row" id="request-row"><span>Requested</span><strong id="push-time"></strong></div>
<p class="inset warning">Deny any request you didn't start.</p>
<div id="duo-card" class="inset hidden">
<button type="button" id="copy-duo" class="primary">Copy code</button>
</div>
<div id="duo-browser-card" class="inset hidden">
<a id="duo-browser" target="_blank" rel="noopener">Use the remote browser instead</a>
</div>
</section>

<div id="fallback-card" class="inset hidden">
<p id="recording-note" class="hidden">The gateway records these steps for future sign-ins.</p>
<a id="fallback-open" class="primary" target="_blank" rel="noopener">Open remote browser</a>
</div>

<section id="saved-card" class="hidden">
<div class="row">
<label for="savedDuoMode">Duo</label>
<select id="savedDuoMode">
<option value="push">Approve a push</option>
<option value="verified_push">Enter a code</option>
</select>
</div>
<div class="inset">
<button type="button" id="saved-push" class="primary"></button>
<button type="button" id="different">Use a different account or password</button>
<button type="button" id="cancel-renewal" class="hidden">Cancel</button>
</div>
</section>
<p id="saved-message" class="msg hidden" role="status"></p>

<form id="login-form" method="post" action="/reauth/login" class="hidden">
<div class="row">
<label for="username">MyID</label>
<input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required>
</div>
<div class="row">
<label for="password">Password</label>
<div class="box">
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="button" id="show-password" aria-label="Show password">Show</button>
</div>
</div>
<div class="row">
<label for="duoMode">Duo</label>
<select id="duoMode" name="duoMode">
<option value="push">Approve a push</option>
<option value="verified_push">Enter a code</option>
</select>
</div>
<label class="inset check" for="saveCredentials">
<input id="saveCredentials" type="checkbox">
<span>Save my password on this device</span>
<small>Only this gateway can decrypt it.</small>
</label>
<div class="inset">
<button type="submit" id="submit" class="primary">Sign in to VPN</button>
<button type="button" id="cancel" class="hidden">Cancel</button>
</div>
<p id="form-message" class="msg hidden" role="status"></p>
</form>

<p id="action-message" class="msg hidden" role="status"></p>
<details id="more" class="hidden">
<summary>More</summary>
<div class="options">
<button type="button" id="renew">Sign in again</button>
<button type="button" id="reconnect">Reconnect with the current session</button>
<button type="button" id="fallback-switch">Switch to manual sign-in</button>
<a id="browser-link" target="_blank" rel="noopener">Open remote browser</a>
<button type="button" id="cancel-attempt">Cancel sign-in</button>
<button type="button" id="forget-creds">Forget this device</button>
<section id="alerts-card" class="hidden">
<h2>Sign-in alerts</h2>
<p id="alerts-detail"></p>
<ol id="alerts-install" class="hidden">
<li>Tap Share, then Add to Home Screen.</li>
<li>Tap Add.</li>
<li>Open ${safeTitle} from the Home Screen and turn on alerts.</li>
</ol>
<div id="alerts-actions" class="hidden">
<button type="button" id="alerts-toggle">Turn on alerts</button>
</div>
<p id="alerts-message" class="msg hidden" role="status"></p>
</section>
<details id="playbook" class="hidden">
<summary>Recorded sign-in steps</summary>
<p>Last recorded <span id="playbook-updated"></span></p>
<ol id="playbook-steps"></ol>
<button type="button" id="reset-playbook">Delete recorded steps</button>
</details>
</div>
</details>
<footer>DevDogs. Independent of UGA and Duo.</footer>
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

// kind sets the color and the shape of the square. motion says what a busy square does:
// work: the gateway is signing in. away: the person has to act somewhere else.
// code: it stands still next to the Duo code. close: the tunnel is about to open.
export const PORTAL_STATE_SCRIPT = `
  function portalState(status) {
    var attempt = status.attempt || {};
    if (attempt.active) {
      if (attempt.stage === "connecting_tunnel") {
        return { kind: "busy", motion: "close", title: "Connecting to VPN" };
      }
      if (attempt.stage === "tier3_fallback") {
        return { kind: "busy", motion: "away", title: "Finish signing in", manual: true };
      }
      if (attempt.stage === "tier2_duo_wait" || (attempt.stage === "tier1_password" && attempt.pushSentAt)) {
        var code = attempt.stage === "tier2_duo_wait" && typeof attempt.duoCode === "string"
          && /^[0-9]{3,6}$/.test(attempt.duoCode)
          ? attempt.duoCode : null;
        return {
          kind: "busy",
          motion: code ? "code" : "away",
          title: code ? "Enter in Duo Mobile" : "Check Duo Mobile",
          duo: true,
          code: code
        };
      }
      return { kind: "busy", motion: "work", title: "Signing in" };
    }
    if (status.connected) {
      var remaining = Math.floor(status.expiry - Date.now() / 1000);
      return {
        kind: "ok",
        title: "Connected",
        detail: remaining > 0 ? formatDuration(remaining) + " left" : ""
      };
    }
    if (status.signIn === "offline") {
      return { kind: "bad", title: "Sign-in is unavailable", detail: "The sign-in service is not running.", blocked: true };
    }
    if (status.signIn === "no-login-page") {
      return { kind: "bad", title: "Sign-in is unavailable", detail: "Set LOGIN_PAGE_URL on the gateway.", blocked: true };
    }
    var pause = status.pause || {};
    var times = (pause.ignoredAt || []).map(formatClock);
    if (pause.reason === "password") {
      return { kind: "bad", title: "Password rejected", detail: "Automatic sign-in is paused. Sign in with your current password." };
    }
    if (pause.reason) {
      return {
        kind: "bad",
        title: "Automatic sign-in paused",
        detail: (times.length ? "No Duo approval at " + times.join(" or ") + ". " : "") + "Sign in to turn it back on."
      };
    }
    if (pause.waitUntil) {
      return {
        kind: "bad",
        title: "Sign-in failed",
        detail: "No Duo approval at " + times[times.length - 1] + ". Automatic sign-in waits until " + formatClock(pause.waitUntil) + "."
      };
    }
    if (attempt.error) { return { kind: "bad", title: "Sign-in failed" }; }
    return { kind: "off", title: "Disconnected" };
  }

  function formatClock(ms) {
    var date = new Date(ms);
    var time = date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    if (date.toDateString() === new Date().toDateString()) { return time; }
    return date.toLocaleDateString([], { month: "short", day: "numeric" }) + ", " + time;
  }

  function formatDuration(seconds) {
    if (seconds < 60) { return "Less than a minute"; }
    var hours = Math.floor(seconds / 3600);
    var mins = Math.floor((seconds % 3600) / 60);
    return (hours ? hours + " h " : "") + mins + " min";
  }
`;

const PAGE_CSS = `
:root {
  color-scheme: light dark;
  --paper: #ffffff; --ink: #141615; --soft: #5a605d; --rule: #c9cecb; --field: #f1f3f2;
  --ok: #0b7a3e; --wait: #9a5b00; --bad: #b3261e; --focus: #0a58ca;
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #121413; --ink: #f1f3f1; --soft: #a5aca8; --rule: #3a403d; --field: #1e2220;
    --ok: #52c787; --wait: #f0b04a; --bad: #ff8a80; --focus: #8ab8ff;
  }
}
body { background: var(--paper); color: var(--ink); font: 17px/1.4 "Helvetica Neue", Helvetica, Arial, sans-serif; }
* { box-sizing: border-box; }
body, h1, h2, p { margin: 0; }
.hidden, #banner-detail:empty, .code:empty, #return-text:empty { display: none !important; }
main {
  --pad: 20px;
  --key: 96px;
  max-width: 940px;
  margin: auto;
  padding: max(14px, env(safe-area-inset-top)) max(var(--pad), env(safe-area-inset-right))
    max(28px, env(safe-area-inset-bottom)) max(var(--pad), env(safe-area-inset-left));
  min-height: 100svh;
  display: flex;
  flex-direction: column;
  overflow-wrap: anywhere;
}
header { padding-bottom: 10px; font-weight: 700; }
.banner {
  --size: 104px;
  flex: 1 0 auto;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 28px;
  border-top: 3px solid;
  padding: 20px 0 24px;
}
/* The square is a door frame. Two panels slide inside it, and a small square passes the edge of the left one. */
.mark {
  width: var(--size);
  height: var(--size);
  flex: none;
  border: calc(var(--size) * .136) solid;
  position: relative;
  overflow: hidden;
}
.mark i { position: absolute; inset: 0; }
.panel i, .token i, .cross { background: currentColor; }
.left { transform: translateX(-100%); }
.right { transform: translateX(100%); }
.token, .cross { opacity: 0; }
.token { clip-path: inset(0 0 0 50%); }
.token.cut { clip-path: inset(0 50% 0 0); }
.mark .token i { inset: 38% 14% 38% 62%; }
.mark .cut i { background: var(--paper); }
/* One pixel more on each side closes the seam between the cross and the frame. */
.mark .cross { inset: -1px; }
.cross {
  clip-path: polygon(0 0, 14% 0, 50% 36%, 86% 0, 100% 0, 100% 14%, 64% 50%, 100% 86%, 100% 100%, 86% 100%, 50% 64%, 14% 100%, 0 100%, 0 86%, 36% 50%, 0 14%);
}
.busy .mark { color: var(--wait); }
.busy .left { transform: translateX(-50%); }
[data-motion="work"] .left i::before { content: ""; position: absolute; inset: 0 9% 0 83%; background: var(--paper); }
[data-motion="away"] .token { opacity: 1; }
[data-motion="close"] .left { transform: translateX(-58%); }
[data-motion="close"] .right { transform: translateX(58%); }
.ok .mark { color: var(--ok); }
/* The panels overlap a little, so no line shows between them. */
.ok .left { transform: translateX(-49%); }
.ok .right { transform: translateX(49%); }
.bad .mark { color: var(--bad); }
.bad .cross { opacity: 1; }
@media (prefers-reduced-motion: no-preference) {
  .mark { transition: color .26s ease-out; }
  .panel { transition: transform .44s cubic-bezier(.4, 0, .2, 1); }
  .token, .cross { transition: opacity .18s ease-out; }
  [data-motion="work"] .left i { animation: work 2.4s ease-in-out infinite; }
  [data-motion="away"] .token i { animation: away 3.6s cubic-bezier(.65, 0, .25, 1) infinite; }
  [data-motion="close"] .panel i { animation: close 1.8s ease-in-out infinite; }
  .mark[data-motion="code"], [data-motion="code"] * { transition: none; }
  .bad .panel { transition: transform .22s ease-out; }
  .bad .cross { animation: stop .24s ease-out; }
}
.right { --step: -5%; }
@keyframes work { 25% { transform: translateX(15%); } 75% { transform: translateX(-15%); } }
@keyframes away { 0%, 12%, 100% { transform: translateX(-200%); } 42%, 76% { transform: none; } }
@keyframes close { 55% { transform: translateX(var(--step, 5%)); } }
@keyframes stop { from { transform: scaleX(.62); } }
/* High contrast mode would remove the backgrounds, and with them the shapes. */
@media (forced-colors: active) {
  .banner .mark { --paper: Canvas; color: CanvasText; }
  .mark, .mark * { forced-color-adjust: none; }
}
h1 { font-size: clamp(34px, 10.8vw, 42px); line-height: 1.04; letter-spacing: -.025em; text-wrap: balance; }
h2 { font-size: 21px; margin-bottom: 6px; }
#banner-detail { margin-top: 10px; font-size: 21px; }
.with-code h1 { font-size: 30px; }
.code {
  margin-top: 14px;
  font-weight: 700;
  font-size: min(24vw, 220px);
  line-height: 1;
  letter-spacing: -.03em;
  white-space: nowrap;
}
.code[data-digits="4"] { font-size: min(36vw, 230px); letter-spacing: 0; }
.code, .row, #banner-detail { font-variant-numeric: tabular-nums; }
.row, .inset, details, #return-card, .msg, #alerts-card, footer { border-top: 1px solid var(--rule); }
.row {
  display: grid;
  grid-template-columns: var(--key) minmax(0, 1fr);
  align-items: center;
  gap: 8px;
  padding: 8px 0;
  min-height: 60px;
}
.row strong { font-size: 22px; }
.row label, .row span, small, footer { color: var(--soft); }
.box { display: flex; }
input, select, button, a { color: inherit; font: inherit; border-radius: 0; border: 0; min-height: 48px; }
input:not([type=checkbox]), select, .box button {
  background: var(--field);
  border-bottom: 2px solid;
  padding: 0 10px;
  width: 100%;
  min-width: 0;
}
input:not([type=checkbox]) { appearance: none; }
.box button { flex: none; width: auto; white-space: nowrap; font-size: 15px; }
button, a {
  display: flex;
  align-items: center;
  padding: 0;
  background: none;
  cursor: pointer;
  text-align: left;
  font-size: 19px;
  text-decoration: underline;
  text-underline-offset: 4px;
}
.primary {
  background: var(--ink);
  color: var(--paper);
  width: 100%;
  text-decoration: none;
  min-height: 64px;
  font-size: 20px;
  font-weight: 700;
  padding: 10px 16px;
}
:focus-visible { outline: 3px solid var(--focus); outline-offset: 3px; position: relative; }
button:hover, a:hover { text-decoration: underline 2px; }
button:disabled { opacity: .55; cursor: wait; }
.inset, #return-card, .msg, #alerts-card { padding: 14px 0; }
.warning { font-size: 21px; font-weight: 700; }
#recording-note { margin-bottom: 14px; }
.check { display: grid; grid-template-columns: 30px 1fr; gap: 0 12px; align-items: center; font-size: 19px; cursor: pointer; }
.check input { min-height: 0; width: 30px; height: 30px; accent-color: var(--ink); margin: 0; }
small { grid-column: 2; font-size: 16px; }
.error { color: var(--bad); }
summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  min-height: 60px;
  font-size: 19px;
  font-weight: 700;
  cursor: pointer;
  list-style: none;
}
summary::-webkit-details-marker { display: none; }
summary::after { content: "+"; font-size: 30px; }
details[open] > summary::after { content: "−"; }
.options { padding-bottom: 12px; }
#alerts-card, #playbook { margin-top: 12px; }
ol { padding-left: 24px; }
li { margin-bottom: 8px; }
footer { padding-top: 14px; font-size: 15px; }
@media (max-width: 350px) {
  main { --pad: 16px; --key: 80px; }
  .banner { --size: 84px; }
  .row label, .row span { font-size: 15px; }
}
@media (max-width: 799px) and (min-height: 740px) {
  .ok, .busy:not(.with-code), .saved { --size: 176px; }
}
@media (min-width: 800px) {
  main { --pad: 32px; --key: 200px; min-height: 0; padding-top: 40px; }
  .banner {
    --size: 160px;
    flex-direction: row;
    justify-content: flex-start;
    align-items: flex-end;
    gap: 48px;
    padding: 56px 0 40px;
  }
  h1 { font-size: clamp(56px, 7.6vw, 72px); }
  #banner-detail { font-size: 26px; }
  .with-code .mark { display: none; }
  .with-code h1 { font-size: 32px; }
  .inset, .options, #return-card, .msg { padding-left: calc(var(--key) + 8px); }
  .options .msg { padding-left: 0; }
}
`;

const PAGE_SCRIPT = `
(function () {
  "use strict";

  var POLL_ACTIVE_MS = 1500;
  var POLL_IDLE_MS = 10000;
  var SCOPE = window.__DOGGY_DOOR_SCOPE__ || { domain: "", cidrs: [] };

${PORTAL_STATE_SCRIPT}
  function byId(id) { return document.getElementById(id); }

  var el = {
    showPassword: byId("show-password"),
    cancelRenewal: byId("cancel-renewal"),
    cancel: byId("cancel"),
    different: byId("different"),
    renew: byId("renew"),
    more: byId("more"),
    playbook: byId("playbook"),
    banner: byId("banner"),
    mark: byId("mark"),
    bannerTitle: byId("banner-title"),
    bannerDetail: byId("banner-detail"),
    returnCard: byId("return-card"),
    returnText: byId("return-text"),
    returnLink: byId("return-link"),
    attemptError: byId("attempt-error"),
    pushCard: byId("push-card"),
    pushAccount: byId("push-account"),
    requestRow: byId("request-row"),
    pushTime: byId("push-time"),
    duoCard: byId("duo-card"),
    duoBrowserCard: byId("duo-browser-card"),
    duoBrowser: byId("duo-browser"),
    duoCode: byId("duo-code"),
    copyDuo: byId("copy-duo"),
    fallbackCard: byId("fallback-card"),
    fallbackOpen: byId("fallback-open"),
    fallbackSwitch: byId("fallback-switch"),
    recordingNote: byId("recording-note"),
    savedCard: byId("saved-card"),
    savedDuoMode: byId("savedDuoMode"),
    savedPush: byId("saved-push"),
    cancelAttempt: byId("cancel-attempt"),
    forgetCreds: byId("forget-creds"),
    savedMessage: byId("saved-message"),
    form: byId("login-form"),
    username: byId("username"),
    password: byId("password"),
    saveCredentials: byId("saveCredentials"),
    duoMode: byId("duoMode"),
    submit: byId("submit"),
    formMessage: byId("form-message"),
    alertsCard: byId("alerts-card"),
    alertsDetail: byId("alerts-detail"),
    alertsInstall: byId("alerts-install"),
    alertsActions: byId("alerts-actions"),
    alertsToggle: byId("alerts-toggle"),
    alertsMessage: byId("alerts-message"),
    reconnect: byId("reconnect"),
    browserLink: byId("browser-link"),
    actionMessage: byId("action-message"),
    playbookUpdated: byId("playbook-updated"),
    playbookSteps: byId("playbook-steps"),
    resetPlaybook: byId("reset-playbook")
  };

  var pollTimer = null;
  var statusRequest = 0;
  var busy = false;
  var currentDuoCode = null;
  var savedDuoModeTouched = false;
  var redirectedToNext = false;
  // What the sign-in service knows about this device, or null before it answers.
  var device = null;
  var deviceError = "";
  var currentPushSub = null;
  var pushStateKnown = false;
  var alertsBusy = false;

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
  var pendingTarget = null;
  function renderTarget() {
    var target = returnTarget || pendingTarget;
    var connected = lastStatus?.connected && !lastStatus.attempt?.active;
    visible(el.returnCard, target && (connected || returnTarget));
    if (!target) { return; }
    el.returnText.textContent = connected ? "" : "After sign-in, you'll return to " + target.host + ".";
    el.returnLink.href = target.toString();
    el.returnLink.textContent = "Open " + target.host;
    visible(el.returnLink, connected);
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
    if (node.textContent === text && node.className === "msg " + kind) { return; }
    if (!text) {
      node.textContent = "";
      node.className = "msg hidden";
      return;
    }
    node.textContent = text;
    node.className = "msg " + kind;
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
    on: "Alerts are on for this device.",
    "on-saved": "Alerts are on. Opening a blocked site starts a sign-in.",
    off: "Get an alert when a site needs you to sign in to the VPN.",
    install: "Add this page to your Home Screen to get alerts.",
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
      subscribed: Boolean(currentPushSub && device && device.alerts),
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
    if (!device || !pushStateKnown) {
      visible(el.alertsCard, false);
      return;
    }
    var state = currentAlertsState();
    el.alertsDetail.textContent = ALERTS_TEXT[state === "on" && device.saved ? "on-saved" : state];
    visible(el.alertsInstall, state === "install");
    visible(el.alertsActions, state === "on" || state === "off");
    el.alertsToggle.textContent = state === "on" ? "Turn off alerts" : "Turn on alerts";

    visible(el.alertsCard, true);
  }

  function syncPushState() {
    var lookup = pushSupported()
      ? navigator.serviceWorker.getRegistration("/").then(function (reg) {
          return reg && reg.pushManager ? reg.pushManager.getSubscription() : null;
        })
      : Promise.resolve(null);
    return lookup.catch(function () { return null; }).then(function (sub) {
      currentPushSub = sub;
      pushStateKnown = true;
      return refreshDevice();
    });
  }

  // Asks what this device has saved. The portal's own server never sees this request.
  function refreshDevice() {
    var earlierError = deviceError;
    return postJson("/reauth/device", { endpoint: currentPushSub ? currentPushSub.endpoint : null }).then(function (result) {
      if (!result.httpOk) { throw new Error(result.body.error); }
      device = result.body;
      deviceError = "";
      if (device.reset) {
        showMessage(el.formMessage, "This device was reset. Save your password and turn on alerts again.", "error");
      }
    }).catch(function (err) {
      device = null;
      deviceError = (err && err.message) || "Could not reach the sign-in service.";
    }).then(function () {
      if (deviceError) { showMessage(el.formMessage, deviceError, "error"); }
      else if (earlierError && el.formMessage.textContent === earlierError) { showMessage(el.formMessage, "", ""); }
      renderAlerts();
      if (lastStatus) { renderForms(); renderMore(); }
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
        pendingTarget = new URL("https://" + host + "/");
        renderTarget();
      })
      .catch(function () {});
  }

  function visible(node, show) {
    node.classList.toggle("hidden", !show);
  }

  function renderBanner(state) {
    el.banner.className = "banner " + state.kind + (state.code ? " with-code" : "");
    // Each poll comes through here. The same value again does not restart the motion.
    el.mark.dataset.motion = state.motion || "";
    // Polls with unchanged text should not repeat a screen reader announcement.
    // The word joiner keeps "sign-in" on one line.
    var title = state.title.replace(/-/g, "-\\u2060");
    if (el.bannerTitle.textContent !== title) { el.bannerTitle.textContent = title; }
    var detail = state.detail || "";
    if (el.bannerDetail.textContent !== detail) { el.bannerDetail.textContent = detail; }
    if (currentDuoCode !== (state.code || null)) {
      currentDuoCode = state.code || null;
      var code = currentDuoCode || "";
      el.duoCode.dataset.digits = String(code.length);
      el.duoCode.textContent = code.length === 6 ? code.slice(0, 3) + " " + code.slice(3) : code;
      el.duoCode.setAttribute("aria-label", code.split("").join(" "));
      el.copyDuo.textContent = "Copy code";
    }
    visible(el.pushCard, state.duo);
    visible(el.duoCard, state.code);
    visible(el.fallbackCard, state.manual);
  }

  var lastStatus = null;
  var renewing = false;
  var enteringPassword = false;

  function renderForms() {
    if (!lastStatus) { return; }
    var saved = device || {};
    var active = lastStatus.attempt?.active;
    var ready = lastStatus.signIn === "ready" && (device || deviceError);
    var signIn = ready && !active && (!lastStatus.connected || renewing);
    var useSaved = saved.saved && !enteringPassword;
    visible(el.savedCard, signIn && useSaved);
    visible(el.form, signIn && !useSaved);
    visible(el.cancel, renewing || saved.saved);
    el.cancel.textContent = renewing ? "Cancel" : "Use saved account";
    visible(el.cancelRenewal, renewing && useSaved);
    visible(el.renew, ready && lastStatus.connected && !active && !renewing);
    visible(el.forgetCreds, saved.saved && !active);
    el.banner.classList.toggle("saved", Boolean(signIn && useSaved));
    el.savedPush.textContent = saved.username ? "Sign in as " + saved.username : "Use saved password";
    if (!savedDuoModeTouched && saved.duoMode) { el.savedDuoMode.value = saved.duoMode; }
  }

  function showPassword(show) {
    el.password.type = show ? "text" : "password";
    el.showPassword.textContent = show ? "Hide" : "Show";
    el.showPassword.setAttribute("aria-label", el.showPassword.textContent + " password");
  }

  function resetForm() {
    renewing = false;
    enteringPassword = false;
    el.password.value = "";
    el.saveCredentials.checked = false;
    showPassword(false);
    showMessage(el.formMessage, "", "");
  }

  el.showPassword.addEventListener("click", function () { showPassword(el.password.type === "password"); });
  el.renew.addEventListener("click", function () {
    renewing = true;
    el.more.open = false;
    renderForms();
    (el.form.classList.contains("hidden") ? el.savedPush : el.username).focus();
  });
  el.different.addEventListener("click", function () {
    enteringPassword = true;
    renderForms();
    el.username.focus();
  });
  function cancelSignIn() {
    resetForm();
    renderForms();
    if (lastStatus.connected) { el.more.querySelector("summary").focus(); }
    else { el.savedPush.focus(); }
  }
  el.cancelRenewal.addEventListener("click", cancelSignIn);
  el.cancel.addEventListener("click", cancelSignIn);

  function renderStatus(status) {
    var attempt = status.attempt || {};
    var state = portalState(status);
    var hasBrowser = isSafeHttpUrl(status.browserUrl);
    if (state.manual && !hasBrowser) {
      state.detail = "Ask the gateway administrator for the remote browser link.";
    }
    var changed = lastStatus && (status.connected !== lastStatus.connected || status.signIn !== lastStatus.signIn ||
      Boolean(attempt.active) !== Boolean(lastStatus.attempt?.active));
    if ((attempt.active && !lastStatus?.attempt?.active) || (lastStatus && status.connected !== lastStatus.connected)) {
      resetForm();
      showMessage(el.actionMessage, "", "");
      showMessage(el.savedMessage, "", "");
    }
    lastStatus = status;
    renderBanner(state);
    renderForms();
    // A finished attempt can save or forget the password.
    if (changed && !attempt.active) { refreshDevice(); }
    showMessage(el.attemptError, !attempt.active && attempt.error
      ? (status.connected ? "Sign-in failed. " : "") + attempt.error : "", "error");

    if (status.connected && !attempt.active && returnTarget && !redirectedToNext) {
      redirectedToNext = true;
      setTimeout(function () { window.location.assign(returnTarget.toString()); }, 1200);
    }
    if (!status.connected && !attempt.active) { refreshPendingTarget(); }
    renderTarget();

    el.pushAccount.textContent = state.duo ? attempt.username || "Saved account" : "";
    visible(el.requestRow, attempt.pushSentAt);
    el.pushTime.textContent = state.duo && attempt.pushSentAt ? formatTimeMs(attempt.pushSentAt) : "";
    if (hasBrowser) {
      el.fallbackOpen.href = status.browserUrl;
      el.browserLink.href = status.browserUrl;
    }
    visible(el.fallbackOpen, hasBrowser);
    visible(el.recordingNote, attempt.recording);
    visible(el.browserLink, hasBrowser && !state.manual);
    if (hasBrowser) { el.duoBrowser.href = status.browserUrl; }
    var canSwitch = attempt.active && attempt.tier === 2 && hasBrowser && attempt.stage !== "connecting_tunnel";
    visible(el.duoBrowserCard, state.duo && canSwitch);
    visible(el.fallbackSwitch, canSwitch && !state.duo);
    visible(el.cancelAttempt, attempt.active && attempt.stage !== "connecting_tunnel");
    visible(el.reconnect, !attempt.active);
    renderMore();
  }

  function renderMore() {
    visible(el.more, lastStatus.attempt?.stage !== "connecting_tunnel" || !lastStatus.attempt.active);
    renderPlaybook(device?.playbook || {});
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
    visible(el.playbook, playbook.exists);
    el.playbookUpdated.textContent = formatIso(playbook.updatedAt);

    while (el.playbookSteps.firstChild) {
      el.playbookSteps.removeChild(el.playbookSteps.firstChild);
    }
    steps.forEach(function (step) {
      var item = document.createElement("li");
      appendField(item, "Page", step.urlMatch);
      appendField(item, "Action", step.action);
      appendField(item, "Element", step.selector);
      appendField(item, "Field", step.valueRef);
      el.playbookSteps.appendChild(item);
    });
  }

  function schedule(ms) {
    if (pollTimer !== null) { clearTimeout(pollTimer); }
    pollTimer = setTimeout(refresh, ms);
  }

  function refresh() {
    var request = ++statusRequest;
    if (pollTimer !== null) { clearTimeout(pollTimer); }
    pollTimer = null;
    return fetch("/api/status", { cache: "no-store", headers: { Accept: "application/json" } })
      .then(function (response) {
        if (!response.ok) { throw new Error("Status request failed: " + response.status); }
        return response.json();
      })
      .then(function (status) {
        if (request !== statusRequest) { return; }
        renderStatus(status);
        schedule(status.attempt && status.attempt.active ? POLL_ACTIVE_MS : POLL_IDLE_MS);
      })
      .catch(function () {
        if (request !== statusRequest) { return; }
        renderBanner({ kind: "bad", title: "VPN status unavailable", detail: "Trying again in 10 seconds." });
        visible(el.returnCard, false);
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
    el.cancel.disabled = value;
    el.cancelRenewal.disabled = value;
    el.forgetCreds.disabled = value;
    el.different.disabled = value;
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
    var publicKey = device.publicKey;
    alertsBusy = true;
    el.alertsToggle.disabled = true;
    showMessage(el.alertsMessage, "", "");
    if (currentPushSub && device.alerts) {
      postJson("/reauth/unsubscribe", {}).then(function (result) {
        if (!result.httpOk) { throw new Error(result.body.error); }
        return currentPushSub.unsubscribe();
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
      // The browser refuses a new key while it holds a subscription for an old one.
      return reg.pushManager.getSubscription().then(function (old) {
        return old ? old.unsubscribe() : null;
      }).then(function () {
        return reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(publicKey)
        });
      });
    }).then(function (sub) {
      return postJson("/reauth/subscribe", { subscription: sub.toJSON() }).then(function (result) {
        if (!(result.httpOk && result.body && result.body.ok)) {
          throw new Error((result.body && result.body.error) || "Subscription failed.");
        }
      }).catch(function (err) {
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
    postJson("/reauth/login", { useSaved: true, duoMode: mode })
      .then(function (result) {
        if (result.httpOk && result.body && result.body.ok) {
          el.more.open = false;
        } else {
          var error = (result.body && result.body.error) || ("Request failed with status " + result.status + ".");
          showMessage(el.savedMessage, error, "error");
          return refreshDevice();
        }
      })
      .catch(function () {
        showMessage(el.savedMessage, "Could not reach the gateway.", "error");
      })
      .then(function () {
        return refresh().finally(function () { setBusy(false); });
      });
  });

  el.forgetCreds.addEventListener("click", function () {
    if (!window.confirm("Remove the saved password and alerts from this device?")) { return; }
    showMessage(el.savedMessage, "", "");
    postJson("/reauth/forget", {})
      .then(function (result) {
        if (!result.httpOk) { throw new Error(result.body.error); }
        showMessage(el.savedMessage, "This device is forgotten.", "ok");
        return currentPushSub ? currentPushSub.unsubscribe().catch(function () {}) : null;
      })
      .catch(function (err) {
        showMessage(el.savedMessage, "Could not forget this device: " + err.message, "error");
      })
      .then(syncPushState);
  });

  el.form.addEventListener("submit", function (event) {
    event.preventDefault();
    if (busy) { return; }
    // Close the phone keyboard before the Duo prompt appears.
    if (document.activeElement) { document.activeElement.blur(); }

    var body = {
      username: el.username.value.trim(),
      password: el.password.value,
      save: el.saveCredentials.checked,
      duoMode: el.duoMode.value
    };

    showPassword(false);
    setBusy(true);
    showMessage(el.formMessage, "", "");
    postJson("/reauth/login", body)
      .then(function (result) {
        el.password.value = "";
        if (result.httpOk && result.body && result.body.ok) {
          el.more.open = false;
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
        return refresh().finally(function () { setBusy(false); });
      });
  });

  function runAction(path, failurePrefix, success) {
    showMessage(el.actionMessage, "", "");
    return postJson(path, {})
      .then(function (result) {
        if (result.httpOk && result.body && result.body.ok) {
          showMessage(el.actionMessage, success, "ok");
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
    runAction("/api/reconnect", "Reconnect failed", "Requested a VPN session check.");
  });

  el.fallbackSwitch.addEventListener("click", function () {
    runAction("/api/fallback", "Switch failed", "");
  });

  // The remote browser already shows the Duo page, and this keeps it open longer.
  el.duoBrowser.addEventListener("click", function () {
    runAction("/api/fallback", "Switch failed", "");
  });

  el.cancelAttempt.addEventListener("click", function () {
    runAction("/api/cancel", "Cancel failed", "");
  });

  el.resetPlaybook.addEventListener("click", function () {
    if (!window.confirm("Delete the recorded sign-in steps?")) { return; }
    runAction("/reauth/playbook/reset", "Could not delete recorded steps", "Recorded steps deleted.").then(refreshDevice);
  });

  // A tapped alert sends its token here when the background request failed.
  function startFromAlert(token) {
    if (typeof token !== "string" || !/^[\\w-]{20,64}$/.test(token)) { return; }
    postJson("/reauth/start", { token: token }).then(function (result) {
      if (!result.httpOk) { showMessage(el.actionMessage, result.body.error, "error"); }
    }).catch(function () {
      showMessage(el.actionMessage, "Could not reach the gateway.", "error");
    }).then(refresh);
  }

  function readAlertLink() {
    var match = /^#start=(.+)$/.exec(window.location.hash);
    if (!match) { return; }
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    startFromAlert(match[1]);
  }

  window.addEventListener("hashchange", readAlertLink);
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.addEventListener("message", function (event) { startFromAlert(event.data?.start); });
  }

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

  readAlertLink();
  syncPushState();
  refresh();
})();
`;
