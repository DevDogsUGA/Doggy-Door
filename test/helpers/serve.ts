// Follows the path rules of Tailscale Serve v1.106.7, from ipn/ipnlocal/serve.go:
// getServeHandler picks the handler and proxyHandlerForBackend joins the target path.
// addTailscaleIdentityHeaders sets the login.

import type { IncomingHttpHeaders } from "node:http";
import { posix } from "node:path";

export interface ServeHandler {
  Proxy?: string;
  Text?: string;
}

export type ServeHandlers = Record<string, ServeHandler>;

/** The handler for a request and the URL that Serve sends it to, or null for Serve's own 404. */
export function routeServe(handlers: ServeHandlers, rawPath: string): { handler: ServeHandler; target: string } | null {
  const [path = "", query] = splitOnce(rawPath, "?");
  const found = findMount(handlers, decodeURIComponent(path));
  if (found === null) return null;
  const { mount, handler } = found;
  // http.StripPrefix answers 404 when only the cleaned path has the mount.
  const prefix = mount.replace(/\/$/, "");
  if (!path.startsWith(prefix)) return null;
  const rest = path.slice(prefix.length);
  const base = (handler.Proxy ?? "").replace(/\/$/, "");
  // The mount itself goes to the target without a slash at the end.
  const slash = rest === "" && prefix === "" ? "/" : "";
  return { handler, target: `${base}${rest}${slash}${query === undefined ? "" : `?${query}`}` };
}

const IDENTITY_HEADERS = [
  "tailscale-user-login",
  "tailscale-user-name",
  "tailscale-user-profile-pic",
  "tailscale-funnel-request",
  "tailscale-headers-info",
];

/** The headers that Serve sends on. The login is null for a tagged device. */
export function identifyServe(headers: IncomingHttpHeaders, login: string | null): IncomingHttpHeaders {
  const kept = Object.entries(headers).filter(
    ([name]) => !IDENTITY_HEADERS.includes(name.toLowerCase().replaceAll("_", "-")),
  );
  return { ...Object.fromEntries(kept), ...(login === null ? {} : { "tailscale-user-login": encodeHeader(login) }) };
}

/** Go's mime.QEncoding.Encode("utf-8", value) for a short value. */
function encodeHeader(value: string): string {
  if (/^[\x20-\x7e\t]*$/.test(value)) return value;
  const bytes = Array.from(Buffer.from(value, "utf8"), (byte) => {
    const char = String.fromCharCode(byte);
    if (char === " ") return "_";
    return /[!-~]/.test(char) && !"=?_".includes(char) ? char : `=${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  });
  return `=?utf-8?q?${bytes.join("")}?=`;
}

function findMount(handlers: ServeHandlers, path: string): { mount: string; handler: ServeHandler } | null {
  const exact = handlers[path];
  if (exact !== undefined) return { mount: path, handler: exact };
  let at = posix.normalize(path);
  if (at.length > 1) at = at.replace(/\/$/, "");
  for (;;) {
    for (const mount of [`${at}/`, at]) {
      const handler = handlers[mount];
      if (handler !== undefined) return { mount, handler };
    }
    if (at === "/") return null;
    at = posix.dirname(at);
  }
}

function splitOnce(value: string, separator: string): [string, string?] {
  const index = value.indexOf(separator);
  return index < 0 ? [value] : [value.slice(0, index), value.slice(index + 1)];
}
