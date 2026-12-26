import type { SamlLoginSession } from "./types.ts";

export const DEFAULT_SERVER = "https://remote.uga.edu/";
export const ANYCONNECT_VERSION = "5.1.10.233";
export const USER_AGENT = `AnyConnect Windows ${ANYCONNECT_VERSION}`;
export const ANYCONNECT_HEADERS: Readonly<Record<string, string>> = {
  "User-Agent": USER_AGENT,
  "X-Transcend-Version": "1",
  "X-Aggregate-Auth": "1",
  "X-Support-HTTP-Auth": "true",
  "Content-Type": "application/x-www-form-urlencoded",
  Accept: "*/*",
};

const DEFAULT_GROUP = "01 Default";
const DEFAULT_TUNNEL_GROUP = "DefaultWEBVPNGroup";
const DEFAULT_TOKEN_COOKIE = "acSamlv2Token";
const DEFAULT_ERROR_COOKIE = "acSamlv2Error";
const DEFAULT_TIMEOUT_MS = 30_000;
const PASSWORD_TIMEOUT_MS = 75_000;
const LOGOUT_TIMEOUT_MS = 10_000;
const XML_DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>';

export class LoginError extends Error {
  name = "LoginError";
}

const XML_ESCAPES = new Map<string, string>([
  ["&", "&amp;"],
  ["<", "&lt;"],
  [">", "&gt;"],
  ['"', "&quot;"],
  ["'", "&apos;"],
]);

const NAMED_ENTITIES = new Map<string, string>([
  ["amp", "&"],
  ["lt", "<"],
  ["gt", ">"],
  ["quot", '"'],
  ["apos", "'"],
]);

export function escapeXml(str: string): string {
  return str.replace(/[&<>"']/g, (ch) => XML_ESCAPES.get(ch) ?? ch);
}

// Decodes named and numeric character references in one pass, so "&amp;#x26;"
// becomes "&#x26;" and not "&".
export function decodeXmlEntities(text: string): string {
  return text.replace(/&(#[xX][0-9a-fA-F]+|#[0-9]+|[A-Za-z]+);/g, (whole: string, body: string) => {
    if (body.startsWith("#")) {
      const isHex = body[1] === "x" || body[1] === "X";
      const code = Number.parseInt(body.slice(isHex ? 2 : 1), isHex ? 16 : 10);
      return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return NAMED_ENTITIES.get(body) ?? whole;
  });
}

export function normalizeServerUrl(server: string): string {
  const trimmed = server.trim();
  return trimmed.endsWith("/") ? trimmed : `${trimmed}/`;
}

// Group access sent in init: the server URL without trailing slashes.
function groupAccessOf(server: string): string {
  return server.replace(/\/+$/, "");
}

// Text of the first <name> element, decoded and trimmed. "" for a self-closing
// element, undefined when the element is absent.
function elementText(xml: string, name: string): string | undefined {
  const pattern = new RegExp(`<${name}(?:\\s[^>]*?)?(?:/>|>([\\s\\S]*?)</${name}\\s*>)`);
  const match = pattern.exec(xml);
  if (!match) return undefined;
  return decodeXmlEntities(match[1] ?? "").trim();
}

// The raw <opaque ...>...</opaque> block, sent back unchanged in auth-reply.
function opaqueBlock(xml: string): string | undefined {
  return /<opaque(?:\s[^>]*?)?(?:\/>|>[\s\S]*?<\/opaque\s*>)/.exec(xml)?.[0];
}

// The type attribute of the root <config-auth> element.
function replyType(xml: string): string | undefined {
  return /<config-auth\b[^>]*?\stype\s*=\s*(["'])(.*?)\1/.exec(xml)?.[2];
}

function configAuthXml(type: "init" | "auth-reply", inner: string): string {
  return [
    XML_DECLARATION,
    `<config-auth client="vpn" type="${type}" aggregate-auth-version="2">`,
    `<version who="vpn">${ANYCONNECT_VERSION}</version>`,
    "<device-id>win</device-id>",
    inner,
    "</config-auth>",
  ].join("\n");
}

interface ServerReply {
  status: number;
  xml: string;
  setCookies: string[];
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "unknown error";
}

async function postXml(
  fetchImpl: typeof fetch,
  url: string,
  body: string,
  cookie: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<ServerReply> {
  const timeout = AbortSignal.timeout(timeoutMs);
  const headers: Record<string, string> = cookie === "" ? { ...ANYCONNECT_HEADERS } : { ...ANYCONNECT_HEADERS, Cookie: cookie };
  try {
    const response = await fetchImpl(url, {
      method: "POST",
      headers,
      body,
      signal: signal === undefined ? timeout : AbortSignal.any([signal, timeout]),
    });
    return {
      status: response.status,
      xml: await response.text(),
      setCookies: response.headers.getSetCookie(),
    };
  } catch (error: unknown) {
    throw new LoginError(`Could not reach the VPN server: ${errorMessage(error)}`);
  }
}

// Builds a Cookie header value from Set-Cookie lines. Later cookies with the
// same name replace earlier ones, and a cookie with an empty value is removed.
function cookieHeader(setCookies: readonly string[]): string {
  const jar = new Map<string, string>();
  for (const line of setCookies) {
    const pair = (line.split(";")[0] ?? "").trim();
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq);
    if (pair.length === eq + 1) {
      jar.delete(name);
    } else {
      jar.set(name, pair);
    }
  }
  return [...jar.values()].join("; ");
}

function failureDetail(reply: ServerReply): string {
  return (
    elementText(reply.xml, "error") ||
    elementText(reply.xml, "message") ||
    replyType(reply.xml) ||
    `HTTP ${reply.status}`
  );
}

// Returns the session token from a complete reply, or throws LoginError.
function sessionTokenOf(reply: ServerReply): string {
  const sessionToken = elementText(reply.xml, "session-token") ?? "";
  if (replyType(reply.xml) !== "complete" || sessionToken === "") {
    throw new LoginError(`VPN server did not accept the sign-in (${failureDetail(reply)})`);
  }
  return sessionToken;
}

export interface SamlLoginOptions {
  group?: string;
  server?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

interface SamlLoginFields {
  server: string;
  loginUrl: string;
  finalUrl: string;
  tokenCookie: string;
  errorCookie: string;
  group: string;
  startedAt: number;
  opaque: string;
  cookies: string;
  fetchImpl: typeof fetch;
  timeoutMs: number;
}

export class SamlLogin implements SamlLoginSession {
  readonly server: string;
  readonly loginUrl: string;
  readonly finalUrl: string;
  readonly tokenCookie: string;
  readonly errorCookie: string;
  readonly group: string;
  readonly startedAt: number;
  readonly #opaque: string;
  readonly #cookies: string;
  readonly #fetchImpl: typeof fetch;
  readonly #timeoutMs: number;

  private constructor(fields: SamlLoginFields) {
    this.server = fields.server;
    this.loginUrl = fields.loginUrl;
    this.finalUrl = fields.finalUrl;
    this.tokenCookie = fields.tokenCookie;
    this.errorCookie = fields.errorCookie;
    this.group = fields.group;
    this.startedAt = fields.startedAt;
    this.#opaque = fields.opaque;
    this.#cookies = fields.cookies;
    this.#fetchImpl = fields.fetchImpl;
    this.#timeoutMs = fields.timeoutMs;
  }

  // Starts a SAML (sso-v2) login. Open loginUrl in a browser, then pass the
  // acSamlv2Token cookie value to finish().
  static async start(options: SamlLoginOptions = {}): Promise<SamlLogin> {
    const server = normalizeServerUrl(options.server ?? DEFAULT_SERVER);
    const group = options.group ?? DEFAULT_GROUP;
    const fetchImpl = options.fetchImpl ?? globalThis.fetch;
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const startedAt = Date.now();

    const reply = await postXml(
      fetchImpl,
      server,
      configAuthXml(
        "init",
        [
          `<group-select>${escapeXml(group)}</group-select>`,
          `<group-access>${escapeXml(groupAccessOf(server))}</group-access>`,
          "<capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>",
        ].join("\n"),
      ),
      "",
      timeoutMs,
    );

    const loginUrl = elementText(reply.xml, "sso-v2-login");
    const opaque = opaqueBlock(reply.xml);
    if (!loginUrl || !opaque) {
      throw new LoginError(`Unexpected reply from VPN server (${failureDetail(reply)})`);
    }

    return new SamlLogin({
      server,
      loginUrl,
      finalUrl: elementText(reply.xml, "sso-v2-login-final") || server,
      tokenCookie: elementText(reply.xml, "sso-v2-token-cookie-name") || DEFAULT_TOKEN_COOKIE,
      errorCookie: elementText(reply.xml, "sso-v2-error-cookie-name") || DEFAULT_ERROR_COOKIE,
      group: elementText(reply.xml, "group-alias") || group,
      startedAt,
      opaque,
      cookies: cookieHeader(reply.setCookies),
      fetchImpl,
      timeoutMs,
    });
  }

  // Sends the SAML token from the browser and returns the VPN session cookie.
  async finish(token: string): Promise<string> {
    const reply = await postXml(
      this.#fetchImpl,
      this.server,
      configAuthXml(
        "auth-reply",
        [
          "<session-token/>",
          "<session-id/>",
          this.#opaque,
          `<auth><sso-token>${escapeXml(token)}</sso-token></auth>`,
        ].join("\n"),
      ),
      this.#cookies,
      this.#timeoutMs,
    );
    return sessionTokenOf(reply);
  }
}

export interface PasswordLoginOptions {
  username: string;
  password: string;
  server?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

export interface PasswordLoginResult {
  sessionToken: string;
  tunnelGroup: string;
}

// Non-SAML login. Sends no group and no capabilities, so the ASA picks its
// default group (DefaultWEBVPNGroup).
export async function loginPassword(options: PasswordLoginOptions): Promise<PasswordLoginResult> {
  const server = normalizeServerUrl(options.server ?? DEFAULT_SERVER);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? PASSWORD_TIMEOUT_MS;
  const at = options.username.indexOf("@");
  const username = at === -1 ? options.username : options.username.slice(0, at);

  const init = await postXml(
    fetchImpl,
    server,
    configAuthXml("init", `<group-access>${escapeXml(groupAccessOf(server))}</group-access>`),
    "",
    timeoutMs,
    options.signal,
  );
  const opaque = opaqueBlock(init.xml);
  if (!opaque) {
    throw new LoginError(`Unexpected reply from VPN server (${failureDetail(init)})`);
  }

  const reply = await postXml(
    fetchImpl,
    server,
    configAuthXml(
      "auth-reply",
      [
        "<session-token/>",
        "<session-id/>",
        opaque,
        `<auth><username>${escapeXml(username)}</username><password>${escapeXml(options.password)}</password></auth>`,
      ].join("\n"),
    ),
    cookieHeader(init.setCookies),
    timeoutMs,
    options.signal,
  );
  const sessionToken = sessionTokenOf(reply);
  const tunnelGroup =
    elementText(reply.xml, "tunnel-group") ||
    elementText(init.xml, "tunnel-group") ||
    DEFAULT_TUNNEL_GROUP;
  return { sessionToken, tunnelGroup };
}

export interface LogoutOptions {
  server?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

// Ends the WebVPN session on the server. Network errors are ignored, because
// the server expires the session on its own.
export async function logout(sessionToken: string, options: LogoutOptions = {}): Promise<void> {
  const server = normalizeServerUrl(options.server ?? DEFAULT_SERVER);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  try {
    const response = await fetchImpl(`${server}+webvpn+/logout.html`, {
      method: "GET",
      headers: { "User-Agent": USER_AGENT, Cookie: `webvpn=${sessionToken}` },
      signal: AbortSignal.timeout(options.timeoutMs ?? LOGOUT_TIMEOUT_MS),
    });
    await response.body?.cancel();
  } catch {
    // Ignored on purpose: a failed logout request does not block the caller.
  }
}
