import { execFile } from "node:child_process";
import { lookup as dnsLookup } from "node:dns/promises";
import * as http from "node:http";
import { promisify } from "node:util";
import {
  DEFAULT_HTTPS_PORTAL_PORT,
  HttpsCaptiveServer,
  type InterceptEvent,
} from "./sni-listener.ts";

const execFileAsync = promisify(execFile);

export const NAT_CHAIN = "DOGGY_DOOR_NAT";
export const FILTER_CHAIN = "DOGGY_DOOR_FILTER";
export const INPUT_CHAIN = "DOGGY_DOOR_INPUT";

const DEFAULT_HOST = "0.0.0.0";
const DEFAULT_PORT = 8081;
const DEFAULT_IFACE = "tailscale0";
const DEFAULT_TITLE = "Doggy-Door";
const MAX_URL_LENGTH = 1024;
const SAFE_HOST_PATTERN = /^[a-zA-Z0-9._-]+(?::\d{1,5})?$/;
const SAFE_IFACE_PATTERN = /^[a-zA-Z0-9._-]{1,15}$/;

export type ExecIptables = (args: string[]) => Promise<void>;
export type ResolveIpv4 = (host: string) => Promise<string[]>;

export interface CaptivePortalServerOptions {
  loginPageUrl: string;
  host?: string;
  port?: number;
  title?: string;
}

export interface CaptiveFirewallOptions {
  iface?: string;
  routes: string[];
  portalPort: number;
  httpsPortalPort?: number;
  vpnServerHost: string;
  enableInboundDrop?: boolean;
  exec?: ExecIptables;
  resolveIpv4?: ResolveIpv4;
  log?: (message: string) => void;
}

export interface CaptivePortalOptions {
  enabled: boolean;
  loginPageUrl: string;
  host?: string;
  port?: number;
  httpsPort?: number;
  title?: string;
  iface?: string;
  routes: string[];
  allowedDomain?: string;
  vpnServerHost: string;
  onHttpsIntercept?: (event: InterceptEvent) => void;
  enableInboundDrop?: boolean;
  exec?: ExecIptables;
  resolveIpv4?: ResolveIpv4;
  log?: (message: string) => void;
}

export function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

export function isValidIpv4Cidr(value: string): boolean {
  const [ip, prefix, extra] = value.split("/");
  if (ip === undefined || prefix === undefined || extra !== undefined) return false;
  if (!isValidIpv4(ip)) return false;
  if (!/^\d{1,2}$/.test(prefix)) return false;
  const bits = Number.parseInt(prefix, 10);
  return bits >= 0 && bits <= 32;
}

export function parseRouteList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0 && isValidIpv4Cidr(entry));
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeRequestUrl(raw: string | undefined): string {
  if (raw === undefined || raw.length === 0) return "/";
  const cleaned = raw.replace(/[\r\n\0-\x1f\x7f]/g, "").slice(0, MAX_URL_LENGTH);
  if (!cleaned.startsWith("/")) return "/";
  return cleaned;
}

export function buildCaptiveRedirectUrl(
  loginPageUrl: string,
  hostHeader: string | undefined,
  requestUrl: string | undefined,
): string {
  const base = new URL(loginPageUrl);
  const host = (hostHeader ?? "").trim();
  if (host.length > 0 && SAFE_HOST_PATTERN.test(host) && host !== base.host) {
    const path = sanitizeRequestUrl(requestUrl);
    base.searchParams.set("next", `http://${host}${path}`);
  }
  return base.toString();
}

export function createCaptivePortalServer(options: CaptivePortalServerOptions): http.Server {
  const title = options.title ?? DEFAULT_TITLE;
  const loginPageUrl = options.loginPageUrl.trim();

  return http.createServer((req, res) => {
    if (loginPageUrl.length === 0) {
      const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head><body><h1>VPN sign-in required</h1><p>The VPN tunnel is disconnected. Open the ${escapeHtml(title)} portal to sign in.</p></body></html>`;
      res.writeHead(503, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": Buffer.byteLength(html),
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "X-Content-Type-Options": "nosniff",
        Connection: "close",
      });
      res.end(html);
      return;
    }

    let location: string;
    try {
      location = buildCaptiveRedirectUrl(loginPageUrl, req.headers.host, req.url);
    } catch {
      location = loginPageUrl;
    }

    const safeLocation = escapeHtml(location);
    const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title><meta http-equiv="refresh" content="0;url=${safeLocation}"></head><body><p>VPN sign-in required. Continue to <a href="${safeLocation}">${safeLocation}</a>.</p></body></html>`;
    res.writeHead(302, {
      Location: location,
      "Content-Type": "text/html; charset=utf-8",
      "Content-Length": Buffer.byteLength(html),
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "X-Content-Type-Options": "nosniff",
      Connection: "close",
    });
    res.end(req.method === "HEAD" ? undefined : html);
  });
}

export async function startCaptivePortalServer(options: CaptivePortalServerOptions): Promise<{
  server: http.Server;
  host: string;
  port: number;
  close: () => Promise<void>;
}> {
  const host = options.host ?? DEFAULT_HOST;
  const requestedPort = options.port ?? DEFAULT_PORT;
  const server = createCaptivePortalServer(options);

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => reject(err);
    server.once("error", onError);
    server.listen(requestedPort, host, () => {
      server.off("error", onError);
      resolve();
    });
  });

  const address = server.address();
  if (address === null || typeof address === "string") {
    server.close();
    throw new Error("Captive portal server did not bind to a TCP port.");
  }

  const close = (): Promise<void> =>
    new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
      server.closeAllConnections();
    });

  return { server, host, port: address.port, close };
}

async function defaultExecIptables(args: string[]): Promise<void> {
  await execFileAsync("iptables", args, { timeout: 5_000 });
}

async function defaultResolveIpv4(host: string): Promise<string[]> {
  if (isValidIpv4(host)) return [host];
  const entries = await dnsLookup(host, { all: true, family: 4 });
  const unique = new Set<string>();
  for (const entry of entries) {
    if (isValidIpv4(entry.address)) unique.add(entry.address);
  }
  return [...unique];
}

export class IptablesCaptiveFirewall {
  readonly #iface: string;
  readonly #routes: string[];
  readonly #portalPort: number;
  readonly #httpsPortalPort: number;
  readonly #vpnServerHost: string;
  readonly #enableInboundDrop: boolean;
  readonly #exec: ExecIptables;
  readonly #resolveIpv4: ResolveIpv4;
  readonly #log: (message: string) => void;
  #active = false;

  constructor(options: CaptiveFirewallOptions) {
    const iface = (options.iface ?? DEFAULT_IFACE).trim();
    if (!SAFE_IFACE_PATTERN.test(iface)) {
      throw new Error("Invalid captive portal interface name.");
    }
    this.#iface = iface;
    this.#routes = options.routes.filter((cidr) => isValidIpv4Cidr(cidr));
    this.#portalPort = options.portalPort;
    this.#httpsPortalPort = options.httpsPortalPort ?? 0;
    this.#vpnServerHost = options.vpnServerHost.trim();
    this.#enableInboundDrop = options.enableInboundDrop ?? true;
    this.#exec = options.exec ?? defaultExecIptables;
    this.#resolveIpv4 = options.resolveIpv4 ?? defaultResolveIpv4;
    this.#log = options.log ?? ((msg) => console.log(msg));
  }

  get active(): boolean {
    return this.#active;
  }

  /** Drops unsolicited new inbound packets on eth0 and tun0 inside the container namespace. */
  async installInboundGuard(): Promise<void> {
    if (!this.#enableInboundDrop) return;
    try {
      await this.#ensureChain("filter", INPUT_CHAIN, "INPUT");
      await this.#exec(["-t", "filter", "-A", INPUT_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
      await this.#exec(["-t", "filter", "-A", INPUT_CHAIN, "-i", "eth0", "-j", "DROP"]);
      await this.#exec(["-t", "filter", "-A", INPUT_CHAIN, "-i", "tun0", "-j", "DROP"]);
    } catch (err: unknown) {
      const reason = err instanceof Error ? err.message : "unknown error";
      this.#log(`captive-portal: could not install inbound eth0/tun0 guard (${reason})`);
      await this.removeInboundGuard();
    }
  }

  async removeInboundGuard(): Promise<void> {
    await this.#tryExec(["-t", "filter", "-F", INPUT_CHAIN]);
    for (let i = 0; i < 8; i += 1) {
      if (!(await this.#tryExec(["-t", "filter", "-D", "INPUT", "-j", INPUT_CHAIN]))) break;
    }
    await this.#tryExec(["-t", "filter", "-X", INPUT_CHAIN]);
  }

  async enable(): Promise<boolean> {
    if (this.#routes.length === 0) return false;
    try {
      const vpnIps = await this.#resolveServerIps();
      await this.#ensureChain("nat", NAT_CHAIN, "PREROUTING");
      await this.#ensureChain("filter", FILTER_CHAIN, "FORWARD");

      for (const ip of vpnIps) {
        await this.#exec(["-t", "nat", "-A", NAT_CHAIN, "-d", `${ip}/32`, "-j", "RETURN"]);
        await this.#exec(["-t", "filter", "-A", FILTER_CHAIN, "-d", `${ip}/32`, "-j", "RETURN"]);
      }

      for (const cidr of this.#routes) {
        await this.#exec([
          "-t",
          "nat",
          "-A",
          NAT_CHAIN,
          "-i",
          this.#iface,
          "-d",
          cidr,
          "-p",
          "tcp",
          "--dport",
          "80",
          "-j",
          "REDIRECT",
          "--to-ports",
          String(this.#portalPort),
        ]);
        if (this.#httpsPortalPort > 0) {
          await this.#exec([
            "-t",
            "nat",
            "-A",
            NAT_CHAIN,
            "-i",
            this.#iface,
            "-d",
            cidr,
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT",
            "--to-ports",
            String(this.#httpsPortalPort),
          ]);
        }
        await this.#exec([
          "-t",
          "filter",
          "-A",
          FILTER_CHAIN,
          "-i",
          this.#iface,
          "-d",
          cidr,
          "-p",
          "tcp",
          "-j",
          "REJECT",
          "--reject-with",
          "tcp-reset",
        ]);
        await this.#exec([
          "-t",
          "filter",
          "-A",
          FILTER_CHAIN,
          "-i",
          this.#iface,
          "-d",
          cidr,
          "-p",
          "udp",
          "-j",
          "REJECT",
        ]);
      }

      this.#active = true;
      const httpsNote = this.#httpsPortalPort > 0 ? ` and HTTPS listener on ${this.#httpsPortalPort}` : "";
      this.#log(
        `captive-portal: enabled HTTP redirect on ${this.#portalPort}${httpsNote} for ${this.#routes.length} route(s)`,
      );
      return true;
    } catch (err: unknown) {
      const reason = err instanceof Error ? err.message : "unknown error";
      this.#log(`captive-portal: could not install iptables rules (${reason}); rolling back partial rules`);
      await this.disable();
      return false;
    }
  }

  async disable(): Promise<void> {
    const wasActive = this.#active;
    this.#active = false;
    await this.#tryExec(["-t", "nat", "-F", NAT_CHAIN]);
    for (let i = 0; i < 8; i += 1) {
      if (!(await this.#tryExec(["-t", "nat", "-D", "PREROUTING", "-j", NAT_CHAIN]))) break;
    }
    await this.#tryExec(["-t", "nat", "-X", NAT_CHAIN]);
    await this.#tryExec(["-t", "filter", "-F", FILTER_CHAIN]);
    for (let i = 0; i < 8; i += 1) {
      if (!(await this.#tryExec(["-t", "filter", "-D", "FORWARD", "-j", FILTER_CHAIN]))) break;
    }
    await this.#tryExec(["-t", "filter", "-X", FILTER_CHAIN]);
    if (wasActive) {
      this.#log("captive-portal: disabled iptables interception");
    }
  }

  async #ensureChain(table: "nat" | "filter", chain: string, hook: "PREROUTING" | "FORWARD" | "INPUT"): Promise<void> {
    await this.#tryExec(["-t", table, "-N", chain]);
    await this.#exec(["-t", table, "-F", chain]);
    const hasJump = await this.#tryExec(["-t", table, "-C", hook, "-j", chain]);
    if (!hasJump) {
      await this.#exec(["-t", table, "-I", hook, "1", "-j", chain]);
    }
  }

  async #tryExec(args: string[]): Promise<boolean> {
    try {
      await this.#exec(args);
      return true;
    } catch {
      return false;
    }
  }

  async #resolveServerIps(): Promise<string[]> {
    if (this.#vpnServerHost.length === 0) return [];
    try {
      return await this.#resolveIpv4(this.#vpnServerHost);
    } catch (err: unknown) {
      const reason = err instanceof Error ? err.message : "unknown error";
      this.#log(`captive-portal: could not resolve VPN server host (${reason})`);
      return [];
    }
  }
}

export class CaptivePortal {
  readonly #options: CaptivePortalOptions;
  #serverClose: (() => Promise<void>) | null = null;
  #httpsServer: HttpsCaptiveServer | null = null;
  #firewall: IptablesCaptiveFirewall | null = null;
  #boundPort: number | null = null;
  #boundHttpsPort: number | null = null;

  constructor(options: CaptivePortalOptions) {
    this.#options = options;
  }

  get active(): boolean {
    return this.#firewall?.active ?? false;
  }

  get port(): number | null {
    return this.#boundPort;
  }

  get httpsPort(): number | null {
    return this.#boundHttpsPort;
  }

  async start(): Promise<void> {
    if (!this.#options.enabled) return;
    const started = await startCaptivePortalServer({
      loginPageUrl: this.#options.loginPageUrl,
      host: this.#options.host,
      port: this.#options.port,
      title: this.#options.title,
    });
    this.#serverClose = started.close;
    this.#boundPort = started.port;

    const requestedHttpsPort =
      this.#options.httpsPort ?? (this.#options.port === 0 ? 0 : DEFAULT_HTTPS_PORTAL_PORT);
    const httpsServer = new HttpsCaptiveServer({
      host: this.#options.host,
      port: requestedHttpsPort,
      allowedDomain: this.#options.allowedDomain ?? "",
      allowedCidrs: this.#options.routes,
      onIntercept: this.#options.onHttpsIntercept,
    });
    this.#boundHttpsPort = await httpsServer.start();
    this.#httpsServer = httpsServer;

    this.#firewall = new IptablesCaptiveFirewall({
      iface: this.#options.iface,
      routes: this.#options.routes,
      portalPort: started.port,
      httpsPortalPort: this.#boundHttpsPort,
      vpnServerHost: this.#options.vpnServerHost,
      enableInboundDrop: this.#options.enableInboundDrop,
      exec: this.#options.exec,
      resolveIpv4: this.#options.resolveIpv4,
      log: this.#options.log,
    });
    await this.#firewall.installInboundGuard();
  }

  async setTunnelConnected(connected: boolean): Promise<boolean> {
    if (!this.#options.enabled || this.#firewall === null) return false;
    if (connected) {
      await this.#firewall.disable();
      return false;
    }
    return this.#firewall.enable();
  }

  async stop(): Promise<void> {
    if (this.#firewall !== null) {
      await this.#firewall.disable();
      await this.#firewall.removeInboundGuard();
      this.#firewall = null;
    }
    if (this.#httpsServer !== null) {
      const hs = this.#httpsServer;
      this.#httpsServer = null;
      this.#boundHttpsPort = null;
      await hs.stop();
    }
    if (this.#serverClose !== null) {
      const close = this.#serverClose;
      this.#serverClose = null;
      this.#boundPort = null;
      await close();
    }
  }
}
