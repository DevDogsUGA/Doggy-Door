import * as net from "node:net";
import { isValidIpv4, isValidIpv4Cidr } from "./captive-portal.ts";
import { normalizePeerIp } from "./web-push.ts";

export const DEFAULT_HTTPS_PORTAL_PORT = 8444;

const MAX_CLIENT_HELLO_BYTES = 4096;
const CLIENT_HELLO_TIMEOUT_MS = 1_500;
const SAFE_HOSTNAME_PATTERN = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export interface SniParseResult {
  done: boolean;
  sni: string | null;
}

export interface InterceptEvent {
  peerIp: string;
  /** The requested hostname, or null when it is missing or outside the VPN scope. */
  host: string | null;
}

export interface HttpsCaptiveServerOptions {
  host?: string;
  port?: number;
  allowedDomain: string;
  allowedCidrs: string[];
  onIntercept?: (event: InterceptEvent) => void;
}

function ipv4ToUint32(ip: string): number {
  const parts = ip.split(".").map((p) => Number.parseInt(p, 10));
  return (((parts[0]! << 24) >>> 0) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

export function isIpv4InCidr(ip: string, cidr: string): boolean {
  if (!isValidIpv4(ip) || !isValidIpv4Cidr(cidr)) return false;
  const [netIp, prefixStr] = cidr.split("/");
  const prefix = Number.parseInt(prefixStr!, 10);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((ipv4ToUint32(ip) & mask) >>> 0) === ((ipv4ToUint32(netIp!) & mask) >>> 0);
}

/** Checks whether a hostname or IPv4 address falls inside the configured VPN domain or CIDRs. */
export function isHostInScope(
  rawHost: string,
  allowedDomain: string,
  allowedCidrs: readonly string[],
): boolean {
  const host = rawHost.trim().toLowerCase().replace(/\.$/, "");
  if (host.length === 0) return false;
  if (isValidIpv4(host)) {
    return allowedCidrs.some((cidr) => isIpv4InCidr(host, cidr));
  }
  const domain = allowedDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (domain.length > 0 && SAFE_HOSTNAME_PATTERN.test(host)) {
    return host === domain || host.endsWith(`.${domain}`);
  }
  return false;
}

/** Validates an http/https return URL against the VPN domain and CIDR allowlist (ENG-228). */
export function isAllowedReturnUrl(
  rawUrl: string,
  allowedDomain: string,
  allowedCidrs: readonly string[],
  portalOrigin?: string,
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (portalOrigin !== undefined && portalOrigin !== "" && parsed.origin === portalOrigin) return false;
  return isHostInScope(parsed.hostname, allowedDomain, allowedCidrs);
}

/** Extracts the plaintext SNI hostname from a TLS ClientHello record without starting TLS. */
export function parseClientHelloSni(buf: Buffer): SniParseResult {
  if (buf.length < 5) return { done: false, sni: null };
  // Record type 22 = Handshake, legacy major version 3 (TLS 1.0..1.3).
  if (buf[0] !== 0x16 || buf[1] !== 0x03) return { done: true, sni: null };

  const recordLength = buf.readUInt16BE(3);
  if (recordLength > MAX_CLIENT_HELLO_BYTES) return { done: true, sni: null };
  if (buf.length < 5 + recordLength) return { done: false, sni: null };

  let pos = 5;
  const recordEnd = 5 + recordLength;
  if (pos + 4 > recordEnd || buf[pos] !== 0x01) return { done: true, sni: null };
  const hsLength = (buf[pos + 1]! << 16) | (buf[pos + 2]! << 8) | buf[pos + 3]!;
  pos += 4;
  const hsEnd = Math.min(recordEnd, pos + hsLength);

  // Skip legacy_version (2) + random (32).
  pos += 34;
  if (pos + 1 > hsEnd) return { done: true, sni: null };

  // Skip session_id.
  const sessionIdLen = buf[pos]!;
  pos += 1 + sessionIdLen;
  if (pos + 2 > hsEnd) return { done: true, sni: null };

  // Skip cipher_suites.
  const cipherSuitesLen = buf.readUInt16BE(pos);
  pos += 2 + cipherSuitesLen;
  if (pos + 1 > hsEnd) return { done: true, sni: null };

  // Skip compression_methods.
  const compressionLen = buf[pos]!;
  pos += 1 + compressionLen;
  if (pos + 2 > hsEnd) return { done: true, sni: null };

  const extensionsLen = buf.readUInt16BE(pos);
  pos += 2;
  const extEnd = Math.min(hsEnd, pos + extensionsLen);

  while (pos + 4 <= extEnd) {
    const extType = buf.readUInt16BE(pos);
    const extLen = buf.readUInt16BE(pos + 2);
    pos += 4;
    if (pos + extLen > extEnd) break;

    if (extType === 0x0000 && extLen >= 2) {
      let listPos = pos + 2;
      const listEnd = Math.min(pos + extLen, listPos + buf.readUInt16BE(pos));
      while (listPos + 3 <= listEnd) {
        const nameType = buf[listPos]!;
        const nameLen = buf.readUInt16BE(listPos + 1);
        listPos += 3;
        if (listPos + nameLen > listEnd) break;
        if (nameType === 0x00 && nameLen > 0 && nameLen <= 253) {
          const candidate = buf.subarray(listPos, listPos + nameLen).toString("ascii").toLowerCase();
          if (SAFE_HOSTNAME_PATTERN.test(candidate)) {
            return { done: true, sni: candidate };
          }
          return { done: true, sni: null };
        }
        listPos += nameLen;
      }
      return { done: true, sni: null };
    }
    pos += extLen;
  }

  return { done: true, sni: null };
}

function resetSocket(socket: net.Socket): void {
  try {
    socket.resetAndDestroy();
  } catch {
    socket.destroy();
  }
}

export class HttpsCaptiveServer {
  readonly #options: HttpsCaptiveServerOptions;
  #server: net.Server | null = null;
  #boundPort: number | null = null;

  constructor(options: HttpsCaptiveServerOptions) {
    this.#options = options;
  }

  get port(): number | null {
    return this.#boundPort;
  }

  async start(): Promise<number> {
    const host = this.#options.host ?? "0.0.0.0";
    const requestedPort = this.#options.port ?? DEFAULT_HTTPS_PORTAL_PORT;
    const server = net.createServer((socket) => {
      void this.#handleSocket(socket);
    });
    this.#server = server;

    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error): void => reject(err);
      server.once("error", onError);
      server.listen(requestedPort, host, () => {
        server.off("error", onError);
        resolve();
      });
    });

    const addr = server.address();
    if (addr === null || typeof addr === "string") {
      server.close();
      throw new Error("HTTPS captive server did not bind to a TCP port.");
    }
    this.#boundPort = addr.port;
    return addr.port;
  }

  async stop(): Promise<void> {
    const server = this.#server;
    this.#server = null;
    this.#boundPort = null;
    if (server === null) return;
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }

  async #handleSocket(socket: net.Socket): Promise<void> {
    const peerIp = normalizePeerIp(socket.remoteAddress);
    socket.on("error", () => undefined);

    const peek = await this.#readClientHello(socket);
    if (peek === null) {
      resetSocket(socket);
      return;
    }

    // The client picks the SNI, so only an in-scope hostname may reach an alert or the portal.
    const { allowedDomain, allowedCidrs } = this.#options;
    const host = peek.sni !== null && isHostInScope(peek.sni, allowedDomain, allowedCidrs) ? peek.sni : null;
    this.#options.onIntercept?.({ peerIp, host });

    // Reset before any TLS handshake, so the browser never shows a certificate warning.
    resetSocket(socket);
  }

  #readClientHello(socket: net.Socket): Promise<{ sni: string | null } | null> {
    return new Promise((resolve) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;

      const finish = (result: { sni: string | null } | null): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.off("data", onData);
        socket.off("end", onClose);
        socket.off("close", onClose);
        socket.off("error", onClose);
        resolve(result);
      };

      const onClose = (): void => finish(null);
      const onData = (chunk: Buffer): void => {
        chunks.push(chunk);
        total += chunk.length;
        const combined = Buffer.concat(chunks);
        const parsed = parseClientHelloSni(combined);
        if (parsed.done || total >= MAX_CLIENT_HELLO_BYTES) {
          finish({ sni: parsed.sni });
        }
      };

      const timer = setTimeout(() => finish(null), CLIENT_HELLO_TIMEOUT_MS);
      socket.on("data", onData);
      socket.once("end", onClose);
      socket.once("close", onClose);
      socket.once("error", onClose);
    });
  }
}
