// The sign-in process. It runs in its own container under its own user, and it is
// the only process that handles passwords, device keys and the push key.

import type * as http from "node:http";
import type { AddressInfo } from "node:net";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_SERVER, loginPassword, SamlLogin } from "./anyconnect.ts";
import { runSamlAuth } from "./browser-auth.ts";
import { parseRouteList } from "./captive-portal.ts";
import { intEnv, textEnv } from "./env.ts";
import { DeviceStore } from "./signin-devices.ts";
import { createSignInHttpServer, portalOriginOf } from "./signin-http.ts";
import { parseSignInHosts } from "./signin-hosts.ts";
import { SignInLimits } from "./signin-limits.ts";
import { DEFAULT_SIGNIN_SOCKET, startPortalSocket } from "./signin-protocol.ts";
import { SignInService, type SignInConfig, type SignInDeps } from "./signin-service.ts";
import { ensureVapidKeys, sendWebPush } from "./web-push.ts";

export interface SignInProcessConfig extends SignInConfig {
  host: string;
  port: number;
  socketPath: string;
  stateDir: string;
}

export function loadSignInConfig(env: NodeJS.ProcessEnv = process.env): SignInProcessConfig {
  const stateDir = textEnv(env, "SIGNIN_STATE_DIR", "/state");
  return {
    portalOrigin: portalOriginOf(textEnv(env, "LOGIN_PAGE_URL", "")),
    vpnServer: textEnv(env, "VPN_SERVER", DEFAULT_SERVER),
    vpnGroup: textEnv(env, "VPN_GROUP", "01 Default"),
    vpnUserDomain: textEnv(env, "VPN_USER_DOMAIN", "uga.edu"),
    allowedCidrs: parseRouteList(textEnv(env, "VPN_ROUTES", "128.192.0.0/16")),
    cdpUrl: textEnv(env, "CDP_URL", "http://127.0.0.1:9222"),
    signInHosts: parseSignInHosts(textEnv(env, "SIGN_IN_HOSTS", "")),
    playbookDir: join(stateDir, "playbooks"),
    host: textEnv(env, "SIGNIN_HOST", "127.0.0.1"),
    port: intEnv(env, "SIGNIN_PORT", 8082),
    socketPath: textEnv(env, "SIGNIN_SOCKET", DEFAULT_SIGNIN_SOCKET),
    stateDir,
  };
}

function logLine(message: string): void {
  console.log(`${new Date().toISOString()} ${message}`);
}

function listen(server: http.Server, port: number, host: string): Promise<number> {
  return new Promise((resolvePort, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolvePort((server.address() as AddressInfo).port);
    });
  });
}

export interface SignInProcess {
  port: number;
  service: SignInService;
  close: () => Promise<void>;
}

export async function startSignIn(
  config: SignInProcessConfig,
  overrides: Partial<SignInDeps> & { fetchImpl?: typeof fetch } = {},
): Promise<SignInProcess> {
  const { fetchImpl, ...depOverrides } = overrides;
  const log = overrides.log ?? logLine;
  const now = overrides.now ?? Date.now;
  const elapsed = overrides.elapsed ?? (() => performance.now());
  const vapid = await ensureVapidKeys(join(config.stateDir, "vapid.json"));
  const devices = new DeviceStore(join(config.stateDir, "devices.json"), now);
  await devices.load();
  const limits = new SignInLimits(join(config.stateDir, "limits.json"), now, elapsed);
  await limits.load();

  const service = new SignInService(config, devices, limits, {
    loginPassword,
    startSamlSession: (options) => SamlLogin.start(options),
    runSamlAuth,
    sendPush: (subscription, payload) => sendWebPush(vapid, subscription, payload, fetchImpl, now()),
    now,
    elapsed,
    log,
    ...depOverrides,
  });
  const web = createSignInHttpServer({
    service,
    devices,
    portalOrigin: config.portalOrigin,
    publicKey: vapid.publicKey,
    playbookDir: config.playbookDir,
    log,
  });
  const port = await listen(web, config.port, config.host);
  const socket = await startPortalSocket({ path: config.socketPath, handler: (message) => service.handle(message), log });
  if (config.portalOrigin === null) log("signin: LOGIN_PAGE_URL is missing or not https, so nobody can sign in.");
  log(`signin: listening on ${config.host}:${port}`);

  return {
    port,
    service,
    close: async () => {
      const stopped = service.stop();
      const closed = new Promise<void>((done) => web.close(() => done()));
      web.closeAllConnections();
      await Promise.all([stopped, closed, socket.close()]);
    },
  };
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // New files must stay private even if a later change forgets to set a mode.
  process.umask(0o077);
  const running = await startSignIn(loadSignInConfig());
  const shutdown = (): void => {
    void running.close().finally(() => process.exit(0));
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}
