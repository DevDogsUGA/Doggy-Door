import assert from "node:assert/strict";
import * as http from "node:http";
import { describe, it } from "node:test";
import {
  buildCaptiveRedirectUrl,
  CaptivePortal,
  FILTER_CHAIN,
  INPUT_CHAIN,
  IptablesCaptiveFirewall,
  isValidIpv4,
  isValidIpv4Cidr,
  NAT_CHAIN,
  parseRouteList,
  startCaptivePortalServer,
} from "../src/captive-portal.ts";

describe("captive portal helpers", () => {
  it("validates IPv4 addresses, CIDRs, and route lists", () => {
    assert.equal(isValidIpv4("128.192.0.44"), true);
    assert.equal(isValidIpv4("999.1.1.1"), false);
    assert.equal(isValidIpv4Cidr("128.192.0.0/16"), true);
    assert.equal(isValidIpv4Cidr("128.192.0.0/33"), false);
    assert.deepEqual(parseRouteList("128.192.0.0/16, bad/cidr 10.0.0.0/8"), [
      "128.192.0.0/16",
      "10.0.0.0/8",
    ]);
  });

  it("builds a redirect URL with sanitized next query parameter", () => {
    const location = buildCaptiveRedirectUrl(
      "https://uga-gw.example.ts.net/",
      "internal.example.edu",
      "/courses?term=fall",
    );
    assert.equal(
      location,
      "https://uga-gw.example.ts.net/?next=http%3A%2F%2Finternal.example.edu%2Fcourses%3Fterm%3Dfall",
    );

    // Rejects invalid Host headers to prevent header injection.
    const unsafe = buildCaptiveRedirectUrl(
      "https://uga-gw.example.ts.net/",
      "evil.test\r\nX-Injected: 1",
      "/path",
    );
    assert.equal(unsafe, "https://uga-gw.example.ts.net/");
  });
});

describe("captive portal HTTP server", () => {
  it("redirects plain HTTP requests to the login page with next parameter", async () => {
    const started = await startCaptivePortalServer({
      loginPageUrl: "https://uga-gw.example.ts.net/",
      host: "127.0.0.1",
      port: 0,
      title: "Doggy Door",
    });
    try {
      const response = await new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>(
        (resolve, reject) => {
          const req = http.request(
            {
              host: "127.0.0.1",
              port: started.port,
              path: "/portal-test",
              method: "GET",
              headers: { Host: "intranet.example.edu" },
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on("data", (chunk: Buffer) => chunks.push(chunk));
              res.on("end", () =>
                resolve({
                  status: res.statusCode ?? 0,
                  headers: res.headers,
                  body: Buffer.concat(chunks).toString("utf8"),
                }),
              );
            },
          );
          req.on("error", reject);
          req.end();
        },
      );
      assert.equal(response.status, 302);
      assert.equal(
        response.headers.location,
        "https://uga-gw.example.ts.net/?next=http%3A%2F%2Fintranet.example.edu%2Fportal-test",
      );
      assert.match(String(response.headers["cache-control"] ?? ""), /no-store/);
      assert.match(response.body, /VPN sign-in required/);
    } finally {
      await started.close();
    }
  });

  it("returns 503 with instructions when loginPageUrl is not configured", async () => {
    const started = await startCaptivePortalServer({
      loginPageUrl: "",
      host: "127.0.0.1",
      port: 0,
      title: "Doggy Door",
    });
    try {
      const response = await fetch(`http://127.0.0.1:${started.port}/`, { redirect: "manual" });
      assert.equal(response.status, 503);
      assert.match(await response.text(), /Doggy Door/);
    } finally {
      await started.close();
    }
  });
});

describe("IptablesCaptiveFirewall and CaptivePortal", () => {
  it("installs VPN server exemptions, port 80 redirect, and fast-fail rejects then cleans up", async () => {
    const calls: string[][] = [];
    const exec = async (args: string[]): Promise<void> => {
      calls.push(args);
      if (args.includes("-C")) {
        throw new Error("rule does not exist yet");
      }
    };
    const firewall = new IptablesCaptiveFirewall({
      iface: "tailscale0",
      routes: ["128.192.0.0/16"],
      portalPort: 8081,
      httpsPortalPort: 8444,
      vpnServerHost: "vpn.example.edu",
      exec,
      resolveIpv4: async () => ["128.192.0.44"],
      log: () => undefined,
    });

    await firewall.installInboundGuard();
    assert.ok(calls.some((cmd) => cmd.join(" ") === `-t filter -A ${INPUT_CHAIN} -i eth0 -j DROP`));
    assert.ok(calls.some((cmd) => cmd.join(" ") === `-t filter -A ${INPUT_CHAIN} -i tun0 -j DROP`));

    const enabled = await firewall.enable();
    assert.equal(enabled, true);
    assert.equal(firewall.active, true);

    assert.ok(
      calls.some(
        (cmd) =>
          cmd.join(" ") === `-t nat -A ${NAT_CHAIN} -d 128.192.0.44/32 -j RETURN`,
      ),
    );
    assert.ok(
      calls.some(
        (cmd) =>
          cmd.join(" ") ===
          `-t nat -A ${NAT_CHAIN} -i tailscale0 -d 128.192.0.0/16 -p tcp --dport 80 -j REDIRECT --to-ports 8081`,
      ),
    );
    assert.ok(
      calls.some(
        (cmd) =>
          cmd.join(" ") ===
          `-t nat -A ${NAT_CHAIN} -i tailscale0 -d 128.192.0.0/16 -p tcp --dport 443 -j REDIRECT --to-ports 8444`,
      ),
    );
    assert.ok(
      calls.some(
        (cmd) =>
          cmd.join(" ") ===
          `-t filter -A ${FILTER_CHAIN} -i tailscale0 -d 128.192.0.0/16 -p tcp -j REJECT --reject-with tcp-reset`,
      ),
    );

    calls.length = 0;
    await firewall.disable();
    assert.equal(firewall.active, false);
    assert.ok(calls.some((cmd) => cmd.join(" ") === `-t nat -F ${NAT_CHAIN}`));
    assert.ok(calls.some((cmd) => cmd.join(" ") === `-t filter -F ${FILTER_CHAIN}`));
  });

  it("toggles firewall state through CaptivePortal lifecycle", async () => {
    const logs: string[] = [];
    const portal = new CaptivePortal({
      enabled: true,
      loginPageUrl: "https://uga-gw.example.ts.net/",
      host: "127.0.0.1",
      port: 0,
      routes: ["128.192.0.0/16"],
      vpnServerHost: "128.192.0.44",
      exec: async (args) => {
        if (args.includes("-C")) throw new Error("missing");
      },
      log: (m) => logs.push(m),
    });

    await portal.start();
    assert.ok(portal.port !== null && portal.port > 0);
    assert.equal(await portal.setTunnelConnected(false), true);
    assert.equal(portal.active, true);
    assert.equal(await portal.setTunnelConnected(true), false);
    assert.equal(portal.active, false);
    await portal.stop();
    assert.equal(portal.port, null);
    assert.ok(logs.length >= 2);
  });

  it("rolls back partial iptables rules if enable fails midway", async () => {
    const calls: string[][] = [];
    let failedOnce = false;
    const firewall = new IptablesCaptiveFirewall({
      iface: "tailscale0",
      routes: ["128.192.0.0/16"],
      portalPort: 8081,
      vpnServerHost: "128.192.0.44",
      exec: async (args) => {
        calls.push(args);
        if (args.includes("-C") || args.includes("-D")) throw new Error("not present");
        if (!failedOnce && args.includes("udp")) {
          failedOnce = true;
          throw new Error("udp reject unsupported");
        }
      },
      log: () => undefined,
    });

    const enabled = await firewall.enable();
    assert.equal(enabled, false);
    assert.equal(firewall.active, false);
    assert.ok(calls.some((cmd) => cmd.join(" ") === `-t nat -F ${NAT_CHAIN}`));
    assert.ok(calls.some((cmd) => cmd.join(" ") === `-t filter -F ${FILTER_CHAIN}`));
  });
});
