// Checks the container and Serve files, because they keep the device keys away from the portal.

import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { identifyServe, routeServe, type ServeHandlers } from "./helpers/serve.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (name: string): Promise<string> => readFile(join(ROOT, name), "utf8");

/** The text of one service in docker-compose.yml, without comments. */
async function service(name: string): Promise<string> {
  const text = (await read("docker-compose.yml")).replace(/^\s*#.*\n/gm, "");
  const block = new RegExp(`^  ${name}:\\n((?:    .*\\n|\\n)+)`, "m").exec(text)?.[1];
  assert.ok(block, `no service ${name}`);
  return block;
}

/** Every file that Node loads for one entry point. Type imports load nothing. */
async function loadedFiles(entry: string, seen = new Set<string>()): Promise<Set<string>> {
  if (seen.has(entry)) return seen;
  seen.add(entry);
  for (const [, clause, path] of (await read(entry)).matchAll(/^(import|export) (?!type )[^;]*?from "(\.[^"]+)";/gm)) {
    assert.ok(clause);
    await loadedFiles(relative(ROOT, join(ROOT, dirname(entry), path!)), seen);
  }
  return seen;
}

describe("containers", () => {
  it("gives the device keys to the sign-in container only", async () => {
    const compose = await read("docker-compose.yml");
    assert.equal(compose.match(/signin-state:\//g)?.length, 1);
    const signin = await service("signin");
    assert.match(signin, /- signin-state:\/state\n/);
    for (const name of ["vpn", "tailscale", "browser"]) {
      const block = await service(name);
      assert.doesNotMatch(block, /signin-state|\/state|docker\.sock|pid:|privileged/, name);
    }
  });

  it("runs the sign-in process as its own user without capabilities", async () => {
    const signin = await service("signin");
    assert.match(signin, /user: "2100:2100"/);
    assert.match(signin, /cap_drop: \[ALL\]/);
    assert.match(signin, /no-new-privileges:true/);
    assert.match(signin, /read_only: true/);
    assert.doesNotMatch(signin, /cap_add|devices|group_add|privileged/);
    const vpn = await service("vpn");
    assert.doesNotMatch(vpn, /user:/);
    assert.match(vpn, /group_add: \["2100"\]/);
    assert.match(vpn, /- signin-socket:\/run\/doggy-door\n/);
  });

  it("creates the folders of the sign-in process with its owner", async () => {
    const dockerfile = await read("Dockerfile");
    assert.match(dockerfile, /install -d -o 2100 -g 2100 -m 0700 \/state/);
    assert.match(dockerfile, /install -d -o 2100 -g 2100 -m 0750 \/run\/doggy-door/);
  });

  it("never loads sign-in code or keys in the portal's process", async () => {
    const files = [...(await loadedFiles("src/watchdog.ts"))];
    assert.ok(files.includes("src/web.ts") && files.includes("src/signin-protocol.ts"));
    for (const name of ["signin.ts", "signin-devices.ts", "signin-service.ts", "signin-http.ts", "browser-auth.ts"]) {
      assert.ok(!files.includes(`src/${name}`), name);
    }
  });

  it("has no store for a shared password", async () => {
    const names = (await readdir(join(ROOT, "src"))).map((name) => `src/${name}`);
    for (const name of [...names, "docker-compose.yml", ".env.example", "Dockerfile"]) {
      assert.doesNotMatch(await read(name), /cred\.key|cred-key|credentials\.enc|CREDENTIAL_KEY_FILE|CREDENTIALS_PATH/, name);
    }
    assert.ok(!names.includes("src/credentials.ts"));
  });
});

describe("commands for the operator", () => {
  it("stops reload.sh at the first error", async () => {
    const lines = (await read("reload.sh")).split("\n").filter((line) => line !== "" && !line.startsWith("#"));
    assert.equal(lines[0], "set -e");
  });

  it("deletes the device file only while the sign-in process is stopped", async () => {
    const readme = await read("README.md");
    const block = /```bash\n([^`]*\/state\/devices\.json\n[^`]*)```/.exec(readme)?.[1];
    assert.deepEqual(block?.trim().split("\n"), [
      "sudo docker compose stop signin",
      "sudo docker compose run --rm --no-deps signin rm -f /state/devices.json",
      "sudo docker compose start signin",
    ]);
  });

  it("checks the sign-in sites before the first start of an upgrade, and accepts absent files", async () => {
    const upgrade = (await read("README.md")).split("\n## ").find((part) => part.startsWith("Upgrade from the shared password"));
    assert.ok(upgrade);
    const sites = upgrade.indexOf("Check `SIGN_IN_HOSTS`");
    assert.ok(sites > 0 && sites < upgrade.indexOf("docker compose up"));
    assert.match(upgrade, /`data\/saml_playbook\.json` does not exist if/);
    assert.match(upgrade, /sudo rm -f data\/credentials\.enc data\/push_subscriptions\.json data\/saml_playbook\.json/);
  });
});

describe("Tailscale Serve", async () => {
  const config = JSON.parse(await read("tailscale/serve.json")) as { Web: Record<string, { Handlers: ServeHandlers }> };
  const portal = config.Web["${TS_CERT_DOMAIN}:443"]!.Handlers;
  const browser = config.Web["${TS_CERT_DOMAIN}:8443"]!.Handlers;

  it("sends /reauth to the sign-in process and everything else to the portal", () => {
    const cases: Array<[string, string]> = [
      ["/reauth", "http://127.0.0.1:8082/reauth"],
      ["/reauth/", "http://127.0.0.1:8082/reauth/"],
      ["/reauth/start", "http://127.0.0.1:8082/reauth/start"],
      ["/reauth/playbook/reset?x=/y", "http://127.0.0.1:8082/reauth/playbook/reset?x=/y"],
      ["/", "http://127.0.0.1:8080/"],
      ["/api/status", "http://127.0.0.1:8080/api/status"],
      ["/reauthx", "http://127.0.0.1:8080/reauthx"],
      ["/x/reauth/start", "http://127.0.0.1:8080/x/reauth/start"],
    ];
    for (const [path, target] of cases) assert.equal(routeServe(portal, path)?.target, target, path);
    for (const path of ["//reauth/start", "/x/../reauth/start"]) assert.equal(routeServe(portal, path), null, path);
  });

  it("does not pass /reauth to the remote desktop, which would see the device cookie", () => {
    for (const path of ["/reauth", "/reauth/", "/reauth/start"]) {
      assert.equal(routeServe(browser, path)?.handler.Text, "Not found", path);
    }
    assert.equal(routeServe(browser, "/websockify")?.target, "http://127.0.0.1:3000/websockify");
  });

  it("replaces a login that the client sent, in every spelling", () => {
    const sent = { "Tailscale-User-Login": "a", tailscale_user_login: "b", "tailscale-User_login": "c", cookie: "d" };
    assert.deepEqual(identifyServe(sent, "casey@github"), { cookie: "d", "tailscale-user-login": "casey@github" });
    assert.deepEqual(identifyServe(sent, null), { cookie: "d" }, "a tagged device has no login");
    assert.equal(identifyServe({}, "ren\u00e9@example.com")["tailscale-user-login"], "=?utf-8?q?ren=C3=A9@example.com?=");
  });

  // README.md describes this case. The cookie holds an encrypted password and no key.
  it("sends an escaped parent folder to the other process", () => {
    assert.equal(routeServe(portal, "/reauth/..%2fx")?.target, "http://127.0.0.1:8080/reauth/..%2fx");
    assert.equal(routeServe(browser, "/reauth/..%2fx")?.target, "http://127.0.0.1:3000/reauth/..%2fx");
  });
});
