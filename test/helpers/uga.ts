// A local stand-in for the VPN server, the UGA sign-in page and the Duo page.

import * as http from "node:http";
import type { AddressInfo } from "node:net";

const HTML = { "Content-Type": "text/html; charset=utf-8" };

export class FakeUga {
  /** The password that this UGA accepts. */
  password: string;
  code = "0482";
  /** A Duo request that nobody answers stays open. */
  approves = false;
  readonly passwords: string[] = [];
  url = "";
  readonly #server = http.createServer((req, res) => {
    void this.#answer(req, res);
  });

  constructor(password: string) {
    this.password = password;
  }

  async start(): Promise<void> {
    await new Promise<void>((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
    this.url = `http://127.0.0.1:${(this.#server.address() as AddressInfo).port}/`;
  }

  async stop(): Promise<void> {
    this.#server.closeAllConnections();
    await new Promise((resolve) => this.#server.close(resolve));
  }

  async #answer(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const chunk of req as AsyncIterable<Buffer>) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString("utf8");
    const { pathname, searchParams } = new URL(req.url ?? "/", this.url);

    if (req.method === "POST" && pathname === "/") {
      const token = /<sso-token>(.*?)<\/sso-token>/.exec(body)?.[1];
      const reply =
        token === undefined
          ? `<config-auth type="auth-request"><opaque>x</opaque><auth><sso-v2-login>${this.url}login</sso-v2-login>` +
            `<sso-v2-login-final>${this.url}done</sso-v2-login-final></auth></config-auth>`
          : `<config-auth type="complete"><session-token>SESSION@${token}</session-token></config-auth>`;
      res.writeHead(200, { "Content-Type": "text/xml" }).end(reply);
    } else if (req.method === "POST" && pathname === "/login") {
      const password = new URLSearchParams(body).get("password") ?? "";
      this.passwords.push(password);
      res.writeHead(303, { Location: password === this.password ? "/duo" : "/login?failed=1" }).end();
    } else if (pathname === "/login") {
      const note = searchParams.has("failed") ? "<p>Invalid MyID or password.</p>" : "";
      res.writeHead(200, HTML).end(
        `<h1>UGA sign in</h1>${note}<form method="post"><input type="email" name="email">` +
          `<input type="password" name="password"><button type="submit">Sign in</button></form>`,
      );
    } else if (pathname === "/duo") {
      res.writeHead(200, HTML).end(
        `<h1>Enter this code in Duo Mobile</h1><div class="verification-code">${this.code}</div>` +
          `<script>setInterval(async () => { if (await (await fetch("/duo/state")).json()) location = "/done"; }, 50)</script>`,
      );
    } else if (pathname === "/duo/state") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(this.approves));
    } else if (pathname === "/done") {
      res.writeHead(200, { ...HTML, "Set-Cookie": "acSamlv2Token=saml-token; Path=/" }).end("Done");
    } else {
      res.writeHead(404).end();
    }
  }
}
