import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ANYCONNECT_HEADERS,
  LoginError,
  SamlLogin,
  USER_AGENT,
  decodeXmlEntities,
  escapeXml,
  loginPassword,
  logout,
  normalizeServerUrl,
} from "../src/anyconnect.ts";

interface CapturedRequest {
  url: string;
  method: string;
  headers: Headers;
  body: string;
}

interface ScriptedReply {
  body: string;
  setCookies?: readonly string[];
}

// Returns each scripted reply in order and records every request.
function scriptedFetch(replies: readonly ScriptedReply[]): { fetchImpl: typeof fetch; requests: CapturedRequest[] } {
  const requests: CapturedRequest[] = [];
  const queue = [...replies];
  const fetchImpl = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    requests.push({
      url: String(input),
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
      body: typeof init?.body === "string" ? init.body : "",
    });
    const next = queue.shift();
    if (!next) throw new Error("unexpected extra request");
    const headers = new Headers();
    for (const cookie of next.setCookies ?? []) headers.append("set-cookie", cookie);
    return new Response(next.body, { headers });
  };
  return { fetchImpl: fetchImpl as typeof fetch, requests };
}

const OPAQUE_BLOCK = '<opaque is-for="sg">\n<tunnel-group>DefaultWEBVPNGroup</tunnel-group>\n<aggauth-handle>42</aggauth-handle>\n</opaque>';

const SAML_INIT_REPLY = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
${OPAQUE_BLOCK}
<auth>
<sso-v2-login>https://login.example.edu/idp?a=1&amp;b=2</sso-v2-login>
<sso-v2-login-final>https://remote.uga.edu/+CSCOE+/saml/sp/acs</sso-v2-login-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
<sso-v2-error-cookie-name>acSamlv2Error</sso-v2-error-cookie-name>
</auth>
<group-alias>Students &#x26; Staff</group-alias>
</config-auth>`;

const PASSWORD_INIT_REPLY = `<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
${OPAQUE_BLOCK}
</config-auth>`;

test("escapeXml escapes the five XML metacharacters", () => {
  assert.equal(escapeXml(`a&b<c>"d'`), "a&amp;b&lt;c&gt;&quot;d&apos;");
});

test("decodeXmlEntities decodes named and numeric references once", () => {
  assert.equal(decodeXmlEntities("x&#x26;y"), "x&y");
  assert.equal(decodeXmlEntities("x&amp;y"), "x&y");
  assert.equal(decodeXmlEntities("x&#38;y"), "x&y");
  assert.equal(decodeXmlEntities("&amp;#x26;"), "&#x26;");
  assert.equal(decodeXmlEntities("&unknown;"), "&unknown;");
});

test("normalizeServerUrl adds a trailing slash once", () => {
  assert.equal(normalizeServerUrl("https://remote.uga.edu"), "https://remote.uga.edu/");
  assert.equal(normalizeServerUrl("https://remote.uga.edu/"), "https://remote.uga.edu/");
});

test("SamlLogin start and finish return the session token, forward cookies, and round-trip the opaque block", async () => {
  const { fetchImpl, requests } = scriptedFetch([
    {
      body: SAML_INIT_REPLY,
      setCookies: ["webvpncontext=ctx1; path=/; secure", "webvpnlogin=1; path=/"],
    },
    {
      body: '<config-auth client="vpn" type="complete"><session-token>S&#x2B;ESSION</session-token></config-auth>',
    },
  ]);

  const login = await SamlLogin.start({ fetchImpl });

  assert.equal(login.loginUrl, "https://login.example.edu/idp?a=1&b=2");
  assert.equal(login.finalUrl, "https://remote.uga.edu/+CSCOE+/saml/sp/acs");
  assert.equal(login.tokenCookie, "acSamlv2Token");
  assert.equal(login.errorCookie, "acSamlv2Error");
  assert.equal(login.group, "Students & Staff");
  assert.equal(login.server, "https://remote.uga.edu/");

  const init = requests[0];
  assert.ok(init);
  assert.equal(init.url, "https://remote.uga.edu/");
  assert.equal(init.method, "POST");
  assert.equal(init.headers.get("user-agent"), USER_AGENT);
  assert.equal(init.headers.get("x-aggregate-auth"), ANYCONNECT_HEADERS["X-Aggregate-Auth"]);
  assert.match(init.body, /type="init"/);
  assert.match(init.body, /<capabilities><auth-method>single-sign-on-v2<\/auth-method><\/capabilities>/);
  assert.match(init.body, /<group-select>01 Default<\/group-select>/);
  assert.equal(init.headers.get("cookie"), null);

  const token = await login.finish("saml&token<1>");

  assert.equal(token, "S+ESSION");
  const reply = requests[1];
  assert.ok(reply);
  assert.equal(reply.headers.get("cookie"), "webvpncontext=ctx1; webvpnlogin=1");
  assert.match(reply.body, /type="auth-reply"/);
  assert.match(reply.body, /<sso-token>saml&amp;token&lt;1&gt;<\/sso-token>/);
  assert.ok(reply.body.includes(OPAQUE_BLOCK), "finish must send the opaque block unchanged");
});

test("SamlLogin.start throws LoginError when the reply has no SSO login URL", async () => {
  const { fetchImpl } = scriptedFetch([
    { body: '<config-auth client="vpn" type="auth-reply"><error>Server busy</error></config-auth>' },
  ]);

  await assert.rejects(
    SamlLogin.start({ fetchImpl }),
    (error: unknown) => error instanceof LoginError && error.message.includes("Server busy"),
  );
});

test("SamlLogin.finish throws LoginError when the server rejects the token", async () => {
  const { fetchImpl } = scriptedFetch([
    { body: SAML_INIT_REPLY },
    { body: '<config-auth client="vpn" type="auth-reply"><error>Token expired</error></config-auth>' },
  ]);
  const login = await SamlLogin.start({ fetchImpl });

  await assert.rejects(
    login.finish("stale-token"),
    (error: unknown) => error instanceof LoginError && error.message.includes("Token expired"),
  );
});

test("loginPassword sends no capabilities or group, strips the domain, and returns the session", async () => {
  const { fetchImpl, requests } = scriptedFetch([
    { body: PASSWORD_INIT_REPLY, setCookies: ["webvpncontext=ctx2; path=/"] },
    {
      body: '<config-auth client="vpn" type="complete"><session-token>WEBVPN-SESSION</session-token></config-auth>',
    },
  ]);

  const result = await loginPassword({ username: "myid@uga.edu", password: "hunter2", fetchImpl });

  assert.deepEqual(result, { sessionToken: "WEBVPN-SESSION", tunnelGroup: "DefaultWEBVPNGroup" });

  const init = requests[0];
  assert.ok(init);
  assert.match(init.body, /type="init"/);
  assert.doesNotMatch(init.body, /<capabilities>/);
  assert.doesNotMatch(init.body, /<group-select>/);

  const reply = requests[1];
  assert.ok(reply);
  assert.match(reply.body, /<username>myid<\/username>/);
  assert.doesNotMatch(reply.body, /@uga\.edu/);
  assert.match(reply.body, /<password>hunter2<\/password>/);
  assert.ok(reply.body.includes(OPAQUE_BLOCK));
  assert.equal(reply.headers.get("cookie"), "webvpncontext=ctx2");
});

test("loginPassword throws LoginError when the server rejects the credentials", async () => {
  const { fetchImpl } = scriptedFetch([
    { body: PASSWORD_INIT_REPLY },
    { body: '<config-auth client="vpn" type="auth-reply"><message>Invalid username or password</message></config-auth>' },
  ]);

  await assert.rejects(
    loginPassword({ username: "myid", password: "wrong", fetchImpl }),
    (error: unknown) => error instanceof LoginError && error.message.includes("Invalid username or password"),
  );
});

test("logout requests the logout page with the webvpn cookie", async () => {
  const { fetchImpl, requests } = scriptedFetch([{ body: "" }]);

  await logout("TOKEN123", { fetchImpl });

  const request = requests[0];
  assert.ok(request);
  assert.equal(request.url, "https://remote.uga.edu/+webvpn+/logout.html");
  assert.equal(request.method, "GET");
  assert.equal(request.headers.get("cookie"), "webvpn=TOKEN123");
  assert.equal(request.headers.get("user-agent"), USER_AGENT);
});

test("logout ignores network errors", async () => {
  const fetchImpl = (async () => {
    throw new TypeError("fetch failed");
  }) as typeof fetch;

  await assert.doesNotReject(logout("TOKEN123", { fetchImpl }));
});

test("loginPassword stops when its signal fires", async () => {
  const controller = new AbortController();
  const fetchImpl = ((_url: string, init: RequestInit) =>
    new Promise((_resolve, reject) => {
      init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      controller.abort();
    })) as typeof fetch;
  await assert.rejects(
    loginPassword({ username: "tester", password: "test", fetchImpl, signal: controller.signal }),
    LoginError,
  );
});
