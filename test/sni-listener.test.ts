import assert from "node:assert/strict";
import * as tls from "node:tls";
import { describe, it } from "node:test";
import {
  HttpsCaptiveServer,
  isAllowedReturnUrl,
  isHostInScope,
  isIpv4InCidr,
  parseClientHelloSni,
} from "../src/sni-listener.ts";

/** Builds a minimal valid TLS 1.2 ClientHello packet carrying an SNI extension. */
function buildClientHello(hostname: string): Buffer {
  const nameBuf = Buffer.from(hostname, "ascii");
  const sniEntry = Buffer.alloc(3 + nameBuf.length);
  sniEntry[0] = 0x00;
  sniEntry.writeUInt16BE(nameBuf.length, 1);
  nameBuf.copy(sniEntry, 3);

  const sniExtBody = Buffer.alloc(2 + sniEntry.length);
  sniExtBody.writeUInt16BE(sniEntry.length, 0);
  sniEntry.copy(sniExtBody, 2);

  const ext = Buffer.alloc(4 + sniExtBody.length);
  ext.writeUInt16BE(0x0000, 0);
  ext.writeUInt16BE(sniExtBody.length, 2);
  sniExtBody.copy(ext, 4);

  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]), // TLS 1.2
    Buffer.alloc(32), // random
    Buffer.from([0x00]), // session id len 0
    Buffer.from([0x00, 0x02, 0x13, 0x01]), // 1 cipher suite
    Buffer.from([0x01, 0x00]), // 1 compression method
    Buffer.from([(ext.length >> 8) & 0xff, ext.length & 0xff]),
    ext,
  ]);

  const hs = Buffer.alloc(4 + body.length);
  hs[0] = 0x01;
  hs[1] = (body.length >> 16) & 0xff;
  hs[2] = (body.length >> 8) & 0xff;
  hs[3] = body.length & 0xff;
  body.copy(hs, 4);

  const record = Buffer.alloc(5 + hs.length);
  record[0] = 0x16;
  record[1] = 0x03;
  record[2] = 0x01;
  record.writeUInt16BE(hs.length, 3);
  hs.copy(record, 5);
  return record;
}

describe("SNI and scope helpers", () => {
  it("parses SNI from a complete ClientHello and waits on partial frames", () => {
    const hello = buildClientHello("athena.uga.edu");
    assert.deepEqual(parseClientHelloSni(hello.subarray(0, 10)), { done: false, sni: null });
    assert.deepEqual(parseClientHelloSni(hello), { done: true, sni: "athena.uga.edu" });
    assert.deepEqual(parseClientHelloSni(Buffer.from("GET / HTTP/1.1\r\n\r\n")), {
      done: true,
      sni: null,
    });
  });

  it("checks domain and CIDR membership and blocks open redirects (ENG-228)", () => {
    assert.equal(isIpv4InCidr("128.192.1.5", "128.192.0.0/16"), true);
    assert.equal(isIpv4InCidr("128.193.1.5", "128.192.0.0/16"), false);
    assert.equal(isHostInScope("athena.uga.edu", "uga.edu", ["128.192.0.0/16"]), true);
    assert.equal(isHostInScope("eviluga.edu", "uga.edu", ["128.192.0.0/16"]), false);

    assert.equal(
      isAllowedReturnUrl(
        "https://athena.uga.edu/courses",
        "uga.edu",
        ["128.192.0.0/16"],
        "https://uga-gw.example.ts.net",
      ),
      true,
    );
    assert.equal(
      isAllowedReturnUrl(
        "https://evil.example.com/phish",
        "uga.edu",
        ["128.192.0.0/16"],
        "https://uga-gw.example.ts.net",
      ),
      false,
    );
    assert.equal(
      isAllowedReturnUrl("javascript:alert(1)", "uga.edu", ["128.192.0.0/16"]),
      false,
    );
  });
});

describe("HttpsCaptiveServer", () => {
  it("resets the connection without TLS and reports only in-scope hostnames", async () => {
    const seen: Array<{ peerIp: string; host: string | null }> = [];
    const server = new HttpsCaptiveServer({
      host: "127.0.0.1",
      port: 0,
      allowedDomain: "uga.edu",
      allowedCidrs: ["128.192.0.0/16"],
      onIntercept: (event) => seen.push(event),
    });
    const port = await server.start();
    const connect = (servername: string): Promise<{ secured: boolean; code: string | undefined }> =>
      new Promise((resolve) => {
        let secured = false;
        let code: string | undefined;
        const client = tls.connect({ host: "127.0.0.1", port, servername, rejectUnauthorized: false });
        client.on("secureConnect", () => {
          secured = true;
        });
        client.on("error", (err: NodeJS.ErrnoException) => {
          code = err.code;
        });
        client.on("close", () => resolve({ secured, code }));
      });
    try {
      assert.deepEqual(await connect("internal.uga.edu"), { secured: false, code: "ECONNRESET" });
      assert.deepEqual(await connect("phish.example.com"), { secured: false, code: "ECONNRESET" });
      assert.deepEqual(seen, [
        { peerIp: "127.0.0.1", host: "internal.uga.edu" },
        { peerIp: "127.0.0.1", host: null },
      ]);
    } finally {
      await server.stop();
    }
  });
});
