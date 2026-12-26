import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { crc32 } from "node:zlib";
import { buildPackage, EXTENSION_DIR, FILES, manifestFor, readManifest } from "../scripts/extension-package.ts";
import type { Target } from "../scripts/extension-package.ts";
import { FIREFOX_ID } from "../scripts/extension-publish.ts";

const TARGETS: Target[] = ["chromium", "firefox"];
const source = (name: string): string => readFileSync(join(EXTENSION_DIR, name), "utf8");
const SCRIPTS = FILES.filter((name) => name.endsWith(".js"));

/** Reads a stored zip through its directory, as a browser does, and checks each checksum. */
function unzip(data: Buffer): Map<string, Buffer> {
  const end = data.length - 22;
  assert.equal(data.readUInt32LE(end), 0x06054b50);
  const files = new Map<string, Buffer>();
  let at = data.readUInt32LE(end + 16);
  for (let i = 0; i < data.readUInt16LE(end + 10); i++) {
    assert.equal(data.readUInt32LE(at), 0x02014b50);
    assert.equal(data.readUInt16LE(at + 10), 0, "the entry is stored");
    const size = data.readUInt32LE(at + 24);
    const nameLength = data.readUInt16LE(at + 28);
    const local = data.readUInt32LE(at + 42);
    assert.equal(data.readUInt32LE(local), 0x04034b50);
    const start = local + 30 + data.readUInt16LE(local + 26);
    const content = data.subarray(start, start + size);
    assert.equal(crc32(content), data.readUInt32LE(at + 16));
    files.set(data.toString("utf8", at + 46, at + 46 + nameLength), content);
    at += 46 + nameLength;
  }
  assert.equal(at, end);
  return files;
}

describe("extension package", () => {
  it("holds only the listed files", () => {
    for (const target of TARGETS) {
      const files = unzip(buildPackage(target));
      assert.deepEqual([...files.keys()], ["manifest.json", ...FILES]);
      for (const name of FILES) assert.deepEqual(files.get(name), readFileSync(join(EXTENSION_DIR, name)));
      assert.deepEqual(JSON.parse(String(files.get("manifest.json"))), manifestFor(target, readManifest()));
    }
  });

  it("lists every file in extension/ except the documentation", () => {
    const present = readdirSync(EXTENSION_DIR, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => join(entry.parentPath, entry.name).slice(EXTENSION_DIR.length + 1))
      .filter((name) => name !== "README.md" && name !== "manifest.json" && !name.startsWith("store/"));
    assert.deepEqual(present.sort(), [...FILES].sort());
  });

  it("lists only files that the manifest or a page uses", () => {
    const pages = FILES.filter((name) => name.endsWith(".html")).map(source).join("\n");
    for (const name of FILES) assert.ok(source("manifest.json").includes(`"${name}"`) || pages.includes(`"${name}"`), name);
  });

  it("gives the same bytes when only the file dates and the folder change", () => {
    const dir = mkdtempSync(join(tmpdir(), "extension-package-"));
    try {
      cpSync(EXTENSION_DIR, dir, { recursive: true });
      for (const name of [...FILES, "manifest.json"]) utimesSync(join(dir, name), 1, 1);
      for (const target of TARGETS) assert.ok(buildPackage(target, dir).equals(buildPackage(target)));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("store texts", () => {
  it("has notes for reviewers that stay short with a real address", () => {
    const notes = [...source("store/listing.md").matchAll(/^> ?(.*)$/gm)].map((match) => match[1]).join("\n");
    assert.match(notes, /TEST_PORTAL/);
    assert.ok(notes.length <= 450, String(notes.length));
    const filled = notes.replaceAll("TEST_PORTAL", "https://".padEnd(40, "x"));
    assert.ok(filled.length <= 500, String(filled.length));
  });
});

describe("extension manifest", () => {
  const manifest = readManifest();

  it("has a version that all stores accept", () => {
    assert.match(manifest.version, /^(0|[1-9]\d{0,4})(\.(0|[1-9]\d{0,4})){0,3}$/);
    const numbers = manifest.version.split(".").map(Number);
    assert.ok(numbers.every((n) => n <= 65535) && numbers.some((n) => n > 0));
  });

  it("has a short description that Chrome accepts", () => {
    assert.ok(typeof manifest.description === "string" && manifest.description.length <= 132);
  });

  it("gives each browser its own background key", () => {
    const chromium = manifestFor("chromium", manifest);
    assert.deepEqual(chromium.background, { service_worker: "background.js" });
    assert.equal(chromium.browser_specific_settings, undefined);
    const firefox = manifestFor("firefox", manifest);
    assert.deepEqual(firefox.background, { scripts: ["background.js"] });
    assert.deepEqual(firefox.browser_specific_settings, {
      gecko: {
        id: "doggy-door@devdogsuga.org",
        strict_min_version: "140.0",
        data_collection_permissions: { required: ["browsingActivity"] },
      },
      gecko_android: { strict_min_version: "142.0" },
    });
    assert.equal(FIREFOX_ID, "doggy-door@devdogsuga.org");
  });

  it("asks only for the permissions that the code uses", () => {
    const FREE = ["action", "permissions", "runtime", "tabs"];
    const code = SCRIPTS.map(source).join("\n");
    const used = new Set([...code.matchAll(/\bapi\.(\w+)/g)].map((match) => String(match[1])));
    // Without the permission "tabs", an extension may still open an address in a tab.
    assert.deepEqual(new Set(code.match(/\bapi\.tabs\.\w+/g)), new Set(["api.tabs.update"]));
    assert.deepEqual([...used].filter((name) => !FREE.includes(name)).sort(), ["storage", "webNavigation"]);
    assert.deepEqual(manifest.permissions, ["webNavigation", "storage"]);
    assert.match(code, /\bapi\.permissions\.request\(\{ origins: \[originPattern\] \}\)/);
    assert.deepEqual(manifest.optional_host_permissions, ["https://*/*"]);
  });

  it("has no keys beyond the ones the stores were told about", () => {
    assert.deepEqual(Object.keys(manifest).sort(), [
      "action", "background", "browser_specific_settings", "description", "icons", "manifest_version",
      "name", "optional_host_permissions", "options_ui", "permissions", "version",
    ]);
  });

  it("runs no remote code", () => {
    for (const name of SCRIPTS) {
      assert.doesNotMatch(source(name), /\beval\b|\bFunction\s*\(|\bimport\b|importScripts|createElement|innerHTML|insertAdjacentHTML|document\.write/, name);
      assert.doesNotMatch(source(name), /https?:\/\//, `${name} names no server`);
    }
    for (const name of FILES.filter((file) => file.endsWith(".html"))) {
      const tags = source(name).match(/<script\b[^>]*>[^<]*/g) ?? [];
      assert.deepEqual(tags.map((tag) => tag.trim()), ['<script src="options.js">'], name);
      assert.doesNotMatch(source(name), /<(iframe|object|embed|link|base)\b|\son\w+=|@import|url\(/i, name);
    }
  });

  it("sends no cookies with a request", () => {
    let calls = 0;
    for (const name of SCRIPTS) {
      const code = source(name);
      for (const { index } of code.matchAll(/\bfetch\s*\(/g)) {
        calls++;
        // Each call ends at the first ");", because none of them has a call as its last argument.
        assert.match(code.slice(index, code.indexOf(");", index)), /\bcredentials: "omit"/, name);
      }
      assert.doesNotMatch(code, /XMLHttpRequest|sendBeacon|WebSocket|EventSource/, name);
    }
    assert.equal(calls, 2);
  });

  it("has PNG icons in the sizes it declares", () => {
    const icons = manifest.icons;
    assert.ok(typeof icons === "object" && icons !== null);
    assert.deepEqual(Object.keys(icons), ["16", "32", "48", "128"]);
    for (const [size, name] of Object.entries(icons)) {
      const data = readFileSync(join(EXTENSION_DIR, String(name)));
      assert.equal(data.toString("latin1", 1, 4), "PNG");
      assert.deepEqual([data.readUInt32BE(16), data.readUInt32BE(20)], [Number(size), Number(size)]);
    }
  });
});
