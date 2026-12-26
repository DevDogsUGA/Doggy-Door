// Packs extension/ into one zip for Chrome and Edge and one for Firefox.
// Usage: node scripts/extension-package.ts <output directory>
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { crc32 } from "node:zlib";

export const EXTENSION_DIR = join(import.meta.dirname, "..", "extension");

/** Everything the extension needs next to its manifest. Nothing else goes into a package. */
export const FILES = [
  "background.js",
  "icons/icon-128.png",
  "icons/icon-16.png",
  "icons/icon-32.png",
  "icons/icon-48.png",
  "options.html",
  "options.js",
];

export type Target = "chromium" | "firefox";

export interface Manifest {
  version: string;
  background: { service_worker?: string; scripts?: string[] };
  browser_specific_settings?: Record<string, unknown>;
  [key: string]: unknown;
}

export function readManifest(dir = EXTENSION_DIR): Manifest {
  return JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as Manifest;
}

/** Chrome runs only a service worker and Firefox runs only background scripts, so each gets its own key. */
export function manifestFor(target: Target, source: Manifest): Manifest {
  const manifest = structuredClone(source);
  if (target === "chromium") {
    delete manifest.background.scripts;
    delete manifest.browser_specific_settings;
  } else {
    delete manifest.background.service_worker;
  }
  return manifest;
}

/** Stores the files without compression and with a fixed date, so that equal input gives equal bytes. */
export function zip(entries: [name: string, data: Buffer][]): Buffer {
  const DOS_DATE_1980_01_01 = 0x21;
  const parts: Buffer[] = [];
  const directory: Buffer[] = [];
  let offset = 0;
  for (const [name, data] of entries) {
    const path = Buffer.from(name);
    // The local header and the directory entry share these 26 bytes.
    const shared = Buffer.alloc(26);
    shared.writeUInt16LE(20, 0); // version needed to unpack
    shared.writeUInt16LE(DOS_DATE_1980_01_01, 8);
    shared.writeUInt32LE(crc32(data), 10);
    shared.writeUInt32LE(data.length, 14);
    shared.writeUInt32LE(data.length, 18);
    shared.writeUInt16LE(path.length, 22);
    const local = Buffer.concat([Buffer.from("PK\x03\x04"), shared, path, data]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(Buffer.concat([Buffer.from("PK\x01\x02"), Buffer.from([20, 0]), shared, tail, path]));
    parts.push(local);
    offset += local.length;
  }
  const index = Buffer.concat(directory);
  const end = Buffer.alloc(18);
  end.writeUInt16LE(entries.length, 4);
  end.writeUInt16LE(entries.length, 6);
  end.writeUInt32LE(index.length, 8);
  end.writeUInt32LE(offset, 12);
  return Buffer.concat([...parts, index, Buffer.from("PK\x05\x06"), end]);
}

export function buildPackage(target: Target, dir = EXTENSION_DIR): Buffer {
  const manifest = JSON.stringify(manifestFor(target, readManifest(dir)), null, 2) + "\n";
  return zip([
    ["manifest.json", Buffer.from(manifest)],
    ...FILES.map((name): [string, Buffer] => [name, readFileSync(join(dir, name))]),
  ]);
}

if (import.meta.main) {
  const out = process.argv[2];
  if (!out) {
    console.error("Usage: node scripts/extension-package.ts <output directory>");
    process.exit(2);
  }
  mkdirSync(out, { recursive: true });
  const { version } = readManifest();
  for (const target of ["chromium", "firefox"] as const) {
    const data = buildPackage(target);
    const name = `doggy-door-${version}-${target}.zip`;
    writeFileSync(join(out, name), data);
    console.log(`${createHash("sha256").update(data).digest("hex")}  ${name}`);
  }
}
