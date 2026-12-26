import { randomBytes } from "node:crypto";
import { chmod, link, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

/** Returns the parsed JSON, undefined when the file is absent, or null when it is not JSON. Other read errors are thrown. */
export async function readStateFile(path: string): Promise<unknown> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err: unknown) {
    if (typeof err === "object" && err !== null && "code" in err && err.code === "ENOENT") return undefined;
    throw err;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/** Replaces the file in one step, readable only by its owner. */
export function writeStateFile(path: string, value: unknown): Promise<void> {
  return write(path, value, rename);
}

/** Creates the file in one step. Returns false, and changes nothing, when the file exists. */
export async function createStateFile(path: string, value: unknown): Promise<boolean> {
  try {
    // A hard link fails when the name is taken. rename() would replace the file.
    await write(path, value, async (temp) => {
      await link(temp, path);
      await rm(temp);
    });
    return true;
  } catch (err: unknown) {
    if (typeof err === "object" && err !== null && "code" in err && err.code === "EEXIST") return false;
    throw err;
  }
}

async function write(path: string, value: unknown, place: (temp: string, path: string) => Promise<void>): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temp = `${path}.tmp.${randomBytes(6).toString("hex")}`;
  try {
    await writeFile(temp, `${JSON.stringify(value)}\n`, { flag: "wx", mode: 0o600 });
    await chmod(temp, 0o600);
    await place(temp, path);
  } catch (err: unknown) {
    await rm(temp, { force: true });
    throw err;
  }
}
