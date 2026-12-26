// Starts a local Chromium that can reach only this computer, and drives it over DevTools.

import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CdpClient } from "../../src/browser-auth.ts";
import { waitFor } from "./signin.ts";

export interface Chromium {
  cdpUrl: string;
  cdp: CdpClient;
  close(): Promise<void>;
}

export async function startChromium(...hosts: string[]): Promise<Chromium> {
  const path = process.env.CHROME_PATH;
  if (path === undefined) throw new Error("Set CHROME_PATH to a Chromium or Chrome binary.");
  const profile = await mkdtemp(join(tmpdir(), "doggy-chromium-"));
  const child = spawn(
    path,
    [
      "--headless=new",
      "--remote-debugging-port=0",
      `--user-data-dir=${profile}`,
      `--host-resolver-rules=${hosts.map((host) => `MAP ${host} 127.0.0.1, `).join("")}MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`,
      "--ignore-certificate-errors",
      "--no-first-run",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-sync",
      ...(process.env.CHROME_ARGS?.split(" ") ?? []),
      "about:blank",
    ],
    { stdio: "ignore" },
  );
  const exited = new Promise<void>((resolve) => child.once("exit", () => resolve()));
  const port = await waitFor(
    () => readFile(join(profile, "DevToolsActivePort"), "utf8").then((text) => text.split("\n")[0], () => null),
    "Chromium to start",
    20_000,
  );
  const cdpUrl = `http://127.0.0.1:${port}`;
  const cdp = await CdpClient.connect(cdpUrl);
  return {
    cdpUrl,
    cdp,
    close: async () => {
      cdp.close();
      child.kill("SIGTERM");
      await exited;
      await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}

export class Tab {
  readonly #cdp: CdpClient;
  readonly #targetId: string;
  readonly #sessionId: string;

  private constructor(cdp: CdpClient, targetId: string, sessionId: string) {
    this.#cdp = cdp;
    this.#targetId = targetId;
    this.#sessionId = sessionId;
  }

  static async open(cdp: CdpClient, initScript = ""): Promise<Tab> {
    const { targetId } = await cdp.call<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp.call<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    const tab = new Tab(cdp, targetId, sessionId);
    await tab.call("Page.enable");
    await tab.call("Runtime.enable");
    if (initScript !== "") await tab.call("Page.addScriptToEvaluateOnNewDocument", { source: initScript });
    return tab;
  }

  /** Controls a tab that is already open, like a person in the remote browser. */
  static async attach(cdp: CdpClient, urlStart: string): Promise<Tab> {
    const targetId = await waitFor(
      async () => {
        const reply = await cdp.call<{ targetInfos: Array<{ targetId: string; type: string; url: string }> }>("Target.getTargets");
        return reply.targetInfos.find((target) => target.type === "page" && target.url.startsWith(urlStart))?.targetId;
      },
      `a tab at ${urlStart}`,
      10_000,
    );
    const { sessionId } = await cdp.call<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    return new Tab(cdp, targetId, sessionId);
  }

  call<T = Record<string, unknown>>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    return this.#cdp.call<T>(method, params, this.#sessionId);
  }

  /** Opens a page. The portal removes the hash from the address by itself. */
  async goto(url: string, hash = ""): Promise<void> {
    await this.call("Page.navigate", { url: url + hash });
    await waitFor(
      () => this.run<boolean>(`location.href === ${JSON.stringify(url)} && document.readyState === "complete"`).catch(() => false),
      url,
      10_000,
    );
  }

  /** Runs an expression in the page and returns its value. */
  async run<T>(expression: string): Promise<T> {
    const reply = await this.call<{ result: { value?: T }; exceptionDetails?: { text: string; exception?: { description?: string } } }>(
      "Runtime.evaluate",
      { expression, returnByValue: true, awaitPromise: true, userGesture: true },
    );
    const failed = reply.exceptionDetails;
    if (failed !== undefined) throw new Error(failed.exception?.description ?? failed.text);
    return reply.result.value as T;
  }

  close(): Promise<unknown> {
    return this.#cdp.call("Target.closeTarget", { targetId: this.#targetId });
  }
}
