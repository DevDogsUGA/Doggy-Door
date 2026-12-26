import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SETTINGS } from "../scripts/extension-publish.ts";

const WORKFLOW = readFileSync(new URL("../.github/workflows/extension-release.yml", import.meta.url), "utf8");
const [head = "", packageJob = "", publishJob = ""] = WORKFLOW.split(/^ {2}(?=package:$|publish:$)/m);
const blocks = (job: string): string[] => job.split(/^ {6}- /m).slice(1);

describe("extension release workflow", () => {
  it("starts only by hand and only on main", () => {
    assert.match(head, /\non:\n {2}workflow_dispatch:\n\npermissions: \{\}\n/);
    for (const job of [packageJob, publishJob]) assert.match(job, /\n {4}if: github\.ref == 'refs\/heads\/main'\n/);
  });

  it("runs one release at a time and never stops one half way", () => {
    assert.match(head, /\nconcurrency:\n {2}group: extension-release\n {2}cancel-in-progress: false\n/);
  });

  it("can upload the packages again when only the first job is repeated", () => {
    const step = blocks(packageJob).find((text) => text.includes("actions/upload-artifact@"));
    assert.match(String(step), /\n {10}overwrite: true\n/);
  });

  it("pins every action by commit ID", () => {
    const uses = WORKFLOW.match(/uses: .*/g) ?? [];
    assert.equal(uses.length, 6);
    for (const line of uses) assert.match(line, /^uses: actions\/[\w-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/);
  });

  it("gives each job only read access to the repository", () => {
    assert.equal(WORKFLOW.match(/permissions:/g)?.length, 3);
    for (const job of [packageJob, publishJob]) {
      assert.match(job, /\n {4}permissions:\n {6}contents: read\n {4}\w/);
      assert.match(job, /persist-credentials: false/);
    }
  });

  it("keeps the credentials in the approved job", () => {
    assert.doesNotMatch(head + packageJob, /\bsecrets\b|environment:/);
    assert.match(publishJob, /\n {4}needs: package\n/);
    assert.match(publishJob, /\n {4}environment: extension-release\n/);
  });

  it("runs only the upload script next to the credentials", () => {
    const runs = blocks(publishJob).flatMap((step) => step.match(/run: .*/g) ?? []);
    assert.equal(runs.length, 3);
    for (const line of runs) {
      assert.match(line, /^run: node scripts\/extension-publish\.ts (chrome|edge|firefox) "\$VERSION" "packages\/doggy-door-\$VERSION-(chromium|firefox)\.zip"$/);
    }
    assert.match(publishJob, /sparse-checkout: scripts\/extension-publish\.ts\n {10}sparse-checkout-cone-mode: false\n/);
    const script = readFileSync(new URL("../scripts/extension-publish.ts", import.meta.url), "utf8");
    for (const [, module] of script.matchAll(/from "(.*)"/g)) assert.match(String(module), /^node:/);
  });

  it("gives each store only its own settings", () => {
    for (const [store, { secrets, ids }] of Object.entries(SETTINGS)) {
      const step = blocks(publishJob).find((text) => text.includes(`extension-publish.ts ${store} `));
      assert.ok(step);
      assert.match(step, /if: \$\{\{ !cancelled\(\) && steps\.packages\.outcome == 'success' \}\}/);
      assert.deepEqual(step.match(/\b(secrets|vars)\.\w+/g), [...secrets.map((name) => `secrets.${name}`), ...ids.map((name) => `vars.${name}`)]);
    }
  });
});
