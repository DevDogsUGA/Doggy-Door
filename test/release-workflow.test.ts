import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Runs the real script from release.yml with a stub `gh` that answers from a table.
const WORKFLOW = readFileSync(new URL("../.github/workflows/release.yml", import.meta.url), "utf8");
const REPO = "DevDogsUGA/Doggy-Door";
const COMMIT = "a".repeat(40);
const TREE = "b".repeat(40);
const HEAD = "c".repeat(40);
const TIP = "d".repeat(40);
const MERGED_AT = "2026-12-25T12:00:00Z";
const BEFORE = "2026-12-25T11:00:00Z";
const AFTER = "2026-12-25T13:00:00Z";

type Answers = Record<string, unknown>;
interface Review {
  id: number;
  user: { login: string; type: string } | null;
  state: string;
  commit_id: string;
  submitted_at: string;
}

function runScript(): string {
  const match = /shell: python3 -I \{0\}\n {8}run: \|\n((?: {10}.*\n|\n)+)/.exec(WORKFLOW);
  assert.ok(match?.[1]);
  return match[1].replace(/^ {10}/gm, "");
}

const user = (login: string, type = "User"): { login: string; type: string } => ({ login, type });
let nextId = 1;
const review = (login: string, state = "APPROVED", extra: Partial<Review> = {}): Review => ({
  id: nextId++,
  user: user(login),
  state,
  commit_id: HEAD,
  submitted_at: BEFORE,
  ...extra,
});

const reviewsPath = (page = 1): string => `pulls/7/reviews?per_page=100&page=${page}`;
const PULLS = `commits/${COMMIT}/pulls?per_page=100`;
const RUNS = `actions/workflows/test.yml/runs?head_sha=${COMMIT}&event=push&branch=main&per_page=100`;
const JOBS = "actions/runs/50/jobs?filter=latest&per_page=100";
const COMPARE = `compare/${COMMIT}...${TIP}?per_page=1`;
const APPROVALS = "actions/runs/99/approvals?per_page=100";

const runs = (...list: object[]): object => ({ total_count: list.length, workflow_runs: list });
const jobs = (...list: object[]): object => ({ total_count: list.length, jobs: list });

const approval = (login: string, state = "approved", environment = "release"): object => ({
  user: user(login),
  state,
  environments: [{ name: environment }],
});
const pull = { number: 7, merged_at: MERGED_AT, merge_commit_sha: COMMIT, base: { ref: "main", repo: { full_name: REPO } } };
const testRun = { id: 50, run_number: 3, path: ".github/workflows/test.yml", head_sha: COMMIT, event: "push", head_branch: "main" };

/** Bob approved the bump PR, Carol merged it, Dave started the run and Alice approved it. */
function answers(changes: Answers = {}): Answers {
  return {
    "git/ref/heads/main": { object: { sha: TIP } },
    [COMPARE]: { status: "ahead" },
    [RUNS]: runs(testRun),
    [JOBS]: jobs({ name: "test", head_sha: COMMIT, conclusion: "success" }),
    [APPROVALS]: [approval("Alice")],
    [PULLS]: [pull],
    "pulls/7": { ...pull, head: { sha: HEAD }, merged_by: user("carol") },
    [reviewsPath()]: [review("Bob")],
    "collaborators/alice/permission": { permission: "write" },
    "collaborators/bob/permission": { permission: "write" },
    "collaborators/sloanfinger/permission": { permission: "admin" },
    [`git/commits/${COMMIT}`]: { sha: COMMIT, tree: { sha: TREE } },
    ...changes,
  };
}

describe("release workflow", () => {
  let dir = "";

  before(() => {
    dir = mkdtempSync(join(tmpdir(), "release-workflow-"));
    writeFileSync(join(dir, "step.py"), runScript());
    writeFileSync(
      join(dir, "gh"),
      `#!${process.execPath}
const path = process.argv.at(-1).replace("repos/${REPO}/", "");
const table = JSON.parse(require("node:fs").readFileSync(process.env.ANSWERS, "utf8"));
if (!(path in table)) { console.error("gh: Not Found (HTTP 404) " + path); process.exit(1); }
if (table[path]?.httpError) { console.error("gh: error (HTTP " + table[path].httpError + ")"); process.exit(1); }
console.log(JSON.stringify(table[path]));
`,
    );
    chmodSync(join(dir, "gh"), 0o755);
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  function run(changes: Answers = {}, env: Record<string, string> = {}): { ok: boolean; out: string; subject: string | null } {
    const subject = join(dir, "subject.json");
    rmSync(subject, { force: true });
    writeFileSync(join(dir, "answers.json"), JSON.stringify(answers(changes)));
    const result = spawnSync("python3", ["-I", join(dir, "step.py")], {
      encoding: "utf8",
      env: {
        PATH: `${dir}:${process.env.PATH ?? ""}`,
        ANSWERS: join(dir, "answers.json"),
        REPO,
        REF: "refs/heads/main",
        COMMIT,
        RUN_ID: "99",
        RUN_ATTEMPT: "1",
        ACTOR: "dave",
        TRIGGERING_ACTOR: "dave",
        SUBJECT: subject,
        ...env,
      },
    });
    assert.equal(result.stderr, "", "the script must not crash");
    return {
      ok: result.status === 0,
      out: result.stdout,
      subject: existsSync(subject) ? readFileSync(subject, "utf8") : null,
    };
  }

  function refused(reason: RegExp, changes: Answers = {}, env: Record<string, string> = {}): void {
    const result = run(changes, env);
    assert.equal(result.ok, false, result.out);
    assert.match(result.out, reason);
    assert.equal(result.subject, null);
  }
  function accepted(changes: Answers = {}, env: Record<string, string> = {}): void {
    const result = run(changes, env);
    assert.ok(result.ok, result.out);
    assert.equal(result.subject, `{"v":1,"repository":"${REPO}","commit":"${COMMIT}","tree":"${TREE}"}\n`);
  }

  it("has the job name, trigger, permissions and pins that the host relies on", () => {
    assert.match(WORKFLOW, /\non:\n {2}workflow_dispatch:\n\npermissions:\n/);
    assert.match(WORKFLOW, /\njobs:\n {2}release:\n {4}runs-on: ubuntu-24\.04\n {4}environment: release\n/);
    assert.match(
      WORKFLOW,
      /\npermissions:\n {2}actions: read\n {2}attestations: write\n {2}contents: read\n {2}id-token: write\n {2}pull-requests: read\n\n/,
    );
    assert.deepEqual(WORKFLOW.match(/uses: .*/g), ["uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2"]);
    assert.doesNotMatch(WORKFLOW, /\$\{\{\s*(vars|secrets|inputs)\b/);
    assert.doesNotMatch(runScript(), /\$\{\{/);
  });

  describe("two people", () => {
    it("accepts one PR approver and another release approver", () => accepted());
    it("refuses a release approver who is the only PR approver", () =>
      refused(/nobody other than/, { [reviewsPath()]: [review("ALICE")] }));
    it("accepts either of two PR approvers as the release approver", () =>
      accepted({ [reviewsPath()]: [review("alice"), review("bob")] }));
    it("refuses an approver who started the run", () => {
      refused(/started this run/, {}, { ACTOR: "ALICE" });
      refused(/started this run/, {}, { TRIGGERING_ACTOR: "alice" });
    });
    it("refuses a release approver without write access", () => {
      refused(/no write access/, { "collaborators/alice/permission": { permission: "read" } });
      refused(/no write access/, { [APPROVALS]: [approval("stranger")] });
      accepted({ "collaborators/alice/permission": { permission: "admin" } });
    });
    it("refuses a PR with no review that someone else merged", () => refused(/nobody other than/, { [reviewsPath()]: [] }));
  });

  describe("Sloan", () => {
    const sloanApproves = { [APPROVALS]: [approval("SloanFinger")] };
    it("may start and approve a release alone", () =>
      accepted({ ...sloanApproves, [reviewsPath()]: [] }, { ACTOR: "sloanfinger", TRIGGERING_ACTOR: "sloanfinger" }));
    it("still needs a passing test and a merged PR", () => {
      refused(/did not pass/, { ...sloanApproves, [JOBS]: jobs({ name: "test", head_sha: COMMIT, conclusion: "failure" }) });
      refused(/found 0/, { ...sloanApproves, [PULLS]: [] });
    });
    it("counts as the PR approver after merging without a review", () =>
      accepted({ [reviewsPath()]: [], "pulls/7": { ...pull, head: { sha: HEAD }, merged_by: user("sloanfinger") } }));
    it("still needs the permission call to work, but not a role", () => {
      refused(/HTTP 403/, { ...sloanApproves, "collaborators/sloanfinger/permission": { httpError: 403 } });
      accepted({ ...sloanApproves, "collaborators/sloanfinger/permission": { permission: "read" } });
    });
    it("does not count when the only approver also approves the release", () =>
      refused(/nobody other than/, {
        [reviewsPath()]: [review("alice")],
        "pulls/7": { ...pull, head: { sha: HEAD }, merged_by: user("sloanfinger") },
      }));
  });

  describe("reviews", () => {
    it("reads every page", () => {
      const comments = Array.from({ length: 100 }, () => review("eve", "COMMENTED"));
      accepted({ [reviewsPath()]: comments, [reviewsPath(2)]: [review("bob")] });
      refused(/nobody other than/, {
        [reviewsPath()]: [review("bob"), ...comments.slice(1)],
        [reviewsPath(2)]: [review("bob", "CHANGES_REQUESTED", { submitted_at: "2026-12-25T11:30:00Z" })],
      });
    });
    it("refuses an approval after the merge", () =>
      refused(/nobody other than/, { [reviewsPath()]: [review("bob", "APPROVED", { submitted_at: AFTER })] }));
    it("refuses a reviewer without write access", () => {
      refused(/nobody other than/, { "collaborators/bob/permission": { permission: "read" } });
      refused(/nobody other than/, { [reviewsPath()]: [review("stranger")] });
    });
    it("follows a later change request and ignores a later comment", () => {
      const later = { submitted_at: "2026-12-25T11:30:00Z" };
      refused(/nobody other than/, { [reviewsPath()]: [review("bob"), review("bob", "CHANGES_REQUESTED", later)] });
      refused(/nobody other than/, { [reviewsPath()]: [review("bob", "DISMISSED")] });
      accepted({ [reviewsPath()]: [review("bob"), review("bob", "COMMENTED", later)] });
      accepted({ [reviewsPath()]: [review("bob", "CHANGES_REQUESTED"), review("bob", "APPROVED", later)] });
    });
    it("refuses an approval of an older commit, by a bot or by a deleted account", () => {
      refused(/nobody other than/, { [reviewsPath()]: [review("bob", "APPROVED", { commit_id: TIP })] });
      refused(/nobody other than/, { [reviewsPath()]: [review("bob", "APPROVED", { user: user("bob", "Bot") })] });
      refused(/nobody other than/, { [reviewsPath()]: [review("bob", "APPROVED", { user: null })] });
      refused(/nobody other than/, {
        [reviewsPath()]: [review("ghost"), review("")],
        "collaborators/ghost/permission": { permission: "write" },
      });
    });
  });

  describe("run and commit", () => {
    it("refuses a re-run", () => refused(/re-run/, {}, { RUN_ATTEMPT: "2" }));
    it("refuses another repository or branch", () => {
      refused(/releases only/, {}, { REPO: "someone/Doggy-Door" });
      refused(/not on main/, {}, { REF: "refs/heads/other" });
    });
    it("refuses a commit that left main", () => {
      refused(/not on main/, { [COMPARE]: { status: "diverged" } });
      refused(/not on main/, { [COMPARE]: { status: "behind" } });
    });
    it("needs the newest push run of the test workflow to pass", () => {
      refused(/did not run/, { [RUNS]: runs({ ...testRun, event: "pull_request" }) });
      refused(/did not run/, { [RUNS]: runs({ ...testRun, path: ".github/workflows/other.yml" }) });
      refused(/did not pass/, {
        [RUNS]: runs(testRun, { ...testRun, id: 51, run_number: 4 }),
        "actions/runs/51/jobs?filter=latest&per_page=100": jobs({ name: "test", head_sha: COMMIT, conclusion: "failure" }),
      });
    });
    it("needs exactly one approval for the release environment", () => {
      refused(/found 0/, { [APPROVALS]: [] });
      refused(/found 0/, { [APPROVALS]: [approval("alice", "rejected"), approval("alice", "approved", "other")] });
      refused(/found 2/, { [APPROVALS]: [approval("alice"), approval("bob")] });
      refused(/not a person/, { [APPROVALS]: [{ ...approval("x"), user: user("x[bot]", "Bot") }] });
      for (const login of ["ghost", ""]) refused(/not a person/, { [APPROVALS]: [approval(login)] });
    });
    it("needs exactly one merged PR into main for the commit", () => {
      refused(/found 0/, { [PULLS]: [{ ...pull, merge_commit_sha: TIP }] });
      refused(/found 0/, { [PULLS]: [{ ...pull, merged_at: null }] });
      refused(/found 0/, { [PULLS]: [{ ...pull, base: { ref: "dev", repo: { full_name: REPO } } }] });
      refused(/found 2/, { [PULLS]: [pull, { ...pull, number: 8 }] });
      refused(/too many/, { [PULLS]: Array.from({ length: 100 }, () => pull) });
    });
    it("refuses a list that does not fit on one page", () => {
      const job = { name: "test", head_sha: COMMIT, conclusion: "success" };
      refused(/more than one page/, { [RUNS]: { total_count: 2, workflow_runs: [testRun] } });
      refused(/more than one page/, { [JOBS]: { total_count: 101, jobs: [job] } });
      refused(/too many approvals/, { [APPROVALS]: [approval("alice"), ...Array.from({ length: 99 }, () => approval("bob", "rejected"))] });
    });
    it("refuses IDs and names of the wrong form", () => {
      refused(/wrong form/, {}, { COMMIT: "main" });
      refused(/wrong form/, {}, { RUN_ID: "99/../98" });
      refused(/who started/, {}, { ACTOR: "" });
      refused(/who started/, {}, { TRIGGERING_ACTOR: "" });
      refused(/no commit for main/, { "git/ref/heads/main": { object: { sha: null } } });
      refused(/no head commit/, {
        "pulls/7": { ...pull, head: { sha: null }, merged_by: user("carol") },
        [reviewsPath()]: [{ ...review("bob"), commit_id: null }],
      });
      refused(/another commit/, { [`git/commits/${COMMIT}`]: { sha: COMMIT, tree: { sha: null } } });
    });
    it("refuses when GitHub fails to answer", () => {
      refused(/HTTP 500/, { [reviewsPath()]: { httpError: 500 } });
      refused(/HTTP 403/, { "collaborators/bob/permission": { httpError: 403 } });
      refused(/HTTP 403/, { [APPROVALS]: { httpError: 403 } });
    });
  });
});
