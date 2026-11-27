import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { describe, it } from "node:test";

import { loadPolicy, sha256Canonical, terminalText } from "@verax-ai/proxy";

import { runCli } from "../packages/body/src/cli.ts";

const basePolicy = {
  version: 1,
  default: "deny",
  rules: [
    { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
    { id: "memory-put", tool: "memory.put", requires: ["verax:memory"], text: "Writing memory needs the memory scope." },
  ],
};

const denyPutPolicy = {
  version: 1,
  default: "deny",
  rules: [
    { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
  ],
};

const holdPutPolicy = {
  version: 1,
  default: "deny",
  rules: [
    { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
    {
      id: "memory-put",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writing memory waits for an operator.",
    },
  ],
};

const spendPolicy = {
  version: 1,
  default: "deny",
  rules: [
    {
      id: "spend-cap",
      tool: "spend",
      requires: ["verax:spend"],
      mode: "approve",
      text: "A payment waits for an operator.",
      spend: { maxAmountMinor: 1000, currency: "USD", payees: ["shop"] },
    },
  ],
};

const ARGUMENT_REASON = "the rule reads arguments the record does not keep";

type Row = {
  id: string;
  tool: string;
  brain: string;
  scopes: string[];
  at: number;
  decision?: "allow" | "deny" | "defer";
  reason?: string;
};

function writeState(dir: string, recordedPolicy: unknown, rows: Row[]): void {
  const loaded = loadPolicy(recordedPolicy);
  mkdirSync(join(dir, "policies"), { recursive: true });
  writeFileSync(join(dir, "policies", `${loaded.hash}.json`), `${JSON.stringify(recordedPolicy)}\n`);
  const decisions: string[] = [];
  const inputs: string[] = [];
  for (const row of rows) {
    const input = { principal: { brain: row.brain, scopes: row.scopes }, inputs: [] as [] };
    inputs.push(JSON.stringify({ ref: row.id, inputs: input }));
    decisions.push(
      JSON.stringify({
        claims: {
          ref: row.id,
          subject: row.tool,
          decision: row.decision ?? "allow",
          reasonCode: row.reason ?? "allow",
          timestampMs: row.at,
          policyHash: loaded.hash,
          inputsHash: sha256Canonical(input),
          requestHash: "11".repeat(32),
          nonce: row.id,
          decider: "verax-proxy",
          effectClass: row.tool,
          effectHash: null,
          prevRecordHash: null,
        },
      }),
    );
  }
  writeFileSync(join(dir, "decisions.jsonl"), `${decisions.join("\n")}\n`);
  writeFileSync(join(dir, "inputs.jsonl"), `${inputs.join("\n")}\n`);
}

function treeDigest(root: string): string {
  const lines: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir).sort()) {
      const abs = join(dir, name);
      const st = lstatSync(abs);
      const rel = relative(root, abs).replaceAll("\\", "/");
      if (st.isDirectory()) {
        walk(abs);
        continue;
      }
      lines.push(`${rel} ${createHash("sha256").update(readFileSync(abs)).digest("hex")}`);
    }
  };
  walk(root);
  return lines.join("\n");
}

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const status = await runCli(args, {
    elevated: () => false,
    stdout: { write: (s: string) => (stdout += s) },
    stderr: { write: (s: string) => (stderr += s) },
  });
  return { status, stdout, stderr };
}

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "verax-rehearse-"));
}

describe("verax policy rehearse", () => {
  it("reports an allow that the new policy denies, and leaves the state directory byte-identical", async () => {
    const dir = tempDir();
    const brain = "brai\nn-1";
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, basePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
        { id: "put-1", tool: "memory.put", brain, scopes: ["verax:memory"], at: at + 1 },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(denyPutPolicy)}\n`);
      const before = treeDigest(dir);

      const human = await run(["policy", "rehearse", "--policy", policyFile, dir]);
      assert.equal(human.status, 1, human.stderr);
      assert.equal(treeDigest(dir), before);
      assert.match(human.stdout, /^unchanged\t1\n/);
      assert.match(human.stdout, /^allow -> deny\t1$/m);
      assert.match(human.stdout, /^not rehearsable\t0$/m);
      assert.doesNotMatch(human.stdout, /get-1/);
      const changed = human.stdout.split("\n").find((line) => line.startsWith("put-1\t"));
      assert.ok(changed, human.stdout);
      assert.equal(
        changed,
        ["put-1", new Date(at + 1).toISOString(), terminalText(brain), "memory.put", "allow", "memory-put", "deny", "-"].join(
          "\t",
        ),
      );
      assert.equal(human.stdout.includes("brai\nn-1"), false);

      const json = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(json.status, 1, json.stderr);
      assert.equal(treeDigest(dir), before);
      const report = JSON.parse(json.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: { id: string; time: string; brain: string; tool: string; from: string; rule: string | null; to: string; newRule: string | null }[];
        skipped: unknown[];
      };
      assert.equal(report.unchanged, 1);
      assert.deepEqual(report.changes, { "allow -> deny": 1 });
      assert.deepEqual(report.notRehearsable, {});
      assert.deepEqual(report.skipped, []);
      assert.equal(report.changed.length, 1);
      assert.equal(report.changed[0]!.id, "put-1");
      assert.equal(report.changed[0]!.brain, brain);
      assert.equal(report.changed[0]!.tool, "memory.put");
      assert.equal(report.changed[0]!.from, "allow");
      assert.equal(report.changed[0]!.rule, "memory-put");
      assert.equal(report.changed[0]!.to, "deny");
      assert.equal(report.changed[0]!.newRule, null);
      assert.equal(report.changed[0]!.time, new Date(at + 1).toISOString());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports a hold when the new policy waits for an operator", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, basePolicy, [
        { id: "put-1", tool: "memory.put", brain: "brain-1", scopes: ["verax:memory"], at },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(holdPutPolicy)}\n`);
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 1, ran.stderr);
      assert.equal(treeDigest(dir), before);
      const report = JSON.parse(ran.stdout) as { changes: Record<string, number>; changed: { from: string; to: string; rule: string | null; newRule: string | null }[] };
      assert.deepEqual(report.changes, { "allow -> held": 1 });
      assert.equal(report.changed[0]!.from, "allow");
      assert.equal(report.changed[0]!.to, "held");
      assert.equal(report.changed[0]!.rule, "memory-put");
      assert.equal(report.changed[0]!.newRule, "memory-put");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 0 when the new policy is the one that recorded the decisions", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, basePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
        { id: "put-1", tool: "memory.put", brain: "brain-1", scopes: ["verax:memory"], at: at + 1 },
      ]);
      const policyFile = join(dir, "same.json");
      writeFileSync(policyFile, `${JSON.stringify(basePolicy)}\n`);
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, ran.stderr);
      assert.equal(treeDigest(dir), before);
      const report = JSON.parse(ran.stdout) as { unchanged: number; changes: Record<string, number>; skipped: unknown[]; changed: unknown[] };
      assert.equal(report.unchanged, 2);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.skipped, []);
      assert.doesNotMatch(ran.stdout, /"from"/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts a rule that needs arguments the record does not keep as not rehearsable", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, spendPolicy, [
        {
          id: "spend-1",
          tool: "spend",
          brain: "brain-1",
          scopes: ["verax:spend"],
          at,
          decision: "defer",
          reason: "approval-required",
        },
      ]);
      const policyFile = join(dir, "spend.json");
      writeFileSync(policyFile, `${JSON.stringify(spendPolicy)}\n`);
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      assert.equal(treeDigest(dir), before);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [ARGUMENT_REASON]: 1 });
      assert.equal(report.skipped.length, 1);
      assert.equal(report.skipped[0]!.id, "spend-1");
      assert.equal(report.skipped[0]!.reason, ARGUMENT_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("filters with --since and --brain the way the command documents", async () => {
    const dir = tempDir();
    try {
      const now = Date.now();
      writeState(dir, basePolicy, [
        { id: "get-old", tool: "memory.get", brain: "brain-a", scopes: ["verax:read"], at: now - 2 * 60 * 60 * 1000 },
        { id: "put-new", tool: "memory.put", brain: "brain-b", scopes: ["verax:memory"], at: now - 60_000 },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(denyPutPolicy)}\n`);

      const recent = await run(["policy", "rehearse", "--policy", policyFile, "--since", "30m", "--json", dir]);
      assert.equal(recent.status, 1, recent.stderr);
      const recentReport = JSON.parse(recent.stdout) as { unchanged: number; changed: { id: string }[]; skipped: unknown[] };
      assert.equal(recentReport.unchanged, 0);
      assert.deepEqual(recentReport.skipped, []);
      assert.deepEqual(recentReport.changed.map((row) => row.id), ["put-new"]);

      const olderBrain = await run(["policy", "rehearse", "--policy", policyFile, "--brain", "brain-a", "--json", dir]);
      assert.equal(olderBrain.status, 0, olderBrain.stderr);
      const olderReport = JSON.parse(olderBrain.stdout) as { unchanged: number; changed: unknown[]; skipped: unknown[] };
      assert.equal(olderReport.unchanged, 1);
      assert.deepEqual(olderReport.changed, []);
      assert.deepEqual(olderReport.skipped, []);

      const neither = await run([
        "policy",
        "rehearse",
        "--policy",
        policyFile,
        "--since",
        "30m",
        "--brain",
        "brain-a",
        "--json",
        dir,
      ]);
      assert.equal(neither.status, 0, neither.stderr);
      const neitherReport = JSON.parse(neither.stdout) as { unchanged: number; changed: unknown[]; skipped: unknown[] };
      assert.equal(neitherReport.unchanged, 0);
      assert.deepEqual(neitherReport.changed, []);
      assert.deepEqual(neitherReport.skipped, []);

      const bothWindows = await run([
        "policy",
        "rehearse",
        "--policy",
        policyFile,
        "--since",
        "3h",
        "--brain",
        "brain-b",
        "--json",
        dir,
      ]);
      assert.equal(bothWindows.status, 1, bothWindows.stderr);
      const bothReport = JSON.parse(bothWindows.stdout) as { unchanged: number; changed: { id: string }[] };
      assert.equal(bothReport.unchanged, 0);
      assert.deepEqual(bothReport.changed.map((row) => row.id), ["put-new"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 2 with the parser's message when the new policy is malformed", async () => {
    const dir = tempDir();
    try {
      writeState(dir, basePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: 1 },
      ]);
      const policyFile = join(dir, "bad.json");
      writeFileSync(policyFile, `${JSON.stringify({ version: 1, default: "deny", rules: [], note: true })}\n`);
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, dir]);
      assert.equal(ran.status, 2, ran.stdout);
      assert.match(ran.stderr, /policy-unknown-key:note/);
      assert.equal(ran.stdout, "");
      assert.equal(treeDigest(dir), before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 2 on a usage error, a bad duration, a missing directory, and a decision line that is not JSON", async () => {
    const missing = await run(["policy", "rehearse", join(tmpdir(), "verax-rehearse-missing")]);
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /usage: verax policy rehearse/);

    const help = await run(["policy", "rehearse", "--help"]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /Exit 0/);
    assert.match(help.stdout, /Exit 1/);
    assert.match(help.stdout, /Exit 2/);
    assert.match(help.stdout, /says nothing about calls that were never made/);

    const dir = tempDir();
    try {
      writeState(dir, basePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: 1 },
      ]);
      const policyFile = join(dir, "same.json");
      writeFileSync(policyFile, `${JSON.stringify(basePolicy)}\n`);
      const badDuration = await run(["policy", "rehearse", "--policy", policyFile, "--since", "yesterday", dir]);
      assert.equal(badDuration.status, 2);
      assert.match(badDuration.stderr, /duration needs ms, s, m or h/);

      const absent = await run(["policy", "rehearse", "--policy", policyFile, join(dir, "no-such")]);
      assert.equal(absent.status, 2);
      assert.match(absent.stderr, /cannot read state directory/);

      writeFileSync(join(dir, "decisions.jsonl"), "{not json\n");
      const before = treeDigest(dir);
      const broken = await run(["policy", "rehearse", "--policy", policyFile, dir]);
      assert.equal(broken.status, 2, broken.stdout);
      assert.match(broken.stderr, /not JSON/);
      assert.equal(readFileSync(join(dir, "decisions.jsonl"), "utf8"), "{not json\n");
      assert.equal(treeDigest(dir), before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
