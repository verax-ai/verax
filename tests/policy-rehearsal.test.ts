import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { describe, it } from "node:test";

import { createProxy, FileLedger, loadPolicy, sha256Canonical, terminalText } from "@verax-ai/proxy";

import { runCli } from "../packages/body/src/cli.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { persistPolicySnapshot } from "../packages/body/src/policy-store.ts";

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
const DISK_REASON = "the policy's disk limit depends on free space the record does not keep";
const DEPTH_REASON = "the policy's data-class depth check depends on arguments the record does not keep";
const TIME_REASON = "the record's timestamp is outside -8.64e15..8.64e15";
const SNAPSHOT_REASON = "the recorded policy snapshot is missing or unreadable, so the disk limit cannot be compared";
const TENANT_GATE_REASON =
  "the tenant gate can still refuse memory.get or audit.explain with tenant-mismatch, and it reads arguments the record does not keep";

const denyAllPolicy = {
  version: 1,
  default: "deny",
  rules: [] as [],
};

const ratePolicy = {
  version: 1,
  default: "deny",
  limits: { ratePerMinute: 1000 },
  rules: [
    { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
  ],
};

const egressPolicy = {
  version: 1,
  default: "deny",
  egress: ["mail.example"],
  rules: [
    {
      id: "message-send",
      tool: "message.send",
      requires: ["verax:act"],
      text: "Sending a message needs the act scope.",
      egress: true,
    },
  ],
};

const tightDiskPolicy = {
  version: 1,
  default: "deny",
  limits: { diskFreeBytes: 1 },
  rules: [
    { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
  ],
};

const looseDiskPolicy = {
  version: 1,
  default: "deny",
  limits: { diskFreeBytes: 134_217_728 },
  rules: [
    { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
  ],
};

const hugeDiskPolicy = {
  version: 1,
  default: "deny",
  limits: { diskFreeBytes: 2 ** 50 },
  rules: [
    { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
  ],
};

const openGetPolicy = {
  version: 1,
  default: "deny",
  rules: [{ id: "memory-get", tool: "memory.get", requires: [], text: "Reading memory." }],
};

const holdExplainPolicy = {
  version: 1,
  default: "deny",
  rules: [
    {
      id: "audit-explain",
      tool: "audit.explain",
      requires: [],
      mode: "approve",
      text: "Explaining a decision waits for an operator.",
    },
  ],
};

const explainScopePolicy = {
  version: 1,
  default: "deny",
  rules: [
    {
      id: "audit-explain",
      tool: "audit.explain",
      requires: ["verax:read"],
      text: "Reading an explanation needs the read scope.",
    },
  ],
};

const openPutPolicy = {
  version: 1,
  default: "deny",
  rules: [{ id: "memory-put", tool: "memory.put", requires: [], text: "Writing memory." }],
};

function nestedArguments(levels: number): Record<string, unknown> {
  let value: unknown = "leaf";
  for (let i = 0; i < levels; i += 1) value = { n: value };
  return value as Record<string, unknown>;
}

function nestedJson(levels: number): string {
  let text = "0";
  for (let i = 0; i < levels; i += 1) text = `{"n":${text}}`;
  return text;
}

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
      const otherSpend = {
        version: 1,
        default: "deny",
        rules: [
          {
            id: "spend-cap",
            tool: "spend",
            requires: ["verax:spend"],
            mode: "approve",
            text: "A larger payment waits for an operator.",
            spend: { maxAmountMinor: 2000, currency: "USD", payees: ["shop"] },
          },
        ],
      };
      writeFileSync(policyFile, `${JSON.stringify(otherSpend)}\n`);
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

  it("does not call a 70-deep allow unchanged when the new policy names data classes", async () => {
    const recorded = {
      version: 1,
      default: "deny",
      rules: [
        { id: "memory-get", tool: "memory.get", requires: ["verax:read"], text: "Reading memory needs the read scope." },
      ],
    };
    const next = {
      version: 2,
      default: "deny",
      dataClasses: { email: "allow" },
      rules: recorded.rules,
    };
    const deepArgs = nestedArguments(70);
    const principal = { brain: "brain-1", scopes: new Set(["verax:read"]) };
    const dir = tempDir();
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir);
    try {
      let clock = Date.UTC(2026, 10, 27, 12, 0, 0);
      let n = 0;
      const proxy = createProxy({
        policy: loadPolicy(recorded),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger,
        now: () => clock++,
        nonce: () => `n${n++}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const deep = await proxy.call({ name: "memory.get", arguments: deepArgs }, principal);
      const shallow = await proxy.call({ name: "memory.get", arguments: { id: "item" } }, principal);
      assert.equal(deep.content[0]?.text, "ok");
      assert.equal(shallow.content[0]?.text, "ok");
      const decisions = await ledger.decisions();
      assert.equal(decisions.length, 2);
      assert.deepEqual(
        decisions.map((row) => row.claims.reasonCode),
        ["allow", "allow"],
      );
    } finally {
      ledger.close();
    }

    const denyDir = tempDir();
    const denyLedger = new FileLedger(denyDir);
    try {
      const denyProxy = createProxy({
        policy: loadPolicy(next),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger: denyLedger,
        now: () => Date.UTC(2026, 10, 27, 12, 0, 0),
        nonce: () => "deep-v2",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const refused = await denyProxy.call({ name: "memory.get", arguments: deepArgs }, principal);
      assert.match(refused.content[0]?.text ?? "", /^denied:data-class-unscanned:/);
    } finally {
      denyLedger.close();
      rmSync(denyDir, { recursive: true, force: true });
    }

    try {
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(next)}\n`);
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      assert.equal(treeDigest(dir), before);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: { reason: string }[];
      };
      assert.equal(report.unchanged, 0);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [DEPTH_REASON]: 2 });
      assert.equal(report.skipped.length, 2);
      assert.deepEqual(
        report.skipped.map((row) => row.reason),
        [DEPTH_REASON, DEPTH_REASON],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names the recorded rule when the old policy had a rate limit", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, ratePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(denyAllPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 1, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        changed: { from: string; rule: string | null; to: string; newRule: string | null; tool: string }[];
      };
      assert.equal(report.changed.length, 1);
      assert.equal(report.changed[0]!.tool, "memory.get");
      assert.equal(report.changed[0]!.from, "allow");
      assert.equal(report.changed[0]!.rule, "memory-get");
      assert.equal(report.changed[0]!.to, "deny");
      assert.equal(report.changed[0]!.newRule, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names the recorded rule for a spend record the new policy denies", async () => {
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
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(denyAllPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 1, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        changed: { from: string; rule: string | null; to: string; newRule: string | null; tool: string }[];
      };
      assert.equal(report.changed.length, 1);
      assert.equal(report.changed[0]!.tool, "spend");
      assert.equal(report.changed[0]!.from, "held");
      assert.equal(report.changed[0]!.rule, "spend-cap");
      assert.equal(report.changed[0]!.to, "deny");
      assert.equal(report.changed[0]!.newRule, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names the recorded rule for an egress record the new policy denies", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, egressPolicy, [
        { id: "send-1", tool: "message.send", brain: "brain-1", scopes: ["verax:act"], at },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(denyAllPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 1, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        changed: { from: string; rule: string | null; to: string; newRule: string | null; tool: string }[];
      };
      assert.equal(report.changed.length, 1);
      assert.equal(report.changed[0]!.tool, "message.send");
      assert.equal(report.changed[0]!.from, "allow");
      assert.equal(report.changed[0]!.rule, "message-send");
      assert.equal(report.changed[0]!.to, "deny");
      assert.equal(report.changed[0]!.newRule, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts a timestamp outside -8.64e15..8.64e15 as not rehearsable and does not throw", async () => {
    const dir = tempDir();
    try {
      writeState(dir, basePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: 1e16 },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(denyAllPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      assert.equal(ran.stderr, "");
      assert.doesNotMatch(ran.stdout, /RangeError|Invalid time value|    at /);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changed: unknown[];
        notRehearsable: Record<string, number>;
        skipped: { id: string; time: string | null; reason: string }[];
      };
      assert.equal(report.unchanged, 0);
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [TIME_REASON]: 1 });
      assert.equal(report.skipped.length, 1);
      assert.equal(report.skipped[0]!.id, "get-1");
      assert.equal(report.skipped[0]!.time, null);
      assert.equal(report.skipped[0]!.reason, TIME_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 2 with one line when an inputs row is nested 6000 levels", async () => {
    const dir = tempDir();
    try {
      writeState(dir, basePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: 1 },
      ]);
      const nest = nestedJson(6000);
      writeFileSync(
        join(dir, "inputs.jsonl"),
        `{"ref":"get-1","inputs":{"principal":{"brain":"brain-1","scopes":["verax:read"]},"inputs":[],"nest":${nest}}}\n`,
      );
      const policyFile = join(dir, "same.json");
      writeFileSync(policyFile, `${JSON.stringify(basePolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, dir]);
      assert.equal(ran.status, 2, ran.stdout);
      assert.equal(ran.stdout, "");
      assert.equal(ran.stderr, "Maximum call stack size exceeded\n");
      assert.equal(ran.stderr.trim().split(/\r?\n/).length, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a policy file with a duplicate rules key", async () => {
    const dir = tempDir();
    try {
      writeState(dir, basePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: 1 },
      ]);
      const policyFile = join(dir, "dup.json");
      writeFileSync(
        policyFile,
        `{"version":1,"default":"deny","rules":[],"rules":${JSON.stringify(basePolicy.rules)}}\n`,
      );
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, dir]);
      assert.equal(ran.status, 2, ran.stdout);
      assert.equal(ran.stdout, "");
      assert.match(ran.stderr, /json-duplicate-key/);
      assert.equal(treeDigest(dir), before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts an allow as not rehearsable when the new disk limit is higher", async () => {
    const dir = tempDir();
    try {
      assert.equal(loadPolicy(tightDiskPolicy).limits.diskFreeBytes, 1);
      assert.equal(loadPolicy(basePolicy).limits.diskFreeBytes, 67_108_864);
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, tightDiskPolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(basePolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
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
      assert.deepEqual(report.notRehearsable, { [DISK_REASON]: 1 });
      assert.equal(report.skipped[0]!.id, "get-1");
      assert.equal(report.skipped[0]!.reason, DISK_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    const looser = tempDir();
    try {
      writeState(looser, looseDiskPolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: Date.UTC(2026, 10, 27, 12, 0, 0) },
      ]);
      const policyFile = join(looser, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(basePolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", looser]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as { unchanged: number; skipped: unknown[]; changed: unknown[] };
      assert.equal(report.unchanged, 1);
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.skipped, []);
    } finally {
      rmSync(looser, { recursive: true, force: true });
    }
  });

  it("counts an allow as not rehearsable when the recorded policy snapshot is gone", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, tightDiskPolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
      ]);
      rmSync(join(dir, "policies", `${loadPolicy(tightDiskPolicy).hash}.json`));
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(basePolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0, ran.stdout);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [SNAPSHOT_REASON]: 1 });
      assert.equal(report.skipped[0]!.id, "get-1");
      assert.equal(report.skipped[0]!.reason, SNAPSHOT_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts an allow as not rehearsable when the recorded policy snapshot is broken", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, tightDiskPolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
      ]);
      const snap = join(dir, "policies", `${loadPolicy(tightDiskPolicy).hash}.json`);
      writeFileSync(snap, "{\n");
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(basePolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      assert.equal(readFileSync(snap, "utf8"), "{\n");
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0, ran.stdout);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [SNAPSHOT_REASON]: 1 });
      assert.equal(report.skipped[0]!.id, "get-1");
      assert.equal(report.skipped[0]!.reason, SNAPSHOT_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts an allow as not rehearsable when the snapshot is gone and the new disk limit is 2^50", async () => {
    const dir = tempDir();
    try {
      assert.equal(loadPolicy(hugeDiskPolicy).limits.diskFreeBytes, 2 ** 50);
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, tightDiskPolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
      ]);
      rmSync(join(dir, "policies", `${loadPolicy(tightDiskPolicy).hash}.json`));
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(hugeDiskPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0, ran.stdout);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [SNAPSHOT_REASON]: 1 });
      assert.equal(report.skipped[0]!.id, "get-1");
      assert.equal(report.skipped[0]!.reason, SNAPSHOT_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts a rate-limited policy's own ledger as unchanged", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, ratePolicy, [
        { id: "get-1", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at },
        { id: "get-2", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: at + 1 },
        { id: "get-3", tool: "memory.get", brain: "brain-1", scopes: ["verax:read"], at: at + 2 },
        {
          id: "put-1",
          tool: "memory.put",
          brain: "brain-1",
          scopes: ["verax:memory"],
          at: at + 3,
          decision: "deny",
          reason: "no-rule",
        },
        {
          id: "get-4",
          tool: "memory.get",
          brain: "brain-1",
          scopes: [],
          at: at + 4,
          decision: "deny",
          reason: "scope-missing",
        },
      ]);
      const policyFile = join(dir, "same.json");
      writeFileSync(policyFile, `${JSON.stringify(ratePolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: unknown[];
      };
      assert.equal(report.unchanged, 5, ran.stdout);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.skipped, []);
      assert.deepEqual(report.notRehearsable, {});
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts a memory.get deny as not rehearsable when the new policy drops the scope", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, basePolicy, [
        {
          id: "get-1",
          tool: "memory.get",
          brain: "brain-1",
          scopes: [],
          at,
          decision: "deny",
          reason: "scope-missing",
        },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(openGetPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0, ran.stdout);
      assert.deepEqual(report.changes, {}, ran.stdout);
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [TENANT_GATE_REASON]: 1 });
      assert.equal(report.skipped[0]!.id, "get-1");
      assert.equal(report.skipped[0]!.reason, TENANT_GATE_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    const putDir = tempDir();
    try {
      writeState(putDir, basePolicy, [
        {
          id: "put-1",
          tool: "memory.put",
          brain: "brain-1",
          scopes: [],
          at: Date.UTC(2026, 10, 27, 12, 0, 0),
          decision: "deny",
          reason: "scope-missing",
        },
      ]);
      const policyFile = join(putDir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(openPutPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", putDir]);
      assert.equal(ran.status, 1, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        skipped: unknown[];
        changed: { tool: string; from: string; to: string }[];
      };
      assert.equal(report.unchanged, 0);
      assert.deepEqual(report.changes, { "deny -> allow": 1 });
      assert.deepEqual(report.skipped, []);
      assert.equal(report.changed[0]!.tool, "memory.put");
      assert.equal(report.changed[0]!.from, "deny");
      assert.equal(report.changed[0]!.to, "allow");
    } finally {
      rmSync(putDir, { recursive: true, force: true });
    }
  });

  it("counts an audit.explain deny as not rehearsable when the new policy would hold it", async () => {
    const dir = tempDir();
    try {
      const at = Date.UTC(2026, 10, 27, 12, 0, 0);
      writeState(dir, explainScopePolicy, [
        {
          id: "explain-1",
          tool: "audit.explain",
          brain: "brain-1",
          scopes: [],
          at,
          decision: "deny",
          reason: "scope-missing",
        },
      ]);
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(holdExplainPolicy)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: unknown[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0, ran.stdout);
      assert.deepEqual(report.changes, {}, ran.stdout);
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [TENANT_GATE_REASON]: 1 });
      assert.equal(report.skipped[0]!.id, "explain-1");
      assert.equal(report.skipped[0]!.reason, TENANT_GATE_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not name a rule when a data-class depth check can refuse before it", async () => {
    const recorded = {
      version: 1,
      default: "deny",
      rules: [{ id: "old-put", tool: "memory.put", requires: [], text: "Writing memory." }],
    };
    const next = {
      version: 2,
      default: "deny",
      dataClasses: { email: "allow" },
      rules: [{ id: "new-put", tool: "memory.put", requires: ["absent"], text: "Writing memory needs a scope." }],
    };
    const principal = { brain: "brain-1", scopes: new Set<string>() };
    const levels = [64, 65, 70];
    const dir = tempDir();
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir);
    try {
      persistPolicySnapshot(dir, loadPolicy(recorded).hash, recorded);
      let clock = Date.UTC(2026, 10, 27, 12, 0, 0);
      let n = 0;
      const proxy = createProxy({
        policy: loadPolicy(recorded),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger,
        now: () => clock++,
        nonce: () => `depth-${n++}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      for (const level of levels) {
        const allowed = await proxy.call({ name: "memory.put", arguments: nestedArguments(level) }, principal);
        assert.equal(allowed.content[0]?.text, "ok");
      }
      const decisions = await ledger.decisions();
      assert.deepEqual(
        decisions.map((row) => row.claims.reasonCode),
        ["allow", "allow", "allow"],
      );
    } finally {
      ledger.close();
    }

    const ruled = loadPolicy(next).evaluate({ name: "memory.put", arguments: nestedArguments(64) }, principal);
    assert.equal(ruled.decision, "deny");
    assert.equal(ruled.reasonCode, "scope-missing");
    assert.equal(ruled.rule, "new-put");

    for (const level of levels) {
      const denyDir = tempDir();
      const denyLedger = new FileLedger(denyDir);
      try {
        const denyProxy = createProxy({
          policy: loadPolicy(next),
          recordSigner: signers.recordSigner,
          effectSigner: signers.effectSigner,
          ledger: denyLedger,
          now: () => Date.UTC(2026, 10, 27, 12, 0, 0),
          nonce: () => `live-${level}`,
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        const refused = await denyProxy.call({ name: "memory.put", arguments: nestedArguments(level) }, principal);
        const text = refused.content[0]?.text ?? "";
        if (level === 64) assert.match(text, /^denied:scope-missing:/);
        else assert.match(text, /^denied:data-class-unscanned:/);
      } finally {
        denyLedger.close();
        rmSync(denyDir, { recursive: true, force: true });
      }
    }

    try {
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(next)}\n`);
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      assert.equal(treeDigest(dir), before);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: { newRule: string | null }[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [DEPTH_REASON]: 3 });
      assert.deepEqual(
        report.skipped.map((row) => row.reason),
        [DEPTH_REASON, DEPTH_REASON, DEPTH_REASON],
      );
      assert.deepEqual(
        report.skipped.map((row) => row.id),
        ["depth-0", "depth-1", "depth-2"],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not name a rule when a raised disk limit can refuse before it", async () => {
    const recorded = {
      version: 1,
      default: "deny",
      limits: { diskFreeBytes: 1 },
      rules: [{ id: "old-put", tool: "memory.put", requires: [], text: "Writing memory." }],
    };
    const next = {
      version: 1,
      default: "deny",
      limits: { diskFreeBytes: 1_000_000_000_000_000 },
      rules: [{ id: "new-put", tool: "memory.put", requires: ["absent"], text: "Writing memory needs a scope." }],
    };
    assert.equal(loadPolicy(recorded).limits.diskFreeBytes, 1);
    assert.equal(loadPolicy(next).limits.diskFreeBytes, 1_000_000_000_000_000);
    const principal = { brain: "brain-1", scopes: new Set<string>() };
    const dir = tempDir();
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir);
    try {
      persistPolicySnapshot(dir, loadPolicy(recorded).hash, recorded);
      const proxy = createProxy({
        policy: loadPolicy(recorded),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger,
        now: () => Date.UTC(2026, 10, 27, 12, 0, 0),
        nonce: () => "disk-allow",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const allowed = await proxy.call({ name: "memory.put", arguments: {} }, principal);
      assert.equal(allowed.content[0]?.text, "ok");
      const decisions = await ledger.decisions();
      assert.equal(decisions[0]?.claims.reasonCode, "allow");
    } finally {
      ledger.close();
    }

    const denyDir = tempDir();
    const denyLedger = new FileLedger(denyDir);
    try {
      const denyProxy = createProxy({
        policy: loadPolicy(next),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger: denyLedger,
        now: () => Date.UTC(2026, 10, 27, 12, 0, 0),
        nonce: () => "disk-live",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const refused = await denyProxy.call({ name: "memory.put", arguments: {} }, principal);
      assert.match(refused.content[0]?.text ?? "", /^denied:ledger-disk-low:/);
    } finally {
      denyLedger.close();
      rmSync(denyDir, { recursive: true, force: true });
    }

    try {
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(next)}\n`);
      const before = treeDigest(dir);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 0, `${ran.status} ${ran.stderr}${ran.stdout}`);
      assert.equal(treeDigest(dir), before);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        changes: Record<string, number>;
        notRehearsable: Record<string, number>;
        changed: { newRule: string | null }[];
        skipped: { id: string; reason: string }[];
      };
      assert.equal(report.unchanged, 0);
      assert.deepEqual(report.changes, {});
      assert.deepEqual(report.changed, []);
      assert.deepEqual(report.notRehearsable, { [DISK_REASON]: 1 });
      assert.equal(report.skipped.length, 1);
      assert.equal(report.skipped[0]!.id, "disk-allow");
      assert.equal(report.skipped[0]!.reason, DISK_REASON);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names scope-missing's rule for a 64-level call when the depth check does not run", async () => {
    const recorded = {
      version: 1,
      default: "deny",
      rules: [{ id: "old-put", tool: "memory.put", requires: [], text: "Writing memory." }],
    };
    const next = {
      version: 1,
      default: "deny",
      rules: [{ id: "new-put", tool: "memory.put", requires: ["absent"], text: "Writing memory needs a scope." }],
    };
    const principal = { brain: "brain-1", scopes: new Set<string>() };
    const args = nestedArguments(64);
    const dir = tempDir();
    const signers = loadOrCreateSigners(dir);
    const ledger = new FileLedger(dir);
    try {
      persistPolicySnapshot(dir, loadPolicy(recorded).hash, recorded);
      const proxy = createProxy({
        policy: loadPolicy(recorded),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger,
        now: () => Date.UTC(2026, 10, 27, 12, 0, 0),
        nonce: () => "level-64",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const allowed = await proxy.call({ name: "memory.put", arguments: args }, principal);
      assert.equal(allowed.content[0]?.text, "ok");
    } finally {
      ledger.close();
    }

    const denyDir = tempDir();
    const denyLedger = new FileLedger(denyDir);
    try {
      const denyProxy = createProxy({
        policy: loadPolicy(next),
        recordSigner: signers.recordSigner,
        effectSigner: signers.effectSigner,
        ledger: denyLedger,
        now: () => Date.UTC(2026, 10, 27, 12, 0, 0),
        nonce: () => "level-64-live",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const refused = await denyProxy.call({ name: "memory.put", arguments: args }, principal);
      assert.match(refused.content[0]?.text ?? "", /^denied:scope-missing:/);
    } finally {
      denyLedger.close();
      rmSync(denyDir, { recursive: true, force: true });
    }

    try {
      const policyFile = join(dir, "next.json");
      writeFileSync(policyFile, `${JSON.stringify(next)}\n`);
      const ran = await run(["policy", "rehearse", "--policy", policyFile, "--json", dir]);
      assert.equal(ran.status, 1, `${ran.status} ${ran.stderr}${ran.stdout}`);
      const report = JSON.parse(ran.stdout) as {
        unchanged: number;
        skipped: unknown[];
        changed: { from: string; rule: string | null; to: string; newRule: string | null; tool: string }[];
      };
      assert.equal(report.unchanged, 0);
      assert.deepEqual(report.skipped, []);
      assert.equal(report.changed.length, 1);
      assert.equal(report.changed[0]!.tool, "memory.put");
      assert.equal(report.changed[0]!.from, "allow");
      assert.equal(report.changed[0]!.rule, "old-put");
      assert.equal(report.changed[0]!.to, "deny");
      assert.equal(report.changed[0]!.newRule, "new-put");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
