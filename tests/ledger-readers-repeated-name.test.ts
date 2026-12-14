/**
 * MUST-DP-6 on the readers that state a result or collect values: verify
 * refuses a ledger line with a repeated member name (`json-duplicate-key`),
 * and `JSON.parse` would read its last value. Each reader here leaves such a
 * line out and counts it. A reader that states a result does not pass with a
 * line left out; on the same ledger without the line its result is what it
 * was. A log that decides what is allowed reads the stricter state.
 *
 * The new exports are read through namespace imports, so on a tree without
 * them only the tests that use them fail.
 */
import { strict as assert } from "node:assert";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import * as proxyIndex from "../packages/proxy/src/index.ts";
import * as checkpointsModule from "../packages/proxy/src/checkpoints.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { anchorsPath, readAnchors } from "../packages/proxy/src/anchors.ts";
import { spokenReason } from "../packages/proxy/src/spoken-reason.ts";
import { collectStoredHeaderRows } from "../packages/body/src/crypto-samples.ts";
import { runDoctor } from "../packages/body/src/doctor.ts";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { readWitnessPulse } from "../packages/body/src/health-extras.ts";
import { readStartSummary } from "../packages/body/src/heartbeat.ts";
import * as inputsRead from "../packages/body/src/inputs-read.ts";
import { runPolicy } from "../packages/body/src/policy-cli.ts";
import { runReconcile } from "../packages/body/src/reconcile-cli.ts";
import { isRevokedJti } from "../packages/body/src/revoke.ts";
import { auditExplain } from "../packages/body/src/tools/audit.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const goldenSrc = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden");

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-${label}-`));
}

function goldenCopy(label: string): string {
  const dir = tempDir(label);
  cpSync(goldenSrc, dir, { recursive: true });
  return dir;
}

function fileLines(path: string): string[] {
  return readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
}

function writeLines(path: string, lines: readonly string[]): void {
  writeFileSync(path, lines.map((line) => `${line}\n`).join(""));
}

/** The line keeps its own value last, so `JSON.parse` reads it as it was. */
function repeatRef(line: string): string {
  assert.ok(line.startsWith("{"));
  return `{"ref":"first","ref":"second",${line.slice(1)}`;
}

/** Copies of one ledger: intact, with line `index` repeating a member, and with that line removed. */
function threeLedgers(label: string, file: string, index: number): { intact: string; repeated: string; removed: string } {
  const intact = goldenCopy(`${label}-intact`);
  const repeated = goldenCopy(`${label}-repeated`);
  const removed = goldenCopy(`${label}-removed`);
  const lines = fileLines(join(intact, file));
  writeLines(join(repeated, file), lines.map((line, i) => (i === index ? repeatRef(line) : line)));
  writeLines(join(removed, file), lines.filter((_, i) => i !== index));
  return { intact, repeated, removed };
}

function io(): { out: string[]; write(s: string): void } {
  const out: string[] = [];
  return { out, write: (s: string) => void out.push(s) };
}

describe("readers that state a result leave out a line with a repeated member name", () => {
  it("reconcile: the decisions are read once for three maps, the line counts once, and the report does not pass", () => {
    const { intact, repeated, removed } = threeLedgers("reconcile", "decisions.jsonl", 1);
    const channel = join(tempDir("reconcile-channel"), "channel.jsonl");
    writeFileSync(channel, "");
    const run = (dir: string): { code: number; report: Record<string, unknown>; err: string } => {
      const out = join(tempDir("reconcile-out"), "report.json");
      let err = "";
      const code = runReconcile(["reconcile", dir, channel, "--out", out], (s) => (err += s));
      assert.ok(code === 0 || code === 1, err);
      return { code, report: JSON.parse(readFileSync(out, "utf8")) as Record<string, unknown>, err };
    };
    const before = run(intact);
    assert.equal(before.code, 0, before.err);
    assert.equal(before.report.unreadLines, undefined);
    const after = run(repeated);
    assert.equal(after.report.unreadLines, 1);
    assert.equal(after.code, 1);
    assert.match(after.err, /unread-lines 1/);
    const { unreadLines: _unread, ...rest } = after.report;
    assert.deepEqual(rest, run(removed).report);
  });

  it("explain: a repeated-member effect line is not read, counts once, and explain exits 1", async () => {
    const { intact, repeated, removed } = threeLedgers("explain", "effects.jsonl", 1);
    const explainAt = async (dir: string): Promise<{ code: number; text: string }> => {
      const stdout = io();
      const stderr = io();
      const code = await runExplain([dir, "n1"], stdout, stderr);
      return { code, text: stdout.out.join("") + stderr.out.join("") };
    };
    const before = await explainAt(intact);
    assert.equal(before.code, 0, before.text);
    assert.doesNotMatch(before.text, /unread-lines/);
    const after = await explainAt(repeated);
    assert.equal(after.code, 1, after.text);
    assert.equal(after.text, `${(await explainAt(removed)).text}unread-lines: 1\n`);
  });

  it("explain: a repeated-member inputs line counts once although explain looks up inputs more than once", async () => {
    const { intact, repeated } = threeLedgers("explain-inputs", "inputs.jsonl", 0);
    const before = io();
    assert.equal(await runExplain([intact, "n1"], before, before), 0, before.out.join(""));
    const after = io();
    assert.equal(await runExplain([repeated, "n1"], after, after), 1, after.out.join(""));
    assert.match(after.out.join(""), /^unread-lines: 1$/m);
  });

  it("policy rehearse: the line is left out, counted, and the rehearsal exits 1", () => {
    const { intact, repeated, removed } = threeLedgers("rehearse", "decisions.jsonl", 2);
    const store = JSON.parse(readFileSync(join(goldenSrc, "policy-store.json"), "utf8")) as Record<string, unknown>;
    const policyFile = join(tempDir("rehearse-policy"), "policy.json");
    writeFileSync(policyFile, JSON.stringify(Object.values(store)[0]));
    const rehearse = (dir: string, json: boolean): { code: number; text: string } => {
      const stdout = io();
      const stderr = io();
      const code = runPolicy(["rehearse", "--policy", policyFile, ...(json ? ["--json"] : []), dir], stdout, stderr);
      return { code, text: stdout.out.join("") + stderr.out.join("") };
    };
    const before = rehearse(intact, true);
    assert.equal(before.code, 0, before.text);
    assert.equal((JSON.parse(before.text) as { unreadLines?: number }).unreadLines, undefined);
    const after = rehearse(repeated, true);
    assert.equal(after.code, 1, after.text);
    const report = JSON.parse(after.text) as { unreadLines?: number };
    assert.equal(report.unreadLines, 1);
    const { unreadLines: _unread, ...rest } = report;
    assert.deepEqual(rest, JSON.parse(rehearse(removed, true).text));
    assert.match(rehearse(repeated, false).text, /^unread lines\t1$/m);
  });

  it("doctor: decisions read three times still count the line once, and doctor fails", () => {
    const { intact, repeated } = threeLedgers("doctor", "decisions.jsonl", 0);
    const before = runDoctor({ VERAX_STATE_DIR: intact }, []);
    assert.equal(before.find((c) => c.id === "ledger-lines"), undefined);
    const after = runDoctor({ VERAX_STATE_DIR: repeated }, []);
    const check = after.find((c) => c.id === "ledger-lines");
    assert.ok(check, JSON.stringify(after));
    assert.equal(check.level, "fail");
    assert.match(check.detail, /^1 ledger line\(s\) left out/);
    const without = (checks: typeof after) => checks.filter((c) => c.id !== "ledger-lines").map((c) => `${c.id}:${c.level}`);
    assert.deepEqual(without(after), without(before));
  });

  it("doctor: a repeated-member index line counts as a ledger line left out", () => {
    const dir = goldenCopy("doctor-index");
    new FileLedger(dir).close();
    const before = runDoctor({ VERAX_STATE_DIR: dir }, []);
    assert.equal(before.find((c) => c.id === "ledger-lines"), undefined);
    const index = join(dir, "index.jsonl");
    const lines = fileLines(index);
    writeLines(index, lines.map((line, i) => (i === 0 ? repeatRef(line) : line)));
    const check = runDoctor({ VERAX_STATE_DIR: dir }, []).find((c) => c.id === "ledger-lines");
    assert.ok(check);
    assert.match(check.detail, /^1 ledger line\(s\) left out/);
  });

  it("verify: a repeated-member index line is named json-duplicate-key and verify does not pass", async () => {
    const dir = goldenCopy("verify-index");
    new FileLedger(dir).close();
    const before = await verifyLedger(dir);
    assert.equal(before.ok, true, before.problems.join("; "));
    const index = join(dir, "index.jsonl");
    writeLines(index, fileLines(index).map((line, i) => (i === 0 ? repeatRef(line) : line)));
    const after = await verifyLedger(dir);
    assert.equal(after.ok, false);
    assert.deepEqual(
      after.problems.filter((p) => p.includes("index.jsonl")),
      [`json-duplicate-key: ${index} line 1`],
    );
  });

  it("verify and the period report read anchors with the check; the witness's read stays as it was", () => {
    const dir = tempDir("anchors");
    const row = { service: "s", checkpointHash: "a".repeat(64), entryId: "e1", receiptB64: "AA==", atMs: 1 };
    writeFileSync(anchorsPath(dir), `{"service":"other",${JSON.stringify(row).slice(1)}\n`);
    const checked = readAnchors(dir, { checkLines: true } as never);
    assert.deepEqual(checked.rows, []);
    assert.deepEqual(checked.problems, [`json-duplicate-key: ${anchorsPath(dir)} line 1`]);
  });

  it("crypto inventory: a sampled checkpoint line with a repeated member is not measured", () => {
    const dir = goldenCopy("crypto");
    const effect = JSON.parse(fileLines(join(dir, "effects.jsonl"))[0]!) as { attestation: { coseHex: string } };
    const coseHex = effect.attestation.coseHex;
    const sample = (line: string) => {
      writeFileSync(join(dir, "checkpoints.jsonl"), `${line}\n`);
      return collectStoredHeaderRows(dir).find((row) => row.id === "checkpoint-cose-alg.stored")!;
    };
    assert.equal(sample(JSON.stringify({ claims: {}, coseHex })).status, "measured");
    const repeated = sample(`{"coseHex":"zz","claims":{},"coseHex":"${coseHex}"}`);
    assert.equal(repeated.status, "error");
    assert.equal(repeated.reason, "json-duplicate-key");
  });

  it("verify's start rows: a repeated-member line is a named problem, not a start", () => {
    const dir = tempDir("starts");
    const start = { action: "start", atMs: 1000, pid: 7, prevBeatAtMs: null, gapMs: null };
    writeFileSync(join(dir, "starts.jsonl"), `${JSON.stringify(start)}\n`);
    const before = readStartSummary(dir);
    assert.equal(before.count, 1);
    assert.deepEqual(before.problems, []);
    writeFileSync(join(dir, "starts.jsonl"), `{"pid":8,${JSON.stringify(start).slice(1)}\n`);
    const after = readStartSummary(dir);
    assert.equal(after.count, 0);
    assert.deepEqual(after.problems, [`json-duplicate-key: ${join(dir, "starts.jsonl")} line 1`]);
  });
});

describe("logs that decide what is allowed read the stricter state", () => {
  it("revocation: a repeated-member line makes a token read as revoked", () => {
    const dir = tempDir("revoke");
    writeFileSync(join(dir, "revoked-jti.jsonl"), `${JSON.stringify({ jti: "gone" })}\n`);
    assert.equal(isRevokedJti(dir, "kept"), false);
    writeFileSync(join(dir, "revoked-jti.jsonl"), `{"jti":"kept","jti":"gone"}\n`);
    assert.equal(isRevokedJti(dir, "kept"), true);
  });

  it("tenant check: with an inputs line left out the owner is not named and audit.explain is refused", async () => {
    const dir = goldenCopy("tenant");
    const path = join(dir, "inputs.jsonl");
    const lines = fileLines(path);
    const own = JSON.parse(lines[0]!) as { ref: string; inputs: unknown };
    // A later row for the same ref: its first value names another tenant; its
    // last, which JSON.parse keeps, names the caller's, as the earlier row does.
    lines.push(`{"ref":"${own.ref}","inputs":{"principal":{"brain":"other-tenant"}},"inputs":${JSON.stringify(own.inputs)}}`);
    writeLines(path, lines);
    assert.deepEqual((await inputsRead.inputsOwner?.(dir, own.ref))?.owner, { brain: "brain-1" });
    assert.equal(await inputsRead.inputsPrincipal(dir, own.ref), null);
    const caller = { principal: { brain: "brain-1", scopes: ["verax:read"] }, stateDir: dir };
    const result = await auditExplain({ name: "audit.explain", arguments: { ref: own.ref } } as never, {} as never, undefined, caller as never);
    assert.equal(result.isError, true);
    assert.deepEqual(result.content, [{ type: "text", text: JSON.stringify({ error: spokenReason("tenant-mismatch") }) }]);
  });

  it("approvals for a report: a repeated-member line can take an approval away, not add one", () => {
    const load = (proxyIndex as Record<string, unknown>).loadReconcileLedgerFromDir as
      | ((dir: string, opts: { approvals: boolean }) => { approvals: { ref: string; status: string }[]; unreadLines: number })
      | undefined;
    assert.equal(typeof load, "function");
    const dir = tempDir("approvals");
    const pending = { ref: "a1", status: "pending", tool: "t", requestHash: "h", createdAtMs: 1 };
    writeLines(join(dir, "approvals.jsonl"), [
      JSON.stringify(pending),
      `{"status":"expired",${JSON.stringify({ ...pending, status: "approved", approvedAtMs: 2 }).slice(1)}`,
    ]);
    const read = load!(dir, { approvals: true });
    assert.deepEqual(read.approvals.map((row) => row.status), ["pending"]);
    assert.equal(read.unreadLines, 1);
  });
});

describe("readers that collect values leave the line out and hand the count over", () => {
  it("the inputs tail read does not use a line whose last value would match", async () => {
    const dir = goldenCopy("tail-inputs");
    const path = join(dir, "inputs.jsonl");
    const lines = fileLines(path);
    const decision = JSON.parse(fileLines(join(dir, "decisions.jsonl"))[0]!) as { claims: { ref: string; inputsHash: string } };
    const own = JSON.parse(lines[0]!) as { ref: string; inputs: unknown };
    assert.equal(own.ref, decision.claims.ref);
    const wanted = [{ claims: { ref: decision.claims.ref, inputsHash: decision.claims.inputsHash } }];
    assert.deepEqual(Object.keys(await inputsRead.matchingInputs(dir, wanted)), [own.ref]);
    lines[0] = `{"ref":"${own.ref}","inputs":{"junk":true},"inputs":${JSON.stringify(own.inputs)}}`;
    writeLines(path, lines);
    assert.deepEqual(await inputsRead.matchingInputs(dir, wanted), {});
    const counted = (inputsRead as Record<string, unknown>).matchingInputsCounted as
      | ((d: string, w: typeof wanted) => Promise<{ inputs: Record<string, unknown>; unreadLines: number }>)
      | undefined;
    assert.equal(typeof counted, "function");
    assert.deepEqual(await counted!(dir, wanted), { inputs: {}, unreadLines: 1 });
  });

  it("the checked tail reader leaves the line out and counts it; the line check says leave-out", async () => {
    const api = proxyIndex as Record<string, unknown>;
    assert.equal(typeof api.readLedgerTailLines, "function");
    assert.equal((api.ledgerLineVerdict as (line: string) => string)('{"a":1,"a":2}'), "leave-out");
    assert.equal((api.ledgerLineVerdict as (line: string) => string)('{"a":1}'), "use");
    const path = join(tempDir("tail"), "rows.jsonl");
    writeLines(path, ['{"i":1}', '{"i":2,"i":9}', '{"i":3}']);
    const tail = api.readLedgerTailLines as (p: string, v: () => "take") => Promise<{ rows: unknown[]; unread: number }>;
    assert.deepEqual(await tail(path, () => "take"), { rows: [{ i: 1 }, { i: 3 }], unread: 1 });
  });

  it("checkpoints for explain: the line is left out and counted", () => {
    const dir = tempDir("checkpoints");
    const row = { claims: { treeSize: 1 }, coseHex: "aa" };
    writeLines(join(dir, "checkpoints.jsonl"), [JSON.stringify(row), `{"coseHex":"bb",${JSON.stringify(row).slice(1)}`]);
    const loaded = checkpointsModule.loadCheckpoints(dir) as unknown as unknown[] & { unread?: number };
    assert.equal(loaded.length, 1);
    assert.equal(loaded.unread, 1);
  });

  it("the checked inputs log counts a line once over several lookups and does not use it", async () => {
    const Log = (proxyIndex as Record<string, unknown>).CheckedInputsLog as
      | (new (files: () => string[]) => { get(ref: string): Promise<unknown>; readIndex(): Promise<Map<string, unknown>>; unreadLines(): number })
      | undefined;
    assert.equal(typeof Log, "function");
    const path = join(tempDir("inputs-log"), "inputs.jsonl");
    writeLines(path, ['{"ref":"r1","inputs":{"v":1}}', '{"ref":"r1","inputs":{"v":2},"inputs":{"v":3}}']);
    const log = new Log!(() => [path]);
    assert.deepEqual(await log.get("r1"), { v: 1 });
    assert.equal((await log.readIndex()).size, 1);
    assert.equal(log.unreadLines(), 1);
  });

  it("the health pulse names no class when the newest status line repeats a member", () => {
    const dir = tempDir("pulse");
    const path = join(dir, "witness-status.jsonl");
    writeLines(path, ['{"atMs":1,"result":"self-fallback"}', '{"atMs":2,"result":"signed"}']);
    assert.deepEqual(readWitnessPulse(dir), { class: "same-org", atMs: 2 });
    writeLines(path, ['{"atMs":1,"result":"self-fallback"}', '{"atMs":2,"result":"self-fallback","result":"signed"}']);
    assert.equal(readWitnessPulse(dir), null);
  });
});
