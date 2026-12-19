/**
 * MUST-DP-6 on the report paths: verify refuses a ledger line with a repeated
 * member name (`json-duplicate-key`). The approval, control and report readers
 * parse the same lines on their own, so they leave such a line out instead of
 * reading the last value `JSON.parse` keeps.
 */
import { strict as assert } from "node:assert";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { readLines, verifyApprovalSignatures } from "../packages/body/src/approval-signature.ts";
import { verifyControlSignatures } from "../packages/body/src/control-signature.ts";
import { readDecisionRecords } from "../packages/body/src/report-cli.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const goldenSrc = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden");
const approvalVector = join(root, "test-vectors", "v1", "fail-approval-signature");

function repeatOnLine(path: string, index: number): void {
  const lines = readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
  lines[index] = withRepeatedMember(lines[index]!);
  writeFileSync(path, `${lines.join("\n")}\n`);
}

function withRepeatedMember(line: string): string {
  assert.ok(line.startsWith("{"));
  return `{"ref":"first","ref":"second",${line.slice(1)}`;
}

describe("report readers and repeated member names", () => {
  it("readLines leaves out a line with a repeated member name, also when the name is escaped", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-lines-"));
    const path = join(dir, "decisions.jsonl");
    writeFileSync(
      path,
      ['{"a":1}', '{"a":1,"a":2}', '{"deciderId":"x","decider\\u0049d":"y"}', '{"b":{"c":1,"c":2}}', '{"d":2}', ""].join("\n"),
    );
    assert.deepEqual(readLines(path), ['{"a":1}', '{"d":2}']);
  });

  it("readDecisionRecords does not read a decision line with a repeated member name", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-report-"));
    cpSync(goldenSrc, dir, { recursive: true });
    const intact = readDecisionRecords(dir).length;
    assert.ok(intact > 1);
    const path = join(dir, "decisions.jsonl");
    const lines = readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
    lines[0] = withRepeatedMember(lines[0]!);
    writeFileSync(path, `${lines.join("\n")}\n`);
    assert.equal(readDecisionRecords(dir).length, intact - 1);
  });

  it("an approval check that left a line out does not pass: the failed approval's inputs line repeated a member", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-approval-"));
    cpSync(join(approvalVector, "ledger"), dir, { recursive: true });
    const credentialsFile = join(approvalVector, "pins", "operator-credentials.json");
    const before = await verifyApprovalSignatures(dir, { credentialsFile });
    assert.equal(before.ok, false);
    assert.equal(before.signedFailed, 1);
    assert.equal(before.unreadLines, 0);
    repeatOnLine(join(dir, "inputs.jsonl"), 1);
    const after = await verifyApprovalSignatures(dir, { credentialsFile });
    assert.equal(after.unreadLines, 1);
    assert.equal(after.ok, false);
    assert.match(after.line, /\| unread-lines 1$/);
  });

  it("a control check that left a decision line out does not pass", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-control-"));
    cpSync(join(approvalVector, "ledger"), dir, { recursive: true });
    const credentialsFile = join(approvalVector, "pins", "operator-credentials.json");
    const before = await verifyControlSignatures(dir, { credentialsFile });
    assert.equal(before.ok, true);
    assert.equal(before.unreadLines, 0);
    repeatOnLine(join(dir, "decisions.jsonl"), 0);
    const after = await verifyControlSignatures(dir, { credentialsFile });
    assert.equal(after.unreadLines, 1);
    assert.equal(after.ok, false);
    assert.match(after.line, /\| unread-lines 1$/);
  });
});
