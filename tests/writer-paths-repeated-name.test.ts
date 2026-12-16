/**
 * The paths that write or sign keep reading a line with a repeated member
 * name as they did: `JSON.parse` keeps the last value, and what they write
 * from it is unchanged here. The report paths read the same files through
 * their own checked readers. Each test uses a line whose last value changes
 * what the path would write if the line were left out, and pins what it
 * reads or writes.
 */
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { canonical } from "@cedulon/core";

import { anchorsPath, readAnchors } from "../packages/proxy/src/anchors.ts";
import { loadApprovalsFromDir } from "../packages/proxy/src/approvals.ts";
import { FileInputsLog } from "../packages/proxy/src/inputs.ts";
import { readJsonlTail } from "../packages/proxy/src/jsonl-tail.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadDecisionRequestHashesFromDir, loadSignedForwardedHashesFromDir } from "../packages/proxy/src/reconcile.ts";
import { ALARM_HISTORY, deliveredAlarmIds } from "../packages/body/src/alarm-outbox.ts";
import { pendingAnchors } from "../packages/body/src/anchor-cli.ts";
import { historyTail, readHalt } from "../packages/body/src/halt.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const goldenSrc = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden");

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-writer-${label}-`));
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

function sha256(bytes: Buffer | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** inputs.jsonl line 1 with a junk `inputs` first and its own last: the last one is what hashes to the decision. */
function repeatInputsOnFirstLine(dir: string): { ref: string; inputs: unknown } {
  const path = join(dir, "inputs.jsonl");
  const lines = fileLines(path);
  const own = JSON.parse(lines[0]!) as { ref: string; inputs: unknown };
  lines[0] = `{"ref":"${own.ref}","inputs":{"junk":true},"inputs":${JSON.stringify(own.inputs)}}`;
  writeLines(path, lines);
  return own;
}

/**
 * sha256 of the index the writer builds when it opens the golden ledger with
 * inputs line 1 repeating `inputs`, as the base tree writes it. Measured on
 * the base tree with this test.
 */
const INDEX_SHA256_ON_BASE = "3211612041f2a98b7c89d5f4161216b794a8a3096249840c4baf465753b2c066";

describe("write and sign paths read a repeated-member line as before", () => {
  it("the index the writer rebuilds is byte for byte the base tree's", () => {
    const dir = goldenCopy("index");
    const own = repeatInputsOnFirstLine(dir);
    new FileLedger(dir).close();
    const index = readFileSync(join(dir, "index.jsonl"));
    const row = index
      .toString("utf8")
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => JSON.parse(line) as { ref: string; tenantRef: string })
      .find((line) => line.ref === own.ref);
    // The writer read the line's last value: the alias of the row the decision names.
    assert.ok(row && row.tenantRef !== "", index.toString("utf8"));
    assert.equal(sha256(index), INDEX_SHA256_ON_BASE);
  });

  it("the inputs log the proxy, the syncs and the taint rebuild read keeps the last value", async () => {
    const dir = goldenCopy("inputs-log");
    const own = repeatInputsOnFirstLine(dir);
    const log = new FileInputsLog(dir);
    assert.deepEqual(await log.get(own.ref), own.inputs);
    const hash = sha256(canonical(own.inputs));
    assert.deepEqual(await log.getMatching(own.ref, hash), own.inputs);
    assert.deepEqual((await log.readIndex()).get(`${hash}:${own.ref}`), own.inputs);
  });

  it("the approval path's decision and inputs loaders keep the last value", () => {
    const dir = goldenCopy("approval-bound");
    const own = repeatInputsOnFirstLine(dir);
    const decisions = join(dir, "decisions.jsonl");
    const lines = fileLines(decisions);
    const first = JSON.parse(lines[0]!) as { claims: { ref: string; requestHash: string } };
    assert.equal(first.claims.ref, own.ref);
    lines[0] = `{"claims":{"ref":"${own.ref}","requestHash":"junk"},${lines[0]!.slice(1)}`;
    writeLines(decisions, lines);
    assert.equal(loadDecisionRequestHashesFromDir(dir).get(own.ref), first.claims.requestHash);
    // The last value hashes to the decision, so the row is found and, having
    // no forwardedHash, names none. Left out, the ref would map to null.
    assert.equal(loadSignedForwardedHashesFromDir(dir).has(own.ref), false);
  });

  it("the approval write path's approvals read keeps the last value", () => {
    const dir = tempDir("approvals");
    const row = { ref: "a1", status: "pending", tool: "t", requestHash: "h", createdAtMs: 1 };
    writeLines(join(dir, "approvals.jsonl"), [`{"status":"expired",${JSON.stringify(row).slice(1)}`]);
    assert.deepEqual(loadApprovalsFromDir(dir).map((r) => r.status), ["pending"]);
  });

  it("the witness's anchor read keeps the last value, so it registers nothing twice", () => {
    const dir = tempDir("anchors");
    const coseHex = (JSON.parse(fileLines(join(goldenSrc, "effects.jsonl"))[0]!) as { attestation: { coseHex: string } })
      .attestation.coseHex;
    writeLines(join(dir, "checkpoints.jsonl"), [JSON.stringify({ claims: { treeSize: 1 }, coseHex })]);
    const before = pendingAnchors(dir, "svc");
    assert.equal(before.pending.length, 1);
    const hash = before.pending[0]!;
    const row = {
      v: 1,
      route: "register",
      service: "svc",
      checkpointHash: hash,
      entryHash: "b".repeat(64),
      leafIndex: 0,
      treeSize: 1,
      receiptB64: "AA==",
      atMs: 1,
    };
    writeLines(anchorsPath(dir), [`{"service":"other",${JSON.stringify(row).slice(1)}`]);
    assert.deepEqual(readAnchors(dir).problems, []);
    assert.deepEqual(pendingAnchors(dir, "svc"), { pending: [], problems: [] });
  });

  it("the alarm delivery read keeps the last value, so a delivered alarm is not sent again", () => {
    const dir = tempDir("alarm");
    const id = "0f0e0d0c-0b0a-4908-8706-050403020100";
    writeLines(join(dir, ALARM_HISTORY), [`{"eventId":"junk","eventId":"${id}"}`]);
    assert.deepEqual([...deliveredAlarmIds(dir)], [id]);
  });

  it("the halt history: the tail hash is of the raw line, and the halted state comes from the switch", () => {
    const dir = tempDir("halt");
    const line = `{"action":"resume","action":"halt","atMs":5,"by":"op","via":"cli"}`;
    writeLines(join(dir, "halt-history.jsonl"), [line]);
    assert.equal(historyTail(dir), sha256(canonical(line)));
    writeFileSync(join(dir, "halted"), "");
    assert.deepEqual(readHalt(dir), { halted: true, since: { action: "halt", atMs: 5, by: "op", via: "cli" } });
  });

  it("the tail reader the writer calls parses every line, as before", async () => {
    const path = join(tempDir("tail"), "rows.jsonl");
    writeLines(path, ['{"i":1}', '{"i":2,"i":9}']);
    assert.deepEqual(await readJsonlTail(path, () => "take"), [{ i: 1 }, { i: 9 }]);
  });
});
