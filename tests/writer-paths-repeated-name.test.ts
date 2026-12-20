/**
 * The paths that write or sign keep reading a line with a repeated member
 * name as they did: `JSON.parse` keeps the last value, and what they write
 * from it is unchanged here. The witness's anchor read, the approvals write
 * path and the inputs log are the exceptions: they stop. The report paths
 * read the same files through their own checked readers. Each test uses a
 * line whose last value changes what the path would write if the line were
 * left out, and pins what it reads or writes.
 */
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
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

/** Every file under `dir` except the lock the open creates and releases. */
function snapshotExceptLock(dir: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  const walk = (current: string): void => {
    for (const name of readdirSync(current)) {
      if (name === "ledger.lock") continue;
      const path = join(current, name);
      if (statSync(path).isDirectory()) walk(path);
      else out.set(relative(dir, path).replaceAll("\\", "/"), readFileSync(path));
    }
  };
  walk(dir);
  return out;
}

describe("write and sign paths read a repeated-member line as before", () => {
  it("the ledger writer stops on inputs.jsonl line 1 and leaves the directory unchanged", () => {
    const dir = goldenCopy("index");
    repeatInputsOnFirstLine(dir);
    const before = snapshotExceptLock(dir);
    assert.throws(
      () => {
        new FileLedger(dir).close();
      },
      (err: unknown) => {
        const error = err as Error;
        assert.equal(error.name, "LedgerRepeatedMemberError");
        assert.equal(error.message, "ledger-line-repeated-member:inputs.jsonl:1");
        return true;
      },
    );
    const after = snapshotExceptLock(dir);
    assert.deepEqual([...after.keys()].sort(), [...before.keys()].sort());
    for (const [name, bytes] of before) assert.ok(after.get(name)!.equals(bytes), name);
    assert.equal(existsSync(join(dir, "index.jsonl")), false);
    assert.equal(existsSync(join(dir, "ledger.lock")), false);
  });

  it("the inputs log the proxy, the syncs and the taint rebuild read stops on a repeated member", async () => {
    const dir = goldenCopy("inputs-log");
    repeatInputsOnFirstLine(dir);
    const log = new FileInputsLog(dir);
    await assert.rejects(
      () => log.get("x"),
      (err: unknown) => {
        const error = err as Error;
        assert.equal(error.name, "LedgerRepeatedMemberError");
        assert.equal(error.message, "inputs-line-repeated-member:inputs.jsonl:1");
        return true;
      },
    );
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

  it("the approval write path's approvals read stops on a repeated member", () => {
    const dir = tempDir("approvals");
    const row = { ref: "a1", status: "pending", tool: "t", requestHash: "h", createdAtMs: 1 };
    writeLines(join(dir, "approvals.jsonl"), [`{"status":"expired",${JSON.stringify(row).slice(1)}`]);
    assert.throws(
      () => loadApprovalsFromDir(dir),
      (err: unknown) => {
        const error = err as Error;
        assert.equal(error.message, "approvals-line-repeated-member:approvals.jsonl:1");
        return true;
      },
    );
  });

  it("the witness's anchor read stops on a repeated member instead of keeping the last value", () => {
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
    assert.deepEqual(pendingAnchors(dir, "svc"), {
      pending: [],
      problems: ["anchor-line-repeated-member:checkpoint-anchors.jsonl:1"],
    });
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
