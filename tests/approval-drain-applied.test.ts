/**
 * A queued command whose apply answers hash-mismatch or unknown-ref is still
 * consumed. The applied log keeps that result, and stderr names the ref and
 * the result. An unreadable work file names the found, taken, and kept paths.
 */
import { strict as assert } from "node:assert";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  approvalsLogFor,
  drainApprovalCommands,
  enqueueApprovalCommand,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

const POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "memory-put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
    { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads need the read scope." },
  ],
} as const;

const putPrincipal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
const readPrincipal = { brain: "brain-1", scopes: new Set(["verax:read"]) };

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-drain-applied-${label}-`));
}

function jsonl(path: string): unknown[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as unknown);
}

function captureStderr(): { text: () => string; restore: () => void } {
  const chunks: string[] = [];
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  return {
    text: () => chunks.join(""),
    restore: () => {
      process.stderr.write = orig;
    },
  };
}

describe("drain applied results", { concurrency: 1 }, () => {
  it("a queued hash-mismatch is consumed, recorded with that result, and named on stderr", async () => {
    const dir = tempDir("mismatch");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const cap = captureStderr();
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-mismatch",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        { name: "memory.put", arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 } },
        putPrincipal,
      );
      const pending = (await proxy.approvals.listPending())[0];
      assert.ok(pending);
      const other = { id: "n1", body: "other", source: { kind: "t" }, validUntilMs: 9_999 };
      await proxy.approvals.append({
        ...pending,
        args: other,
        forwardedArgs: other,
      });
      enqueueApprovalCommand(dir, { ref: "hold-mismatch", approverId: "op", atMs: Date.now(), via: "cli" });
      await proxy.call({ name: "memory.get", arguments: { id: "missing" } }, readPrincipal);
      const applied = jsonl(join(dir, "approval-commands.applied.jsonl")) as Array<{ ref?: string; result?: string }>;
      assert.equal(applied.length, 1);
      assert.equal(applied[0]?.ref, "hold-mismatch");
      assert.equal(applied[0]?.result, "hash-mismatch");
      assert.match(cap.text(), /verax-drain: hold-mismatch hash-mismatch/);
      const still = await approvalsLogFor(ledger).get("hold-mismatch");
      assert.equal(still?.status, "pending");
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a queued unknown-ref is consumed, recorded with that result, and named on stderr", async () => {
    const dir = tempDir("unknown");
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const cap = captureStderr();
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "unused",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      enqueueApprovalCommand(dir, { ref: "no-such-hold", approverId: "op", atMs: Date.now(), via: "cli" });
      await proxy.call({ name: "memory.get", arguments: { id: "missing" } }, readPrincipal);
      const applied = jsonl(join(dir, "approval-commands.applied.jsonl")) as Array<{ ref?: string; result?: string }>;
      assert.equal(applied.length, 1);
      assert.equal(applied[0]?.ref, "no-such-hold");
      assert.equal(applied[0]?.result, "unknown-ref");
      assert.match(cap.text(), /verax-drain: no-such-hold unknown-ref/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a queued command that is not approved is recorded with its result and named on stderr, whatever the reason", async () => {
    const dir = tempDir("refused");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      const reasons = ["budget-exceeded", "rule-missing", "snapshot-missing", "halted", "expired", "already-resolved", "model-roster-invalid:line 1\u001b[2J"];
      for (const ref of ["given", ...reasons]) enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: 1 });
      await drainApprovalCommands(dir, async ({ ref }) => (ref === "given" ? { ok: true, allowRef: "a" } : { ok: false, reason: ref }), ledger);
      const applied = jsonl(join(dir, "approval-commands.applied.jsonl")) as Array<{ ref?: string; result?: string }>;
      assert.deepEqual(applied.map(({ ref, result }) => [ref, result]), [["given", undefined], ...reasons.map((reason) => [reason, reason])]);
      const said = cap.text().split("\n");
      assert.deepEqual(said.slice(0, -2), reasons.slice(0, -1).map((reason) => `verax-drain: ${reason} ${reason}`));
      assert.match(said.at(-2)!, /^verax-drain: model-roster-invalid:line 1[^\u001b]+ model-roster-invalid:line 1[^\u001b]+$/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a command that fails is named on stderr with where it is kept, and the next one is applied", async () => {
    const dir = tempDir("failed");
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      for (const ref of ["r-1", "r-2"]) enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: 1 });
      appendFileSync(join(dir, "approval-commands.jsonl"), '{"ref":"r-3"');
      const applied: string[] = [];
      await drainApprovalCommands(dir, async ({ ref }) => {
        if (ref === "r-1") throw new Error("EIO: i/o error, write");
        applied.push(ref);
      }, ledger);
      assert.deepEqual(applied, ["r-2"]);
      assert.equal(jsonl(join(dir, "approval-commands.poison.jsonl")).length, 2);
      const [first, last, ...rest] = cap.text().split("\n");
      assert.equal(first, "verax-drain: r-1 was not applied and is kept in approval-commands.poison.jsonl: EIO: i/o error, write");
      assert.match(last!, /^verax-drain: line 3 was not applied and is kept in approval-commands\.poison\.jsonl: ./);
      assert.deepEqual(rest, [""]);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("a command that was applied is not kept as a failed one when its line cannot be written", async () => {
    const dir = tempDir("unnoted");
    mkdirSync(join(dir, "approval-commands.applied.jsonl"));
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      for (const ref of ["r-1", "r-2"]) enqueueApprovalCommand(dir, { ref, approverId: "op", atMs: 1 });
      const applied: string[] = [];
      const drain = () => drainApprovalCommands(dir, async ({ ref }) => void applied.push(ref), ledger);
      await drain();
      await drain();
      assert.deepEqual(applied, ["r-1", "r-2"]);
      assert.equal(existsSync(join(dir, "approval-commands.poison.jsonl")), false);
      assert.match(cap.text(), /^verax-drain: r-1 is done, but approval-commands\.applied\.jsonl could not be written: .+\nverax-drain: r-2 is done/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });

  it("an unreadable work file names the found name, the taken name, and the kept path", async () => {
    const dir = tempDir("unreadable");
    const found = "approval-commands.processing-1-1";
    mkdirSync(join(dir, found));
    const ledger = new FileLedger(dir);
    const cap = captureStderr();
    try {
      await drainApprovalCommands(dir, async () => undefined, ledger);
      const text = cap.text();
      assert.match(text, /verax-drain: unreadable found=/);
      assert.match(text, new RegExp(`found=${found}`));
      assert.match(text, /taken=.*approval-commands\.drain-/);
      assert.match(text, /kept=/);
    } finally {
      cap.restore();
      await ledger.close();
    }
  });
});
