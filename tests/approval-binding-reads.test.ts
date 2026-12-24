/**
 * One approvePending call reads each decision file and each inputs file once
 * for the disk binding, still stopping on a repeated member name anywhere in
 * those files.
 */
import { strict as assert } from "node:assert";
import fs, { appendFileSync, mkdtempSync, readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { approvalsLogFor, approvePending } from "../packages/proxy/src/approvals.ts";
import { FileLedger, ledgerFs } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import * as reconcile from "../packages/proxy/src/reconcile.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

/** Independent of the walker: UTF-8 bytes of each line, line ends and empty lines included. */
function firstUtf8BatchEnd(text: string, limit: number): { end: number; bytes: number } {
  let start = 0;
  let bytes = 0;
  while (start < text.length) {
    const nl = text.indexOf("\n", start);
    const end = nl === -1 ? text.length : nl + 1;
    const lineBytes = Buffer.byteLength(text.slice(start, end), "utf8");
    if (bytes > 0 && bytes + lineBytes > limit) return { end: start, bytes };
    bytes += lineBytes;
    start = end;
    if (bytes >= limit) return { end: start, bytes };
  }
  return { end: text.length, bytes };
}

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
  ],
} as const;

function pathKey(path: unknown): string {
  return String(path).replaceAll("\\", "/");
}

function countLedgerReads(): {
  decisions: () => number;
  inputs: () => number;
  restore: () => void;
} {
  let decisions = 0;
  let inputs = 0;
  const bump = (path: unknown): void => {
    const key = pathKey(path);
    if (key.endsWith("/decisions.jsonl") || key.endsWith("decisions.jsonl")) decisions += 1;
    if (key.endsWith("/inputs.jsonl") || key.endsWith("inputs.jsonl")) inputs += 1;
  };

  const origReadFileSync = fs.readFileSync;
  const origReadFile = fs.promises.readFile;
  fs.readFileSync = ((path: Parameters<typeof origReadFileSync>[0], ...rest: unknown[]) => {
    bump(path);
    return (origReadFileSync as (p: typeof path, ...a: unknown[]) => unknown)(path, ...rest);
  }) as typeof fs.readFileSync;
  fs.promises.readFile = (async (path: Parameters<typeof origReadFile>[0], ...rest: unknown[]) => {
    bump(path);
    return (origReadFile as (p: typeof path, ...a: unknown[]) => Promise<unknown>)(path, ...rest);
  }) as typeof fs.promises.readFile;
  syncBuiltinESMExports();

  const origLedgerSync = ledgerFs.readFileSync;
  const origLedgerRead = ledgerFs.readFile;
  ledgerFs.readFileSync = ((path: Parameters<typeof origLedgerSync>[0], ...rest: unknown[]) => {
    bump(path);
    return (origLedgerSync as (p: typeof path, ...a: unknown[]) => unknown)(path, ...rest);
  }) as typeof ledgerFs.readFileSync;
  ledgerFs.readFile = (async (path: Parameters<typeof origLedgerRead>[0], ...rest: unknown[]) => {
    bump(path);
    return (origLedgerRead as (p: typeof path, ...a: unknown[]) => Promise<unknown>)(path, ...rest);
  }) as typeof ledgerFs.readFile;

  const reconcileFs = (reconcile as { reconcileFs?: { readFileSync: typeof readFileSync; readFile?: typeof fs.promises.readFile } }).reconcileFs;
  const origReconcile = reconcileFs?.readFileSync;
  if (reconcileFs && origReconcile) {
    reconcileFs.readFileSync = ((path: Parameters<typeof origReconcile>[0], ...rest: unknown[]) => {
      bump(path);
      return (origReconcile as (p: typeof path, ...a: unknown[]) => unknown)(path, ...rest);
    }) as typeof origReconcile;
  }
  const origReconcileRead = reconcileFs?.readFile;
  if (reconcileFs && origReconcileRead) {
    reconcileFs.readFile = (async (path: Parameters<typeof origReconcileRead>[0], ...rest: unknown[]) => {
      bump(path);
      return (origReconcileRead as (p: typeof path, ...a: unknown[]) => Promise<unknown>)(path, ...rest);
    }) as typeof origReconcileRead;
  }

  return {
    decisions: () => decisions,
    inputs: () => inputs,
    restore: () => {
      fs.readFileSync = origReadFileSync;
      fs.promises.readFile = origReadFile;
      syncBuiltinESMExports();
      ledgerFs.readFileSync = origLedgerSync;
      ledgerFs.readFile = origLedgerRead;
      if (reconcileFs && origReconcile) reconcileFs.readFileSync = origReconcile;
      if (reconcileFs && origReconcileRead) reconcileFs.readFile = origReconcileRead;
    },
  };
}

describe("approval binding reads", { concurrency: 1 }, () => {
  it("one approvePending call reads decisions.jsonl and inputs.jsonl once each for the binding", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-bind-reads-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-read",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        {
          name: "memory.put",
          arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
        },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-read");
      assert.ok(defer);
      const counts = countLedgerReads();
      try {
        const result = await approvePending({
          ledger,
          now: () => Date.now(),
          nonce: () => "allow-read",
          ref: "hold-read",
          approverId: "op",
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
        });
        assert.equal(result.ok, true);
      } finally {
        counts.restore();
      }
      assert.equal(counts.decisions(), 1, `decisions reads=${counts.decisions()} inputs reads=${counts.inputs()}`);
      assert.equal(counts.inputs(), 1, `decisions reads=${counts.decisions()} inputs reads=${counts.inputs()}`);
    } finally {
      await ledger.close();
    }
  });

  it("a repeated member name on a line that is not the approved ref still stops the approval", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-bind-repeat-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-repeat",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        {
          name: "memory.put",
          arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
        },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-repeat");
      assert.ok(defer);
      appendFileSync(join(dir, "decisions.jsonl"), `{"claims":{"ref":"other","ref":"dup"}}\n`);
      await assert.rejects(
        () =>
          approvePending({
            ledger,
            now: () => Date.now(),
            nonce: () => "allow-repeat",
            ref: "hold-repeat",
            approverId: "op",
            via: "cli",
            policyHash: defer.claims.policyHash,
            approvals: approvalsLogFor(ledger),
            inputsLog: proxy.inputsLog,
          }),
        /ledger-line-repeated-member:decisions\.jsonl:/,
      );
    } finally {
      await ledger.close();
    }
  });

  it("a held call whose signed inputs name no agent is nobody's, whatever the row says", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-bind-nobody-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const brains = ["brain-1", ""];
      for (const [i, brain] of brains.entries()) {
        const proxy = createProxy({
          policy: loadPolicy(JSON.stringify(POLICY)),
          effectSigner: EFFECT_SIGNER,
          ledger,
          now: () => Date.now(),
          nonce: () => `hold-nobody-${i}`,
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call(
          { name: "memory.put", arguments: { id: `n${i}`, body: "x", source: { kind: "t" }, validUntilMs: 9_999 } },
          { brain, scopes: new Set(["verax:memory"]) },
        );
      }
      const rows = await approvalsLogFor(ledger).listPending();
      const heldBy = await reconcile.signedHoldsFromDir(dir);
      const said = [];
      for (const [i] of brains.entries()) {
        const row = rows.find((item) => item.ref === `hold-nobody-${i}`);
        assert.ok(row, `no row ${i}`);
        const { brain: _brain, ...nameless } = row;
        const as = [row, { ...row, brain: "brain-1" }, { ...row, brain: "" }, nameless as typeof row];
        said.push(as.map((item) => heldBy(item)?.principalBound ?? null));
        assert.deepEqual(
          await Promise.all(as.map((item) => reconcile.approvalBindingOnDisk(dir, item))),
          as.map((item) => heldBy(item) !== null),
          `the approval path says otherwise of row ${i}`,
        );
      }
      assert.deepEqual(said, [[true, true, null, null], [null, null, null, null]]);
    } finally {
      await ledger.close();
    }
  });

  it("a multibyte decision file ends the first binding batch at 256 KiB of UTF-8", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-bind-utf8-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => "hold-utf8",
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        {
          name: "memory.put",
          arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999 },
        },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      const row = (await approvalsLogFor(ledger).listPending())[0];
      assert.ok(row);
      const defer = (await ledger.decisions()).find((item) => item.claims.ref === "hold-utf8");
      assert.ok(defer);
      const pad = "é".repeat(200);
      let extra = "";
      while (Buffer.byteLength(readFileSync(join(dir, "decisions.jsonl"), "utf8") + extra, "utf8") <= reconcile.APPROVAL_BINDING_BATCH_BYTES + 4096) {
        extra += `{"claims":{"ref":"pad","note":"${pad}"}}\n\n`;
      }
      appendFileSync(join(dir, "decisions.jsonl"), extra);
      const text = readFileSync(join(dir, "decisions.jsonl"), "utf8");
      assert.equal(Buffer.byteLength(text, "utf8") > reconcile.APPROVAL_BINDING_BATCH_BYTES, true);
      assert.equal(text.length < reconcile.APPROVAL_BINDING_BATCH_BYTES, true, `utf16=${text.length} utf8=${Buffer.byteLength(text, "utf8")}`);
      const expected = firstUtf8BatchEnd(text, reconcile.APPROVAL_BINDING_BATCH_BYTES);
      const batches: Array<{ bytes: number; end: number }> = [];
      const seam = reconcile.reconcileFs as {
        onBindingBatch?: ((bytes: number, end: number, walked: string) => void) | null;
      };
      const prior = seam.onBindingBatch;
      seam.onBindingBatch = (bytes, end, walked) => {
        if (walked === text) batches.push({ bytes, end });
      };
      try {
        const disk = await reconcile.approvalDiskBinding(dir, row, {
          requestHash: defer.claims.requestHash,
          ...(typeof defer.claims.inputsHash === "string" ? { inputsHash: defer.claims.inputsHash } : {}),
        });
        assert.equal(disk.bound, true);
        assert.equal(await reconcile.approvalBindingOnDisk(dir, { ...row, brain: "another-agent" }), false);
      } finally {
        seam.onBindingBatch = prior ?? null;
      }
      assert.equal(batches.length > 1, true, `batches=${batches.length}`);
      assert.equal(batches[0]?.end, expected.end, `first batch end ${batches[0]?.end} expected ${expected.end}`);
      assert.equal(batches[0]?.bytes, expected.bytes, `first batch bytes ${batches[0]?.bytes} expected ${expected.bytes}`);
      assert.equal((batches[0]?.bytes ?? 0) <= reconcile.APPROVAL_BINDING_BATCH_BYTES, true);
    } finally {
      await ledger.close();
    }
  });
});
