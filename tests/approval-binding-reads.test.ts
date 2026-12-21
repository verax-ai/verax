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
    const ledger = new FileLedger(dir);
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        recordSigner: RECORD_SIGNER,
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
          recordSigner: RECORD_SIGNER,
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
    const ledger = new FileLedger(dir);
    try {
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(POLICY)),
        recordSigner: RECORD_SIGNER,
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
            recordSigner: RECORD_SIGNER,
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
});
