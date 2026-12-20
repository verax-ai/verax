/**
 * One approvePending call reads each decision file and each inputs file once
 * for the disk binding, still stopping on a repeated member name anywhere in
 * those files.
 */
import { strict as assert } from "node:assert";
import { appendFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { approvalsLogFor, approvePending } from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { reconcileFs } from "../packages/proxy/src/reconcile.ts";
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
      const counts = new Map<string, number>();
      const orig = reconcileFs.readFileSync;
      reconcileFs.readFileSync = ((path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
        const key = String(path).replaceAll("\\", "/");
        counts.set(key, (counts.get(key) ?? 0) + 1);
        return (orig as (p: typeof path, ...a: unknown[]) => unknown)(path, ...rest);
      }) as typeof reconcileFs.readFileSync;
      try {
        const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-read");
        assert.ok(defer);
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
        reconcileFs.readFileSync = orig;
      }
      const decisions = [...counts.entries()].filter(([path]) => path.endsWith("/decisions.jsonl"));
      const inputs = [...counts.entries()].filter(([path]) => path.endsWith("/inputs.jsonl"));
      assert.equal(decisions.length, 1, JSON.stringify([...counts.entries()]));
      assert.equal(inputs.length, 1, JSON.stringify([...counts.entries()]));
      assert.equal(decisions[0]?.[1], 1, JSON.stringify([...counts.entries()]));
      assert.equal(inputs[0]?.[1], 1, JSON.stringify([...counts.entries()]));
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
