/**
 * Approving on a ledger of a few thousand decisions must not hold the event
 * loop for the whole disk binding. A 5 ms timer runs across the approval;
 * the largest gap between samples stays under the bound below.
 */
import { strict as assert } from "node:assert";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  approvalsLogFor,
  approvePending,
  createApprovalBudgetGuard,
} from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

const FILL = 4800;
/**
 * Windows fires a 5 ms interval about every 16 ms even when the loop is free.
 * After the binding yields between batches, one batch plus that timer step
 * stays under 40 ms. On 6449347 a 4800-decision approval holds the loop for
 * the whole walk, which measures about 80 ms.
 */
const GAP_BOUND_MS = 40;

const PUT_POLICY = {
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

const SPEND_POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "spend-approve",
      tool: "spend",
      requires: ["verax:pay"],
      mode: "approve",
      text: "Spends need operator approval.",
      spend: { maxAmountMinor: 100, currency: "USD", payees: ["vendor"], dailyMaxMinor: 10_000 },
    },
    { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads need the read scope." },
  ],
} as const;

function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `verax-event-loop-${label}-`));
}

async function fillGets(
  proxy: { call: (call: { name: string; arguments: Record<string, unknown> }, principal: { brain: string; scopes: Set<string> }) => Promise<unknown> },
  n: number,
): Promise<void> {
  const principal = { brain: "brain-1", scopes: new Set(["verax:memory", "verax:read", "verax:pay"]) };
  for (let i = 0; i < n; i += 1) {
    await proxy.call({ name: "memory.get", arguments: { id: `fill${i}` } }, principal);
  }
}

async function largestTimerGapMs(work: () => Promise<void>): Promise<number> {
  const samples: number[] = [];
  const timer = setInterval(() => {
    samples.push(performance.now());
  }, 5);
  try {
    const startedWait = performance.now();
    while (samples.length === 0) {
      if (performance.now() - startedWait > 2_000) throw new Error("timer-did-not-start");
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    const began = performance.now();
    await work();
    const ended = performance.now();
    const afterWait = performance.now();
    while (samples[samples.length - 1]! < ended) {
      if (performance.now() - afterWait > 2_000) throw new Error("timer-did-not-finish");
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    let from = 0;
    for (let i = 0; i < samples.length; i += 1) {
      if (samples[i]! <= began) from = i;
    }
    let last = samples.length - 1;
    while (last > 0 && samples[last - 1]! >= ended) last -= 1;
    let gap = 0;
    for (let i = from + 1; i <= last; i += 1) {
      gap = Math.max(gap, samples[i]! - samples[i - 1]!);
    }
    return gap;
  } finally {
    clearInterval(timer);
  }
}

describe("approval event loop", { concurrency: 1, timeout: 600_000 }, () => {
  it("a memory.put approval on a few thousand decisions leaves the 5 ms timer a gap under the bound", { timeout: 300_000 }, async () => {
    const dir = tempDir("put");
    const ledger = new FileLedger(dir);
    try {
      let nonce = 0;
      const proxy = createProxy({
        policy: loadPolicy(JSON.stringify(PUT_POLICY)),
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => `n${++nonce}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await fillGets(proxy, FILL);
      await proxy.call(
        {
          name: "memory.put",
          arguments: { id: "n1", body: "x", source: { kind: "t" }, validUntilMs: 9_999, _ref: "hold-put" },
        },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-put");
      assert.ok(defer);
      let result: Awaited<ReturnType<typeof approvePending>> | undefined;
      const gap = await largestTimerGapMs(async () => {
        result = await approvePending({
          ledger,
          recordSigner: RECORD_SIGNER,
          now: () => Date.now(),
          nonce: () => "allow-put",
          ref: "hold-put",
          approverId: "op",
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
        });
      });
      assert.equal(result?.ok, true, JSON.stringify(result));
      assert.equal(gap < GAP_BOUND_MS, true, `largest timer gap ${gap.toFixed(3)} ms`);
    } finally {
      await ledger.close();
    }
  });

  it("a spend approval under a daily limit on a few thousand decisions leaves the 5 ms timer a gap under the bound", { timeout: 300_000 }, async () => {
    const dir = tempDir("spend");
    const ledger = new FileLedger(dir);
    try {
      const policy = loadPolicy(JSON.stringify(SPEND_POLICY));
      let nonce = 0;
      const proxy = createProxy({
        policy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => Date.now(),
        nonce: () => `n${++nonce}`,
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await fillGets(proxy, FILL);
      await proxy.call(
        {
          name: "spend",
          arguments: { amountMinor: 50, currency: "USD", payee: "vendor", reference: "r1", _ref: "hold-spend" },
        },
        { brain: "brain-1", scopes: new Set(["verax:pay"]) },
      );
      const defer = (await ledger.decisions()).find((row) => row.claims.ref === "hold-spend");
      assert.ok(defer);
      let result: Awaited<ReturnType<typeof approvePending>> | undefined;
      const gap = await largestTimerGapMs(async () => {
        result = await approvePending({
          ledger,
          recordSigner: RECORD_SIGNER,
          now: () => Date.now(),
          nonce: () => "allow-spend",
          ref: "hold-spend",
          approverId: "op",
          via: "cli",
          policyHash: defer.claims.policyHash,
          approvals: approvalsLogFor(ledger),
          inputsLog: proxy.inputsLog,
          budgetGuard: createApprovalBudgetGuard({
            policy,
            approvals: approvalsLogFor(ledger),
            now: () => Date.now(),
            ledger,
          }),
        });
      });
      assert.equal(result?.ok, true, JSON.stringify(result));
      assert.equal(gap < GAP_BOUND_MS, true, `largest timer gap ${gap.toFixed(3)} ms`);
    } finally {
      await ledger.close();
    }
  });
});
