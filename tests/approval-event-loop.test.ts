/**
 * Approving on a long ledger must not hold the event loop for the whole disk
 * binding: the loop turns between two consecutive batches of one walk. The
 * test counts loop turns and does not measure elapsed time, because a timer gap
 * also measures the load of the machine. packages/proxy/perf/measure.ts reports the delay in
 * milliseconds.
 */
import { strict as assert } from "node:assert";
import { mkdtempSync, statSync } from "node:fs";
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
import { reconcileFs } from "../packages/proxy/src/reconcile.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "../packages/proxy/tests/helpers.ts";

/** The stated batch limit, 256 KiB. Written out, so a change of the source constant turns this red. */
const BATCH_BYTES = 256 * 1024;
/** Full batches the decisions file must exceed before the approval starts. */
const FULL_BATCHES = 3;
/** A get writes well over 500 bytes of decisions; more calls than this means the file is not growing. */
const MAX_FILL = 2_000;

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
  dir: string,
): Promise<void> {
  const principal = { brain: "brain-1", scopes: new Set(["verax:memory", "verax:read", "verax:pay"]) };
  const file = join(dir, "decisions.jsonl");
  let i = 0;
  do {
    await proxy.call({ name: "memory.get", arguments: { id: `fill${i}` } }, principal);
    i += 1;
    assert.equal(i <= MAX_FILL, true, `${file} is still ${statSync(file).size} bytes after ${i} calls`);
  } while (statSync(file).size <= FULL_BATCHES * BATCH_BYTES);
}

type Batch = { bytes: number; end: number; turn: number };

/** The batches of every walk `work` makes, each with the loop turn it ran in. */
async function walksDuring(work: () => Promise<void>): Promise<Batch[][]> {
  const walks: Batch[][] = [];
  const open = new Map<string, Batch[]>();
  let turn = 0;
  let counting = true;
  const count = (): void => {
    turn += 1;
    if (counting) setImmediate(count);
  };
  setImmediate(count);
  const prior = reconcileFs.onBindingBatch;
  reconcileFs.onBindingBatch = (bytes, end, text) => {
    let walk = open.get(text);
    // A second walk of the same text starts again from a lower index.
    if (!walk || walk[walk.length - 1]!.end >= end) {
      walk = [];
      open.set(text, walk);
      walks.push(walk);
    }
    walk.push({ bytes, end, turn });
  };
  try {
    await work();
  } finally {
    reconcileFs.onBindingBatch = prior;
    counting = false;
  }
  return walks;
}

function assertLoopTurnsBetweenBatches(walks: Batch[][]): void {
  const longest = Math.max(0, ...walks.map((walk) => walk.length));
  assert.equal(longest > FULL_BATCHES, true, `batches per walk: ${walks.map((walk) => walk.length).join(",")}`);
  for (const walk of walks) {
    for (const [i, batch] of walk.entries()) {
      assert.equal(batch.bytes <= BATCH_BYTES, true, `batch ${i} is ${batch.bytes} bytes`);
      if (i > 0) assert.equal(batch.turn > walk[i - 1]!.turn, true, `no loop turn before batch ${i}`);
    }
  }
}

describe("approval event loop", { concurrency: 1 }, () => {
  it("a memory.put approval lets the event loop turn between the batches of each binding walk", async () => {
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
      await fillGets(proxy, dir);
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
      const walks = await walksDuring(async () => {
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
      assertLoopTurnsBetweenBatches(walks);
    } finally {
      await ledger.close();
    }
  });

  it("a spend approval under a daily limit lets the event loop turn between the batches of each binding walk", async () => {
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
      await fillGets(proxy, dir);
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
      const walks = await walksDuring(async () => {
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
      assertLoopTurnsBetweenBatches(walks);
    } finally {
      await ledger.close();
    }
  });
});
