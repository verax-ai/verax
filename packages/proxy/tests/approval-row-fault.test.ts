// The disk takes the signed decision and refuses the row of the approvals file
// that goes with it. The signed ledger is what holds: the call made again finds
// a row an operator can approve, and a screen shows a call that was answered as
// answered.
import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, it } from "node:test";

import { approvePending, loadApprovalLinesFromDir, type ApprovalRow } from "../src/approvals.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { approvalRowBoundOnDisk, loadReconcileLedgerFromDir, loadSignedForwardedHashesFromDir } from "../src/reconcile.ts";
import { matchingInputs } from "../../body/src/inputs-read.ts";
import { EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";

const BASE = 1_700_000_000_000;
const TTL = 3_600_000;
const realOpen = ledgerFs.open;

/** The next append to approvals.jsonl leaves nothing: the disk is full. */
function refuseNextRow(): void {
  let met = false;
  ledgerFs.open = (async (path: string, flags: string) => {
    const fh = await realOpen(path, flags);
    if (basename(path) === "approvals.jsonl" && flags === "a" && !met) {
      met = true;
      fh.write = (async () => {
        throw Object.assign(new Error("no space left"), { code: "ENOSPC" });
      }) as unknown as typeof fh.write;
    }
    return fh;
  }) as typeof realOpen;
}

const policyOf = (approvalTtlMs: number) => loadPolicy(
  JSON.stringify({
    version: 2,
    default: "deny",
    approvalTtlMs,
    dataClasses: { email: "mask" },
    rules: [
      { id: "put", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "A write is held." },
      {
        id: "pay",
        tool: "spend",
        requires: ["verax:memory"],
        mode: "approve",
        text: "A payment is held.",
        spend: { currency: "TRY", maxAmountMinor: 5_000, payees: ["shop"], dailyMaxMinor: 6_000 },
      },
    ],
  }),
);
const policy = policyOf(TTL);

const CALLS = {
  "a plain write": { name: "memory.put", arguments: { id: "a", body: "b" } },
  "a write with a masked address": { name: "memory.put", arguments: { id: "a", body: "ask jane@example.test" } },
  "a payment": { name: "spend", arguments: { amountMinor: 1_000, currency: "TRY", payee: "shop", reference: "r" } },
};

function setUp() {
  const dir = mkdtempSync(join(tmpdir(), "verax-approval-row-"));
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  const clock = { now: BASE };
  const ran: unknown[] = [];
  let nonce = 0;
  const proxyUnder = (used: typeof policy) => createProxy({
    policy: used,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: () => clock.now,
    nonce: () => `n-${(nonce += 1)}`,
    inner: async (call) => {
      ran.push(call.arguments);
      return { content: [{ type: "text", text: "ok" }], isError: false };
    },
  });
  let proxy = proxyUnder(policy);
  return {
    dir,
    ledger,
    clock,
    ran,
    call: async (which: keyof typeof CALLS, brain = "owner") =>
      (
        await proxy.call(
          { name: CALLS[which].name, arguments: { ...CALLS[which].arguments, _ref: "held" } },
          { brain, scopes: new Set(["verax:memory"]) },
        )
      ).content[0]!.text ?? "",
    approve: () =>
      approvePending({
        ledger,
        now: () => clock.now,
        nonce: () => "allow-held",
        ref: "held",
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      }),
    changePolicy: () => {
      proxy = proxyUnder(policyOf(2 * TTL));
    },
    lines: () =>
      readFileSync(join(dir, "approvals.jsonl"), "utf8")
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as ApprovalRow),
  };
}

afterEach(() => {
  ledgerFs.open = realOpen;
});

describe("an approval row the disk refused", () => {
  for (const which of Object.keys(CALLS) as (keyof typeof CALLS)[]) {
    it(`is written when the call is made again, as it would have been: ${which}`, async () => {
      const well = setUp();
      const ill = setUp();
      try {
        assert.equal(await well.call(which), "deferred:approval-required:held");
        refuseNextRow();
        await assert.rejects(ill.call(which), /no space left/);
        ledgerFs.open = realOpen;
        assert.deepEqual([ill.ledger.unsettled, ill.lines()], [false, []]);
        assert.equal((await ill.approve()).ok, false);

        ill.clock.now = BASE + 60_000;
        assert.equal(await ill.call(which), "deferred:approval-required:held");
        assert.deepEqual(ill.lines(), well.lines());
        assert.equal(ill.lines()[0]!.amount, which === "a payment" ? 1_000 : undefined);
        assert.equal(await approvalRowBoundOnDisk(ill.dir, ill.lines()[0]!), true);
        // Once: the next try finds the row, and nothing more is signed.
        assert.equal(await ill.call(which), "deferred:approval-required:held");
        assert.deepEqual([ill.lines().length, (await ill.ledger.decisions()).length], [1, 1]);

        const said = await ill.approve();
        assert.equal(said.ok, true, JSON.stringify(said));
      } finally {
        well.ledger.close();
        ill.ledger.close();
      }
    });
  }

  it("is still held to its signed call beside half a row at the end of a log", async () => {
    const { dir, ledger, call, lines } = setUp();
    try {
      await call("a write with a masked address");
      const [row] = lines();
      const signed = await ledger.decisions();
      const shown = async () => [
        await approvalRowBoundOnDisk(dir, row!),
        await approvalRowBoundOnDisk(dir, { ...row!, brain: "another" }),
        [...(await loadSignedForwardedHashesFromDir(dir)).values()],
        [...loadReconcileLedgerFromDir(dir).decisionForwardedHashes.values()],
        Object.keys(await matchingInputs(dir, signed)),
        loadApprovalLinesFromDir(dir, ledger).rows.map((row) => row.status),
      ];
      const before = await shown();
      assert.deepEqual([before[0], before[1], before[4], before[5]], [true, false, ["held"], ["pending"]]);
      assert.deepEqual(before[2], before[3]);
      for (const file of ["decisions.jsonl", "inputs.jsonl", "effects.jsonl", "approvals.jsonl"]) appendFileSync(join(dir, file), '{"ref":"next","inp');
      assert.deepEqual(await shown(), before);
    } finally {
      ledger.close();
    }
  });

  it("is not written under another policy, whose deadline is not the one of the hold", async () => {
    const { ledger, call, changePolicy, lines, ran } = setUp();
    try {
      refuseNextRow();
      await assert.rejects(call("a plain write"), /no space left/);
      ledgerFs.open = realOpen;
      changePolicy();
      assert.match(await call("a plain write"), /^denied:expired:/);
      assert.deepEqual([lines(), ran], [[], []]);
    } finally {
      ledger.close();
    }
  });

  it("is not written for another agent that names the same call", async () => {
    const { ledger, call, lines } = setUp();
    try {
      refuseNextRow();
      await assert.rejects(call("a plain write"), /no space left/);
      ledgerFs.open = realOpen;
      assert.match(await call("a plain write", "another"), /^denied:ref-reuse:/);
      assert.deepEqual(lines(), []);
    } finally {
      ledger.close();
    }
  });

  it("keeps the approval that was signed when the call comes back too late to run", async () => {
    const { dir, ledger, clock, call, approve, lines, ran } = setUp();
    try {
      await call("a plain write");
      refuseNextRow();
      await assert.rejects(approve(), /no space left/);
      clock.now = BASE + TTL + 1;
      // The disk is still full: nothing is signed over the approval.
      refuseNextRow();
      await assert.rejects(call("a plain write"), /no space left/);
      const signed = async () => (await ledger.decisions()).map((row) => `${row.claims.decision} ${row.claims.reasonCode}`);
      assert.deepEqual(await signed(), ["defer approval-required", "allow approved-by-operator"]);
      ledgerFs.open = realOpen;
      assert.match(await call("a plain write"), /^denied:expired:/);
      assert.deepEqual(ran, []);
      assert.deepEqual(await signed(), ["defer approval-required", "allow approved-by-operator", "deny expired"]);
      const last = lines().at(-1)!;
      assert.deepEqual([last.status, last.allowRef, last.approvedAtMs], ["approved", "allow-held", BASE]);
      assert.deepEqual(loadApprovalLinesFromDir(dir, ledger).rows.map((row) => row.status), ["approved"]);
      // It ran out once, and is not signed again.
      assert.match(await call("a plain write"), /^denied:expired:/);
      assert.equal((await signed()).length, 3);
    } finally {
      ledger.close();
    }
  });

  it("runs out when the hold does, not later", async () => {
    const { ledger, clock, call, lines } = setUp();
    try {
      refuseNextRow();
      await assert.rejects(call("a plain write"), /no space left/);
      ledgerFs.open = realOpen;
      clock.now = BASE + TTL + 1;
      assert.match(await call("a plain write"), /^denied:expired:/);
      assert.deepEqual(lines(), []);
    } finally {
      ledger.close();
    }
  });

  it("is shown as the signed answer has it when the answer could not be added", async () => {
    const { dir, ledger, call, approve, lines, ran } = setUp();
    try {
      await call("a plain write");
      refuseNextRow();
      await assert.rejects(approve(), /no space left/);
      ledgerFs.open = realOpen;
      assert.deepEqual([ledger.unsettled, lines().map((row) => row.status)], [false, ["pending"]]);
      const shown = (at?: FileLedger) => loadApprovalLinesFromDir(dir, at).rows.map((row) => [row.status, row.allowRef]);
      assert.deepEqual(shown(ledger), [["approved", "allow-held"]]);
      // A reader without the running ledger has the file alone.
      assert.deepEqual(shown(), [["pending", undefined]]);
      assert.equal(await call("a plain write"), "ok");
      assert.equal(ran.length, 1);
      assert.deepEqual(shown(), [["approved", "allow-held"]]);
    } finally {
      ledger.close();
    }
  });

  it("is shown as run out when that is what the ledger signed", async () => {
    const { dir, ledger, clock, call, lines } = setUp();
    try {
      await call("a plain write");
      clock.now = BASE + TTL + 1;
      refuseNextRow();
      await assert.rejects(call("a plain write"), /no space left/);
      ledgerFs.open = realOpen;
      assert.deepEqual(lines().map((row) => row.status), ["pending"]);
      assert.deepEqual(loadApprovalLinesFromDir(dir, ledger).rows.map((row) => row.status), ["expired"]);
    } finally {
      ledger.close();
    }
  });
});
