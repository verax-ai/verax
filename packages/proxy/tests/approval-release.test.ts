import { strict as assert } from "node:assert";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { approvePending, createApprovalBudgetGuard } from "../src/approvals.ts";
import type { ApprovalRow } from "../src/approvals.ts";
import { sha256Canonical } from "../src/hash.ts";
import { inputsLogFor } from "../src/inputs.ts";
import { FileLedger, ledgerFs, MemoryLedger } from "../src/ledger.ts";
import { listPieceFiles, readLedgerIndex } from "../src/ledger-manifest.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy, NotRun } from "../src/proxy.ts";
import { tenantKey } from "../src/tenant.ts";
import type { DecisionClaims } from "../src/signing-profile.ts";
import type { DecisionInputs, InputsLog, Principal, ToolResult } from "../src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, ROW_PLACED_BY_TEST, appendTestRecord, queuedNonce } from "./helpers.ts";

const MEMORY_POLICY = {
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

const SPEND_POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "spend-rule",
      tool: "spend",
      requires: ["verax:spend"],
      mode: "approve",
      text: "Spend needs approval.",
      spend: { currency: "USD", maxAmountMinor: 1000, payees: ["acme"], dailyMaxMinor: 1000 },
    },
  ],
} as const;

function textOf(result: ToolResult): string {
  const part = result.content[0];
  return part?.type === "text" ? part.text : "";
}

function utcDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

function memoryCall(ref: string) {
  return { name: "memory.put", arguments: { id: "n1", body: "hello", _ref: ref } };
}

function spendCall(ref: string, amountMinor = 100) {
  return {
    name: "spend",
    arguments: { amountMinor, currency: "USD", payee: "acme", reference: ref, _ref: ref },
  };
}

const owner: Principal = { brain: "owner", scopes: new Set(["verax:memory"]) };
const attacker: Principal = { brain: "attacker", scopes: new Set(["verax:memory"]) };
const spender: Principal = { brain: "owner", scopes: new Set(["verax:spend"]) };

function appendSigned(
  ledger: Pick<FileLedger, "signingProfile" | "appendDecisionChained">,
  claims: {
    subject: string;
    requestHash: string;
    policyHash: string;
    inputs: DecisionInputs;
    decision: "allow" | "deny" | "defer";
    reasonCode: string;
    ref: string;
    effectClass: string;
    timestampMs: number;
    nonce: string;
  },
  inputsLog?: InputsLog,
): Promise<unknown> {
  return appendTestRecord(
    ledger,
    {
      decider: "verax-proxy",
      subject: claims.subject,
      requestHash: claims.requestHash,
      policyHash: claims.policyHash,
      inputsHash: null,
      decision: claims.decision,
      reasonCode: claims.reasonCode,
      ref: claims.ref,
      effectHash: claims.decision === "allow" ? "11".repeat(32) : null,
      effectClass: claims.effectClass,
      timestampMs: claims.timestampMs,
      nonce: claims.nonce,
    },
    claims.inputs,
    inputsLog,
  );
}

function filler(i: number): DecisionClaims {
  return {
    decider: "verax-proxy",
    subject: "memory.get",
    requestHash: "00".repeat(32),
    policyHash: "00".repeat(32),
    inputsHash: "00".repeat(32),
    decision: "allow",
    reasonCode: "allow",
    ref: `filler-${i}`,
    effectClass: "memory.get",
    effectHash: "11".repeat(32),
    timestampMs: 1_700_000_000_000 + i,
    nonce: `filler-n-${i}`,
  };
}

function pieceWith(dir: string, kind: "decisions" | "effects", needle: string) {
  for (const piece of listPieceFiles(dir)) {
    const path = kind === "decisions" ? piece.decisions : piece.effects;
    if (!existsSync(path)) continue;
    if (readFileSync(path, "utf8").includes(needle)) return piece;
  }
  return null;
}

describe("approval release: ledger rebuild", () => {
  it("an effect in a later closed piece still replays after the index is rebuilt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r6-effect-"));
    let ran = 0;
    const inner = async () => {
      ran += 1;
      return { content: [{ type: "text" as const, text: "ok" }], isError: false };
    };
    const policy = loadPolicy(MEMORY_POLICY);
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 1_700_000_000_000,
      nonce: queuedNonce(["spare-a", "spare-b"]),
      inner,
    });
    const call = memoryCall("hold-cross");
    try {
      const held = await proxy.call(call, owner);
      assert.match(textOf(held), /deferred:approval-required:hold-cross/);
      const approved = await approvePending({
        ledger,
        now: () => 1_700_000_000_000,
        nonce: queuedNonce(["allow-cross"]),
        ref: "hold-cross",
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const first = await proxy.call(call, owner);
      assert.equal(textOf(first), "ok");
      assert.equal(ran, 1);
      await appendTestRecord(ledger, filler(1));
      const allowPiece = pieceWith(dir, "decisions", "allow-cross");
      const effectPiece = pieceWith(dir, "effects", "allow-cross");
      assert.ok(allowPiece && effectPiece, "allow or effect piece missing");
      assert.notEqual(allowPiece!.id, effectPiece!.id, "effect stayed in the allow's piece");
      assert.equal(effectPiece!.closed, true, "effect piece was not closed");
      assert.equal(ledger.hasPrimaryEffect("allow-cross"), true);
    } finally {
      ledger.close();
    }

    unlinkSync(join(dir, "index.jsonl"));
    const again = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    const retryProxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger: again,
      now: () => 1_700_000_000_000,
      nonce: queuedNonce(["spare-c"]),
      inner,
    });
    try {
      const retry = await retryProxy.call(call, owner);
      assert.match(textOf(retry), /^allowed:allow-cross/);
      assert.equal(ran, 1, "retry ran the tool a second time");
    } finally {
      again.close();
    }
  });

  it("a rebuilt index keeps the tenant alias and resolves when inputs sit in another piece", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r6-inputs-piece-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    const inputs = inputsLogFor(ledger);
    const row: DecisionInputs = {
      principal: { brain: "owner", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "op", via: "cli", resolves: "hold-split" },
    };
    const hash = sha256Canonical(row);
    const key = tenantKey({ brain: "owner" });
    try {
      // Placed before the piece closes, and noted as a written row is.
      await inputs.append("allow-split", row, hash);
      await appendTestRecord(ledger, filler(1));
      await appendSigned(ledger, {
        subject: "memory.put",
        requestHash: sha256Canonical({ name: "memory.put", arguments: { id: "n1" } }),
        policyHash: "ab".repeat(32),
        inputs: row,
        decision: "allow",
        reasonCode: "approved-by-operator",
        ref: "allow-split",
        effectClass: "memory.put",
        timestampMs: 1_700_000_000_000,
        nonce: "allow-split",
      }, ROW_PLACED_BY_TEST);
      assert.equal(ledger.lookupByRef(`${key}:allow-split`)?.ref, "allow-split");
      assert.deepEqual(ledger.lookupResolvedBy("hold-split"), { ref: "allow-split", kind: "allow" });
      const allowPiece = pieceWith(dir, "decisions", "allow-split");
      const inputsPiece = listPieceFiles(dir).find((p) => {
        return existsSync(p.inputs) && readFileSync(p.inputs, "utf8").includes("allow-split");
      });
      assert.ok(allowPiece && inputsPiece);
      assert.notEqual(allowPiece!.id, inputsPiece!.id, "inputs and decision landed in one piece");
    } finally {
      ledger.close();
    }

    unlinkSync(join(dir, "index.jsonl"));
    const again = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      assert.equal(again.lookupByRef(`${key}:allow-split`)?.ref, "allow-split");
      assert.deepEqual(again.lookupResolvedBy("hold-split"), { ref: "allow-split", kind: "allow" });
    } finally {
      again.close();
    }
  });
});

describe("approval release: ttl", () => {
  it("an approved call that never ran is expired after the ttl and does not run", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 10_000;
    let ran = 0;
    const policy = loadPolicy({ ...MEMORY_POLICY, approvalTtlMs: 1_000 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["spare-1", "spare-2"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("late-hold");
    const held = await proxy.call(call, owner);
    assert.match(textOf(held), /deferred:approval-required:late-hold/);
    const approved = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-late"]),
      ref: "late-hold",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    assert.equal(ran, 0);
    t = 12_000;
    const retry = await proxy.call(call, owner);
    assert.match(textOf(retry), /^denied:expired:/);
    assert.equal(ran, 0);
    assert.equal((await proxy.approvals.get("late-hold"))?.status, "approved");
  });

  it("a signed expired record from 0.12.0 is not run and is not written again", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 10_000;
    let ran = 0;
    const policy = loadPolicy({ ...MEMORY_POLICY, approvalTtlMs: 1_000 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["spare-e1", "spare-e2"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("old-hold");
    const held = await proxy.call(call, owner);
    assert.match(textOf(held), /deferred:approval-required:old-hold/);
    const approved = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-old"]),
      ref: "old-hold",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    const snap = await proxy.approvals.get("old-hold");
    assert.ok(snap?.allowRef);
    await proxy.approvals.append({ ...snap!, status: "expired" });
    const expiredInputs: DecisionInputs = {
      principal: { brain: "owner", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "verax-proxy", via: "proxy", resolves: "old-hold" },
    };
    await appendSigned(ledger, {
      subject: "memory.put",
      requestHash: sha256Canonical({ name: "memory.put", arguments: { id: "n1", body: "hello" } }),
      policyHash: policy.hash,
      inputs: expiredInputs,
      decision: "deny",
      reasonCode: "expired",
      ref: "expired-old",
      effectClass: "memory.put",
      timestampMs: t,
      nonce: "expired-old",
    });
    assert.equal((await proxy.approvals.get("old-hold"))?.status, "expired");
    assert.equal((await proxy.approvals.get("old-hold"))?.allowRef, "allow-old");
    t = 12_000;
    const before = (await ledger.decisions()).filter((d) => d.claims.reasonCode === "expired").length;
    const retry = await proxy.call(call, owner);
    const after = (await ledger.decisions()).filter((d) => d.claims.reasonCode === "expired").length;
    assert.match(textOf(retry), /^denied:expired:/);
    assert.equal(ran, 0);
    assert.equal(after, before, "a second expired record was written");
    assert.equal(after, 1);
  });
});

describe("approval release: ttl cost", () => {
  function countDecisionReads(ledger: MemoryLedger): { during: <T>(fn: () => Promise<T>) => Promise<T>; reads: () => number } {
    const original = ledger.decisions.bind(ledger);
    let reads = 0;
    let counting = false;
    ledger.decisions = async () => {
      if (counting) reads += 1;
      return original();
    };
    return {
      during: async (fn) => {
        counting = true;
        try {
          return await fn();
        } finally {
          counting = false;
        }
      },
      reads: () => reads,
    };
  }

  it("a replayed effect after the ttl does not read the whole ledger", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const counter = countDecisionReads(ledger);
    let t = 10_000;
    let ran = 0;
    const policy = loadPolicy({ ...MEMORY_POLICY, approvalTtlMs: 1_000 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["spare-r1", "spare-r2", "spare-r3", "spare-r4"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("replay-hold");
    const held = await proxy.call(call, owner);
    assert.match(textOf(held), /deferred:approval-required:replay-hold/);
    const approved = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-replay"]),
      ref: "replay-hold",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    t = 10_500;
    const first = await proxy.call(call, owner);
    assert.equal(textOf(first), "ok");
    assert.equal(ran, 1);
    t = 12_000;
    for (let i = 0; i < 3; i += 1) {
      const retry = await counter.during(() => proxy.call(call, owner));
      assert.match(textOf(retry), /^allowed:allow-replay/);
    }
    assert.equal(ran, 1);
    assert.equal(counter.reads(), 0, "a retry past the ttl read every decision");
  });

  it("a signed expired the resolution map does not name is searched for once", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const counter = countDecisionReads(ledger);
    let t = 10_000;
    let ran = 0;
    const policy = loadPolicy({ ...MEMORY_POLICY, approvalTtlMs: 1_000 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["spare-s1", "spare-s2", "spare-s3"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("search-hold");
    await proxy.call(call, owner);
    const approved = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-search"]),
      ref: "search-hold",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    const snap = await proxy.approvals.get("search-hold");
    await proxy.approvals.append({ ...snap!, status: "expired" });
    const expiredInputs: DecisionInputs = {
      principal: { brain: "owner", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "verax-proxy", via: "proxy", resolves: "search-hold" },
    };
    await appendSigned(ledger, {
      subject: "memory.put",
      requestHash: sha256Canonical({ name: "memory.put", arguments: { id: "n1", body: "hello" } }),
      policyHash: policy.hash,
      inputs: expiredInputs,
      decision: "deny",
      reasonCode: "expired",
      ref: "expired-search",
      effectClass: "memory.put",
      timestampMs: t,
      nonce: "expired-search",
    });
    t = 12_000;
    for (let i = 0; i < 3; i += 1) {
      const retry = await counter.during(() => proxy.call(call, owner));
      assert.equal(textOf(retry), "denied:expired:expired-search");
    }
    assert.equal(ran, 0);
    assert.ok(counter.reads() <= 1, `searched ${counter.reads()} times`);
  });
});

describe("approval release: one approval, one run", () => {
  it("a retry that read no effect while the first run finished does not run the tool again", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let ran = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    // The retry reads "no effect" before the first run lands it, and the first
    // run then finishes (effect recorded, in-flight entry gone) before the
    // retry looks for a run in flight. That is the window this pins.
    const original = ledger.hasPrimaryEffect.bind(ledger);
    let armed: (() => Promise<void>) | null = null;
    (ledger as unknown as { hasPrimaryEffect: (ref: string) => boolean | Promise<boolean> }).hasPrimaryEffect = (
      ref: string,
    ) => {
      const seen = original(ref);
      if (armed && ref === "allow-once" && !seen) {
        const finish = armed;
        armed = null;
        return finish().then(() => seen);
      }
      return seen;
    };
    const policy = loadPolicy(MEMORY_POLICY);
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 10_000,
      nonce: queuedNonce(["spare-o1", "spare-o2", "spare-o3", "spare-o4"]),
      inner: async () => {
        ran += 1;
        await gate;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("once-hold");
    const held = await proxy.call(call, owner);
    assert.match(textOf(held), /deferred:approval-required:once-hold/);
    const approved = await approvePending({
      ledger,
      now: () => 10_000,
      nonce: queuedNonce(["allow-once"]),
      ref: "once-hold",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    const first = proxy.call(call, owner);
    for (let i = 0; i < 50 && ran === 0; i += 1) await new Promise((r) => setTimeout(r, 1));
    assert.equal(ran, 1, "the first retry did not start the tool");
    armed = async () => {
      release();
      await first;
    };
    const second = await proxy.call(call, owner);
    assert.equal(textOf(await first), "ok");
    assert.equal(ran, 1, "one approval ran the tool twice");
    assert.match(textOf(second), /^allowed:allow-once/);
  });
});

describe("approval release: a run that was refused at the tool", () => {
  for (const mode of ["allow", "approve"] as const) {
    it(`${mode}: a retry that waits for it is told that nothing ran, and so is a later one`, async () => {
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      let asked = 0;
      let release: () => void = () => {};
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const policy = loadPolicy({ ...MEMORY_POLICY, rules: [{ ...MEMORY_POLICY.rules[0], mode }] });
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => 10_000,
        nonce: queuedNonce(["spare-n1", "spare-n2", "spare-n3", "spare-n4", "spare-n5"]),
        inner: async () => {
          asked += 1;
          await gate;
          throw new NotRun("bearer-revoked");
        },
      });
      const call = memoryCall("unrun-hold");
      if (mode === "approve") {
        assert.match(textOf(await proxy.call(call, owner)), /deferred:approval-required:unrun-hold/);
        const approved = await approvePending({
          ledger,
          now: () => 10_000,
          nonce: queuedNonce(["allow-unrun"]),
          ref: "unrun-hold",
          approverId: "op",
          via: "cli",
          policyHash: policy.hash,
          approvals: proxy.approvals,
          inputsLog: proxy.inputsLog,
        });
        assert.equal(approved.ok, true, JSON.stringify(approved));
      }
      const first = proxy.call(call, owner);
      while (asked === 0) await new Promise((r) => setTimeout(r, 1));
      const waiting = proxy.call(call, owner);
      // Turns are taken one after the other. This one's is done, so the retry had its own and waits for the run.
      const other = proxy.call(memoryCall("other-hold"), owner);
      const ends = mode === "approve" ? 1 : 2;
      while ((await ledger.decisions()).filter(({ claims }) => claims.ref?.endsWith("other-hold")).length === 0) {
        await new Promise((r) => setTimeout(r, 1));
      }
      release();
      assert.match(textOf(await first), /^denied:bearer-revoked:/);
      assert.match(textOf(await waiting), /^denied:not-run-halted:/);
      assert.match(textOf(await proxy.call(call, owner)), /^denied:not-run-halted:/);
      await other;
      assert.equal(asked, ends, "a retry asked the tool again");
      assert.deepEqual(
        (await ledger.effects()).map(({ row }) => row.effectClass),
        Array.from({ length: ends }, () => "memory.put:halted"),
      );
    });
  }
});

describe("approval release: ttl and a run in flight", () => {
  it("a retry past the ttl while the approved run is still going waits for it and replays", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 10_000;
    let ran = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const policy = loadPolicy({ ...MEMORY_POLICY, approvalTtlMs: 1_000 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["spare-f1", "spare-f2", "spare-f3", "spare-f4"]),
      inner: async () => {
        ran += 1;
        await gate;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("flying-hold");
    const held = await proxy.call(call, owner);
    assert.match(textOf(held), /deferred:approval-required:flying-hold/);
    const approved = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-flying"]),
      ref: "flying-hold",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    t = 10_500;
    const first = proxy.call(call, owner);
    for (let i = 0; i < 50 && ran === 0; i += 1) await new Promise((r) => setTimeout(r, 1));
    assert.equal(ran, 1, "the first retry did not start the tool");
    t = 12_000;
    const late = proxy.call(call, owner);
    await new Promise((r) => setTimeout(r, 5));
    // The late retry waits for the run outside the admission queue: another
    // caller is answered while the run is still going.
    const other = proxy.call(memoryCall("other-hold"), owner);
    const answered = await Promise.race([
      other.then((r) => textOf(r)),
      new Promise<string>((r) => setTimeout(() => r("blocked"), 500)),
    ]);
    assert.match(answered, /deferred:approval-required:other-hold/, "the admission queue waited for the run");
    const lateState = await Promise.race([
      late.then(() => "settled"),
      new Promise<string>((r) => setTimeout(() => r("pending"), 50)),
    ]);
    assert.equal(lateState, "pending", "the late retry answered before the run ended");
    release();
    assert.equal(textOf(await first), "ok");
    assert.match(textOf(await late), /^allowed:allow-flying/);
    const after = await proxy.call(call, owner);
    assert.match(textOf(after), /^allowed:allow-flying/);
    assert.equal(ran, 1);
    const expired = (await ledger.decisions()).filter((d) => d.claims.reasonCode === "expired");
    assert.equal(expired.length, 0, "an expired record was written over a run that started in time");
  });

  it("a recorded effect replays even when another writer bound a signed expired to the hold", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 10_000;
    let ran = 0;
    const policy = loadPolicy({ ...MEMORY_POLICY, approvalTtlMs: 1_000 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["spare-x1", "spare-x2", "spare-x3"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("cross-hold");
    await proxy.call(call, owner);
    const approved = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-crossx"]),
      ref: "cross-hold",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    t = 10_500;
    assert.equal(textOf(await proxy.call(call, owner)), "ok");
    const expiredInputs: DecisionInputs = {
      principal: { brain: "owner", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "verax-proxy", via: "proxy", resolves: "cross-hold" },
    };
    await appendSigned(ledger, {
      subject: "memory.put",
      requestHash: sha256Canonical({ name: "memory.put", arguments: { id: "n1", body: "hello" } }),
      policyHash: policy.hash,
      inputs: expiredInputs,
      decision: "deny",
      reasonCode: "expired",
      ref: "expired-cross",
      effectClass: "memory.put",
      timestampMs: 12_000,
      nonce: "expired-cross",
    });
    const snap = await proxy.approvals.get("cross-hold");
    await proxy.approvals.append({ ...snap!, status: "expired" });
    t = 12_500;
    assert.match(textOf(await proxy.call(call, owner)), /^allowed:allow-crossx/);
    assert.equal(ran, 1);
  });
});

describe("approval release: approval instant", () => {
  it("a budget guard that crosses the ttl refuses the approval with no allow and no effect", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const ttl = 60_000;
    let t = 1_000_000;
    const policy = loadPolicy({ ...SPEND_POLICY, approvalTtlMs: ttl });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["defer-clock"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const call = spendCall("clock-1", 100);
    const held = await proxy.call(call, spender);
    assert.match(textOf(held), /deferred:approval-required:clock-1/);
    const snap = await proxy.approvals.get("clock-1");
    assert.ok(snap);
    const result = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-clock", "exp-clock"]),
      ref: "clock-1",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
      budgetGuard: async () => {
        t = snap!.expiresAtMs + 5_000;
        await Promise.resolve();
        return { ok: true };
      },
    });
    assert.equal(result.ok, false, JSON.stringify(result));
    if (!result.ok) assert.equal(result.reason, "expired");
    assert.equal((await ledger.decisions()).some((d) => d.claims.decision === "allow"), false);
    assert.equal((await ledger.effects()).length, 0);
  });

  it("the budget day and the recorded approval day stay the same across midnight", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const day1 = Date.UTC(2026, 0, 1, 23, 0);
    const day2 = Date.UTC(2026, 0, 2, 0, 30);
    let t = day1;
    const policy = loadPolicy(SPEND_POLICY);
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => day1,
      nonce: queuedNonce(["defer-midnight"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const held = await proxy.call(spendCall("night-1", 100), spender);
    assert.match(textOf(held), /deferred:approval-required:night-1/);
    const real = createApprovalBudgetGuard({
      policy,
      approvals: proxy.approvals,
      now: () => t,
      ledger,
    });
    let checkedAt = 0;
    const result = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-night"]),
      ref: "night-1",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
      budgetGuard: async (snap, atMs?: number) => {
        checkedAt = typeof atMs === "number" ? atMs : t;
        const guarded = await real(snap, atMs);
        t = day2;
        return guarded;
      },
    });
    assert.equal(result.ok, true, JSON.stringify(result));
    const row = await proxy.approvals.get("night-1");
    assert.equal(typeof row?.approvedAtMs, "number");
    const effect = (await ledger.effects()).find((e) => e.row.effectClass === "spend");
    const allow = (await ledger.decisions()).find((d) => d.claims.decision === "allow");
    assert.ok(effect && allow);
    assert.equal(utcDay(checkedAt), utcDay(row!.approvedAtMs!));
    assert.equal(utcDay(allow!.claims.timestampMs), utcDay(checkedAt));
    assert.equal(utcDay(effect!.row.timestampMs), utcDay(checkedAt));
    assert.equal(allow!.claims.timestampMs, row!.approvedAtMs);
    assert.equal(effect!.row.timestampMs, row!.approvedAtMs);
  });

  it("approvePending counts an approved row through the real budget guard", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const t = Date.UTC(2026, 5, 2, 12);
    const policy = loadPolicy(SPEND_POLICY);
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["d1", "d2"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(spendCall("cap-1", 600), spender);
    const guard = createApprovalBudgetGuard({
      policy,
      approvals: proxy.approvals,
      now: () => t,
      ledger,
    });
    const first = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-cap-1"]),
      ref: "cap-1",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
      budgetGuard: guard,
    });
    assert.equal(first.ok, true, JSON.stringify(first));
    // The call-time cap would refuse a second 600 while the first is still
    // pending. Plant the second hold directly so only approvePending's guard,
    // looking at the approved row, can refuse it.
    const firstInputs = await proxy.inputsLog.get("cap-1");
    assert.ok(firstInputs);
    const secondArgs = { amountMinor: 600, currency: "USD", payee: "acme", reference: "cap-2" };
    const secondHash = sha256Canonical({ name: "spend", arguments: secondArgs });
    await appendSigned(ledger, {
      subject: "spend",
      requestHash: secondHash,
      policyHash: policy.hash,
      inputs: firstInputs,
      decision: "defer",
      reasonCode: "approval-required",
      ref: "cap-2",
      effectClass: "spend",
      timestampMs: t,
      nonce: "cap-2",
    });
    const firstRow = await proxy.approvals.get("cap-1");
    assert.ok(firstRow);
    await proxy.approvals.append({
      ...firstRow,
      ref: "cap-2",
      requestHash: secondHash,
      args: secondArgs,
      status: "pending",
      allowRef: undefined,
      approvedAtMs: undefined,
    });
    const second = await approvePending({
      ledger,
      now: () => t,
      nonce: queuedNonce(["allow-cap-2"]),
      ref: "cap-2",
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
      budgetGuard: guard,
    });
    assert.equal(second.ok, false, JSON.stringify(second));
    if (!second.ok) assert.equal(second.reason, "budget-exceeded");
  });
});

describe("approval release: index alias reads", () => {
  function watchInputs(paths: string[]) {
    const origRead = ledgerFs.readFile.bind(ledgerFs);
    const origReadSync = ledgerFs.readFileSync.bind(ledgerFs);
    const origOpen = ledgerFs.open.bind(ledgerFs);
    const hits = new Map<string, number>();
    const note = (path: unknown) => {
      const text = String(path);
      if (paths.some((p) => p === text)) hits.set(text, (hits.get(text) ?? 0) + 1);
    };
    ledgerFs.readFile = (async (path: Parameters<typeof origRead>[0], ...rest: unknown[]) => {
      note(path);
      return origRead(path, ...(rest as []));
    }) as typeof ledgerFs.readFile;
    ledgerFs.readFileSync = ((path: Parameters<typeof origReadSync>[0], ...rest: unknown[]) => {
      note(path);
      return origReadSync(path, ...(rest as []));
    }) as typeof ledgerFs.readFileSync;
    ledgerFs.open = (async (path: Parameters<typeof origOpen>[0], ...rest: unknown[]) => {
      if (String(rest[0]) !== "a") note(path);
      return origOpen(path, ...(rest as []));
    }) as typeof ledgerFs.open;
    return {
      hits,
      restore() {
        ledgerFs.readFile = origRead;
        ledgerFs.readFileSync = origReadSync;
        ledgerFs.open = origOpen;
      },
    };
  }

  it("two inputs rows for one ref keep their own aliases without reading inputs.jsonl", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r6-same-ref-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1000 });
    const inputs = inputsLogFor(ledger);
    const alice: DecisionInputs = { principal: { brain: "alice", scopes: ["verax:memory"] }, inputs: [] };
    const bob: DecisionInputs = { principal: { brain: "bob", scopes: ["verax:memory"] }, inputs: [] };
    const ref = "same-ref";
    // Both rows first, each noted under its hash as the seam notes a row.
    await inputs.append(ref, alice, sha256Canonical(alice));
    await inputs.append(ref, bob, sha256Canonical(bob));
    const watch = watchInputs([join(dir, "inputs.jsonl")]);
    try {
      await appendSigned(ledger, {
        subject: "memory.put",
        requestHash: sha256Canonical({ name: "memory.put", arguments: { id: "a" } }),
        policyHash: "aa".repeat(32),
        inputs: alice,
        decision: "allow",
        reasonCode: "approved-by-operator",
        ref,
        effectClass: "memory.put",
        timestampMs: 1,
        nonce: "n-alice",
      }, ROW_PLACED_BY_TEST);
      await appendSigned(ledger, {
        subject: "memory.put",
        requestHash: sha256Canonical({ name: "memory.put", arguments: { id: "b" } }),
        policyHash: "bb".repeat(32),
        inputs: bob,
        decision: "defer",
        reasonCode: "approval-required",
        ref,
        effectClass: "memory.put",
        timestampMs: 2,
        nonce: "n-bob",
      }, ROW_PLACED_BY_TEST);
      const lines = readLedgerIndex(dir).filter((line) => line.ref === ref && line.kind !== "effect");
      assert.equal(lines.length, 2);
      assert.equal(lines[0]!.tenantRef, tenantKey({ brain: "alice" }));
      assert.equal(lines[1]!.tenantRef, tenantKey({ brain: "bob" }));
      assert.equal(watch.hits.get(join(dir, "inputs.jsonl")) ?? 0, 0);
    } finally {
      watch.restore();
      ledger.close();
    }
  });

  it("an index fallback does not read a closed piece's inputs archive", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r6-tail-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    const inputs = inputsLogFor(ledger);
    const pad: DecisionInputs = { principal: { brain: "pad", scopes: ["verax:memory"] }, inputs: [] };
    const closedLines: string[] = [];
    for (let i = 0; i < 2000; i += 1) {
      closedLines.push(JSON.stringify({ ref: `pad-${i}`, inputs: pad }));
    }
    await inputs.append("pad-open", pad);
    appendFileSync(ledger.inputsPaths().active, `${closedLines.join("\n")}\n`);
    await appendTestRecord(ledger, filler(1));
    const closed = listPieceFiles(dir).find((p) => p.closed);
    assert.ok(closed, "no closed piece");
    const match: DecisionInputs = { principal: { brain: "owner", scopes: ["verax:memory"] }, inputs: [] };
    appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref: "tail-hit", inputs: match })}\n`);
    const watch = watchInputs([closed!.inputs]);
    try {
      await appendSigned(ledger, {
        subject: "memory.put",
        requestHash: sha256Canonical({ name: "memory.put", arguments: { id: "tail" } }),
        policyHash: "cc".repeat(32),
        inputs: match,
        decision: "defer",
        reasonCode: "approval-required",
        ref: "tail-hit",
        effectClass: "memory.put",
        timestampMs: 3,
        nonce: "tail-hit",
      }, ROW_PLACED_BY_TEST);
      assert.equal(watch.hits.get(closed!.inputs) ?? 0, 0, "closed inputs piece was read");
      assert.equal(ledger.lookupByRef(`${tenantKey({ brain: "owner" })}:tail-hit`)?.ref, "tail-hit");
    } finally {
      watch.restore();
      ledger.close();
    }
  });

  it("an unaliased index line for a buried hold does not let another tenant run the hold", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r6-bound-"));
    const ownerInputs: DecisionInputs = { principal: { brain: "owner", scopes: ["verax:memory"] }, inputs: [] };
    const decoy: DecisionInputs = { principal: { brain: "attacker", scopes: ["verax:memory"] }, inputs: [] };
    const lines = [JSON.stringify({ ref: "buried-1", inputs: ownerInputs })];
    for (let i = 0; i < 256; i += 1) lines.push(JSON.stringify({ ref: "buried-1", inputs: decoy }));
    writeFileSync(join(dir, "inputs.jsonl"), `${lines.join("\n")}\n`);
    const policy = loadPolicy(MEMORY_POLICY);
    const args = { id: "n1", body: "hello" };
    const requestHash = sha256Canonical({ name: "memory.put", arguments: args });
    // Write the hold with the seam, then simulate an older unaliased index line
    // (tenantRef: "") left by a pre-seam tail-bounded lookup and reopen.
    const setup = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      await appendSigned(setup, {
        subject: "memory.put",
        requestHash,
        policyHash: policy.hash,
        inputs: ownerInputs,
        decision: "defer",
        reasonCode: "approval-required",
        ref: "buried-1",
        effectClass: "memory.put",
        timestampMs: 5_000,
        nonce: "buried-1",
      }, ROW_PLACED_BY_TEST);
    } finally {
      setup.close();
    }
    const indexFile = join(dir, "index.jsonl");
    const rewritten = readLedgerIndex(dir).map((line) =>
      line.ref === "buried-1" && line.kind === "defer" ? { ...line, tenantRef: "" } : line,
    );
    writeFileSync(indexFile, `${rewritten.map((line) => JSON.stringify(line)).join("\n")}\n`);
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let ran = 0;
    try {
      const deferLine = readLedgerIndex(dir).find((line) => line.ref === "buried-1" && line.kind === "defer");
      assert.equal(deferLine?.tenantRef, "", "unaliased index line still produced an alias");
      const row: ApprovalRow = {
        ref: "buried-1",
        requestHash,
        subject: "memory.put",
        args,
        ruleId: "memory-put-approve",
        ruleText: "Writes need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        createdAtMs: 5_000,
        expiresAtMs: 5_000 + policy.approvalTtlMs,
        status: "pending",
        brain: "owner",
      };
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => 5_000,
        nonce: queuedNonce(["buried-allow", "buried-spare"]),
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
      await proxy.approvals.append(row);
      const approved = await approvePending({
        ledger,
        now: () => 5_000,
        nonce: queuedNonce(["allow-buried"]),
        ref: "buried-1",
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const stranger = await proxy.call(memoryCall("buried-1"), attacker);
      assert.equal(stranger.isError, true);
      assert.equal(textOf(stranger).startsWith("allowed:"), false);
      const mine = await proxy.call(memoryCall("buried-1"), owner);
      assert.match(textOf(mine), /^denied:ref-reuse:/);
      assert.equal(ran, 0);
    } finally {
      ledger.close();
    }
  });
});

describe("approval release: hash reads and empty allow", () => {
  it("a later hold inputs row does not replace the row the decision hashed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r6-hold-hash-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let ran = 0;
    const policy = loadPolicy(MEMORY_POLICY);
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 20_000,
      nonce: queuedNonce(["spare-h"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ran" }], isError: false };
      },
    });
    try {
      const call = memoryCall("hash-hold");
      const held = await proxy.call(call, owner);
      assert.match(textOf(held), /deferred:approval-required:hash-hold/);
      await proxy.inputsLog.append("hash-hold", {
        principal: { brain: "attacker", scopes: ["verax:memory"] },
        inputs: [],
      });
      const approved = await approvePending({
        ledger,
        now: () => 20_000,
        nonce: queuedNonce(["allow-hash-hold"]),
        ref: "hash-hold",
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const retry = await proxy.call(call, owner);
      assert.equal(retry.isError, false, textOf(retry));
      assert.equal(ran, 1);
    } finally {
      ledger.close();
    }
  });

  it("a later allow inputs row does not replace the row the allow hashed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-r6-allow-hash-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let ran = 0;
    const policy = loadPolicy(MEMORY_POLICY);
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 20_000,
      nonce: queuedNonce(["spare-a"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ran" }], isError: false };
      },
    });
    try {
      const call = memoryCall("hash-allow");
      const held = await proxy.call(call, owner);
      assert.match(textOf(held), /deferred:approval-required:hash-allow/);
      const approved = await approvePending({
        ledger,
        now: () => 20_000,
        nonce: queuedNonce(["allow-hash-allow"]),
        ref: "hash-allow",
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      if (!approved.ok) return;
      await proxy.inputsLog.append(approved.allowRef, {
        principal: { brain: "attacker", scopes: ["verax:memory"] },
        inputs: [],
        approver: { id: "op", via: "cli", resolves: "someone-else" },
      });
      const retry = await proxy.call(call, owner);
      assert.equal(retry.isError, false, textOf(retry));
      assert.equal(ran, 1);
    } finally {
      ledger.close();
    }
  });

  it("an empty allowRef is not an approval and the pending row expires", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let t = 10_000;
    let ran = 0;
    const policy = loadPolicy({ ...MEMORY_POLICY, approvalTtlMs: 1_000 });
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => t,
      nonce: queuedNonce(["empty-1", "empty-2"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = memoryCall("empty-allow");
    const held = await proxy.call(call, owner);
    assert.match(textOf(held), /deferred:approval-required:empty-allow/);
    const snap = await proxy.approvals.get("empty-allow");
    assert.ok(snap);
    await proxy.approvals.append({ ...snap!, allowRef: "" });
    t = 12_000;
    const retry = await proxy.call(call, owner);
    assert.match(textOf(retry), /^denied:expired:/);
    assert.equal(ran, 0);
    assert.equal((await proxy.approvals.get("empty-allow"))?.status, "expired");
  });
});
