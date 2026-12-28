import { strict as assert } from "node:assert";
import { mkdtempSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { decisionRecordHash, signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";

import { approvePending } from "../src/approvals.ts";
import { effectDescriptor, sha256Canonical } from "../src/hash.ts";
import { FileInputsLog, MemoryInputsLog, inputsLogFor, inputsMatchingHash } from "../src/inputs.ts";
import { FileLedger, MemoryLedger, lookupDecisionByRef, noteTenantRef } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { SerialQueue } from "../src/serial-queue.ts";
import { sealDecision, type DecisionClaims } from "../src/signing-profile.ts";
import { tenantKey } from "../src/tenant.ts";
import type { DecisionInputs, InputsLog, Ledger, Principal, ToolResult } from "../src/types.ts";
import {
  EFFECT_SIGNER,
  RECORD_SIGNER,
  ROW_PLACED_BY_TEST,
  appendTestRecord,
  queuedNonce,
  tickingNow,
  writeLedgerBefore,
} from "./helpers.ts";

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

function textOf(result: ToolResult): string {
  const part = result.content[0];
  return part?.type === "text" ? part.text : "";
}

function operatorRef(rows: { ref: string; status?: string }[], shown: string): string {
  const open = rows.filter((row) => row.status === "pending" || row.status === undefined);
  const exact = open.find((row) => row.ref === shown);
  if (exact) return exact.ref;
  const hits = [...new Set(open.filter((row) => row.ref.endsWith(`:${shown}`)).map((row) => row.ref))].sort();
  assert.equal(hits.length, 1, `shown ref ${shown} did not resolve to one pending row`);
  return hits[0]!;
}

function proxyOn(ledger: Ledger, nonce: () => string, now: () => number) {
  let ran = 0;
  const proxy = createProxy({
    policy: loadPolicy(POLICY),
    effectSigner: EFFECT_SIGNER,
    ledger,
    now,
    nonce,
    inner: async () => {
      ran += 1;
      return { content: [{ type: "text", text: "ok" }], isError: false };
    },
  });
  return { proxy, ran: () => ran };
}

describe("approval by the ref the operator is shown", () => {
  const owner: Principal = {
    brain: "brain-1",
    scopes: new Set(["verax:memory"]),
    iss: "https://issuer.example",
  };
  const other: Principal = {
    brain: "brain-2",
    scopes: new Set(["verax:memory"]),
    iss: "https://issuer.example",
  };
  const args = { id: "n1", body: "hello" };

  async function releaseShown(ledger: Ledger) {
    const nonce = queuedNonce(["shown-1", "allow-1", "other-1", "reuse-1", "used-1", "swap-1"]);
    const now = tickingNow(1_000, 10);
    const { proxy, ran } = proxyOn(ledger, nonce, now);
    const first = await proxy.call({ name: "memory.put", arguments: args }, owner);
    assert.equal(textOf(first), "deferred:approval-required:shown-1");
    const pending = await proxy.approvals.listPending();
    const stored = operatorRef(pending, "shown-1");
    const defer = (await ledger.decisions()).find((d) => d.claims.decision === "defer")!;
    const approved = await approvePending({
      ledger,
      now,
      nonce,
      ref: stored,
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true);
    const again = await approvePending({
      ledger,
      now,
      nonce,
      ref: stored,
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(again.ok, false);

    const stranger = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "shown-1" } }, other);
    assert.equal(stranger.isError, true);
    assert.equal(textOf(stranger).startsWith("allowed:"), false);
    assert.equal(ran(), 0);

    // An issuer principal opens its own hold under a scoped ref. An issuer-less
    // stranger presenting the minted ref hits the stored row and is refused.
    const bareStranger: Principal = { brain: "brain-3", scopes: new Set(["verax:memory"]) };
    const bare = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "shown-1" } }, bareStranger);
    assert.match(textOf(bare), /^denied:ref-reuse:/);
    assert.equal(ran(), 0);

    const retry = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "shown-1" } }, owner);
    assert.equal(textOf(retry), "ok");
    assert.equal(ran(), 1);

    const second = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "shown-1" } }, owner);
    assert.equal(textOf(second), "allowed:allow-1");
    assert.equal(ran(), 1);

    const changed = await proxy.call(
      { name: "memory.put", arguments: { ...args, body: "swap", _ref: "shown-1" } },
      owner,
    );
    assert.match(textOf(changed), /^denied:ref-reuse:/);
    assert.equal(ran(), 1);

    const allow = (await ledger.decisions()).find((d) => d.claims.reasonCode === "approved-by-operator")!;
    assert.equal(allow.claims.policyHash, defer.claims.policyHash);
    assert.equal(allow.claims.requestHash, defer.claims.requestHash);
    assert.equal(allow.claims.subject, defer.claims.subject);
    assert.equal((await ledger.decisions()).filter((d) => d.claims.decision === "allow").length, 1);
    return { ran: ran() };
  }

  it("releases a minted ref for the caller who was shown it", async () => {
    await releaseShown(new MemoryLedger({ recordSigner: RECORD_SIGNER }));
  });

  it("releases a minted ref recorded in the approval file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-shown-ref-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      await releaseShown(ledger);
    } finally {
      ledger.close();
    }
  });

  it("a client _ref that is already another caller's ref does not release that call", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const bob: Principal = { brain: "bob", scopes: new Set(["verax:memory"]) };
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const { proxy, ran } = proxyOn(ledger, queuedNonce(["a-deny", "b-deny", "allow-a"]), tickingNow(2_000, 10));
    const call = { name: "memory.put", arguments: { ...args, _ref: "shared" } };
    const held = await proxy.call(call, alice);
    assert.equal(textOf(held), "deferred:approval-required:shared");
    const stolen = await proxy.call(call, bob);
    assert.match(textOf(stolen), /^denied:ref-reuse:/);
    assert.equal(ran(), 0);

    const defer = (await ledger.decisions()).find((d) => d.claims.ref === "shared")!;
    const approved = await approvePending({
      ledger,
      now: tickingNow(3_000, 10),
      nonce: queuedNonce(["allow-a"]),
      ref: "shared",
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true);
    const bobRetry = await proxy.call(call, bob);
    assert.match(textOf(bobRetry), /^denied:ref-reuse:/);
    assert.equal(ran(), 0);
    const aliceRetry = await proxy.call(call, alice);
    assert.equal(textOf(aliceRetry), "ok");
    assert.equal(ran(), 1);
    assert.notEqual(tenantKey(alice), tenantKey(bob));
  });

  it("the same client _ref under another issuer does not release the approval", async () => {
    const alice: Principal = {
      brain: "brain-1",
      scopes: new Set(["verax:memory"]),
      iss: "https://issuer-a.example",
    };
    const bob: Principal = {
      brain: "brain-1",
      scopes: new Set(["verax:memory"]),
      iss: "https://issuer-b.example",
    };
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const { proxy, ran } = proxyOn(ledger, queuedNonce(["bob-hold", "allow-a"]), tickingNow(4_000, 10));
    const call = { name: "memory.put", arguments: { ...args, _ref: "shared" } };
    const held = await proxy.call(call, alice);
    assert.equal(textOf(held), "deferred:approval-required:shared");
    const defer = (await ledger.decisions())[0]!;
    assert.equal(defer.claims.ref, `${tenantKey(alice)}:shared`);
    const approved = await approvePending({
      ledger,
      now: tickingNow(5_000, 10),
      nonce: queuedNonce(["allow-a"]),
      ref: defer.claims.ref!,
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true);
    const bobCall = await proxy.call(call, bob);
    assert.equal(textOf(bobCall), "deferred:approval-required:shared");
    assert.equal(ran(), 0);
    const aliceRetry = await proxy.call(call, alice);
    assert.equal(textOf(aliceRetry), "ok");
    assert.equal(ran(), 1);
    assert.equal(sha256Canonical({ name: "memory.put", arguments: args }), defer.claims.requestHash);
  });

  it("an unindexed ledger does not let another principal release a held ref", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const bob: Principal = { brain: "bob", scopes: new Set(["verax:memory"]) };
    const ledger = new UnindexedLedger(new MemoryLedger({ recordSigner: RECORD_SIGNER }));
    const { proxy, ran } = proxyOn(ledger, queuedNonce(["deny-b", "spare-1", "spare-2"]), () => 30_000);
    const call = { name: "memory.put", arguments: { ...args, _ref: "shared" } };
    const held = await proxy.call(call, alice);
    assert.equal(textOf(held), "deferred:approval-required:shared");
    const defer = (await ledger.decisions()).find((d) => d.claims.decision === "defer")!;
    const approved = await approvePending({
      ledger,
      now: () => 30_000,
      nonce: queuedNonce(["allow-a"]),
      ref: "shared",
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true);
    const bobRetry = await proxy.call(call, bob);
    assert.notEqual(textOf(bobRetry), "ok");
    assert.match(textOf(bobRetry), /^denied:/);
    assert.equal(ran(), 0);
    const foundForBob = await lookupDecisionByRef(ledger, "shared", tenantKey(bob));
    assert.equal(foundForBob, null);
    const aliceRetry = await proxy.call(call, alice);
    assert.equal(textOf(aliceRetry), "ok");
    assert.equal(ran(), 1);
    const second = await proxy.call(call, alice);
    assert.equal(textOf(second).startsWith("allowed:"), true);
    assert.equal(ran(), 1);
  });

  it("a 0.12.0 pair of unscoped refs does not let either brain run the approval", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const bob: Principal = { brain: "bob", scopes: new Set(["verax:memory"]) };
    const dir = mkdtempSync(join(tmpdir(), "verax-unscoped-pair-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const policy = loadPolicy(POLICY);
    const now = () => 40_000;
    let ran = 0;
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now,
      nonce: queuedNonce(["deny-a", "spare-1", "spare-2"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = { name: "memory.put", arguments: { ...args, _ref: "shared" } };
    try {
      const held = await proxy.call(call, alice);
      assert.equal(textOf(held), "deferred:approval-required:shared");
      const requestHash = sha256Canonical({ name: "memory.put", arguments: args });
      const bobInputs: DecisionInputs = { principal: { brain: "bob", scopes: ["verax:memory"] }, inputs: [] };
      await proxy.inputsLog.append("shared", bobInputs);
      await appendTestRecord(ledger, {
        decider: "verax-proxy",
        subject: "memory.put",
        requestHash,
        policyHash: policy.hash,
        inputsHash: sha256Canonical(bobInputs),
        decision: "defer",
        reasonCode: "approval-required",
        ref: "shared",
        effectHash: null,
        effectClass: "memory.put",
        timestampMs: now(),
        nonce: "shared",
      }, bobInputs, ROW_PLACED_BY_TEST);
      noteTenantRef(ledger, tenantKey(bob), "shared");
      await proxy.approvals.append({
        ref: "shared",
        requestHash,
        subject: "memory.put",
        args,
        ruleId: "memory-put-approve",
        ruleText: "Writes need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        createdAtMs: now(),
        expiresAtMs: now() + POLICY.approvalTtlMs,
        status: "pending",
        brain: "bob",
      });
      const defers = (await ledger.decisions()).filter((d) => d.claims.ref === "shared" && d.claims.decision === "defer");
      assert.equal(defers.length, 2);
      const aliceRow = ledger.lookupByRef(`${tenantKey(alice)}:shared`);
      const bobRow = ledger.lookupByRef(`${tenantKey(bob)}:shared`);
      assert.ok(aliceRow);
      assert.ok(bobRow);
      assert.notEqual(aliceRow.inputsHash, bobRow.inputsHash);
      const approved = await approvePending({
        ledger,
        now,
        nonce: queuedNonce(["allow-b"]),
        ref: "shared",
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const aliceRetry = await proxy.call(call, alice);
      assert.match(textOf(aliceRetry), /^denied:principal-mismatch:/);
      assert.equal(ran, 0);
      const bobRetry = await proxy.call(call, bob);
      assert.equal(ran, 0);
      assert.match(textOf(bobRetry), /^denied:principal-mismatch:/);
    } finally {
      ledger.close();
    }
  });

  it("reopens the ledger between the hold and the release, and again after", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-shown-reopen-"));
    const nonce = queuedNonce(["shown-1", "used-1", "spare-1", "spare-2"]);
    const now = tickingNow(8_000, 10);
    let ran = 0;
    const open: FileLedger[] = [];
    const make = (ledger: FileLedger) =>
      createProxy({
        policy: loadPolicy(POLICY),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now,
        nonce,
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
    try {
      const first = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(first);
      const held = await make(first).call({ name: "memory.put", arguments: args }, owner);
      assert.equal(textOf(held), "deferred:approval-required:shown-1");
      first.close();

      const second = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(second);
      const proxy = make(second);
      const pending = await proxy.approvals.listPending();
      const stored = operatorRef(pending, "shown-1");
      const defer = (await second.decisions()).find((d) => d.claims.decision === "defer")!;
      const approved = await approvePending({
        ledger: second,
        now,
        nonce: queuedNonce(["allow-1"]),
        ref: stored,
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const retry = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: "shown-1" } }, owner);
      assert.equal(textOf(retry), "ok");
      assert.equal(ran, 1);
      second.close();

      const third = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(third);
      const again = await make(third).call({ name: "memory.put", arguments: { ...args, _ref: "shown-1" } }, owner);
      assert.equal(textOf(again), "allowed:allow-1");
      assert.equal(ran, 1);
    } finally {
      for (const ledger of open) ledger.close();
    }
  });

  it("a missing approvals snapshot still expires the hold, and the tool does not run", async () => {
    const ttl = 1_000;
    const policy = loadPolicy({ ...POLICY, approvalTtlMs: ttl });
    let t = 5_000;
    const now = () => t;
    const dir = mkdtempSync(join(tmpdir(), "verax-expire-nosnap-"));
    const open: FileLedger[] = [];
    let ran = 0;
    const make = (ledger: FileLedger) =>
      createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now,
        nonce: queuedNonce(["allow-e", "deny-e", "spare-e"]),
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
    const caller: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
    const call = { name: "memory.put", arguments: { ...args, _ref: "exp-1" } };
    try {
      const first = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(first);
      const proxy = make(first);
      const held = await proxy.call(call, caller);
      assert.equal(textOf(held), "deferred:approval-required:exp-1");
      const defer = (await first.decisions()).find((d) => d.claims.decision === "defer")!;
      t = 5_500;
      const approved = await approvePending({
        ledger: first,
        now,
        nonce: queuedNonce(["allow-e"]),
        ref: defer.claims.ref!,
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      first.close();
      unlinkSync(join(dir, "approvals.jsonl"));
      t = 5_000 + ttl + 1;
      const second = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(second);
      const retry = await make(second).call(call, caller);
      assert.match(textOf(retry), /^denied:expired:/);
      assert.equal(ran, 0);
    } finally {
      for (const ledger of open) ledger.close();
    }
  });

  it("an approval release does not run when the start mark cannot be written", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-mark-release-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let ran = 0;
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 60_000,
      nonce: queuedNonce(["allow-m", "deny-m", "spare-m"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const caller: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
    const call = { name: "memory.put", arguments: { ...args, _ref: "mark-1" } };
    try {
      const held = await proxy.call(call, caller);
      assert.equal(textOf(held), "deferred:approval-required:mark-1");
      const defer = (await ledger.decisions()).find((d) => d.claims.decision === "defer")!;
      const approved = await approvePending({
        ledger,
        now: () => 60_000,
        nonce: queuedNonce(["allow-m"]),
        ref: defer.claims.ref!,
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      writeFileSync(join(dir, "in-flight"), "not a directory\n");
      const retry = await proxy.call(call, caller);
      assert.match(textOf(retry), /^denied:in-flight-unwritable:/);
      assert.equal(ran, 0);
    } finally {
      ledger.close();
    }
  });

  it("a call that is not an approval release still runs when the start mark cannot be written", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-mark-allow-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let ran = 0;
    const proxy = createProxy({
      policy: loadPolicy({
        version: 1,
        default: "deny",
        approvalTtlMs: POLICY.approvalTtlMs,
        rules: [{ id: "read", tool: "memory.get", requires: ["verax:memory"], text: "Read." }],
      }),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 70_000,
      nonce: queuedNonce(["allow-g"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    try {
      writeFileSync(join(dir, "in-flight"), "not a directory\n");
      const out = await proxy.call(
        { name: "memory.get", arguments: { id: "n1" } },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      assert.equal(textOf(out), "ok");
      assert.equal(ran, 1);
    } finally {
      ledger.close();
    }
  });

  /** `named` is the row the defer's inputsHash names; null plants a defer signed with no inputsHash. */
  async function plantedUnscoped(named: DecisionInputs | null, ref: string, inputsLog?: InputsLog) {
    const attacker: Principal = { brain: "attacker", scopes: new Set(["verax:memory"]) };
    const ledger = new UnindexedLedger(new MemoryLedger({ recordSigner: RECORD_SIGNER }));
    const policy = loadPolicy(POLICY);
    let ran = 0;
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      ...(inputsLog ? { inputsLog } : {}),
      now: () => 50_000,
      nonce: queuedNonce(["deny-p", "deny-q", "deny-r"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const requestHash = sha256Canonical({ name: "memory.put", arguments: args });
    const row: DecisionInputs = { principal: { brain: "attacker", scopes: ["verax:memory"] }, inputs: [] };
    const allowInputs: DecisionInputs = {
      principal: { brain: "attacker", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "op", via: "cli", resolves: ref },
    };
    await proxy.inputsLog.append(ref, row);
    await proxy.inputsLog.append("allow-plant", allowInputs);
    const defer: DecisionClaims = {
      decider: "verax-proxy",
      subject: "memory.put",
      requestHash,
      policyHash: policy.hash,
      inputsHash: null,
      decision: "defer",
      reasonCode: "approval-required",
      ref,
      effectHash: null,
      effectClass: "memory.put",
      timestampMs: 50_000,
      nonce: ref,
    };
    if (named) await appendTestRecord(ledger, defer, named, ROW_PLACED_BY_TEST);
    else ledger.plantWithoutInputsHash(defer);
    await appendTestRecord(ledger, {
      decider: "verax-operator",
      subject: "memory.put",
      requestHash,
      policyHash: policy.hash,
      inputsHash: sha256Canonical(allowInputs),
      decision: "allow",
      reasonCode: "approved-by-operator",
      ref: "allow-plant",
      effectHash: sha256Canonical(effectDescriptor("memory.put", args)),
      effectClass: "memory.put",
      timestampMs: 50_000,
      nonce: "allow-plant",
    }, allowInputs, ROW_PLACED_BY_TEST);
    await proxy.approvals.append({
      ref,
      requestHash,
      subject: "memory.put",
      args,
      ruleId: "memory-put-approve",
      ruleText: "Writes need operator approval.",
      inputsSummary: { count: 0, ids: [] },
      createdAtMs: 50_000,
      expiresAtMs: 50_000 + POLICY.approvalTtlMs,
      status: "approved",
      allowRef: "allow-plant",
      approvedAtMs: 50_000,
      brain: "attacker",
    });
    const retry = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: ref } }, attacker);
    return { retry, ran, ledger, attacker, inputsLog: inputsLog ?? proxy.inputsLog };
  }

  it("an unindexed decision with no inputsHash does not let the last inputs row run the tool", async () => {
    const { retry, ran, ledger, attacker, inputsLog } = await plantedUnscoped(null, "bare-1");
    assert.equal(ran, 0);
    assert.equal(textOf(retry), "denied:ref-reuse:deny-p");
    assert.equal(await lookupDecisionByRef(ledger, "bare-1", tenantKey(attacker), inputsLog), null);
  });

  it("an unindexed decision whose inputsHash does not match its inputs row does not run the tool", async () => {
    const other: DecisionInputs = { principal: { brain: "victim", scopes: ["verax:memory"] }, inputs: [] };
    const log = new HashBlindInputsLog();
    const { retry, ran, ledger, attacker } = await plantedUnscoped(other, "bare-2", log);
    assert.equal(ran, 0);
    assert.equal(textOf(retry), "denied:ref-reuse:deny-p");
    assert.equal(await lookupDecisionByRef(ledger, "bare-2", tenantKey(attacker), log), null);
  });

  it("a restart with a longer ttl and no snapshot is expired and the tool does not run", async () => {
    const originalTtl = 1_000;
    const short = loadPolicy({ ...POLICY, approvalTtlMs: originalTtl });
    const long = loadPolicy({ ...POLICY, approvalTtlMs: 86_400_000 });
    assert.notEqual(short.hash, long.hash);
    let t = 10_000;
    const now = () => t;
    const dir = mkdtempSync(join(tmpdir(), "verax-expire-longer-"));
    const open: FileLedger[] = [];
    let ran = 0;
    const caller: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
    const call = { name: "memory.put", arguments: { ...args, _ref: "exp-long" } };
    try {
      const firstLedger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(firstLedger);
      const first = createProxy({
        policy: short,
        effectSigner: EFFECT_SIGNER,
        ledger: firstLedger,
        now,
        nonce: queuedNonce(["allow-long", "spare-long"]),
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
      const held = await first.call(call, caller);
      assert.equal(textOf(held), "deferred:approval-required:exp-long");
      const defer = (await firstLedger.decisions()).find((d) => d.claims.decision === "defer")!;
      const approved = await approvePending({
        ledger: firstLedger,
        now,
        nonce: queuedNonce(["allow-long"]),
        ref: defer.claims.ref!,
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: first.approvals,
        inputsLog: first.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      firstLedger.close();
      unlinkSync(join(dir, "approvals.jsonl"));
      t = 10_000 + originalTtl + 1;
      const secondLedger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(secondLedger);
      const retry = await createProxy({
        policy: long,
        effectSigner: EFFECT_SIGNER,
        ledger: secondLedger,
        now,
        nonce: queuedNonce(["deny-long", "spare-long-2"]),
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      }).call(call, caller);
      assert.equal(ran, 0);
      assert.match(textOf(retry), /^denied:expired:/);
    } finally {
      for (const ledger of open) ledger.close();
    }
  });

  it("a separate inputs log still lets the owner of an unindexed hold release once", async () => {
    const ownerBrain: Principal = { brain: "owner", scopes: new Set(["verax:memory"]) };
    const ledger = new UnindexedLedger(new MemoryLedger({ recordSigner: RECORD_SIGNER }));
    const inputsLog = new MemoryInputsLog();
    let ran = 0;
    const nonce = queuedNonce(["used-sep", "spare-sep", "spare-sep-2"]);
    const now = tickingNow(90_000, 10);
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      inputsLog,
      now,
      nonce,
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = { name: "memory.put", arguments: { ...args, _ref: "own-1" } };
    const held = await proxy.call(call, ownerBrain);
    assert.equal(textOf(held), "deferred:approval-required:own-1");
    const defer = (await ledger.decisions()).find((d) => d.claims.decision === "defer")!;
    const approved = await approvePending({
      ledger,
      now,
      nonce: queuedNonce(["allow-sep"]),
      ref: defer.claims.ref!,
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    const retry = await proxy.call(call, ownerBrain);
    assert.equal(textOf(retry), "ok");
    assert.equal(ran, 1);
    const again = await proxy.call(call, ownerBrain);
    assert.equal(again.isError, false);
    assert.equal(textOf(again).startsWith("allowed:"), true);
    assert.equal(ran, 1);
  });

  it("an approval with no state directory does not run a second time when the effect was not recorded", async () => {
    const caller: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
    const ledger = new ThrowEffectOnce({ recordSigner: RECORD_SIGNER });
    let ran = 0;
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 110_000,
      nonce: queuedNonce(["used-h", "deny-h", "spare-h"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = { name: "memory.put", arguments: { ...args, _ref: "h1" } };
    const held = await proxy.call(call, caller);
    assert.equal(textOf(held), "deferred:approval-required:h1");
    const defer = (await ledger.decisions()).find((d) => d.claims.decision === "defer")!;
    assert.equal(defer.claims.ref, "h1");
    const approved = await approvePending({
      ledger,
      now: () => 110_000,
      nonce: queuedNonce(["allow-h"]),
      ref: "h1",
      approverId: "op",
      via: "cli",
      policyHash: defer.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    const first = await proxy.call(call, caller);
    assert.match(textOf(first), /^effect-unrecorded:/);
    assert.equal(ran, 1);
    const second = await proxy.call(call, caller);
    assert.equal(ran, 1);
    assert.notEqual(textOf(second), "ok");
    assert.match(textOf(second), /^denied:outcome-unknown:/);
    assert.equal(second.isError, true);
  });

  it("once bob's release has an effect, alice is refused and is not shown that result", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const bob: Principal = { brain: "bob", scopes: new Set(["verax:memory"]) };
    const dir = mkdtempSync(join(tmpdir(), "verax-unscoped-shown-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const policy = loadPolicy(POLICY);
    const now = () => 120_000;
    let ran = 0;
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now,
      nonce: queuedNonce(["deny-a", "spare-1", "spare-2"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "bob-ran" }], isError: false };
      },
    });
    const call = { name: "memory.put", arguments: { ...args, _ref: "shared" } };
    try {
      const held = await proxy.call(call, alice);
      assert.equal(textOf(held), "deferred:approval-required:shared");
      const requestHash = sha256Canonical({ name: "memory.put", arguments: args });
      const bobInputs: DecisionInputs = { principal: { brain: "bob", scopes: ["verax:memory"] }, inputs: [] };
      await proxy.inputsLog.append("shared", bobInputs);
      await appendTestRecord(ledger, {
        decider: "verax-proxy",
        subject: "memory.put",
        requestHash,
        policyHash: policy.hash,
        inputsHash: sha256Canonical(bobInputs),
        decision: "defer",
        reasonCode: "approval-required",
        ref: "shared",
        effectHash: null,
        effectClass: "memory.put",
        timestampMs: now(),
        nonce: "shared",
      }, bobInputs, ROW_PLACED_BY_TEST);
      noteTenantRef(ledger, tenantKey(bob), "shared");
      await proxy.approvals.append({
        ref: "shared",
        requestHash,
        subject: "memory.put",
        args,
        ruleId: "memory-put-approve",
        ruleText: "Writes need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        createdAtMs: now(),
        expiresAtMs: now() + POLICY.approvalTtlMs,
        status: "pending",
        brain: "bob",
      });
      const approved = await approvePending({
        ledger,
        now,
        nonce: queuedNonce(["allow-b"]),
        ref: "shared",
        approverId: "op",
        via: "cli",
        policyHash: policy.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      assert.equal(approved.ok && approved.allowRef, "allow-b");
      await ledger.appendEffect(
        {
          ref: "allow-b",
          effectHash: sha256Canonical(effectDescriptor("memory.put", args)),
          effectClass: "memory.put",
          timestampMs: now(),
          actor: "bob",
        },
        "self",
        sha256Canonical({ content: [{ type: "text", text: "bob-ran" }], isError: false }),
      );
      const aliceRetry = await proxy.call(call, alice);
      assert.equal(ran, 0);
      assert.equal(aliceRetry.isError, true);
      assert.notEqual(textOf(aliceRetry), "allowed:allow-b");
      assert.equal(textOf(aliceRetry).includes("bob-ran"), false);
      // The principal check, not some later refusal: it runs before the replay.
      assert.match(textOf(aliceRetry), /^denied:principal-mismatch:/);
    } finally {
      ledger.close();
    }
  });

  it("a release under a policy that would allow the call is refused when the hold was made under another policy", async () => {
    const heldPolicy = loadPolicy(POLICY);
    const allowing = loadPolicy({
      version: 1,
      default: "deny",
      approvalTtlMs: POLICY.approvalTtlMs,
      rules: [
        {
          id: "memory-put-approve",
          tool: "memory.put",
          requires: ["verax:memory"],
          text: "Writes need operator approval.",
        },
      ],
    });
    assert.notEqual(heldPolicy.hash, allowing.hash);
    const caller: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
    assert.equal(
      allowing.evaluate({ name: "memory.put", arguments: args }, caller).decision,
      "allow",
    );
    const dir = mkdtempSync(join(tmpdir(), "verax-policy-changed-"));
    const open: FileLedger[] = [];
    let ran = 0;
    const inner = async () => {
      ran += 1;
      return { content: [{ type: "text" as const, text: "ok" }], isError: false };
    };
    const call = { name: "memory.put", arguments: { ...args, _ref: "pol-1" } };
    try {
      const firstLedger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(firstLedger);
      const first = createProxy({
        policy: heldPolicy,
        effectSigner: EFFECT_SIGNER,
        ledger: firstLedger,
        now: () => 130_000,
        nonce: queuedNonce(["spare-p1"]),
        inner,
      });
      const held = await first.call(call, caller);
      assert.equal(textOf(held), "deferred:approval-required:pol-1");
      const defer = (await firstLedger.decisions()).find((d) => d.claims.decision === "defer")!;
      const approved = await approvePending({
        ledger: firstLedger,
        now: () => 130_000,
        nonce: queuedNonce(["allow-p"]),
        ref: defer.claims.ref!,
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: first.approvals,
        inputsLog: first.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      firstLedger.close();
      const secondLedger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      open.push(secondLedger);
      const retry = await createProxy({
        policy: allowing,
        effectSigner: EFFECT_SIGNER,
        ledger: secondLedger,
        now: () => 130_000,
        nonce: queuedNonce(["deny-p", "spare-p2"]),
        inner,
      }).call(call, caller);
      assert.equal(ran, 0);
      assert.equal(retry.isError, true);
      assert.match(textOf(retry), /^denied:policy-changed:/);
    } finally {
      for (const ledger of open) ledger.close();
    }
  });

  it("an allow that shares the hold's ref binding but not its arguments is hash-mismatch and does not run", async () => {
    const caller: Principal = { brain: "brain-1", scopes: new Set(["verax:memory"]) };
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const policy = loadPolicy(POLICY);
    let ran = 0;
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 140_000,
      nonce: queuedNonce(["deny-mis", "spare-mis"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = { name: "memory.put", arguments: { ...args, _ref: "h-mis" } };
    const held = await proxy.call(call, caller);
    assert.equal(textOf(held), "deferred:approval-required:h-mis");
    const defer = (await ledger.decisions()).find((d) => d.claims.decision === "defer")!;
    const otherArgs = { id: "n1", body: "other" };
    const otherHash = sha256Canonical({ name: "memory.put", arguments: otherArgs });
    assert.notEqual(otherHash, defer.claims.requestHash);
    const allowInputs: DecisionInputs = {
      principal: { brain: "brain-1", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "op", via: "cli", resolves: "h-mis" },
    };
    await proxy.inputsLog.append("allow-mis", allowInputs);
    await appendTestRecord(ledger, {
      decider: "verax-operator",
      subject: "memory.put",
      requestHash: otherHash,
      policyHash: defer.claims.policyHash,
      inputsHash: sha256Canonical(allowInputs),
      decision: "allow",
      reasonCode: "approved-by-operator",
      ref: "allow-mis",
      effectHash: sha256Canonical(effectDescriptor("memory.put", otherArgs)),
      effectClass: "memory.put",
      timestampMs: 140_000,
      nonce: "allow-mis",
    }, allowInputs, ROW_PLACED_BY_TEST);
    await proxy.approvals.updateStatus("h-mis", "approved", { allowRef: "allow-mis", approvedAtMs: 140_000 });
    const retry = await proxy.call(call, caller);
    assert.equal(ran, 0);
    assert.match(textOf(retry), /^denied:hash-mismatch:/);
    assert.equal(retry.isError, true);
  });

  it("the allow record's principal must match the caller", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const policy = loadPolicy(POLICY);
    let ran = 0;
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 50_000,
      nonce: queuedNonce(["deny-bound"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const requestHash = sha256Canonical({ name: "memory.put", arguments: args });
    const holdRef = "hold-b";
    const holdInputs: DecisionInputs = { principal: { brain: "alice", scopes: ["verax:memory"] }, inputs: [] };
    const allowInputs: DecisionInputs = {
      principal: { brain: "bob", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "op", via: "cli", resolves: holdRef },
    };
    await proxy.inputsLog.append(holdRef, holdInputs);
    await proxy.inputsLog.append("allow-b", allowInputs);
    await appendSigned(ledger, {
      subject: "memory.put",
      requestHash,
      policyHash: policy.hash,
      inputs: holdInputs,
      decision: "defer",
      reasonCode: "approval-required",
      ref: holdRef,
      effectClass: "memory.put",
      timestampMs: 50_000,
      nonce: holdRef,
    });
    await appendSigned(ledger, {
      decider: "verax-operator",
      subject: "memory.put",
      requestHash,
      policyHash: policy.hash,
      inputs: allowInputs,
      decision: "allow",
      reasonCode: "approved-by-operator",
      ref: "allow-b",
      effectHash: sha256Canonical(effectDescriptor("memory.put", args)),
      effectClass: "memory.put",
      timestampMs: 50_000,
      nonce: "allow-b",
    });
    noteTenantRef(ledger, tenantKey(alice), holdRef);
    await proxy.approvals.append({
      ref: holdRef,
      requestHash,
      subject: "memory.put",
      args,
      ruleId: "memory-put-approve",
      ruleText: "Writes need operator approval.",
      inputsSummary: { count: 0, ids: [] },
      createdAtMs: 50_000,
      expiresAtMs: 50_000 + POLICY.approvalTtlMs,
      status: "approved",
      allowRef: "allow-b",
      approvedAtMs: 50_000,
      brain: "alice",
    });
    const retry = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: holdRef } }, alice);
    assert.equal(ran, 0);
    assert.match(textOf(retry), /^denied:principal-mismatch:/);
  });

  it("a release reads the inputsHash row, not the ref's last inputs row", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const dir = mkdtempSync(join(tmpdir(), "verax-hash-row-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const policy = loadPolicy(POLICY);
    let ran = 0;
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 50_000,
      nonce: queuedNonce(["deny-last"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const requestHash = sha256Canonical({ name: "memory.put", arguments: args });
    const holdRef = "held-last";
    const bobHold: DecisionInputs = { principal: { brain: "bob", scopes: ["verax:memory"] }, inputs: [] };
    const aliceHold: DecisionInputs = { principal: { brain: "alice", scopes: ["verax:memory"] }, inputs: [] };
    const bobAllow: DecisionInputs = {
      principal: { brain: "bob", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "op", via: "cli", resolves: holdRef },
    };
    const aliceAllow: DecisionInputs = {
      principal: { brain: "alice", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "op", via: "cli", resolves: holdRef },
    };
    try {
      await proxy.inputsLog.append(holdRef, bobHold);
      await proxy.inputsLog.append(holdRef, aliceHold);
      await appendSigned(ledger, {
        subject: "memory.put",
        requestHash,
        policyHash: policy.hash,
        inputs: bobHold,
        decision: "defer",
        reasonCode: "approval-required",
        ref: holdRef,
        effectClass: "memory.put",
        timestampMs: 50_000,
        nonce: holdRef,
      });
      noteTenantRef(ledger, tenantKey(alice), holdRef);
      await proxy.inputsLog.append("allow-last", bobAllow);
      await proxy.inputsLog.append("allow-last", aliceAllow);
      await appendSigned(ledger, {
        decider: "verax-operator",
        subject: "memory.put",
        requestHash,
        policyHash: policy.hash,
        inputs: bobAllow,
        decision: "allow",
        reasonCode: "approved-by-operator",
        ref: "allow-last",
        effectHash: sha256Canonical(effectDescriptor("memory.put", args)),
        effectClass: "memory.put",
        timestampMs: 50_000,
        nonce: "allow-last",
      });
      await proxy.approvals.append({
        ref: holdRef,
        requestHash,
        subject: "memory.put",
        args,
        ruleId: "memory-put-approve",
        ruleText: "Writes need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        createdAtMs: 50_000,
        expiresAtMs: 50_000 + POLICY.approvalTtlMs,
        status: "approved",
        allowRef: "allow-last",
        approvedAtMs: 50_000,
        brain: "alice",
      });
      const retry = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: holdRef } }, alice);
      assert.equal(ran, 0);
      assert.match(textOf(retry), /^denied:principal-mismatch:/);
    } finally {
      ledger.close();
    }
  });

  it("inputsMatchingHash returns null when getMatching hands back a different row", async () => {
    const stored: DecisionInputs = { principal: { brain: "alice", scopes: ["verax:memory"] }, inputs: [] };
    const log = new HashBlindInputsLog();
    await log.append("r", stored);
    const other = sha256Canonical({ principal: { brain: "bob", scopes: ["verax:memory"] }, inputs: [] });
    assert.equal(await inputsMatchingHash(log, "r", other), null);
  });

  it("a hold indexed before inputsHash existed is principal-mismatch", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const policy = loadPolicy(POLICY);
    const requestHash = sha256Canonical({ name: "memory.put", arguments: args });
    const holdRef = "old-hold";
    const holdInputs: DecisionInputs = { principal: { brain: "alice", scopes: ["verax:memory"] }, inputs: [] };
    const allowInputs: DecisionInputs = {
      principal: { brain: "alice", scopes: ["verax:memory"] },
      inputs: [],
      approver: { id: "op", via: "cli", resolves: holdRef },
    };
    // The seam refuses a record with no inputsHash, so the hold is one an
    // older writer left on disk, read back when the ledger opens.
    const dir = mkdtempSync(join(tmpdir(), "verax-old-hold-"));
    writeLedgerBefore(dir, [
      {
        claims: {
          decider: "verax-proxy",
          subject: "memory.put",
          requestHash,
          policyHash: policy.hash,
          inputsHash: null,
          decision: "defer",
          reasonCode: "approval-required",
          ref: holdRef,
          effectHash: null,
          effectClass: "memory.put",
          timestampMs: 50_000,
          nonce: holdRef,
        },
        rows: [
          { ref: holdRef, inputs: holdInputs },
          { ref: "allow-old", inputs: allowInputs },
        ],
      },
      {
        claims: {
          decider: "verax-operator",
          subject: "memory.put",
          requestHash,
          policyHash: policy.hash,
          inputsHash: sha256Canonical(allowInputs),
          decision: "allow",
          reasonCode: "approved-by-operator",
          ref: "allow-old",
          effectHash: sha256Canonical(effectDescriptor("memory.put", args)),
          effectClass: "memory.put",
          timestampMs: 50_000,
          nonce: "allow-old",
        },
      },
    ]);
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let ran = 0;
    try {
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => 50_000,
        nonce: queuedNonce(["deny-old"]),
        inner: async () => {
          ran += 1;
          return { content: [{ type: "text", text: "ok" }], isError: false };
        },
      });
      noteTenantRef(ledger, tenantKey(alice), holdRef);
      await proxy.approvals.append({
        ref: holdRef,
        requestHash,
        subject: "memory.put",
        args,
        ruleId: "memory-put-approve",
        ruleText: "Writes need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        createdAtMs: 50_000,
        expiresAtMs: 50_000 + POLICY.approvalTtlMs,
        status: "approved",
        allowRef: "allow-old",
        approvedAtMs: 50_000,
        brain: "alice",
      });
      const retry = await proxy.call({ name: "memory.put", arguments: { ...args, _ref: holdRef } }, alice);
      assert.equal(ran, 0);
      assert.match(textOf(retry), /^denied:principal-mismatch:/);
      assert.equal(ledger.lookupByRef(holdRef)?.inputsHash, undefined);
    } finally {
      ledger.close();
    }
  });

  it("an empty tenantRef on the same ref leaves the hold unproven", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const dir = mkdtempSync(join(tmpdir(), "verax-empty-tenant-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const policy = loadPolicy(POLICY);
    let ran = 0;
    const proxy = createProxy({
      policy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 40_000,
      nonce: queuedNonce(["allow-empty", "deny-empty"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const call = { name: "memory.put", arguments: { ...args, _ref: "shared" } };
    try {
      const held = await proxy.call(call, alice);
      assert.equal(textOf(held), "deferred:approval-required:shared");
      const defer = (await ledger.decisions()).find((d) => d.claims.ref === "shared")!;
      const approved = await approvePending({
        ledger,
        now: () => 40_000,
        nonce: queuedNonce(["allow-empty"]),
        ref: "shared",
        approverId: "op",
        via: "cli",
        policyHash: defer.claims.policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true, JSON.stringify(approved));
      const nameless = { inputs: [] } as unknown as DecisionInputs;
      await proxy.inputsLog.append("shared", nameless);
      await appendSigned(ledger, {
        subject: "memory.put",
        requestHash: defer.claims.requestHash,
        policyHash: policy.hash,
        inputs: nameless,
        decision: "defer",
        reasonCode: "approval-required",
        ref: "shared",
        effectClass: "memory.put",
        timestampMs: 40_000,
        nonce: "shared-2",
      });
      const retry = await proxy.call(call, alice);
      assert.equal(ran, 0);
      assert.match(textOf(retry), /^denied:principal-mismatch:/);
    } finally {
      ledger.close();
    }
  });
});

/** First effect write throws once. Later writes go through. No `dir`, so there is no start file. */
class ThrowEffectOnce extends MemoryLedger {
  private left = 1;
  override async appendEffect(
    row: Parameters<MemoryLedger["appendEffect"]>[0],
    witnessClass?: Parameters<MemoryLedger["appendEffect"]>[1],
    resultHash?: Parameters<MemoryLedger["appendEffect"]>[2],
    externalReceipt?: Parameters<MemoryLedger["appendEffect"]>[3],
  ): Promise<void> {
    if (this.left > 0) {
      this.left -= 1;
      throw new Error("effect-disk");
    }
    return super.appendEffect(row, witnessClass, resultHash, externalReceipt);
  }
}

/** A record whose inputs row the test has already placed: the seam writes no second row. */
function appendSigned(
  ledger: Pick<Ledger, "signingProfile" | "appendDecisionChained">,
  claims: {
    decider?: string;
    subject: string;
    requestHash: string;
    policyHash: string;
    inputs: DecisionInputs;
    decision: "allow" | "deny" | "defer";
    reasonCode: string;
    ref: string;
    effectHash?: string | null;
    effectClass: string;
    timestampMs: number;
    nonce: string;
  },
): Promise<unknown> {
  return appendTestRecord(ledger, {
    decider: claims.decider ?? "verax-proxy",
    subject: claims.subject,
    requestHash: claims.requestHash,
    policyHash: claims.policyHash,
    inputsHash: null,
    decision: claims.decision,
    reasonCode: claims.reasonCode,
    ref: claims.ref,
    effectHash: claims.effectHash ?? null,
    effectClass: claims.effectClass,
    timestampMs: claims.timestampMs,
    nonce: claims.nonce,
  }, claims.inputs, ROW_PLACED_BY_TEST);
}

/** `getMatching` returns the stored row and ignores the hash. The re-hash has to refuse it. */
class HashBlindInputsLog implements InputsLog {
  private readonly rows = new Map<string, DecisionInputs>();

  async append(ref: string, inputs: DecisionInputs): Promise<void> {
    this.rows.set(ref, inputs);
  }

  async get(ref: string): Promise<DecisionInputs | null> {
    return this.rows.get(ref) ?? null;
  }

  async getMatching(ref: string, _hash: string): Promise<DecisionInputs | null> {
    return this.get(ref);
  }
}

/** Ledger interface only. No `lookupByRef`, so the proxy uses the decision scan. */
class UnindexedLedger implements Ledger {
  private readonly inner: MemoryLedger;
  private readonly records: SignedDecisionRecord[] = [];
  private readonly q = new SerialQueue();
  constructor(inner: MemoryLedger) {
    this.inner = inner;
  }
  signingProfile: Ledger["signingProfile"] = () => this.inner.signingProfile();
  /** The seam's order, on this test ledger's own records. */
  appendDecisionChained: Ledger["appendDecisionChained"] = (profile, entry, build) =>
    this.q.enqueue(async () => {
      if (profile !== this.signingProfile()) throw new Error("profile-changed");
      const last = this.records.at(-1);
      const signed = sealDecision(profile, RECORD_SIGNER, entry, last ? profile.identity(last) : null, build);
      await (entry.inputsLog ?? inputsLogFor(this)).append(entry.ref, entry.inputs, entry.inputsHash);
      this.records.push(signed);
      return { ref: entry.ref, recordHash: profile.identity(signed), profile };
    });
  /** Test only: a record an older writer signed with no inputsHash, chained to the tail. */
  plantWithoutInputsHash(claims: DecisionClaims): void {
    const last = this.records.at(-1);
    this.records.push(
      signDecisionRecord(
        { ...claims, inputsHash: null, prevRecordHash: last ? decisionRecordHash(last) : null },
        RECORD_SIGNER.privateKeyPem,
        RECORD_SIGNER.publicKeyPem,
      ),
    );
  }
  appendEffect: Ledger["appendEffect"] = (row, witnessClass, resultHash, externalReceipt) =>
    this.inner.appendEffect(row, witnessClass, resultHash, externalReceipt);
  decisions: Ledger["decisions"] = async () => [...this.records];
  effects: Ledger["effects"] = () => this.inner.effects();
  lastDecisionHash: Ledger["lastDecisionHash"] = async () => {
    const last = this.records.at(-1);
    return last ? decisionRecordHash(last) : null;
  };
  exportExtract: Ledger["exportExtract"] = (window, signer) => this.inner.exportExtract(window, signer);
}

describe("index alias follows the decision inputsHash", () => {
  function brainKey(brain: string): string {
    return tenantKey({ brain });
  }

  async function plant(dir: string, order: "match-then-decoy" | "decoy-then-match", ref: string) {
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const inputs = new FileInputsLog(dir, () => ledger.inputsPaths(), (rowRef, row, hash) => ledger.noteInputs(rowRef, row, hash));
    const match: DecisionInputs = { principal: { brain: "victim", scopes: ["verax:memory"] }, inputs: [] };
    const decoy: DecisionInputs = { principal: { brain: "attacker", scopes: ["verax:memory"] }, inputs: [] };
    if (order === "match-then-decoy") {
      await inputs.append(ref, match, sha256Canonical(match));
      await inputs.append(ref, decoy, sha256Canonical(decoy));
    } else {
      await inputs.append(ref, decoy, sha256Canonical(decoy));
      await inputs.append(ref, match, sha256Canonical(match));
    }
    const requestHash = sha256Canonical({ name: "memory.put", arguments: { id: ref } });
    const policyHash = sha256Canonical({ policy: "alias" });
    await appendSigned(ledger, {
      subject: "memory.put",
      requestHash,
      policyHash,
      inputs: match,
      decision: "defer",
      reasonCode: "approval-required",
      ref,
      effectClass: "memory.put",
      timestampMs: 1,
      nonce: ref,
    });
    return ledger;
  }

  it("an index alias follows inputsHash, not the newest inputs row", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-alias-recent-"));
    const ledger = await plant(dir, "match-then-decoy", "alias-recent");
    try {
      assert.equal(ledger.lookupByRef(`${brainKey("attacker")}:alias-recent`), null);
      assert.equal(ledger.lookupByRef(`${brainKey("victim")}:alias-recent`)?.ref, "alias-recent");
    } finally {
      ledger.close();
    }
  });

  it("a rebuilt index aliases inputsHash, not the positional inputs row", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-alias-rebuild-"));
    const first = await plant(dir, "decoy-then-match", "alias-rebuild");
    first.close();
    unlinkSync(join(dir, "index.jsonl"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      assert.equal(ledger.lookupByRef(`${brainKey("attacker")}:alias-rebuild`), null);
      assert.equal(ledger.lookupByRef(`${brainKey("victim")}:alias-rebuild`)?.ref, "alias-rebuild");
    } finally {
      ledger.close();
    }
  });
});
