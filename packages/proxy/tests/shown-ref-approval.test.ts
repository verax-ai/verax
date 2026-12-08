import { strict as assert } from "node:assert";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { approvePending } from "../src/approvals.ts";
import { sha256Canonical } from "../src/hash.ts";
import { FileLedger, MemoryLedger } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { tenantKey } from "../src/tenant.ts";
import type { Ledger, Principal, ToolResult } from "../src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./helpers.ts";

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
    recordSigner: RECORD_SIGNER,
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
    const nonce = queuedNonce(["shown-1", "allow-1", "other-1", "reuse-1"]);
    const now = tickingNow(1_000, 10);
    const { proxy, ran } = proxyOn(ledger, nonce, now);
    const first = await proxy.call({ name: "memory.put", arguments: args }, owner);
    assert.equal(textOf(first), "deferred:approval-required:shown-1");
    const pending = await proxy.approvals.listPending();
    const stored = operatorRef(pending, "shown-1");
    const defer = (await ledger.decisions()).find((d) => d.claims.decision === "defer")!;
    const approved = await approvePending({
      ledger,
      recordSigner: RECORD_SIGNER,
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
      recordSigner: RECORD_SIGNER,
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
    await releaseShown(new MemoryLedger());
  });

  it("releases a minted ref recorded in the approval file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-shown-ref-"));
    const ledger = new FileLedger(dir);
    try {
      await releaseShown(ledger);
    } finally {
      ledger.close();
    }
  });

  it("a client _ref that is already another caller's ref does not release that call", async () => {
    const alice: Principal = { brain: "alice", scopes: new Set(["verax:memory"]) };
    const bob: Principal = { brain: "bob", scopes: new Set(["verax:memory"]) };
    const ledger = new MemoryLedger();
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
      recordSigner: RECORD_SIGNER,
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
    const ledger = new MemoryLedger();
    const { proxy, ran } = proxyOn(ledger, queuedNonce(["bob-hold", "allow-a"]), tickingNow(4_000, 10));
    const call = { name: "memory.put", arguments: { ...args, _ref: "shared" } };
    const held = await proxy.call(call, alice);
    assert.equal(textOf(held), "deferred:approval-required:shared");
    const defer = (await ledger.decisions())[0]!;
    assert.equal(defer.claims.ref, `${tenantKey(alice)}:shared`);
    const approved = await approvePending({
      ledger,
      recordSigner: RECORD_SIGNER,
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
});
