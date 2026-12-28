import { strict as assert } from "node:assert";
import { describe, it } from "node:test";
import { pairFromLedger } from "../src/records/pair.ts";
import type { PendingApproval, RailAction } from "../src/rail/types.ts";

function row(opts: {
  ref: string;
  decision: "allow" | "deny" | "defer";
  reason: string;
  requestHash?: string;
  resolves?: string;
  decider?: string;
  brain?: string;
}): RailAction {
  return {
    record: {
      claims: {
        subject: "spend",
        decision: opts.decision,
        reasonCode: opts.reason,
        timestampMs: 1,
        decider: opts.decider ?? "verax-proxy",
        ref: opts.ref,
        requestHash: opts.requestHash,
        policyHash: "f7",
        effectHash: null,
      },
    },
    effect: null,
    rule: null,
    finding: null,
    inputs: opts.resolves || opts.brain
      ? {
          principal: { brain: opts.brain ?? "dev-brain", scopes: ["verax:pay"] },
          inputs: [],
          ...(opts.resolves ? { approver: { id: "operator-1", via: "cli", resolves: opts.resolves } } : {}),
        }
      : undefined,
  };
}

describe("defer-approve pair", () => {
  it("shows both records from allowRef and from approver.resolves", () => {
    const defer = row({
      ref: "kart-test-2",
      decision: "defer",
      reason: "approval-required",
      requestHash: "shared",
    });
    const allow = row({
      ref: "398befdf-78f6-4780-833b-aa7c7ee5ef5d",
      decision: "allow",
      reason: "approved-by-operator",
      requestHash: "shared",
      resolves: "kart-test-2",
      decider: "verax-operator",
    });
    const approvals: PendingApproval[] = [
      {
        ref: "kart-test-2",
        requestHash: "shared",
        subject: "spend",
        ruleText: "need approval",
        inputsSummary: { count: 0, ids: [] },
        expiresAtMs: 9,
        status: "approved",
        brain: "dev-brain",
        allowRef: "398befdf-78f6-4780-833b-aa7c7ee5ef5d",
      },
    ];
    const fromAllow = pairFromLedger([defer, allow], allow, approvals);
    assert.equal(fromAllow.defer?.record.claims.ref, "kart-test-2");
    assert.equal(fromAllow.resolution?.record.claims.ref, "398befdf-78f6-4780-833b-aa7c7ee5ef5d");
    const fromDefer = pairFromLedger([defer, allow], defer, approvals);
    assert.equal(fromDefer.defer?.record.claims.ref, "kart-test-2");
    assert.equal(fromDefer.resolution?.record.claims.ref, "398befdf-78f6-4780-833b-aa7c7ee5ef5d");
  });

  it("does not make one call the answer to another because they ask for the same thing", () => {
    const same = { requestHash: "shared" } as const;
    const defer = row({ ref: "a-1", decision: "defer", reason: "approval-required", brain: "agent-a", ...same });
    const others = [
      row({ ref: "b-1", decision: "allow", reason: "approved-by-operator", brain: "agent-b", ...same }),
      row({ ref: "a-2", decision: "allow", reason: "ok", brain: "agent-a", ...same }),
      row({ ref: "a-3", decision: "deny", reason: "halted", brain: "agent-a", ...same }),
      row({ ref: "a-4", decision: "defer", reason: "approval-required", brain: "agent-a", ...same }),
      row({ ref: "a-5", decision: "allow", reason: "approved-by-operator", brain: "agent-a", resolves: "a-4", ...same }),
    ];
    for (const other of others) {
      assert.equal(pairFromLedger([defer, other], defer, []).resolution, null, other.record.claims.ref);
      assert.notEqual(pairFromLedger([defer, other], other, []).defer?.record.claims.ref, "a-1", other.record.claims.ref);
    }
  });

  it("does not call a call held that a rule let through, nor a missing end the answer to a held one", () => {
    const first = row({ ref: "c-1", decision: "allow", reason: "ok", requestHash: "x" });
    const held = row({ ref: "c-2", decision: "defer", reason: "approval-required", requestHash: "y" });
    const noEnd = (resolves: string, requestHash: string) => row({ ref: `n-${resolves}`, decision: "deny", reason: "outcome-unknown", requestHash, resolves });
    const ofFirst = noEnd("c-1", "x");
    assert.deepEqual(pairFromLedger([first, ofFirst], ofFirst, []), { defer: null, resolution: null });
    const ofHeld = noEnd("c-2", "y");
    const yes = row({ ref: "c-3", decision: "allow", reason: "approved-by-operator", requestHash: "y", resolves: "c-2" });
    assert.equal(pairFromLedger([ofHeld, yes, held], held, []).resolution, yes);
    assert.equal(pairFromLedger([ofHeld, held], held, []).resolution, null);
    assert.deepEqual(pairFromLedger([ofHeld, yes, held], ofHeld), { defer: held, resolution: yes });
    assert.deepEqual(pairFromLedger([ofHeld, held], ofHeld), { defer: held, resolution: null });
  });

  it("does not call a refused retry the answer to the call it names", () => {
    const defer = row({ ref: "a-1", decision: "defer", reason: "approval-required" });
    const allow = row({ ref: "a-2", decision: "allow", reason: "approved-by-operator", resolves: "a-1" });
    const late = row({ ref: "a-4", decision: "deny", reason: "expired", resolves: "a-1" });
    for (const reason of ["policy-changed", "inputs-changed", "tenant-mismatch", "outcome-unknown"]) {
      const retry = row({ ref: "a-3", decision: "deny", reason, resolves: "a-1" });
      assert.deepEqual(pairFromLedger([retry, allow, defer], retry), { defer, resolution: allow }, reason);
      assert.deepEqual(pairFromLedger([retry, allow, defer], defer), { defer, resolution: allow }, reason);
      assert.deepEqual(pairFromLedger([retry, defer], retry), { defer, resolution: null }, reason);
    }
    assert.deepEqual(pairFromLedger([late, defer], late), { defer, resolution: late });
  });

  it("does not guess which call an approval is for that names none", () => {
    const same = { requestHash: "shared", brain: "agent-a" } as const;
    const defer = row({ ref: "a-1", decision: "defer", reason: "approval-required", ...same });
    const old = row({ ref: "a-2", decision: "allow", reason: "approved-by-operator", ...same });
    assert.equal(pairFromLedger([defer, old], defer).resolution, null);
    assert.deepEqual(pairFromLedger([defer, old], old), { defer: null, resolution: null });
    // The list of approvals names it.
    const named = { ref: "a-1", status: "approved", allowRef: "a-2" } as PendingApproval;
    for (const seen of [defer, old]) assert.deepEqual(pairFromLedger([defer, old], seen, [named]), { defer, resolution: old });
  });
});
