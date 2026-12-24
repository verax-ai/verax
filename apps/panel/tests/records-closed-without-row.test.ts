// The body signs a hold first and writes its row in the approvals file after
// that. A disk that refuses the row leaves the hold alone, and the page must
// not call it waiting once a signed record has closed it.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { chainFor } from "../src/blackbox/recorder.ts";
import { consoleView } from "../src/blackbox/console.ts";
import { closedWithoutRow, resolutionOf, withClosed } from "../src/records/approval-state.ts";
import type { PendingApproval, RailAction } from "../src/rail/types.ts";

function record(over: Partial<RailAction["record"]["claims"]>, resolves?: string): RailAction {
  return {
    record: {
      claims: {
        subject: "memory.put", decision: "defer", reasonCode: "approval-required", timestampMs: 10, decider: "verax-proxy",
        ref: "held", requestHash: "a1", policyHash: "f7", effectHash: null, ...over,
      },
    },
    effect: null,
    rule: { id: "put", tool: "memory.put", mode: "approve", text: "A write is held." } as unknown as RailAction["rule"],
    finding: null,
    inputs: {
      principal: { brain: "owner", scopes: [] },
      inputs: [],
      ...(resolves ? { approver: { id: "verax-proxy", via: "proxy", resolves } } : {}),
    },
  };
}
const hold = record({});
const ranOut = record({ decision: "deny", reasonCode: "expired", ref: "x-1", timestampMs: 90 }, "held");
const approved = record({ decision: "allow", reasonCode: "approved-by-operator", ref: "allow-1", timestampMs: 50 }, "held");
const said = (actions: RailAction[], rows: PendingApproval[] = []) => {
  const all = withClosed(actions, rows);
  return [resolutionOf(hold, all), chainFor(hold, actions, all).find((link) => link.id === "approval")?.say];
};

describe("a held call the body has no row for", () => {
  it("waits while no record has closed it", () => {
    assert.deepEqual(said([hold]), ["waiting", "approval.waiting"]);
  });

  it("is closed as the signed record has it", () => {
    assert.deepEqual(said([ranOut, hold]), ["expired", "approval.expired"]);
    assert.deepEqual(said([approved, hold]), ["resolved", "approval.done"]);
    assert.deepEqual(closedWithoutRow([ranOut, hold], []), [{
      ref: "held", requestHash: "a1", subject: "memory.put", ruleText: "A write is held.", inputsSummary: { count: 0, ids: [] },
      expiresAtMs: 90, status: "expired", brain: "owner",
    }]);
    assert.equal(consoleView([ranOut, hold], closedWithoutRow([ranOut, hold], [])).kind, "expired");
  });

  it("is not closed by a record about another call, or by a refusal that lets it be answered again", () => {
    const other = record({ decision: "deny", reasonCode: "expired", ref: "x-2" }, "another");
    const changed = record({ decision: "deny", reasonCode: "expired", ref: "x-3", requestHash: "b2" }, "held");
    const model = record({ decision: "deny", reasonCode: "model-weights-changed:owner", ref: "x-4" }, "held");
    for (const each of [other, changed, model]) assert.deepEqual(closedWithoutRow([each, hold], []), []);
  });

  it("stands where it was held, so the console opens on the newest call that was answered", () => {
    const rowOf = (ref: string, status: PendingApproval["status"] = "approved") => ({ ref, status, expiresAtMs: 99 }) as PendingApproval;
    const older = record({ ref: "older", timestampMs: 5 });
    const newer = record({ ref: "newer", timestampMs: 20 });
    const order = (actions: RailAction[], rows: PendingApproval[]) => withClosed(actions, rows).map((row) => row.ref);
    assert.deepEqual(order([ranOut, hold, older], [rowOf("not on the page"), rowOf("older")]), ["not on the page", "older", "held"]);
    assert.deepEqual(order([ranOut, newer, hold, older], [rowOf("older"), rowOf("newer")]), ["older", "held", "newer"]);
    const view = consoleView([ranOut, hold, older], withClosed([ranOut, hold, older], [rowOf("older")]));
    assert.deepEqual([view.kind, view.kind === "none" ? null : view.row.ref], ["expired", "held"]);
    // One that still waits comes first, wherever it stands.
    const waits = consoleView([ranOut, hold, older], withClosed([ranOut, hold, older], [rowOf("older", "pending")]));
    assert.deepEqual([waits.kind, waits.kind === "none" ? null : waits.row.ref], ["waiting", "older"]);
  });

  it("leaves the row to speak when there is one", () => {
    const row = { ref: "held", status: "pending", expiresAtMs: 99 } as PendingApproval;
    assert.deepEqual(closedWithoutRow([ranOut, hold], [row]), []);
  });
});
