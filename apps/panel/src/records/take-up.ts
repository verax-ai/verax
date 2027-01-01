import type { RailAction } from "../rail/types.ts";

/**
 * True for the record that an operator's approval was used: the agent came back
 * for the call. It decides about no call, so it is no refusal, though the ledger
 * holds it as a deny. The rule is the proxy's own `isTakeUp`.
 */
export function isTakeUp({ record: { claims } }: RailAction): boolean {
  return (
    claims.subject === "verax.approval" &&
    claims.effectClass === "verax.control" &&
    claims.reasonCode === "approval-taken-up"
  );
}

/** A call that the ledger refused. */
export const isRefusal = (action: RailAction): boolean =>
  action.record.claims.decision === "deny" && !isTakeUp(action);

/**
 * An approval that says its use is recorded, and no record of that is on the
 * page. A record is newer than what it is about, and the page holds the newest.
 */
export function approvalUnused(action: RailAction, actions: readonly RailAction[]): boolean {
  const { decision, ref } = action.record.claims;
  return (
    decision === "allow" &&
    action.inputs?.approver?.takeUp === "recorded" &&
    !actions.some((other) => isTakeUp(other) && other.inputs?.takeUp?.allow === ref)
  );
}
