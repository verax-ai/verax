import type { PendingApproval, RailAction } from "../rail/types.ts";

export type DecisionPair = {
  defer: RailAction | null;
  resolution: RailAction | null;
};

function byRef(actions: readonly RailAction[], ref: string | null | undefined): RailAction | null {
  if (!ref) return null;
  return actions.find((a) => a.record.claims.ref === ref) ?? null;
}

const isHeld = (action: RailAction): boolean => action.record.claims.decision === "defer";

/** A refused retry names the held call too. What answers it is a yes, or its time running out. */
const isAnswer = ({ record: { claims } }: RailAction): boolean => claims.decision === "allow" || claims.reasonCode === "expired";

/**
 * Pair a defer with its operator resolution from what the ledger itself says:
 * approval.allowRef or inputs.approver.resolves. The arguments' hash is the
 * same for every call that asks for the same thing, so it pairs nothing.
 * Contest can refine this; it is not required to see both records.
 */
export function pairFromLedger(
  actions: readonly RailAction[],
  selected: RailAction | null,
  approvals: readonly PendingApproval[] = [],
): DecisionPair {
  if (!selected) return { defer: null, resolution: null };
  const ref = selected.record.claims.ref;
  const defer = isHeld(selected)
    ? selected
    : (byRef(actions, selected.inputs?.approver?.resolves) ?? byRef(actions, approvals.find((p) => p.allowRef && p.allowRef === ref)?.ref));
  // A refusal can name a call that a rule let through. That one was never held.
  if (!defer || !isHeld(defer)) return { defer: null, resolution: null };
  if (defer !== selected && isAnswer(selected)) return { defer, resolution: selected };
  const held = defer.record.claims.ref;
  const answer =
    byRef(actions, [...approvals].reverse().find((p) => p.ref === held)?.allowRef) ??
    actions.find((a) => a.inputs?.approver?.resolves === held && isAnswer(a)) ??
    null;
  return { defer, resolution: answer };
}
