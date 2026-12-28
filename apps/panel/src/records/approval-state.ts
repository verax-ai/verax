import type { PendingApproval, RailAction } from "../rail/types.ts";

export type ApprovalResolution = "waiting" | "resolved" | "expired" | "closed" | "not-deferred";

/** Last ledger row for each approval request. A later row overwrites an earlier one. */
export function lastApprovalByRef(rows: readonly PendingApproval[]): Map<string, PendingApproval> {
  const map = new Map<string, PendingApproval>();
  for (const row of rows) map.set(row.ref, row);
  return map;
}

/**
 * The approval row that answers a decision's ref.
 * Prefer a row whose allowRef is the decision, then a row whose own ref is.
 * The last match of that preferred kind wins.
 */
export function approvalForRef(
  rows: readonly PendingApproval[],
  ref: string | null,
): PendingApproval | undefined {
  if (ref === null || ref === "") return undefined;
  let byAllow: PendingApproval | undefined;
  let byRef: PendingApproval | undefined;
  for (const row of rows) {
    if (row.allowRef && row.allowRef === ref) byAllow = row;
    if (row.ref === ref) byRef = row;
  }
  return byAllow ?? byRef;
}

/**
 * The held calls that have no row and that a record on the page has closed.
 * The hold is signed first and its row follows, so a disk that refuses the row
 * leaves the hold alone. The record that closes it names it: that is read here,
 * and nothing is said of a call that no record closed.
 */
export function closedWithoutRow(
  actions: readonly RailAction[],
  rows: readonly PendingApproval[],
): PendingApproval[] {
  const closing = new Map<string, RailAction>();
  for (const action of actions) {
    const held = action.inputs?.approver?.resolves;
    const { decision, reasonCode } = action.record.claims;
    if (held && (decision === "allow" || (decision === "deny" && reasonCode === "expired"))) closing.set(held, action);
  }
  if (closing.size === 0) return [];
  const known = new Set(rows.map((row) => row.ref));
  return actions.flatMap((action): PendingApproval[] => {
    const { ref, decision, requestHash, subject } = action.record.claims;
    const by = ref !== null && decision === "defer" && !known.has(ref) ? closing.get(ref)?.record.claims : undefined;
    if (ref === null || by === undefined || !requestHash || by.requestHash !== requestHash) return [];
    const inputs = action.inputs?.inputs ?? [];
    return [{
      ref,
      requestHash,
      subject,
      ruleText: action.rule && !("missing" in action.rule) ? action.rule.text ?? null : null,
      inputsSummary: { count: inputs.length, ids: inputs.map((input) => input.id) },
      // The deadline stood on the row that is not there. It had passed by the time of this record.
      expiresAtMs: by.timestampMs,
      status: by.decision === "allow" ? "approved" : "expired",
      ...(by.decision === "allow" && by.ref !== null ? { allowRef: by.ref } : {}),
      brain: action.inputs?.principal.brain ?? "",
    }];
  });
}

/**
 * The rows with the calls `closedWithoutRow` finds put in where they were held,
 * oldest first as the body lists them: the last one answered is the last here.
 * A row whose hold is not on the page is older than every hold that is.
 */
export function withClosed(
  actions: readonly RailAction[],
  rows: readonly PendingApproval[],
): PendingApproval[] {
  const heldAt = new Map(
    actions.flatMap(({ record: { claims } }): [string, number][] =>
      claims.decision === "defer" && claims.ref !== null ? [[claims.ref, claims.timestampMs]] : [],
    ),
  );
  const lone = closedWithoutRow(actions, rows).sort((a, b) => heldAt.get(a.ref)! - heldAt.get(b.ref)!);
  const all: PendingApproval[] = [];
  for (const row of rows) {
    while (lone.length > 0 && heldAt.get(lone[0]!.ref)! < (heldAt.get(row.ref) ?? 0)) all.push(lone.shift()!);
    all.push(row);
  }
  return [...all, ...lone];
}

export function resolutionOf(
  action: RailAction,
  approvals: readonly PendingApproval[],
): ApprovalResolution {
  if (action.record.claims.decision !== "defer") return "not-deferred";
  const snap = approvalForRef(approvals, action.record.claims.ref);
  if (!snap) return "waiting";
  if (snap.status === "pending") return "waiting";
  if (snap.status === "approved") return "resolved";
  return snap.status;
}
