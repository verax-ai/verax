import type { Copy } from "../copy.ts";
import type { PendingApproval, RailAction } from "../rail/types.ts";
import { claimCode, outcomeText } from "./line.ts";

/**
 * Plain label first, the ledger code beside it in a smaller muted face.
 * A code with no row in the copy table is the code alone.
 * The text is `outcomeText`, so the list, the detail and the tests agree.
 */
export function OutcomeLabel({
  copy,
  action,
  pending,
}: {
  copy: Copy;
  action: RailAction;
  pending: readonly PendingApproval[];
}) {
  const { decision, reasonCode } = action.record.claims;
  const code = claimCode(decision, reasonCode);
  const plain = copy[`outcome.${code}`];
  const full = outcomeText(copy, action, pending);
  const head = plain ? `${plain} ${code}` : code;
  const tail = full.startsWith(head) ? full.slice(head.length) : "";
  return (
    <span className="outcome-label">
      {plain ? <span className="outcome-plain">{plain}</span> : null}
      {plain ? " " : null}
      <span className={plain ? "outcome-code" : undefined}>{code}</span>
      {tail}
    </span>
  );
}

/** The same label for a decision and reason that are not a whole record. */
export function OutcomeCode({
  copy,
  decision,
  reasonCode,
}: {
  copy: Copy;
  decision: string;
  reasonCode: string;
}) {
  const code = claimCode(decision, reasonCode);
  const plain = copy[`outcome.${code}`];
  if (!plain) return <span className="outcome-label">{code}</span>;
  return (
    <span className="outcome-label">
      <span className="outcome-plain">{plain}</span> <span className="outcome-code">{code}</span>
    </span>
  );
}
