import type { Copy } from "../copy.ts";
import type { ApproveOutcome } from "../observatory/Observatory.tsx";
import type { PendingApproval } from "../rail/types.ts";
import { pendingMoney } from "./ApproveControl.tsx";
import { approveOutcomeText } from "./approve-outcome.ts";
import { LocalTime } from "./LocalTime.tsx";
import { shownText } from "./shown-text.ts";

/** The answer to the last press that ended a call, with the call it was about. */
export type EndedCall = { ref: string; row: PendingApproval | null; atMs: number; out: ApproveOutcome };

/**
 * What came of a press whose row has left the list. The line names the call
 * and the time, and says that this one is over: another call can stand beside
 * it, waiting or approved, for the same payee and the same amount.
 */
export function ApproveResult({ copy, ended, className }: { copy: Copy; ended: EndedCall; className: string }) {
  const { row } = ended;
  return (
    <p data-testid="approve-outcome" className={className} role="status">
      {copy["approve.over"]}
      {" · "}
      <LocalTime ms={ended.atMs} />
      {row !== null ? (
        <>
          {" · "}
          <b>
            {shownText(row.subject)}
            {pendingMoney(copy, row)}
          </b>
        </>
      ) : null}
      {" · "}
      {approveOutcomeText(copy, ended.out)}
    </p>
  );
}
