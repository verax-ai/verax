import { panelCopy } from "../copy.ts";
import { readLang } from "../lang.ts";
import type { ApproveOutcome } from "../observatory/Observatory.tsx";
import type { PendingApproval } from "../rail/types.ts";
import { approveFailureText, approveOutcomeText, endOf } from "./approve-outcome.ts";
import { usePinnedApproval } from "./approve-pin.ts";
import { HeldRequest, notApprovable } from "./HeldRequest.tsx";
import { formatMinor } from "./money.ts";
import { shownText } from "./shown-text.ts";

/**
 * The ledger holds money in minor units. The record screen was taught to read
 * them in 3fafdcb; this list kept printing the stored number beside the
 * currency, which states a sum a hundred times too large, and its test froze
 * that. An amount that cannot be read is left out rather than shown raw.
 *
 * Only a payment has an amount in minor units and a payee the policy lists.
 * Another tool's fields by those names are its own.
 */
export function pendingMoney(copy: ReturnType<typeof panelCopy>, row: PendingApproval): string {
  if (row.subject !== "spend") return "";
  const money = formatMinor(row.amount, row.currency, readLang()) ?? copy["spend.amount.unmeasured"];
  return row.payee === undefined ? ` · ${money}` : ` · ${money} → ${shownText(row.payee)}`;
}

/**
 * Money leaving, and it cannot be taken back. So: the tap asks first and
 * repeats what is about to be approved in the operator's own language; the
 * request the screen was showing goes along with the answer, so the body can
 * refuse if the screen has gone stale; and nothing here says "approved" that
 * the body did not say first - a refusal is repeated with its own reason.
 */
export function ApproveControl({
  copy,
  row,
  behind,
  onApprove,
}: {
  copy: ReturnType<typeof panelCopy>;
  row: PendingApproval;
  /** The list this row is from is an old one: the call can have been answered since, so it is not offered. */
  behind: boolean;
  onApprove: (ref: string, requestHash: string) => Promise<ApproveOutcome>;
}) {
  const pin = usePinnedApproval(row);

  const refused = notApprovable(copy, row);
  if (refused !== null) return <p data-testid="approve-unbound">{refused}</p>;
  if (!pin.asking) {
    return (
      <>
        {pin.said === null ? null : (
          <p data-testid="approve-outcome" className="approve-outcome">
            {pin.said.text}
          </p>
        )}
        {behind || pin.said?.over ? null : (
          <button type="button" className="approve focusable" onClick={() => pin.ask()}>
            {copy["approve.button"]}
          </button>
        )}
      </>
    );
  }
  return (
    <div data-testid="approve-confirm" className="approve-confirm">
      <p>{copy["approve.title"]}</p>
      <p>
        {shownText(row.subject)}
        {pendingMoney(copy, row)}
      </p>
      <p className="muted">{row.ruleText ?? copy["line.rule.missing"]}</p>
      <HeldRequest copy={copy} row={row} />
      <button
        type="button"
        className="approve focusable"
        disabled={pin.sending || behind}
        onClick={() => {
          const started = pin.beginSend();
          if (!started) return;
          void onApprove(started.row.ref, started.row.requestHash).then(
            (out) => pin.finish(started.epoch, approveOutcomeText(copy, out), endOf(out) !== null),
            (err: unknown) => pin.finish(started.epoch, approveFailureText(copy, err), false),
          );
        }}
      >
        {pin.sending ? copy["approve.sending"] : copy["approve.yes"]}
      </button>
      <button type="button" className="focusable" disabled={pin.sending} onClick={() => pin.dismiss()}>
        {copy["approve.no"]}
      </button>
    </div>
  );
}
