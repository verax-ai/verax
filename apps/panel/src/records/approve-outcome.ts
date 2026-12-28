import { NO_ANSWER, NOT_SENT } from "../approve-ceremony.ts";
import type { Copy } from "../copy.ts";
import { fillCopy } from "../fill.ts";
import type { ApproveOutcome } from "../observatory/Observatory.tsx";
import type { PendingApproval } from "../rail/types.ts";

/**
 * The sentence an approve control prints once the body has answered. Two
 * screens approve - the pending list and the black box console - and both say
 * exactly this, so the words for "stale" or "refused" cannot drift apart.
 */
export function approveOutcomeText(copy: Copy, out: ApproveOutcome): string {
  if (out.ok) return fillCopy(copy["approve.done"], { ref: out.allowRef });
  if (out.allowRef !== undefined) return fillCopy(copy["approve.already"], { ref: out.allowRef });
  if (out.error === "expired") return copy["approve.expired"];
  if (out.error === "already-resolved") return copy["approve.ended"];
  if (out.error === "stale") return copy["approve.stale"];
  if (out.error === "sample-not-sent") return copy["approve.sample"];
  if (out.error === "approve-cancelled") return copy["approve.cancelled"];
  if (out.error === NOT_SENT) return copy["approve.notSent"];
  if (out.error === NO_ANSWER) return copy["approve.noAnswer"];
  if (out.error === "passkey-closed") return copy["approve.passkeyClosed"];
  return fillCopy(copy["approve.refused"], { reason: out.error });
}

/** How a call ended, by what the body said to a press. Null: nothing says that it did, so it can be asked about again. */
export function endOf(out: ApproveOutcome): Exclude<PendingApproval["status"], "pending"> | null {
  if (out.ok || out.allowRef !== undefined) return "approved";
  if (out.error === "expired") return "expired";
  return out.error === "already-resolved" ? "closed" : null;
}

export function approveFailureText(copy: Copy, err: unknown): string {
  return fillCopy(copy["approve.refused"], { reason: err instanceof Error ? err.message : "unknown" });
}
