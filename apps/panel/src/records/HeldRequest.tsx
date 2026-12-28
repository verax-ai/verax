import type { Copy } from "../copy.ts";
import type { PendingApproval } from "../rail/types.ts";
import { escaped, shownText } from "./shown-text.ts";

/** Why a held call gets no approve button, or null when the body has held both who asked and what for to the signed record, and says them. */
export function notApprovable(copy: Copy, row: PendingApproval): string | null {
  if (row.bound === false) return copy["held.unbound"];
  if (row.bound !== true || row.principalBound !== true || !isArgs(row.args)) return copy["held.unknown"];
  return null;
}

/** The type is this page's word for it; the row is the body's. */
const isArgs = (args: unknown): boolean => typeof args === "object" && args !== null && !Array.isArray(args);

/** The line breaks are the layout's own: JSON has written out any inside a value, and doubled every backslash. */
const laidOut = (args: Record<string, unknown>): string => JSON.stringify(args, null, 2).split("\n").map(escaped).join("\n");

/** Enough of what it asks for to tell one held call from the next in a list. The question itself shows all of it. */
export function requestExcerpt(row: PendingApproval): string | null {
  if (row.bound !== true || !isArgs(row.args)) return null;
  const all = JSON.stringify(row.args);
  return escaped(all.length > 200 ? `${all.slice(0, 200)}…` : all);
}

/**
 * What a yes is about, on every screen that asks for one: who asked, and the
 * arguments as the body will send them.
 */
export function HeldRequest({ copy, row }: { copy: Copy; row: PendingApproval }) {
  return (
    <div className="held-request" data-testid="held-request">
      <p>
        {copy["held.agent"]} <bdi>{shownText(row.brain)}</bdi>
      </p>
      <p>{copy["held.args"]}</p>
      <pre tabIndex={0}>{laidOut(row.args ?? {})}</pre>
    </div>
  );
}
