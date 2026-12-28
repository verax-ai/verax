import type { Checked, NoReport } from "./report.ts";
import { current, isEmpty, type Answers, type Readings } from "./readings.ts";

/** What stands beside a card's sentence. `unknown` is not a mild `attention`: it says nothing was found out. */
export type Tone = "ok" | "attention" | "bad" | "unknown";

/** A sentence of the copy table, by its key. */
export type Says = { tone: Tone; key: string };

const lockHeld = (lock: Answers["health"]["lock"]): boolean => (typeof lock === "string" ? lock === "held" : lock?.held === true);

/** Is it working. A stop comes before everything else that could be said. */
export function runningSays({ health, halt }: Readings): Says {
  if (current(halt)?.halted) return { tone: "bad", key: "over.running.halted" };
  if (health === null) return { tone: "unknown", key: "over.asking" };
  if (health.failed !== null) return { tone: "bad", key: `over.running.${health.failed}` };
  const said = health.value!;
  if (said.ledgerUnsettled === true) return { tone: "bad", key: "over.running.unsettled" };
  if (said.ledgerUnreadable !== undefined) return { tone: "attention", key: "over.running.unreadable" };
  if ((said as { ok?: unknown }).ok === false) return { tone: "attention", key: "over.running.refused" };
  if (!lockHeld(said.lock)) return { tone: "attention", key: "over.running.noLock" };
  if (halt === null) return { tone: "unknown", key: "over.asking" };
  if (halt.failed !== null) return { tone: "attention", key: "over.running.haltUnknown" };
  return { tone: "ok", key: "over.running.yes" };
}

const EMPTY_LEDGER = "no decisions found";

/**
 * Are the records intact. Only the body's own check of the whole ledger is
 * let speak: a list that was read without a complaint is not one.
 */
export function intactSays(checked: Checked | NoReport | null, empty: boolean): Says {
  if (checked === null) return { tone: "unknown", key: empty ? "over.intact.empty" : "over.intact.never" };
  if (typeof checked === "string") return { tone: "unknown", key: `over.noReport.${checked}` };
  if (checked.verdict === "consistent") return { tone: "ok", key: "over.intact.consistent" };
  if (checked.verdict === "unsettled") return { tone: "attention", key: "over.intact.unsettled" };
  // Nothing found is nothing to check only where nothing was counted or shown either.
  if (empty && checked.problems.length === 1 && checked.problems[0] === EMPTY_LEDGER) {
    return { tone: "unknown", key: "over.intact.empty" };
  }
  return { tone: "bad", key: "over.intact.notShown" };
}
