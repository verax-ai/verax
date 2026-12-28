import { effectsByRef } from "./parse.ts";
import type { RailAction, RailEffect } from "./types.ts";

/**
 * The rows the screen holds, with a fresh batch folded in: one row per ref,
 * the incoming one when both have it (its effect may have landed since),
 * newest first.
 */
export function mergeActions(held: RailAction[], incoming: RailAction[]): RailAction[] {
  const byRef = new Map<string, RailAction>();
  const rows: RailAction[] = [];
  const keyOf = (action: RailAction) => action.record.claims.ref ?? `at:${action.record.claims.timestampMs}`;
  for (const action of incoming) byRef.set(keyOf(action), action);
  for (const action of held) {
    const key = keyOf(action);
    if (!byRef.has(key)) byRef.set(key, action);
  }
  for (const action of byRef.values()) rows.push(action);
  return newestFirst(rows);
}

/** By stamp, and in the order they came in where two are equal. */
export function newestFirst(rows: readonly RailAction[]): RailAction[] {
  return [...rows].sort((a, b) => b.record.claims.timestampMs - a.record.claims.timestampMs);
}

/**
 * The rows with the effects the screen has read. A call ends after it was let
 * through, so its end can come in an answer that does not hold the call.
 */
export function withEffects(actions: readonly RailAction[], effects: readonly RailEffect[]): RailAction[] {
  const byRef = effectsByRef(effects);
  return actions.map((action) => {
    const effect = byRef.get(action.record.claims.ref ?? "");
    return effect === undefined || effect === action.effect ? action : { ...action, effect };
  });
}
