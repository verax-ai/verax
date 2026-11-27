import type { DecisionModel } from "./types.ts";

/** The model object a signed inputs row may carry. A row without it is unchanged. */
export function decisionModelFrom(inputs: unknown): DecisionModel | null {
  if (inputs === null || typeof inputs !== "object" || Array.isArray(inputs)) return null;
  const model = (inputs as { model?: unknown }).model;
  if (model === undefined) return null;
  if (model === null || typeof model !== "object" || Array.isArray(model)) return null;
  const rec = model as { id?: unknown; digest?: unknown; source?: unknown };
  if (typeof rec.id !== "string" || rec.id === "") return null;
  const digest =
    rec.digest === null
      ? null
      : typeof rec.digest === "string" && /^[0-9a-f]{64}$/.test(rec.digest)
        ? rec.digest
        : undefined;
  if (digest === undefined) return null;
  if (rec.source !== "measured" && rec.source !== "declared") return null;
  return { id: rec.id, digest, source: rec.source };
}
