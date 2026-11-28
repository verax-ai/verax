import type { DecisionModel, ModelIdentity } from "./types.ts";

export function modelForDecision(view: ModelIdentity | null): DecisionModel | undefined {
  if (!view || view.refusal?.startsWith("model-roster-invalid:")) return undefined;
  const { id, digest, source, expectedDigest } = view;
  return { id, digest, source, ...(expectedDigest !== undefined ? { expectedDigest } : {}) };
}

const SHA_RE = /^[0-9a-f]{64}$/;

/** The model object a signed inputs row may carry. A row without it is unchanged. */
export function decisionModelFrom(inputs: unknown): DecisionModel | null {
  if (inputs === null || typeof inputs !== "object" || Array.isArray(inputs)) return null;
  const model = (inputs as { model?: unknown }).model;
  if (model === undefined) return null;
  if (model === null || typeof model !== "object" || Array.isArray(model)) return null;
  const rec = model as { id?: unknown; digest?: unknown; source?: unknown; expectedDigest?: unknown };
  if (typeof rec.id !== "string" || rec.id === "") return null;
  const digest =
    rec.digest === null
      ? null
      : typeof rec.digest === "string" && SHA_RE.test(rec.digest)
        ? rec.digest
        : undefined;
  if (digest === undefined) return null;
  if (rec.source !== "measured" && rec.source !== "declared") return null;
  const expectedDigest = rec.expectedDigest;
  if (expectedDigest !== undefined && (typeof expectedDigest !== "string" || !SHA_RE.test(expectedDigest))) {
    return null;
  }
  return { id: rec.id, digest, source: rec.source, ...(expectedDigest !== undefined ? { expectedDigest } : {}) };
}
