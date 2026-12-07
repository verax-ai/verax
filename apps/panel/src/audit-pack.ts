import type { RailAction } from "./rail/types.ts";

/**
 * The published verifier. `packages/body/README.md` does not document
 * `verify` (it lists install, approve, witness, halt, and the rest).
 * The repo README checks a kept demo with
 * `npx -y -p @verax-ai/body verax verify <dir>`, and STATUS names
 * `verax verify <stateDir>`. The pack quotes the repo README form with the
 * state-directory placeholder the operator fills in.
 */
export const VERIFY_COMMAND = "npx -y -p @verax-ai/body verax verify <stateDir>";

export type AuditPack = {
  sample?: "sample data";
  downloadedAt: string;
  buildStamp: string;
  verify: string;
  decisions: unknown[];
  effects: unknown[];
};

export function buildAuditPack(opts: {
  demo: boolean;
  decisions: readonly unknown[];
  effects: readonly unknown[];
  buildStamp: string;
  downloadedAt: Date;
}): AuditPack {
  const pack: AuditPack = {
    downloadedAt: opts.downloadedAt.toISOString().replace(/\.\d{3}Z$/, "Z"),
    buildStamp: opts.buildStamp,
    verify: VERIFY_COMMAND,
    decisions: [...opts.decisions],
    effects: [...opts.effects],
  };
  if (!opts.demo) return pack;
  return { sample: "sample data", ...pack };
}

export function auditPackFilename(at: Date): string {
  return `verax-audit-pack-${at.toISOString().slice(0, 10)}.json`;
}

/** One JSON file, no request. The caller already holds the rows. */
export function downloadAuditPack(pack: AuditPack, at: Date): void {
  const blob = new Blob([JSON.stringify(pack, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = auditPackFilename(at);
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function decisionKey(row: unknown): string | null {
  if (!row || typeof row !== "object") return null;
  const ref = (row as { claims?: { ref?: unknown } }).claims?.ref;
  return typeof ref === "string" && ref !== "" ? ref : null;
}

export function effectKey(row: unknown): string | null {
  if (!row || typeof row !== "object") return null;
  const ref = (row as { row?: { ref?: unknown } }).row?.ref;
  return typeof ref === "string" && ref !== "" ? ref : null;
}

/** Keep the first object for a ref. A later copy of the same row is not rewritten. */
export function mergeRows(
  held: readonly unknown[],
  incoming: readonly unknown[],
  keyOf: (row: unknown) => string | null,
): unknown[] {
  const seen = new Set<string>();
  const out: unknown[] = [];
  const take = (row: unknown) => {
    const key = keyOf(row);
    if (key) {
      if (seen.has(key)) return;
      seen.add(key);
    }
    out.push(row);
  };
  for (const row of held) take(row);
  for (const row of incoming) take(row);
  return out;
}

/** The decision and effect objects the sample already holds. */
export function rowsFromActions(actions: readonly RailAction[]): { decisions: unknown[]; effects: unknown[] } {
  return {
    decisions: actions.map((action) => action.record),
    effects: actions.flatMap((action) => (action.effect ? [action.effect] : [])),
  };
}
