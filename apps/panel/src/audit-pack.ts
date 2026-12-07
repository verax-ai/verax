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

/**
 * A poll answers with rows the panel may already hold. An incoming row equal
 * to one held is that row again, and the held object stays. A ref is not a
 * row's identity: the ledger can hold an effect and its duplicate-effect
 * refusal under one ref, and the pack keeps both.
 */
export function mergeRows(held: readonly unknown[], incoming: readonly unknown[]): unknown[] {
  const unmatched = new Map<string, number>();
  for (const row of held) {
    const key = JSON.stringify(row);
    unmatched.set(key, (unmatched.get(key) ?? 0) + 1);
  }
  const out = [...held];
  for (const row of incoming) {
    const key = JSON.stringify(row);
    const left = unmatched.get(key) ?? 0;
    if (left > 0) {
      unmatched.set(key, left - 1);
      continue;
    }
    out.push(row);
  }
  return out;
}

/** The decision and effect objects the sample already holds. */
export function rowsFromActions(actions: readonly RailAction[]): { decisions: unknown[]; effects: unknown[] } {
  return {
    decisions: actions.map((action) => action.record),
    effects: actions.flatMap((action) => (action.effect ? [action.effect] : [])),
  };
}
