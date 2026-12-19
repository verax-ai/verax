import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { ledgerLineVerdict } from "@verax-ai/proxy";

/** Written by `verax install` before the service starts. `/healthz` echoes it. */
export const INSTALL_HEALTH_NONCE = "install-health-nonce";

/** Hex nonce from this install, or null when the file is absent or not that shape. */
export function readInstallHealthNonce(stateDir: string): string | null {
  try {
    const text = readFileSync(join(stateDir, INSTALL_HEALTH_NONCE), "utf8").trim();
    if (!/^[0-9a-f]{64}$/i.test(text)) return null;
    return text.toLowerCase();
  } catch {
    return null;
  }
}

export type HealthHeartbeat = {
  atMs: number;
  pid?: number;
  startedAtMs?: number;
  beat?: "timer" | "row";
  lastDecisionN: number;
  lastEffectN: number;
};

export type HealthWitness = {
  class: "self" | "same-org";
  atMs: number;
};

export function readHeartbeat(stateDir: string): HealthHeartbeat | null {
  const path = join(stateDir, "heartbeat.json");
  if (!existsSync(path)) return null;
  try {
    const raw = JSON.parse(readFileSync(path, "utf8")) as {
      atMs?: unknown;
      pid?: unknown;
      startedAtMs?: unknown;
      beat?: unknown;
      lastDecisionN?: unknown;
      lastEffectN?: unknown;
    };
    if (typeof raw.atMs !== "number" || !Number.isFinite(raw.atMs)) return null;
    return {
      atMs: raw.atMs,
      ...(typeof raw.pid === "number" ? { pid: raw.pid } : {}),
      ...(typeof raw.startedAtMs === "number" ? { startedAtMs: raw.startedAtMs } : {}),
      ...(raw.beat === "timer" || raw.beat === "row" ? { beat: raw.beat } : {}),
      lastDecisionN: typeof raw.lastDecisionN === "number" ? raw.lastDecisionN : 0,
      lastEffectN: typeof raw.lastEffectN === "number" ? raw.lastEffectN : 0,
    };
  } catch {
    return null;
  }
}

const NOT_A_CLASS = new Set(["checkpoint", "checkpoint-refused", "anchored", "anchor-failed"]);

export function readWitnessPulse(stateDir: string): HealthWitness | null {
  const path = join(stateDir, "witness-status.jsonl");
  if (!existsSync(path)) return null;
  try {
    const lines = readFileSync(path, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l !== "");
    // Checkpoint and anchor rows say nothing about the class of the last
    // effect; the row before them does.
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      // A line with a repeated member name is not read. It may be the row
      // that says the class, so the class is not known: no pulse is named
      // rather than an older one.
      if (ledgerLineVerdict(lines[i]!) === "leave-out") return null;
      const row = JSON.parse(lines[i]!) as { atMs?: unknown; result?: unknown; class?: unknown };
      if (typeof row.result === "string" && NOT_A_CLASS.has(row.result) && row.class === undefined) continue;
      if (typeof row.atMs !== "number" || !Number.isFinite(row.atMs)) return null;
      if (row.result === "signed" || row.class === "same-org") {
        return { class: "same-org", atMs: row.atMs };
      }
      if (row.result === "self-fallback" || row.class === "self") {
        return { class: "self", atMs: row.atMs };
      }
      return null;
    }
    return null;
  } catch {
    return null;
  }
}
