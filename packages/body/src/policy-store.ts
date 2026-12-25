import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicy } from "@verax-ai/proxy";

import { writeFileAtomic } from "./atomic-write.ts";

const HASH_RE = /^[0-9a-f]{64}$/;

function snapshotPath(stateDir: string, hash: string): string {
  return join(stateDir, "policies", `${hash}.json`);
}

/**
 * Write <stateDir>/policies/<policyHash>.json once; existing bytes are hash-checked. A file that is
 * no JSON was cut short by a stop or a full disk, up to 0.13.1: `document` is what its name says it held.
 */
export function persistPolicySnapshot(stateDir: string, hash: string, document: unknown): void {
  if (!HASH_RE.test(hash)) {
    throw new Error(`policy-hash-invalid:${hash}`);
  }
  const path = snapshotPath(stateDir, hash);
  const existing = existsSync(path) ? jsonOrNull(readFileSync(path, "utf8")) : null;
  if (existing !== null) {
    if (loadPolicy(existing.value, { unknownKeys: "ignore" }).hash !== hash) {
      throw new Error(`policy-snapshot-mismatch:${hash}`);
    }
    return;
  }
  writeFileAtomic(path, `${JSON.stringify(document)}\n`);
}

function jsonOrNull(text: string): { value: unknown } | null {
  try {
    return { value: JSON.parse(text) as unknown };
  } catch {
    return null;
  }
}

export function readPolicySnapshots(
  stateDir: string,
  hashes: Iterable<string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const hash of hashes) {
    if (!HASH_RE.test(hash)) continue;
    const path = snapshotPath(stateDir, hash);
    if (!existsSync(path)) continue;
    try {
      const document = JSON.parse(readFileSync(path, "utf8")) as unknown;
      if (loadPolicy(document, { unknownKeys: "ignore" }).hash !== hash) continue;
      out[hash] = document;
    } catch {
      // Omit a bad snapshot so the panel can say the historical policy is unavailable.
    }
  }
  return out;
}
