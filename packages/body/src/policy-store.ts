import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { loadPolicy } from "@verax-ai/proxy";

import { writeFileAtomic } from "./atomic-write.ts";

const HASH_RE = /^[0-9a-f]{64}$/;

function snapshotPath(stateDir: string, hash: string): string {
  return join(stateDir, "policies", `${hash}.json`);
}

/**
 * Write <stateDir>/policies/<policyHash>.json once; existing bytes are hash-checked. The beginning of the
 * right bytes and no more was cut short by a stop or a full disk, up to 0.13.1, and is written again.
 */
export function persistPolicySnapshot(stateDir: string, hash: string, document: unknown): void {
  if (!HASH_RE.test(hash)) {
    throw new Error(`policy-hash-invalid:${hash}`);
  }
  const path = snapshotPath(stateDir, hash);
  const bytes = Buffer.from(`${JSON.stringify(document)}\n`);
  if (existsSync(path)) {
    const existing = readFileSync(path);
    if (existing.equals(bytes)) return;
    if (!bytes.subarray(0, existing.length).equals(existing)) {
      if (loadPolicy(JSON.parse(existing.toString("utf8")) as unknown, { unknownKeys: "ignore" }).hash !== hash) {
        throw new Error(`policy-snapshot-mismatch:${hash}`);
      }
      return;
    }
    process.stderr.write(`verax: policies/${hash}.json had only the first ${existing.length} of ${bytes.length} bytes; it is written again\n`);
  }
  writeFileAtomic(path, bytes);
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
