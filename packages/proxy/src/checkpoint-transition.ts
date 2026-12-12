/**
 * A checkpoint file written by v0.13.1 has epoch 0 on every line. This version
 * leaves that file untouched and signs a transition that names its last
 * checkpoint, the decision that checkpoint covered, and how many lines it
 * covers. Later checkpoints go in `checkpoints-next.jsonl`. A line after the
 * transition is not part of the legacy prefix, even when it looks like one.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checkpointHash, type SignedCheckpoint } from "@cedulon/checkpoint";
import { canonical } from "@cedulon/core";
import { decodeCoseSign1, sameSpkiKey, signCoseSign1, verifyCoseSign1 } from "@cedulon/cose";

const TRANSITION_NAME = "checkpoint-transition.json";
const NEXT_NAME = "checkpoints-next.jsonl";
const CONTENT_TYPE = "application/verax-checkpoint-transition+json";
const HASH = /^[0-9a-f]{64}$/;

export type CheckpointTransitionClaims = {
  v: 1;
  kind: "checkpoint-transition";
  legacyCheckpointHash: string;
  legacyDecisionHash: string | null;
  legacyEndMs: number;
  legacyCount: number;
};

export type CheckpointTransition = {
  claims: CheckpointTransitionClaims;
  publicKeyPem: string;
  coseHex: string;
};

export function transitionPath(dir: string): string {
  return join(dir, TRANSITION_NAME);
}

export function nextCheckpointsPath(dir: string): string {
  return join(dir, NEXT_NAME);
}

function isCheckpointRow(row: unknown): row is SignedCheckpoint {
  if (!row || typeof row !== "object" || Array.isArray(row)) return false;
  const rec = row as { claims?: unknown; coseHex?: unknown };
  return Boolean(rec.claims) && typeof rec.coseHex === "string";
}

/** Every non-empty line of a checkpoint jsonl, with the same problem text as `checkpoints.jsonl`. */
export function readCheckpointJsonl(path: string): { rows: SignedCheckpoint[]; problems: string[] } {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { rows: [], problems: [] };
    return { rows: [], problems: ["checkpoint file could not be read"] };
  }
  const rows: SignedCheckpoint[] = [];
  const problems: string[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line === "") continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      problems.push(`checkpoint line ${i + 1} is not a checkpoint`);
      continue;
    }
    if (!isCheckpointRow(parsed)) {
      problems.push(`checkpoint line ${i + 1} is not a checkpoint`);
      continue;
    }
    rows.push(parsed);
  }
  return { rows, problems };
}

export function readNextCheckpointFile(dir: string): { rows: SignedCheckpoint[]; problems: string[] } {
  return readCheckpointJsonl(nextCheckpointsPath(dir));
}

/**
 * Two or more lines, each epoch 0. That is the file v0.13.1 wrote. One epoch-0
 * line is the first checkpoint of this version as well, so it stays on the
 * current rules.
 */
export function legacyCheckpointFile(rows: readonly SignedCheckpoint[]): boolean {
  if (rows.length < 2) return false;
  return rows.every((row) => row.claims.epoch === 0);
}

function claimsShape(value: unknown): value is CheckpointTransitionClaims {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const c = value as Partial<CheckpointTransitionClaims>;
  return (
    c.v === 1 &&
    c.kind === "checkpoint-transition" &&
    typeof c.legacyCheckpointHash === "string" &&
    HASH.test(c.legacyCheckpointHash) &&
    (c.legacyDecisionHash === null || (typeof c.legacyDecisionHash === "string" && HASH.test(c.legacyDecisionHash))) &&
    typeof c.legacyEndMs === "number" &&
    Number.isSafeInteger(c.legacyEndMs) &&
    typeof c.legacyCount === "number" &&
    Number.isSafeInteger(c.legacyCount) &&
    c.legacyCount >= 1
  );
}

export function signCheckpointTransition(
  claims: CheckpointTransitionClaims,
  privateKeyPem: string,
  publicKeyPem: string,
): CheckpointTransition {
  const payload = Buffer.from(canonical(claims), "utf8");
  const cose = signCoseSign1(payload, privateKeyPem, CONTENT_TYPE);
  return { claims, publicKeyPem, coseHex: Buffer.from(cose).toString("hex") };
}

/**
 * The signature is over `canonical(claims)` and the public key must be the
 * pinned checkpoint key. A file that is missing is `absent`. Anything else
 * that does not verify is `invalid`, and the caller must not treat the
 * checkpoint file as legacy because of it.
 */
export function readCheckpointTransition(
  dir: string,
  publicKeyPem: string,
): { status: "absent" } | { status: "invalid" } | { status: "ok"; record: CheckpointTransition } {
  let text: string;
  try {
    text = readFileSync(transitionPath(dir), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { status: "absent" };
    return { status: "invalid" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { status: "invalid" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { status: "invalid" };
  const rec = parsed as Partial<CheckpointTransition>;
  if (typeof rec.publicKeyPem !== "string" || typeof rec.coseHex !== "string" || !claimsShape(rec.claims)) {
    return { status: "invalid" };
  }
  if (publicKeyPem.trim() === "" || !sameSpkiKey(rec.publicKeyPem, publicKeyPem)) return { status: "invalid" };
  let bytes: Buffer;
  try {
    bytes = Buffer.from(rec.coseHex, "hex");
  } catch {
    return { status: "invalid" };
  }
  if (bytes.length === 0 || bytes.toString("hex") !== rec.coseHex.toLowerCase()) return { status: "invalid" };
  try {
    if (!verifyCoseSign1(bytes, publicKeyPem, CONTENT_TYPE)) return { status: "invalid" };
    const decoded = decodeCoseSign1(bytes);
    if (Buffer.from(decoded.payload).toString("utf8") !== canonical(rec.claims)) return { status: "invalid" };
  } catch {
    return { status: "invalid" };
  }
  return { status: "ok", record: { claims: rec.claims, publicKeyPem: rec.publicKeyPem, coseHex: rec.coseHex } };
}

/** The signed prefix is the first `legacyCount` lines, and the last of them is the hash and end the record names. */
export function transitionMatches(record: CheckpointTransition, rows: readonly SignedCheckpoint[]): boolean {
  const { legacyCount, legacyCheckpointHash, legacyDecisionHash, legacyEndMs } = record.claims;
  if (legacyCount > rows.length) return false;
  const last = rows[legacyCount - 1];
  if (!last) return false;
  let hash: string;
  try {
    hash = checkpointHash(last);
  } catch {
    return false;
  }
  if (hash !== legacyCheckpointHash) return false;
  if (last.claims.endMs !== legacyEndMs) return false;
  const head = typeof last.claims.chainHeadHash === "string" ? last.claims.chainHeadHash : null;
  return legacyDecisionHash === head;
}
