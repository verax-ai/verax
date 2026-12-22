import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { decisionRecordHash, signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";

import type { AppendedDecision, DecisionClaims } from "../src/signing-profile.ts";
import type { DecisionInputs, InputsLog, Ledger, RecordSigner } from "../src/types.ts";

const here = dirname(fileURLToPath(import.meta.url));

export function loadPem(name: string): string {
  const raw = readFileSync(join(here, "fixtures", "keys", name), "utf8");
  return raw
    .split(/\r?\n/)
    .filter((line) => !line.startsWith("#"))
    .join("\n");
}

export const RECORD_SIGNER = {
  privateKeyPem: loadPem("record-signer.TEST-KEY-NOT-A-SECRET.pem"),
  publicKeyPem: loadPem("record-public.TEST-KEY-NOT-A-SECRET.pem"),
};

export const EFFECT_SIGNER = {
  privateKeyPem: loadPem("effect-signer.TEST-KEY-NOT-A-SECRET.pem"),
  publicKeyPem: loadPem("effect-public.TEST-KEY-NOT-A-SECRET.pem"),
};

export function tickingNow(start = 10, step = 10): () => number {
  let n = start;
  return () => {
    const v = n;
    n += step;
    return v;
  };
}

export function queuedNonce(values: readonly string[]): () => string {
  const q = [...values];
  return () => {
    const next = q.shift();
    if (next === undefined) throw new Error("nonce-exhausted");
    return next;
  };
}

/** Inputs for a test record that names no principal of its own. */
export const TEST_RECORD_INPUTS: DecisionInputs = Object.freeze({
  principal: Object.freeze({ brain: "test-writer", scopes: [] }),
  inputs: [],
}) as DecisionInputs;

/**
 * Appends one test record through the ledger's seam, the only append there
 * is, signed with the key the ledger was opened with. `inputsHash` in
 * `claims` is replaced, in place, by the snapshot's digest of `inputs`, which
 * the seam writes as the record's inputs row.
 */
export async function appendTestRecord(
  ledger: Pick<Ledger, "signingProfile" | "appendDecisionChained">,
  claims: DecisionClaims,
  inputs: DecisionInputs = TEST_RECORD_INPUTS,
  inputsLog?: InputsLog,
): Promise<AppendedDecision> {
  const profile = ledger.signingProfile();
  const inputsHash = profile.digest(inputs);
  const ref = claims.ref ?? claims.nonce;
  const entry = { ref, inputs, inputsHash, ...(inputsLog ? { inputsLog } : {}) };
  return ledger.appendDecisionChained(profile, entry, () => ({
    ...claims,
    ref,
    inputsHash,
  }));
}

/**
 * An inputs log that keeps nothing. A test that placed a record's row on disk
 * itself, at a place the test chose, hands this to the seam so the row is not
 * written a second time.
 */
export const ROW_PLACED_BY_TEST: InputsLog = Object.freeze({
  async append(): Promise<void> {},
  async get(): Promise<DecisionInputs | null> {
    return null;
  },
});

/**
 * Writes `records` to `dir` the way a writer older than the seam left them:
 * each signed and chained to the one before, straight into `decisions.jsonl`,
 * with its `rows` written to `inputs.jsonl` first. Open the directory with
 * `new FileLedger(dir)`. A test uses this for a record the seam refuses to
 * write today, such as one signed before inputsHash existed.
 */
export function writeLedgerBefore(
  dir: string,
  records: readonly { claims: DecisionClaims; rows?: readonly { ref: string; inputs: DecisionInputs }[] }[],
  signer: RecordSigner = RECORD_SIGNER,
): SignedDecisionRecord[] {
  const written: SignedDecisionRecord[] = [];
  for (const { claims, rows } of records) {
    for (const row of rows ?? []) appendFileSync(join(dir, "inputs.jsonl"), `${JSON.stringify(row)}\n`);
    written.push(appendLineAsBefore(dir, claims, signer));
  }
  return written;
}

/**
 * Appends one record to `dir/decisions.jsonl` as a writer older than the seam
 * did: signed here and chained to the file's last line, with no inputs row.
 * No ledger may be open on `dir` while this runs; open one afterwards and it
 * reads the line back. For a record the seam refuses, such as one with no ref.
 */
export function appendLineAsBefore(dir: string, claims: DecisionClaims, signer: RecordSigner = RECORD_SIGNER): SignedDecisionRecord {
  const path = join(dir, "decisions.jsonl");
  const lines = existsSync(path) ? readFileSync(path, "utf8").split("\n").filter((line) => line !== "") : [];
  const last = lines.at(-1);
  const prev = last === undefined ? null : decisionRecordHash(JSON.parse(last) as SignedDecisionRecord);
  const signed = signDecisionRecord({ ...claims, prevRecordHash: prev }, signer.privateKeyPem, signer.publicKeyPem);
  appendFileSync(path, `${JSON.stringify(signed)}\n`);
  return signed;
}
