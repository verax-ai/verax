import { decisionRecordHash, signDecisionRecord } from "@cedulon/core";
import type { DecisionRecordClaims, SignedDecisionRecord } from "@cedulon/core";
import { coseDecodeRefusalHex } from "@cedulon/cose";

import { sha256Canonical } from "./hash.ts";
import type { DecisionInputs, InputsLog, RecordSigner } from "./types.ts";

/**
 * The rule one decision is signed under. A writer takes it from the ledger's
 * `signingProfile()` once per decision, before its first signed digest, and
 * computes every signed digest of that decision with it. The seam refuses a
 * record whose snapshot is no longer the ledger's profile.
 */
export type SigningProfile = {
  /** `classic` for every ledger today. */
  readonly name: string;
  /** Every signed digest of a decision: request, policy, inputs, effect and result. */
  readonly digest: (value: unknown) => string;
  /** A record's identity: the next record's `prevRecordHash`, and the `recordHash` the seam returns. */
  readonly identity: (signed: SignedDecisionRecord) => string;
  /** Lowercase hex characters in every hash claim. */
  readonly hashHex: number;
};

/** Ed25519 records, SHA-256 digests of canonical JSON, SHA-256 identities. */
export const CLASSIC_PROFILE: SigningProfile = Object.freeze({
  name: "classic",
  digest: sha256Canonical,
  identity: decisionRecordHash,
  hashHex: 64,
});

const LOWER_HEX = /^[0-9a-f]+$/;

/** True when `value` has the profile's hash grammar: lowercase hex of the profile's width. */
export function fitsProfile(profile: SigningProfile, value: unknown): value is string {
  return typeof value === "string" && value.length === profile.hashHex && LOWER_HEX.test(value);
}

/** A policy's hash under `profile`. Classic is the hash the policy was loaded with. */
export function policyHashUnder(
  policy: { hash: string; hashUnder?: (profile: SigningProfile) => string },
  profile: SigningProfile,
): string {
  if (profile === CLASSIC_PROFILE) return policy.hash;
  if (typeof policy.hashUnder !== "function") throw new Error(`policy-hash-unavailable:${profile.name}`);
  return policy.hashUnder(profile);
}

/** A writer's policy hash, asked for with the decision's snapshot. */
export type PolicyHashOf = (profile: SigningProfile) => string;

/** What `build` is given inside the seam's queue turn. */
export type DecisionBuildContext = {
  prevRecordHash: string | null;
  profile: SigningProfile;
  /** Null under the classic profile. */
  notBeforeMs: number | null;
};

/** The unsigned claims of one decision. The seam adds `prevRecordHash` from the tail and signs. */
export type DecisionClaims = Omit<DecisionRecordClaims, "prevRecordHash">;

/** Returns claims only. Every signed digest in them was computed by the writer before the call. */
export type DecisionBuild = (ctx: DecisionBuildContext) => DecisionClaims;

/** What a writer hands the seam beside its claims. */
export type DecisionEntry = {
  ref: string;
  inputs: DecisionInputs;
  /** The snapshot's digest of `inputs`. The claims carry the same value. */
  inputsHash: string;
  /**
   * Where the seam writes the inputs row: the log the host gave the proxy.
   * Absent: the ledger's own inputs log. The seam cannot know that a host's log
   * keeps the row; `verifyLedger` names a record whose row is missing.
   */
  inputsLog?: InputsLog;
};

export type AppendedDecision = {
  ref: string;
  /** The record's identity under `profile`. */
  recordHash: string;
  profile: SigningProfile;
};

/** The seam's refusals. Nothing is signed or written when one is thrown. */
export const PROFILE_CHANGED = "profile-changed";
export const DIGEST_PROFILE_MISMATCH = "digest-profile-mismatch";
export const INPUTS_REF_MISMATCH = "inputs-ref-mismatch";
export const DECISION_RECORD_UNREADABLE = "decision-record-unreadable";
/** A ledger opened without a record key cannot sign a decision. */
export const RECORD_SIGNER_MISSING = "record-signer-missing";
/** A ledger is given its record key once: either the key or the loader that reads it. */
export const RECORD_SIGNER_TWICE = "record-signer-twice";

const HASH_CLAIMS = ["requestHash", "policyHash", "inputsHash", "effectHash"] as const;

/**
 * The seam's steps that write nothing: call `build` with the tail, check its
 * hash claims and the handed inputs against the profile, and sign with the
 * ledger's record key. The key is the ledger's, given when it was opened; no
 * writer hands one. The caller has already refused a snapshot that is not the
 * ledger's profile, and writes the inputs row and the line only after this
 * returns. A record its own reader would refuse is refused here: once written,
 * it breaks the chain for good.
 */
export function sealDecision(
  profile: SigningProfile,
  signer: RecordSigner,
  entry: DecisionEntry,
  prevRecordHash: string | null,
  build: DecisionBuild,
): SignedDecisionRecord {
  const built = build({ prevRecordHash, profile, notBeforeMs: null });
  // The tail is the seam's; a member of that name in the claims is dropped.
  const { prevRecordHash: _ignored, ...claims } = built as DecisionClaims & { prevRecordHash?: unknown };
  for (const key of HASH_CLAIMS) {
    const value = claims[key];
    if (key === "effectHash" && value === null) continue;
    if (!fitsProfile(profile, value)) throw new Error(`${DIGEST_PROFILE_MISMATCH}:${key}`);
  }
  if (claims.inputsHash !== entry.inputsHash || profile.digest(entry.inputs) !== entry.inputsHash) {
    throw new Error(`${DIGEST_PROFILE_MISMATCH}:inputsHash`);
  }
  if (claims.ref !== entry.ref) throw new Error(INPUTS_REF_MISMATCH);
  const signed = signDecisionRecord({ ...claims, prevRecordHash }, signer.privateKeyPem, signer.publicKeyPem);
  const unreadable = coseDecodeRefusalHex(signed.coseHex);
  if (unreadable !== null) throw new Error(`${DECISION_RECORD_UNREADABLE}:${unreadable}`);
  return signed;
}
