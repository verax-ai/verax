/**
 * An HTTP approval is bound to one defer record by a challenge the body and
 * `verax verify` both rebuild from that record. Nothing about that challenge
 * is remembered on the server.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { canonical, decisionRecordHash, jsonDuplicateMemberName, type SignedDecisionRecord } from "@cedulon/core";
import { listPieceFiles, operatorRemovalMark } from "@verax-ai/proxy";
import type { ApprovalSignature } from "@verax-ai/proxy";

import {
  credentialsPath,
  findCredential,
  hasRegisteredOperator,
  readCredentialsAt,
  updateCounter,
  type StoredCredential,
} from "./operator-credentials.ts";
import { readRpConfig } from "./rp-config.ts";
import { verifyAssertion } from "./webauthn-verify.ts";

/** Hash name `approvalChallenge` passes to `createHash`. */
export const APPROVAL_CHALLENGE_HASH = "sha256";

export function approvalChallenge(input: {
  ref: string;
  requestHash: string;
  deferRecordHash: string;
}): string {
  const json = canonical({
    v: 1,
    purpose: "verax.approve",
    ref: input.ref,
    requestHash: input.requestHash,
    deferRecordHash: input.deferRecordHash,
  });
  return createHash(APPROVAL_CHALLENGE_HASH).update(json).digest("base64url");
}

export type ApprovalGate =
  | { ok: true; signature?: ApprovalSignature }
  | {
      ok: false;
      status: 403 | 503;
      error:
        | "approve-signature-required"
        | "approve-signature-invalid"
        | "unknown-credential"
        | "cloned-authenticator"
        | "passkey-closed";
      reason?: string;
    };

export type PostedAssertion = {
  id: string;
  rawId: string;
  type: "public-key";
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
  };
  clientExtensionResults: Record<string, unknown>;
};

export function asAssertion(value: unknown): PostedAssertion | null {
  if (!value || typeof value !== "object") return null;
  const row = value as PostedAssertion;
  if (typeof row.id !== "string" || row.id === "" || row.rawId !== row.id) return null;
  if (row.type !== "public-key") return null;
  const response = row.response;
  if (!response || typeof response !== "object") return null;
  if (typeof response.clientDataJSON !== "string" || response.clientDataJSON === "") return null;
  if (typeof response.authenticatorData !== "string" || response.authenticatorData === "") return null;
  if (typeof response.signature !== "string" || response.signature === "") return null;
  if (row.clientExtensionResults === undefined) return { ...row, clientExtensionResults: {} };
  return row;
}

/**
 * When an operator is registered, the approval body must carry that
 * operator's assertion for this defer. No registered operator keeps today's
 * unsigned HTTP approval, and the signature is not written.
 */
export async function gateApprovalSignature(opts: {
  stateDir: string;
  env: NodeJS.ProcessEnv;
  assertion: unknown;
  ref: string;
  requestHash: string;
  deferRecordHash: string;
}): Promise<ApprovalGate> {
  if (!hasRegisteredOperator(opts.stateDir)) return { ok: true };
  const rp = readRpConfig(opts.env);
  if (!rp.ok) return { ok: false, status: 503, error: "passkey-closed", reason: rp.reason };
  if (opts.assertion === undefined || opts.assertion === null) {
    return { ok: false, status: 403, error: "approve-signature-required" };
  }
  const assertion = asAssertion(opts.assertion);
  if (!assertion) return { ok: false, status: 403, error: "approve-signature-invalid" };
  const stored = findCredential(opts.stateDir, assertion.id);
  if (!stored) return { ok: false, status: 403, error: "unknown-credential" };
  const expectedChallenge = approvalChallenge({
    ref: opts.ref,
    requestHash: opts.requestHash,
    deferRecordHash: opts.deferRecordHash,
  });
  const verified = verifyAssertion({
    response: assertion,
    expectedChallenge,
    expectedOrigins: rp.config.origins,
    rpId: rp.config.rpID,
    publicKeyCose: stored.publicKey,
  });
  if (!verified.ok) return { ok: false, status: 403, error: "approve-signature-invalid" };
  if (!updateCounter(opts.stateDir, stored.id, verified.counter)) {
    return { ok: false, status: 403, error: "cloned-authenticator" };
  }
  return {
    ok: true,
    signature: {
      credentialId: stored.id,
      sub: stored.sub,
      authenticatorData: assertion.response.authenticatorData,
      clientDataJSON: assertion.response.clientDataJSON,
      signature: assertion.response.signature,
      deferRecordHash: opts.deferRecordHash,
      rpId: rp.config.rpID,
    },
  };
}

export type ApprovalSignatureReport = {
  ok: boolean;
  signedVerified: number;
  signedFailed: number;
  signedAfterRemoval: number;
  unsignedHttp: number;
  cli: number;
  /** Ledger lines left out for a repeated member name; any makes `ok` false. */
  unreadLines: number;
  line: string;
  trustSource: "pinned" | "in-ledger" | "none";
  trustNote: string;
};

const PINNED_NOTE = "verified against a key the reader supplied, not one taken from these files";
const FILE_NOTE =
  "verified against the key carried in operator-credentials.json: this shows the files are internally consistent, not that the key was ever trusted. Pin a key you hold to check that.";
const NO_KEY_NOTE = "no operator key was found in these files";

/**
 * Ledger lines to parse, and how many were left out. A line with a repeated
 * member name is left out: `JSON.parse` would keep the last value, and
 * `verify` already refuses that line as `json-duplicate-key`. A report that
 * left a line out cannot say its check passed, so it counts them.
 */
export function readLedgerLines(path: string): { lines: string[]; unread: number } {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { lines: [], unread: 0 };
    throw err;
  }
  const lines: string[] = [];
  let unread = 0;
  for (const line of text.split("\n")) {
    if (line === "") continue;
    if (jsonDuplicateMemberName(line) !== null) unread += 1;
    else lines.push(line);
  }
  return { lines, unread };
}

export function readLines(path: string): string[] {
  return readLedgerLines(path).lines;
}

export function unreadLinesSegment(count: number): string {
  return count > 0 ? ` | unread-lines ${count}` : "";
}

type ApproverOnDisk = {
  via?: unknown;
  resolves?: unknown;
  signature?: unknown;
};

function signatureOf(value: unknown): ApprovalSignature | null {
  if (!value || typeof value !== "object") return null;
  const row = value as ApprovalSignature;
  if (typeof row.credentialId !== "string" || row.credentialId === "") return null;
  if (typeof row.sub !== "string" || row.sub === "") return null;
  if (typeof row.authenticatorData !== "string" || row.authenticatorData === "") return null;
  if (typeof row.clientDataJSON !== "string" || row.clientDataJSON === "") return null;
  if (typeof row.signature !== "string" || row.signature === "") return null;
  if (typeof row.deferRecordHash !== "string" || row.deferRecordHash === "") return null;
  if (typeof row.rpId !== "string" || row.rpId === "") return null;
  return row;
}

export function originInClientData(clientDataJSON: string): string | null {
  try {
    const parsed: unknown = JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8"));
    if (!parsed || typeof parsed !== "object") return null;
    const origin = (parsed as { origin?: unknown }).origin;
    return typeof origin === "string" && origin !== "" ? origin : null;
  } catch {
    return null;
  }
}

function originOnSignature(value: unknown): string | null {
  if (!value || typeof value !== "object") return null;
  const clientDataJSON = (value as { clientDataJSON?: unknown }).clientDataJSON;
  if (typeof clientDataJSON !== "string" || clientDataJSON === "") return null;
  return originInClientData(clientDataJSON);
}

export function assertionMatches(
  sig: Pick<ApprovalSignature, "clientDataJSON" | "authenticatorData" | "signature" | "rpId">,
  publicKey: string,
  challenge: string,
): boolean {
  // The origin stays in clientDataJSON and is reported on the verify line.
  // This re-read does not judge it: the allow-list is not in these files, so
  // handing the claimed origin back is not an allow-list decision. rpIdHash
  // and the user-verification flag are still required.
  const origin = originInClientData(sig.clientDataJSON);
  if (!origin) return false;
  return verifyAssertion({
    response: {
      response: {
        clientDataJSON: sig.clientDataJSON,
        authenticatorData: sig.authenticatorData,
        signature: sig.signature,
      },
    },
    expectedChallenge: challenge,
    expectedOrigins: [origin],
    rpId: sig.rpId,
    publicKeyCose: publicKey,
  }).ok;
}

export function trustOf(pinned: boolean, credentials: StoredCredential[]): Pick<ApprovalSignatureReport, "trustSource" | "trustNote"> {
  if (pinned) return { trustSource: "pinned", trustNote: PINNED_NOTE };
  if (credentials.length > 0) return { trustSource: "in-ledger", trustNote: FILE_NOTE };
  return { trustSource: "none", trustNote: NO_KEY_NOTE };
}

/** The mark on an inputs row, or null when that row does not name one. */
function removalMarkOf(inputs: unknown): string | null {
  if (!inputs || typeof inputs !== "object") return null;
  const mark = (inputs as { operatorRemoval?: { mark?: unknown } }).operatorRemoval?.mark;
  return typeof mark === "string" && mark !== "" ? mark : null;
}

/**
 * Remember `operatorRemoval.mark` under the canonical SHA-256 of the inputs
 * row. A later record reads only the row its signed inputsHash names.
 */
export function indexRemovalMark(byRef: Map<string, Map<string, string>>, ref: string, hash: string, inputs: unknown): void {
  const mark = removalMarkOf(inputs);
  if (mark === null) return;
  const byHash = byRef.get(ref) ?? new Map<string, string>();
  byHash.set(hash, mark);
  byRef.set(ref, byHash);
}

/**
 * One record, in chain order. A `verax.operator` deny of effect `verax.control`
 * adds the mark on `passkey-removed` and drops it on `passkey-removal-undone`.
 * The set is what the chain says at this record, so a signature that landed
 * before the removal still verifies.
 */
export function noteChainRemoval(claims: object, byRef: Map<string, Map<string, string>>, removed: Set<string>): void {
  const row = claims as {
    subject?: unknown;
    effectClass?: unknown;
    decision?: unknown;
    reasonCode?: unknown;
    ref?: unknown;
    inputsHash?: unknown;
  };
  if (row.subject !== "verax.operator" || row.effectClass !== "verax.control" || row.decision !== "deny") return;
  if (row.reasonCode !== "passkey-removed" && row.reasonCode !== "passkey-removal-undone") return;
  if (typeof row.ref !== "string" || typeof row.inputsHash !== "string") return;
  const mark = byRef.get(row.ref)?.get(row.inputsHash);
  if (mark === undefined) return;
  if (row.reasonCode === "passkey-removed") removed.add(mark);
  else removed.delete(mark);
}

/** True when this passkey's mark is one the chain has already recorded as removed. */
export function passkeyRemovedAt(credentialId: string, removed: ReadonlySet<string>): boolean {
  return removed.has(operatorRemovalMark(credentialId));
}

/** Omitted when the count is zero, so a line with none stays as it was. */
export function signedAfterRemovalSegment(count: number): string {
  return count > 0 ? ` | signed-after-removal ${count}` : "";
}

/**
 * Recount operator approvals without a body. A signature is checked against
 * the operator public key and the challenge rebuilt from the defer record.
 * The authenticator counter is not consulted: this is a re-read, not a second use.
 * `cli` and `cli-script` are both the unsigned CLI door.
 * A signature whose passkey the chain has already removed is not signed-verified.
 * One earlier in the chain still is: the removal record does not rewrite it.
 */
export async function verifyApprovalSignatures(
  stateDir: string,
  opts: { credentialsFile?: string } = {},
): Promise<ApprovalSignatureReport> {
  const pinned = typeof opts.credentialsFile === "string";
  const credentials = readCredentialsAt(pinned ? opts.credentialsFile! : credentialsPath(stateDir));
  const trust = trustOf(pinned, credentials);
  const decisions: SignedDecisionRecord[] = [];
  // Every inputs row under a ref, by the hash of its inputs document. A ref can
  // hold rows with no record (a crash, a retry, or a row appended by hand);
  // only the row the allow's signed inputsHash names speaks for that allow.
  const inputsByRef = new Map<string, Map<string, ApproverOnDisk | null>>();
  const removalByRef = new Map<string, Map<string, string>>();
  let unreadLines = 0;
  for (const piece of listPieceFiles(stateDir)) {
    const decisionLines = readLedgerLines(piece.decisions);
    const inputLines = readLedgerLines(piece.inputs);
    unreadLines += decisionLines.unread + inputLines.unread;
    for (const line of decisionLines.lines) {
      try {
        decisions.push(JSON.parse(line) as SignedDecisionRecord);
      } catch {
        // A line that does not parse is the ledger statement's problem.
      }
    }
    for (const line of inputLines.lines) {
      try {
        const row = JSON.parse(line) as { ref?: unknown; inputs?: { approver?: ApproverOnDisk } };
        if (typeof row.ref !== "string" || row.inputs === undefined) continue;
        const hash = createHash("sha256").update(canonical(row.inputs), "utf8").digest("hex");
        const byHash = inputsByRef.get(row.ref) ?? new Map<string, ApproverOnDisk | null>();
        byHash.set(hash, row.inputs?.approver ?? null);
        inputsByRef.set(row.ref, byHash);
        indexRemovalMark(removalByRef, row.ref, hash, row.inputs);
      } catch {
        // Same as a decision line: skip, do not invent a failure from a torn line.
      }
    }
  }

  let signedVerified = 0;
  let signedFailed = 0;
  let signedAfterRemoval = 0;
  let unsignedHttp = 0;
  let cli = 0;
  let other = 0;
  const origins: string[] = [];
  // A defer resolves once. A second signed allow for the same defer reuses an
  // operator signature the operator gave for one approval.
  const signedDefers = new Set<string>();
  // Filled as this walk passes removal records. A signature is held against
  // the set at its own place, so one written before the removal still verifies.
  const removed = new Set<string>();
  for (const row of decisions) {
    // A parsed line that is not a decision record is the ledger statement's problem, not a crash here.
    if (!row || typeof row !== "object" || !row.claims || typeof row.claims !== "object") continue;
    noteChainRemoval(row.claims, removalByRef, removed);
    if (row.claims.decision !== "allow" || typeof row.claims.ref !== "string") continue;
    // No row hashes to the signed inputsHash: the ledger statement names that
    // record, and no other row is read in its place.
    const signedInputs = typeof row.claims.inputsHash === "string" ? row.claims.inputsHash : null;
    const approver = signedInputs === null ? null : inputsByRef.get(row.claims.ref)?.get(signedInputs);
    if (!approver) continue;
    if (approver.signature === undefined) {
      if (approver.via === "http") unsignedHttp += 1;
      else if (approver.via === "cli" || approver.via === "cli-script") cli += 1;
      else other += 1;
      continue;
    }
    const seen = originOnSignature(approver.signature);
    if (seen && !origins.includes(seen)) origins.push(seen);
    const sig = signatureOf(approver.signature);
    const cred = sig ? credentials.find((c) => c.id === sig.credentialId && c.sub === sig.sub) : undefined;
    const defer =
      sig && typeof approver.resolves === "string"
        ? decisions.find((d) => d?.claims?.ref === approver.resolves && d.claims.decision === "defer")
        : undefined;
    let recordHash: string | null = null;
    if (defer) {
      try {
        recordHash = decisionRecordHash(defer);
      } catch {
        recordHash = null;
      }
    }
    // The signature covers the defer; the allow must be for that same request,
    // or a body holding one genuine signature could attach it to another allow.
    const sameRequest = defer !== undefined && row.claims.requestHash === defer.claims.requestHash;
    const firstUse = recordHash !== null && !signedDefers.has(recordHash);
    if (recordHash !== null) signedDefers.add(recordHash);
    const challenge =
      sig && defer && sameRequest && firstUse && recordHash && recordHash === sig.deferRecordHash && typeof defer.claims.requestHash === "string"
        ? approvalChallenge({ ref: approver.resolves as string, requestHash: defer.claims.requestHash, deferRecordHash: recordHash })
        : null;
    if (sig && cred && challenge && assertionMatches(sig, cred.publicKey, challenge)) {
      // Already removed at this place in the chain: not signed-verified, and
      // not a byte failure. A signature earlier in the walk still verifies.
      if (passkeyRemovedAt(sig.credentialId, removed)) signedAfterRemoval += 1;
      else signedVerified += 1;
    } else signedFailed += 1;
  }

  const originSuffix = origins.length === 0 ? "" : ` | origin ${origins.join(", ")}`;
  const report: ApprovalSignatureReport = {
    ok: signedFailed === 0 && signedAfterRemoval === 0 && unreadLines === 0,
    signedVerified,
    signedFailed,
    signedAfterRemoval,
    unsignedHttp,
    cli,
    unreadLines,
    line: `approval signatures  signed-verified ${signedVerified} | signed-failed ${signedFailed} | unsigned-http ${unsignedHttp} | cli ${cli}${other > 0 ? ` | other ${other}` : ""}${originSuffix}${signedAfterRemovalSegment(signedAfterRemoval)}${unreadLinesSegment(unreadLines)}`,
    trustSource: trust.trustSource,
    trustNote: trust.trustNote,
  };
  return report;
}
