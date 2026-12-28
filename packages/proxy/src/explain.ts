import { createPublicKey } from "node:crypto";
import {
  AUDIT_MAX_CHECKPOINTS,
  AUDIT_MAX_RECEIPTS,
  AUDIT_MAX_SETTLEMENTS,
  audit,
  DECISION_PROFILE,
  type Finding,
  type IssuerTrustPin,
} from "@cedulon/audit";
import { verifyCheckpointUnderPin, type SignedCheckpoint } from "@cedulon/checkpoint";
import { findDecisionRecordChainBreak, verifyDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import { coseDecodeRefusalHex, toSpkiDer } from "@cedulon/cose";
import {
  approvalHasAllow,
  approvalsLogFor,
  loadApprovalLinesFromDir,
  MemoryApprovalsLog,
  type ApprovalsLog,
} from "./approvals.ts";
import { sha256Canonical } from "./hash.ts";
import { CheckedInputsLog, inputsLogFor, inputsMatchingHash } from "./inputs.ts";
import { taintOnInputs } from "./session-taint.ts";
import { lookupResolvedBy } from "./ledger.ts";
import { loadCheckpoints, loadParsedCheckpoints } from "./checkpoints.ts";
import { samePublicKey, thirdPartyReceiptCoversRow } from "./third-party.ts";
import type {
  ExplainOpts,
  ExplainPair,
  ExplainResult,
  ExplainTrustRoot,
  ExplainWarning,
  InputsLog,
  Ledger,
  LedgerEffect,
} from "./types.ts";
import { decisionModelFrom } from "./model-record.ts";
import {
  effectClassBinds,
  firstCheckpointKey,
  haltedBindsToSameAllow,
  isThrownEffectClass,
  ledgerVerifyAcceptsKeyType,
  resultRecordIsMismatch,
  thrownEffectClassBinds,
} from "./verify-ledger.ts";
import { CLASSIC_PROFILE } from "./signing-profile.ts";
import { isTakeUp } from "./take-up.ts";

async function pairFor(
  ledger: Ledger,
  decisions: SignedDecisionRecord[],
  record: SignedDecisionRecord,
  inputsLog: InputsLog,
  approvals: ApprovalsLog,
): Promise<ExplainPair> {
  const ref = record.claims.ref;
  if (!ref) return { defer: null, resolution: null };
  if (record.claims.decision === "defer") {
    const snap = await approvals.get(ref);
    if (approvalHasAllow(snap)) {
      const resolution = decisions.find((d) => d.claims.ref === snap.allowRef) ?? null;
      return { defer: record, resolution };
    }
    const hit = lookupResolvedBy(ledger, ref);
    if (hit) {
      const resolution = decisions.find((d) => d.claims.ref === hit.ref) ?? null;
      return { defer: record, resolution };
    }
    return { defer: null, resolution: null };
  }
  const own =
    typeof record.claims.inputsHash === "string"
      ? await inputsMatchingHash(inputsLog, ref, record.claims.inputsHash)
      : await inputsLog.get(ref);
  if (own?.approver?.resolves) {
    const defer = decisions.find((d) => d.claims.ref === own.approver?.resolves) ?? null;
    return { defer, resolution: record };
  }
  return { defer: null, resolution: null };
}

const WINDOW_COVERAGE = "window-coverage";

/**
 * Cedulon's DECISION_PROFILE cannot be changed here. It compares a settlement
 * class to the allow's class and the hashes as if the tool always ran:
 * `:threw` is `effect-mismatch` (the writer stores a different hash) and that
 * finding is published — this wrapper does not drop it. `:halted` is
 * `effect-class-mismatch` (same hash, class has the suffix). `verifyLedger`
 * binds a self/same-org `:halted` row only when the same allow has matching
 * ref, effectHash, and class plus `:halted`. Drop only `effect-class-mismatch`
 * when that is the line Cedulon actually audited. Normal rows, third-party
 * rows, and `:threw` are not exempt.
 */
type SettlementRow = { ref?: string; effectHash?: string; effectClass?: string };

function allowedClassOf(record: SignedDecisionRecord): string | undefined {
  const named = record.claims.effectClass;
  if (typeof named === "string" && named !== "") return named;
  return undefined;
}

function extractSettlementRow(extract: unknown): SettlementRow | undefined {
  if (!extract || typeof extract !== "object") return undefined;
  const body = (extract as { body?: { effects?: unknown } }).body;
  const effects = body?.effects;
  // One row or nothing: with more, the row a finding came from is unknown.
  if (!Array.isArray(effects) || effects.length !== 1) return undefined;
  const row = effects[0];
  if (!row || typeof row !== "object") return undefined;
  return row as SettlementRow;
}

function isBoundHaltedRow(row: SettlementRow | undefined, record: SignedDecisionRecord): boolean {
  const allowedClass = allowedClassOf(record);
  if (!row || !allowedClass || record.claims.decision !== "allow") return false;
  return (
    row.ref === record.claims.ref &&
    typeof row.effectHash === "string" &&
    row.effectHash === record.claims.effectHash &&
    row.effectClass === `${allowedClass}:halted`
  );
}

function selfOrSameOrg(witnessClass: LedgerEffect["witnessClass"] | undefined): boolean {
  return witnessClass === "self" || witnessClass === "same-org";
}

/**
 * Every row the audit saw for a ref: the ledger row, plus the extract that
 * was presented for the explained ref (the caller's, or the stored receipt).
 */
function auditedRows(
  effect: LedgerEffect,
  explainedRef: string,
  presentedExtract: unknown,
): Array<SettlementRow | undefined> {
  const rows: Array<SettlementRow | undefined> = [effect.row];
  if (effect.row.ref === explainedRef && presentedExtract !== undefined) {
    rows.push(extractSettlementRow(presentedExtract));
  }
  return rows;
}

/**
 * The row a ledger writes when it refuses a second effect for a ref. A tool may
 * be called `duplicate-effect` too, so the fixed hash decides, as in `verifyLedger`.
 */
function isRefusedDuplicateRow(row: unknown): boolean {
  if (row === null || typeof row !== "object") return false;
  const { ref, effectClass, effectHash } = row as { ref?: unknown; effectClass?: unknown; effectHash?: unknown };
  if (effectClass !== "duplicate-effect" || typeof ref !== "string") return false;
  try {
    return effectHash === sha256Canonical({ refused: "duplicate-effect", ref });
  } catch {
    // A ref with no canonical form (a lone surrogate): no ledger wrote this refusal.
    return false;
  }
}

function isEffectRowOf(row: unknown, ref: string): boolean {
  return (
    row !== null &&
    typeof row === "object" &&
    (row as { ref?: unknown }).ref === ref &&
    !isRefusedDuplicateRow(row)
  );
}

function dropBoundHaltedClassMismatch(
  findings: Finding[],
  decisions: SignedDecisionRecord[],
  effects: readonly LedgerEffect[],
  explainedRef: string,
  presentedExtract: unknown,
): Finding[] {
  return findings.filter((finding) => {
    if (finding.code !== "effect-class-mismatch") return true;
    const record = decisions.find((d) => d.claims.ref === finding.id);
    const effect = effects.find((e) => isEffectRowOf(e.row, finding.id));
    if (!record || !effect || !selfOrSameOrg(effect.witnessClass)) return true;
    return !auditedRows(effect, explainedRef, presentedExtract).every((row) => isBoundHaltedRow(row, record));
  });
}

function resolveIssuerTrust(opts?: ExplainOpts): {
  pin: IssuerTrustPin | undefined;
  source: "env" | "own-key" | null;
} {
  if (opts?.issuerTrust) {
    return {
      pin: { publicKeyPem: opts.issuerTrust.publicKeyPem },
      source: opts.issuerTrust.source ?? null,
    };
  }
  const env = process.env.VERAX_RECORD_PUBKEY_PIN;
  if (typeof env === "string" && env.trim() !== "") {
    return { pin: { publicKeyPem: env }, source: "env" };
  }
  return { pin: undefined, source: null };
}

function asWarning(f: Finding): ExplainWarning {
  return { id: f.id, code: f.code, detail: f.detail };
}

function conditionName(f: Finding, extractPresented: boolean): string | null {
  if (f.code === "unauthenticated-issuer") return "issuer unpinned";
  if (f.code === "unauthenticated-extract") {
    // Name from whether an extract was handed to audit, not Cedulon detail text.
    return extractPresented ? "extract unpinned" : "extract unsigned";
  }
  // A one-row extract does not state the period or the path it covers, so it cannot show completeness.
  if (f.code === "unstated-audit-window") return "audit window unstated";
  if (f.code === "unstated-audit-scope") return "audit scope unstated";
  return null;
}

export function balancedSummary(
  guarantee: "unconditional" | "conditional",
  conditions: readonly string[],
  cedulonSummary: string,
): string {
  if (conditions.length > 0) {
    return `audit: balanced (conditional: ${conditions.join("; ")})`;
  }
  if (guarantee === "unconditional") {
    return "audit: balanced (unconditional)";
  }
  // Cedulon's summary counts findings this wrapper may have dropped (window-coverage with no checkpoint),
  // so a failing summary is never echoed inside a balanced one.
  const why = cedulonSummary.replace(/^audit:\s*/i, "").trim();
  if (why !== "" && why !== "balanced" && why !== "conditional" && !/FAIL|finding\(s\)/.test(why)) {
    return `audit: balanced (${guarantee}: ${why})`;
  }
  return `audit: balanced (${guarantee})`;
}

/** Local deployment conditions can only narrow the audit's guarantee. */
export function guaranteeWithConditions(
  guarantee: ExplainResult["guarantee"], conditions: readonly string[],
): ExplainResult["guarantee"] {
  return conditions.length > 0 ? "conditional" : guarantee;
}

export type ClassicKeyRoleFinding = {
  code: "classic-key-role-mismatch";
  id: string;
  detail: string;
};

function isUsableCheckpointKey(pem: string | null | undefined): pem is string {
  if (typeof pem !== "string" || pem.trim() === "") return false;
  try {
    const key = createPublicKey(pem);
    return ledgerVerifyAcceptsKeyType(key.asymmetricKeyType);
  } catch {
    return false;
  }
}

export type FindingReading = {
  by: "ref" | "row" | "nonce";
  ref: string | null;
  records: SignedDecisionRecord[];
};

export type AuditFindingLike = {
  code: string;
  id: string;
  detail?: string;
  severity?: "fail" | "warn";
  needs?: Finding["needs"];
};

const NON_RECORD_CODES = new Set([
  "checkpoint-total-mismatch",
  "checkpoint-head-mismatch",
  "checkpoint-totals-redacted",
  "equivocation",
  "malformed-prev-checkpoint-hash",
  "malformed-chain-head-hash",
  "retention-before-window-end",
  "retention-short",
  "extract-settlement-mismatch",
]);

/** The id `auditContext` gives a finding whose own id would name a record or is no text. */
const UNNAMED_RECORD_ID = "unnamed-record";

const NON_RECORD_READING: readonly FindingReading[] = [{ by: "nonce", ref: null, records: [] }];

const REF_OR_ROW_CODES = new Set([
  "duplicate-ref",
  "effect-mismatch",
  "effect-class-mismatch",
  "effect-without-decision",
  "effect-against-refusal",
]);

const ACCEPTED_REQUIRED_CODES = new Set([
  ...REF_OR_ROW_CODES,
  "decision-without-effect",
  "boundary-deferred",
]);

function recordRefOf(record: SignedDecisionRecord): string | null {
  return typeof record.claims.ref === "string" ? record.claims.ref : null;
}

/**
 * Maps every raw finding of one `audit` call (or of `checkClassicKeyRoles`) to
 * its readings from the accepted records, all decision records, the reconciled
 * rows and the count of findings — never by guessing from `id` or parsing
 * `detail`. Findings that read the same share one list, so many records with
 * one nonce cost one list and not one for each finding.
 */
export function classifyAuditFindings(
  findings: readonly AuditFindingLike[],
  acceptedRecords: readonly SignedDecisionRecord[],
  allRecords: readonly SignedDecisionRecord[],
  rows: ReadonlyArray<{ ref: string }>,
): ReadonlyArray<readonly FindingReading[]> {
  const rowCountByRef = new Map<string, number>();
  for (const row of rows) {
    // A caller's extract is read as it came: a row of it may be null.
    if (typeof (row as { ref?: unknown } | null | undefined)?.ref !== "string") continue;
    rowCountByRef.set(row.ref, (rowCountByRef.get(row.ref) ?? 0) + 1);
  }

  const acceptedAllowsByRef = new Map<string, SignedDecisionRecord[]>();
  const acceptedAllowsByNonce = new Map<string, SignedDecisionRecord[]>();
  const nonceAndRef = (nonce: string, ref: string): string => JSON.stringify([nonce, ref]);
  const acceptedAllowsByNonceAndRef = new Map<string, SignedDecisionRecord[]>();
  for (const rec of acceptedRecords) {
    if (rec.claims.decision !== "allow") continue;
    const rRef = recordRefOf(rec);
    if (rRef !== null) {
      const list = acceptedAllowsByRef.get(rRef);
      if (list) list.push(rec);
      else acceptedAllowsByRef.set(rRef, [rec]);
    }
    if (typeof rec.claims.nonce === "string") {
      const list = acceptedAllowsByNonce.get(rec.claims.nonce);
      if (list) list.push(rec);
      else acceptedAllowsByNonce.set(rec.claims.nonce, [rec]);
      if (rRef !== null) {
        const key = nonceAndRef(rec.claims.nonce, rRef);
        const sameRef = acceptedAllowsByNonceAndRef.get(key);
        if (sameRef) sameRef.push(rec);
        else acceptedAllowsByNonceAndRef.set(key, [rec]);
      }
    }
  }

  const allRecordsByNonce = new Map<string, SignedDecisionRecord[]>();
  for (const rec of allRecords) {
    if (typeof rec.claims.nonce !== "string") continue;
    const list = allRecordsByNonce.get(rec.claims.nonce);
    if (list) list.push(rec);
    else allRecordsByNonce.set(rec.claims.nonce, [rec]);
  }

  const dweSeenById = new Map<string, number>();

  const once = (build: (id: string) => FindingReading[]): ((id: string) => readonly FindingReading[]) => {
    const built = new Map<string, readonly FindingReading[]>();
    return (id) => {
      const known = built.get(id);
      if (known) return known;
      const list = build(id);
      built.set(id, list);
      return list;
    };
  };
  const byRecord = (rec: SignedDecisionRecord): FindingReading => ({ by: "nonce", ref: recordRefOf(rec), records: [rec] });
  const refOrRowReading = once((targetRef) => {
    const allows = acceptedAllowsByRef.get(targetRef) ?? [];
    if (allows.length > 0) {
      return [{ by: "ref", ref: targetRef, records: [...allows] }];
    }
    return [{ by: "row", ref: targetRef, records: [] }];
  });
  const missingEffectReading = once((id) => {
    const zeroRowAllows = (acceptedAllowsByNonce.get(id) ?? []).filter((rec) => {
      const rRef = recordRefOf(rec);
      return rRef === null || (rowCountByRef.get(rRef) ?? 0) === 0;
    });
    if (zeroRowAllows.length > 0) return zeroRowAllows.map(byRecord);
    return [
      { by: "ref", ref: id, records: [...(acceptedAllowsByRef.get(id) ?? [])] },
      ...(allRecordsByNonce.get(id) ?? []).map(byRecord),
    ];
  });
  const deferredReading = once((id) => {
    const allows = acceptedAllowsByNonce.get(id) ?? [];
    return allows.length > 0 ? allows.map(byRecord) : [{ by: "nonce", ref: null, records: [] }];
  });
  const deferredRefReadings = new Map<string, readonly FindingReading[]>();
  const deferredRefReading = (nonce: string, needRef: string): readonly FindingReading[] => {
    const key = nonceAndRef(nonce, needRef);
    const known = deferredRefReadings.get(key);
    if (known) return known;
    const list: FindingReading[] = [
      { by: "nonce", ref: needRef, records: acceptedAllowsByNonceAndRef.get(key) ?? [] },
    ];
    deferredRefReadings.set(key, list);
    return list;
  };
  const recordReading = once((id) => {
    const matches = allRecordsByNonce.get(id) ?? [];
    return matches.length > 0 ? matches.map(byRecord) : [{ by: "nonce", ref: null, records: [] }];
  });

  return findings.map((finding): readonly FindingReading[] => {
    if (NON_RECORD_CODES.has(finding.code)) {
      return NON_RECORD_READING;
    }

    if (REF_OR_ROW_CODES.has(finding.code)) {
      return refOrRowReading(finding.id);
    }

    if (finding.code === "decision-without-effect") {
      const id = finding.id;
      const seen = dweSeenById.get(id) ?? 0;
      dweSeenById.set(id, seen + 1);
      const allowsForRef = acceptedAllowsByRef.get(id) ?? [];
      const k = allowsForRef.length;
      const m = rowCountByRef.get(id) ?? 0;
      const aggregateCount = k > m && m > 0 ? 1 : 0;
      if (aggregateCount === 1 && seen === 0) {
        return [{ by: "ref", ref: id, records: [...allowsForRef] }];
      }
      return missingEffectReading(id);
    }

    if (finding.code === "boundary-deferred") {
      if (finding.needs?.evidence === "receipts") {
        const rowRef = typeof finding.needs.ref === "string" ? finding.needs.ref : finding.id;
        return refOrRowReading(rowRef);
      }
      const needRef = finding.needs?.ref;
      return typeof needRef === "string" ? deferredRefReading(finding.id, needRef) : deferredReading(finding.id);
    }

    if (finding.code === "extract-scope-mismatch") {
      if ((rowCountByRef.get(finding.id) ?? 0) > 0) {
        return [{ by: "row", ref: finding.id, records: [] }];
      }
      return [{ by: "row", ref: null, records: [] }];
    }

    return recordReading(finding.id);
  });
}

function reconciledRowsForAudit(
  effects: readonly LedgerEffect[],
  presentedExtract: unknown,
): ReadonlyArray<{ ref: string }> {
  if (presentedExtract && typeof presentedExtract === "object") {
    const body = (presentedExtract as { body?: { effects?: unknown } }).body;
    const rows = body?.effects;
    return Array.isArray(rows) ? (rows as ReadonlyArray<{ ref: string }>) : [];
  }
  return effects.map((e) => e.row);
}

function safeDecisionRowKey(row: unknown): string | null {
  if (!row || typeof row !== "object") return null;
  try {
    return DECISION_PROFILE.rowKey(row as Parameters<typeof DECISION_PROFILE.rowKey>[0]);
  } catch {
    return null;
  }
}

function extractEffectRows(extract: unknown): readonly unknown[] | null {
  if (!extract || typeof extract !== "object") return null;
  const body = (extract as { body?: unknown }).body;
  if (!body || typeof body !== "object") return null;
  const rows = (body as { effects?: unknown }).effects;
  return Array.isArray(rows) ? rows : null;
}

function isExtractSettlementMismatch(
  presentedExtract: unknown,
  fromCaller: boolean,
  explainedEffectRef: string,
  effect: LedgerEffect | null,
  effects: readonly LedgerEffect[],
): boolean {
  if (!presentedExtract) return false;
  const rows = extractEffectRows(presentedExtract);
  if (!fromCaller) {
    if (effect === null || rows === null) return true;
    const expectedKey = safeDecisionRowKey(effect.row);
    if (expectedKey === null) return true;
    return !rows.some((row) => safeDecisionRowKey(row) === expectedKey);
  }
  if (rows === null) return false;
  // A refused duplicate has a row of its own beside the effect's; it is not the effect.
  const isEffectRow = (row: unknown): boolean => isEffectRowOf(row, explainedEffectRef);
  const presentedRows = rows.filter(isEffectRow);
  if (presentedRows.length === 0) return false;
  const presentedKeys = new Set(presentedRows.map(safeDecisionRowKey));
  // The ledger writes one such row per ref, and the answer shows the first one
  // it finds. So each of them has to be in the extract, not just one.
  const ledgerRows = effects.map((entry) => entry.row).filter(isEffectRow);
  return (
    ledgerRows.length === 0 ||
    ledgerRows.some((row) => {
      const key = safeDecisionRowKey(row);
      return key === null || !presentedKeys.has(key);
    })
  );
}

/** `expectsNoEffect`: a valid result record, or the allow of a call that nobody came back for. */
function isExemptMissingEffect(
  finding: AuditFindingLike,
  readings: readonly FindingReading[],
  record: SignedDecisionRecord,
  explainedRef: string,
  expectsNoEffect: boolean,
  uniqueRecordNonce: boolean,
): boolean {
  if (!expectsNoEffect || !uniqueRecordNonce) return false;
  if (finding.code !== "decision-without-effect") return false;
  if (finding.id !== record.claims.nonce) return false;
  const forRef = readings.filter((r) => r.ref === explainedRef);
  return (
    forRef.length > 0 &&
    forRef.every((r) => r.by === "nonce" && r.records.length === 1 && r.records[0] === record)
  );
}

let classicRoleVerifications = 0;

/** Read-only count of signature verifications run by record verification and `checkClassicKeyRoles`. */
export function classicKeyRoleVerificationCount(): number {
  return classicRoleVerifications;
}

function verifyRecordUnderRecordKeys(
  record: SignedDecisionRecord,
  recordKeys: readonly string[],
): boolean {
  for (const key of recordKeys) {
    classicRoleVerifications += 1;
    if (verifyDecisionRecord(record, key)) return true;
  }
  return false;
}

function verifyRecordsUnderKeys(
  records: readonly SignedDecisionRecord[],
  usableKeys: readonly string[],
): { accepted: SignedDecisionRecord[]; rejected: SignedDecisionRecord[] } {
  const accepted: SignedDecisionRecord[] = [];
  const rejected: SignedDecisionRecord[] = [];
  if (usableKeys.length === 0) {
    rejected.push(...records);
    return { accepted, rejected };
  }
  for (const record of records) {
    if (verifyRecordUnderRecordKeys(record, usableKeys)) {
      accepted.push(record);
    } else {
      rejected.push(record);
    }
  }
  return { accepted, rejected };
}

function verifyCheckpointUnderRecordKeys(
  checkpoint: SignedCheckpoint,
  recordKeys: readonly string[],
): boolean {
  for (const key of recordKeys) {
    classicRoleVerifications += 1;
    if (verifyCheckpointUnderPin(checkpoint, key)) return true;
  }
  return false;
}

/** Whether an extract carries `effects` that are no list. `audit` reads a missing or null one as empty. */
function effectsAreNoList(extract: unknown): boolean {
  const rows = (extract as { body?: { effects?: unknown } | null } | null | undefined)?.body?.effects;
  return rows !== undefined && rows !== null && !Array.isArray(rows);
}

/**
 * A truthy unreadable extract handed to `audit` when the caller presented a
 * falsy value (`""`, `0`, `false`). `audit` checks truthiness on `extract`,
 * so passing the raw value would drop it; this keeps `settlements` bounds
 * active and produces the existing `presented-object-malformed` report with
 * zero submitted records.
 */
const UNREADABLE_EXTRACT = { body: { effects: [null] } } as unknown as NonNullable<ExplainOpts["extract"]>;

type LedgerRowProblem = {
  code: "effect-mismatch" | "extract-settlement-mismatch";
  detail: string;
};

function ledgerEffectBindsToDecisions(
  effect: LedgerEffect,
  ref: string,
  decisions: readonly SignedDecisionRecord[],
): boolean {
  const { effectHash, effectClass } = effect.row;
  if (typeof effectHash !== "string" || typeof effectClass !== "string") return false;
  if (effect.witnessClass !== "third-party" && isThrownEffectClass(effectClass)) {
    const allowedClasses = new Set<string>();
    for (const r of decisions) {
      if (r.claims.ref !== ref || r.claims.decision !== "allow") continue;
      if (typeof r.claims.effectClass === "string" && r.claims.effectClass !== "") {
        allowedClasses.add(r.claims.effectClass);
      }
    }
    return thrownEffectClassBinds(effectClass, allowedClasses);
  }
  if (effect.witnessClass !== "third-party" && effectClass.endsWith(":halted")) {
    return haltedBindsToSameAllow(ref, effectHash, effectClass, decisions);
  }
  return effectClassBinds(ref, effectHash, effectClass, decisions);
}

/**
 * The allows of `ref` whose signature verifies: under a pinned record key, or
 * with no readable pin under the key the record carries. The chain check names
 * the first break only, so a record behind it can be in the ledger with no
 * valid signature. Only this ref's allows cost a verification.
 */
function verifiedAllowsOf(
  ref: string,
  decisions: readonly SignedDecisionRecord[],
  pinnedKeys: readonly string[] | null,
): SignedDecisionRecord[] {
  const verified: SignedDecisionRecord[] = [];
  for (const record of decisions) {
    if (record.claims.ref !== ref || record.claims.decision !== "allow") continue;
    if (pinnedKeys === null) {
      if (verifyDecisionRecord(record)) verified.push(record);
      continue;
    }
    for (const key of pinnedKeys) {
      if (verifyDecisionRecord(record, key)) {
        verified.push(record);
        break;
      }
    }
  }
  return verified;
}

/** `allows` are the verified allows of the ref: a row binds to a signed decision or to none. */
function checkLedgerEffectRows(
  explainedEffectRef: string,
  effects: readonly LedgerEffect[],
  allows: readonly SignedDecisionRecord[],
): LedgerRowProblem | null {
  const matching = effects.filter((e) => isEffectRowOf(e.row, explainedEffectRef));
  if (matching.length === 0) return null;
  if (matching.length > 1) {
    return {
      code: "effect-mismatch",
      detail: `the ledger holds more than one effect row for ${explainedEffectRef}`,
    };
  }
  const single = matching[0]!;
  if (!ledgerEffectBindsToDecisions(single, explainedEffectRef, allows)) {
    return {
      code: "effect-mismatch",
      detail: `the ledger's effect row for ${explainedEffectRef} does not match its signed decision`,
    };
  }
  if (
    single.receipt &&
    isExtractSettlementMismatch(single.receipt, false, explainedEffectRef, single, effects)
  ) {
    return {
      code: "extract-settlement-mismatch",
      detail: `stored receipt for ${explainedEffectRef} does not contain the ledger row`,
    };
  }
  return null;
}

/**
 * The extract as `audit` gets it. `audit` bounds on the `length` of `effects`
 * before it looks at them, so any object with a `length` could make it throw.
 * Effects that are no list are handed over as one unreadable row: the same
 * refusal, as an answer.
 */
function extractForAudit<T extends object>(extract: T): T {
  if (!effectsAreNoList(extract)) return extract;
  return { ...extract, body: { ...(extract as { body?: object }).body, effects: [null] } };
}

function withinAuditBounds(
  records: readonly SignedDecisionRecord[],
  checkpoints: readonly SignedCheckpoint[],
  effects: readonly LedgerEffect[],
  presentedExtract: unknown,
): boolean {
  return (
    records.length <= AUDIT_MAX_RECEIPTS &&
    checkpoints.length <= AUDIT_MAX_CHECKPOINTS &&
    effects.length <= AUDIT_MAX_SETTLEMENTS &&
    !effectsAreNoList(presentedExtract) &&
    (extractEffectRows(presentedExtract)?.length ?? 0) <= AUDIT_MAX_SETTLEMENTS
  );
}

function checkClassicKeyRolesDetailed(
  records: readonly SignedDecisionRecord[],
  checkpoints: readonly SignedCheckpoint[],
  recordKeys: readonly string[],
  checkpointKey: string | null,
): { widen: boolean; findings: ClassicKeyRoleFinding[]; acceptedRecords: SignedDecisionRecord[] | null } {
  if (checkpoints.length === 0) return { widen: false, findings: [], acceptedRecords: null };
  const usableRecordKeys = recordKeys.filter((key) => typeof key === "string" && toSpkiDer(key) !== null);
  if (usableRecordKeys.length === 0 || !isUsableCheckpointKey(checkpointKey)) {
    return { widen: false, findings: [], acceptedRecords: null };
  }
  const { accepted, rejected } = verifyRecordsUnderKeys(records, usableRecordKeys);
  let allOk = rejected.length === 0;
  const findings: ClassicKeyRoleFinding[] = [];
  for (const record of rejected) {
    classicRoleVerifications += 1;
    if (verifyDecisionRecord(record, checkpointKey)) {
      findings.push({
        code: "classic-key-role-mismatch",
        id: record.claims.nonce,
        detail: `decision record nonce=${record.claims.nonce} verifies under the checkpoint key instead of a pinned record key`,
      });
    }
  }
  for (const cp of checkpoints) {
    classicRoleVerifications += 1;
    const verifiesAsCheckpoint = verifyCheckpointUnderPin(cp, checkpointKey);
    if (!verifiesAsCheckpoint) {
      allOk = false;
      if (verifyCheckpointUnderRecordKeys(cp, usableRecordKeys)) {
        findings.push({
          code: "classic-key-role-mismatch",
          id: `epoch-${cp.claims.epoch}`,
          detail: `checkpoint epoch ${cp.claims.epoch} verifies under a pinned record key instead of the checkpoint key`,
        });
      }
    }
  }
  return { widen: allOk, findings, acceptedRecords: accepted };
}

/**
 * Holds decision records to the record keys and checkpoints to the checkpoint
 * key by signature alone; the key an object carries decides nothing.
 * Returns `widen: true` only when every record verifies under at least one
 * usable record key and every checkpoint verifies under a usable Ed25519
 * checkpoint key. An object that fails its role and verifies under a key of
 * the other role emits `classic-key-role-mismatch`. An object that verifies
 * under no key emits no new finding.
 */
export function checkClassicKeyRoles(
  records: readonly SignedDecisionRecord[],
  checkpoints: readonly SignedCheckpoint[],
  recordKeys: readonly string[],
  checkpointKey: string | null,
): { widen: boolean; findings: ClassicKeyRoleFinding[] } {
  const { widen, findings } = checkClassicKeyRolesDetailed(records, checkpoints, recordKeys, checkpointKey);
  return { widen, findings };
}

/**
 * Re-runs the Cedulon decision profile on the whole ledger. Finding codes
 * are Cedulon's, plus `classic-key-role-mismatch` when a decision record or
 * checkpoint verifies under the other classic role's key, and local inputs or
 * result-record checks. With no durable checkpoint on disk, window-coverage is
 * listed as notApplicable and dropped from the finding set before balanced is
 * computed. When `checkpoints.jsonl` has at least one signed row, that finding
 * is kept.
 *
 * Before verifying signatures in the classic key-role check, `explain` checks
 * `@cedulon/audit`'s bounds (`AUDIT_MAX_RECEIPTS`, `AUDIT_MAX_SETTLEMENTS` on
 * both the ledger effect list and a presented extract, `AUDIT_MAX_CHECKPOINTS`).
 * When any count is above its bound, the role check is skipped (zero role-check
 * signature verifications) and `audit` is called as on the base so its
 * `audit-too-large` error is the answer.
 *
 * The widened issuer set is passed to `audit` only when the role check passed
 * and every non-empty line of `checkpoints.jsonl` gave a checkpoint (on both
 * the signed path and `reportLeftOut`). When any non-empty line gave no
 * checkpoint, `audit` receives the record keys alone, while the roles of the
 * checkpoints that were read are still checked and any role finding is kept.
 *
 * `trustRoot.checkpointSource` reports where the checkpoint key was taken from,
 * not whether the checkpoints agreed or verified under it:
 * - `"pinned"`: the caller supplied `checkpointPublicKeyPem` (also when that
 *   key is unusable or a checkpoint fails under it); no in-ledger checkpoint
 *   condition is added.
 * - `"in-ledger"`: the key was taken from the first checkpoint row whose
 *   carried `publicKeyPem` holds the text `BEGIN PUBLIC KEY` (also when that
 *   key is unusable or a later checkpoint fails under it). `checkpoint key
 *   taken from the ledger` is added to the conditions, so the guarantee is
 *   `conditional`. Only when the role check passed does this show the
 *   checkpoint rows agree with each other, and even then nothing shows who
 *   signed them (a writer who can edit the state directory can replace
 *   `checkpoints.jsonl` with rows under their own key, just as they can delete
 *   it).
 * - `"none"`: no checkpoint key was taken: no usable record key set, no
 *   checkpoint read, or, with no checkpoint key pinned, no row whose carried
 *   key holds `BEGIN PUBLIC KEY`.
 *
 * General issuer/extract warnings and the audit guarantee are kept. A
 * self witness and each general Cedulon warning are named in the
 * condition list; "balanced" is never written alone, and "conditional"
 * is never written twice.
 */
export async function explain(ledger: Ledger, ref: string, opts?: ExplainOpts): Promise<ExplainResult> {
  const decisions = await ledger.decisions();
  const effects = await ledger.effects();
  const record = decisions.find((d) => d.claims.ref === ref);
  if (!record) {
    throw new Error(`explain-unknown-ref:${ref}`);
  }
  const inputsLog = opts?.inputsLog ?? inputsLogFor(ledger);
  const inputsRef = typeof record.claims.ref === "string" ? record.claims.ref : "";
  const signedHash = typeof record.claims.inputsHash === "string" ? record.claims.inputsHash : null;
  const matched =
    inputsRef !== "" && signedHash !== null ? await inputsMatchingHash(inputsLog, inputsRef, signedHash) : null;
  // When none matches, the last row for the ref is read so a tampered row is
  // an inputs-hash-mismatch, not a missing document. The model is not taken
  // from that row: only the row the signed inputsHash names can carry one.
  const inputsDoc =
    inputsRef === ""
      ? null
      : signedHash !== null
        ? (matched ?? (await inputsLog.get(inputsRef)))
        : await inputsLog.get(inputsRef);
  const resultOf = typeof inputsDoc?.resultOf === "string" ? inputsDoc.resultOf : undefined;
  const model = decisionModelFrom(matched);
  const modelUnverified =
    model === null && signedHash !== null && matched === null && decisionModelFrom(inputsDoc) !== null;
  const explainedEffectRef = resultOf ?? ref;
  const effect = effects.find((e) => isEffectRowOf(e.row, explainedEffectRef)) ?? null;
  const userExtract = opts?.extract;
  const callerPresentedExtract = userExtract !== undefined && userExtract !== null;
  const falsyCallerExtract = callerPresentedExtract && !userExtract;
  const presentedExtract = callerPresentedExtract ? userExtract : effect?.receipt;
  const extractPresented = callerPresentedExtract || Boolean(effect?.receipt);
  const resolvedTrust = resolveIssuerTrust(opts);
  const issuerTrust = resolvedTrust.pin;
  const pinSource = resolvedTrust.source;
  const pinned = issuerTrust !== undefined;
  const thirdPartyTrust = opts?.thirdPartyTrust;
  const thirdPartyVerified = effect?.witnessClass === "third-party" && thirdPartyTrust !== undefined &&
    thirdPartyReceiptCoversRow(effect.receipt, effect.row, thirdPartyTrust.publicKeyPem);
  const issuerKeys = issuerTrust ? (typeof issuerTrust.publicKeyPem === "string"
    ? [issuerTrust.publicKeyPem] : issuerTrust.publicKeyPem) : [];
  const sameParty = thirdPartyTrust !== undefined && [record.publicKeyPem, ...issuerKeys]
    .some(key => samePublicKey(thirdPartyTrust.publicKeyPem, key));
  const dir = (ledger as { dir?: unknown }).dir;
  // A repeated member name on a checkpoint would change the audit findings,
  // and those findings would be hashed into the signed tool answer. The
  // signed path stops before the findings are built. Only the reporting
  // path (`verax explain`, `opts.reportLeftOut`) leaves that line out.
  const reportLeftOut = opts?.reportLeftOut === true;
  let checkpoints: SignedCheckpoint[] = [];
  let checkpointUnread = 0;
  let checkpointLinesSkipped = 0;
  if (typeof dir === "string") {
    if (reportLeftOut) {
      const loaded = loadCheckpoints(dir);
      checkpoints = loaded;
      checkpointUnread = loaded.unread;
      checkpointLinesSkipped = loaded.skipped;
    } else {
      const loaded = loadParsedCheckpoints(dir);
      checkpoints = loaded;
      checkpointLinesSkipped = loaded.skipped;
    }
  }
  const usableRecordKeys = issuerKeys.filter((key) => typeof key === "string" && toSpkiDer(key) !== null);
  const hasUsableRecordKey = usableRecordKeys.length > 0;
  let checkpointSource: ExplainTrustRoot["checkpointSource"] = "none";
  let chosenCheckpointKey: string | null = null;
  if (hasUsableRecordKey && checkpoints.length > 0) {
    const pinnedCheckpoint =
      typeof opts?.checkpointPublicKeyPem === "string" ? opts.checkpointPublicKeyPem.trim() : "";
    if (pinnedCheckpoint !== "") {
      checkpointSource = "pinned";
      chosenCheckpointKey = pinnedCheckpoint;
    } else {
      const taken = firstCheckpointKey(checkpoints);
      if (taken !== null) {
        checkpointSource = "in-ledger";
        chosenCheckpointKey = taken;
      }
    }
  }
  const withinBounds =
    !falsyCallerExtract && withinAuditBounds(decisions, checkpoints, effects, presentedExtract);
  const roleCheck =
    hasUsableRecordKey && checkpoints.length > 0 && withinBounds
      ? checkClassicKeyRolesDetailed(decisions, checkpoints, issuerKeys, chosenCheckpointKey)
      : { widen: false, findings: [] as ClassicKeyRoleFinding[], acceptedRecords: null };
  const auditIssuerTrust: IssuerTrustPin | undefined =
    withinBounds && checkpointLinesSkipped === 0 && roleCheck.widen && issuerTrust && chosenCheckpointKey !== null
      ? { publicKeyPem: [...issuerKeys, chosenCheckpointKey] }
      : issuerTrust;
  const auditExtract = falsyCallerExtract
    ? UNREADABLE_EXTRACT
    : presentedExtract
      ? extractForAudit(presentedExtract)
      : undefined;
  const report = audit({
    receipts: decisions,
    checkpoints,
    settlements: effects.map((e) => e.row),
    profile: DECISION_PROFILE,
    ...(auditIssuerTrust ? { issuerTrust: auditIssuerTrust } : {}),
    ...(auditExtract ? { extract: auditExtract } : {}),
    // On DECISION_PROFILE RailTrustPin pins the effect-extract signer.
    ...(thirdPartyVerified && presentedExtract === effect?.receipt
      ? { trust: { publicKeyPem: thirdPartyTrust!.publicKeyPem } } : {}),
  });
  const inputsMismatch = Boolean(
    inputsDoc &&
      typeof record.claims.inputsHash === "string" &&
      sha256Canonical(inputsDoc) !== record.claims.inputsHash,
  );
  const inputsMissing =
    typeof record.claims.inputsHash === "string" && inputsDoc === null;
  let resultMismatch = false;
  // A record whose signed inputs document cannot be read may name the same call.
  let otherInputsUnread = false;
  if (typeof inputsDoc?.resultOf === "string") {
    const callRef = inputsDoc.resultOf;
    // Held to the effect the answer shows. The ledger writes one per call, so
    // another row of the call that says something else is a mismatch too.
    const resultHashByRef = new Map<string, string>();
    const effectClassByRef = new Map<string, string>();
    if (typeof effect?.resultHash === "string") resultHashByRef.set(callRef, effect.resultHash);
    if (typeof effect?.row.effectClass === "string") effectClassByRef.set(callRef, effect.row.effectClass);
    const rowsDisagree = effects.some(
      (e) =>
        isEffectRowOf(e.row, callRef) &&
        (e.resultHash !== effect?.resultHash || e.row.effectClass !== effect?.row.effectClass),
    );
    let namedCount = 0;
    for (const rec of decisions) {
      if (typeof rec.claims.inputsHash !== "string") continue;
      // The same signed hash is the same document: it names the call whether
      // or not a row is kept for this record.
      if (matched !== null && rec.claims.inputsHash === signedHash) {
        namedCount += 1;
        continue;
      }
      // An inputs row is found by its record's ref: without one, none can be read.
      if (typeof rec.claims.ref !== "string") {
        otherInputsUnread = true;
        continue;
      }
      const other =
        rec.claims.ref === record.claims.ref
          ? inputsDoc
          : await inputsMatchingHash(inputsLog, rec.claims.ref, rec.claims.inputsHash);
      if (!other) otherInputsUnread = true;
      else if (other.resultOf === inputsDoc.resultOf) namedCount += 1;
    }
    resultMismatch =
      rowsDisagree ||
      resultRecordIsMismatch(
        record,
        { resultOf: inputsDoc.resultOf, resultClasses: inputsDoc.resultClasses },
        resultHashByRef,
        effectClassByRef,
        namedCount,
        // Every record is classic until a ledger holds a transition record.
        CLASSIC_PROFILE,
      );
  }
  const dropWindow = checkpoints.length === 0;
  const dropped = dropWindow
    ? [
        ...new Set(
          [...report.findings, ...report.warnings]
            .filter((f) => f.code === WINDOW_COVERAGE)
            .map((f) => f.code),
        ),
      ]
    : [];
  const rawFindings: Array<Finding | ClassicKeyRoleFinding> = [...report.findings, ...roleCheck.findings];
  const rawWarnings: Finding[] = [...report.warnings];
  const allRaw: AuditFindingLike[] = [...rawFindings, ...rawWarnings];
  const needsAccepted = allRaw.some((f) => ACCEPTED_REQUIRED_CODES.has(f.code));
  const acceptedRecords: SignedDecisionRecord[] = !needsAccepted
    ? []
    : auditIssuerTrust === undefined
      ? decisions.filter((r) => coseDecodeRefusalHex(r.coseHex) === null)
      : !hasUsableRecordKey
        ? []
        : roleCheck.acceptedRecords !== null
          ? roleCheck.acceptedRecords
          : verifyRecordsUnderKeys(decisions, usableRecordKeys).accepted;
  const reconciledRows = reconciledRowsForAudit(effects, presentedExtract);
  // An audit that could not read its input counts no record and checks nothing,
  // so nothing below may read as a pass. The explained record is always in it.
  // Its finding is about the input, also where a record's nonce equals the id.
  const auditNotRun = report.counts.receipts.submitted === 0;
  const allReadings = classifyAuditFindings(allRaw, acceptedRecords, decisions, reconciledRows).map(
    (readings, index) => (auditNotRun && index < report.findings.length ? NON_RECORD_READING : readings),
  );
  // What another record signs is known only when it verifies and links, so the
  // walk takes the whole ledger for a result record, and for an approval whose
  // use is on a later record. The chain answer stays the one for the records up
  // to the explained one.
  const position = decisions.indexOf(record);
  const hold = matched?.approver?.takeUp === "recorded" ? matched.approver.resolves : undefined;
  const firstBreak = findDecisionRecordChainBreak(
    typeof matched?.resultOf === "string" || hold !== undefined ? decisions : decisions.slice(0, position + 1),
  );
  const brk = firstBreak !== null && firstBreak.index <= position ? firstBreak : null;
  const validResultRecord =
    typeof matched?.resultOf === "string" &&
    firstBreak === null &&
    !resultMismatch &&
    !otherInputsUnread &&
    reconciledRows.some((row) => isEffectRowOf(row, matched.resultOf as string));
  const notTakenUp =
    hold !== undefined &&
    record.claims.decision === "allow" &&
    firstBreak === null &&
    !effects.some((e) => e.row.ref === ref) &&
    !decisions.some((d) => isTakeUp(d.claims) && d.claims.requestHash === CLASSIC_PROFILE.digest({ allow: ref, hold }));
  const expectsNoEffect = validResultRecord || notTakenUp;
  const uniqueRecordNonce =
    expectsNoEffect && decisions.filter((d) => d.claims.nonce === record.claims.nonce).length === 1;

  const keptReportFindings = new Set(
    dropBoundHaltedClassMismatch(
      dropWindow ? report.findings.filter((f) => f.code !== WINDOW_COVERAGE) : report.findings,
      decisions,
      effects,
      ref,
      presentedExtract,
    ),
  );
  const keptReportWarnings = new Set(
    dropBoundHaltedClassMismatch(
      dropWindow ? report.warnings.filter((f) => f.code !== WINDOW_COVERAGE) : report.warnings,
      decisions,
      effects,
      ref,
      presentedExtract,
    ),
  );
  const roleFindingsSet = new Set<Finding | ClassicKeyRoleFinding>(roleCheck.findings);

  const applicableEntries = rawFindings
    .map((finding, index) => ({ finding, readings: allReadings[index]! }))
    .filter(
      ({ finding, readings }) =>
        (keptReportFindings.has(finding as Finding) || roleFindingsSet.has(finding)) &&
        !isExemptMissingEffect(finding, readings, record, ref, expectsNoEffect, uniqueRecordNonce),
    );
  const applicableWarningEntries = rawWarnings
    .map((finding, index) => ({ finding, readings: allReadings[rawFindings.length + index]! }))
    .filter(
      ({ finding, readings }) =>
        keptReportWarnings.has(finding) &&
        !isExemptMissingEffect(finding, readings, record, ref, expectsNoEffect, uniqueRecordNonce),
    );

  const matchesRef = new Map<readonly FindingReading[], boolean>();
  const readingMatchesRef = (readings: readonly FindingReading[]): boolean => {
    const known = matchesRef.get(readings);
    if (known !== undefined) return known;
    const matches = readings.some((r) => r.ref === ref);
    matchesRef.set(readings, matches);
    return matches;
  };
  const applicable: Array<Finding | ClassicKeyRoleFinding> = applicableEntries.map((e) => e.finding);
  const applicableWarnings: Finding[] = applicableWarningEntries.map((e) => e.finding);
  const refFindings = applicableEntries
    .filter((e) => readingMatchesRef(e.readings))
    .map((e) => e.finding);
  const issuerFinding =
    applicable.find(
      (f) => f.code === "issuer-key-mismatch" || f.code === "classic-key-role-mismatch" || f.id === "issuer",
    ) ??
    applicableWarnings.find((f) => f.code === "issuer-key-mismatch") ??
    null;
  const hit =
    refFindings[0] ??
    (pinned ? issuerFinding : null) ??
    applicableWarningEntries.find((e) => readingMatchesRef(e.readings))?.finding ??
    null;
  // Cedulon's text can be about another record that carries the same id. The
  // text stays and the fact is added: the id can also be a general one
  // ("issuer") that a record's nonce happens to equal.
  const hitReadings = hit === null ? [] : (allReadings[allRaw.indexOf(hit)] ?? []);
  const hitDetail =
    hit !== null &&
    readingMatchesRef(hitReadings) &&
    new Set(hitReadings.map((r) => r.ref)).size > 1 &&
    new Set(hitReadings.flatMap((r) => r.records)).size > 1
      ? `${hit.detail} (more than one record of this ledger carries the id ${hit.id})`
      : (hit?.detail ?? null);
  const breakAt = brk ? (decisions[brk.index]?.claims.ref ?? null) : null;
  const chain = { intact: brk === null, breakAt };
  const witnessClass = effect?.witnessClass ?? null;
  const self = witnessClass === "self";
  const chainBreak = !chain.intact;
  const conditions: string[] = [];
  if (self) conditions.push("self witness");
  if (witnessClass === "same-org") conditions.push("same-party witness");
  if (witnessClass === "third-party") {
    if (!thirdPartyTrust) conditions.push("third-party witness unpinned");
    else if (sameParty) conditions.push("same-party witness");
    else if (thirdPartyTrust.independent !== true || typeof thirdPartyTrust.party !== "string" || !thirdPartyTrust.party.trim()) conditions.push("witness independence unstated");
    else if (!thirdPartyVerified) conditions.push("third-party witness unpinned");
  }
  if (pinSource === "own-key") conditions.push("issuer pinned to own key");
  if (checkpointSource === "in-ledger") conditions.push("checkpoint key taken from the ledger");
  for (const w of applicableWarnings) {
    const name = conditionName(w, extractPresented);
    if (name && !conditions.includes(name)) conditions.push(name);
  }
  const issuerMismatch = applicable.concat(applicableWarnings).some(
    (f) =>
      f.code === "issuer-key-mismatch" ||
      f.code === "classic-key-role-mismatch" ||
      (pinned && f.code === "unauthenticated-issuer"),
  );
  let approvalsUnread = 0;
  let approvals: ApprovalsLog;
  if (reportLeftOut && typeof dir === "string") {
    const read = loadApprovalLinesFromDir(dir);
    approvalsUnread = read.unread;
    const memory = new MemoryApprovalsLog();
    for (const row of read.rows) await memory.append(row);
    approvals = memory;
  } else {
    approvals = approvalsLogFor(ledger);
  }
  if (inputsMissing) conditions.push("inputs document missing");
  const haltedUnbound =
    effect !== null &&
    auditedRows(effect, ref, presentedExtract).some(
      (row) => typeof row?.effectClass === "string" && row.effectClass.endsWith(":halted") && !isBoundHaltedRow(row, record),
    );
  const extractSettlementMismatch = isExtractSettlementMismatch(
    presentedExtract,
    callerPresentedExtract,
    explainedEffectRef,
    effect,
    effects,
  );
  // The audit can also run and refuse the extract's body. Then it compares no row with
  // any record, and a changed effect would go unseen.
  const uncheckedFinding: Finding | null = auditNotRun
    ? (report.findings[0] ?? null)
    : (report.warnings.find((f) => f.code === "settlement-comparison-skipped") ?? null);
  const effectsUnchecked = auditNotRun || uncheckedFinding !== null;
  const decidedByUnchecked =
    !chainBreak && !inputsMismatch && !inputsMissing && !resultMismatch && !haltedUnbound && hit === null
      ? uncheckedFinding
      : null;
  const isLedgerOnlyReading = (readings: readonly FindingReading[]): boolean =>
    readings.length > 0 && readings.every((r) => r.ref === null);
  const recordNames = new Set<unknown>(decisions.flatMap((d) => [d.claims.nonce, d.claims.ref]));
  const contextEntry = (entry: {
    finding: Finding | ClassicKeyRoleFinding;
    readings: readonly FindingReading[];
  }): { code: string; id: string } => {
    // A finding's id is as the record wrote it: another record's nonce, or no text at all.
    const id: unknown = entry.finding.id;
    const aboutNoRecord =
      entry.readings === NON_RECORD_READING ||
      (entry.readings.every((r) => r.records.length === 0) && !recordNames.has(id));
    return { code: entry.finding.code, id: typeof id === "string" && aboutNoRecord ? id : UNNAMED_RECORD_ID };
  };
  const decidedByIssuerFinding =
    !chainBreak &&
    !inputsMismatch &&
    !inputsMissing &&
    !resultMismatch &&
    refFindings.length === 0 &&
    pinned &&
    issuerFinding !== null
      ? issuerFinding
      : null;
  const auditContextFindings = applicableEntries
    .filter(
      ({ finding, readings }) =>
        isLedgerOnlyReading(readings) &&
        finding !== decidedByIssuerFinding &&
        finding !== decidedByUnchecked &&
        finding.code !== "extract-settlement-mismatch",
    )
    .map(contextEntry);
  const auditContextWarnings = applicableWarningEntries
    .filter(
      ({ finding, readings }) =>
        isLedgerOnlyReading(readings) &&
        finding !== decidedByIssuerFinding &&
        finding.id !== "issuer" &&
        finding.id !== "extract" &&
        finding.code !== "extract-settlement-mismatch",
    )
    .map(contextEntry);
  const auditContext =
    auditContextFindings.length > 0 || auditContextWarnings.length > 0
      ? { findings: auditContextFindings, warnings: auditContextWarnings }
      : undefined;
  const baseBalanced =
    refFindings.length === 0 &&
    !chainBreak &&
    !issuerMismatch &&
    !inputsMismatch &&
    !inputsMissing &&
    !resultMismatch &&
    !haltedUnbound &&
    !effectsUnchecked &&
    !extractSettlementMismatch;
  const baseCode = chainBreak
    ? "receipt-chain-break"
    : inputsMismatch
      ? "inputs-hash-mismatch"
      : inputsMissing
        ? "inputs-document-missing"
        : resultMismatch
          ? "result-record-mismatch"
          : haltedUnbound
            ? (hit?.code ?? "effect-class-mismatch")
            : (hit?.code ?? null);
  const baseFindingCode =
    baseCode ??
    (effectsUnchecked
      ? (uncheckedFinding?.code ?? "presented-object-malformed")
      : extractSettlementMismatch
        ? "extract-settlement-mismatch"
        : null);
  const extractSettlementDetail = `presented extract row for ${explainedEffectRef} does not match the ledger row`;
  const baseFindingDetail = chainBreak
    ? `receipt-chain-break at ${breakAt ?? "unknown"} (${brk?.reason ?? "broken"})`
    : inputsMismatch
      ? "inputs document hash does not match claims.inputsHash"
      : inputsMissing
        ? "claims.inputsHash is on the record; the inputs document is not on disk"
        : resultMismatch
          ? "result record does not bind to the named call the way verifyLedger requires"
          : haltedUnbound && !hit
            ? "halted effect is not bound to the same allow"
            : (hitDetail ??
              (effectsUnchecked
                ? (uncheckedFinding?.detail ?? "the audit read no record")
                : extractSettlementMismatch
                  ? extractSettlementDetail
                  : null));
  const baseFindingCount =
    (chainBreak
      ? Math.max(refFindings.length, 1)
      : refFindings.length +
        (issuerMismatch && pinned ? 1 : 0) +
        (inputsMismatch ? 1 : 0) +
        (inputsMissing ? 1 : 0) +
        (resultMismatch ? 1 : 0) +
        (haltedUnbound && refFindings.length === 0 ? 1 : 0)) +
    (effectsUnchecked ? 1 : 0) +
    (extractSettlementMismatch ? 1 : 0);
  const ledgerRowProblem = baseBalanced
    ? checkLedgerEffectRows(
        explainedEffectRef,
        effects,
        verifiedAllowsOf(explainedEffectRef, decisions, hasUsableRecordKey ? usableRecordKeys : null),
      )
    : null;
  const balanced = baseBalanced && ledgerRowProblem === null;
  const code = ledgerRowProblem ? ledgerRowProblem.code : baseFindingCode;
  const detail = ledgerRowProblem ? ledgerRowProblem.detail : baseFindingDetail;
  const findingCount = ledgerRowProblem ? 1 : baseFindingCount;
  const guarantee = guaranteeWithConditions(report.guarantee, conditions);
  const baseBalancedSummary = balancedSummary(guarantee, conditions, report.summary);
  const summary = balanced
    ? auditContextFindings.length > 0
      ? `${baseBalancedSummary}; ${auditContextFindings.length} more finding(s) about the ledger`
      : baseBalancedSummary
    : `audit: ${Math.max(findingCount, 1)} finding(s) → FAIL${witnessClass === "third-party" && conditions.length > 0 ? ` (conditional: ${conditions.join("; ")})` : ""}`;
  const warnings = applicableWarnings.filter((f) => f.id === "issuer" || f.id === "extract").map(asWarning);
  if (inputsMissing) {
    warnings.push({
      id: "inputs",
      code: "inputs-document-missing",
      detail: "claims.inputsHash is on the record; the inputs document is not on disk",
    });
  }
  const unreadLines =
    checkpointUnread +
    approvalsUnread +
    (reportLeftOut && inputsLog instanceof CheckedInputsLog ? inputsLog.unreadLines() : 0);
  return {
    record,
    ...(unreadLines > 0 ? { unreadLines } : {}),
    ...(model ? { model } : {}),
    ...(modelUnverified ? { modelUnverified: true } : {}),
    effect,
    pair: await pairFor(ledger, decisions, record, inputsLog, approvals),
    witnessClass,
    balanced,
    chain,
    guarantee,
    warnings,
    trustRoot: {
      pinned,
      issuerMatches: !pinned
        ? null
        : issuerMismatch || warnings.some((w) => w.id === "issuer")
          ? false
          : auditNotRun
            ? null
            : true,
      source: pinSource,
      checkpointSource,
    },
    ...(report.scope ? { scope: report.scope } : {}),
    ...(inputsDoc &&
    typeof record.claims.inputsHash === "string" &&
    sha256Canonical(inputsDoc) === record.claims.inputsHash &&
    taintOnInputs(inputsDoc)
      ? { sessionTaint: taintOnInputs(inputsDoc) }
      : {}),
    finding: {
      code,
      label: guarantee === "conditional" || conditions.length > 0 ? "conditional" : null,
      detail,
      summary,
      ...(dropped.length > 0 ? { notApplicable: dropped } : {}),
      ...(auditContext ? { auditContext } : {}),
    },
  };
}
