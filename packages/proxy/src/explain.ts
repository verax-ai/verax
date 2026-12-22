import { audit, DECISION_PROFILE, type Finding, type IssuerTrustPin } from "@cedulon/audit";
import { findDecisionRecordChainBreak } from "@cedulon/core";
import type { SignedDecisionRecord } from "@cedulon/core";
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
import type { ExplainOpts, ExplainPair, ExplainResult, ExplainWarning, InputsLog, Ledger, LedgerEffect } from "./types.ts";
import { decisionModelFrom } from "./model-record.ts";
import { resultRecordIsMismatch } from "./verify-ledger.ts";
import { CLASSIC_PROFILE } from "./signing-profile.ts";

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

function dropResultRecordMissingEffect(
  findings: Finding[],
  record: SignedDecisionRecord,
  resultOf: string | undefined,
  effect: LedgerEffect | null,
): Finding[] {
  if (typeof resultOf !== "string" || !effect || effect.row.ref !== resultOf) return findings;
  if (typeof effect.resultHash === "string" && record.claims.requestHash !== effect.resultHash) {
    return findings;
  }
  const ref = record.claims.ref;
  return findings.filter((finding) => !(finding.id === ref && finding.code === "receipt-without-settlement"));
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
    const effect = effects.find((e) => e.row.ref === finding.id && e.row.effectClass !== "duplicate-effect");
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

/**
 * Re-runs the Cedulon decision profile on the whole ledger. Finding codes
 * are Cedulon's; this wrapper does not invent names. With no durable
 * checkpoint on disk, window-coverage is listed as notApplicable and
 * dropped from the finding set before balanced is computed. When
 * `checkpoints.jsonl` has at least one signed row, that finding is kept.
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
  const effect =
    effects.find((e) => e.row.ref === (resultOf ?? ref) && e.row.effectClass !== "duplicate-effect") ?? null;
  const userExtract = opts?.extract;
  const presentedExtract = userExtract ?? effect?.receipt;
  const extractPresented = Boolean(presentedExtract);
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
  let checkpoints: ReturnType<typeof loadParsedCheckpoints> = [];
  let checkpointUnread = 0;
  if (typeof dir === "string") {
    if (reportLeftOut) {
      const loaded = loadCheckpoints(dir);
      checkpoints = loaded;
      checkpointUnread = loaded.unread;
    } else {
      checkpoints = loadParsedCheckpoints(dir);
    }
  }
  const report = audit({
    receipts: decisions,
    checkpoints,
    settlements: effects.map((e) => e.row),
    profile: DECISION_PROFILE,
    ...(issuerTrust ? { issuerTrust } : {}),
    ...(presentedExtract ? { extract: presentedExtract } : {}),
    // On DECISION_PROFILE RailTrustPin pins the effect-extract signer.
    ...(thirdPartyVerified && presentedExtract === effect?.receipt
      ? { trust: { publicKeyPem: thirdPartyTrust!.publicKeyPem } } : {}),
  });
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
  const applicable = dropResultRecordMissingEffect(
    dropBoundHaltedClassMismatch(
      dropWindow ? report.findings.filter((f) => f.code !== WINDOW_COVERAGE) : report.findings,
      decisions,
      effects,
      ref,
      presentedExtract,
    ),
    record,
    resultOf,
    effect,
  );
  const applicableWarnings = dropResultRecordMissingEffect(
    dropBoundHaltedClassMismatch(
      dropWindow ? report.warnings.filter((f) => f.code !== WINDOW_COVERAGE) : report.warnings,
      decisions,
      effects,
      ref,
      presentedExtract,
    ),
    record,
    resultOf,
    effect,
  );
  const refFindings = applicable.filter((f) => f.id === ref);
  const issuerFinding =
    applicable.find((f) => f.code === "issuer-key-mismatch" || f.id === "issuer") ??
    applicableWarnings.find((f) => f.code === "issuer-key-mismatch") ??
    null;
  const hit =
    refFindings[0] ??
    (pinned ? issuerFinding : null) ??
    applicableWarnings.find((f) => f.id === ref) ??
    null;
  const prefix = decisions.slice(0, decisions.indexOf(record) + 1);
  const brk = findDecisionRecordChainBreak(prefix);
  const breakAt = brk ? (prefix[brk.index]?.claims.ref ?? null) : null;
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
  for (const w of applicableWarnings) {
    const name = conditionName(w, extractPresented);
    if (name && !conditions.includes(name)) conditions.push(name);
  }
  const issuerMismatch = applicable.concat(applicableWarnings).some(
    (f) => f.code === "issuer-key-mismatch" || (pinned && f.code === "unauthenticated-issuer"),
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
  const inputsMismatch = Boolean(
    inputsDoc &&
      typeof record.claims.inputsHash === "string" &&
      sha256Canonical(inputsDoc) !== record.claims.inputsHash,
  );
  const inputsMissing =
    typeof record.claims.inputsHash === "string" && inputsDoc === null;
  let resultMismatch = false;
  if (typeof inputsDoc?.resultOf === "string") {
    const resultHashByRef = new Map<string, string>();
    const effectClassByRef = new Map<string, string>();
    for (const e of effects) {
      if (e.row.effectClass === "duplicate-effect") continue;
      if (typeof e.resultHash === "string") resultHashByRef.set(e.row.ref, e.resultHash);
      if (typeof e.row.effectClass === "string") effectClassByRef.set(e.row.ref, e.row.effectClass);
    }
    let namedCount = 0;
    for (const rec of decisions) {
      if (typeof rec.claims.ref !== "string" || typeof rec.claims.inputsHash !== "string") continue;
      const other =
        rec.claims.ref === record.claims.ref
          ? inputsDoc
          : await inputsMatchingHash(inputsLog, rec.claims.ref, rec.claims.inputsHash);
      if (other?.resultOf === inputsDoc.resultOf) namedCount += 1;
    }
    resultMismatch = resultRecordIsMismatch(
      record,
      { resultOf: inputsDoc.resultOf, resultClasses: inputsDoc.resultClasses },
      resultHashByRef,
      effectClassByRef,
      namedCount,
      // Every record is classic until a ledger holds a transition record.
      CLASSIC_PROFILE,
    );
  }
  if (inputsMissing) conditions.push("inputs document missing");
  const haltedUnbound =
    effect !== null &&
    auditedRows(effect, ref, presentedExtract).some(
      (row) => typeof row?.effectClass === "string" && row.effectClass.endsWith(":halted") && !isBoundHaltedRow(row, record),
    );
  const balanced =
    refFindings.length === 0 &&
    !chainBreak &&
    !issuerMismatch &&
    !inputsMismatch &&
    !inputsMissing &&
    !resultMismatch &&
    !haltedUnbound;
  const code = chainBreak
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
  const detail = chainBreak
    ? `receipt-chain-break at ${breakAt ?? "unknown"} (${brk?.reason ?? "broken"})`
    : inputsMismatch
      ? "inputs document hash does not match claims.inputsHash"
      : inputsMissing
        ? "claims.inputsHash is on the record; the inputs document is not on disk"
        : resultMismatch
          ? "result record does not bind to the named call the way verifyLedger requires"
          : haltedUnbound && !hit
            ? "halted effect is not bound to the same allow"
            : (hit?.detail ?? null);
  const findingCount = chainBreak
    ? Math.max(refFindings.length, 1)
    : refFindings.length +
      (issuerMismatch && pinned ? 1 : 0) +
      (inputsMismatch ? 1 : 0) +
      (inputsMissing ? 1 : 0) +
      (resultMismatch ? 1 : 0) +
      (haltedUnbound && refFindings.length === 0 ? 1 : 0);
  const guarantee = guaranteeWithConditions(report.guarantee, conditions);
  const summary = balanced
    ? balancedSummary(guarantee, conditions, report.summary)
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
      issuerMatches: pinned ? !issuerMismatch && !warnings.some((w) => w.id === "issuer") : null,
      source: pinSource,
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
    },
  };
}
