import { randomBytes } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  constants,
  existsSync,
  fchownSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";

/** I/O seam so drain-busy tests can inject rename failures. */
export const approvalFs = {
  renameSync,
  writeFileAtomic,
};

export const drainMetrics = { renameBusy: 0 };
import { join } from "node:path";
import { signDecisionRecord } from "@cedulon/core";
import { writeFileAtomic } from "./atomic-write.ts";
import { appendDurable, currentBootId, LedgerRepeatedMemberError, lockHolderAlive, lookupDecisionByRef, lookupResolvedBy, noteResolution } from "./ledger.ts";
import { effectDescriptor, sha256Canonical } from "./hash.ts";
import { terminalText } from "./policy.ts";
import { isProxyHalted } from "./process-halt.ts";
import { inputsLogFor, inputsMatchingHash } from "./inputs.ts";
import { ledgerLineVerdict, readLedgerLines, repeatedMemberLine } from "./ledger-lines.ts";
import { modelForDecision } from "./model-record.ts";
import { SerialQueue } from "./serial-queue.ts";
import { admitLedgerWrites, ledgerWritesAdmitted } from "./write-admit.ts";
import type { ApprovalChannel, ApprovalSignature, DecisionInputs, DecisionModel, InputsLog, Ledger, ModelIdentity, ModelPinEvidence, Policy, RecordSigner } from "./types.ts";

export type ApprovalRow = {
  ref: string;
  requestHash: string;
  subject: string;
  args: Record<string, unknown>;
  /** Masked arguments to forward after approval. Absent on older snapshots. */
  forwardedArgs?: Record<string, unknown>;
  dataClasses?: { masked: Record<string, number>; forwardedHash: string };
  ruleId: string | null;
  ruleText: string | null;
  inputsSummary: { count: number; ids: string[] };
  amount?: unknown;
  payee?: unknown;
  currency?: unknown;
  createdAtMs?: number;
  /** Set when the row becomes approved. Missing on older files: those count toward today. */
  approvedAtMs?: number;
  expiresAtMs: number;
  status: "pending" | "approved" | "expired";
  brain: string;
  allowRef?: string;
};

/** Arguments the operator is shown and that a retry will send. */
export function approvalDispatchArgs(row: Pick<ApprovalRow, "args" | "forwardedArgs">): Record<string, unknown> {
  return row.forwardedArgs ?? row.args;
}

export function approvalDispatchHash(row: Pick<ApprovalRow, "subject" | "args" | "forwardedArgs">): string {
  return sha256Canonical({ name: row.subject, arguments: approvalDispatchArgs(row) });
}

/**
 * What the signed defer committed to: the hash of what will be sent, and the
 * inputs row its inputsHash names (null on a record that has no inputsHash).
 * Null when no inputs row hashes to the record — fail closed. The defer comes
 * from the ref index; only an index line written before 0.8.0, which does not
 * carry inputsHash, sends this to the decision log.
 */
export async function signedApprovalDispatch(
  ledger: Ledger,
  inputsLog: InputsLog,
  ref: string,
  defer: { requestHash: string; inputsHash?: string },
): Promise<{ hash: string; inputs: DecisionInputs | null } | null> {
  let inputsHash = defer.inputsHash;
  if (inputsHash === undefined) {
    const rec = (await ledger.decisions()).find((d) => d.claims.ref === ref);
    if (!rec) return null;
    if (typeof rec.claims.inputsHash !== "string") return { hash: defer.requestHash, inputs: null };
    inputsHash = rec.claims.inputsHash;
  }
  const inputs = await inputsMatchingHash(inputsLog, ref, inputsHash);
  if (!inputs) return null;
  return { hash: inputs.dataClasses?.forwardedHash ?? defer.requestHash, inputs };
}

/**
 * True when the approvals row is the call the signed defer names.
 * `signedForwardedHash` is null when the defer's inputs row is not on disk,
 * or no longer hashes to the record: nothing is bound then.
 */
export function approvalArgsBound(
  row: Pick<ApprovalRow, "subject" | "args" | "forwardedArgs" | "requestHash" | "dataClasses">,
  signedRequestHash: string,
  signedForwardedHash?: string | null,
): boolean {
  if (row.requestHash !== signedRequestHash) return false;
  if (signedForwardedHash === null) return false;
  const dispatchHash = approvalDispatchHash(row);
  if (signedForwardedHash !== undefined) {
    return dispatchHash === signedForwardedHash && row.dataClasses?.forwardedHash === signedForwardedHash;
  }
  if (row.dataClasses !== undefined) return false;
  return dispatchHash === signedRequestHash;
}

export type ApprovalsLog = {
  append(row: ApprovalRow): Promise<void>;
  get(ref: string): Promise<ApprovalRow | null>;
  listPending(): Promise<ApprovalRow[]>;
  listAll(): Promise<ApprovalRow[]>;
  updateStatus(
    ref: string,
    status: "approved" | "expired",
    extra?: { allowRef?: string; approvedAtMs?: number },
  ): Promise<void>;
};

/** A recorded allow. Empty is not an allow. */
export function approvalHasAllow<T extends { allowRef?: string }>(
  row: T | null | undefined,
): row is T & { allowRef: string } {
  return typeof row?.allowRef === "string" && row.allowRef !== "";
}

function approvalAllowRef(row: { allowRef?: string } | null | undefined): string | undefined {
  return approvalHasAllow(row) ? row!.allowRef : undefined;
}

/** Only a pending row with no allow can expire. An approval already given keeps counting. */
function expireAllowed(cur: ApprovalRow, status: "approved" | "expired"): boolean {
  if (status !== "expired") return true;
  if (cur.status !== "pending") return false;
  return !approvalHasAllow(cur);
}

function withStatus(
  cur: ApprovalRow,
  status: "approved" | "expired",
  extra?: { allowRef?: string; approvedAtMs?: number },
): ApprovalRow {
  return {
    ...cur,
    status,
    ...(extra?.allowRef !== undefined ? { allowRef: extra.allowRef } : {}),
    ...(typeof extra?.approvedAtMs === "number" ? { approvedAtMs: extra.approvedAtMs } : {}),
  };
}

function lastByRef(rows: ApprovalRow[]): Map<string, ApprovalRow> {
  const map = new Map<string, ApprovalRow>();
  for (const row of rows) map.set(row.ref, row);
  return map;
}

function parseLines(text: string): ApprovalRow[] {
  const repeated = repeatedMemberLine(text);
  if (repeated !== null) {
    throw new LedgerRepeatedMemberError(`approvals-line-repeated-member:approvals.jsonl:${repeated}`);
  }
  const rows: ApprovalRow[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    rows.push(JSON.parse(line) as ApprovalRow);
  }
  return rows;
}

export class MemoryApprovalsLog implements ApprovalsLog {
  private readonly rows: ApprovalRow[] = [];
  private readonly byRef = new Map<string, ApprovalRow>();

  async append(row: ApprovalRow): Promise<void> {
    this.rows.push(row);
    this.byRef.set(row.ref, row);
  }

  async get(ref: string): Promise<ApprovalRow | null> {
    return this.byRef.get(ref) ?? null;
  }

  async listPending(): Promise<ApprovalRow[]> {
    return [...this.byRef.values()].filter((r) => r.status === "pending");
  }

  async listAll(): Promise<ApprovalRow[]> {
    return [...this.byRef.values()];
  }

  async updateStatus(
    ref: string,
    status: "approved" | "expired",
    extra?: { allowRef?: string; approvedAtMs?: number },
  ): Promise<void> {
    const cur = this.byRef.get(ref);
    if (!cur || !expireAllowed(cur, status)) return;
    await this.append(withStatus(cur, status, extra));
  }
}

export class FileApprovalsLog implements ApprovalsLog {
  private readonly path: string;
  private readonly ledger: object | undefined;
  private readonly guardOwned: (() => void) | undefined;
  private readonly byRef = new Map<string, ApprovalRow>();

  constructor(dir: string, ledger?: object) {
    this.path = join(dir, "approvals.jsonl");
    this.ledger = ledger;
    const host = ledger as { guardOwnedWrite?: () => void } | undefined;
    this.guardOwned =
      host !== undefined && typeof host.guardOwnedWrite === "function" ? () => host.guardOwnedWrite!() : undefined;
    for (const row of this.read()) this.byRef.set(row.ref, row);
  }

  async append(row: ApprovalRow): Promise<void> {
    const ledger = this.ledger;
    if (ledger === undefined) {
      await this.appendNow(row);
      return;
    }
    if (ledgerWritesAdmitted(ledger)) {
      await this.appendNow(row);
      return;
    }
    if (writersSealed(ledger)) throw new Error("ledger-closed");
    return approvalLockFor(ledger).enqueue(() => this.appendNow(row));
  }

  private async appendNow(row: ApprovalRow): Promise<void> {
    // Same ownership check as an inputs append and an index line: a lock that
    // changed hands must not leave a row in this file.
    this.guardOwned?.();
    await appendDurable(this.path, `${JSON.stringify(row)}\n`);
    this.byRef.set(row.ref, row);
  }

  async get(ref: string): Promise<ApprovalRow | null> {
    return this.byRef.get(ref) ?? null;
  }

  async listPending(): Promise<ApprovalRow[]> {
    return [...this.byRef.values()].filter((r) => r.status === "pending");
  }

  async listAll(): Promise<ApprovalRow[]> {
    return [...this.byRef.values()];
  }

  async updateStatus(
    ref: string,
    status: "approved" | "expired",
    extra?: { allowRef?: string; approvedAtMs?: number },
  ): Promise<void> {
    const cur = this.byRef.get(ref);
    if (!cur || !expireAllowed(cur, status)) return;
    await this.append(withStatus(cur, status, extra));
  }

  private read(): ApprovalRow[] {
    try {
      return parseLines(readFileSync(this.path, "utf8"));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }
}

const STASH = Symbol.for("verax.approvalsLog");

export function approvalsLogFor(ledger: object): ApprovalsLog {
  const bag = ledger as { dir?: unknown; [STASH]?: ApprovalsLog };
  if (bag[STASH]) return bag[STASH];
  const log = typeof bag.dir === "string" ? new FileApprovalsLog(bag.dir, ledger) : new MemoryApprovalsLog();
  bag[STASH] = log;
  return log;
}

export function loadApprovalsFromDir(dir: string): ApprovalRow[] {
  const path = join(dir, "approvals.jsonl");
  try {
    return [...lastByRef(parseLines(readFileSync(path, "utf8"))).values()];
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
}

/**
 * `loadApprovalsFromDir` for a report: a line with a repeated member name is
 * left out and counted, so it can only take an approval away, never add one.
 * The approval write path keeps `loadApprovalsFromDir` and `FileApprovalsLog`.
 */
export function loadApprovalLinesFromDir(dir: string): { rows: ApprovalRow[]; unread: number } {
  const read = readLedgerLines(join(dir, "approvals.jsonl"));
  const rows = read.lines.map((line) => JSON.parse(line) as ApprovalRow);
  return { rows: [...lastByRef(rows).values()], unread: read.unread };
}

export type ApproveResult = { ok: true; allowRef: string } | { ok: false; reason: string; allowRef?: string };

const APPROVAL_LOCK = Symbol.for("verax.approvalLock");
const WRITERS_SEALED = Symbol.for("verax.writersSealed");

function writersSealed(ledger: object): boolean {
  return (ledger as { [WRITERS_SEALED]?: boolean })[WRITERS_SEALED] === true;
}

function approvalLockFor(ledger: object): SerialQueue {
  const bag = ledger as { [APPROVAL_LOCK]?: SerialQueue };
  if (!bag[APPROVAL_LOCK]) bag[APPROVAL_LOCK] = new SerialQueue();
  return bag[APPROVAL_LOCK];
}

function spendWasApproved(row: { status: string; approvedAtMs?: number; allowRef?: string }): boolean {
  return row.status === "approved" || typeof row.approvedAtMs === "number" || approvalHasAllow(row);
}

export function spentTodayMinorOf(
  rows: Array<{
    subject: string;
    status: string;
    createdAtMs?: number;
    approvedAtMs?: number;
    allowRef?: string;
    expiresAtMs: number;
    args: Record<string, unknown>;
  }>,
  nowMs: number,
  currency: string,
  approvalTtlMs: number,
  dayOffsetMinutes = 0,
): number {
  const shift = dayOffsetMinutes * 60_000;
  const d = new Date(nowMs + shift);
  const start = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) - shift;
  const end = start + 86_400_000;
  let sum = 0;
  for (const row of rows) {
    if (row.subject !== "spend") continue;
    if (spendWasApproved(row)) {
      // Bucket by approval time. A row written before this field existed has
      // no approvedAtMs and counts toward the day being checked. A later
      // status does not take an approved spend back out of that day.
      if (typeof row.approvedAtMs === "number" && (row.approvedAtMs < start || row.approvedAtMs >= end)) {
        continue;
      }
    } else if (row.status === "pending") {
      const created = row.createdAtMs ?? row.expiresAtMs - approvalTtlMs;
      if (created < start || created >= end) continue;
    } else {
      continue;
    }
    const args = approvalDispatchArgs(row);
    if (args.currency !== currency) continue;
    const amt = args.amountMinor;
    if (typeof amt === "number") sum += amt;
  }
  return sum;
}

export function createApprovalBudgetGuard(opts: {
  policy: Policy;
  approvals: ApprovalsLog;
  now: () => number;
  ledger: Ledger;
}): (
  snap: ApprovalRow,
  approvedAtMs?: number,
) => Promise<{ ok: true } | { ok: false; reason: "budget-exceeded" | "rule-missing" }> {
  return async (snap, approvedAtMs) => {
    if (snap.subject !== "spend") return { ok: true };
    const rule = opts.policy.rule(snap.ruleId);
    // A missing rule is not an uncapped rule. A rule that exists and names no
    // dailyMaxMinor is the policy's choice to leave that spend uncapped.
    if (rule === null) return { ok: false, reason: "rule-missing" };
    const dailyMax = rule.spend?.dailyMaxMinor;
    if (dailyMax === undefined) return { ok: true };
    // The amount that will be sent: approvePending checked its hash against the
    // signed defer. `args` alone is not bound when forwardedArgs is present.
    const sent = approvalDispatchArgs(snap);
    const currency = typeof sent.currency === "string" ? sent.currency : "";
    const amount = typeof sent.amountMinor === "number" ? sent.amountMinor : 0;
    // Sibling pending rows are not authorized yet. Counting them here would
    // deadlock two 100-unit pendings against a later 150 cap. A pending row
    // whose ref the ledger already resolved as allow was authorized; the
    // approvals file may still say pending if the process stopped before
    // updateStatus. That row counts. Other pendings do not.
    const listed = await opts.approvals.listAll();
    const others = [];
    for (const row of listed) {
      if (row.ref === snap.ref) continue;
      if (spendWasApproved(row)) {
        others.push(row);
        continue;
      }
      if (row.status !== "pending" || row.subject !== "spend") continue;
      const hit = lookupResolvedBy(opts.ledger, row.ref);
      if (hit?.kind !== "allow") continue;
      const allow = await lookupDecisionByRef(opts.ledger, hit.ref);
      others.push({
        ...row,
        status: "approved",
        ...(typeof allow?.timestampMs === "number" ? { approvedAtMs: allow.timestampMs } : {}),
      });
    }
    const offset = opts.policy.rule(snap.ruleId)?.spend?.dayOffsetMinutes ?? opts.policy.dayOffsetMinutes ?? 0;
    const at = typeof approvedAtMs === "number" ? approvedAtMs : opts.now();
    const spent = spentTodayMinorOf(others, at, currency, opts.policy.approvalTtlMs, offset);
    if (spent + amount > dailyMax) return { ok: false, reason: "budget-exceeded" };
    return { ok: true };
  };
}

function alreadyResolved(allowRef?: string): ApproveResult {
  return { ok: false, reason: "already-resolved", ...(allowRef ? { allowRef } : {}) };
}

async function hasResolves(inputsLog: InputsLog, ledger: Ledger, deferRef: string): Promise<boolean> {
  const indexed = ledger as Ledger & { lookupResolvedBy?: (ref: string) => unknown };
  if (typeof indexed.lookupResolvedBy === "function") {
    return indexed.lookupResolvedBy(deferRef) != null;
  }
  for (const d of await ledger.decisions()) {
    if (!d.claims.ref || d.claims.ref === deferRef) continue;
    const inp = await inputsLog.get(d.claims.ref);
    if (inp?.approver?.resolves === deferRef) return true;
  }
  return false;
}

export async function approvePending(opts: {
  ledger: Ledger;
  recordSigner: RecordSigner;
  now: () => number;
  nonce: () => string;
  ref: string;
  approverId: string;
  /** Signed into the inputs document, so it has to be the door the approval came through. */
  via: ApprovalChannel;
  policyHash: string;
  approvals: ApprovalsLog;
  inputsLog?: InputsLog;
  /** Set only for an HTTP approval whose passkey assertion already verified. */
  signature?: ApprovalSignature;
  budgetGuard?: (
    snap: ApprovalRow,
    approvedAtMs?: number,
  ) =>
    | { ok: true }
    | { ok: false; reason: "budget-exceeded" | "rule-missing" }
    | Promise<{ ok: true } | { ok: false; reason: "budget-exceeded" | "rule-missing" }>;
  /** When the roster declares a model, a mismatch refuses this approval. */
  modelIdentity?: (brain: string, evidence?: ModelPinEvidence) => Promise<ModelIdentity | null>;
}): Promise<ApproveResult> {
  if (writersSealed(opts.ledger)) throw new Error("ledger-closed");
  return approvalLockFor(opts.ledger).enqueue(() => admitLedgerWrites(opts.ledger, () => approvePendingUnlocked(opts)));
}

function approverInputs(opts: {
  approverId: string;
  via: ApprovalChannel;
  ref: string;
  signature?: ApprovalSignature;
}): NonNullable<DecisionInputs["approver"]> {
  return {
    id: opts.approverId,
    via: opts.via,
    resolves: opts.ref,
    ...(opts.signature ? { signature: opts.signature } : {}),
  };
}

function ledgerStateDir(ledger: object): string | null {
  const dir = (ledger as { dir?: unknown }).dir;
  return typeof dir === "string" && dir !== "" ? dir : null;
}

function approvalsHalted(ledger: object): boolean {
  const dir = ledgerStateDir(ledger);
  if (!dir) return false;
  return isProxyHalted(dir);
}

async function approvePendingUnlocked(opts: {
  ledger: Ledger;
  recordSigner: RecordSigner;
  now: () => number;
  nonce: () => string;
  ref: string;
  approverId: string;
  via: ApprovalChannel;
  policyHash: string;
  approvals: ApprovalsLog;
  inputsLog?: InputsLog;
  signature?: ApprovalSignature;
  budgetGuard?: (
    snap: ApprovalRow,
    approvedAtMs?: number,
  ) =>
    | { ok: true }
    | { ok: false; reason: "budget-exceeded" | "rule-missing" }
    | Promise<{ ok: true } | { ok: false; reason: "budget-exceeded" | "rule-missing" }>;
  modelIdentity?: (brain: string, evidence?: ModelPinEvidence) => Promise<ModelIdentity | null>;
}): Promise<ApproveResult> {
  if (approvalsHalted(opts.ledger)) return { ok: false, reason: "halted" };
  const inputsLog = opts.inputsLog ?? inputsLogFor(opts.ledger);
  const defer = await lookupDecisionByRef(opts.ledger, opts.ref);
  if (!defer || defer.decision !== "defer") return { ok: false, reason: "unknown-ref" };
  const snap = await opts.approvals.get(opts.ref);
  if (snap && snap.status !== "pending") {
    const hit = lookupResolvedBy(opts.ledger, opts.ref);
    return alreadyResolved(approvalAllowRef(snap) ?? (hit?.kind === "allow" ? hit.ref : undefined));
  }
  const resolved = lookupResolvedBy(opts.ledger, opts.ref);
  if (resolved || (await hasResolves(inputsLog, opts.ledger, opts.ref))) {
    const hit = resolved ?? lookupResolvedBy(opts.ledger, opts.ref);
    if (snap?.status === "pending" && hit) {
      if (hit.kind === "allow") {
        const stamped = (await lookupDecisionByRef(opts.ledger, hit.ref))?.timestampMs ?? opts.now();
        await opts.approvals.updateStatus(opts.ref, "approved", { allowRef: hit.ref, approvedAtMs: stamped });
      } else {
        await opts.approvals.updateStatus(opts.ref, "expired");
      }
    }
    return alreadyResolved(hit?.kind === "allow" ? hit.ref : approvalAllowRef(snap));
  }
  if (!snap) return { ok: false, reason: "snapshot-missing" };
  const stateDir = (opts.ledger as { dir?: unknown }).dir;
  if (typeof stateDir === "string") {
    const binding = await import("./reconcile.ts");
    binding.assertApprovalBindingLines(stateDir);
    if (!binding.approvalRowBoundOnDisk(stateDir, snap)) {
      return { ok: false, reason: "hash-mismatch" };
    }
  }
  const dispatchHash = approvalDispatchHash(snap);
  const signed = await signedApprovalDispatch(opts.ledger, inputsLog, opts.ref, defer);
  if (signed === null || dispatchHash !== signed.hash || snap.requestHash !== defer.requestHash) {
    return { ok: false, reason: "hash-mismatch" };
  }
  // One instant for the TTL, the budget day, the allow, and the spend effect.
  // The guard and the model check are async, so the deadline is read again
  // after they return: a clock that crosses it while they run does not sign.
  // Copied out so the nested refusal can see the values the checks just proved.
  const heldSnap = snap;
  const heldDefer = defer;
  const heldSigned = signed;
  async function expireHeld(atMs: number): Promise<void> {
    const expireRef = opts.nonce();
    // The gate is not asked. The model is the signed defer's, never the
    // ref's last inputs line, and it is not signed as measured.
    const prior = heldSigned.inputs;
    const carried: DecisionModel | undefined = prior?.model
      ? { id: prior.model.id, digest: null, source: "declared" }
      : undefined;
    const inputs: DecisionInputs = {
      principal: prior?.principal ?? { brain: heldSnap.brain, scopes: [] },
      inputs: prior?.inputs ?? [],
      approver: approverInputs(opts),
      ...(carried ? { model: carried } : {}),
    };
    const inputsHash = sha256Canonical(inputs);
    await inputsLog.append(expireRef, inputs);
    await opts.ledger.appendDecisionChained((prevRecordHash) =>
      signDecisionRecord(
        {
          decider: "verax-operator",
          subject: heldDefer.subject,
          requestHash: heldDefer.requestHash,
          policyHash: opts.policyHash,
          inputsHash,
          decision: "deny",
          reasonCode: "expired",
          ref: expireRef,
          effectHash: null,
          // A refusal names what it refused, in the same word the effect row
          // would have carried had the operator approved in time.
          effectClass: heldDefer.subject,
          timestampMs: atMs,
          nonce: expireRef,
          prevRecordHash,
        },
        opts.recordSigner.privateKeyPem,
        opts.recordSigner.publicKeyPem,
      ),
      inputs,
    );
    noteResolution(opts.ledger, opts.ref, { ref: expireRef, kind: "expired" });
    await opts.approvals.updateStatus(opts.ref, "expired");
  }
  const approvedAtMs = opts.now();
  if (approvedAtMs > snap.expiresAtMs) {
    await expireHeld(approvedAtMs);
    return { ok: false, reason: "expired" };
  }
  if (opts.budgetGuard) {
    const guarded = await opts.budgetGuard(snap, approvedAtMs);
    if (!guarded.ok) return guarded;
  }
  // The class counts the allow signs come from the signed defer, not from the
  // approvals row, which nothing signs.
  const prior = signed.inputs ?? (await inputsLog.get(opts.ref));
  const brain = prior?.principal.brain ?? snap.brain;
  // The signed row, not a later inputs line, is the pin evidence an older
  // build did not persist. A measured digest keeps the request pending while
  // the roster cannot be read.
  const signedModel = signed.inputs?.model;
  const evidence: ModelPinEvidence | undefined =
    signedModel?.source === "measured" ? { source: "measured", digest: signedModel.digest } : undefined;
  const view = opts.modelIdentity ? await opts.modelIdentity(brain, evidence) : null;
  const refusal = view?.refusal;
  if (refusal) {
    // The roster can be repaired and the same request considered again.
    if (refusal.startsWith("model-roster-invalid:")) return { ok: false, reason: refusal };
    const denyRef = opts.nonce();
    const refusedModel = modelForDecision(view);
    const refused: DecisionInputs = {
      principal: prior?.principal ?? { brain: snap.brain, scopes: [] },
      inputs: prior?.inputs ?? [],
      approver: approverInputs(opts),
      ...(refusedModel ? { model: refusedModel } : {}),
    };
    const refusedHash = sha256Canonical(refused);
    await inputsLog.append(denyRef, refused);
    await opts.ledger.appendDecisionChained((prevRecordHash) =>
      signDecisionRecord(
        {
          decider: "verax-operator",
          subject: defer.subject,
          requestHash: defer.requestHash,
          policyHash: opts.policyHash,
          inputsHash: refusedHash,
          decision: "deny",
          reasonCode: refusal,
          ref: denyRef,
          effectHash: null,
          effectClass: defer.subject,
          timestampMs: opts.now(),
          nonce: denyRef,
          prevRecordHash,
        },
        opts.recordSigner.privateKeyPem,
        opts.recordSigner.publicKeyPem,
      ),
      refused,
    );
    return { ok: false, reason: refusal };
  }
  const afterAsyncMs = opts.now();
  if (afterAsyncMs > snap.expiresAtMs) {
    await expireHeld(afterAsyncMs);
    return { ok: false, reason: "expired" };
  }
  const carried: DecisionModel | undefined = view
    ? modelForDecision(view)
    : prior?.model
      ? { id: prior.model.id, digest: null, source: "declared" }
      : undefined;
  const allowRef = opts.nonce();
  const inputs: DecisionInputs = {
    principal: prior?.principal ?? { brain: snap.brain, scopes: [] },
    inputs: prior?.inputs ?? [],
    approver: approverInputs(opts),
    ...(signed.inputs?.dataClasses !== undefined ? { dataClasses: signed.inputs.dataClasses } : {}),
    ...(carried ? { model: carried } : {}),
    ...(prior?.session !== undefined ? { session: prior.session } : {}),
    ...(prior?.toolLabels !== undefined ? { toolLabels: prior.toolLabels } : {}),
  };
  const inputsHash = sha256Canonical(inputs);
  const dispatchArgs = approvalDispatchArgs(snap);
  const effectHash = sha256Canonical(effectDescriptor(snap.subject, dispatchArgs));
  await inputsLog.append(allowRef, inputs);
  await opts.ledger.appendDecisionChained((prevRecordHash) =>
    signDecisionRecord(
      {
        decider: "verax-operator",
        subject: defer.subject,
        requestHash: defer.requestHash,
        policyHash: opts.policyHash,
        inputsHash,
        decision: "allow",
        reasonCode: "approved-by-operator",
        ref: allowRef,
        effectHash,
        // Same word the effect row below carries, so the audit can hold the
        // two to each other.
        effectClass: defer.subject,
        timestampMs: approvedAtMs,
        nonce: allowRef,
        prevRecordHash,
      },
      opts.recordSigner.privateKeyPem,
      opts.recordSigner.publicKeyPem,
    ),
    inputs,
  );
  noteResolution(opts.ledger, opts.ref, { ref: allowRef, kind: "allow" });
  // The allow is on the ledger. Mark the snapshot approved before the effect
  // row, so a stop during appendEffect still counts this spend.
  await opts.approvals.updateStatus(opts.ref, "approved", { allowRef, approvedAtMs });
  if (snap.subject === "spend") {
    const resultHash = sha256Canonical({
      authorized: true,
      ref: allowRef,
      amountMinor: dispatchArgs.amountMinor,
      currency: dispatchArgs.currency,
      payee: dispatchArgs.payee,
      reference: dispatchArgs.reference,
    });
    await opts.ledger.appendEffect(
      {
        ref: allowRef,
        effectHash,
        effectClass: "spend",
        timestampMs: approvedAtMs,
        actor: opts.approverId,
      },
      "self",
      resultHash,
    );
  }
  return { ok: true, allowRef };
}

export type ApprovalCommand = {
  ref: string;
  approverId: string;
  atMs: number;
  /** Absent on a command written before this field existed; drain applies that as `cli-script`. */
  via?: "cli" | "cli-script";
};

export function enqueueApprovalCommand(dir: string, cmd: ApprovalCommand): void {
  const file = join(dir, "approval-commands.jsonl");
  const payload = Buffer.from(`${JSON.stringify(cmd)}\n`, "utf8");
  const dirStat = lstatSync(dir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`refusing: ${dir} is a link`);
  }
  let existing: ReturnType<typeof lstatSync> | undefined;
  try {
    existing = lstatSync(file);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (existing?.isSymbolicLink()) {
    throw new Error(`refusing: ${file} is a link`);
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const chownToDir = process.platform !== "win32" && uid !== undefined && uid !== dirStat.uid;
  if (process.platform === "win32") {
    appendFileSync(file, payload, { mode: 0o600 });
    return;
  }
  const nofollow = constants.O_NOFOLLOW ?? 0;
  const flags =
    (existing
      ? constants.O_WRONLY | constants.O_APPEND
      : constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL) | nofollow;
  const fd = openSync(file, flags, 0o600);
  try {
    // A hard link would carry the chown to another file; only a single-link regular file is written.
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1) throw new Error(`refusing: ${file} is not a single-link file`);
    if (chownToDir) fchownSync(fd, dirStat.uid, dirStat.gid);
    writeSync(fd, payload);
  } finally {
    closeSync(fd);
  }
}

function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function drainOwnerPath(file: string): string {
  return `${file}.owner`;
}

function writeDrainOwner(file: string): void {
  const bootId = currentBootId();
  const owner = {
    pid: process.pid,
    startedAt: Date.now(),
    ...(bootId !== null ? { bootId } : {}),
  };
  writeFileSync(drainOwnerPath(file), `${JSON.stringify(owner)}\n`, { encoding: "utf8", mode: 0o600 });
}

function dropDrainOwner(file: string): void {
  try {
    unlinkSync(drainOwnerPath(file));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
}

/**
 * A drain file is gone when the ledger lock would call its holder stale.
 * The sidecar records pid, start time and boot id, so a reused pid is not
 * treated as the crashed drain. A name that only carries a pid, from a
 * drain that wrote no sidecar, is gone only when that pid is not alive.
 */
function drainOwnerGone(dir: string, name: string): boolean {
  const side = join(dir, `${name}.owner`);
  if (existsSync(side)) {
    try {
      const raw = JSON.parse(readFileSync(side, "utf8")) as {
        pid?: unknown;
        startedAt?: unknown;
        bootId?: unknown;
      };
      if (typeof raw.pid === "number") {
        return !lockHolderAlive({
          pid: raw.pid,
          startedAt: typeof raw.startedAt === "number" ? raw.startedAt : Number.NaN,
          ...(typeof raw.bootId === "string" ? { bootId: raw.bootId } : {}),
        });
      }
    } catch {
      // Fall through to the pid in the name.
    }
  }
  const pidText = /^approval-commands\.drain-(\d+)-/.exec(name)?.[1];
  if (pidText === undefined) return true;
  const pid = Number(pidText);
  if (pid === process.pid) return false;
  return !pidAlive(pid);
}

export async function drainApprovalCommands(
  dir: string,
  apply: (cmd: ApprovalCommand) => Promise<void>,
): Promise<void> {
  const live = join(dir, "approval-commands.jsonl");
  if (existsSync(live)) {
    const processing = join(dir, `approval-commands.processing-${Date.now()}-${process.pid}`);
    try {
      approvalFs.renameSync(live, processing);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "EPERM" || code === "EBUSY") {
        drainMetrics.renameBusy += 1;
        process.stderr.write(`verax-drain: rename-busy ${code} count=${drainMetrics.renameBusy}\n`);
        return;
      }
      if (code !== "ENOENT") throw err;
    }
  }
  let names: string[];
  try {
    names = readdirSync(dir)
      .filter(
        (n) =>
          !n.endsWith(".owner") &&
          (n.startsWith("approval-commands.processing-") ||
            (n.startsWith("approval-commands.drain-") && drainOwnerGone(dir, n))),
      )
      .sort();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  const donePath = join(dir, "approval-commands.applied.jsonl");
  const poisonPath = join(dir, "approval-commands.poison.jsonl");
  for (const name of names) {
    const listed = join(dir, name);
    // A claimed name does not start with approval-commands.processing-, so a
    // second drain's listing does not pick the file this drain is handling.
    const claimed = join(dir, `approval-commands.drain-${process.pid}-${randomBytes(8).toString("hex")}`);
    try {
      approvalFs.renameSync(listed, claimed);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") continue;
      throw err;
    }
    writeDrainOwner(claimed);
    if (name.startsWith("approval-commands.drain-")) dropDrainOwner(listed);
    const file = claimed;
    const putBack = (): void => {
      try {
        approvalFs.renameSync(file, listed);
        if (listed.includes("approval-commands.drain-")) {
          try {
            approvalFs.renameSync(drainOwnerPath(file), drainOwnerPath(listed));
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
          }
        } else {
          dropDrainOwner(file);
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        process.stderr.write(`verax-drain: put-back failed ${terminalText(file)}: ${terminalText(message)}\n`);
      }
    };
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (err) {
      const kept = join(dir, `approval-commands.unreadable-${Date.now()}`);
      try {
        renameSync(file, kept);
        dropDrainOwner(file);
      } catch {
        putBack();
      }
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`verax-drain: unreadable ${terminalText(file)}: ${terminalText(message)}\n`);
      continue;
    }
    let finished = false;
    try {
      const lines = text.split("\n");
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i]!;
        if (line === "") continue;
        try {
          if (ledgerLineVerdict(line) === "leave-out") {
            throw new LedgerRepeatedMemberError(
              `approval-commands-line-repeated-member:approval-commands.jsonl:${i + 1}`,
            );
          }
          const cmd = JSON.parse(line) as ApprovalCommand;
          await apply(cmd);
          appendFileSync(donePath, `${line}\n`, { encoding: "utf8", mode: 0o600 });
        } catch (err) {
          const error = err instanceof Error ? err.message : String(err);
          try {
            appendFileSync(
              poisonPath,
              `${JSON.stringify({ line, error, atMs: Date.now() })}\n`,
              { encoding: "utf8", mode: 0o600 },
            );
          } catch (poisonErr) {
            try {
              approvalFs.writeFileAtomic(file, lines.slice(i).join("\n"));
              putBack();
            } catch {
              // Keep the claimed work file as it was, and put that name back
              // so the next drain finds it. A command applied before the
              // failure can be applied again.
              putBack();
            }
            throw poisonErr;
          }
        }
        try {
          approvalFs.writeFileAtomic(file, lines.slice(i + 1).join("\n"));
        } catch (persistErr) {
          putBack();
          throw persistErr;
        }
      }
      finished = true;
    } finally {
      if (finished) {
        unlinkSync(file);
        dropDrainOwner(file);
      }
    }
  }
}
