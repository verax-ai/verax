import { randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fchownSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
} from "node:fs";

/** I/O seam so drain-busy tests can inject rename failures. */
export const approvalFs = {
  renameSync,
  writeFileAtomic,
};

export const drainMetrics = { renameBusy: 0 };

/** Clock and random seam so put-back and unreadable names can be forced in tests. */
export const drainNames = {
  now: (): number => Date.now(),
  randomHex: (): string => randomBytes(8).toString("hex"),
};
import { join } from "node:path";
import { appendLine, openOnlyName } from "./append-line.ts";
import { writeFileAtomic } from "./atomic-write.ts";
import { whenLetGo } from "./file-in-use.ts";
import { appendDurable, FileLedger, LedgerRepeatedMemberError, lookupDecisionByRef, lookupResolvedBy, noteResolution, type LedgerWriter, type ResolutionHit } from "./ledger.ts";
import { effectDescriptor } from "./hash.ts";
import { terminalText } from "./policy.ts";
import { isProxyHalted } from "./process-halt.ts";
import { inputsLogFor, inputsMatchingHash } from "./inputs.ts";
import { finishedLines, ledgerLineVerdict, readFileIfThere, repeatedMemberLine, splitLedgerLines } from "./ledger-lines.ts";
import { modelForDecision } from "./model-record.ts";
import { SerialQueue } from "./serial-queue.ts";
import { CLASSIC_PROFILE, type SigningProfile } from "./signing-profile.ts";
import { admitLedgerWrites, ledgerWritesAdmitted } from "./write-admit.ts";
import type { ApprovalChannel, ApprovalSignature, DecisionInputs, DecisionModel, InputsLog, Ledger, ModelIdentity, ModelPinEvidence, Policy } from "./types.ts";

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

/** The hash a deferred record signed for this call, under the writer's snapshot. Readers use classic. */
export function approvalDispatchHash(
  row: Pick<ApprovalRow, "subject" | "args" | "forwardedArgs">,
  profile: SigningProfile = CLASSIC_PROFILE,
): string {
  return profile.digest({ name: row.subject, arguments: approvalDispatchArgs(row) });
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
  profile: SigningProfile = CLASSIC_PROFILE,
): boolean {
  if (row.requestHash !== signedRequestHash) return false;
  if (signedForwardedHash === null) return false;
  const dispatchHash = approvalDispatchHash(row, profile);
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
    const line = `${JSON.stringify(row)}\n`;
    await appendDurable(this.path, line, { owned: this.guardOwned, onDurable: () => this.byRef.set(row.ref, row) });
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
 * `loadApprovalsFromDir` for a report or a screen: a line with a repeated member name is left out and
 * counted, so it can only take an approval away, never add one. The approval write path keeps
 * `loadApprovalsFromDir` and `FileApprovalsLog`. With the running `ledger`, each row is `asAnswered`.
 */
export function loadApprovalLinesFromDir(dir: string, ledger?: Ledger): { rows: ApprovalRow[]; unread: number } {
  const read = splitLedgerLines(finishedLines(readFileIfThere(join(dir, "approvals.jsonl"))));
  const rows = read.lines.map((line) => JSON.parse(line) as ApprovalRow);
  return { rows: [...lastByRef(rows).values()].map((row) => (ledger ? asAnswered(row, ledger) : row)), unread: read.unread };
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
    // The row's ruleId is not signed. A tool has one rule at most, so the rule
    // of another tool did not hold this call, and its cap is not this spend's.
    if (rule?.tool !== undefined && rule.tool !== snap.subject) return { ok: false, reason: "rule-missing" };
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

/**
 * The allow or expired already bound to `deferRef`. The in-memory index is
 * used when the ledger has one. Otherwise the signed decisions are walked
 * and each inputs line is the one that decision's `inputsHash` names. When
 * that walk finds both, the expired wins.
 */
export async function lookupHoldResolution(
  ledger: Ledger,
  inputsLog: InputsLog,
  deferRef: string,
): Promise<ResolutionHit | null> {
  const indexed = ledger as Ledger & { lookupResolvedBy?: (ref: string) => ResolutionHit | null };
  if (typeof indexed.lookupResolvedBy === "function") {
    return lookupResolvedBy(ledger, deferRef);
  }
  let allow: ResolutionHit | null = null;
  let expired: ResolutionHit | null = null;
  for (const signed of await ledger.decisions()) {
    const ref = signed.claims.ref;
    const hash = signed.claims.inputsHash;
    if (typeof ref !== "string" || ref === deferRef || typeof hash !== "string") continue;
    const inputs = await inputsMatchingHash(inputsLog, ref, hash);
    if (inputs?.approver?.resolves !== deferRef) continue;
    if (signed.claims.reasonCode === "expired") expired = { ref, kind: "expired" };
    else if (signed.claims.decision === "allow") allow = { ref, kind: "allow" };
  }
  return expired ?? allow;
}

type ApprovalAppend = Pick<LedgerWriter, "signingProfile" | "appendDecisionChained">;

const RESOLUTION_WRITE = new WeakMap<object, SerialQueue>();

function resolutionWriteQueue(ledger: object): SerialQueue {
  let queue = RESOLUTION_WRITE.get(ledger);
  if (!queue) {
    queue = new SerialQueue();
    RESOLUTION_WRITE.set(ledger, queue);
  }
  return queue;
}

/**
 * One turn for an approval write and for the proxy's expired write of the
 * same hold. Uses the ledger's `exclusive` when it has one. Otherwise one
 * queue kept per ledger object. The work must not enqueue on that queue.
 */
export async function withResolutionWrite<T>(ledger: Ledger, fn: (append: ApprovalAppend) => Promise<T>): Promise<T> {
  const host = ledger as Ledger & {
    exclusive?: <R>(work: (writer: LedgerWriter) => Promise<R>) => Promise<R>;
  };
  if (typeof host.exclusive === "function") {
    return host.exclusive((writer) =>
      fn({
        signingProfile: () => writer.signingProfile(),
        appendDecisionChained: (profile, entry, build) => writer.appendDecisionChained(profile, entry, build),
      }),
    );
  }
  return resolutionWriteQueue(ledger).enqueue(() =>
    fn({
      signingProfile: () => ledger.signingProfile(),
      appendDecisionChained: (profile, entry, build) => ledger.appendDecisionChained(profile, entry, build),
    }),
  );
}

async function withApprovalWrite<T>(ledger: Ledger, fn: (append: ApprovalAppend) => Promise<T>): Promise<T> {
  return withResolutionWrite(ledger, fn);
}

/**
 * approvals.jsonl repeats what the ledger holds already. A row that cannot be
 * written now is written when the call or the approval comes again, so what was
 * signed did not fail because of it. A payment is not authorized without its
 * row: there the failure stands. Without the lock nobody goes on.
 */
async function noteSigned(
  approvals: ApprovalsLog,
  held: { ref: string; subject: string },
  status: "approved" | "expired",
  extra?: { allowRef?: string; approvedAtMs?: number },
): Promise<void> {
  try {
    await approvals.updateStatus(held.ref, status, extra);
  } catch (err) {
    if (held.subject === "spend" || isLostLockError(err)) throw err;
    process.stderr.write(
      `verax: ${terminalText(held.ref)} is ${terminalText(status)}, but approvals.jsonl does not say so yet: ${terminalText(reasonOf(err))}\n`,
    );
  }
}

async function approvalWriteBlocked(opts: {
  ledger: Ledger;
  ref: string;
  approvals: ApprovalsLog;
  inputsLog: InputsLog;
  now: () => number;
}): Promise<ApproveResult | null> {
  if (approvalsHalted(opts.ledger)) return { ok: false, reason: "halted" };
  const snapNow = await opts.approvals.get(opts.ref);
  if (snapNow && snapNow.status !== "pending") {
    const hit = lookupResolvedBy(opts.ledger, opts.ref);
    return alreadyResolved(approvalAllowRef(snapNow) ?? (hit?.kind === "allow" ? hit.ref : undefined));
  }
  const resolved = lookupResolvedBy(opts.ledger, opts.ref);
  if (resolved || (await hasResolves(opts.inputsLog, opts.ledger, opts.ref))) {
    const hit = resolved ?? lookupResolvedBy(opts.ledger, opts.ref);
    if (snapNow?.status === "pending" && hit) {
      if (hit.kind === "allow") {
        const stamped = (await lookupDecisionByRef(opts.ledger, hit.ref))?.timestampMs ?? opts.now();
        await noteSigned(opts.approvals, snapNow, "approved", { allowRef: hit.ref, approvedAtMs: stamped });
      } else {
        await noteSigned(opts.approvals, snapNow, "expired");
      }
    }
    return alreadyResolved(hit?.kind === "allow" ? hit.ref : approvalAllowRef(snapNow));
  }
  if (!snapNow) return { ok: false, reason: "snapshot-missing" };
  return null;
}

export async function approvePending(opts: {
  ledger: Ledger;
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
  /** Durable id of the queued command this approval applies, when it came from the drain. */
  commandId?: unknown;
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
  commandId?: unknown;
}): Promise<ApproveResult> {
  if (approvalsHalted(opts.ledger)) return { ok: false, reason: "halted" };
  if (opts.commandId !== undefined && (typeof opts.commandId !== "string" || !COMMAND_ID.test(opts.commandId))) {
    return { ok: false, reason: "command-id-invalid" };
  }
  const inputsLog = opts.inputsLog ?? inputsLogFor(opts.ledger);
  const defer = await lookupDecisionByRef(opts.ledger, opts.ref);
  if (!defer || defer.decision !== "defer") return { ok: false, reason: "unknown-ref" };
  const commandRef = typeof opts.commandId === "string" ? commandDecisionRef(opts.commandId) : null;
  if (commandRef) {
    const existing = await lookupDecisionByRef(opts.ledger, commandRef);
    if (existing) {
      const prior =
        typeof existing.inputsHash === "string"
          ? await inputsMatchingHash(inputsLog, commandRef, existing.inputsHash)
          : null;
      const sameRequest = existing.subject === defer.subject && existing.requestHash === defer.requestHash;
      if (prior?.approver?.resolves === opts.ref && sameRequest) {
        if (existing.decision === "allow") {
          const snapNow = await opts.approvals.get(opts.ref);
          if (snapNow?.status === "pending") {
            await noteSigned(opts.approvals, snapNow, "approved", {
              allowRef: commandRef,
              approvedAtMs: existing.timestampMs,
            });
          }
          return { ok: true, allowRef: commandRef };
        }
        if (existing.reasonCode === "expired") {
          const snapNow = await opts.approvals.get(opts.ref);
          if (snapNow?.status === "pending") await noteSigned(opts.approvals, snapNow, "expired");
          return { ok: false, reason: "expired" };
        }
        return { ok: false, reason: existing.reasonCode };
      }
      return { ok: false, reason: "command-ref-conflict" };
    }
  }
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
        await noteSigned(opts.approvals, snap, "approved", { allowRef: hit.ref, approvedAtMs: stamped });
      } else {
        await noteSigned(opts.approvals, snap, "expired");
      }
    }
    return alreadyResolved(hit?.kind === "allow" ? hit.ref : approvalAllowRef(snap));
  }
  if (!snap) return { ok: false, reason: "snapshot-missing" };
  const stateDir = (opts.ledger as { dir?: unknown }).dir;
  const checkProfile = opts.ledger.signingProfile();
  let signed: { hash: string; inputs: DecisionInputs | null } | null = null;
  if (typeof stateDir === "string") {
    const binding = await import("./reconcile.ts");
    const disk = await binding.approvalDiskBinding(stateDir, snap, defer, checkProfile);
    // The binding yields, so the proxy can resolve this ref, the TTL can pass,
    // and the body can halt while it runs. Check the same states the path
    // checked before the binding.
    if (approvalsHalted(opts.ledger)) return { ok: false, reason: "halted" };
    const snapAfter = await opts.approvals.get(opts.ref);
    if (snapAfter && snapAfter.status !== "pending") {
      const hit = lookupResolvedBy(opts.ledger, opts.ref);
      return alreadyResolved(approvalAllowRef(snapAfter) ?? (hit?.kind === "allow" ? hit.ref : undefined));
    }
    const resolvedAfter = lookupResolvedBy(opts.ledger, opts.ref);
    if (resolvedAfter || (await hasResolves(inputsLog, opts.ledger, opts.ref))) {
      const hit = resolvedAfter ?? lookupResolvedBy(opts.ledger, opts.ref);
      if (snapAfter?.status === "pending" && hit) {
        if (hit.kind === "allow") {
          const stamped = (await lookupDecisionByRef(opts.ledger, hit.ref))?.timestampMs ?? opts.now();
          await noteSigned(opts.approvals, snapAfter, "approved", { allowRef: hit.ref, approvedAtMs: stamped });
        } else {
          await noteSigned(opts.approvals, snapAfter, "expired");
        }
      }
      return alreadyResolved(hit?.kind === "allow" ? hit.ref : approvalAllowRef(snapAfter));
    }
    if (!snapAfter) return { ok: false, reason: "snapshot-missing" };
    if (!disk.bound) {
      return { ok: false, reason: "hash-mismatch" };
    }
    signed = disk.signed;
  }
  const dispatchHash = approvalDispatchHash(snap, checkProfile);
  if (signed === null) signed = await signedApprovalDispatch(opts.ledger, inputsLog, opts.ref, defer);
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
  async function writeExpired(append: ApprovalAppend, atMs: number): Promise<ApproveResult> {
    const expireRef = commandRef ?? opts.nonce();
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
    // One snapshot taken inside the turn, before its first signed digest.
    // The deferred record's requestHash and policyHash are repeated as signed.
    const profile = append.signingProfile();
    const inputsHash = profile.digest(inputs);
    await append.appendDecisionChained(
      profile,
      { ref: expireRef, inputs, inputsHash, inputsLog },
      () => ({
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
      }),
    );
    noteResolution(opts.ledger, opts.ref, { ref: expireRef, kind: "expired" });
    await noteSigned(opts.approvals, heldSnap, "expired");
    return { ok: false, reason: "expired" };
  }
  async function expireHeld(atMs: number): Promise<ApproveResult> {
    return withApprovalWrite(opts.ledger, async (append) => {
      const blocked = await approvalWriteBlocked({
        ledger: opts.ledger,
        ref: opts.ref,
        approvals: opts.approvals,
        inputsLog,
        now: opts.now,
      });
      if (blocked) return blocked;
      return writeExpired(append, atMs);
    });
  }
  const approvedAtMs = opts.now();
  if (approvedAtMs > snap.expiresAtMs) {
    return await expireHeld(approvedAtMs);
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
    return withApprovalWrite(opts.ledger, async (append) => {
      const blocked = await approvalWriteBlocked({
        ledger: opts.ledger,
        ref: opts.ref,
        approvals: opts.approvals,
        inputsLog,
        now: opts.now,
      });
      if (blocked) return blocked;
      const denyRef = commandRef ?? opts.nonce();
      const refusedModel = modelForDecision(view);
      const refused: DecisionInputs = {
        principal: prior?.principal ?? { brain: snap.brain, scopes: [] },
        inputs: prior?.inputs ?? [],
        approver: approverInputs(opts),
        ...(refusedModel ? { model: refusedModel } : {}),
      };
      const profile = append.signingProfile();
      const refusedHash = profile.digest(refused);
      await append.appendDecisionChained(
        profile,
        { ref: denyRef, inputs: refused, inputsHash: refusedHash, inputsLog },
        () => ({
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
        }),
      );
      return { ok: false, reason: refusal };
    });
  }
  const afterAsyncMs = opts.now();
  if (afterAsyncMs > snap.expiresAtMs) {
    return await expireHeld(afterAsyncMs);
  }
  const carried: DecisionModel | undefined = view
    ? modelForDecision(view)
    : prior?.model
      ? { id: prior.model.id, digest: null, source: "declared" }
      : undefined;
  const allowRef = commandRef ?? opts.nonce();
  const inputs: DecisionInputs = {
    principal: prior?.principal ?? { brain: snap.brain, scopes: [] },
    inputs: prior?.inputs ?? [],
    // Nobody comes back for a payment: its effect row goes with its allow.
    approver: { ...approverInputs(opts), ...(defer.subject === "spend" ? {} : { takeUp: "recorded" as const }) },
    ...(signed.inputs?.dataClasses !== undefined ? { dataClasses: signed.inputs.dataClasses } : {}),
    ...(carried ? { model: carried } : {}),
    ...(prior?.session !== undefined ? { session: prior.session } : {}),
    ...(prior?.toolLabels !== undefined ? { toolLabels: prior.toolLabels } : {}),
  };
  const dispatchArgs = approvalDispatchArgs(snap);
  type AllowWriteResult =
    | { kind: "done"; result: ApproveResult }
    | { kind: "allowed"; allowRef: string; profile: SigningProfile; effectHash: string };
  const wrote = await withApprovalWrite<AllowWriteResult>(opts.ledger, async (append) => {
    const blocked = await approvalWriteBlocked({
      ledger: opts.ledger,
      ref: opts.ref,
      approvals: opts.approvals,
      inputsLog,
      now: opts.now,
    });
    if (blocked) return { kind: "done", result: blocked };
    const writeAtMs = opts.now();
    if (writeAtMs > snap.expiresAtMs) return { kind: "done", result: await writeExpired(append, writeAtMs) };
    const profile = append.signingProfile();
    const inputsHash = profile.digest(inputs);
    const effectHash = profile.digest(effectDescriptor(snap.subject, dispatchArgs));
    await append.appendDecisionChained(
      profile,
      { ref: allowRef, inputs, inputsHash, inputsLog },
      () => ({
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
      }),
    );
    noteResolution(opts.ledger, opts.ref, { ref: allowRef, kind: "allow" });
    return { kind: "allowed", allowRef, profile, effectHash };
  });
  if (wrote.kind === "done") return wrote.result;
  // The allow is on the ledger. Mark the snapshot approved before the effect
  // row, so a stop during appendEffect still counts this spend.
  const spendEffect = (effectClass: string, resultHash: string): Promise<void> =>
    opts.ledger.appendEffect(
      { ref: allowRef, effectHash: wrote.effectHash, effectClass, timestampMs: approvedAtMs, actor: opts.approverId },
      "self",
      resultHash,
    );
  try {
    await noteSigned(opts.approvals, snap, "approved", { allowRef, approvedAtMs });
  } catch (err) {
    // A payment that the day's sum does not hold is not authorized, and the allow says so.
    if (snap.subject === "spend") {
      await spendEffect("spend:halted", wrote.profile.digest({ halted: true })).catch(() => undefined);
    }
    throw err;
  }
  if (snap.subject === "spend") {
    const resultHash = wrote.profile.digest({
      authorized: true,
      ref: allowRef,
      amountMinor: dispatchArgs.amountMinor,
      currency: dispatchArgs.currency,
      payee: dispatchArgs.payee,
      reference: dispatchArgs.reference,
    });
    await spendEffect("spend", resultHash);
  }
  return { ok: true, allowRef };
}

export type ApprovalCommand = {
  ref: string;
  approverId: string;
  atMs: number;
  /** Absent on a command written before this field existed; drain applies that as `cli-script`. */
  via?: "cli" | "cli-script";
  /** Durable id written with the command. Absent on a line written before this field existed. */
  id?: string;
};

const COMMAND_ID = /^[0-9a-f]{32}$/;

export function newApprovalCommandId(): string {
  return randomBytes(16).toString("hex");
}

export function commandDecisionRef(commandId: string | undefined): string | null {
  if (typeof commandId !== "string" || commandId === "") return null;
  if (COMMAND_ID.test(commandId)) return commandId;
  return null;
}

function commandIdPresent(cmd: object): boolean {
  return Object.prototype.hasOwnProperty.call(cmd, "id");
}

function commandIdValid(value: unknown): value is string {
  return typeof value === "string" && COMMAND_ID.test(value);
}

function commandWithId(cmd: ApprovalCommand): ApprovalCommand {
  if (commandIdPresent(cmd)) return cmd;
  return { ...cmd, id: newApprovalCommandId() };
}

function assignCommandIds(text: string): { text: string; changed: boolean } {
  const lines = text.split("\n");
  let changed = false;
  const next = lines.map((line) => {
    if (line === "") return line;
    if (ledgerLineVerdict(line) === "leave-out") return line;
    let parsed: ApprovalCommand;
    try {
      parsed = JSON.parse(line) as ApprovalCommand;
    } catch {
      return line;
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return line;
    if (commandIdPresent(parsed)) return line;
    changed = true;
    return JSON.stringify({ ...parsed, id: newApprovalCommandId() });
  });
  return { text: next.join("\n"), changed };
}

export function enqueueApprovalCommand(dir: string, cmd: ApprovalCommand): void {
  const file = join(dir, "approval-commands.jsonl");
  const line = JSON.stringify(commandWithId(cmd));
  const dirStat = lstatSync(dir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`refusing: ${dir} is a link`);
  }
  if (lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) {
    throw new Error(`refusing: ${file} is a link`);
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const chownToDir = process.platform !== "win32" && uid !== undefined && uid !== dirStat.uid;
  const taken = `${file} was taken each time it was opened`;
  let opened = false;
  const open = (): number => {
    const fd = process.platform === "win32" ? openSync(file, "a+", 0o600) : openOnlyName(file, taken);
    try {
      if (chownToDir) fchownSync(fd, dirStat.uid, dirStat.gid);
      opened = true;
      return fd;
    } catch (err) {
      closeSync(fd);
      throw err;
    }
  };
  // The body takes the queue by giving it another name, and may have read it before this line came. The command that
  // comes twice has one effect: the body knows it by its id.
  try {
    for (let tries = 0; tries < 20; tries += 1) if (appendLine(file, line, { named: true, open })) return;
    throw new Error(taken);
  } catch (err) {
    throw opened ? new Error(`${reasonOf(err)}; the command may have been written, and be applied`) : err;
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

/** Names this process itself writes for a claimed or waiting work file. */
const PROCESSING_WORK = /^approval-commands\.processing-\d+-\d+(?:-[0-9a-f]{16})?$/;
const OWNER_DRAIN_WORK = /^approval-commands\.drain-([0-9a-f]{16})-([0-9a-f]{16})$/;
const LEGACY_DRAIN_WORK = /^approval-commands\.drain-(\d+)-([0-9a-f]{16})$/;
const UNREADABLE_WORK = /^approval-commands\.unreadable-\d+-[0-9a-f]{16}$/;

const drainingNow = new Set<string>();
/** The work files that this process could not read. The next start tries them again. */
const unreadHere = new Set<string>();
const legacyDrainNamed = new Set<string>();

class DrainLockLost extends Error {
  constructor() {
    super("drain-lock-lost");
  }
}

function drainHoldsLock(ledger: FileLedger, dir: string): boolean {
  return ledger.dir === dir && ledger.lockStatus() === "held";
}

function requireDrainLock(ledger: FileLedger, dir: string): void {
  if (!drainHoldsLock(ledger, dir)) throw new DrainLockLost();
}

function isLostLockError(err: unknown): boolean {
  if (err instanceof DrainLockLost) return true;
  const message = err instanceof Error ? err.message : String(err);
  return message === "ledger-lost-lock" || message === "ledger-closed";
}

function unusedPath(dir: string, makeName: () => string): string {
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const path = join(dir, makeName());
    if (!existsSync(path)) return path;
  }
  throw new Error("drain-name-exhausted");
}

function processingName(dir: string): string {
  return unusedPath(
    dir,
    () => `approval-commands.processing-${drainNames.now()}-${process.pid}-${drainNames.randomHex()}`,
  );
}

function unreadableName(dir: string): string {
  return unusedPath(dir, () => `approval-commands.unreadable-${drainNames.now()}-${drainNames.randomHex()}`);
}

function claimedName(dir: string, owner: string): string {
  return unusedPath(dir, () => `approval-commands.drain-${owner}-${randomBytes(8).toString("hex")}`);
}

function renameUnused(
  from: string,
  makeTarget: () => string,
  rename: (from: string, to: string) => void,
): string {
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const to = makeTarget();
    if (existsSync(to)) continue;
    rename(from, to);
    return to;
  }
  throw new Error("drain-name-exhausted");
}

function dropLegacyOwner(file: string): void {
  try {
    unlinkSync(`${file}.owner`);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
}

function reasonOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function noteLegacyLiveDrain(dir: string, name: string): void {
  const key = join(dir, name);
  if (legacyDrainNamed.has(key)) return;
  legacyDrainNamed.add(key);
  process.stderr.write(`verax-drain: left ${terminalText(name)}\n`);
}

const commandKey = ({ id, ref }: { id?: unknown; ref?: unknown }): string => JSON.stringify([id, ref]);

/**
 * The commands that had their answer, by id and ref. `verax approve` writes a command once more when the queue was taken
 * meanwhile. The ledger knows only those that were approved or expired: another that comes again hours later, when what
 * stopped it is over, would be approved after its giver was told that it was not. One that failed is forgotten when
 * somebody took it out of its file: whoever queues it then wants it asked again. Throws when it cannot be read what
 * answers there are.
 */
function noteAnswered(known: Asked, donePath: string, poisonPath: string): void {
  const keysIn = (path: string, commandOf: (row: { line?: unknown }) => unknown): Set<string> => {
    const keys = new Set<string>();
    let text = "";
    try {
      text = whenLetGo(`read ${path}`, () => readFileSync(path, "utf8"));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    for (const line of text.split("\n")) {
      try {
        const cmd = commandOf(JSON.parse(line)) as object;
        if (commandIdPresent(cmd)) keys.add(commandKey(cmd));
      } catch {
        // Half a line, or one that was no command.
      }
    }
    return keys;
  };
  const done = keysIn(donePath, (row) => row);
  const failed = keysIn(poisonPath, ({ line }) => JSON.parse(String(line)));
  for (const key of known.failed) if (!failed.has(key)) known.all.delete(key);
  known.failed = failed;
  for (const key of [...done, ...failed]) known.all.add(key);
}

/** `all`: answered or not yet, for two calls can empty the queue at the same time. `failed`: as the file of those had them last. */
type Asked = { all: Set<string>; failed: Set<string> };
/** The commands that were asked in each ledger. */
const asked = new WeakMap<FileLedger, Asked>();
/** The directories whose queue waits, so that stderr says it once. */
const waiting = new Set<string>();

export async function drainApprovalCommands(
  dir: string,
  apply: (cmd: ApprovalCommand) => Promise<ApproveResult | void>,
  ledger?: FileLedger,
): Promise<void> {
  if (ledger === undefined || !drainHoldsLock(ledger, dir)) return;
  const owner = ledger.lockOwnerDigest();
  const live = join(dir, "approval-commands.jsonl");
  if (existsSync(live)) {
    try {
      requireDrainLock(ledger, dir);
    } catch (err) {
      if (err instanceof DrainLockLost) return;
      throw err;
    }
    try {
      renameUnused(live, () => processingName(dir), (from, to) => {
        if (existsSync(to)) {
          const err = new Error("drain-name-exists") as NodeJS.ErrnoException;
          err.code = "EEXIST";
          throw err;
        }
        approvalFs.renameSync(from, to);
      });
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
      .filter((n) => {
        if (PROCESSING_WORK.test(n)) return true;
        if (UNREADABLE_WORK.test(n)) return !unreadHere.has(join(dir, n));
        const owned = OWNER_DRAIN_WORK.exec(n);
        if (owned) {
          if (owned[1] !== owner) return true;
          return !drainingNow.has(join(dir, n));
        }
        const legacy = LEGACY_DRAIN_WORK.exec(n);
        if (!legacy) return false;
        const pid = Number(legacy[1]);
        if (pidAlive(pid)) {
          noteLegacyLiveDrain(dir, n);
          return false;
        }
        return true;
      })
      .sort();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  if (names.length === 0) return;
  const donePath = join(dir, "approval-commands.applied.jsonl");
  const poisonPath = join(dir, "approval-commands.poison.jsonl");
  const answered = asked.get(ledger) ?? { all: new Set(), failed: new Set() };
  asked.set(ledger, answered);
  try {
    noteAnswered(answered, donePath, poisonPath);
    waiting.delete(dir);
  } catch (err) {
    if (!waiting.has(dir)) process.stderr.write(`verax-drain: the queue waits, the answers given so far cannot be read: ${terminalText(reasonOf(err))}\n`);
    waiting.add(dir);
    return;
  }
  for (const name of names) {
    try {
      requireDrainLock(ledger, dir);
    } catch (err) {
      if (err instanceof DrainLockLost) return;
      throw err;
    }
    const listed = join(dir, name);
    // The rename is the claim. The owner digest is in the name, so a work
    // file never exists without a known holder of the ledger lock.
    let claimed: string;
    try {
      claimed = renameUnused(listed, () => claimedName(dir, owner), (from, to) => {
        if (existsSync(to)) {
          const err = new Error("drain-name-exists") as NodeJS.ErrnoException;
          err.code = "EEXIST";
          throw err;
        }
        approvalFs.renameSync(from, to);
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") continue;
      throw err;
    }
    drainingNow.add(claimed);
    const file = claimed;
    let finished = false;
    let stopped = false;
    try {
      if (LEGACY_DRAIN_WORK.test(name)) dropLegacyOwner(listed);
      const putBack = (): void => {
        try {
          requireDrainLock(ledger, dir);
          renameUnused(file, () => processingName(dir), (from, to) => {
            if (existsSync(to)) {
              const err = new Error("drain-name-exists") as NodeJS.ErrnoException;
              err.code = "EEXIST";
              throw err;
            }
            approvalFs.renameSync(from, to);
          });
        } catch (err) {
          if (err instanceof DrainLockLost) return;
          process.stderr.write(`verax-drain: put-back failed ${terminalText(file)}: ${terminalText(reasonOf(err))}\n`);
        }
      };
      let text: string;
      try {
        text = whenLetGo(`read ${file}`, () => readFileSync(file, "utf8"));
      } catch (err) {
        let keptAt = file;
        try {
          requireDrainLock(ledger, dir);
          keptAt = renameUnused(file, () => unreadableName(dir), (from, to) => {
            if (existsSync(to)) {
              const err = new Error("drain-name-exists") as NodeJS.ErrnoException;
              err.code = "EEXIST";
              throw err;
            }
            renameSync(from, to);
          });
        } catch {
          putBack();
          keptAt = existsSync(file) ? file : listed;
        }
        unreadHere.add(keptAt);
        process.stderr.write(
          `verax-drain: unreadable found=${terminalText(name)} taken=${terminalText(claimed)} kept=${terminalText(keptAt)}: ${terminalText(reasonOf(err))}\n`,
        );
        continue;
      }
      try {
        requireDrainLock(ledger, dir);
        const assigned = assignCommandIds(text);
        if (assigned.changed) {
          approvalFs.writeFileAtomic(file, assigned.text);
          text = assigned.text;
        }
      } catch (err) {
        if (isLostLockError(err) || !drainHoldsLock(ledger, dir)) {
          stopped = true;
          return;
        }
        putBack();
        throw err;
      }
      const lines = text.split("\n");
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i]!;
        if (line === "") continue;
        let name = `line ${i + 1}`;
        let key: string | undefined;
        try {
          if (ledgerLineVerdict(line) === "leave-out") {
            throw new LedgerRepeatedMemberError(
              `approval-commands-line-repeated-member:approval-commands.jsonl:${i + 1}`,
            );
          }
          const cmd = JSON.parse(line) as ApprovalCommand;
          if (typeof cmd?.ref === "string") name = cmd.ref;
          requireDrainLock(ledger, dir);
          const id = cmd !== null && typeof cmd === "object" && !Array.isArray(cmd) && commandIdPresent(cmd) ? cmd.id : undefined;
          if (id !== undefined && answered.all.has(commandKey(cmd))) {
            process.stderr.write(`verax-drain: ${terminalText(name)} came again; its first answer stands\n`);
          } else {
            if (id !== undefined) answered.all.add((key = commandKey(cmd)));
            const outcome = id !== undefined && !commandIdValid(id) ? ({ ok: false, reason: "command-id-invalid" } as const) : await apply(cmd);
            requireDrainLock(ledger, dir);
            // Whoever gave it was told that it is queued. For most reasons nothing else says that it was not approved.
            const refused = outcome !== undefined && !outcome.ok;
            const recorded = refused ? JSON.stringify({ ...cmd, result: outcome.reason }) : line;
            try {
              appendLine(donePath, recorded);
            } catch (err) {
              // The command has had its effect. Kept among the failed ones it would be given once more.
              process.stderr.write(`verax-drain: ${terminalText(name)} is done, but approval-commands.applied.jsonl could not be written: ${terminalText(reasonOf(err))}\n`);
            }
            if (refused) {
              process.stderr.write(`verax-drain: ${terminalText(cmd.ref)} ${terminalText(outcome.reason)}\n`);
            }
          }
        } catch (err) {
          if (isLostLockError(err) || !drainHoldsLock(ledger, dir)) {
            stopped = true;
            return;
          }
          const error = err instanceof Error ? err.message : String(err);
          try {
            requireDrainLock(ledger, dir);
            appendLine(poisonPath, JSON.stringify({ line, error, atMs: Date.now() }));
            if (key !== undefined) answered.failed.add(key);
            process.stderr.write(`verax-drain: ${terminalText(name)} failed and is kept in approval-commands.poison.jsonl: ${terminalText(reasonOf(err))}\n`);
          } catch (poisonErr) {
            if (isLostLockError(poisonErr) || !drainHoldsLock(ledger, dir)) {
              stopped = true;
              return;
            }
            // It is asked again once it is taken from there.
            if (key !== undefined) answered.all.delete(key);
            try {
              requireDrainLock(ledger, dir);
              approvalFs.writeFileAtomic(file, lines.slice(i).join("\n"));
              putBack();
            } catch {
              putBack();
            }
            throw poisonErr;
          }
        }
        try {
          requireDrainLock(ledger, dir);
          approvalFs.writeFileAtomic(file, lines.slice(i + 1).join("\n"));
        } catch (persistErr) {
          if (isLostLockError(persistErr) || !drainHoldsLock(ledger, dir)) {
            stopped = true;
            return;
          }
          putBack();
          throw persistErr;
        }
      }
      finished = true;
    } finally {
      drainingNow.delete(claimed);
      if (finished && !stopped) {
        try {
          requireDrainLock(ledger, dir);
          unlinkSync(file);
        } catch (err) {
          if (!(err instanceof DrainLockLost) && drainHoldsLock(ledger, dir)) throw err;
        }
      }
    }
    if (stopped) return;
  }
}

/** The rows of an approvals file already read, as `loadApprovalsFromDir` gives them. */
export function approvalRowsOf(text: string): ApprovalRow[] {
  return [...lastByRef(parseLines(text)).values()];
}

/**
 * A pending row whose call the ledger has already answered, as the signed
 * answer has it. The answer is signed first and the row follows, so a disk
 * that refuses the row leaves it behind until the call is made again.
 */
function asAnswered(row: ApprovalRow, ledger: Ledger): ApprovalRow {
  const hit = row.status === "pending" ? lookupResolvedBy(ledger, row.ref) : null;
  if (hit === null) return row;
  return hit.kind === "allow" ? withStatus(row, "approved", { allowRef: hit.ref }) : withStatus(row, "expired");
}

/** The approvals row of a held call: what an approval will send, by which rule it is held, and until when. */
export function heldRow(held: {
  ref: string;
  requestHash: string;
  sent: { name: string; arguments: Record<string, unknown> };
  /** Set when a data class rule looked at the arguments: what it left of them. */
  gated: { arguments: Record<string, unknown>; dataClasses: NonNullable<ApprovalRow["dataClasses"]> } | undefined;
  ruleId: string | null;
  ruleText: string | null;
  inputIds: string[];
  atMs: number;
  ttlMs: number;
  brain: string;
}): ApprovalRow {
  const args = held.sent.arguments;
  const amount = held.sent.name === "spend" ? args.amountMinor : args.amount;
  return {
    ref: held.ref,
    requestHash: held.requestHash,
    subject: held.sent.name,
    args,
    ...(held.gated ? { forwardedArgs: held.gated.arguments, dataClasses: held.gated.dataClasses } : {}),
    ruleId: held.ruleId,
    ruleText: held.ruleText,
    inputsSummary: { count: held.inputIds.length, ids: held.inputIds },
    ...(amount !== undefined ? { amount } : {}),
    ...(args.payee !== undefined ? { payee: args.payee } : {}),
    ...(args.currency !== undefined ? { currency: args.currency } : {}),
    createdAtMs: held.atMs,
    expiresAtMs: held.atMs + held.ttlMs,
    status: "pending",
    brain: held.brain,
  };
}
