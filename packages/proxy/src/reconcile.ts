import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join, relative } from "node:path";

import type { EffectRow } from "@cedulon/effect-extract";

import {
  approvalArgsBound,
  approvalDispatchArgs,
  approvalHasAllow,
  loadApprovalLinesFromDir,
  type ApprovalRow,
} from "./approvals.ts";
import { sha256Canonical } from "./hash.ts";
import { CLASSIC_PROFILE, type SigningProfile } from "./signing-profile.ts";
import type { DecisionInputs } from "./types.ts";
import { LedgerRepeatedMemberError } from "./ledger.ts";
import { finishedLines, ledgerLineVerdict, readFileIfThere, splitLedgerLines } from "./ledger-lines.ts";
import { readLedgerManifest, requireLedgerPiecePath } from "./ledger-manifest.ts";
import type { LedgerEffect } from "./types.ts";

/** I/O seam so one approval can count the binding reads of each file. */
export const reconcileFs = {
  readFileSync,
  readFile,
  /** Test seam: UTF-8 bytes and the string index after each binding walk batch. */
  onBindingBatch: null as null | ((utf8Bytes: number, endIndex: number, text: string) => void),
};

/**
 * UTF-8 bytes of decision or inputs text walked before the binding returns to
 * the event loop, counting line ends and empty lines. A batch is at most
 * 256 KiB; a line longer than this is still walked in one step.
 */
export const APPROVAL_BINDING_BATCH_BYTES = 256 * 1024;

function yieldToEventLoop(): Promise<void> {
  return new Promise((resolve) => {
    setImmediate(resolve);
  });
}

export type ChannelRow = {
  channel: string;
  externalId: string;
  occurredAtMs: number;
  subject: string;
  actor?: string;
  ref?: string;
  nearestEffectDtMs?: number;
  amountMinor?: number;
  currency?: string;
  credit?: boolean;
  reason?: string;
  /** Statement text when parsed from a card CSV. */
  descriptor?: string;
  datePrecision?: "day" | "minute";
  /** Window used for this row. Set by reconcile. */
  toleranceMs?: number;
};

export type CardCsvSkip = { line: number; reason: string };

export type ParsedCardCsv = ChannelRow[] & { skipped: CardCsvSkip[] };

export type ReconcileReport = {
  scope: {
    channel: string;
    windowStartMs: number;
    windowEndMs: number;
    rowCount: number;
    skipped?: CardCsvSkip[];
    /** Policy snapshot hash when card descriptors were read from one file. */
    policyHash?: string;
  };
  matched: Array<{
    channel: ChannelRow;
    effect: EffectRow;
    datePrecision?: "day" | "minute";
    toleranceMs?: number;
  }>;
  ghost: ChannelRow[];
  unsent: EffectRow[];
  authorizedUnpaid: EffectRow[];
  outOfScope: ChannelRow[];
  /**
   * Ledger lines left out for a repeated member name. Set only by a reader
   * that left some out; such a report is not a clean reconcile.
   */
  unreadLines?: number;
};

function asChannelRow(raw: unknown, line: number): ChannelRow {
  if (raw === null || typeof raw !== "object") {
    throw new Error(`channel-row-invalid:${line}`);
  }
  const o = raw as Record<string, unknown>;
  if (typeof o.channel !== "string" || o.channel === "") {
    throw new Error(`channel-row-invalid:${line}:channel`);
  }
  if (typeof o.externalId !== "string" || o.externalId === "") {
    throw new Error(`channel-row-invalid:${line}:externalId`);
  }
  if (typeof o.occurredAtMs !== "number" || !Number.isFinite(o.occurredAtMs)) {
    throw new Error(`channel-row-invalid:${line}:occurredAtMs`);
  }
  if (typeof o.subject !== "string" || o.subject === "") {
    throw new Error(`channel-row-invalid:${line}:subject`);
  }
  const row: ChannelRow = {
    channel: o.channel,
    externalId: o.externalId,
    occurredAtMs: o.occurredAtMs,
    subject: o.subject,
  };
  if (typeof o.actor === "string") row.actor = o.actor;
  if (typeof o.ref === "string") row.ref = o.ref;
  if (typeof o.amountMinor === "number") row.amountMinor = o.amountMinor;
  if (typeof o.currency === "string") row.currency = o.currency;
  if (o.credit === true) row.credit = true;
  if (typeof o.descriptor === "string") row.descriptor = o.descriptor;
  if (o.datePrecision === "day" || o.datePrecision === "minute") row.datePrecision = o.datePrecision;
  return row;
}

export type CardCsvOpts = {
  currency: string;
  columns?: { date: string; amount: string; description: string; id?: string };
  delimiter?: ";" | ",";
  decimal?: "," | ".";
  dateFormat?: "DD.MM.YYYY" | "YYYY-MM-DD";
  /**
   * Minutes east of UTC that the statement's printed times are in (Istanbul: 180).
   * A statement prints local wall-clock time and names no zone, so without this the
   * time cannot be placed on the clock and the row stays a day row.
   */
  tzOffsetMinutes?: number;
};

// A raw ref (REF_RE in proxy.ts), or the scoped form `<tenantKey>:<raw>` the proxy writes
// when the principal carries an issuer, tenant or org; tenantKey is a SHA-256 hex digest.
const VERAX_REF = /verax:((?:[0-9a-f]{64}:)?[A-Za-z0-9][A-Za-z0-9._-]{0,63})/;
const CARD_MINUTE_TOLERANCE_MS = 120_000;

function parseCardDate(
  raw: string,
  format: "DD.MM.YYYY" | "YYYY-MM-DD",
  tzOffsetMinutes?: number,
): { ms: number; precision: "day" | "minute" } {
  const t = raw.trim();
  const offset = Number.isFinite(tzOffsetMinutes) ? (tzOffsetMinutes as number) : null;
  const pattern =
    format === "YYYY-MM-DD"
      ? /^(\d{4})-(\d{2})-(\d{2})(?:\s+(\d{2}):(\d{2})(?::(\d{2}))?)?$/
      : /^(\d{2})\.(\d{2})\.(\d{4})(?:\s+(\d{2}):(\d{2})(?::(\d{2}))?)?$/;
  const m = pattern.exec(t);
  if (!m) throw new Error(`card-csv-date:${raw}`);
  const year = Number(format === "YYYY-MM-DD" ? m[1] : m[3]);
  const month = Number(m[2]) - 1;
  const day = Number(format === "YYYY-MM-DD" ? m[3] : m[1]);
  if (m[4] !== undefined && offset !== null) {
    const local = Date.UTC(year, month, day, Number(m[4]), Number(m[5]), Number(m[6] ?? 0));
    return { ms: local - offset * 60_000, precision: "minute" };
  }
  return { ms: Date.UTC(year, month, day, 12, 0, 0), precision: "day" };
}

function rowToleranceMs(row: ChannelRow, fallback: number): number {
  return row.datePrecision === "minute" ? CARD_MINUTE_TOLERANCE_MS : fallback;
}

function descriptorHits(text: string, stamps: readonly string[]): boolean {
  const hay = text.toUpperCase();
  return stamps.some((s) => hay.includes(s.toUpperCase()));
}

function parseCardAmount(raw: string, decimal: "," | "."): number {
  const thousand = decimal === "," ? "." : ",";
  const cleaned = raw.trim().replaceAll(thousand, "").replace(decimal, ".");
  const n = Number(cleaned);
  if (!Number.isFinite(n)) throw new Error(`card-csv-amount:${raw}`);
  return Math.round(n * 100);
}

/** RFC 4180 cells: delimiter inside quotes, `""` escape, CRLF in a quoted field. */
function parseCsvRecords(text: string, delimiter: string): { line: number; cells: string[] }[] {
  const src = text.replace(/^\uFEFF/, "");
  const records: { line: number; cells: string[] }[] = [];
  let cells: string[] = [];
  let cur = "";
  let inQuotes = false;
  let line = 1;
  let recordStartLine = 1;
  const flushRecord = () => {
    cells.push(cur);
    if (cells.some((c) => c !== "")) {
      records.push({ line: recordStartLine, cells });
    }
    cells = [];
    cur = "";
    recordStartLine = line;
  };
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (src[i + 1] === '"') {
          cur += '"';
          i += 1;
          continue;
        }
        inQuotes = false;
        continue;
      }
      if (ch === "\n") line += 1;
      cur += ch;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      continue;
    }
    if (ch === delimiter) {
      cells.push(cur);
      cur = "";
      continue;
    }
    if (ch === "\r" && src[i + 1] === "\n") {
      line += 1;
      flushRecord();
      i += 1;
      continue;
    }
    if (ch === "\n") {
      line += 1;
      flushRecord();
      continue;
    }
    cur += ch;
  }
  if (inQuotes) {
    throw new Error("card-csv-unclosed-quote");
  }
  if (cur !== "" || cells.length > 0) flushRecord();
  return records;
}

export function parseCardCsv(text: string, opts: CardCsvOpts): ParsedCardCsv {
  const delimiter = opts.delimiter ?? ";";
  const decimal = opts.decimal ?? ",";
  const dateFormat = opts.dateFormat ?? "DD.MM.YYYY";
  const columns = opts.columns ?? { date: "Tarih", amount: "Tutar", description: "Açıklama" };
  const records = parseCsvRecords(text, delimiter);
  if (records.length === 0) return Object.assign([] as ChannelRow[], { skipped: [] as CardCsvSkip[] });
  const header = records[0]!.cells.map((h) => h.trim());
  const dateIdx = header.indexOf(columns.date);
  const amountIdx = header.indexOf(columns.amount);
  const descIdx = header.indexOf(columns.description);
  const idIdx = columns.id ? header.indexOf(columns.id) : -1;
  if (dateIdx < 0 || amountIdx < 0 || descIdx < 0) {
    throw new Error("card-csv-columns");
  }
  const rows: ChannelRow[] = [];
  const skipped: CardCsvSkip[] = [];
  for (const rec of records.slice(1)) {
    try {
      const cells = rec.cells;
      const date = cells[dateIdx] ?? "";
      const amountRaw = cells[amountIdx] ?? "";
      const description = cells[descIdx] ?? "";
      const signed = parseCardAmount(amountRaw, decimal);
      const amountMinor = Math.abs(signed);
      const parsedDate = parseCardDate(date, dateFormat, opts.tzOffsetMinutes);
      const refHit = VERAX_REF.exec(description);
      const idCell = idIdx >= 0 ? (cells[idIdx] ?? "").trim() : "";
      const externalId =
        idCell !== ""
          ? idCell
          : createHash("sha256").update(`${date}|${amountRaw}|${description}`, "utf8").digest("hex");
      const row: ChannelRow = {
        channel: "card",
        externalId,
        occurredAtMs: parsedDate.ms,
        subject: "spend",
        amountMinor,
        currency: opts.currency,
        descriptor: description,
        datePrecision: parsedDate.precision,
      };
      if (refHit) row.ref = refHit[1];
      if (signed > 0) row.credit = true;
      rows.push(row);
    } catch (err) {
      skipped.push({
        line: rec.line,
        reason: err instanceof Error ? err.message : "card-csv-row",
      });
    }
  }
  return Object.assign(rows, { skipped });
}

export function parseChannelJsonl(text: string): ChannelRow[] {
  const rows: ChannelRow[] = [];
  let n = 0;
  for (const line of text.split("\n")) {
    if (line === "") continue;
    n += 1;
    rows.push(asChannelRow(JSON.parse(line), n));
  }
  return rows;
}

type LogFile = { path: string; closed: boolean };

/** The files of one log over all pieces, oldest first. Read-only: does not take ledger.lock. */
function logFiles(dir: string, log: "decisions" | "effects" | "inputs"): LogFile[] {
  const manifest = readLedgerManifest(dir);
  const files =
    manifest && Array.isArray(manifest.pieces) && manifest.pieces.length > 0
      ? manifest.pieces.map((p) => ({ path: requireLedgerPiecePath(dir, p[log]), closed: p.closed === true }))
      : [{ path: join(dir, `${log}.jsonl`), closed: false }];
  return files.filter((file) => existsSync(file.path));
}

/** Half a row at the end is one that is being written. A closed piece has no such row: there it is damage. */
function rowsOf(text: string, file: LogFile): string {
  return file.closed ? text : finishedLines(text);
}

type DecisionClaims = { ref?: unknown; requestHash?: unknown; inputsHash?: unknown; policyHash?: unknown };

function ledgerRel(dir: string, path: string): string {
  return relative(dir, path).replaceAll("\\", "/");
}

function claimsOfLines(lines: readonly string[]): DecisionClaims[] {
  const claims: DecisionClaims[] = [];
  for (const line of lines) {
    const row = JSON.parse(line) as { claims?: DecisionClaims };
    claims.push(row.claims ?? {});
  }
  return claims;
}

function noteDecisionClaim(line: string, claims: DecisionClaims[]): void {
  if (ledgerLineVerdict(line) === "leave-out") return;
  const row = JSON.parse(line) as { claims?: DecisionClaims };
  claims.push(row.claims ?? {});
}

function readDecisionLines(stateDir: string): DecisionClaims[] {
  const claims: DecisionClaims[] = [];
  for (const file of logFiles(stateDir, "decisions")) {
    let text: string;
    try {
      text = reconcileFs.readFileSync(file.path, "utf8") as string;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw err;
    }
    walkTextLinesSync(rowsOf(text, file), (line) => {
      noteDecisionClaim(line, claims);
    });
  }
  return claims;
}

async function readDecisionLinesAsync(stateDir: string): Promise<DecisionClaims[]> {
  const claims: DecisionClaims[] = [];
  for (const file of logFiles(stateDir, "decisions")) {
    const text = await readBindingText(file.path);
    if (text === null) continue;
    await walkTextLines(rowsOf(text, file), (line) => {
      noteDecisionClaim(line, claims);
    });
  }
  return claims;
}

/**
 * The same disk binding interactive `verax approve` and `POST /api/approve`
 * read through `boundOnDisk`. A repeated member name is not this check:
 * approving stops on that name before the loaders run.
 */
export async function approvalRowBoundOnDisk(stateDir: string, row: ApprovalRow): Promise<boolean> {
  return (await signedHoldsFromDir(stateDir))(row) !== null;
}

/** Whether the inputs a decision signed name this row's agent. Two missing names are not the same agent. */
function namesAgent(signed: unknown, row: ApprovalRow): boolean {
  return typeof signed === "string" && signed !== "" && signed === row.brain;
}

/** What the signed defer says about a held call beyond the call itself, and whether it says who asked. */
export type SignedHold = { policyHash: string | null; principalBound: boolean };

/**
 * Reads the decision and inputs files once each; the returned check is per
 * row, and null when the signed defer does not name the row. The request hash
 * covers the tool and its arguments and not who asked, so the agent on the
 * row is held to the principal of the inputs the defer signed. A decision
 * that names no inputs hash signed no agent: its row is held to the request
 * alone, and `principalBound` is false. No release has written one.
 */
export async function signedHoldsFromDir(stateDir: string): Promise<(row: ApprovalRow) => SignedHold | null> {
  const claims = await readDecisionLinesAsync(stateDir);
  const requestHashes = requestHashesOf(claims);
  const policyHashes = new Map(claims.map((claim) => [claim.ref, claim.policyHash]));
  const agents = new Map<string, unknown>();
  const forwardedHashes = await forwardedHashesOfAsync(claims, stateDir, agents);
  return (row) => {
    const signed = requestHashes.get(row.ref);
    if (typeof signed !== "string" || signed === "") return null;
    if (agents.has(row.ref) && !namesAgent(agents.get(row.ref), row)) return null;
    if (!approvalArgsBound(row, signed, forwardedHashes.get(row.ref))) return null;
    const policyHash = policyHashes.get(row.ref);
    return { policyHash: typeof policyHash === "string" ? policyHash : null, principalBound: agents.has(row.ref) };
  };
}

async function readBindingText(path: string): Promise<string | null> {
  try {
    return (await reconcileFs.readFile(path, "utf8")) as string;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
}

/** True when every UTF-16 unit is one UTF-8 byte, so a span's bytes are its length. */
function textIsAscii(text: string): boolean {
  return Buffer.byteLength(text, "utf8") === text.length;
}

/** UTF-8 bytes of `text[from:to]`. An ASCII file costs no per-span scan. */
function utf8SpanBytes(text: string, from: number, to: number, ascii: boolean): number {
  if (ascii) return to - from;
  return Buffer.byteLength(text.slice(from, to), "utf8");
}

function walkTextChunk(
  text: string,
  from: number,
  lineNo: number,
  onLine: (line: string, lineNo: number) => boolean | void,
  ascii: boolean,
): { next: number; lineNo: number; done: boolean; stop: boolean; bytes: number } {
  let start = from;
  let bytes = 0;
  while (start < text.length) {
    const nl = text.indexOf("\n", start);
    const lineEnd = nl === -1 ? text.length : nl;
    const next = nl === -1 ? text.length : nl + 1;
    const lineBytes = utf8SpanBytes(text, start, next, ascii);
    if (bytes > 0 && bytes + lineBytes > APPROVAL_BINDING_BATCH_BYTES) {
      return { next: start, lineNo, done: false, stop: false, bytes };
    }
    lineNo += 1;
    if (lineEnd > start) {
      const stop = onLine(text.slice(start, lineEnd), lineNo) === true;
      bytes += lineBytes;
      start = next;
      if (stop) return { next: start, lineNo, done: start >= text.length, stop: true, bytes };
    } else {
      bytes += lineBytes;
      start = next;
    }
    if (bytes >= APPROVAL_BINDING_BATCH_BYTES) {
      return { next: start, lineNo, done: start >= text.length, stop: false, bytes };
    }
    if (nl === -1) break;
  }
  return { next: text.length, lineNo, done: true, stop: false, bytes };
}

function walkTextLinesSync(text: string, onLine: (line: string, lineNo: number) => boolean | void): void {
  const ascii = textIsAscii(text);
  let next = 0;
  let lineNo = 0;
  for (;;) {
    const step = walkTextChunk(text, next, lineNo, onLine, ascii);
    next = step.next;
    lineNo = step.lineNo;
    if (step.stop || step.done) return;
  }
}

async function walkTextLines(
  text: string,
  onLine: (line: string, lineNo: number) => boolean | void,
): Promise<void> {
  const ascii = textIsAscii(text);
  let next = 0;
  let lineNo = 0;
  for (;;) {
    const step = walkTextChunk(text, next, lineNo, onLine, ascii);
    if (step.bytes > 0 && reconcileFs.onBindingBatch) reconcileFs.onBindingBatch(step.bytes, step.next, text);
    next = step.next;
    lineNo = step.lineNo;
    if (step.stop || step.done) return;
    await yieldToEventLoop();
  }
}

export type ApprovalDiskBinding = {
  bound: boolean;
  signed: { hash: string; inputs: DecisionInputs | null } | null;
};

/**
 * Disk binding for one `approvePending` call. Each decision file and each
 * inputs file is read once. A repeated member name anywhere in those files
 * still stops the approval. Hashes are taken only for `row.ref`.
 */
async function walkBindingLines(text: string, onLine: (line: string, lineNo: number) => void): Promise<number | null> {
  let repeated: number | null = null;
  await walkTextLines(text, (line, lineNo) => {
    if (ledgerLineVerdict(line) === "leave-out") {
      repeated = lineNo;
      return true;
    }
    onLine(line, lineNo);
    return false;
  });
  return repeated;
}

async function firstRepeatedMemberLine(text: string): Promise<number | null> {
  return walkBindingLines(text, () => undefined);
}

export async function approvalDiskBinding(
  stateDir: string,
  row: ApprovalRow,
  defer: { requestHash: string; inputsHash?: string },
  profile: SigningProfile = CLASSIC_PROFILE,
): Promise<ApprovalDiskBinding> {
  let requestHash: string | undefined;
  let inputsHash: string | undefined;
  for (const { path } of logFiles(stateDir, "decisions")) {
    const text = await readBindingText(path);
    if (text === null) continue;
    const repeated = await walkBindingLines(text, (line) => {
      if (!line.includes(row.ref)) return;
      const claims = (JSON.parse(line) as { claims?: DecisionClaims }).claims ?? {};
      if (claims.ref !== row.ref) return;
      if (typeof claims.requestHash === "string" && claims.requestHash !== "") requestHash = claims.requestHash;
      if (typeof claims.inputsHash === "string") inputsHash = claims.inputsHash;
    });
    if (repeated !== null) {
      throw new LedgerRepeatedMemberError(`ledger-line-repeated-member:${ledgerRel(stateDir, path)}:${repeated}`);
    }
  }
  let matched: DecisionInputs | undefined;
  let found = false;
  for (const { path } of logFiles(stateDir, "inputs")) {
    const text = await readBindingText(path);
    if (text === null) continue;
    const repeated = await walkBindingLines(text, (line) => {
      if (inputsHash === undefined || found) return;
      if (!line.includes(row.ref)) return;
      const parsed = JSON.parse(line) as { ref?: unknown; inputs?: DecisionInputs };
      if (parsed.ref !== row.ref || parsed.inputs === undefined) return;
      if (sha256Canonical(parsed.inputs) !== inputsHash) return;
      found = true;
      matched = parsed.inputs;
    });
    if (repeated !== null) {
      const rel = ledgerRel(stateDir, path);
      throw new LedgerRepeatedMemberError(`inputs-line-repeated-member:${rel === "" ? "inputs.jsonl" : rel}:${repeated}`);
    }
  }
  let forwarded: string | null | undefined;
  if (inputsHash !== undefined) {
    if (!found) forwarded = null;
    else {
      const hash = matched?.dataClasses?.forwardedHash;
      forwarded = typeof hash === "string" && hash !== "" ? hash : undefined;
    }
  }
  const bound =
    typeof requestHash === "string" &&
    requestHash !== "" &&
    (!matched || namesAgent(matched.principal?.brain, row)) &&
    approvalArgsBound(row, requestHash, forwarded, profile);
  let signed: ApprovalDiskBinding["signed"] = null;
  const deferInputsHash = defer.inputsHash ?? inputsHash;
  if (deferInputsHash === undefined) {
    signed = { hash: defer.requestHash, inputs: null };
  } else if (deferInputsHash === inputsHash && found && matched) {
    signed = { hash: matched.dataClasses?.forwardedHash ?? defer.requestHash, inputs: matched };
  }
  return { bound, signed };
}

export async function approvalBindingOnDisk(stateDir: string, row: ApprovalRow): Promise<boolean> {
  return (await approvalDiskBinding(stateDir, row, { requestHash: row.requestHash })).bound;
}

export async function assertApprovalBindingLines(stateDir: string): Promise<void> {
  for (const { path } of logFiles(stateDir, "decisions")) {
    const text = await readBindingText(path);
    if (text === null) continue;
    const line = await firstRepeatedMemberLine(text);
    if (line !== null) {
      throw new LedgerRepeatedMemberError(`ledger-line-repeated-member:${ledgerRel(stateDir, path)}:${line}`);
    }
  }
  for (const { path } of logFiles(stateDir, "inputs")) {
    const text = await readBindingText(path);
    if (text === null) continue;
    const line = await firstRepeatedMemberLine(text);
    if (line !== null) {
      const rel = ledgerRel(stateDir, path);
      throw new LedgerRepeatedMemberError(`inputs-line-repeated-member:${rel === "" ? "inputs.jsonl" : rel}:${line}`);
    }
  }
}

/** The inputs files are read only when some decision names an inputs hash. */
function wantedInputsHashes(claimsList: readonly DecisionClaims[]): Map<string, string> {
  const wanted = new Map<string, string>();
  for (const claims of claimsList) {
    if (typeof claims.ref !== "string" || typeof claims.inputsHash !== "string") continue;
    wanted.set(claims.ref, claims.inputsHash);
  }
  return wanted;
}

function noteForwardedHash(
  line: string,
  wanted: ReadonlyMap<string, string>,
  found: Set<string>,
  out: Map<string, string | null>,
  agents?: Map<string, unknown>,
): void {
  if (ledgerLineVerdict(line) === "leave-out") return;
  const row = JSON.parse(line) as { ref?: unknown; inputs?: DecisionInputs };
  if (typeof row.ref !== "string" || found.has(row.ref)) return;
  const expected = wanted.get(row.ref);
  if (expected === undefined || row.inputs === undefined) return;
  if (sha256Canonical(row.inputs) !== expected) return;
  found.add(row.ref);
  agents?.set(row.ref, row.inputs.principal?.brain);
  const hash = row.inputs.dataClasses?.forwardedHash;
  if (typeof hash === "string" && hash !== "") out.set(row.ref, hash);
}

function finishForwardedHashes(
  wanted: ReadonlyMap<string, string>,
  found: ReadonlySet<string>,
  out: Map<string, string | null>,
): Map<string, string | null> {
  for (const ref of wanted.keys()) if (!found.has(ref)) out.set(ref, null);
  return out;
}

function forwardedHashesOf(
  claimsList: readonly DecisionClaims[],
  inputFiles: () => Iterable<string>,
): Map<string, string | null> {
  const wanted = wantedInputsHashes(claimsList);
  const out = new Map<string, string | null>();
  if (wanted.size === 0) return out;
  const found = new Set<string>();
  for (const text of inputFiles()) {
    walkTextLinesSync(text, (line) => {
      noteForwardedHash(line, wanted, found, out);
    });
  }
  return finishForwardedHashes(wanted, found, out);
}

async function forwardedHashesOfAsync(
  claimsList: readonly DecisionClaims[],
  stateDir: string,
  agents?: Map<string, unknown>,
): Promise<Map<string, string | null>> {
  const wanted = wantedInputsHashes(claimsList);
  const out = new Map<string, string | null>();
  if (wanted.size === 0) return out;
  const found = new Set<string>();
  for (const file of logFiles(stateDir, "inputs")) {
    const text = await readBindingText(file.path);
    if (text === null) continue;
    await walkTextLines(rowsOf(text, file), (line) => {
      noteForwardedHash(line, wanted, found, out, agents);
    });
  }
  return finishForwardedHashes(wanted, found, out);
}

function refsOf(claimsList: readonly DecisionClaims[]): Set<string> {
  const refs = new Set<string>();
  for (const claims of claimsList) {
    if (typeof claims.ref === "string") refs.add(claims.ref);
  }
  return refs;
}

function requestHashesOf(claimsList: readonly DecisionClaims[]): Map<string, string> {
  const hashes = new Map<string, string>();
  for (const claims of claimsList) {
    if (typeof claims.ref !== "string") continue;
    if (typeof claims.requestHash !== "string" || claims.requestHash === "") continue;
    hashes.set(claims.ref, claims.requestHash);
  }
  return hashes;
}

function effectsOfLines(lines: readonly string[]): LedgerEffect[] {
  const effects: LedgerEffect[] = [];
  for (const line of lines) {
    if (ledgerLineVerdict(line) === "leave-out") continue;
    effects.push(JSON.parse(line) as LedgerEffect);
  }
  return effects;
}

/**
 * forwardedHash on the inputs row each decision's inputsHash names, keyed by
 * that decision's ref. Same files as `loadDecisionRequestHashesFromDir`.
 * Null when no inputs row on disk hashes to the decision: a row appended
 * after it, or an edited one, does not stand in for it.
 */
export async function loadSignedForwardedHashesFromDir(stateDir: string): Promise<Map<string, string | null>> {
  return forwardedHashesOfAsync(await readDecisionLinesAsync(stateDir), stateDir);
}

/** Decision refs, read the same way `verifyLedger` lists decision files. */
export function loadDecisionRefsFromDir(stateDir: string): Set<string> {
  return refsOf(readDecisionLines(stateDir));
}

/**
 * requestHash on each decision, keyed by that decision's ref.
 * Same files as `loadDecisionRefsFromDir`, still without the ledger lock.
 */
export async function loadDecisionRequestHashesFromDir(stateDir: string): Promise<Map<string, string>> {
  return requestHashesOf(await readDecisionLinesAsync(stateDir));
}

export function loadEffectsFromDir(stateDir: string): LedgerEffect[] {
  return effectsOfLines(readLog(stateDir, "effects").lines);
}

/** One log's rows over all pieces, and how many lines were left out. */
function readLog(stateDir: string, log: "decisions" | "effects"): { lines: string[]; unread: number } {
  const lines: string[] = [];
  let unread = 0;
  for (const file of logFiles(stateDir, log)) {
    const read = splitLedgerLines(rowsOf(readFileIfThere(file.path), file));
    unread += read.unread;
    // Same limit as readDecisionLines: one piece can be larger than a spread allows.
    for (const line of read.lines) lines.push(line);
  }
  return { lines, unread };
}

/** What `verax reconcile` reads from a ledger directory. */
export type ReconcileLedger = {
  effects: LedgerEffect[];
  decisionRefs: Set<string>;
  decisionRequestHashes: Map<string, string>;
  decisionForwardedHashes: Map<string, string | null>;
  /** Empty unless `approvals` was asked for. */
  approvals: ApprovalRow[];
  /** Lines left out for a repeated member name, each physical line once. */
  unreadLines: number;
};

/**
 * The loaders above for a report, with each file read once. A line with a
 * repeated member name is left out and counted once, however many of the
 * maps it would have fed. The loaders above leave the same lines out; the
 * approval path reads those loaders for listing, and stops on the line
 * before it approves.
 */
export function loadReconcileLedgerFromDir(stateDir: string, opts: { approvals?: boolean } = {}): ReconcileLedger {
  // Effects first: a decision is written before its effect, so each effect read here finds its decision.
  const effectLines = readLog(stateDir, "effects");
  const decisionLines = readLog(stateDir, "decisions");
  let unreadLines = effectLines.unread + decisionLines.unread;
  const claims = claimsOfLines(decisionLines.lines);
  const decisionForwardedHashes = forwardedHashesOf(claims, function* () {
    for (const file of logFiles(stateDir, "inputs")) {
      const text = rowsOf(readFileIfThere(file.path), file);
      unreadLines += splitLedgerLines(text).unread;
      yield text;
    }
  });
  let approvals: ApprovalRow[] = [];
  if (opts.approvals === true) {
    const read = loadApprovalLinesFromDir(stateDir);
    unreadLines += read.unread;
    approvals = read.rows;
  }
  return {
    effects: effectsOfLines(effectLines.lines),
    decisionRefs: refsOf(claims),
    decisionRequestHashes: requestHashesOf(claims),
    decisionForwardedHashes,
    approvals,
    unreadLines,
  };
}

/**
 * Match a Sent-style channel export to ledger effects. Cedulon audit()
 * is not called; buckets use that vocabulary (ghost / unsent / outOfScope
 * are the unreconciled classes).
 */
function nearestEffectDtMs(row: ChannelRow, effects: readonly LedgerEffect[]): number | undefined {
  let best: number | undefined;
  for (const effect of effects) {
    const dt = Math.abs(row.occurredAtMs - effect.row.timestampMs);
    if (best === undefined || dt < best) best = dt;
  }
  return best;
}

function asGhost(row: ChannelRow, effects: readonly LedgerEffect[], reason?: string): ChannelRow {
  const dt = nearestEffectDtMs(row, effects);
  const ghost: ChannelRow = { ...row };
  if (dt !== undefined) ghost.nearestEffectDtMs = dt;
  if (reason !== undefined) ghost.reason = reason;
  return ghost;
}

function approvalForEffect(approvals: readonly ApprovalRow[] | undefined, effectRef: string): ApprovalRow | undefined {
  if (!approvals) return undefined;
  return approvals.find((r) => (approvalHasAllow(r) && r.allowRef === effectRef) || r.ref === effectRef);
}

/** The row may lend amount, currency and payee only when it still hashes to the signed request. */
function boundApproval(
  effect: LedgerEffect,
  approvals: readonly ApprovalRow[] | undefined,
  requestHashes: ReadonlyMap<string, string> | undefined,
  forwardedHashes?: ReadonlyMap<string, string | null>,
): ApprovalRow | undefined {
  if (!requestHashes) return undefined;
  const signed = requestHashes.get(effect.row.ref);
  if (typeof signed !== "string" || signed === "") return undefined;
  const snap = approvalForEffect(approvals, effect.row.ref);
  if (!snap) return undefined;
  const signedForwarded = forwardedHashes?.get(snap.ref);
  if (!approvalArgsBound(snap, signed, signedForwarded)) return undefined;
  return snap;
}

function effectAmount(
  effect: LedgerEffect,
  approvals: readonly ApprovalRow[] | undefined,
  requestHashes: ReadonlyMap<string, string> | undefined,
  forwardedHashes?: ReadonlyMap<string, string | null>,
): { amountMinor?: number; currency?: string } {
  const snap = boundApproval(effect, approvals, requestHashes, forwardedHashes);
  if (!snap) return {};
  const args = approvalDispatchArgs(snap);
  const amountMinor = typeof args.amountMinor === "number" ? args.amountMinor : undefined;
  const currency = typeof args.currency === "string" ? args.currency : undefined;
  return { amountMinor, currency };
}

function amountsClose(a?: number, b?: number): boolean {
  if (typeof a !== "number" || typeof b !== "number") return false;
  return Math.abs(a - b) <= 1;
}

/** One side priced and the other not is not a match. Both unpriced (sent) still is. */
function amountGate(
  row: ChannelRow,
  fromSnap: { amountMinor?: number; currency?: string },
): "match" | "unpriced" | "unknown" | "mismatch" {
  const rowPriced = row.amountMinor !== undefined;
  const snapPriced = fromSnap.amountMinor !== undefined;
  if (rowPriced !== snapPriced) return "unknown";
  if (!rowPriced) return "unpriced";
  if (!amountsClose(row.amountMinor, fromSnap.amountMinor)) return "mismatch";
  if (row.currency !== undefined && fromSnap.currency !== undefined && row.currency !== fromSnap.currency) {
    return "mismatch";
  }
  return "match";
}

function descriptorsFor(
  effect: LedgerEffect,
  approvals: readonly ApprovalRow[] | undefined,
  byPayee: Readonly<Record<string, readonly string[]>> | undefined,
  requestHashes: ReadonlyMap<string, string> | undefined,
  forwardedHashes?: ReadonlyMap<string, string | null>,
): readonly string[] | undefined {
  if (!byPayee) return undefined;
  const snap = boundApproval(effect, approvals, requestHashes, forwardedHashes);
  if (!snap) return undefined;
  const payee = approvalDispatchArgs(snap).payee;
  if (typeof payee !== "string") return undefined;
  const stamps = byPayee[payee];
  return stamps && stamps.length > 0 ? stamps : undefined;
}

/**
 * A signed not-run row is not treated as an external event. `:threw` does not
 * mean the tool never ran: `inner` was called and a downstream side effect may
 * have happened. Successful completion was not verified. Ghost classification
 * stays cautious — ref matching must not hide a statement behind either suffix.
 */
function isNotRunEffectClass(effectClass: string): boolean {
  return effectClass.endsWith(":halted") || effectClass.endsWith(":threw");
}

export function reconcile(
  channelRows: readonly ChannelRow[],
  effects: readonly LedgerEffect[],
  opts?: {
    toleranceMs?: number;
    window?: { startMs: number; endMs: number };
    approvals?: readonly ApprovalRow[];
    skipped?: CardCsvSkip[];
    descriptorsByPayee?: Readonly<Record<string, readonly string[]>>;
    /** Effect refs that have a decision. Absent means none: an effect is not a match. */
    decisionRefs?: ReadonlySet<string>;
    /** Effect ref to the requestHash on the signed decision of that ref. */
    decisionRequestHashes?: ReadonlyMap<string, string>;
    /** Approval-row ref to the forwardedHash on that defer's signed inputs. */
    decisionForwardedHashes?: ReadonlyMap<string, string | null>;
  },
): ReconcileReport {
  const toleranceMs = opts?.toleranceMs ?? 60_000;
  const decisionRefs = opts?.decisionRefs ?? new Set<string>();
  const decided = (effect: LedgerEffect): boolean => decisionRefs.has(effect.row.ref);
  const channel = channelRows.length === 0 ? "" : channelRows[0]!.channel;
  const times = channelRows.map((r) => r.occurredAtMs);
  const explicit = opts?.window;
  // No row and no window: nothing says what time the statement is for, and every effect is left over.
  const anyTime = !explicit && times.length === 0;
  const windowStartMs = explicit ? explicit.startMs : anyTime ? 0 : Math.min(...times);
  const windowEndMs = explicit ? explicit.endMs : anyTime ? 0 : Math.max(...times);
  const used = new Set<number>();
  const matched: ReconcileReport["matched"] = [];
  const ghost: ChannelRow[] = [];
  const outOfScope: ChannelRow[] = [];

  for (const row of channelRows) {
    if (row.channel !== channel) {
      throw new Error(`channel-mixed:${row.channel}`);
    }
    if (row.credit === true) {
      outOfScope.push(row);
      continue;
    }
    if (explicit && (row.occurredAtMs < windowStartMs || row.occurredAtMs > windowEndMs)) {
      outOfScope.push(row);
      continue;
    }
    const rowTol = rowToleranceMs(row, toleranceMs);
    const marked = { ...row, toleranceMs: rowTol };
    if (typeof row.ref === "string" && row.ref !== "") {
      const findFor = (ref: string): number =>
        effects.findIndex(
          (e, i) =>
            !used.has(i) &&
            decided(e) &&
            !isNotRunEffectClass(e.row.effectClass) &&
            (e.row.ref === ref ||
              opts?.approvals?.some((a) => a.ref === ref && approvalHasAllow(a) && a.allowRef === e.row.ref)),
        );
      let idx = findFor(row.ref);
      if (idx === -1) {
        // The brain is answered with its own `_ref`, so the statement may carry the raw
        // ref of a scoped defer `<tenantKey>:<raw>`. Taken only when one tenant has it.
        const scoped = [
          ...new Set(
            (opts?.approvals ?? [])
              .filter((a) => a.ref.endsWith(`:${row.ref}`))
              .map((a) => a.ref)
              .filter((ref) => findFor(ref) !== -1),
          ),
        ];
        if (scoped.length > 1) {
          ghost.push(asGhost(marked, effects, "ref-ambiguous"));
          continue;
        }
        if (scoped.length === 1) idx = findFor(scoped[0]!);
      }
      if (idx === -1) {
        ghost.push(asGhost(marked, effects));
        continue;
      }
      const dt = Math.abs(row.occurredAtMs - effects[idx]!.row.timestampMs);
      if (dt > rowTol) {
        ghost.push(asGhost(marked, effects));
        continue;
      }
      const fromSnap = effectAmount(
        effects[idx]!,
        opts?.approvals,
        opts?.decisionRequestHashes,
        opts?.decisionForwardedHashes,
      );
      const gate = amountGate(row, fromSnap);
      if (gate === "unknown") {
        ghost.push(asGhost(marked, effects, "amount-unknown"));
        continue;
      }
      if (gate === "mismatch") {
        ghost.push(asGhost(marked, effects, "amount-mismatch"));
        continue;
      }
      used.add(idx);
      matched.push({
        channel: marked,
        effect: effects[idx]!.row,
        datePrecision: row.datePrecision,
        toleranceMs: rowTol,
      });
      continue;
    }
    let unknownNear = false;
    let descriptorMiss = false;
    const near = effects.findIndex((e, i) => {
      if (used.has(i) || !decided(e) || e.row.effectClass !== row.subject) return false;
      if (Math.abs(row.occurredAtMs - e.row.timestampMs) > rowTol) return false;
      const stamps = descriptorsFor(
        e,
        opts?.approvals,
        opts?.descriptorsByPayee,
        opts?.decisionRequestHashes,
        opts?.decisionForwardedHashes,
      );
      if (stamps) {
        const text = row.descriptor ?? "";
        if (!descriptorHits(text, stamps)) {
          descriptorMiss = true;
          return false;
        }
      }
      const fromSnap = effectAmount(e, opts?.approvals, opts?.decisionRequestHashes, opts?.decisionForwardedHashes);
      const gate = amountGate(row, fromSnap);
      if (gate === "unknown") {
        unknownNear = true;
        return false;
      }
      if (gate === "mismatch") return false;
      return true;
    });
    if (near !== -1) {
      used.add(near);
      matched.push({
        channel: marked,
        effect: effects[near]!.row,
        datePrecision: row.datePrecision,
        toleranceMs: rowTol,
      });
      continue;
    }
    const reason = descriptorMiss
      ? "descriptor-mismatch"
      : unknownNear
        ? "amount-unknown"
        : undefined;
    ghost.push(asGhost(marked, effects, reason));
  }

  const lo = windowStartMs - toleranceMs;
  const hi = windowEndMs + toleranceMs;
  const leftover = effects.filter(
    (e, i) => !used.has(i) && (anyTime || (e.row.timestampMs >= lo && e.row.timestampMs <= hi)),
  );
  const authorizedUnpaid = leftover.filter((e) => e.row.effectClass === "spend").map((e) => e.row);
  const unsent = leftover.filter((e) => e.row.effectClass !== "spend").map((e) => e.row);

  return {
    scope: {
      channel,
      windowStartMs,
      windowEndMs,
      rowCount: channelRows.length,
      ...(opts?.skipped ? { skipped: opts.skipped } : {}),
    },
    matched,
    ghost,
    unsent,
    authorizedUnpaid,
    outOfScope,
  };
}
