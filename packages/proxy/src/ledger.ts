import { createHash, randomBytes } from "node:crypto";
import { open, readFile } from "node:fs/promises";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  openSync,
  readFileSync,
  readSync,
  statSync,
  truncateSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";

/**
 * The open that `appendDurable` and `readLedgerTail` call. Tests that drive
 * the body through the package replace this function; `ledgerFs.open` is the
 * same one.
 */
export const ledgerOpen: { open: typeof open } = {
  open,
};

/** I/O seam so append-cost tests can count rereads without mocking node:fs. */
export const ledgerFs: {
  readFile: typeof readFile;
  readFileSync: typeof readFileSync;
  open: typeof open;
  writeFileAtomic: typeof writeFileAtomic;
} = {
  readFile,
  readFileSync,
  get open() {
    return ledgerOpen.open;
  },
  set open(value: typeof open) {
    ledgerOpen.open = value;
  },
  writeFileAtomic: () => {
    throw new Error("writeFileAtomic is not wired");
  },
};
import { basename, dirname, join, relative } from "node:path";
import { appendBytes, appendLine, makeDirs, syncName, syncNames, writeSynced } from "./append-line.ts";
import { writeFileAtomic } from "./atomic-write.ts";
import { laterWhenLetGo, whenLetGo } from "./file-in-use.ts";

ledgerFs.writeFileAtomic = writeFileAtomic;
import { canonical } from "@cedulon/core";
import { coseToHex, signCoseSign1 } from "@cedulon/cose";
import {
  signEffectExtract,
  type EffectRow,
  type SignedEffectExtract,
} from "@cedulon/effect-extract";
import { readJsonlTail, seekOffsetByTimestamp, type TailVisit } from "./jsonl-tail.ts";
import { effectsEndOf, effectsOf, lineAt, readLedgerPage, type LedgerFile, type LedgerPage, type LedgerPageAsk, type LedgerPageSource } from "./ledger-page.ts";
import {
  copyRel,
  decisionIndexCount,
  DEFAULT_PIECE_MAX_BYTES,
  DEFAULT_PIECE_MAX_ROWS,
  indexFormatPath,
  indexPath,
  indexStampView,
  manifestPath,
  LEGACY_PIECE_ID,
  legacyPieceRow,
  manifestExists,
  newPieceRow,
  nextPieceId,
  parseIndexText,
  overlaps,
  readLedgerManifest,
  requireLedgerPiecePath,
  writeIndexStamp,
  writeLedgerManifest,
  type LedgerIndexLine,
  type LedgerManifest,
  type LedgerPieceRow,
  type StampRange,
  ANY_STAMPS,
  decisionStampsOf,
  effectStampsOf,
  stampsOf,
  withStamp,
} from "./ledger-manifest.ts";
import { repeatedMemberDocument, repeatedMemberLine } from "./ledger-lines.ts";
import { terminalText } from "./policy.ts";
import { tenantKey } from "./tenant.ts";
import type {
  DecisionInputs,
  EffectSigner,
  ExtractWindow,
  Ledger,
  LedgerEffect,
  RecordSigner,
  WitnessClass,
} from "./types.ts";
import type { DecisionKind, SignedDecisionRecord } from "@cedulon/core";
import { sha256Canonical } from "./hash.ts";
import { inputsLogFor } from "./inputs.ts";
import { SerialQueue } from "./serial-queue.ts";
import {
  CLASSIC_PROFILE,
  PROFILE_CHANGED,
  RECORD_SIGNER_MISSING,
  RECORD_SIGNER_TWICE,
  sealDecision,
  type AppendedDecision,
  type DecisionBuild,
  type DecisionEntry,
  type SigningProfile,
} from "./signing-profile.ts";
import { admitLedgerWrites, bindLedgerWriteIdentity, ledgerWritesAdmitted } from "./write-admit.ts";

export type PermissionCheck = "owner-only" | "not checked on this platform";

/** Appends that already hold the ledger queue. Calling the public methods from here deadlocks. */
export type LedgerWriter = {
  signingProfile(): SigningProfile;
  appendDecisionChained(profile: SigningProfile, entry: DecisionEntry, build: DecisionBuild): Promise<AppendedDecision>;
  appendEffect(row: EffectRow, witnessClass: WitnessClass, resultHash?: string, externalReceipt?: SignedEffectExtract): Promise<void>;
  /** True when this call has its one effect row, or one that waits for the disk. */
  hasEffect?(ref: string): boolean;
};

const DEFAULT_WITNESS: WitnessClass = "self";
const LEDGER_UNSETTLED = "ledger-unsettled: a line that did not reach the disk could not be taken out of its file; open the ledger again";

function lineOf(value: unknown): string {
  return `${canonical(value)}\n`;
}

function errorCode(err: unknown): string {
  const code = (err as { code?: unknown }).code;
  return typeof code === "string" && code !== "" ? code : "UNKNOWN";
}

function warnLedger(what: "index stamp not written" | "index repair unreadable" | "copy not completed", path: string, err: unknown): void {
  process.stderr.write(`verax-ledger: ${what} ${terminalText(path)}: ${terminalText(errorCode(err))}\n`);
}

function cleanupFailureText(err: unknown): string {
  try {
    const code =
      err !== null && typeof err === "object" && "code" in err ? (err as { code?: unknown }).code : undefined;
    const message = err instanceof Error ? err.message : typeof err === "string" ? err : String(err);
    if (typeof code === "string" && code !== "" && !message.includes(code)) return `${code} ${message}`;
    return message === "" ? "fault" : message;
  } catch {
    return "fault";
  }
}

function noteCleanupFailure(what: string, err: unknown): void {
  try {
    // console.error drops a failed stderr write, including an 'error' that
    // arrives after write() returns. The load error stays the one thrown.
    console.error(`verax: cleanup failed ${terminalText(what)}: ${terminalText(cleanupFailureText(err))}`);
  } catch {
    // A failed note must not replace the load error.
  }
}

/** Catch a throw and a rejected promise. The caller still throws the load error. */
function guardCleanup(what: string, run: () => unknown): void {
  try {
    void Promise.resolve(run()).catch((err: unknown) => {
      noteCleanupFailure(what, err);
    });
  } catch (err) {
    noteCleanupFailure(what, err);
  }
}

function parseJsonl<T>(text: string): T[] {
  const rows: T[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    rows.push(JSON.parse(line) as T);
  }
  return rows;
}

/** The rows of a file, up to the byte `end`. */
async function readJsonl<T>(dir: string, path: string, end: number): Promise<T[]> {
  let text: string;
  try {
    text = (await ledgerFs.readFile(path)).subarray(0, end).toString("utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  // JSON.parse would keep the last value of a repeated member. The open already
  // stopped on that line; a read while the ledger is serving stops the same way.
  assertJsonlLines(dir, path, text);
  return parseJsonl<T>(text);
}

/** A ledger line or ledger JSON file repeated a member name. The message is the error name. */
export class LedgerRepeatedMemberError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LedgerRepeatedMemberError";
  }
}

function ledgerRel(dir: string, path: string): string {
  return relative(dir, path).replaceAll("\\", "/");
}

function assertJsonlLines(dir: string, path: string, text: string): void {
  const line = repeatedMemberLine(text);
  if (line !== null) {
    throw new LedgerRepeatedMemberError(`ledger-line-repeated-member:${ledgerRel(dir, path)}:${line}`);
  }
}

/**
 * One JSON file, not a line. A missing file, or a path that cannot be read
 * as a file, is not a repeated member: the reader that already owns that
 * path still decides. A directory where the stamp should be is that case.
 */
function assertJsonDocument(dir: string, path: string): void {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return;
  }
  if (repeatedMemberDocument(text)) {
    throw new LedgerRepeatedMemberError(`ledger-manifest-repeated-member:${ledgerRel(dir, path)}`);
  }
}

function readJsonlSync<T>(dir: string, path: string): T[] {
  try {
    const text = ledgerFs.readFileSync(path, "utf8");
    assertJsonlLines(dir, path, text);
    return parseJsonl<T>(text);
  } catch (err) {
    if (err instanceof LedgerRepeatedMemberError) throw err;
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
}

/**
 * A ledger file read from its end through the same seam the reads above use,
 * so a test can count what a window costs.
 */
export function readLedgerTail<T>(
  path: string,
  visit: (row: T) => TailVisit,
  chunkBytesOrOpts?: number | { chunkBytes?: number; endOffset?: number; leftOut?: (line: string, start: number) => void },
): Promise<T[]> {
  const opts =
    chunkBytesOrOpts === undefined
      ? {}
      : typeof chunkBytesOrOpts === "number"
        ? { chunkBytes: chunkBytesOrOpts }
        : chunkBytesOrOpts;
  return readJsonlTail<T>(path, visit, { open: ledgerFs.open, ...opts });
}

/** A piece as one read of a window finds it: its stamps, and the bytes of its file that may be read. */
type PieceNow = { piece: LedgerPieceRow; stamps: StampRange; end: number };

/**
 * The rows of one piece's file stamped in [fromMs, toMs), read from its end.
 * `stamps` says how far the clock went back in it, and so where a read may
 * begin and stop: a row stands after another and is stamped at most `backMs`
 * before it. `leftOut` names each line the walk left out for a repeated member.
 */
async function readPieceWindow<T>(
  dir: string,
  file: LedgerFile,
  { piece, stamps, end }: PieceNow,
  fromMs: number,
  toMs: number,
  tsOf: (row: T) => number,
  take: () => "take" | "stop",
): Promise<{ rows: T[]; leftOut: string[] }> {
  const path = requireLedgerPiecePath(dir, piece[file]);
  // No row that stands after one stamped this late is in the window.
  const past = toMs + stamps.backMs;
  const endOffset =
    past <= stamps.maxMs
      ? await seekOffsetByTimestamp(path, past, tsOf, { open: ledgerFs.open, endOffset: end, leftOut: () => undefined })
      : end;
  const leftOut: string[] = [];
  const rows = await readLedgerTail<T>(
    path,
    (row) => {
      const ts = tsOf(row);
      if (ts >= toMs) return "skip";
      // No row that stands before this one is stamped later than `ts + backMs`.
      if (ts < fromMs) return ts + stamps.backMs < fromMs ? "stop" : "skip";
      return take();
    },
    { endOffset, leftOut: (_line, start) => void leftOut.push(lineAt(piece, start)) },
  );
  return { rows, leftOut };
}

/** How much of an index to scan, from the end, while looking for its last newline. */
const INDEX_TAIL_CHUNK = 64 * 1024;

/**
 * A crash can stop a write after the last newline and leave a torn fragment.
 * On open, before the file is read: if nothing follows that newline, leave
 * the file; if those bytes parse as a JSON object, the line was complete and
 * only its newline was lost, so append one; otherwise cut back to just after
 * the last newline, or to empty when the file has none. A complete line is
 * never cut. In the index, the count rule rebuilds a missing decision line,
 * and the active-piece repair writes a missing effect line.
 *
 * No caller was told that a torn line of a log is safe, and its call did not
 * go on. The bytes are still evidence: with `keep` they go to `<file>.torn`,
 * and reach the disk there, before they are cut, and one line on stderr says
 * so. A stop between the two leaves them in both, never in neither.
 *
 * `owned` throws when the lock is another's by now: the file is then in use.
 * It is asked before each of the two is written.
 *
 * Not done on append. The last bytes may be another append, still in flight,
 * and cutting them would drop a line that was about to finish.
 */
export function settleTail(path: string, owned: () => void, keep?: "keep"): void {
  let fd: number;
  try {
    fd = whenLetGo(`open ${path}`, () => openSync(path, "r+"));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  try {
    const size = fstatSync(fd).size;
    const tailAt = size === 0 ? 0 : findLastNewline(fd, size) + 1;
    if (tailAt < size) {
      const tail = readExact(fd, tailAt, size - tailAt);
      const whole = isJsonObject(tail);
      owned();
      if (!whole && keep) keepTorn(path, tail);
      owned();
      if (whole) writeSync(fd, Buffer.from([0x0a]), 0, 1, size);
      else ftruncateSync(fd, tailAt);
      fsyncSync(fd);
    }
    unsettledFiles.delete(path);
  } finally {
    closeSync(fd);
  }
}

/**
 * Makes the evidence copy of a file whole. A process that ended between a row and its copy left the copy short, and up
 * to 0.13.1 the rows of the next start went behind that gap. The copy is written when it says nothing that would be lost:
 * each row it has stands in the file, in the same order. Any other copy is left for `verax doctor` to name.
 *
 * `owned` throws when the lock is another's by now. It is asked before the copy is written. A closed piece has `rows`
 * lines, and a file with fewer is not copied; up to 0.13.1 a row whose copy failed was not among those counted. The copy
 * of a closed piece is gone when somebody took it away. One as long as its file is not read at every start: it is on the
 * disk before the piece is closed.
 *
 * What kept the copy from being read is returned: it may say something of its own, and the ledger opens without it.
 */
function mendCopy(path: string, copy: string, owned: () => void, rows?: number): unknown {
  const sizeOf = (file: string): number | undefined => statSync(file, { throwIfNoEntry: false })?.size;
  const size = sizeOf(path);
  let had = Buffer.alloc(0);
  try {
    const there = sizeOf(copy);
    if (rows === undefined ? sameBytes(path, copy) : there === undefined || there === size) return null;
    if (there !== undefined) had = whenLetGo(`read ${copy}`, () => readFileSync(copy));
  } catch (err) {
    return err;
  }
  const whole = size === undefined ? Buffer.alloc(0) : readFileSync(path);
  if (rows !== undefined && rowsIn(whole) < rows) return null;
  const known = inFile(had, whole);
  if (known === null) return null;
  owned();
  makeDirs(dirname(copy));
  if (known.torn.length > 0) {
    keepTorn(copy, Buffer.concat(known.torn), known.torn.length);
    owned();
  }
  if (rows !== undefined) {
    // No start would find what a power cut left of bytes that were only added.
    writeFileAtomic(copy, whole);
  } else {
    // A stop between the two leaves a copy that is the beginning of its file, and the next start adds the rest.
    if (known.same < had.length) whenLetGo(`cut ${copy}`, () => truncateSync(copy, known.same));
    appendBytes(copy, whole.subarray(known.same));
  }
  if (known.lacks > 0) process.stderr.write(`verax-ledger: ${terminalText(copy)} lacked ${known.lacks} line(s) of ${basename(path)}; they were added\n`);
  return null;
}

/**
 * What a copy has of its file: up to which byte it is the beginning of the file, its lines that are no rows, and how many
 * rows it lacks. Null when a row of it does not stand in the file, or not in this order.
 */
function inFile(copy: Buffer, file: Buffer): { same: number; torn: Buffer[]; lacks: number } | null {
  const rows = linesOf(file);
  const torn: Buffer[] = [];
  let [same, next, found, begins] = [0, 0, 0, true];
  for (const line of linesOf(copy)) {
    // The last one can lack its line end alone, and is a row of the file all the same.
    const full = line.at(-1) === 0x0a ? line : Buffer.concat([line, Buffer.from("\n")]);
    begins &&= next < rows.length && full.equals(rows[next]!);
    if (begins) same += line.length;
    else if (!isJsonObject(line)) {
      torn.push(full);
      continue;
    }
    while (next < rows.length && !full.equals(rows[next]!)) next += 1;
    if (next === rows.length) return null;
    next += 1;
    found += 1;
  }
  return { same, torn, lacks: rows.length - found };
}

/** The lines of a file, each with its line end. */
function linesOf(bytes: Buffer): Buffer[] {
  const lines: Buffer[] = [];
  for (let at = 0; at < bytes.length; ) {
    const end = bytes.indexOf(0x0a, at) + 1 || bytes.length;
    lines.push(bytes.subarray(at, end));
    at = end;
  }
  return lines;
}

/** Whether two files hold the same. One that is not there holds nothing. */
function sameBytes(one: string, other: string): boolean {
  const sizeOf = (path: string): number => statSync(path, { throwIfNoEntry: false })?.size ?? 0;
  const size = sizeOf(one);
  if (size !== sizeOf(other)) return false;
  if (size === 0) return true;
  const open = (path: string): number => whenLetGo(`open ${path}`, () => openSync(path, "r"));
  const first = open(one);
  try {
    const second = open(other);
    try {
      for (let at = 0; at < size; at += COMPARED_AT_ONCE) {
        const length = Math.min(COMPARED_AT_ONCE, size - at);
        if (!readExact(first, at, length).equals(readExact(second, at, length))) return false;
      }
      return true;
    } finally {
      closeSync(second);
    }
  } finally {
    closeSync(first);
  }
}
const COMPARED_AT_ONCE = 64 * 1024;

/** Counted as the readers do, who pass over an empty line. */
const rowsIn = (bytes: Buffer): number => bytes.reduce((n, byte, i) => n + Number(byte === 0x0a && i > 0 && bytes[i - 1] !== 0x0a), 0);

/** Whether the file is `size` bytes long and what stands in it from `at` on is a beginning of `line`, or nothing. */
function endsInPartOf(path: string, at: number, size: number, line: Buffer): boolean {
  if (size <= at || size > at + line.length) return size === at;
  const fd = whenLetGo(`open ${path}`, () => openSync(path, "r"));
  try {
    return readExact(fd, at, size - at).equals(line.subarray(0, size - at));
  } finally {
    closeSync(fd);
  }
}

/** Puts a last line that was never finished, or `lines` lines that are no rows, into `<path>.torn`. */
function keepTorn(path: string, torn: Buffer, lines?: number): void {
  // The bytes are whatever stood in the file: never into a file that a link of this name points to. Windows has no
  // such flag, and asks for an administrator before a link is made.
  const fd = openSync(`${path}.torn`, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    writeFileSync(fd, lines === undefined ? Buffer.concat([torn, Buffer.from("\n")]) : torn);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  syncName(`${path}.torn`);
  const [what, why] = lines === undefined ? ["the last line", "was never finished; it was"] : [`${lines} line(s)`, "are no rows; they were"];
  process.stderr.write(`verax-ledger: ${what} of ${terminalText(path)} ${why} moved to ${terminalText(basename(path))}.torn\n`);
}

function findLastNewline(fd: number, size: number): number {
  const chunk = Buffer.alloc(Math.min(INDEX_TAIL_CHUNK, size));
  let end = size;
  while (end > 0) {
    const start = Math.max(0, end - chunk.length);
    const n = end - start;
    const got = readSync(fd, chunk, 0, n, start);
    if (got !== n) throw new Error("index-tail-short-read");
    for (let i = got - 1; i >= 0; i -= 1) {
      if (chunk[i] === 0x0a) return start + i;
    }
    end = start;
  }
  return -1;
}

function readExact(fd: number, at: number, len: number): Buffer {
  const buf = Buffer.alloc(len);
  let filled = 0;
  while (filled < len) {
    const got = readSync(fd, buf, filled, len - filled, at + filled);
    if (got === 0) throw new Error("index-tail-short-read");
    filled += got;
  }
  return buf;
}

function isJsonObject(buf: Buffer): boolean {
  let parsed: unknown;
  try {
    parsed = JSON.parse(buf.toString("utf8"));
  } catch {
    return false;
  }
  return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed);
}

/** The index bytes `settleTail` would leave, without touching the file. */
function previewSettledIndex(buf: Buffer): Buffer {
  if (buf.length === 0) return buf;
  let lastNl = -1;
  for (let i = buf.length - 1; i >= 0; i -= 1) {
    if (buf[i] === 0x0a) {
      lastNl = i;
      break;
    }
  }
  const tailAt = lastNl + 1;
  if (tailAt === buf.length) return buf;
  const tail = buf.subarray(tailAt);
  if (isJsonObject(tail)) {
    const out = Buffer.allocUnsafe(buf.length + 1);
    buf.copy(out, 0, 0, buf.length);
    out[buf.length] = 0x0a;
    return out;
  }
  return Buffer.from(buf.subarray(0, tailAt));
}

/** Files that end in a line that could not be finished and not be taken out. Opening the ledger settles them. */
const unsettledFiles = new Set<string>();

/** True when a line that was refused may stand at the end of this file all the same. */
export const isUnsettled = (path: string): boolean => unsettledFiles.has(path);

/** Nothing is written behind such a line. */
export function requireSettled(path: string): void {
  if (isUnsettled(path)) throw new Error(LEDGER_UNSETTLED);
}

const CHANGED = "is not as it was left";

/** Something this ledger has to write, and what has to be written after it. */
type Step = () => Promise<Step[] | void> | Step[] | void;

export type AppendOpts = {
  /** Called when the line is safe, before anything else can fail. */
  onDurable?: () => void;
  /** Called with the place where the line begins, before it is written. */
  begins?: (at: number) => void;
  /** Throws when the file is no longer this writer's to cut. */
  owned?: (() => void) | undefined;
};

/** A full disk can take a part of a line and report no fault but the count. */
function requireTaken(bytesWritten: number, of: number): void {
  if (bytesWritten !== of) throw Object.assign(new Error(`ledger-short-write:${bytesWritten}/${of}`), { code: "ENOSPC" });
}

/**
 * One line at the end of a log: safe on the disk, or not in the file. A full
 * disk can take half a line, and after a sync that failed nobody can say what
 * the disk holds, so such a line is taken out again. The next line would else
 * stand behind a torn one. When it cannot be taken out, nothing more is
 * written behind it. One writer at a time.
 *
 * On Windows nobody can write to a file while a program reads it that shares
 * it for reading only, as `copy` does.
 */
export async function appendDurable(path: string, line: string, opts: AppendOpts = {}): Promise<void> {
  requireSettled(path);
  const fh = await laterWhenLetGo(() => ledgerFs.open(path, "a"));
  try {
    const size = statSync(path).size;
    // A power cut could lose a new file, and all that was added to it. The first line waits for the name.
    if (size === 0) syncName(path);
    const end = size + Buffer.byteLength(line);
    opts.begins?.(size);
    try {
      requireTaken((await fh.write(line)).bytesWritten, end - size);
      await fh.sync();
    } catch (err) {
      if (!(await takeBack(path, size, end, opts.owned))) unsettledFiles.add(path);
      throw err;
    }
    opts.onDurable?.();
  } finally {
    // The line is safe or gone by now, whatever the close says.
    await fh.close().catch(() => undefined);
  }
}

/** Cuts the file back to `size`. False when that is not known to have worked. */
async function takeBack(path: string, size: number, end: number, owned?: () => void): Promise<boolean> {
  try {
    const fh = await laterWhenLetGo(() => ledgerFs.open(path, "r+"));
    try {
      // Looked at and cut in one step. With a lock that changed hands, what stands there can be the new owner's.
      const now = fstatSync(fh.fd).size;
      if (now < size || now > end) return false;
      owned?.();
      ftruncateSync(fh.fd, size);
      await fh.sync();
    } finally {
      await fh.close().catch(() => undefined);
    }
    return true;
  } catch {
    return false;
  }
}

function assertDirPrivate(dir: string): PermissionCheck {
  if (process.platform === "win32") {
    // Stated, not a silent pass: Windows ACL is not measured here.
    return "not checked on this platform";
  }
  const mode = statSync(dir).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(`ledger-dir-not-private:${mode.toString(8)}`);
  }
  return "owner-only";
}

function ensureLedgerDir(dir: string): PermissionCheck {
  makeDirs(dir);
  return assertDirPrivate(dir);
}

export type RemoteWitnessSign = (
  row: EffectRow,
  resultHash: string | undefined,
) => Promise<Pick<LedgerEffect, "receipt" | "attestation" | "witnessClass"> | null>;

export function signEffectAttestation(
  row: EffectRow,
  witnessClass: WitnessClass,
  resultHash: string | undefined,
  signer: EffectSigner,
): Pick<LedgerEffect, "receipt" | "attestation"> {
  return signedEffectFields(row, witnessClass, resultHash, signer);
}

function signedEffectFields(
  row: EffectRow,
  witnessClass: WitnessClass,
  resultHash: string | undefined,
  signer: EffectSigner | undefined,
): Pick<LedgerEffect, "receipt" | "attestation"> {
  if (!signer) return {};
  const clean = asEffectRow(row);
  const receiving = receivingSessionOf(row);
  const receipt = signEffectExtract(
    {
      deciderId: "verax-proxy",
      channelId: "verax-body",
      windowStartMs: clean.timestampMs,
      windowEndMs: clean.timestampMs + 1,
      effects: [clean],
    },
    signer.privateKeyPem,
    signer.publicKeyPem,
  );
  const payload = Buffer.from(
    canonical({
      ref: clean.ref,
      effectHash: clean.effectHash,
      witnessClass,
      resultHash: resultHash ?? null,
      ...(receiving ? { session: receiving.jti, sessionId: receiving.sessionId } : {}),
    }),
    "utf8",
  );
  const attestation = {
    coseHex: coseToHex(signCoseSign1(payload, signer.privateKeyPem, "application/json")),
  };
  return { receipt, attestation };
}

function asEffectRow(row: EffectRow): EffectRow {
  return {
    ref: row.ref,
    effectHash: row.effectHash,
    effectClass: row.effectClass,
    timestampMs: row.timestampMs,
    ...(row.actor !== undefined ? { actor: row.actor } : {}),
  };
}

function receivingSessionOf(row: EffectRow): { jti: string; sessionId: string } | undefined {
  const extra = (row as EffectRow & { receivingSession?: { jti?: unknown; sessionId?: unknown } }).receivingSession;
  if (!extra || typeof extra.jti !== "string" || extra.jti === "") return undefined;
  if (typeof extra.sessionId !== "string" || extra.sessionId === "") return undefined;
  return { jti: extra.jti, sessionId: extra.sessionId };
}

function asStoredEffect(
  row: EffectRow,
  witnessClass: WitnessClass,
  resultHash: string | undefined,
  signer: EffectSigner | undefined,
  externalReceipt?: SignedEffectExtract,
): LedgerEffect {
  if (witnessClass === "third-party") {
    // The downstream signed only the extract: resultHash is stored but unattested.
    return { row: structuredClone(row), witnessClass, ...(externalReceipt ? { receipt: externalReceipt } : {}),
      ...(resultHash !== undefined ? { resultHash } : {}) };
  }
  const stored: LedgerEffect = {
    row: asEffectRow(row),
    witnessClass,
    ...signedEffectFields(row, witnessClass, resultHash, signer),
  };
  if (resultHash !== undefined) stored.resultHash = resultHash;
  const receiving = receivingSessionOf(row);
  if (receiving) stored.receivingSession = receiving;
  return stored;
}

/** Slim index row. The Ledger interface stays closed. */
export type DecisionIndexRow = {
  ref: string;
  requestHash: string;
  decision: DecisionKind;
  reasonCode: string;
  subject: string;
  policyHash: string;
  timestampMs: number;
  /** Absent when the record has none, or the index line predates 0.8.0. */
  inputsHash?: string;
};

export type ResolutionHit = { ref: string; kind: "allow" | "expired" };

/**
 * True when two tenant aliases of `ref` point at different decision rows.
 * A key is an alias only when it is not the row's own ref: a scoped ref
 * `tenant:shown` is someone else's decision, not an alias of `shown`.
 */
function aliasesDisagree(byRef: Map<string, DecisionIndexRow>, ref: string): boolean {
  let first: DecisionIndexRow | undefined;
  for (const [key, row] of byRef) {
    if (row.ref !== ref || key === ref) continue;
    if (first === undefined) first = row;
    else if (first.inputsHash !== row.inputsHash || first.timestampMs !== row.timestampMs) return true;
  }
  return false;
}

/**
 * Whether the in-memory ref index shows two principals for this ref.
 * Null when the ledger has no index; the caller then reads the decision log.
 */
export function indexedHoldAmbiguous(ledger: Ledger, ref: string): boolean | null {
  const extra = ledger as Ledger & LedgerIndex;
  if (typeof extra.ambiguousHold !== "function") return null;
  return extra.ambiguousHold(ref);
}

function indexRowOf(signed: SignedDecisionRecord): DecisionIndexRow | null {
  if (typeof signed.claims.ref !== "string") return null;
  return {
    ref: signed.claims.ref,
    requestHash: signed.claims.requestHash,
    decision: signed.claims.decision,
    reasonCode: signed.claims.reasonCode,
    subject: signed.claims.subject,
    policyHash: signed.claims.policyHash,
    timestampMs: signed.claims.timestampMs,
    ...(typeof signed.claims.inputsHash === "string" ? { inputsHash: signed.claims.inputsHash } : {}),
  };
}

function resolutionKindOf(row: DecisionIndexRow): ResolutionHit["kind"] | null {
  if (row.decision === "allow") return "allow";
  if (row.reasonCode === "expired") return "expired";
  return null;
}

/** The records that are found again by the digest they are about, not by their ref. */
const FOUND_BY_REQUEST: ReadonlySet<string> = new Set(["spend-reauth-required", "approval-taken-up"]);

function noteRequest(map: Map<string, string>, row: DecisionIndexRow): void {
  if (!FOUND_BY_REQUEST.has(row.reasonCode)) return;
  const key = `${row.reasonCode} ${row.requestHash}`;
  if (!map.has(key)) map.set(key, row.ref);
}

function noteCounted(times: number[], row: DecisionIndexRow): void {
  // A halt or resume is not a tool call. Counting it would spend the rate budget on the switch.
  // A halt, a resume, or a session-taint clear is not a tool call. Counting it
  // would spend the rate budget on the operator's command.
  if (row.reasonCode === "operator-halt" || row.reasonCode === "operator-resume" || row.reasonCode === "taint-cleared") {
    return;
  }
  if (row.decision === "allow" || row.decision === "defer") times.push(row.timestampMs);
}

/**
 * The signing seam's configuration, given once when a ledger is opened. The
 * record key lives here and nowhere else: no writer hands a key to the seam.
 */
export type LedgerSigningOpts = {
  /** Signs every decision record this ledger appends. Absent: a ledger that reads, and refuses to append a decision. */
  recordSigner?: RecordSigner;
};

/** The seam's own copy of the record key, so a later change to the caller's object does not reach it. */
function copyRecordSigner(signer: RecordSigner | undefined): RecordSigner | null {
  if (!signer) return null;
  return Object.freeze({ publicKeyPem: signer.publicKeyPem, privateKeyPem: signer.privateKeyPem });
}

/**
 * The seam's own copy of what a writer hands it. The inputs are checked against
 * their hash, written and indexed at three moments with waits between them; a
 * caller that changes its object in the meantime does not change the row.
 */
function ownEntry(entry: DecisionEntry): DecisionEntry {
  const { ref, inputs, inputsHash, inputsLog } = entry;
  return { ref, inputs: structuredClone(inputs), inputsHash, ...(inputsLog ? { inputsLog } : {}) };
}

/**
 * Runs `fn` with a writer that takes one append at a time. A second one begun
 * before the first has ended would be built on the same tail, and one begun from
 * inside the first would wait for itself: both are refused and write nothing.
 * The turn ends once `fn` is seen to have settled and the append then running has
 * ended; the writer is refused after that, when the queue may be another turn's.
 */
async function inOneTurn<T>(fn: (writer: LedgerWriter) => Promise<T>, writer: LedgerWriter): Promise<T> {
  let over = false;
  let busy = false;
  let running: Promise<void> = Promise.resolve();
  const one = async <R>(append: () => Promise<R>): Promise<R> => {
    if (over) throw new Error("ledger-turn-over");
    if (busy) throw new Error("ledger-turn-busy");
    busy = true;
    try {
      const result = append();
      running = result.then(
        () => undefined,
        () => undefined,
      );
      return await result;
    } finally {
      busy = false;
    }
  };
  try {
    return await fn({
      signingProfile: () => writer.signingProfile(),
      appendDecisionChained: (profile, entry, build) => one(() => writer.appendDecisionChained(profile, entry, build)),
      appendEffect: (row, witnessClass, resultHash, externalReceipt) =>
        one(() => writer.appendEffect(row, witnessClass, resultHash, externalReceipt)),
      hasEffect: (ref) => writer.hasEffect!(ref),
    });
  } finally {
    over = true;
    await running;
  }
}

export class MemoryLedger implements Ledger {
  readonly permissionCheck: PermissionCheck = "owner-only";
  effectSigner?: EffectSigner;
  readonly #recordSigner: RecordSigner | null;
  private readonly _decisions: SignedDecisionRecord[] = [];
  private readonly _effects: LedgerEffect[] = [];
  private readonly byRef = new Map<string, DecisionIndexRow>();
  private readonly resolvedBy = new Map<string, ResolutionHit>();
  private readonly byRequest = new Map<string, string>();
  private readonly countedAt: number[] = [];
  countsReadable = true;
  private readonly q = new SerialQueue();

  constructor(opts?: LedgerSigningOpts) {
    bindLedgerWriteIdentity(this);
    this.#recordSigner = copyRecordSigner(opts?.recordSigner);
  }

  lookupByRef(ref: string): DecisionIndexRow | null {
    return this.byRef.get(ref) ?? null;
  }

  ambiguousHold(ref: string): boolean {
    return aliasesDisagree(this.byRef, ref);
  }

  noteTenantRef(key: string, ref: string): void {
    const row = this.byRef.get(ref);
    if (row) this.byRef.set(`${key}:${ref}`, row);
  }

  lookupResolvedBy(deferRef: string): ResolutionHit | null {
    return this.resolvedBy.get(deferRef) ?? null;
  }

  noteResolution(deferRef: string, hit: ResolutionHit): void {
    this.resolvedBy.set(deferRef, hit);
  }

  lookupByRequest(reasonCode: string, requestHash: string): string | null {
    return this.byRequest.get(`${reasonCode} ${requestHash}`) ?? null;
  }

  countedTimes(): number[] {
    return this.countedAt;
  }

  hasPrimaryEffect(ref: string): boolean {
    return this._effects.some((e) => e.row.ref === ref && e.row.effectClass !== "duplicate-effect");
  }

  /** The profile of the next record. Every ledger is classic until a transition exists. */
  signingProfile(): SigningProfile {
    return CLASSIC_PROFILE;
  }

  async appendDecisionChained(
    profile: SigningProfile,
    entry: DecisionEntry,
    build: DecisionBuild,
  ): Promise<AppendedDecision> {
    return this.q.enqueue(() => this.appendDecisionChainedUnlocked(profile, entry, build));
  }

  /** The same order as `FileLedger`'s seam: check, tail, build, sign, inputs row, record. */
  private async appendDecisionChainedUnlocked(
    profile: SigningProfile,
    entry: DecisionEntry,
    build: DecisionBuild,
  ): Promise<AppendedDecision> {
    if (profile !== this.signingProfile()) throw new Error(PROFILE_CHANGED);
    const signer = this.#recordSigner;
    if (!signer) throw new Error(RECORD_SIGNER_MISSING);
    const own = ownEntry(entry);
    const last = this._decisions[this._decisions.length - 1];
    const signed = sealDecision(profile, signer, own, last ? profile.identity(last) : null, build);
    await (own.inputsLog ?? inputsLogFor(this)).append(own.ref, own.inputs, own.inputsHash);
    this._decisions.push(signed);
    const row = indexRowOf(signed);
    if (row) {
      this.byRef.set(row.ref, row);
      noteRequest(this.byRequest, row);
      noteCounted(this.countedAt, row);
    }
    return { ref: own.ref, recordHash: profile.identity(signed), profile };
  }

  /** One turn of this ledger's queue: read a cursor and append without a second writer seeing the same cursor. */
  async exclusive<T>(fn: (writer: LedgerWriter) => Promise<T>): Promise<T> {
    return this.q.enqueue(() =>
      inOneTurn(fn, {
        signingProfile: () => this.signingProfile(),
        appendDecisionChained: (profile, entry, build) => this.appendDecisionChainedUnlocked(profile, entry, build),
        appendEffect: (row, witnessClass, resultHash, externalReceipt) => this.appendEffectUnlocked(row, witnessClass, resultHash, externalReceipt),
        hasEffect: (ref) => this.hasPrimaryEffect(ref),
      }),
    );
  }

  async appendEffect(row: EffectRow, witnessClass: WitnessClass = DEFAULT_WITNESS, resultHash?: string, externalReceipt?: SignedEffectExtract): Promise<void> {
    return this.q.enqueue(async () => this.appendEffectUnlocked(row, witnessClass, resultHash, externalReceipt));
  }

  private async appendEffectUnlocked(
    row: EffectRow,
    witnessClass: WitnessClass,
    resultHash?: string,
    externalReceipt?: SignedEffectExtract,
  ): Promise<void> {
    const existing = this._effects.find((e) => e.row.ref === row.ref && e.row.effectClass !== "duplicate-effect");
    if (existing && row.effectClass !== "duplicate-effect") {
      this._effects.push(
        asStoredEffect(
          {
            ref: row.ref,
            effectHash: sha256Canonical({ refused: "duplicate-effect", ref: row.ref }),
            effectClass: "duplicate-effect",
            timestampMs: row.timestampMs,
            actor: row.actor,
          },
          DEFAULT_WITNESS,
          resultHash,
          this.effectSigner,
        ),
      );
      throw new Error(`duplicate-effect:${row.ref}`);
    }
    this._effects.push(asStoredEffect(row, witnessClass, resultHash, this.effectSigner, externalReceipt));
  }

  async decisions(): Promise<SignedDecisionRecord[]> {
    return [...this._decisions];
  }

  async effects(): Promise<LedgerEffect[]> {
    return [...this._effects];
  }

  async lastDecisionHash(): Promise<string | null> {
    const last = this._decisions[this._decisions.length - 1];
    return last ? this.signingProfile().identity(last) : null;
  }

  async exportExtract(window: ExtractWindow, signer: EffectSigner): Promise<SignedEffectExtract> {
    return signWindow(this._effects, window, signer);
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

/** The kernel's id for this boot on Linux; null elsewhere or when unreadable. */
export function currentBootId(): string | null {
  if (process.platform !== "linux") return null;
  try {
    const id = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    return id === "" ? null : id;
  } catch {
    return null;
  }
}

export type LockHolder = { pid: number; startedAt: number; bootId?: string; token?: string; beatMs?: number };

/** How often a held lock is touched. A reader watches for five beats before it calls a lock still. */
export const LOCK_BEAT_MS = 2000;
const LOCK_WATCH_BEATS = 5;

/** Tokens of the locks this process wrote: the only way it knows a lock naming its pid is its own. */
const ownLockTokens = new Set<string>();

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Watches a lock file for five of its beats and says whether its holder
 * touched it. Only a change is read, never a time, so a clock that stepped
 * and a pid from another container cannot mislead it.
 */
export function watchLock(lockPath: string, beatMs: number, sleep: (ms: number) => void = sleepSync): "moving" | "still" | "gone" {
  const mtime = (): number | null => {
    try {
      return statSync(lockPath).mtimeMs;
    } catch {
      return null;
    }
  };
  const first = mtime();
  if (first === null) return "gone";
  const step = Math.max(10, Math.min(250, Math.floor(beatMs / 2)));
  for (let waited = 0; waited < beatMs * LOCK_WATCH_BEATS; waited += step) {
    sleep(step);
    const now = mtime();
    if (now === null) return "gone";
    if (now !== first) return "moving";
  }
  return "still";
}

/**
 * Whether the lock on disk still has a holder. A lock that records a beat
 * and is seen to move is held, whatever pid it names. Stillness alone proves
 * nothing: a live body can miss its beats while a long synchronous call holds
 * it. So a lock that does not move, like one from a version that did not
 * beat, is then judged by its pid and start time, and is stale only when
 * that says so too. "quiet" is the case in between: a beating lock that did
 * not move while its pid is alive. That is a frozen body, or a dead one whose
 * pid another process now has, and nothing on disk tells the two apart.
 */
export function lockState(lockPath: string, lock: LockHolder): "held" | "quiet" | "stale" | "gone" {
  if (lock.token !== undefined && ownLockTokens.has(lock.token)) return "held";
  let still = false;
  if (lock.beatMs !== undefined) {
    const seen = watchLock(lockPath, lock.beatMs);
    if (seen === "moving") return "held";
    if (seen === "gone") return "gone";
    still = true;
  }
  if (!lockHolderAlive(lock)) return "stale";
  return still ? "quiet" : "held";
}

/**
 * Whether the process a lock names can still be the one that wrote it. A
 * live pid is not enough: a container restarted on the same volume runs the
 * body as PID 1 again, and a host that rebooted hands pids out again. So a
 * lock is not held when its pid is dead, when it names this process but was
 * written before this process started, or when it records a boot other than
 * this one. Nothing here takes a lock over; it only says it is stale.
 */
export function lockHolderAlive(lock: LockHolder, bootId: string | null = currentBootId()): boolean {
  if (!Number.isFinite(lock.startedAt)) return false;
  if (typeof lock.bootId === "string" && bootId !== null && lock.bootId !== bootId) return false;
  // Written before this process started, or stamped with a time that has not come yet.
  if (lock.pid === process.pid && (lock.startedAt < performance.timeOrigin || lock.startedAt > Date.now())) return false;
  return pidAlive(lock.pid);
}

/** A beat a lock file may record: a whole number of milliseconds a reader can afford to watch. */
export function lockBeatOf(raw: unknown): number | undefined {
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 20 && raw <= 60_000 ? raw : undefined;
}

/** The lock on disk. Null when there is none, or when it is no lock. Throws when it cannot be read: whose it is stays open. */
function readLock(path: string): { pid: number; startedAt: number; token?: string; bootId?: string; beatMs?: number } | null {
  let text: string;
  try {
    text = whenLetGo(`read ${path}`, () => readFileSync(path, "utf8"));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
  try {
    const raw = JSON.parse(text) as {
      pid?: unknown;
      startedAt?: unknown;
      token?: unknown;
      bootId?: unknown;
      beatMs?: unknown;
    };
    if (typeof raw.pid !== "number" || typeof raw.startedAt !== "number" || !Number.isFinite(raw.startedAt)) return null;
    const beatMs = lockBeatOf(raw.beatMs);
    return {
      pid: raw.pid,
      startedAt: raw.startedAt,
      ...(typeof raw.token === "string" ? { token: raw.token } : {}),
      ...(typeof raw.bootId === "string" && raw.bootId !== "" ? { bootId: raw.bootId } : {}),
      ...(beatMs !== undefined ? { beatMs } : {}),
    };
  } catch {
    return null;
  }
}

export type FileLedgerOpts = LedgerSigningOpts & {
  /**
   * Called once after the lock is taken and the ledger read, to supply the
   * record key. Use this when opening may fail with `ledger-locked` and no
   * key should be read or created until the lock is ours. Cannot be given
   * beside `recordSigner`.
   */
  loadRecordSigner?: () => RecordSigner;
  pieceMaxRows?: number;
  pieceMaxBytes?: number;
  onPieceClose?: (window: { startMs: number; endMs: number; pieceId: string }) => Promise<void>;
  /** How often the held lock is touched; tests shorten it. */
  lockBeatMs?: number;
  /**
   * Take the lock and return before the files are read. `load` finishes the
   * open under that lock. `close` releases it, including when `load` throws.
   */
  holdOnly?: boolean;
};

export type LedgerCounts = {
  decisions: number;
  effects: number;
  lastDecisionMs: number | null;
  activeDecisions: number;
  pieces: number;
};

export class FileLedger implements Ledger {
  readonly permissionCheck: PermissionCheck;
  readonly dir: string;
  effectSigner?: EffectSigner;
  #recordSigner: RecordSigner | null;
  #loadRecordSigner: (() => RecordSigner) | null;
  /** Optional signer in another process. Null means stay `self`. */
  remoteWitness?: RemoteWitnessSign;
  /** Asked after a piece closes. A missing or failing hook does not block the close. */
  onPieceClose?: FileLedgerOpts["onPieceClose"];
  /**
   * Other writers that share this directory (the memory store). Close stops
   * them and waits for what they already accepted before the lock is removed.
   */
  quiesce?: {
    stop(): void;
    pending(): number;
    drain(): Promise<void>;
  };
  pieceMaxRows: number;
  pieceMaxBytes: number;
  private decisionsPath: string;
  private effectsPath: string;
  private inputsPath: string;
  private copyDecisionsPath: string;
  private copyEffectsPath: string;
  private readonly lockPath: string;
  private readonly q = new SerialQueue();
  private readonly token = randomBytes(16).toString("hex");
  private readonly lockBeatMs: number;
  private lockBeat: NodeJS.Timeout | undefined;
  private closed = false;
  private closing = false;
  private closePromise: Promise<void> | undefined;
  private released = false;
  private lost = false;
  private tailHash: string | null = null;
  private readonly effectRefs = new Set<string>();
  /** Where the line stands that this ledger is writing. No page and no window reads on from there. */
  private unsafeFrom: Partial<Record<LedgerFile, number>> = {};
  private readonly byRef = new Map<string, DecisionIndexRow>();
  /** Decision lines seen for a ref. An effect marker is not one of these. */
  private readonly decisionLinesByRef = new Map<string, number>();
  /** A decision line whose index alias was empty, so its principal was not shown. */
  private readonly emptyTenantRefs = new Set<string>();
  private readonly resolvedBy = new Map<string, ResolutionHit>();
  private readonly byRequest = new Map<string, string>();
  private readonly countedAt: number[] = [];
  countsReadable = true;
  private readonly heartbeatPath: string;
  readonly startedAtMs = Date.now();
  private decisionCount = 0;
  private effectCount = 0;
  private lastDecisionMs: number | null = null;
  private pieces: LedgerPieceRow[] = [];
  /** Inputs rows appended through this instance, until their decision lands. */
  private readonly recentInputs = new Map<string, DecisionInputs>();
  private activeId = LEGACY_PIECE_ID;
  private activeDecisionN = 0;
  private activeEffectN = 0;
  private loaded = false;

  constructor(dir: string, opts?: FileLedgerOpts) {
    // Read each signing option once from the caller's object.
    const givenSigner = opts?.recordSigner;
    const loadSigner = opts?.loadRecordSigner;
    if (givenSigner && loadSigner) throw new Error(RECORD_SIGNER_TWICE);
    bindLedgerWriteIdentity(this);
    this.#recordSigner = copyRecordSigner(givenSigner);
    this.#loadRecordSigner = loadSigner ?? null;
    this.dir = dir;
    this.permissionCheck = ensureLedgerDir(dir);
    this.pieceMaxRows = opts?.pieceMaxRows ?? DEFAULT_PIECE_MAX_ROWS;
    this.pieceMaxBytes = opts?.pieceMaxBytes ?? DEFAULT_PIECE_MAX_BYTES;
    this.onPieceClose = opts?.onPieceClose;
    this.lockBeatMs = lockBeatOf(opts?.lockBeatMs) ?? LOCK_BEAT_MS;
    this.decisionsPath = join(dir, "decisions.jsonl");
    this.effectsPath = join(dir, "effects.jsonl");
    this.inputsPath = join(dir, "inputs.jsonl");
    this.copyDecisionsPath = join(dir, "evidence-copy", "decisions.jsonl");
    this.copyEffectsPath = join(dir, "evidence-copy", "effects.jsonl");
    this.lockPath = join(dir, "ledger.lock");
    this.heartbeatPath = join(dir, "heartbeat.json");
    this.acquireLock();
    if (opts?.holdOnly === true) return;
    this.finishLoad();
  }

  /**
   * The lock, and none of the files it guards. `load` reads them under this
   * lock. `close` gives the lock back without reading.
   */
  static hold(dir: string, opts?: FileLedgerOpts): FileLedger {
    return new FileLedger(dir, { ...opts, holdOnly: true });
  }

  /** Read the ledger under a lock this instance already holds. */
  load(): void {
    if (this.closed) throw new Error("ledger-closed");
    if (this.loaded) return;
    this.finishLoad();
  }

  private finishLoad(): void {
    try {
      // `hold` may have been long ago: the lock can be another instance's now.
      this.assertLockHeld();
      this.loadCaches();
      // The key is read only once the lock is ours and the ledger is read: an
      // open the lock refuses or a `hold` alone never calls the loader.
      if (this.#loadRecordSigner) {
        this.assertLockHeld();
        const load = this.#loadRecordSigner;
        this.#loadRecordSigner = null;
        this.#recordSigner = copyRecordSigner(load());
      }
      this.loaded = true;
    } catch (err) {
      // A ledger that cannot be read, or whose key cannot be, is not held: the
      // lock goes back so the operator's next attempt is not refused as
      // "locked" by a dead open.
      guardCleanup(`ledger lock ${this.lockPath}`, () => this.close());
      throw err;
    }
  }

  /** Keyed by the hash the seam was handed, the one the decision that follows signs. */
  noteInputs(ref: string, inputs: DecisionInputs, inputsHash: string): void {
    this.recentInputs.set(inputsKey(ref, inputsHash), inputs);
    if (this.recentInputs.size > RECENT_INPUTS_MAX) {
      const oldest = this.recentInputs.keys().next().value;
      if (oldest !== undefined) this.recentInputs.delete(oldest);
    }
  }

  inputsPaths(): { active: string; all: string[] } {
    return {
      active: this.inputsPath,
      all: this.pieces.map((p) => this.pieceFile(p.inputs)),
    };
  }

  /** After lock handoff a new instance reloads; the lost owner cannot append. */
  private loadCaches(): void {
    this.effectRefs.clear();
    this.byRef.clear();
    this.decisionLinesByRef.clear();
    this.emptyTenantRefs.clear();
    this.resolvedBy.clear();
    this.byRequest.clear();
    this.countedAt.length = 0;
    this.countsReadable = true;
    // Read and check every file this open will use before the first change.
    // A repeated member name stops the open. The lock may still be created,
    // and a last line that was never finished is taken out first.
    assertJsonDocument(this.dir, manifestPath(this.dir));
    const stored = readLedgerManifest(this.dir);
    // The ledger before this one may have failed at that step, or have ended before it.
    if (stored) syncName(manifestPath(this.dir));
    this.pieces = stored ? stored.pieces.map((p) => ({ ...p })) : [legacyPieceRow()];
    const open = [...this.pieces].reverse().find((p) => !p.closed);
    // One write closes a piece and names the next. A list with none open is damaged, and a closed piece takes no more rows.
    if (!open) throw new Error("ledger-manifest-invalid: no piece is open");
    this.activeId = open.id;
    this.applyActivePaths();
    const owned = () => this.assertLockHeld();
    // The body's start rows stand beside the ledger, and only the holder of its lock writes them.
    for (const path of [...this.logs(), join(this.dir, "starts.jsonl")]) settleTail(path, owned, "keep");
    let activeDecisions: SignedDecisionRecord[] = [];
    try {
      activeDecisions = readJsonlSync<SignedDecisionRecord>(this.dir, this.decisionsPath);
    } catch (err) {
      if (err instanceof LedgerRepeatedMemberError) throw err;
      this.countsReadable = false;
      warnLedger("index repair unreadable", this.decisionsPath, err);
    }
    const closedN = this.pieces.filter((p) => p.closed).reduce((s, p) => s + p.n, 0);
    const indexFile = indexPath(this.dir);
    let indexBytes: Buffer;
    try {
      indexBytes = readFileSync(indexFile);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") indexBytes = Buffer.alloc(0);
      else throw err;
    }
    assertJsonlLines(this.dir, indexFile, indexBytes.toString("utf8"));
    assertJsonDocument(this.dir, indexFormatPath(this.dir));
    let indexLines = parseIndexText(indexBytes.toString("utf8"));
    // A short or missing index is still rebuilt from the pieces. The count
    // is not usable when the active decisions file could not be read: an
    // empty list would rebuild the index without those decisions. A full
    // count is not repaired by rewriting. An index an older version rebuilt
    // can name every decision and still lack the effect line; that is an
    // append. A stamp whose prefix matches names the last closed piece it
    // checked, and only later closed pieces are read.
    const willRebuild = this.countsReadable && decisionIndexCount(indexLines) < closedN + activeDecisions.length;
    let activeEffects: LedgerEffect[] = [];
    const closedRefs: { ref: string; pieceId: string }[] = [];
    if (willRebuild) {
      indexLines = this.collectRebuildLines(activeDecisions);
      activeEffects = readJsonlSync<LedgerEffect>(this.dir, this.effectsPath);
    } else {
      // The stamp is judged on the bytes settle would leave, before settle runs.
      const settled = previewSettledIndex(indexBytes);
      const view = indexStampView(this.dir, settled);
      const closed = this.pieces.filter((p) => p.closed);
      const toScan =
        view.current && view.cursor !== undefined ? (this.closedPiecesAfter(view.cursor) ?? closed) : closed;
      activeEffects = readJsonlSync<LedgerEffect>(this.dir, this.effectsPath);
      for (let i = 0; i < toScan.length; i += 1) {
        if (i > 0) this.touchHeldLock();
        const piece = toScan[i]!;
        for (const ref of primaryEffectRefs(this.dir, this.pieceFile(piece.effects), piece)) {
          closedRefs.push({ ref, pieceId: piece.id });
        }
      }
    }

    settleTail(indexFile, owned);
    if (willRebuild) {
      writeFileAtomic(indexFile, indexLines.map((l) => lineOf(l)).join(""));
    }
    for (const line of indexLines) this.applyIndexLine(line);
    for (const line of indexLines) {
      if (line.kind === "allow" || line.kind === "defer") {
        noteCounted(this.countedAt, {
          ref: line.ref,
          requestHash: line.requestHash,
          decision: line.kind,
          reasonCode: line.reasonCode,
          subject: line.subject,
          policyHash: line.policyHash,
          timestampMs: line.ts,
        });
      }
    }
    this.pruneCounted(Date.now());
    const last = activeDecisions[activeDecisions.length - 1];
    if (last) {
      this.tailHash = this.signingProfile().identity(last);
      this.lastDecisionMs = last.claims.timestampMs;
    } else {
      const prev = [...this.pieces].reverse().find((p) => p.closed);
      this.tailHash = prev?.lastHash ?? null;
      this.lastDecisionMs = prev?.lastMs ?? null;
    }
    this.activeDecisionN = activeDecisions.length;
    this.decisionCount = closedN + activeDecisions.length;
    if (open.firstMs === null && activeDecisions[0]) open.firstMs = activeDecisions[0].claims.timestampMs;
    if (activeDecisions.length > 0) open.lastMs = activeDecisions[activeDecisions.length - 1]!.claims.timestampMs;
    open.n = activeDecisions.length;
    open.decisionStamps = this.countsReadable ? stampsOf(activeDecisions.map((d) => d.claims.timestampMs)) : ANY_STAMPS;
    open.effectStamps = stampsOf(activeEffects.map((e) => e.row.timestampMs));
    this.effectCount = 0;
    for (const effect of activeEffects) {
      this.effectCount += 1;
      if (effect.row.effectClass === "duplicate-effect") continue;
      // The effect row is on disk and its index line is not. Writing that
      // line here, on every open, closes the gap between the two appends.
      this.appendIndexEffectIfMissing(effect.row.ref, this.activeId);
      this.effectRefs.add(effect.row.ref);
    }
    // Decisions that could not be read are not copied: doctor names the file first. A copy that could not be read is
    // named below, where it is compared.
    if (this.countsReadable) mendCopy(this.decisionsPath, this.copyDecisionsPath, owned);
    mendCopy(this.effectsPath, this.copyEffectsPath, owned);
    // Up to 0.13.1 a piece could close before the copy of its last row was written.
    for (const { id, closed, decisions, effects, n, effectN } of this.pieces) {
      if (!closed) continue;
      this.touchHeldLock();
      for (const [path, name, rows] of [[decisions, "decisions.jsonl", n], [effects, "effects.jsonl", effectN]] as const) {
        const copy = this.pieceFile(copyRel(id, name));
        try {
          const unread = mendCopy(this.pieceFile(path), copy, owned, rows);
          if (unread !== null) warnLedger("copy not completed", copy, unread);
        } catch (err) {
          // No row goes into this piece again, so the ledger opens without it.
          owned();
          warnLedger("copy not completed", copy, err);
        }
      }
    }
    this.activeEffectN = activeEffects.length;
    const closedEffects = this.pieces.filter((p) => p.closed).reduce((s, p) => s + p.effectN, 0);
    this.effectCount = closedEffects + activeEffects.length;
    open.effectN = activeEffects.length;
    // The count rebuild already read every piece's effects. Do not read them again.
    if (!willRebuild) {
      let prevPiece = "";
      for (const item of closedRefs) {
        if (prevPiece !== "" && item.pieceId !== prevPiece) this.touchHeldLock();
        prevPiece = item.pieceId;
        this.appendIndexEffectIfMissing(item.ref, item.pieceId);
      }
    }
    if (this.countsReadable) {
      try {
        writeIndexStamp(this.dir, this.newestClosedPieceId());
      } catch (err) {
        // The lines already appended are the index this open serves.
        // The stamp is only how the next open skips the scan. A stamp
        // that cannot be written is tried again then.
        warnLedger("index stamp not written", indexFormatPath(this.dir), err);
      }
    }
    const goesOn = (path: string): unknown => this.madeUpTo.set(path, statSync(path, { throwIfNoEntry: false })?.size ?? 0);
    goesOn(indexFile);
    for (const [path, copy] of [[this.decisionsPath, this.copyDecisionsPath], [this.effectsPath, this.copyEffectsPath]] as const) {
      this.touchHeldLock();
      try {
        goesOn(copy);
        if (!sameBytes(path, copy)) this.leaves(copy, `is not a copy of ${basename(path)}`);
      } catch (err) {
        // The rows do not need it, so the ledger opens. No line is added to what may not be a copy.
        this.leaves(copy, `could not be compared with ${basename(path)} (${terminalText(errorCode(err))})`);
      }
    }
  }

  /** Closed pieces strictly after `pieceId`. Null when that id is not a closed piece. Null id means every closed piece. */
  private closedPiecesAfter(pieceId: string | null): LedgerPieceRow[] | null {
    if (pieceId === null) return this.pieces.filter((p) => p.closed);
    const idx = this.pieces.findIndex((p) => p.id === pieceId);
    const named = idx >= 0 ? this.pieces[idx] : undefined;
    if (!named?.closed) return null;
    const out: LedgerPieceRow[] = [];
    for (let i = idx + 1; i < this.pieces.length; i += 1) {
      const piece = this.pieces[i]!;
      if (piece.closed) out.push(piece);
    }
    return out;
  }

  private newestClosedPieceId(): string | null {
    for (let i = this.pieces.length - 1; i >= 0; i -= 1) {
      const piece = this.pieces[i]!;
      if (piece.closed) return piece.id;
    }
    return null;
  }

  /** Same touch the beat interval uses. A long repair must not look quiet. */
  private touchHeldLock(): void {
    try {
      if (!this.ownsLock()) return;
      const now = new Date();
      utimesSync(this.lockPath, now, now);
    } catch {
      // A missed beat is read as a still lock; the next one corrects it.
    }
  }

  /** The effect line for a ref the index already names. Null when the decision line is absent. */
  private indexEffectLine(ref: string, pieceId: string): LedgerIndexLine | null {
    const existing = this.byRef.get(ref);
    if (!existing) return null;
    return {
      ref,
      tenantRef: "",
      piece: pieceId,
      ts: existing.timestampMs,
      kind: "effect",
      requestHash: "",
      resolves: null,
      hasEffect: true,
      reasonCode: "",
      subject: "",
      policyHash: "",
    };
  }

  /** The effect line appendEffectUnlocked appends, done synchronously while opening. */
  private appendIndexEffectIfMissing(ref: string, pieceId: string): void {
    if (this.effectRefs.has(ref)) return;
    const line = this.indexEffectLine(ref, pieceId);
    if (!line) return;
    appendLine(indexPath(this.dir), canonical(line), { sync: false });
    this.effectRefs.add(ref);
  }

  private applyActivePaths(): void {
    const piece = this.pieces.find((p) => p.id === this.activeId) ?? this.pieces[this.pieces.length - 1]!;
    this.activeId = piece.id;
    this.decisionsPath = this.pieceFile(piece.decisions);
    this.effectsPath = this.pieceFile(piece.effects);
    this.inputsPath = this.pieceFile(piece.inputs);
    this.copyDecisionsPath = this.pieceFile(copyRel(piece.id, "decisions.jsonl"));
    this.copyEffectsPath = this.pieceFile(copyRel(piece.id, "effects.jsonl"));
  }

  /** Manifest piece path, refused before any filesystem call when it leaves this directory. */
  private pieceFile(rel: string): string {
    return requireLedgerPiecePath(this.dir, rel);
  }

  private activePiece(): LedgerPieceRow {
    return this.pieces.find((p) => p.id === this.activeId) ?? this.pieces[this.pieces.length - 1]!;
  }

  private applyIndexLine(line: LedgerIndexLine): void {
    // An effect marker names its decision's ref and nothing else: the
    // decision's own line already carries the row, and counting the marker
    // as a decision doubled the rate-limit work after a restart.
    if (line.kind === "effect") {
      this.effectRefs.add(line.ref);
      return;
    }
    const row: DecisionIndexRow = {
      ref: line.ref,
      requestHash: line.requestHash,
      decision: line.kind as DecisionKind,
      reasonCode: line.reasonCode,
      subject: line.subject,
      policyHash: line.policyHash,
      timestampMs: line.ts,
      ...(line.inputsHash !== undefined ? { inputsHash: line.inputsHash } : {}),
    };
    this.byRef.set(line.ref, row);
    if (line.tenantRef !== "") this.byRef.set(`${line.tenantRef}:${line.ref}`, row);
    const seen = (this.decisionLinesByRef.get(line.ref) ?? 0) + 1;
    this.decisionLinesByRef.set(line.ref, seen);
    if (line.tenantRef === "") this.emptyTenantRefs.add(line.ref);
    noteRequest(this.byRequest, row);
    if (line.resolves) {
      const kind = resolutionKindOf(row);
      if (kind) this.resolvedBy.set(line.resolves, { ref: line.ref, kind });
    }
    if (line.hasEffect) this.effectRefs.add(line.ref);
  }

  private pruneCounted(nowMs: number): void {
    const day = new Date(nowMs);
    const keepFrom = Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate()) - 60_000;
    let w = 0;
    for (const t of this.countedAt) {
      if (t >= keepFrom) {
        this.countedAt[w] = t;
        w += 1;
      }
    }
    this.countedAt.length = w;
  }

  private collectRebuildLines(activeDecisions: SignedDecisionRecord[]): LedgerIndexLine[] {
    // Recovery reads every piece once. An effect or an inputs row can sit in
    // a later piece than the decision that names it. The file is written after.
    const effectSet = new Set<string>();
    const inputsByKey = new Map<string, DecisionInputs>();
    for (let i = 0; i < this.pieces.length; i += 1) {
      if (i > 0) this.touchHeldLock();
      const piece = this.pieces[i]!;
      for (const ref of primaryEffectRefs(this.dir, this.pieceFile(piece.effects), piece)) effectSet.add(ref);
      for (const [ref, rows] of inputsByRef(this.dir, this.pieceFile(piece.inputs))) {
        for (const inputs of rows) inputsByKey.set(inputsKey(ref, sha256Canonical(inputs)), inputs);
      }
    }
    const lines: LedgerIndexLine[] = [];
    for (const piece of this.pieces) {
      const path = this.pieceFile(piece.decisions);
      const recs =
        piece.id === this.activeId ? activeDecisions : readJsonlSync<SignedDecisionRecord>(this.dir, path);
      for (const rec of recs) {
        const row = indexRowOf(rec);
        if (!row) continue;
        const inputs =
          typeof row.inputsHash === "string" ? (inputsByKey.get(inputsKey(row.ref, row.inputsHash)) ?? null) : null;
        const principal = inputs?.principal;
        const tenantRef =
          principal && typeof principal.brain === "string"
            ? tenantKey({
                brain: principal.brain,
                iss: principal.iss,
                tenant: principal.tenant,
                org: principal.org,
              })
            : "";
        lines.push({
          ref: row.ref,
          tenantRef,
          piece: piece.id,
          ts: row.timestampMs,
          kind: row.decision,
          requestHash: row.requestHash,
          resolves: inputs?.approver?.resolves ?? null,
          hasEffect: effectSet.has(row.ref),
          reasonCode: row.reasonCode,
          subject: row.subject,
          policyHash: row.policyHash,
          ...(row.inputsHash !== undefined ? { inputsHash: row.inputsHash } : {}),
        });
      }
    }
    return lines;
  }

  private buildIndexForDecision(
    row: DecisionIndexRow | null,
    inputs: DecisionInputs,
  ): { line: LedgerIndexLine; text: string; recentKey?: string } | null {
    if (!row) return null;
    const recentKey = typeof row.inputsHash === "string" ? inputsKey(row.ref, row.inputsHash) : undefined;
    const principal = inputs.principal;
    const tenantRef =
      principal && typeof principal.brain === "string"
        ? tenantKey({
            brain: principal.brain,
            iss: principal.iss,
            tenant: principal.tenant,
            org: principal.org,
          })
        : "";
    const line: LedgerIndexLine = {
      ref: row.ref,
      tenantRef,
      piece: this.activeId,
      ts: row.timestampMs,
      kind: row.decision,
      requestHash: row.requestHash,
      resolves: inputs.approver?.resolves ?? null,
      hasEffect: this.effectRefs.has(row.ref),
      reasonCode: row.reasonCode,
      subject: row.subject,
      policyHash: row.policyHash,
      ...(row.inputsHash !== undefined ? { inputsHash: row.inputsHash } : {}),
    };
    return { line, text: lineOf(line), ...(recentKey !== undefined ? { recentKey } : {}) };
  }

  /** The files that are made from the others, with the bytes each has by what this ledger knows. Those of a new piece are empty. */
  private readonly madeUpTo = new Map<string, number>();
  /** Those that another program changed, and copies that could not be compared with their file. */
  private readonly changedByOthers = new Set<string>();

  /**
   * Adds a line to a file that is made from the others: the copy, or the index. It is not synced, for a start makes up
   * what such a file lacks. When the disk took a part of the line, the next try adds the rest. Nothing has to be cut then.
   *
   * A file that another program changed gets no line more. Behind a gap, a line would keep the next start from making up
   * what the file lacks.
   */
  private adds(path: string, text: string): Step {
    const line = Buffer.from(text);
    return async () => {
      this.assertOwned();
      if (this.changedByOthers.has(path)) return;
      makeDirs(dirname(path));
      const fh = await laterWhenLetGo(() => ledgerFs.open(path, "a"));
      try {
        const begins = this.madeUpTo.get(path) ?? 0;
        const { size } = statSync(path);
        if (!endsInPartOf(path, begins, size, line)) return this.leaves(path, CHANGED);
        const rest = line.subarray(size - begins);
        requireTaken((await fh.write(rest)).bytesWritten, rest.length);
        // It can be changed at this very moment, and no other line may follow that would find it so.
        const ends = begins + line.length;
        if (statSync(path, { throwIfNoEntry: false })?.size !== ends) return this.leaves(path, CHANGED);
        this.madeUpTo.set(path, ends);
      } finally {
        await fh.close().catch(() => undefined);
      }
    };
  }

  /** Adds nothing more to a file that is made from the others, and says why. */
  private leaves(path: string, why: string): void {
    this.changedByOthers.add(path);
    process.stderr.write(`verax-ledger: ${terminalText(path)} ${why}; it gets no more lines until the next start\n`);
  }

  private noteActiveStamp(ts: number): void {
    const piece = this.activePiece();
    if (piece.firstMs === null) piece.firstMs = ts;
    piece.lastMs = ts;
  }

  private widenDecisionStamps(ts: number): void {
    const piece = this.activePiece();
    piece.decisionStamps = withStamp(piece.decisionStamps, ts);
  }

  private widenEffectStamps(ts: number): void {
    const piece = this.activePiece();
    piece.effectStamps = withStamp(piece.effectStamps, ts);
  }

  /**
   * True once a line that did not reach the disk could not be taken out of its
   * file again. No new call is taken until the ledger is opened anew. A call
   * that was running can still land its effect when that file is a sound one.
   */
  get unsettled(): boolean {
    return this.logs().some(isUnsettled);
  }

  /** The files this ledger adds lines to, without the index and the copy, which are made from them. */
  private logs(): string[] {
    return [this.decisionsPath, this.effectsPath, this.inputsPath, join(this.dir, "approvals.jsonl")];
  }

  /** One line of the open piece. No reader goes past where it begins until it is safe. */
  private async appendRow(file: LedgerFile, line: string, onDurable: () => void): Promise<void> {
    this.nameOpenPiece();
    try {
      await appendDurable(this.openFile(file), line, {
        owned: () => this.assertLockHeld(),
        begins: (at) => {
          this.unsafeFrom[file] = at;
        },
        onDurable: () => {
          delete this.unsafeFrom[file];
          onDurable();
        },
      });
    } finally {
      if (!unsettledFiles.has(this.openFile(file))) delete this.unsafeFrom[file];
    }
  }

  /** Whether a power cut could bring back the manifest that does not name the open piece, and with it lose every row in there. */
  private unnamed = false;

  /** Asked before a row goes into the open piece. The effect of a call that ran does not wait for what is owed. */
  private nameOpenPiece(): void {
    if (this.unnamed) syncName(manifestPath(this.dir));
    this.unnamed = false;
  }

  private assertSettled(): void {
    if (this.unsettled) throw new Error(LEDGER_UNSETTLED);
  }

  /** Fails when this ledger can take no more rows. Asked before a tool runs, whose effect would else have no row. */
  async assertWritable(): Promise<void> {
    this.assertOwned();
    this.assertSettled();
    if (this.owed.length > 0) await this.q.enqueue(() => this.payOwed());
  }

  /** Writes the effect row of this call if it is owed. Fails while it cannot. */
  async settleEffect(ref: string): Promise<void> {
    if (this.owedEffects.has(ref)) await this.q.enqueue(() => this.payOwed());
  }

  /**
   * What goes with rows that are safe and is not written yet: a row's line in the copy, the
   * heartbeat, its index line, the close of a full piece. A row on the chain is recorded whatever
   * becomes of these, so its append does not fail for them. An effect row that could not be written
   * is owed too: what it tells has happened. They are written in order, each once, and before the
   * next decision or the start of a tool. What goes with a row that was owed comes last: rows of
   * other calls can have landed before it, and the copy has them in the same order.
   */
  private readonly owed: Step[] = [];
  /** The calls whose effect row is owed. */
  private readonly owedEffects = new Set<string>();

  private async payOwed(): Promise<void> {
    while (this.owed.length > 0) {
      const then = await this.owed[0]!();
      this.owed.shift();
      this.owed.push(...(then ?? []));
    }
  }

  /** The next start makes up a copy, an index line and the close of a piece. The row of a call that ran is gone with this process. */
  private sayUnwritten(err: unknown): void {
    const refs = [...this.owedEffects];
    if (refs.length === 0) return;
    process.stderr.write(
      `verax-ledger: closed without the effect row of ${refs.length} call(s), which could not be written (${terminalText(errorCode(err))}): ${terminalText(refs.join(", "))}\n`,
    );
  }

  /** After a row is safe. What cannot be written now stays owed. */
  private async follow(steps: Step[]): Promise<void> {
    this.owed.push(...steps);
    await this.payOwed().catch(() => undefined);
  }

  private openFile(file: LedgerFile): string {
    return file === "decisions" ? this.decisionsPath : this.effectsPath;
  }

  /** The bytes of an open file at this moment, without a line this ledger has not finished. */
  private endNow(file: LedgerFile): number {
    return this.unsafeFrom[file] ?? statSync(this.openFile(file), { throwIfNoEntry: false })?.size ?? 0;
  }

  private async fsyncPath(path: string): Promise<void> {
    try {
      const fh = await laterWhenLetGo(() => ledgerFs.open(path, "r+"));
      try {
        await fh.sync();
      } finally {
        await fh.close();
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      throw err;
    }
  }

  private ensurePieceFiles(piece: LedgerPieceRow): void {
    makeDirs(dirname(this.pieceFile(piece.decisions)));
    makeDirs(dirname(this.pieceFile(copyRel(piece.id, "decisions.jsonl"))));
    for (const rel of [piece.decisions, piece.effects, piece.inputs, copyRel(piece.id, "decisions.jsonl"), copyRel(piece.id, "effects.jsonl")]) {
      try {
        writeFileSync(this.pieceFile(rel), "", { encoding: "utf8", mode: 0o600, flag: "wx" });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      }
    }
  }

  private async closeActivePiece(): Promise<Step[]> {
    this.assertOwned();
    const closing = this.activePiece();
    // Opening the ledger settles the files of the open piece only.
    for (const path of [this.decisionsPath, this.effectsPath, this.inputsPath]) requireSettled(path);
    await this.fsyncPath(this.decisionsPath);
    await this.fsyncPath(this.effectsPath);
    await this.fsyncPath(this.inputsPath);
    for (const copy of [this.copyDecisionsPath, this.copyEffectsPath]) {
      if (this.changedByOthers.has(copy)) continue;
      await this.fsyncPath(copy);
      // The piece closes without one that somebody took away by now. `verax doctor` names that.
      if (existsSync(copy)) syncNames(copy, this.dir);
    }
    this.assertOwned();
    // The legacy piece is not in a manifest until this close. A deny-only
    // piece never had an effects file; create only what is still missing
    // before the manifest names it. A ledger that already has a manifest is
    // not filled in, so a deleted file stays missing.
    if (!manifestExists(this.dir) && closing.id === LEGACY_PIECE_ID) {
      this.ensurePieceFiles(closing);
    }
    const { minMs, maxMs } = decisionStampsOf(closing);
    const nextId = nextPieceId(
      this.pieces.map((p) => p.id),
      closing.lastMs ?? Date.now(),
    );
    const next = newPieceRow(nextId);
    // The new piece's files exist before the manifest names them, and so do their names and their directory's after a power cut.
    this.ensurePieceFiles(next);
    syncNames(this.pieceFile(next.decisions), this.dir);
    const closed = { ...closing, closed: true, closedAtMs: Date.now(), n: this.activeDecisionN, effectN: this.activeEffectN, lastHash: this.tailHash };
    const pieces = [...this.pieces.map((p) => (p === closing ? closed : p)), next];
    this.pruneCounted(Date.now());
    writeLedgerManifest(this.dir, { version: 1, pieces, countedAtMs: [...this.countedAt] });
    this.unnamed = true;
    // Only now: had the manifest not been written, readers and the next append would be in different pieces.
    this.pieces = pieces;
    this.activeId = nextId;
    this.applyActivePaths();
    this.activeDecisionN = 0;
    this.activeEffectN = 0;
    return [
      () => this.nameOpenPiece(),
      async () => {
        try {
          await this.onPieceClose?.({
            startMs: Math.max(0, minMs),
            endMs: (Number.isFinite(maxMs) ? maxMs : (closing.lastMs ?? 0)) + 1,
            pieceId: closing.id,
          });
        } catch {
          // witness down: the piece stays closed
        }
      },
    ];
  }

  /** Closes a full piece. Whatever else is owed comes first: no row is added to a closed piece, nor to its copy. */
  private readonly maybeRotate: Step = async () => {
    if (this.owed.some((step) => step !== this.maybeRotate)) return [this.maybeRotate];
    const full = this.activeDecisionN >= this.pieceMaxRows || (statSync(this.decisionsPath, { throwIfNoEntry: false })?.size ?? 0) >= this.pieceMaxBytes;
    return full ? this.closeActivePiece() : [];
  };

  private lockBody(): string {
    const bootId = currentBootId();
    return `${JSON.stringify({ pid: process.pid, startedAt: Date.now(), token: this.token, ...(bootId ? { bootId } : {}), beatMs: this.lockBeatMs })}\n`;
  }

  private ownsLock(): boolean {
    const existing = readLock(this.lockPath);
    return existing?.token === this.token;
  }

  /** Lock file on disk, not a process counter. "unknown" while it cannot be read. */
  lockStatus(): "held" | "free" | "unknown" {
    try {
      return this.ownsLock() ? "held" : "free";
    } catch {
      return "unknown";
    }
  }

  /**
   * Short digest of this instance's lock token. The command drain puts it in
   * a work-file name so a later holder can tell a leftover file from one this
   * instance is still draining.
   */
  lockOwnerDigest(): string {
    return createHash("sha256").update(this.token).digest("hex").slice(0, 16);
  }

  /**
   * Record the port this process is listening on. Called once the socket is
   * bound, so the number is the one the kernel gave us. An older lock has no
   * port; this rewrite keeps the pid, the start time, and the token. The
   * panel's port goes with it when the body has one open.
   */
  recordListenPort(port: number, panelPort?: number): void {
    for (const each of panelPort === undefined ? [port] : [port, panelPort]) {
      if (!Number.isInteger(each) || each <= 0 || each >= 65536) throw new Error("ledger-listen-port");
    }
    this.rewriteLock({ port, ...(panelPort === undefined ? {} : { panelPort }) });
  }

  /**
   * Takes the ports out of the lock before the sockets close. The lock is held
   * until the last request is done, and nobody is to be sent to a port that
   * answers no more meanwhile.
   */
  forgetListenPort(): void {
    this.rewriteLock({});
  }

  private rewriteLock(ports: { port?: number; panelPort?: number }): void {
    this.assertOwned();
    const existing = readLock(this.lockPath);
    if (!existing || existing.token !== this.token) {
      this.markLost();
      throw new Error("ledger-lost-lock");
    }
    const body = `${JSON.stringify({
      pid: existing.pid,
      startedAt: existing.startedAt,
      token: this.token,
      ...(existing.bootId ? { bootId: existing.bootId } : {}),
      ...(existing.beatMs !== undefined ? { beatMs: existing.beatMs } : {}),
      ...ports,
    })}\n`;
    writeFileAtomic(this.lockPath, body);
  }

  private markLost(): void {
    this.lost = true;
  }

  private assertNotLost(): void {
    if (this.lost) throw new Error("ledger-lost-lock");
  }

  /** A ledger taken with `hold` is not read until `load`: its caches are empty, so nothing may use them. */
  private assertLoaded(): void {
    if (!this.loaded) throw new Error("ledger-not-loaded");
  }

  private assertOwned(): void {
    this.assertLoaded();
    this.assertLockHeld();
  }

  /** A lock that is gone or another's is lost for good. One that cannot be read fails this write and no other. */
  private assertLockHeld(): void {
    if (!this.lost && !this.ownsLock()) this.markLost();
    this.assertNotLost();
  }

  /** Re-check the lock immediately before a write this ledger did not queue itself. */
  guardOwnedWrite(): void {
    this.assertOwned();
  }

  private lockedError(): Error {
    let existing: ReturnType<typeof readLock> = null;
    try {
      existing = readLock(this.lockPath);
    } catch {
      // there is one, and that is what this error says
    }
    const pid = existing?.pid ?? "unknown";
    if (existing && lockState(this.lockPath, existing) === "stale") {
      return new Error(`ledger-locked-stale:${pid}; run: verax unlock "${this.dir}"`);
    }
    return new Error(`ledger-locked:${pid}`);
  }

  /** Touch the held lock so a reader that watches it sees a holder. Never touches a lock that is not ours. */
  private startLockBeat(): void {
    ownLockTokens.add(this.token);
    this.lockBeat = setInterval(() => {
      this.touchHeldLock();
    }, this.lockBeatMs);
    this.lockBeat.unref();
  }

  private stopLockBeat(): void {
    if (this.lockBeat) clearInterval(this.lockBeat);
    this.lockBeat = undefined;
    ownLockTokens.delete(this.token);
  }

  private acquireLock(): void {
    const body = this.lockBody();
    let fd: number;
    try {
      fd = openSync(this.lockPath, "wx", 0o600);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") throw this.lockedError();
      throw err;
    }
    let fault: unknown;
    try {
      // Synced: `verax unlock` takes a lock that a power cut emptied only with --force.
      writeSynced(fd, body);
    } catch (err) {
      fault = err;
    }
    try {
      closeSync(fd);
    } catch (err) {
      fault ??= err;
    }
    if (fault !== undefined) {
      // This call made the file a moment ago. Without an owner in it, it would keep every later start out.
      // One try: later the name can be that of another body's lock.
      try {
        unlinkSync(this.lockPath);
      } catch {
        // the fault that is thrown says more
      }
      throw fault;
    }
    this.startLockBeat();
  }

  /**
   * Stop accepting new writes, wait for work already accepted, then drop the
   * lock. When nothing is queued or owed the lock is gone before this returns, so
   * a caller can open the directory again on the next line. A second call waits
   * for the first. The lock is removed only when this process still owns it.
   *
   * It does not fail for what the disk refuses to the end: stderr names the calls
   * whose effect row is missing then, and the next open makes up the rest.
   */
  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.sealWriters();
    if (this.writersIdle()) {
      // The lock is still released before this returns. The hook runs first so
      // its closing mark does not outlive that lock when nothing was queued.
      const drained = this.quiesce ? this.quiesce.drain() : Promise.resolve();
      this.releaseLockSync();
      this.closePromise = Promise.resolve(drained).then(() => undefined);
      return this.closePromise;
    }
    this.closePromise = this.drainThenRelease();
    return this.closePromise;
  }

  private assertAccepting(): void {
    if (this.closing && !ledgerWritesAdmitted(this)) throw new Error("ledger-closed");
  }

  private approvalQueue(): SerialQueue | undefined {
    const queue = (this as unknown as { [key: symbol]: unknown })[Symbol.for("verax.approvalLock")];
    return queue instanceof SerialQueue ? queue : undefined;
  }

  private inputsWriter(): { seal(): void; pending(): number; drain(): Promise<void> } | null {
    const log = (this as unknown as { [key: symbol]: unknown })[Symbol.for("verax.inputsLog")] as
      | { seal?: unknown; pending?: unknown; drain?: unknown }
      | undefined;
    if (!log || typeof log.seal !== "function" || typeof log.pending !== "function" || typeof log.drain !== "function") {
      return null;
    }
    return log as { seal(): void; pending(): number; drain(): Promise<void> };
  }

  private sealWriters(): void {
    this.closing = true;
    (this as unknown as { [key: symbol]: boolean })[Symbol.for("verax.writersSealed")] = true;
    this.inputsWriter()?.seal();
    this.quiesce?.stop();
  }

  private writersIdle(): boolean {
    if (this.q.pending !== 0 || this.owed.length > 0) return false;
    const approvals = this.approvalQueue();
    if (approvals && approvals.pending !== 0) return false;
    const inputs = this.inputsWriter();
    if (inputs && inputs.pending() !== 0) return false;
    if (this.quiesce && this.quiesce.pending() !== 0) return false;
    return true;
  }

  private async drainThenRelease(): Promise<void> {
    const approvals = this.approvalQueue();
    try {
      await Promise.all([
        approvals ? approvals.drain() : Promise.resolve(),
        this.drainInputsNow(),
        this.quiesce ? this.quiesce.drain() : Promise.resolve(),
      ]);
      // Last in the queue, so it also waits for every row already accepted.
      await this.q.enqueue(() => this.payOwed()).catch((err: unknown) => this.sayUnwritten(err));
    } finally {
      try {
        // A log created while the drain was already running was not in the set above.
        await this.drainInputsNow();
      } finally {
        this.releaseLockSync();
      }
    }
  }

  /** Seal whatever inputs log is tied to this ledger now, and wait for its writes. */
  private async drainInputsNow(): Promise<void> {
    for (;;) {
      const inputs = this.inputsWriter();
      if (!inputs) return;
      inputs.seal();
      if (inputs.pending() === 0) return;
      await inputs.drain();
    }
  }

  private releaseLockSync(): void {
    if (this.released) return;
    this.released = true;
    this.closed = true;
    this.stopLockBeat();
    if (this.lockStatus() !== "held") {
      this.lost = true;
      return;
    }
    try {
      unlinkSync(this.lockPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
  }

  /** The profile of the next record. Every ledger is classic until a transition exists. */
  signingProfile(): SigningProfile {
    return CLASSIC_PROFILE;
  }

  /**
   * The one way a decision reaches the ledger. Inside one queue turn: refuse a
   * snapshot that is not the ledger's profile, read the tail, build, check and
   * sign, all before anything durable; then the inputs row, then the record.
   */
  async appendDecisionChained(
    profile: SigningProfile,
    entry: DecisionEntry,
    build: DecisionBuild,
  ): Promise<AppendedDecision> {
    this.assertAccepting();
    return this.q.enqueue(() => this.appendDecisionChainedUnlocked(profile, entry, build));
  }

  private async appendDecisionChainedUnlocked(
    profile: SigningProfile,
    entry: DecisionEntry,
    build: DecisionBuild,
  ): Promise<AppendedDecision> {
    // Before the inputs row, which would else name a record that never comes.
    this.assertOwned();
    this.assertSettled();
    await this.payOwed();
    if (profile !== this.signingProfile()) throw new Error(PROFILE_CHANGED);
    const signer = this.#recordSigner;
    if (!signer) throw new Error(RECORD_SIGNER_MISSING);
    const own = ownEntry(entry);
    const prev = await this.lastDecisionHashUnlocked();
    const signed = sealDecision(profile, signer, own, prev, build);
    makeDirs(this.dir);
    // A crash after this row and before the record leaves a row no record
    // names. Readers find a row from a record's ref and inputsHash, so it is never read.
    // Admit only this inputs append (not `build` or the whole turn), so a turn
    // accepted before `close` still lands its row while a `build` cannot start
    // new writes after close.
    const inputsLog = own.inputsLog ?? inputsLogFor(this);
    await admitLedgerWrites(this, () => inputsLog.append(own.ref, own.inputs, own.inputsHash));
    const line = lineOf(signed);
    const recordHash = profile.identity(signed);
    const row = indexRowOf(signed);
    const built = this.buildIndexForDecision(row, own.inputs);
    this.assertOwned();
    await this.appendRow("decisions", line, () => {
      this.tailHash = recordHash;
      this.lastDecisionMs = signed.claims.timestampMs;
      this.noteActiveStamp(signed.claims.timestampMs);
      this.widenDecisionStamps(signed.claims.timestampMs);
      this.activeDecisionN += 1;
      this.decisionCount += 1;
      if (row) noteCounted(this.countedAt, row);
      if (built) {
        if (built.recentKey !== undefined) this.recentInputs.delete(built.recentKey);
        this.applyIndexLine(built.line);
      }
    });
    await this.follow([
      this.adds(this.copyDecisionsPath, line),
      () => this.pulseHeartbeat("row"),
      ...(built ? [this.adds(indexPath(this.dir), built.text)] : []),
      this.maybeRotate,
    ]);
    return { ref: own.ref, recordHash, profile };
  }

  /** One turn of this ledger's queue: read a cursor and append without a second writer seeing the same cursor. */
  async exclusive<T>(fn: (writer: LedgerWriter) => Promise<T>): Promise<T> {
    this.assertAccepting();
    return this.q.enqueue(() =>
      admitLedgerWrites(this, () =>
        inOneTurn(fn, {
          signingProfile: () => this.signingProfile(),
          appendDecisionChained: (profile, entry, build) => this.appendDecisionChainedUnlocked(profile, entry, build),
          appendEffect: (row, witnessClass, resultHash, externalReceipt) =>
            this.appendEffectUnlocked(row, witnessClass, resultHash, externalReceipt),
          hasEffect: (ref) => this.hasEffect(ref),
        }),
      ),
    );
  }

  /**
   * What /healthz reports, from memory: the counts are kept on load and on
   * every append. Rereading both files to count lines cost a second per call
   * on a 100k-decision ledger (measured 17 Sep 2026), and the panel asks
   * every five seconds. Null when the decision file could not be parsed on
   * load; then the caller reads for itself and fails the way it always did.
   */
  counts(): LedgerCounts | null {
    this.assertLoaded();
    if (!this.countsReadable) return null;
    return {
      decisions: this.decisionCount,
      effects: this.effectCount,
      lastDecisionMs: this.lastDecisionMs,
      activeDecisions: this.activeDecisionN,
      pieces: this.pieces.length,
    };
  }

  /**
   * Decisions stamped in [fromMs, toMs), read from the end of each overlapping
   * piece so the cost is the window's, not the ledger's. With a limit, the
   * newest rows of the window come back and `more` says the window went on,
   * including in a closed piece.
   */
  async decisionsWindow(
    fromMs: number,
    toMs: number,
    limit?: number,
  ): Promise<{ rows: SignedDecisionRecord[]; more: boolean; piecesTouched: string[] }> {
    const window = await this.decisionsWindowUnread(fromMs, toMs, limit);
    return { rows: window.rows, more: window.more, piecesTouched: window.piecesTouched };
  }

  /** The pieces that can hold a stamp in [fromMs, toMs), the oldest first, each as it is at this moment. */
  private piecesNow(file: LedgerFile, stampsOf: (piece: LedgerPieceRow) => StampRange, fromMs: number, toMs: number): PieceNow[] {
    return this.pieces
      .map((piece) => ({ piece, stamps: stampsOf(piece), end: piece.id === this.activeId ? this.endNow(file) : Number.MAX_SAFE_INTEGER }))
      .filter(({ stamps }) => overlaps(stamps, fromMs, toMs));
  }

  /**
   * The same decision window as `decisionsWindow`, with the count of lines
   * the walk left out for a repeated member name, and the piece that holds the
   * oldest row of the answer.
   */
  async decisionsWindowUnread(
    fromMs: number,
    toMs: number,
    limit?: number,
  ): Promise<{ rows: SignedDecisionRecord[]; more: boolean; piecesTouched: string[]; oldestPiece?: string; unread: number }> {
    this.assertLoaded();
    const max = limit === undefined ? Number.POSITIVE_INFINITY : Math.max(0, Math.floor(limit));
    const overlapping = this.piecesNow("decisions", decisionStampsOf, fromMs, toMs);
    const piecesTouched = overlapping.map(({ piece }) => piece.id);
    let taken = 0;
    let more = false;
    let unread = 0;
    let oldestPiece: string | undefined;
    const collected: SignedDecisionRecord[] = [];
    for (const now of overlapping.reverse()) {
      const part = await readPieceWindow<SignedDecisionRecord>(
        this.dir,
        "decisions",
        now,
        fromMs,
        toMs,
        (row) => row.claims.timestampMs,
        () => {
          if (taken >= max) {
            more = true;
            return "stop";
          }
          taken += 1;
          return "take";
        },
      );
      collected.unshift(...part.rows);
      unread += part.leftOut.length;
      if (part.rows.length > 0) oldestPiece = now.piece.id;
      if (more) break;
    }
    return { rows: collected, more, piecesTouched, ...(oldestPiece !== undefined ? { oldestPiece } : {}), unread };
  }

  /**
   * The newest rows, the rows before a place, or what was written after one,
   * in the order the files hold them and whatever their stamps say. Null when
   * `before` names no place in this ledger.
   */
  async page(ask: LedgerPageAsk): Promise<LedgerPage | null> {
    this.assertLoaded();
    return readLedgerPage(this.pageSource(), ask);
  }

  private pageSource(): LedgerPageSource {
    return {
      dir: this.dir,
      pieces: [...this.pieces],
      ends: { decisions: this.endNow("decisions"), effects: this.endNow("effects") },
      hasEffect: (ref) => this.effectRefs.has(ref),
      open: ledgerFs.open,
    };
  }

  /** Effects stamped in [fromMs, toMs), read from the end of each overlapping piece. */
  async effectsWindow(fromMs: number, toMs: number): Promise<LedgerEffect[]> {
    return (await this.effectsWindowUnread(fromMs, toMs)).rows;
  }

  /**
   * The same effect window as `effectsWindow`, with the count of lines the
   * walk left out for a repeated member name. With `of`, what a decision window
   * answered, the effect of each of its rows comes too when it is stamped
   * outside: the call ended later, or the clock was set back while it ran.
   */
  async effectsWindowUnread(
    fromMs: number,
    toMs: number,
    of?: { rows: readonly SignedDecisionRecord[]; oldestPiece?: string },
  ): Promise<{ rows: LedgerEffect[]; unread: number }> {
    this.assertLoaded();
    const source = this.pageSource();
    const overlapping = this.piecesNow("effects", effectStampsOf, fromMs, toMs);
    const collected: LedgerEffect[] = [];
    // The two reads can meet the same line.
    const leftOut = new Set<string>();
    for (const now of overlapping.reverse()) {
      const part = await readPieceWindow<LedgerEffect>(this.dir, "effects", now, fromMs, toMs, (effect) => effect.row.timestampMs, () => "take");
      collected.unshift(...part.rows);
      for (const line of part.leftOut) leftOut.add(line);
    }
    const oldest = source.pieces.findIndex((p) => p.id === of?.oldestPiece);
    if (of !== undefined && oldest !== -1) {
      const refused = (effect: LedgerEffect): boolean => effect.row.effectClass === "duplicate-effect";
      const ended = new Set(collected.filter((effect) => !refused(effect)).map((effect) => effect.row.ref));
      const open = of.rows.filter(({ claims }) => claims.ref !== null && !ended.has(claims.ref));
      const outside = await effectsOf(source, open, oldest, await effectsEndOf(source));
      collected.push(...outside.rows.filter((effect) => !refused(effect)));
      for (const line of outside.leftOut) leftOut.add(line);
    }
    return { rows: collected, unread: leftOut.size };
  }

  async appendEffect(row: EffectRow, witnessClass: WitnessClass = DEFAULT_WITNESS, resultHash?: string, externalReceipt?: SignedEffectExtract): Promise<void> {
    this.assertAccepting();
    return this.q.enqueue(() => this.appendEffectUnlocked(row, witnessClass, resultHash, externalReceipt));
  }

  private async appendEffectUnlocked(
    row: EffectRow,
    witnessClass: WitnessClass = DEFAULT_WITNESS,
    resultHash?: string,
    externalReceipt?: SignedEffectExtract,
  ): Promise<void> {
    // Not whether the lock can be read now: a row that meets one that cannot is owed, see `landEffect`.
    this.assertLoaded();
    this.assertNotLost();
    const isPrimary = row.effectClass !== "duplicate-effect";
    if (isPrimary && this.hasEffect(row.ref)) {
      const dup = lineOf(
        asStoredEffect(
          {
            ref: row.ref,
            effectHash: sha256Canonical({ refused: "duplicate-effect", ref: row.ref }),
            effectClass: "duplicate-effect",
            timestampMs: row.timestampMs,
            actor: row.actor,
          },
          DEFAULT_WITNESS,
          resultHash,
          this.effectSigner,
        ),
      );
      await this.landEffect(dup, row.timestampMs, null);
      throw new Error(`duplicate-effect:${row.ref}`);
    }
    const stored = await this.storeEffect(row, witnessClass, resultHash, externalReceipt);
    await this.landEffect(lineOf(stored), stored.row.timestampMs, isPrimary ? row.ref : null);
  }

  private hasEffect(ref: string): boolean {
    return this.effectRefs.has(ref) || this.owedEffects.has(ref);
  }

  /** One effect line and what goes with it. `ref` is the call whose one effect it is. */
  private async landEffect(line: string, timestampMs: number, ref: string | null): Promise<void> {
    const land = async (): Promise<Step[]> => {
      this.assertOwned();
      const indexLine = ref === null ? null : this.indexEffectLine(ref, this.activeId);
      await this.appendRow("effects", line, () => {
        this.widenEffectStamps(timestampMs);
        this.activeEffectN += 1;
        this.effectCount += 1;
        if (ref !== null) {
          this.effectRefs.add(ref);
          this.owedEffects.delete(ref);
        }
      });
      return [
        this.adds(this.copyEffectsPath, line),
        () => this.pulseHeartbeat("row"),
        ...(indexLine ? [this.adds(indexPath(this.dir), lineOf(indexLine))] : []),
      ];
    };
    let then: Step[];
    try {
      then = await land();
    } catch (err) {
      // A line that could not be taken out again may be the whole row: the next start goes by what the file holds.
      if (!unsettledFiles.has(this.effectsPath)) {
        this.owed.push(land);
        if (ref !== null) this.owedEffects.add(ref);
      }
      throw err;
    }
    await this.follow(then);
  }

  async decisions(): Promise<SignedDecisionRecord[]> {
    return this.allRows("decisions");
  }

  async effects(): Promise<LedgerEffect[]> {
    return this.allRows("effects");
  }

  /** Every row of every piece, as the ledger is when this is asked. */
  private async allRows<T>(file: LedgerFile): Promise<T[]> {
    this.assertLoaded();
    const files = this.pieces.map((piece) => ({
      path: this.pieceFile(piece[file]),
      end: piece.id === this.activeId ? this.endNow(file) : Number.MAX_SAFE_INTEGER,
    }));
    const out: T[] = [];
    for (const { path, end } of files) out.push(...(await readJsonl<T>(this.dir, path, end)));
    return out;
  }

  async lastDecisionHash(): Promise<string | null> {
    this.assertLoaded();
    return this.lastDecisionHashUnlocked();
  }

  private async lastDecisionHashUnlocked(): Promise<string | null> {
    return this.tailHash;
  }

  async exportExtract(window: ExtractWindow, signer: EffectSigner): Promise<SignedEffectExtract> {
    return signWindow(await this.effects(), window, signer);
  }

  lookupByRef(ref: string): DecisionIndexRow | null {
    this.assertLoaded();
    return this.byRef.get(ref) ?? null;
  }

  ambiguousHold(ref: string): boolean {
    if (aliasesDisagree(this.byRef, ref)) return true;
    // The index-less read treats a second decision with no principal as
    // unproven. An index line with an empty tenantRef is that decision: it
    // never became an alias, so comparing aliases alone would miss it.
    const lines = this.decisionLinesByRef.get(ref) ?? 0;
    return lines > 1 && this.emptyTenantRefs.has(ref);
  }

  noteTenantRef(key: string, ref: string): void {
    const row = this.byRef.get(ref);
    if (row) this.byRef.set(`${key}:${ref}`, row);
  }

  lookupResolvedBy(deferRef: string): ResolutionHit | null {
    return this.resolvedBy.get(deferRef) ?? null;
  }

  noteResolution(deferRef: string, hit: ResolutionHit): void {
    this.resolvedBy.set(deferRef, hit);
  }

  lookupByRequest(reasonCode: string, requestHash: string): string | null {
    return this.byRequest.get(`${reasonCode} ${requestHash}`) ?? null;
  }

  countedTimes(): number[] {
    return this.countedAt;
  }

  hasPrimaryEffect(ref: string): boolean {
    this.assertLoaded();
    return this.effectRefs.has(ref);
  }

  /** A running body pulses even when no decision or effect is appended. */
  pulseHeartbeat(beat: "timer" | "row"): void {
    this.assertOwned();
    ledgerFs.writeFileAtomic(
      this.heartbeatPath,
      `${JSON.stringify({
        atMs: Date.now(),
        pid: process.pid,
        startedAtMs: this.startedAtMs,
        beat,
        lastDecisionN: this.decisionCount,
        lastEffectN: this.effectCount,
      })}\n`,
      false,
    );
  }

  private async storeEffect(
    row: EffectRow,
    witnessClass: WitnessClass,
    resultHash: string | undefined,
    externalReceipt?: SignedEffectExtract,
  ): Promise<LedgerEffect> {
    // Never ask the body or its same-org witness to sign an external receipt.
    if (witnessClass === "third-party") return asStoredEffect(row, witnessClass, resultHash, undefined, externalReceipt);
    if (this.remoteWitness && row.effectClass !== "duplicate-effect") {
      const remote = await this.remoteWitness(row, resultHash);
      if (remote?.attestation && remote.receipt && remote.witnessClass && remote.witnessClass !== "self") {
        const stored: LedgerEffect = {
          row: asEffectRow(row),
          witnessClass: remote.witnessClass,
          receipt: remote.receipt,
          attestation: remote.attestation,
        };
        if (resultHash !== undefined) stored.resultHash = resultHash;
        return stored;
      }
      return asStoredEffect(row, DEFAULT_WITNESS, resultHash, this.effectSigner);
    }
    return asStoredEffect(row, witnessClass, resultHash, this.effectSigner);
  }
}

const RECENT_INPUTS_MAX = 4096;

function inputsKey(ref: string, hash: string): string {
  return `${ref}\0${hash}`;
}

function inputsByRef(dir: string, path: string): Map<string, DecisionInputs[]> {
  const out = new Map<string, DecisionInputs[]>();
  let text: string;
  try {
    // Same seam as the other ledger reads, so a test can see a full-file scan.
    text = ledgerFs.readFileSync(path, "utf8");
  } catch (err) {
    if (err instanceof LedgerRepeatedMemberError) throw err;
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return out;
    throw err;
  }
  assertJsonlLines(dir, path, text);
  for (const line of text.split("\n")) {
    if (line === "") continue;
    const row = JSON.parse(line) as { ref?: unknown; inputs?: DecisionInputs };
    if (typeof row.ref !== "string" || !row.inputs) continue;
    const list = out.get(row.ref) ?? [];
    list.push(row.inputs);
    out.set(row.ref, list);
  }
  return out;
}

function closedPiecesAfterId(pieces: LedgerPieceRow[], pieceId: string | null): LedgerPieceRow[] | null {
  if (pieceId === null) return pieces.filter((p) => p.closed);
  const idx = pieces.findIndex((p) => p.id === pieceId);
  const named = idx >= 0 ? pieces[idx] : undefined;
  if (!named?.closed) return null;
  const out: LedgerPieceRow[] = [];
  for (let i = idx + 1; i < pieces.length; i += 1) {
    const piece = pieces[i]!;
    if (piece.closed) out.push(piece);
  }
  return out;
}

/**
 * The files a ledger open reads before it writes. A repeated member name
 * throws. Nothing here is created, renamed, or removed.
 */
export function assertLedgerOpen(dir: string): void {
  assertJsonDocument(dir, manifestPath(dir));
  const stored = readLedgerManifest(dir);
  const pieces = stored ? stored.pieces.map((p) => ({ ...p })) : [legacyPieceRow()];
  const open = [...pieces].reverse().find((p) => !p.closed) ?? pieces[pieces.length - 1]!;
  const decisionsPath = requireLedgerPiecePath(dir, open.decisions);
  const effectsPath = requireLedgerPiecePath(dir, open.effects);
  let activeDecisions: SignedDecisionRecord[] = [];
  let countsReadable = true;
  try {
    activeDecisions = readJsonlSync<SignedDecisionRecord>(dir, decisionsPath);
  } catch (err) {
    if (err instanceof LedgerRepeatedMemberError) throw err;
    countsReadable = false;
  }
  const indexFile = indexPath(dir);
  let indexBytes: Buffer;
  try {
    indexBytes = readFileSync(indexFile);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") indexBytes = Buffer.alloc(0);
    else throw err;
  }
  assertJsonlLines(dir, indexFile, indexBytes.toString("utf8"));
  assertJsonDocument(dir, indexFormatPath(dir));
  const indexLines = parseIndexText(indexBytes.toString("utf8"));
  const closedN = pieces.filter((p) => p.closed).reduce((s, p) => s + p.n, 0);
  const willRebuild = countsReadable && decisionIndexCount(indexLines) < closedN + activeDecisions.length;
  if (willRebuild) {
    for (const piece of pieces) {
      primaryEffectRefs(dir, requireLedgerPiecePath(dir, piece.effects), piece);
      inputsByRef(dir, requireLedgerPiecePath(dir, piece.inputs));
    }
    for (const piece of pieces) {
      if (piece.id === open.id) continue;
      readJsonlSync<SignedDecisionRecord>(dir, requireLedgerPiecePath(dir, piece.decisions));
    }
    readJsonlSync(dir, effectsPath);
    return;
  }
  readJsonlSync(dir, effectsPath);
  const settled = previewSettledIndex(indexBytes);
  const view = indexStampView(dir, settled);
  const closed = pieces.filter((p) => p.closed);
  const toScan =
    view.current && view.cursor !== undefined ? (closedPiecesAfterId(pieces, view.cursor) ?? closed) : closed;
  for (const piece of toScan) {
    primaryEffectRefs(dir, requireLedgerPiecePath(dir, piece.effects), piece);
  }
}

function primaryEffectRefs(dir: string, path: string, piece: { id: string; effectN: number }): Set<string> {
  let text: string;
  try {
    text = ledgerFs.readFileSync(path, "utf8");
  } catch (err) {
    if (err instanceof LedgerRepeatedMemberError) throw err;
    // A piece that closed with no effects may never have had a file.
    // A piece the manifest counts effects for must still have them.
    if ((err as NodeJS.ErrnoException).code === "ENOENT" && piece.effectN === 0) return new Set();
    throw new Error(`ledger-effects-unreadable:${piece.id}`);
  }
  assertJsonlLines(dir, path, text);
  try {
    const refs = new Set<string>();
    for (const effect of parseJsonl<LedgerEffect>(text)) {
      if (effect.row.effectClass !== "duplicate-effect") refs.add(effect.row.ref);
    }
    return refs;
  } catch (err) {
    if (err instanceof LedgerRepeatedMemberError) throw err;
    throw new Error(`ledger-effects-unreadable:${piece.id}`);
  }
}

function signWindow(
  effects: LedgerEffect[],
  window: ExtractWindow,
  signer: EffectSigner,
): SignedEffectExtract {
  const rows = effects
    .filter((e) => e.row.timestampMs >= window.startMs && e.row.timestampMs < window.endMs)
    .map((e) => asEffectRow(e.row));
  return signEffectExtract(
    {
      deciderId: "verax-proxy",
      channelId: "verax-body",
      windowStartMs: window.startMs,
      windowEndMs: window.endMs,
      effects: rows,
    },
    signer.privateKeyPem,
    signer.publicKeyPem,
  );
}

/** Extra methods on FileLedger / MemoryLedger. The Ledger interface stays closed. */
type LedgerIndex = {
  lookupByRef?: (ref: string) => DecisionIndexRow | null;
  /** True when two tenant aliases of this ref name different rows. Index only. */
  ambiguousHold?: (ref: string) => boolean;
  noteTenantRef?: (key: string, ref: string) => void;
  hasPrimaryEffect?: (ref: string) => boolean | Promise<boolean>;
  settleEffect?: (ref: string) => Promise<void>;
  lookupResolvedBy?: (deferRef: string) => ResolutionHit | null;
  noteResolution?: (deferRef: string, hit: ResolutionHit) => void;
  lookupByRequest?: (reasonCode: string, requestHash: string) => string | null;
  countedTimes?: () => number[];
  countsReadable?: boolean;
};

const INPUTS_LOG = Symbol.for("verax.inputsLog");

type InputsByRef = {
  get(ref: string): Promise<DecisionInputs | null>;
  getMatching?(ref: string, hash: string): Promise<DecisionInputs | null>;
};

function inputsLogOf(ledger: object): InputsByRef | null {
  const log = (ledger as { [INPUTS_LOG]?: InputsByRef })[INPUTS_LOG];
  if (!log || typeof log.get !== "function") return null;
  return log;
}

/**
 * Tenant key of the principal this decision's own inputsHash names.
 * Null when it cannot be shown. A missing hash has no proof: the ref's last
 * inputs row can be a later call's. A row that does not hash to the decision
 * is not proof either, including when getMatching returns that row.
 */
async function recordedTenantKey(
  ledger: Ledger,
  signed: SignedDecisionRecord,
  inputsLog?: InputsByRef,
): Promise<string | null> {
  const ref = signed.claims.ref;
  if (typeof ref !== "string") return null;
  const log = inputsLog ?? inputsLogOf(ledger);
  if (!log) return null;
  if (typeof signed.claims.inputsHash !== "string") return null;
  const hash = signed.claims.inputsHash;
  const inputs = typeof log.getMatching === "function" ? await log.getMatching(ref, hash) : await log.get(ref);
  if (!inputs || sha256Canonical(inputs) !== hash) return null;
  const principal = inputs.principal;
  if (!principal || typeof principal.brain !== "string" || principal.brain === "") return null;
  return tenantKey({
    brain: principal.brain,
    iss: principal.iss,
    tenant: principal.tenant,
    org: principal.org,
  });
}

export async function lookupDecisionByRef(
  ledger: Ledger,
  ref: string,
  key?: string,
  inputsLog?: InputsByRef,
): Promise<DecisionIndexRow | null> {
  const extra = ledger as Ledger & LedgerIndex;
  if (typeof extra.lookupByRef === "function") {
    if (key) return extra.lookupByRef(`${key}:${ref}`);
    return extra.lookupByRef(ref);
  }
  const decisions = await ledger.decisions();
  if (!key) {
    const found = decisions.find((d) => d.claims.ref === ref);
    return found ? indexRowOf(found) : null;
  }
  // A row stored as `<tenantKey>:<ref>` is that tenant's. An unscoped ref is
  // returned only when its recorded principal has this key. No proof, no row.
  // `inputsLog` is the proxy's own log when one was passed in separately.
  for (let i = decisions.length - 1; i >= 0; i -= 1) {
    const signed = decisions[i];
    if (signed && signed.claims.ref === `${key}:${ref}`) return indexRowOf(signed);
  }
  for (const signed of decisions) {
    if (signed.claims.ref !== ref) continue;
    if ((await recordedTenantKey(ledger, signed, inputsLog)) === key) return indexRowOf(signed);
  }
  return null;
}

export function noteTenantRef(ledger: Ledger, key: string, ref: string): void {
  const extra = ledger as Ledger & LedgerIndex;
  if (typeof extra.noteTenantRef === "function") extra.noteTenantRef(key, ref);
}

export function lookupResolvedBy(ledger: Ledger, deferRef: string): ResolutionHit | null {
  const extra = ledger as Ledger & LedgerIndex;
  if (typeof extra.lookupResolvedBy === "function") return extra.lookupResolvedBy(deferRef);
  return null;
}

export function noteResolution(ledger: Ledger, deferRef: string, hit: ResolutionHit): void {
  const extra = ledger as Ledger & LedgerIndex;
  if (typeof extra.noteResolution === "function") extra.noteResolution(deferRef, hit);
}

export function countedWork(
  ledger: Ledger,
  nowMs: number,
): { ok: true; minute: number; day: number } | { ok: false } {
  const extra = ledger as Ledger & LedgerIndex;
  if (extra.countsReadable === false) return { ok: false };
  if (typeof extra.countedTimes !== "function") return { ok: false };
  const times = extra.countedTimes();
  const minuteStart = nowMs - 60_000;
  const day = new Date(nowMs);
  const dayStart = Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate());
  let minute = 0;
  let dayCount = 0;
  for (const t of times) {
    if (t >= minuteStart && t <= nowMs) minute += 1;
    if (t >= dayStart && t <= nowMs) dayCount += 1;
  }
  return { ok: true, minute, day: dayCount };
}

/** The ref of the first record with this reason about this digest, for the reasons in `FOUND_BY_REQUEST`. */
export async function lookupByRequest(ledger: Ledger, reasonCode: string, requestHash: string): Promise<string | null> {
  const extra = ledger as Ledger & LedgerIndex;
  if (typeof extra.lookupByRequest === "function") return extra.lookupByRequest(reasonCode, requestHash);
  for (const d of await ledger.decisions()) {
    if (d.claims.reasonCode === reasonCode && d.claims.requestHash === requestHash && d.claims.ref) {
      return d.claims.ref;
    }
  }
  return null;
}

export async function hasPrimaryEffect(ledger: Ledger, ref: string): Promise<boolean> {
  const extra = ledger as Ledger & LedgerIndex;
  if (typeof extra.hasPrimaryEffect === "function") {
    // A row that is owed is no missing one.
    await extra.settleEffect?.(ref);
    return extra.hasPrimaryEffect(ref);
  }
  return (await ledger.effects()).some((e) => e.row.ref === ref && e.row.effectClass !== "duplicate-effect");
}

export function witnessClassSummary(effects: readonly LedgerEffect[]): Record<WitnessClass, number> {
  const out: Record<WitnessClass, number> = {
    self: 0,
    "same-org": 0,
    "third-party": 0,
    regulated: 0,
  };
  for (const e of effects) {
    out[e.witnessClass] += 1;
  }
  return out;
}
