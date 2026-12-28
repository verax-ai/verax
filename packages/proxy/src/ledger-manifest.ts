import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  statSync,
  type BigIntStats,
  type Stats,
} from "node:fs";
import { join, posix, relative, resolve, win32 } from "node:path";

import { writeFileAtomic } from "./atomic-write.ts";
import { ledgerLineVerdict } from "./ledger-lines.ts";

export const LEGACY_PIECE_ID = "legacy";
export const DEFAULT_PIECE_MAX_ROWS = 50_000;
export const DEFAULT_PIECE_MAX_BYTES = 200 * 1024 * 1024;
export const MANIFEST_NAME = "ledger-manifest.json";
export const INDEX_NAME = "index.jsonl";
export const INDEX_FORMAT_NAME = "index-format.json";

/**
 * The repair rule stamped beside the index. No earlier open wrote one.
 * `{ "format": 2, "bytes": N, "sha256": "<hex>", "piece": "<id>" | null }`
 * is current only when format is 2, index.jsonl is at least N bytes, and
 * the SHA-256 of those first N bytes is the stamp's hash. `piece` is the
 * newest closed piece whose effects that open read, or null when there was
 * none. A current stamp that names one scans only closed pieces after it.
 * Appends past N keep that prefix, so they do not make the stamp stale. A
 * rewrite changes it. N = 0 matches only an empty or absent index: the empty
 * prefix of a longer file is not a description of that file. Any other stamp
 * is not current, including format 1 and format 3, and JSON that is not a
 * plain object. The stamp is not a line of index.jsonl: verify and older
 * readers parse every line of that file as a row.
 */
export const INDEX_FORMAT = 2;

/**
 * The stamps in one file of a piece, over all its rows: the least, the greatest,
 * and the most any row is stamped before one that stands above it. Rows are in
 * the order they were written; their stamps are the clock's, and two calls that
 * end together, or a clock set back, put them out of that order.
 */
export type StampRange = { minMs: number; maxMs: number; backMs: number };

export type LedgerPieceRow = {
  id: string;
  decisions: string;
  effects: string;
  inputs: string;
  n: number;
  effectN: number;
  firstMs: number | null;
  lastMs: number | null;
  lastHash: string | null;
  closed: boolean;
  closedAtMs?: number;
  /** Absent on a piece closed before 0.14.0. */
  decisionStamps?: StampRange | undefined;
  /** Absent as well on a piece with no effect. */
  effectStamps?: StampRange | undefined;
};

export type LedgerManifest = {
  version: 1;
  pieces: LedgerPieceRow[];
  countedAtMs: number[];
};

export type LedgerIndexLine = {
  ref: string;
  tenantRef: string;
  piece: string;
  ts: number;
  kind: string;
  requestHash: string;
  resolves: string | null;
  hasEffect: boolean;
  reasonCode: string;
  subject: string;
  policyHash: string;
  /** Absent on lines written before 0.8.0; a reader then goes to the record. */
  inputsHash?: string;
};

export type PieceFiles = {
  id: string;
  decisions: string;
  effects: string;
  inputs: string;
  copyDecisions: string;
  copyEffects: string;
  closed: boolean;
  firstMs: number | null;
  lastMs: number | null;
  n: number;
  effectN: number;
};

export function manifestPath(dir: string): string {
  return join(dir, MANIFEST_NAME);
}

export function indexPath(dir: string): string {
  return join(dir, INDEX_NAME);
}

export function indexFormatPath(dir: string): string {
  return join(dir, INDEX_FORMAT_NAME);
}

function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

type IndexStamp = {
  format: number;
  bytes: number;
  sha256: string;
  /** True when `piece` was null or a string. A number, array, or missing field is not a cursor. */
  hasPiece: boolean;
  piece: string | null;
};

/**
 * Null unless format, bytes and sha256 are all present and well typed.
 * JSON that is not a plain object is not a stamp, and it does not throw.
 */
function readIndexStamp(dir: string): IndexStamp | null {
  let text: string;
  try {
    text = readFileSync(indexFormatPath(dir), "utf8");
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const rec = parsed as { format?: unknown; bytes?: unknown; sha256?: unknown; piece?: unknown };
  if (typeof rec.format !== "number" || !Number.isInteger(rec.format)) return null;
  if (typeof rec.bytes !== "number" || !Number.isInteger(rec.bytes) || rec.bytes < 0) return null;
  if (typeof rec.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(rec.sha256)) return null;
  const hasPiece =
    Object.prototype.hasOwnProperty.call(parsed, "piece") && (rec.piece === null || typeof rec.piece === "string");
  return {
    format: rec.format,
    bytes: rec.bytes,
    sha256: rec.sha256,
    hasPiece,
    piece: hasPiece ? (rec.piece as string | null) : null,
  };
}

function prefixMatches(stamp: IndexStamp, indexBytes: Buffer): boolean {
  if (stamp.format !== INDEX_FORMAT) return false;
  if (stamp.bytes === 0) return indexBytes.length === 0;
  if (indexBytes.length < stamp.bytes) return false;
  return sha256Hex(indexBytes.subarray(0, stamp.bytes)) === stamp.sha256;
}

/**
 * The stamp beside this index, judged against bytes already read.
 * `current` is format 2 and a matching prefix. `cursor` is set only then,
 * and only when the stamp's `piece` is null or a string: null means no
 * closed piece had been read, a string names that piece. No cursor means
 * the caller reads every closed piece.
 */
export function indexStampView(dir: string, indexBytes: Buffer): { current: boolean; cursor?: string | null } {
  const stamp = readIndexStamp(dir);
  if (!stamp || !prefixMatches(stamp, indexBytes)) return { current: false };
  if (!stamp.hasPiece) return { current: true };
  return { current: true, cursor: stamp.piece };
}

/**
 * True only when the stamp is format 2 and names the hash of a prefix the
 * index file still has. A missing stamp, a directory, bad JSON, a non-object,
 * format other than 2, or a hash that does not match is not current.
 */
export function indexStampCurrent(dir: string): boolean {
  let indexBytes: Buffer;
  try {
    indexBytes = readFileSync(indexPath(dir));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") indexBytes = Buffer.alloc(0);
    else return false;
  }
  return indexStampView(dir, indexBytes).current;
}

/**
 * Bind format 2 to the index bytes on disk right now. `piece` is the newest
 * closed piece whose effects were read, or null when there was none.
 * A missing index is an empty prefix.
 */
export function writeIndexStamp(dir: string, piece: string | null): void {
  let buf: Buffer;
  try {
    buf = readFileSync(indexPath(dir));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") buf = Buffer.alloc(0);
    else throw err;
  }
  const body = { format: INDEX_FORMAT, bytes: buf.length, sha256: sha256Hex(buf), piece };
  writeFileAtomic(indexFormatPath(dir), `${JSON.stringify(body)}\n`);
}

export function legacyPieceRow(): LedgerPieceRow {
  return {
    id: LEGACY_PIECE_ID,
    decisions: "decisions.jsonl",
    effects: "effects.jsonl",
    inputs: "inputs.jsonl",
    n: 0,
    effectN: 0,
    firstMs: null,
    lastMs: null,
    lastHash: null,
    closed: false,
  };
}

export function newPieceRow(id: string): LedgerPieceRow {
  return {
    id,
    decisions: `pieces/${id}/decisions.jsonl`,
    effects: `pieces/${id}/effects.jsonl`,
    inputs: `pieces/${id}/inputs.jsonl`,
    n: 0,
    effectN: 0,
    firstMs: null,
    lastMs: null,
    lastHash: null,
    closed: false,
  };
}

export function copyRel(pieceId: string, name: "decisions.jsonl" | "effects.jsonl"): string {
  if (pieceId === LEGACY_PIECE_ID) return `evidence-copy/${name}`;
  return `evidence-copy/pieces/${pieceId}/${name}`;
}

export function nextPieceId(existingIds: string[], atMs: number): string {
  const d = new Date(atMs);
  const ym = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
  const letters = "abcdefghijklmnopqrstuvwxyz";
  for (let i = 0; i < letters.length; i += 1) {
    const id = `${ym}-${letters[i]!}`;
    if (!existingIds.includes(id)) return id;
  }
  let n = letters.length;
  for (;;) {
    const id = `${ym}-z${n}`;
    if (!existingIds.includes(id)) return id;
    n += 1;
  }
}

/**
 * The live `node:fs` bindings. A wrapper that copied `readSync` at load time
 * would hide a test that mocks the module export.
 */
export type ManifestIdentity = { dev: bigint; ino: bigint };

export const ledgerFileRead = {
  closeSync(fd: number): void {
    closeSync(fd);
  },
  fstatSync(fd: number, options?: { bigint?: boolean }): Stats | BigIntStats {
    return options?.bigint ? fstatSync(fd, { bigint: true }) : fstatSync(fd);
  },
  lstatSync(path: string, options?: { bigint?: boolean }): Stats | BigIntStats {
    return options?.bigint ? lstatSync(path, { bigint: true }) : lstatSync(path);
  },
  openSync(path: string, flags: number): number {
    return openSync(path, flags);
  },
  readSync(fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: number | null): number {
    return readSync(fd, buffer, offset, length, position);
  },
  statSync(path: string, options?: { bigint?: boolean }): Stats | BigIntStats {
    return options?.bigint ? statSync(path, { bigint: true }) : statSync(path);
  },
};

/** Device 0 and inode 0 are not an identity. A safe number stands in for a test double. */
function manifestIdentity(stat: { dev: number | bigint; ino: number | bigint }): ManifestIdentity | undefined {
  const dev = typeof stat.dev === "bigint" ? stat.dev : Number.isSafeInteger(stat.dev) && stat.dev >= 0 ? BigInt(stat.dev) : undefined;
  const ino = typeof stat.ino === "bigint" ? stat.ino : Number.isSafeInteger(stat.ino) && stat.ino >= 0 ? BigInt(stat.ino) : undefined;
  if (dev === undefined || ino === undefined || dev === 0n || ino === 0n) return undefined;
  return { dev, ino };
}

/**
 * Null only when there is no manifest (the flat legacy layout). A manifest
 * that is there but cannot be read or parsed throws: opening as a single
 * legacy piece would chain new rows onto a closed file and hide every piece
 * the manifest named.
 *
 * The opened handle is compared with the identity from the check. A caller
 * that already checked the file passes that identity, and this function does
 * not lstat again. Otherwise one bigint lstat and one bigint stat are the
 * check. A mismatch, or a zero device or inode, is refused. The bytes are
 * read from that handle.
 */
function readManifestText(file: string, maxBytes: number | undefined, identity?: ManifestIdentity): string {
  let expected = identity;
  if (!expected) {
    const listed = ledgerFileRead.lstatSync(file, { bigint: true });
    if (listed.isSymbolicLink() || !listed.isFile()) throw new Error("ledger-manifest-refused");
    const followed = ledgerFileRead.statSync(file, { bigint: true });
    const listedId = manifestIdentity(listed);
    const followedId = manifestIdentity(followed);
    if (!listedId || !followedId || listedId.dev !== followedId.dev || listedId.ino !== followedId.ino) {
      throw new Error("ledger-manifest-refused");
    }
    expected = followedId;
  }
  const fd = ledgerFileRead.openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const opened = ledgerFileRead.fstatSync(fd, { bigint: true });
    const got = manifestIdentity(opened);
    if (!got || got.dev !== expected.dev || got.ino !== expected.ino || !opened.isFile()) throw new Error("ledger-manifest-refused");
    if (maxBytes === undefined) return readManifestAll(fd);
    const buf = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset <= maxBytes) {
      const n = ledgerFileRead.readSync(fd, buf, offset, maxBytes + 1 - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    if (offset > maxBytes) throw new Error("ledger-manifest-limit");
    return buf.subarray(0, offset).toString("utf8");
  } finally {
    ledgerFileRead.closeSync(fd);
  }
}

function readManifestAll(fd: number): string {
  const chunks: Buffer[] = [];
  const buf = Buffer.alloc(64 * 1024);
  let position = 0;
  for (;;) {
    const n = ledgerFileRead.readSync(fd, buf, 0, buf.length, position);
    if (n === 0) break;
    chunks.push(Buffer.from(buf.subarray(0, n)));
    position += n;
  }
  return Buffer.concat(chunks).toString("utf8");
}

export function readLedgerManifest(
  dir: string,
  maxManifestBytes?: number,
  identity?: ManifestIdentity,
  onText?: (text: string) => void,
): LedgerManifest | null {
  let text: string;
  try {
    text = readManifestText(manifestPath(dir), maxManifestBytes, identity);
  } catch (err) {
    if (err instanceof Error && (err.message === "ledger-manifest-limit" || err.message === "ledger-manifest-refused")) throw err;
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new Error("ledger-manifest-unreadable: " + (err as Error).message);
  }
  // The bytes just read. A caller that must refuse a repeated member does it
  // here, on this read, and the device and inode check above stays the one
  // the open already made.
  onText?.(text);
  let raw: Partial<LedgerManifest>;
  try {
    raw = JSON.parse(text) as Partial<LedgerManifest>;
  } catch (err) {
    throw new Error("ledger-manifest-corrupt: " + (err as Error).message);
  }
  if (!raw || raw.version !== 1 || !Array.isArray(raw.pieces) || raw.pieces.length === 0) {
    throw new Error("ledger-manifest-invalid: version 1 with at least one piece expected");
  }
  const pieces = raw.pieces.map(asPieceRow);
  if (pieces.some((p) => p === null)) throw new Error("ledger-manifest-invalid: piece row missing a field");
  return {
    version: 1,
    pieces: pieces as LedgerPieceRow[],
    countedAtMs: Array.isArray(raw.countedAtMs)
      ? raw.countedAtMs.filter((n): n is number => typeof n === "number")
      : [],
  };
}

function asPieceRow(raw: unknown): LedgerPieceRow | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== "string" || typeof r.decisions !== "string") return null;
  if (typeof r.effects !== "string" || typeof r.inputs !== "string") return null;
  if (typeof r.n !== "number" || typeof r.effectN !== "number") return null;
  if (typeof r.closed !== "boolean") return null;
  return {
    id: r.id,
    decisions: r.decisions,
    effects: r.effects,
    inputs: r.inputs,
    n: r.n,
    effectN: r.effectN,
    firstMs: typeof r.firstMs === "number" ? r.firstMs : null,
    lastMs: typeof r.lastMs === "number" ? r.lastMs : null,
    lastHash: typeof r.lastHash === "string" ? r.lastHash : null,
    closed: r.closed,
    ...(typeof r.closedAtMs === "number" ? { closedAtMs: r.closedAtMs } : {}),
    ...(isStampRange(r.decisionStamps) ? { decisionStamps: { ...r.decisionStamps } } : {}),
    ...(isStampRange(r.effectStamps) ? { effectStamps: { ...r.effectStamps } } : {}),
  };
}

function isStampRange(raw: unknown): raw is StampRange {
  if (!raw || typeof raw !== "object") return false;
  const { minMs, maxMs, backMs } = raw as Record<string, unknown>;
  return Number.isFinite(minMs) && Number.isFinite(maxMs) && Number.isFinite(backMs) && (backMs as number) >= 0;
}

export function writeLedgerManifest(dir: string, manifest: LedgerManifest): void {
  writeFileAtomic(manifestPath(dir), `${JSON.stringify(manifest)}\n`);
}

const PIECE_SEP = /[/\\]/;

function piecePathRefusal(rel: string): string {
  return `manifest piece path leaves the ledger directory: ${rel}`;
}

function looksUnc(rel: string): boolean {
  return rel.startsWith("\\\\") || rel.startsWith("//") || rel.startsWith("\\/") || rel.startsWith("/\\");
}

function looksDrive(rel: string): boolean {
  return /^[A-Za-z]:/.test(rel);
}

function hasDotDot(rel: string): boolean {
  return rel.split(PIECE_SEP).some((part) => part === "..");
}

/**
 * A manifest piece path is usable only when it stays inside `dir` after
 * normalization. Absolute paths, drive letters, UNC (`\\host\share`,
 * `//host/share`) and `..` are refused here, before any filesystem call.
 * Null means the path is confined; the string is the problem to report.
 */
export function ledgerPiecePathProblem(dir: string, rel: string): string | null {
  if (typeof rel !== "string" || rel === "" || rel.includes("\0")) return piecePathRefusal(String(rel));
  if (looksUnc(rel) || looksDrive(rel) || hasDotDot(rel) || win32.isAbsolute(rel) || posix.isAbsolute(rel)) {
    return piecePathRefusal(rel);
  }
  const root = resolve(dir);
  const target = resolve(dir, rel);
  const fromRoot = relative(root, target);
  if (
    fromRoot === "" ||
    win32.isAbsolute(fromRoot) ||
    posix.isAbsolute(fromRoot) ||
    fromRoot.split(PIECE_SEP).some((part) => part === "..")
  ) {
    return piecePathRefusal(rel);
  }
  return null;
}

/** Confined absolute path, or a thrown error. Does not touch the filesystem. */
export function requireLedgerPiecePath(dir: string, rel: string): string {
  const problem = ledgerPiecePathProblem(dir, rel);
  if (problem !== null) throw new Error(problem);
  return resolve(dir, rel);
}

export function listPieceFiles(
  dir: string,
  maxManifestBytes?: number,
  identity?: ManifestIdentity,
  onText?: (text: string) => void,
): PieceFiles[] {
  const manifest = readLedgerManifest(dir, maxManifestBytes, identity, onText);
  const pieces = manifest?.pieces ?? [legacyPieceRow()];
  return pieces.map((p) => ({
    id: p.id,
    decisions: requireLedgerPiecePath(dir, p.decisions),
    effects: requireLedgerPiecePath(dir, p.effects),
    inputs: requireLedgerPiecePath(dir, p.inputs),
    copyDecisions: requireLedgerPiecePath(dir, copyRel(p.id, "decisions.jsonl")),
    copyEffects: requireLedgerPiecePath(dir, copyRel(p.id, "effects.jsonl")),
    closed: p.closed,
    firstMs: p.firstMs,
    lastMs: p.lastMs,
    n: p.n,
    effectN: p.effectN,
  }));
}

/** Of a file nothing is known of: every window reads the whole of it. */
export const ANY_STAMPS: StampRange = { minMs: -Infinity, maxMs: Infinity, backMs: Infinity };

/** The range with one more row at the end of the file. */
export function withStamp(range: StampRange | undefined, ts: number): StampRange {
  if (!Number.isFinite(ts)) return ANY_STAMPS;
  if (range === undefined) return { minMs: ts, maxMs: ts, backMs: 0 };
  return {
    minMs: Math.min(range.minMs, ts),
    maxMs: Math.max(range.maxMs, ts),
    backMs: Math.max(range.backMs, range.maxMs - ts),
  };
}

export function stampsOf(rows: readonly number[]): StampRange | undefined {
  return rows.reduce<StampRange | undefined>(withStamp, undefined);
}

/**
 * How far back the clock is taken to have gone in a piece closed before 0.14.0,
 * which says only the stamps of its first and its last decision.
 */
export const WINDOW_SLACK_MS = 60_000;

/** The stamps of a piece's decisions. */
export function decisionStampsOf(piece: LedgerPieceRow): StampRange {
  if (piece.decisionStamps) return piece.decisionStamps;
  const { firstMs, lastMs } = piece;
  // The last before the first: the clock was set back in it, and it does not say how far.
  if (firstMs === null || lastMs === null || lastMs < firstMs) return ANY_STAMPS;
  // A row between them can then be earlier than the first, or later than the last, by as much as the clock went back.
  return { minMs: firstMs - WINDOW_SLACK_MS, maxMs: lastMs + WINDOW_SLACK_MS, backMs: WINDOW_SLACK_MS };
}

/** The stamps of a piece's effects. An effect can be written long after its decision, and into the next piece. */
export function effectStampsOf(piece: LedgerPieceRow): StampRange {
  return piece.effectStamps ?? { ...ANY_STAMPS, backMs: decisionStampsOf(piece).backMs };
}

export function overlaps(stamps: StampRange, fromMs: number, toMs: number): boolean {
  return stamps.maxMs >= fromMs && stamps.minMs < toMs;
}

export function parseIndexText(text: string): LedgerIndexLine[] {
  const rows: LedgerIndexLine[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    // The index is appended without fsync, so a crash can leave its last
    // line half written. Such a line is skipped; the ref count below then
    // falls short of the ledger's and the index is rebuilt from the pieces.
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      continue;
    }
    // JSON that is not an object (null, an array, a number, a string) is not a row.
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) continue;
    const raw = parsed as Partial<LedgerIndexLine>;
    if (typeof raw.ref !== "string" || typeof raw.piece !== "string") continue;
    rows.push({
      ref: raw.ref,
      tenantRef: typeof raw.tenantRef === "string" ? raw.tenantRef : "",
      piece: raw.piece,
      ts: typeof raw.ts === "number" ? raw.ts : 0,
      kind: typeof raw.kind === "string" ? raw.kind : "",
      requestHash: typeof raw.requestHash === "string" ? raw.requestHash : "",
      resolves: typeof raw.resolves === "string" ? raw.resolves : null,
      hasEffect: raw.hasEffect === true,
      reasonCode: typeof raw.reasonCode === "string" ? raw.reasonCode : "",
      subject: typeof raw.subject === "string" ? raw.subject : "",
      policyHash: typeof raw.policyHash === "string" ? raw.policyHash : "",
      ...(typeof raw.inputsHash === "string" ? { inputsHash: raw.inputsHash } : {}),
    });
  }
  return rows;
}

export function readLedgerIndex(dir: string): LedgerIndexLine[] {
  try {
    return parseIndexText(readFileSync(indexPath(dir), "utf8"));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
}

/**
 * Decisions the index knows, by distinct ref. An effect adds a second line
 * for its decision's ref, so a line total would overstate what the index
 * holds and let a short index pass as complete.
 */
export function decisionIndexCount(lines: readonly LedgerIndexLine[]): number {
  const refs = new Set<string>();
  for (const l of lines) {
    if (l.kind === "allow" || l.kind === "deny" || l.kind === "defer") refs.add(l.ref);
  }
  return refs.size;
}

/**
 * What the on-disk index names, or null when the file is missing. Doctor
 * compares this to the pieces; a short index is rebuilt on the next open,
 * and a running body already holds in memory every decision it loaded or
 * appended.
 */
export function indexCoverage(dir: string): { refs: number; pieces: Set<string>; unreadAt: number[] } | null {
  if (!existsSync(indexPath(dir))) return null;
  // A report's own read: a line with a repeated member name is left out and
  // its line number returned. The writer reads the index through
  // `parseIndexText` as before.
  let text = "";
  try {
    text = readFileSync(indexPath(dir), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  const all = text.split("\n");
  const unreadAt: number[] = [];
  for (let i = 0; i < all.length; i += 1) {
    if (all[i] !== "" && ledgerLineVerdict(all[i]!) === "leave-out") {
      unreadAt.push(i + 1);
      all[i] = "";
    }
  }
  const lines = parseIndexText(unreadAt.length === 0 ? text : all.join("\n"));
  const pieces = new Set<string>();
  for (const line of lines) pieces.add(line.piece);
  return { refs: decisionIndexCount(lines), pieces, unreadAt };
}

export function manifestExists(dir: string): boolean {
  return existsSync(manifestPath(dir));
}
