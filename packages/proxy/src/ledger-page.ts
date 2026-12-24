// The ledger a page at a time, in the order its files hold the rows.
//
// A window asks by stamp, and stamps do not always grow with the file: two
// calls that end together are written in either order, and a clock can be set
// back. A page asks by place, so a row stands before a place or after it
// whatever its stamp says, and a reader that goes from place to place meets
// each row once.
//
// A place is a piece and the bytes of its two files that stand before it:
// `legacy:81234:40221`. The files are append-only and a closed piece keeps
// its name, so a place stays what it was.

import type { open as fsOpen } from "node:fs/promises";

import { endOfRows, isRowStart, readJsonlTail, type TailVisit } from "./jsonl-tail.ts";
import { requireLedgerPiecePath, type LedgerPieceRow } from "./ledger-manifest.ts";
import type { SignedDecisionRecord } from "@cedulon/core";
import type { LedgerEffect } from "./types.ts";

export type LedgerPageAsk = {
  limit: number;
  /** The rows that stand before this place. */
  before?: string;
  /** What was written after this place. */
  after?: string;
};

export type LedgerPage = {
  decisions: SignedDecisionRecord[];
  effects: LedgerEffect[];
  /** Asked with `before`, it gives the rows that stand above these. Null when none do. Absent on what `after` gives. */
  older?: string | null;
  /** Asked with `after`, it gives what is written from now on. Absent on what `before` gives. */
  newer?: string;
  /**
   * Set when these rows do not join on to `after`: more came since than one
   * answer holds, or it is no place in this ledger. They are the newest page.
   */
  gap?: true;
  /** Lines the read reached and left out for a repeated member name. */
  unread: number;
};

export type LedgerPageSource = {
  dir: string;
  /** The pieces as they were when the page was asked for, oldest first. */
  pieces: readonly LedgerPieceRow[];
  /** The bytes of the last piece's files at that moment, without a line that was being written. Nothing after them is read. */
  ends: Readonly<Record<LedgerFile, number>>;
  /** Whether an effect of this ref is on the disk. */
  hasEffect(ref: string): boolean;
  open: typeof fsOpen;
};

/** More effects than this after a place are not a poll's answer. */
const MAX_EFFECTS_SINCE = 5_000;

export type LedgerFile = "decisions" | "effects";
type Spot = { piece: number; offset: number };
type Place = { decisions: Spot; effects: Spot };

const PLACE = /^([^:]+):(\d{1,15})(?::(\d{1,15}))?$/;

/** The page asked for, or null when `before` names no place in this ledger. */
export async function readLedgerPage(source: LedgerPageSource, ask: LedgerPageAsk): Promise<LedgerPage | null> {
  const last = source.pieces.length - 1;
  const effectsEnd = await effectsEndOf(source);
  if (ask.before !== undefined) {
    const place = await placeOf(source, ask.before);
    return place === null ? null : pageUpTo(source, place.decisions, effectsEnd, ask.limit);
  }

  const decisionsPath = pathOf(source, last, "decisions");
  const decisionsEnd = {
    piece: last,
    offset: await endOfRows(decisionsPath, source.ends.decisions, source.open),
  };
  const newer = `${source.pieces[last]!.id}:${decisionsEnd.offset}:${effectsEnd.offset}`;

  if (ask.after !== undefined) {
    const since = await placeOf(source, ask.after);
    if (since !== null) {
      const decisions = await read<SignedDecisionRecord>(source, "decisions", since.decisions, decisionsEnd, upTo(ask.limit));
      const effects = await read<LedgerEffect>(source, "effects", since.effects, effectsEnd, upTo(MAX_EFFECTS_SINCE));
      if (!decisions.stopped && !effects.stopped) {
        return { decisions: decisions.rows, effects: effects.rows, newer, unread: decisions.leftOut.length + effects.leftOut.length };
      }
    }
  }
  const page = await pageUpTo(source, decisionsEnd, effectsEnd, ask.limit);
  return { ...page, newer, ...(ask.after !== undefined ? { gap: true as const } : {}) };
}

/** Reads one kind of row between two places, the newest first, over as many pieces as it takes. */
async function read<T>(
  source: Pick<LedgerPageSource, "dir" | "pieces" | "open">,
  file: LedgerFile,
  from: Spot,
  to: Spot,
  visit: (row: T, at: Spot) => TailVisit,
): Promise<{ rows: T[]; stopped: boolean; leftOut: string[] }> {
  const parts: T[][] = [];
  let stopped = false;
  const leftOut: string[] = [];
  for (let piece = to.piece; piece >= from.piece && !stopped; piece -= 1) {
    const rows = await readJsonlTail<T>(
      pathOf(source, piece, file),
      (row, start) => {
        const verdict = visit(row, { piece, offset: start });
        if (verdict === "stop") stopped = true;
        return verdict;
      },
      {
        open: source.open,
        ...(piece === from.piece ? { startOffset: from.offset } : {}),
        ...(piece === to.piece ? { endOffset: to.offset } : {}),
        leftOut: (_line, start) => void leftOut.push(lineAt(source.pieces[piece]!, start)),
      },
    );
    parts.unshift(rows);
  }
  return { rows: parts.flat(), stopped, leftOut };
}

/** One name for a line, so that two reads that meet it count it once. */
export function lineAt(piece: LedgerPieceRow, start: number): string {
  return `${piece.id}:${start}`;
}

function upTo(limit: number): () => TailVisit {
  let taken = 0;
  return () => {
    if (taken >= limit) return "stop";
    taken += 1;
    return "take";
  };
}

/** The newest `limit` decisions that stand before `end`, and the effects of those. */
async function pageUpTo(source: LedgerPageSource, end: Spot, effectsEnd: Spot, limit: number): Promise<LedgerPage> {
  let oldest = end;
  const take = upTo(limit);
  const decisions = await read<SignedDecisionRecord>(source, "decisions", { piece: 0, offset: 0 }, end, (_row, at) => {
    const verdict = take();
    if (verdict === "take") oldest = at;
    return verdict;
  });
  const effects = await effectsOf(source, decisions.rows, oldest.piece, effectsEnd);
  return {
    decisions: decisions.rows,
    effects: effects.rows,
    // The read stops at one row too many, so there is one.
    older: decisions.stopped ? `${source.pieces[oldest.piece]!.id}:${oldest.offset}` : null,
    unread: decisions.leftOut.length + effects.leftOut.length,
  };
}

/**
 * The effects of these decisions, however late they were written. An effect
 * is written after its decision, into the same piece or a later one, so the
 * pieces are read from the oldest decision's on, up to the one that holds the
 * last effect. A refused second effect stands after the first. It comes along
 * from the pieces that were read; `after` gives every one.
 */
export async function effectsOf(
  source: Pick<LedgerPageSource, "dir" | "pieces" | "hasEffect" | "open">,
  decisions: readonly SignedDecisionRecord[],
  fromPiece: number,
  to: Spot,
): Promise<{ rows: LedgerEffect[]; leftOut: string[] }> {
  const wanted = new Set<string>();
  for (const { claims } of decisions) {
    if (claims.ref !== null && source.hasEffect(claims.ref)) wanted.add(claims.ref);
  }
  const missing = new Set(wanted);
  const rows: LedgerEffect[] = [];
  const leftOut: string[] = [];
  for (let piece = fromPiece; piece <= to.piece && missing.size > 0; piece += 1) {
    const end = piece === to.piece ? to : { piece, offset: Number.MAX_SAFE_INTEGER };
    const part = await read<LedgerEffect>(source, "effects", { piece, offset: 0 }, end, ({ row }) => {
      if (missing.size === 0) return "stop";
      if (!wanted.has(row.ref)) return "skip";
      if (row.effectClass !== "duplicate-effect") missing.delete(row.ref);
      return "take";
    });
    rows.push(...part.rows);
    leftOut.push(...part.leftOut);
  }
  return { rows, leftOut };
}

/** Where the effects end. */
export async function effectsEndOf(source: Pick<LedgerPageSource, "dir" | "pieces" | "ends" | "open">): Promise<Spot> {
  const piece = source.pieces.length - 1;
  return { piece, offset: await endOfRows(pathOf(source, piece, "effects"), source.ends.effects, source.open) };
}

async function placeOf(source: LedgerPageSource, said: string): Promise<Place | null> {
  const parts = PLACE.exec(said);
  if (parts === null) return null;
  const piece = source.pieces.findIndex((p) => p.id === parts[1]);
  if (piece === -1) return null;
  const place: Place = {
    decisions: { piece, offset: Number(parts[2]) },
    effects: { piece, offset: Number(parts[3] ?? 0) },
  };
  for (const file of ["decisions", "effects"] as const) {
    if (!(await isRowStart(pathOf(source, piece, file), place[file].offset, source.open))) return null;
  }
  return place;
}

function pathOf(source: Pick<LedgerPageSource, "dir" | "pieces">, piece: number, file: LedgerFile): string {
  return requireLedgerPiecePath(source.dir, source.pieces[piece]![file]);
}
