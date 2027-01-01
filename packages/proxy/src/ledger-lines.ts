/**
 * One reader for the ledger's JSON lines. A line such as
 * `{"ref":"a","ref":"b"}` parses with `JSON.parse` to its last value, and
 * `verify` refuses it as `json-duplicate-key`. A reader that would act on such
 * a line leaves it out instead and counts it: a report that left a line out
 * cannot say its check passed, and a reader that only collects values hands
 * the count to its caller.
 *
 * The ledger writer uses this same check and stops. Leaving the line out
 * would change the next line it writes.
 */
import { readFileSync } from "node:fs";

import { jsonDuplicateMemberName } from "@cedulon/core";
import type { LedgerCut } from "./ledger-cut.ts";

/** What a reader does with one ledger line. */
export type LedgerLineVerdict = "use" | "leave-out";

/**
 * The check on one line, for readers that walk lines themselves (a tail, a
 * bounded sample, a walk from the end). A line with a repeated member name
 * is left out; any other line is used, including one that does not parse,
 * which stays the reader's own problem.
 */
export function ledgerLineVerdict(line: string): LedgerLineVerdict {
  return jsonDuplicateMemberName(line) === null ? "use" : "leave-out";
}

/**
 * The token id a line of `revoked-jti.jsonl` takes back. Null when the line names none: it does not
 * parse, repeats a member name, or has no `jti` with a text in it. Such a line was meant to name a
 * token, so everyone who reads the file refuses every token while it is there.
 */
export function revokedIdOf(line: string): string | null {
  if (ledgerLineVerdict(line) === "leave-out") return null;
  try {
    const row = JSON.parse(line) as { jti?: unknown } | null;
    return typeof row?.jti === "string" && row.jti !== "" ? row.jti : null;
  } catch {
    return null;
  }
}

/** 1-based line of the first repeated member name, or null. A blank line is not a line. */
export function repeatedMemberLine(text: string): number | null {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line === "") continue;
    if (ledgerLineVerdict(line) === "leave-out") return i + 1;
  }
  return null;
}

/** One JSON document. True when its text repeats a member name. */
export function repeatedMemberDocument(text: string): boolean {
  return ledgerLineVerdict(text) === "leave-out";
}

export type LedgerLines = {
  /** The lines to parse, in file order, without the empty ones. */
  lines: string[];
  /** How many lines were left out. */
  unread: number;
  /** The 1-based line number of each line left out, so a command that reads a file twice counts a line once. */
  unreadAt: number[];
};

/** `text` split into the lines to parse and the lines left out. */
export function splitLedgerLines(text: string): LedgerLines {
  const lines: string[] = [];
  const unreadAt: number[] = [];
  const all = text.split("\n");
  for (let i = 0; i < all.length; i += 1) {
    const line = all[i]!;
    if (line === "") continue;
    if (ledgerLineVerdict(line) === "leave-out") unreadAt.push(i + 1);
    else lines.push(line);
  }
  return { lines, unread: unreadAt.length, unreadAt };
}

/**
 * The text without a last line that was never finished. The writer ends every
 * row, so half a row at the end holds no call, and the rows before it are read.
 */
export function finishedLines(text: string): string {
  const end = text.lastIndexOf("\n") + 1;
  if (end === text.length) return text;
  try {
    JSON.parse(text.slice(end));
    return text;
  } catch {
    return text.slice(0, end);
  }
}

/** The whole file, or no text when it is not there. */
export function readFileIfThere(path: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return "";
    throw err;
  }
}

/**
 * The ledger file at `path`, split as `splitLedgerLines` does. A missing file
 * has no lines. With `cut` the file is read as it stood when the cut was taken.
 */
export function readLedgerLines(path: string, opts: { cut?: LedgerCut<unknown> }): LedgerLines;
export function readLedgerLines(path: string): LedgerLines;
export function readLedgerLines(path: string, { cut }: { cut?: LedgerCut<unknown> } = {}): LedgerLines {
  let text: string;
  try {
    text = cut ? cut.text(path) : readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { lines: [], unread: 0, unreadAt: [] };
    throw err;
  }
  return splitLedgerLines(text);
}

export function readLines(path: string, opts: { cut?: LedgerCut<unknown> }): string[];
export function readLines(path: string): string[];
export function readLines(path: string, opts: { cut?: LedgerCut<unknown> } = {}): string[] {
  return readLedgerLines(path, opts).lines;
}

/** The text a report line ends with when it left lines out; empty when it left none. */
export function unreadLinesSegment(count: number): string {
  return count > 0 ? ` | unread-lines ${count}` : "";
}
