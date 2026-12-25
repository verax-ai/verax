import { readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import type { SignedCheckpoint } from "@cedulon/checkpoint";
import { jsonDuplicateMemberName } from "@cedulon/core";

import type { LedgerCut } from "./ledger-cut.ts";
import { ledgerLineVerdict, repeatedMemberLine } from "./ledger-lines.ts";

export function checkpointsPath(dir: string): string {
  return join(dir, "checkpoints.jsonl");
}

/**
 * The checkpoint rows, for a reader that only collects them. A line with a
 * repeated member name is left out, as a torn line is, and `unread` counts
 * those so the caller can say so. `skipped` counts every non-empty line that
 * did not produce a checkpoint row (repeated-member lines, torn lines, and
 * JSON lines without `claims` or a string `coseHex`) without changing `unread`.
 */
export function loadCheckpoints(dir: string): SignedCheckpoint[] & { unread: number; skipped: number } {
  let text: string;
  try {
    text = readFileSync(checkpointsPath(dir), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return Object.assign([], { unread: 0, skipped: 0 });
    throw err;
  }
  const out: SignedCheckpoint[] = [];
  let unread = 0;
  let skipped = 0;
  for (const line of text.split("\n")) {
    if (line === "") continue;
    if (ledgerLineVerdict(line) === "leave-out") {
      unread += 1;
      skipped += 1;
      continue;
    }
    try {
      const row = JSON.parse(line) as SignedCheckpoint;
      if (row && typeof row === "object" && row.claims && typeof row.coseHex === "string") {
        out.push(row);
      } else {
        skipped += 1;
      }
    } catch {
      // skip a truncated line; the next honest row still loads
      skipped += 1;
    }
  }
  return Object.assign(out, { unread, skipped });
}

/**
 * The checkpoint rows for a signed explain answer. A line with a repeated
 * member name stops that answer before any finding is built. The thrown
 * message is `checkpoint-line-repeated-member:<file>:<line>`. The reporting
 * reader is `loadCheckpoints`, which leaves that line out. `skipped` counts
 * every non-empty line that did not produce a checkpoint row.
 */
export function loadParsedCheckpoints(dir: string): SignedCheckpoint[] & { skipped: number } {
  const path = checkpointsPath(dir);
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return Object.assign([], { skipped: 0 });
    throw err;
  }
  const found = repeatedMemberLine(text);
  if (found !== null) {
    const rel = relative(resolve(dir), resolve(path));
    const name = rel === "" ? path : rel.replaceAll("\\", "/");
    throw new Error(`checkpoint-line-repeated-member:${name}:${found}`);
  }
  const out: SignedCheckpoint[] = [];
  let skipped = 0;
  for (const line of text.split("\n")) {
    if (line === "") continue;
    try {
      const row = JSON.parse(line) as SignedCheckpoint;
      if (row && typeof row === "object" && row.claims && typeof row.coseHex === "string") {
        out.push(row);
      } else {
        skipped += 1;
      }
    } catch {
      // skip a truncated line; the next honest row still loads
      skipped += 1;
    }
  }
  return Object.assign(out, { skipped });
}

function isCheckpointRow(row: unknown): row is SignedCheckpoint {
  if (!row || typeof row !== "object" || Array.isArray(row)) return false;
  const rec = row as { claims?: unknown; coseHex?: unknown };
  return Boolean(rec.claims) && typeof rec.coseHex === "string";
}

/**
 * Every non-empty line is either a checkpoint row or a named problem.
 * A missing file is an empty result with no problem. A line that does not
 * parse, and a line that parses but is not a checkpoint, are both problems.
 * With `cut` the file is read as it stood when the cut was taken.
 */
export function readCheckpointFile(dir: string, opts: { cut?: LedgerCut<unknown> }): { rows: SignedCheckpoint[]; problems: string[] };
export function readCheckpointFile(dir: string): { rows: SignedCheckpoint[]; problems: string[] };
export function readCheckpointFile(dir: string, { cut }: { cut?: LedgerCut<unknown> } = {}): { rows: SignedCheckpoint[]; problems: string[] } {
  let text: string;
  try {
    text = cut ? cut.text(checkpointsPath(dir)) : readFileSync(checkpointsPath(dir), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { rows: [], problems: [] };
    return { rows: [], problems: ["checkpoint file could not be read"] };
  }
  const rows: SignedCheckpoint[] = [];
  const problems: string[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line === "") continue;
    if (jsonDuplicateMemberName(line) !== null) {
      problems.push(`json-duplicate-key: ${checkpointsPath(dir)} line ${i + 1}`);
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      problems.push(`checkpoint line ${i + 1} is not a checkpoint`);
      continue;
    }
    if (!isCheckpointRow(parsed)) {
      problems.push(`checkpoint line ${i + 1} is not a checkpoint`);
      continue;
    }
    rows.push(parsed);
  }
  return { rows, problems };
}
