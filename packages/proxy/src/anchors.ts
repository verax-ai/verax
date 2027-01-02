/**
 * Checkpoints registered with a Transparency Service run by someone else.
 *
 * `verax anchor` sends a service the SHA-256 of a checkpoint's COSE octets
 * (the checkpoint hash core-03 defines) and nothing else: the window, the
 * counts and the head stay on this machine. The service appends that digest to
 * its RFC 9162 log and returns a COSE Receipt, which is kept here, one row per
 * checkpoint and service, so `verax verify` can check it later with no network.
 *
 * What a verified receipt adds is a second party: the service's log held this
 * checkpoint at the tree size in the receipt, under the service's key. A
 * receipt does not show the service agrees with anything the checkpoint
 * counts, and a reader who has only these files cannot tell whether a newer
 * checkpoint was registered and then removed from them; asking the service is
 * the check for that.
 */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { appendLine } from "./append-line.ts";
import type { LedgerCut } from "./ledger-cut.ts";
import { ledgerLineVerdict } from "./ledger-lines.ts";

export const ANCHORS_NAME = "checkpoint-anchors.jsonl";

/**
 * `register`: the digest route; the log's leaf entry is SHA-256 of the 32
 * checkpoint-hash octets. `entries`: SCRAPI; the witness registers a Signed
 * Statement for the checkpoint and the row keeps it beside the receipt.
 */
export type AnchorRoute = "register" | "entries";

/** A receipt from the digest route, over an RFC 9162 log. */
export type DigestAnchorRow = {
  v: 1;
  checkpointHash: string;
  service: string;
  route: "register";
  entryHash: string;
  leafIndex: number;
  treeSize: number;
  receiptB64: string;
  atMs: number;
};

/**
 * A Signed Statement registered over SCRAPI and the receipt for it. The
 * receipt commits to the SHA-256 of `statementB64`'s octets, and `entryId` is
 * the service's name for the entry (a CCF transaction id).
 */
export type StatementAnchorRow = {
  v: 2;
  checkpointHash: string;
  service: string;
  route: "entries";
  entryId: string;
  statementB64: string;
  receiptB64: string;
  atMs: number;
};

export type AnchorRow = DigestAnchorRow | StatementAnchorRow;

/** A paired-receipt row for a SHA-512 checkpoint on the digest route. */
export type Sha512DigestAnchorRow = {
  v: 3;
  checkpointHash: string;
  service: string;
  route: "register";
  entryHash: string;
  leafIndex: number;
  treeSize: number;
  receiptB64: string;
  pqReceiptB64: string;
  atMs: number;
};

/** A Signed Statement row for a SHA-512 checkpoint registered over SCRAPI. */
export type Sha512StatementAnchorRow = {
  v: 3;
  checkpointHash: string;
  service: string;
  route: "entries";
  entryId: string;
  statementB64: string;
  receiptB64: string;
  atMs: number;
};

export type Sha512AnchorRow = Sha512DigestAnchorRow | Sha512StatementAnchorRow;

export type AnchorFileEntry =
  | { kind: "row"; row: AnchorRow; line: number }
  | { kind: "sha512"; row: Sha512AnchorRow; line: number }
  | { kind: "problem"; problem: string; line: number };

export type AnchorFileRead = {
  present: boolean;
  entries: AnchorFileEntry[];
};

const HASH = /^[0-9a-f]{64}$/;
const SHA512_IDENTITY = /^[0-9a-f]{128}$/;
const ENTRY_ID = /^[0-9]{1,20}\.[0-9]{1,20}$/;

const V3_REGISTER_KEYS = new Set([
  "v",
  "checkpointHash",
  "service",
  "route",
  "entryHash",
  "leafIndex",
  "treeSize",
  "receiptB64",
  "pqReceiptB64",
  "atMs",
]);

const V3_ENTRIES_KEYS = new Set([
  "v",
  "checkpointHash",
  "service",
  "route",
  "entryId",
  "statementB64",
  "receiptB64",
  "atMs",
]);

export function anchorsPath(dir: string): string {
  return join(dir, ANCHORS_NAME);
}

/** The leaf entry the digest route's log holds for this checkpoint. */
export function anchorEntryHash(checkpointHash: string, route: AnchorRoute): string {
  if (!HASH.test(checkpointHash)) throw new Error("anchor-checkpoint-hash");
  if (route === "register") return createHash("sha256").update(Buffer.from(checkpointHash, "hex")).digest("hex");
  throw new Error(`anchor-route-${String(route)}`);
}

/** The leaf entry the SHA-512 digest log holds for a 64-octet checkpoint identity. */
export function anchorEntryHashSha512(identity: string): string {
  if (typeof identity !== "string" || !SHA512_IDENTITY.test(identity)) throw new Error("anchor-checkpoint-hash");
  return createHash("sha512").update(Buffer.from(identity, "hex")).digest("hex");
}

/** A CCF transaction id, `<view>.<seqno>`, as SCRAPI names an entry. */
export function isEntryId(value: unknown): value is string {
  return typeof value === "string" && ENTRY_ID.test(value);
}

function isCanonicalBase64(value: unknown): value is string {
  if (typeof value !== "string" || value === "") return false;
  return Buffer.from(value, "base64").toString("base64") === value;
}

function hasExactKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  const keys = Object.getOwnPropertyNames(obj);
  if (keys.length !== allowed.size) return false;
  for (const key of keys) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function asRow(value: unknown): AnchorRow | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const r = value as Record<string, unknown>;
  if (typeof r.checkpointHash !== "string" || !HASH.test(r.checkpointHash)) return null;
  if (typeof r.service !== "string" || r.service === "") return null;
  if (typeof r.receiptB64 !== "string" || r.receiptB64 === "") return null;
  if (typeof r.atMs !== "number") return null;
  if (r.v === 1 && r.route === "register") {
    if (typeof r.entryHash !== "string" || !HASH.test(r.entryHash)) return null;
    if (!Number.isSafeInteger(r.leafIndex) || !Number.isSafeInteger(r.treeSize)) return null;
    return r as DigestAnchorRow;
  }
  if (r.v === 2 && r.route === "entries") {
    if (!isEntryId(r.entryId)) return null;
    if (typeof r.statementB64 !== "string" || r.statementB64 === "") return null;
    return r as StatementAnchorRow;
  }
  return null;
}

function asSha512Row(value: unknown): Sha512AnchorRow | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const r = value as Record<string, unknown>;
  if (!Object.prototype.hasOwnProperty.call(r, "v") || r.v !== 3) return null;
  if (!Object.prototype.hasOwnProperty.call(r, "route")) return null;
  if (r.route !== "register" && r.route !== "entries") return null;
  const allowed = r.route === "register" ? V3_REGISTER_KEYS : V3_ENTRIES_KEYS;
  if (!hasExactKeys(r, allowed)) return null;
  if (typeof r.checkpointHash !== "string" || !SHA512_IDENTITY.test(r.checkpointHash)) return null;
  if (typeof r.service !== "string" || r.service === "") return null;
  if (typeof r.atMs !== "number" || !Number.isSafeInteger(r.atMs) || r.atMs < 0) return null;
  if (!isCanonicalBase64(r.receiptB64)) return null;
  if (r.route === "register") {
    if (typeof r.entryHash !== "string" || !SHA512_IDENTITY.test(r.entryHash)) return null;
    if (
      typeof r.leafIndex !== "number" ||
      typeof r.treeSize !== "number" ||
      !Number.isSafeInteger(r.leafIndex) ||
      !Number.isSafeInteger(r.treeSize) ||
      r.leafIndex < 0 ||
      r.leafIndex >= r.treeSize
    ) {
      return null;
    }
    if (!isCanonicalBase64(r.pqReceiptB64)) return null;
    return r as Sha512DigestAnchorRow;
  }
  if (!isEntryId(r.entryId)) return null;
  if (!isCanonicalBase64(r.statementB64)) return null;
  return r as Sha512StatementAnchorRow;
}

/**
 * Every non-blank line in file order, for the verifier: a classic row, a `v: 3`
 * row with its physical line number, or a problem with today's text. With
 * `cut` the file is read as it stood when the cut was taken.
 */
export function readAnchorEntries(
  dir: string,
  opts: { checkLines?: boolean; cut?: LedgerCut<unknown> } = {},
): AnchorFileRead {
  const path = anchorsPath(dir);
  const { cut } = opts;
  if (!(cut ? cut.exists(path) : existsSync(path))) return { present: false, entries: [] };
  if (cut ? cut.link(path) : lstatSync(path).isSymbolicLink()) {
    return { present: true, entries: [{ kind: "problem", problem: `symbolic link: ${path}`, line: 0 }] };
  }
  const entries: AnchorFileEntry[] = [];
  const lines = (cut ? cut.text(path) : readFileSync(path, "utf8")).split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!.trim();
    if (line === "") continue;
    const lineNumber = i + 1;
    if (opts.checkLines === true && ledgerLineVerdict(line) === "leave-out") {
      entries.push({ kind: "problem", problem: `json-duplicate-key: ${path} line ${lineNumber}`, line: lineNumber });
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      entries.push({ kind: "problem", problem: `anchor line ${lineNumber} is not JSON`, line: lineNumber });
      continue;
    }
    const row = asRow(parsed);
    if (row) {
      entries.push({ kind: "row", row, line: lineNumber });
      continue;
    }
    const sha512Row = asSha512Row(parsed);
    if (sha512Row) {
      entries.push({ kind: "sha512", row: sha512Row, line: lineNumber });
      continue;
    }
    entries.push({ kind: "problem", problem: `anchor line ${lineNumber} is not an anchor row`, line: lineNumber });
  }
  return { present: true, entries };
}

/**
 * Rows in file order. A line that is not a row is named, not skipped silently.
 *
 * `checkLines` is for a reader that states a result: a line with a repeated
 * member name is then named `json-duplicate-key` and left out, as `verify`
 * names one in the other ledger files. The witness and `verax anchor` stop
 * before they use this read without the check. With `cut` the file is read as
 * it stood when the cut was taken.
 */
export function readAnchors(
  dir: string,
  opts: { checkLines?: boolean; cut?: LedgerCut<unknown> } = {},
): { present: boolean; rows: AnchorRow[]; problems: string[] } {
  const read = readAnchorEntries(dir, opts);
  if (!read.present) return { present: false, rows: [], problems: [] };
  const rows: AnchorRow[] = [];
  const problems: string[] = [];
  for (const entry of read.entries) {
    if (entry.kind === "row") {
      rows.push(entry.row);
    } else if (entry.kind === "sha512") {
      problems.push(`anchor line ${entry.line} is not an anchor row`);
    } else {
      problems.push(entry.problem);
    }
  }
  return { present: true, rows, problems };
}

export function appendAnchor(dir: string, row: AnchorRow): void {
  // An operator's command writes here too, and the body reads what it wrote.
  appendLine(anchorsPath(dir), JSON.stringify(row), { exact: true, mode: 0o666 });
}
