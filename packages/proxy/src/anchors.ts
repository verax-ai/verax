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

const HASH = /^[0-9a-f]{64}$/;
const ENTRY_ID = /^[0-9]{1,20}\.[0-9]{1,20}$/;

export function anchorsPath(dir: string): string {
  return join(dir, ANCHORS_NAME);
}

/** The leaf entry the digest route's log holds for this checkpoint. */
export function anchorEntryHash(checkpointHash: string, route: AnchorRoute): string {
  if (!HASH.test(checkpointHash)) throw new Error("anchor-checkpoint-hash");
  if (route === "register") return createHash("sha256").update(Buffer.from(checkpointHash, "hex")).digest("hex");
  throw new Error(`anchor-route-${String(route)}`);
}

/** A CCF transaction id, `<view>.<seqno>`, as SCRAPI names an entry. */
export function isEntryId(value: unknown): value is string {
  return typeof value === "string" && ENTRY_ID.test(value);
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
  const path = anchorsPath(dir);
  const { cut } = opts;
  if (!(cut ? cut.exists(path) : existsSync(path))) return { present: false, rows: [], problems: [] };
  if (cut ? cut.link(path) : lstatSync(path).isSymbolicLink()) return { present: true, rows: [], problems: [`symbolic link: ${path}`] };
  const rows: AnchorRow[] = [];
  const problems: string[] = [];
  const lines = (cut ? cut.text(path) : readFileSync(path, "utf8")).split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!.trim();
    if (line === "") continue;
    if (opts.checkLines === true && ledgerLineVerdict(line) === "leave-out") {
      problems.push(`json-duplicate-key: ${path} line ${i + 1}`);
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      problems.push(`anchor line ${i + 1} is not JSON`);
      continue;
    }
    const row = asRow(parsed);
    if (!row) {
      problems.push(`anchor line ${i + 1} is not an anchor row`);
      continue;
    }
    rows.push(row);
  }
  return { present: true, rows, problems };
}

export function appendAnchor(dir: string, row: AnchorRow): void {
  // An operator's command writes here too, and the body reads what it wrote.
  appendLine(anchorsPath(dir), JSON.stringify(row), { exact: true, mode: 0o666 });
}
