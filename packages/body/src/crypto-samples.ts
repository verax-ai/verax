/**
 * One stored header from the selected state: the newest decision piece, the
 * checkpoint file, and the anchor receipt file. Each read is the last complete
 * line in a bounded tail. A decoded algorithm id is not a signature check, a
 * ledger verdict, or a statement about the running service.
 */
import { join } from "node:path";

import { coseFromHex, decodeCbor, decodeCoseSign1, isCborMap, mapGet } from "@cedulon/cose";
import { anchorsPath, checkpointsPath, decodeSign1, ledgerLineVerdict, listPieceFiles } from "@verax-ai/proxy";

import { describeCoseAlgorithm, type CryptoInventoryRow, type CryptoStatus } from "./crypto-inventory.ts";
import { confinedFile, readStateTail } from "./crypto-state-file.ts";

export const CRYPTO_SAMPLE_TAIL_BYTES = 256 * 1024;
export const CRYPTO_DECISION_PIECE_LIMIT = 8;
export const CRYPTO_MANIFEST_LIMIT_BYTES = 4 * 1024 * 1024;

const MANIFEST_NAME = "ledger-manifest.json";
const BASE64_CANONICAL = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

type Tail =
  | { kind: "missing" }
  | { kind: "refused" }
  | { kind: "reparse" }
  | { kind: "outside" }
  | { kind: "unreadable" }
  | { kind: "limit" }
  | { kind: "fragment" }
  | { kind: "empty" }
  | { kind: "line"; line: string; skippedFragment: boolean };

type ParsedLine = { kind: "malformed" } | { kind: "unreadable" } | { kind: "left-out" } | { kind: "alg"; alg: number };

type Gate = { files: string[] } | { status: CryptoStatus; reason: string };

function stored(
  id: string,
  role: string,
  status: CryptoStatus,
  reason: string | null,
  fields?: Pick<CryptoInventoryRow, "algorithm" | "identifier" | "class">,
): CryptoInventoryRow {
  return {
    id,
    component: "stored-header",
    role,
    operation: "sample",
    algorithm: fields?.algorithm ?? null,
    identifier: fields?.identifier ?? null,
    class: fields?.class ?? null,
    status,
    source: "ledger-header",
    scope: "stored-header",
    reason,
  };
}

function absent(id: string, role: string): CryptoInventoryRow {
  return stored(id, role, "not-configured", null);
}

/** Last complete nonblank line in the tail, or why that line is not available. */
function readTail(stateDir: string, file: string): Tail {
  const read = readStateTail(stateDir, file, CRYPTO_SAMPLE_TAIL_BYTES);
  if (!read.ok) {
    if (read.reason === "missing") return { kind: "missing" };
    if (read.reason === "limit") return { kind: "limit" };
    if (read.reason === "outside") return { kind: "outside" };
    if (read.reason === "reparse-point") return { kind: "reparse" };
    if (read.reason === "link" || read.reason === "not-file") return { kind: "refused" };
    return { kind: "unreadable" };
  }
  if (read.text.length === 0) return { kind: "empty" };
  return classifyTail(read.text, read.startedMidFile);
}

function classifyTail(text: string, startedMidFile: boolean): Tail {
  let body = text;
  if (startedMidFile) {
    const cut = body.indexOf("\n");
    if (cut < 0) return { kind: "limit" };
    body = body.slice(cut + 1);
  }
  const terminated = body.endsWith("\n");
  let skippedFragment = false;
  if (!terminated) {
    const last = body.lastIndexOf("\n");
    if (last < 0) {
      if (startedMidFile) return { kind: "limit" };
      return body.trim() === "" ? { kind: "empty" } : { kind: "fragment" };
    }
    skippedFragment = body.slice(last + 1).trim() !== "";
    body = body.slice(0, last + 1);
  }
  const lines = body.split("\n");
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const line = lines[i]!.trim();
    if (line !== "") return { kind: "line", line, skippedFragment };
  }
  if (startedMidFile) return { kind: "limit" };
  return terminated ? { kind: "empty" } : { kind: "fragment" };
}

function algFromCoseHex(coseHex: string): number | null {
  try {
    const decoded = decodeCoseSign1(coseFromHex(coseHex));
    const header = decodeCbor(decoded.protectedHeader);
    if (!isCborMap(header)) return null;
    const alg = mapGet(header, 1);
    return typeof alg === "number" && Number.isInteger(alg) ? alg : null;
  } catch {
    return null;
  }
}

/** RFC 4648 section 4: the canonical alphabet, the right padding, and nothing after it. */
function canonicalBase64(value: string): Buffer | null {
  if (value.length === 0 || value.length % 4 !== 0 || !BASE64_CANONICAL.test(value)) return null;
  const bytes = Buffer.from(value, "base64");
  if (bytes.length === 0 || bytes.toString("base64") !== value) return null;
  return bytes;
}

function algFromReceipt(bytes: Buffer): number | null {
  try {
    const alg = decodeSign1(bytes).protectedHeader.get(1);
    return typeof alg === "number" && Number.isInteger(alg) ? alg : null;
  } catch {
    return null;
  }
}

function parseCoseLine(line: string): ParsedLine {
  if (ledgerLineVerdict(line) === "leave-out") return { kind: "left-out" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { kind: "malformed" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { kind: "malformed" };
  const coseHex = (parsed as { coseHex?: unknown }).coseHex;
  if (typeof coseHex !== "string" || coseHex.length === 0 || coseHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(coseHex)) {
    return { kind: "malformed" };
  }
  const alg = algFromCoseHex(coseHex);
  return alg === null ? { kind: "unreadable" } : { kind: "alg", alg };
}

function parseReceiptLine(line: string): ParsedLine {
  if (ledgerLineVerdict(line) === "leave-out") return { kind: "left-out" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { kind: "malformed" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { kind: "malformed" };
  const receiptB64 = (parsed as { receiptB64?: unknown }).receiptB64;
  if (typeof receiptB64 !== "string") return { kind: "malformed" };
  const bytes = canonicalBase64(receiptB64);
  if (!bytes) return { kind: "malformed" };
  const alg = algFromReceipt(bytes);
  return alg === null ? { kind: "unreadable" } : { kind: "alg", alg };
}

function rowFromLine(id: string, role: string, parsed: ParsedLine, skippedFragment: boolean): CryptoInventoryRow {
  if (parsed.kind === "malformed") return stored(id, role, "error", "sample-malformed");
  // The sampled line repeats a member name: it is not read, and the row says
  // so in the name `verify` gives such a line.
  if (parsed.kind === "left-out") return stored(id, role, "error", "json-duplicate-key");
  if (parsed.kind === "unreadable") return stored(id, role, "error", "cose-header-unreadable");
  const described = describeCoseAlgorithm(parsed.alg);
  const reason = described.reason ?? (skippedFragment ? "append-fragment" : "unverified-header");
  return stored(id, role, "measured", reason, {
    algorithm: described.algorithm,
    identifier: described.identifier,
    class: described.class,
  });
}

function walk(stateDir: string, id: string, role: string, files: readonly string[], cap: number, parse: (line: string) => ParsedLine): CryptoInventoryRow {
  for (const file of files.slice(0, cap)) {
    const read = readTail(stateDir, file);
    if (read.kind === "line") return rowFromLine(id, role, parse(read.line), read.skippedFragment);
    if (read.kind === "refused") return stored(id, role, "error", "evidence-not-regular");
    if (read.kind === "reparse") return stored(id, role, "error", "reparse-point");
    if (read.kind === "outside") return stored(id, role, "error", "evidence-refused");
    if (read.kind === "unreadable") return stored(id, role, "error", "sample-unreadable");
    if (read.kind === "limit") return stored(id, role, "not-measured", "sample-limit");
    if (read.kind === "fragment") return stored(id, role, "not-measured", "append-fragment");
  }
  if (files.length > cap) return stored(id, role, "not-measured", "sample-limit");
  return stored(id, role, "not-measured", "sample-absent");
}

function decisionGate(stateDir: string): Gate {
  const found = confinedFile(stateDir, join(stateDir, MANIFEST_NAME), "file");
  if (!found.ok) {
    if (found.reason === "missing") return { status: "not-measured", reason: "manifest-missing" };
    if (found.reason === "link" || found.reason === "not-file") return { status: "error", reason: "evidence-not-regular" };
    if (found.reason === "reparse-point") return { status: "error", reason: "reparse-point" };
    if (found.reason === "outside") return { status: "error", reason: "evidence-refused" };
    return { status: "error", reason: "sample-unreadable" };
  }
  try {
    const pieces = listPieceFiles(stateDir, CRYPTO_MANIFEST_LIMIT_BYTES, found.identity);
    return { files: [...pieces].reverse().map((piece) => piece.decisions) };
  } catch (err) {
    const message = err instanceof Error ? err.message : "";
    if (message === "ledger-manifest-limit") return { status: "not-measured", reason: "sample-limit" };
    if (message === "ledger-manifest-refused") return { status: "error", reason: "evidence-not-regular" };
    const confined = message.startsWith("manifest piece path leaves");
    return { status: "error", reason: confined ? "evidence-refused" : "sample-malformed" };
  }
}

function oneFile(stateDir: string, id: string, role: string, file: string, parse: (line: string) => ParsedLine): CryptoInventoryRow {
  return walk(stateDir, id, role, [file], 1, parse);
}

/** The three stored-header rows. `null` state leaves them not-configured. */
export function collectStoredHeaderRows(stateDir: string | null): CryptoInventoryRow[] {
  if (stateDir === null) {
    return [
      absent("anchor-receipt-alg", "anchor-receipt"),
      absent("decision-cose-alg.stored", "decision-record"),
      absent("checkpoint-cose-alg.stored", "checkpoint"),
    ];
  }
  const decisions = decisionGate(stateDir);
  const decision = "files" in decisions
    ? walk(stateDir, "decision-cose-alg.stored", "decision-record", decisions.files, CRYPTO_DECISION_PIECE_LIMIT, parseCoseLine)
    : stored("decision-cose-alg.stored", "decision-record", decisions.status, decisions.reason);
  return [
    oneFile(stateDir, "anchor-receipt-alg", "anchor-receipt", anchorsPath(stateDir), parseReceiptLine),
    decision,
    oneFile(stateDir, "checkpoint-cose-alg.stored", "checkpoint", checkpointsPath(stateDir), parseCoseLine),
  ];
}
