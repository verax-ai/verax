/**
 * One stored header from the selected state: the newest decision piece, the
 * checkpoint file, and the anchor receipt file. Each read is the last complete
 * line in a bounded tail. A decoded algorithm id is not a signature check, a
 * ledger verdict, or a statement about the running service.
 */
import { closeSync, fstatSync, lstatSync, openSync, readSync } from "node:fs";

import { coseFromHex, decodeCbor, decodeCoseSign1, isCborMap, mapGet } from "@cedulon/cose";
import { anchorsPath, checkpointsPath, decodeSign1, listPieceFiles, manifestPath } from "@verax-ai/proxy";

import { describeCoseAlgorithm, type CryptoInventoryRow, type CryptoStatus } from "./crypto-inventory.ts";

export const CRYPTO_SAMPLE_TAIL_BYTES = 256 * 1024;
export const CRYPTO_DECISION_PIECE_LIMIT = 8;
export const CRYPTO_MANIFEST_LIMIT_BYTES = 4 * 1024 * 1024;

type Tail =
  | { kind: "missing" }
  | { kind: "refused" }
  | { kind: "unreadable" }
  | { kind: "limit" }
  | { kind: "fragment" }
  | { kind: "empty" }
  | { kind: "line"; line: string };

type ParsedLine = { kind: "malformed" } | { kind: "unreadable" } | { kind: "alg"; alg: number };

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
function readTail(file: string): Tail {
  let listed: ReturnType<typeof lstatSync>;
  try {
    listed = lstatSync(file);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? { kind: "missing" } : { kind: "unreadable" };
  }
  if (listed.isSymbolicLink() || !listed.isFile()) return { kind: "refused" };
  if (listed.size === 0) return { kind: "empty" };
  const offset = listed.size > CRYPTO_SAMPLE_TAIL_BYTES ? listed.size - CRYPTO_SAMPLE_TAIL_BYTES : 0;
  const length = listed.size - offset;
  let fd: number;
  try {
    fd = openSync(file, "r");
  } catch {
    return { kind: "unreadable" };
  }
  try {
    if (!fstatSync(fd).isFile()) return { kind: "refused" };
    const buf = Buffer.alloc(length);
    const n = readSync(fd, buf, 0, length, offset);
    return classifyTail(buf.subarray(0, n).toString("utf8"), offset > 0);
  } catch {
    return { kind: "unreadable" };
  } finally {
    closeSync(fd);
  }
}

function classifyTail(text: string, startedMidFile: boolean): Tail {
  let body = text;
  if (startedMidFile) {
    const cut = body.indexOf("\n");
    if (cut < 0) return { kind: "limit" };
    body = body.slice(cut + 1);
  }
  const terminated = text.endsWith("\n");
  if (!terminated) {
    const last = body.lastIndexOf("\n");
    if (last < 0) {
      if (startedMidFile) return { kind: "limit" };
      return body.trim() === "" ? { kind: "empty" } : { kind: "fragment" };
    }
    body = body.slice(0, last + 1);
  }
  const lines = body.split("\n");
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const line = lines[i]!.trim();
    if (line !== "") return { kind: "line", line };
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

function algFromReceipt(receiptB64: string): number | null {
  try {
    const bytes = Buffer.from(receiptB64, "base64");
    if (bytes.length === 0) return null;
    const alg = decodeSign1(bytes).protectedHeader.get(1);
    return typeof alg === "number" && Number.isInteger(alg) ? alg : null;
  } catch {
    return null;
  }
}

function parseCoseLine(line: string): ParsedLine {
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
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { kind: "malformed" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { kind: "malformed" };
  const receiptB64 = (parsed as { receiptB64?: unknown }).receiptB64;
  if (typeof receiptB64 !== "string" || receiptB64.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(receiptB64)) {
    return { kind: "malformed" };
  }
  const alg = algFromReceipt(receiptB64);
  return alg === null ? { kind: "unreadable" } : { kind: "alg", alg };
}

function rowFromLine(id: string, role: string, parsed: ParsedLine): CryptoInventoryRow {
  if (parsed.kind === "malformed") return stored(id, role, "error", "sample-malformed");
  if (parsed.kind === "unreadable") return stored(id, role, "error", "cose-header-unreadable");
  const described = describeCoseAlgorithm(parsed.alg);
  return stored(id, role, "measured", described.reason ?? "unverified-header", {
    algorithm: described.algorithm,
    identifier: described.identifier,
    class: described.class,
  });
}

function walk(id: string, role: string, files: readonly string[], cap: number, parse: (line: string) => ParsedLine): CryptoInventoryRow {
  let fragment = false;
  for (const file of files.slice(0, cap)) {
    const read = readTail(file);
    if (read.kind === "line") return rowFromLine(id, role, parse(read.line));
    if (read.kind === "refused") return stored(id, role, "error", "evidence-not-regular");
    if (read.kind === "unreadable") return stored(id, role, "error", "sample-unreadable");
    if (read.kind === "limit") return stored(id, role, "not-measured", "sample-limit");
    if (read.kind === "fragment") fragment = true;
  }
  if (files.length > cap) return stored(id, role, "not-measured", "sample-limit");
  if (fragment) return stored(id, role, "not-measured", "append-fragment");
  return stored(id, role, "not-measured", "sample-absent");
}

function manifestGate(stateDir: string): "absent" | "ok" | "refused" | "limit" | "unreadable" {
  let listed: ReturnType<typeof lstatSync>;
  try {
    listed = lstatSync(manifestPath(stateDir));
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? "absent" : "unreadable";
  }
  if (listed.isSymbolicLink() || !listed.isFile()) return "refused";
  if (listed.size > CRYPTO_MANIFEST_LIMIT_BYTES) return "limit";
  return "ok";
}

function decisionGate(stateDir: string): Gate {
  const gate = manifestGate(stateDir);
  if (gate === "refused") return { status: "error", reason: "evidence-not-regular" };
  if (gate === "limit") return { status: "not-measured", reason: "sample-limit" };
  if (gate === "unreadable") return { status: "error", reason: "sample-unreadable" };
  try {
    const pieces = listPieceFiles(stateDir);
    return { files: [...pieces].reverse().map((piece) => piece.decisions) };
  } catch (err) {
    const message = err instanceof Error ? err.message : "";
    const confined = message.startsWith("manifest piece path leaves");
    return { status: "error", reason: confined ? "evidence-refused" : "sample-malformed" };
  }
}

function oneFile(id: string, role: string, file: string, parse: (line: string) => ParsedLine): CryptoInventoryRow {
  return walk(id, role, [file], 1, parse);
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
    ? walk("decision-cose-alg.stored", "decision-record", decisions.files, CRYPTO_DECISION_PIECE_LIMIT, parseCoseLine)
    : stored("decision-cose-alg.stored", "decision-record", decisions.status, decisions.reason);
  return [
    oneFile("anchor-receipt-alg", "anchor-receipt", anchorsPath(stateDir), parseReceiptLine),
    decision,
    oneFile("checkpoint-cose-alg.stored", "checkpoint", checkpointsPath(stateDir), parseCoseLine),
  ];
}
