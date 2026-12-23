/**
 * `verax anchor <stateDir> --service <url>` registers each checkpoint this
 * ledger holds with a SCITT Transparency Service that someone else runs, and
 * keeps the COSE Receipt it returns in `checkpoint-anchors.jsonl`.
 *
 * Only the checkpoint hash leaves the machine: `POST <service>/register` with
 * `{"capsule_id": <SHA-256 of the checkpoint's COSE octets>}`. The window, the
 * counts and the head stay here. A checkpoint already anchored at that service
 * is not sent again.
 *
 * `--service-key <pem>` checks each receipt as it arrives and refuses to keep
 * one that does not verify. Without it the receipt is kept and `verax verify
 * --anchor-key` is where it is first checked.
 */
import { createHash, createPublicKey, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { types } from "node:util";

import {
  anchorEntryHash,
  anchorEntryHashSha512,
  anchorsPath,
  appendAnchor,
  checkpointStatement,
  checkpointsPath,
  decodeCborItem,
  isEntryId,
  readAnchors,
  readCcfReceipt,
  readCheckpointFile,
  readIssuerChain,
  repeatedMemberDocument,
  repeatedMemberLine,
  verifyCcfReceipt,
  verifyReceipt,
  verifySha512ReceiptPair,
  type AnchorRow,
  type Sha512AnchorRow,
  type Sha512DigestAnchorRow,
  type Sha512ReceiptPairKeys as ReceiptPairKeys,
  type Sha512StatementAnchorRow,
} from "@verax-ai/proxy";
import { checkpointHash } from "@cedulon/checkpoint";

export const EX_ANCHOR_FAILED = 1;
const EX_USAGE = 64;

function usage(): string {
  return [
    "usage: verax anchor <stateDir> --service <url> [--x5chain <chain.pem>] [--service-key <public.pem>] [--token-file <file>] [--json]",
    "",
    "  --service <url>        the Transparency Service, for example https://witness.agentactioncapsule.org.",
    "                         https only; http is accepted for a loopback address.",
    "  --x5chain <file>       register over SCRAPI (POST /entries) as a Signed Statement the witness key signs;",
    "                         the file is the PEM chain for that key, leaf first, then its CA certificates",
    "  --service-key <file>   the service's public key; each receipt must verify under it before it is kept",
    "  --token-file <file>    bearer token the service requires; the file holds 20 to 512 printable ASCII characters",
    "  --json                 one JSON object per anchored checkpoint",
    "",
    "Sends the SHA-256 of each checkpoint not yet anchored at that service, and nothing else;",
    "with --x5chain that hash travels inside a Signed Statement that also carries the chain.",
  ].join("\n");
}

/**
 * Reads a bearer token from a file. Trimmed content must be 20 to 512 printable
 * ASCII characters. The token is never written to stdout or state files here.
 */
export function readAnchorTokenFile(path: string): { ok: true; token: string } | { ok: false; reason: string } {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    return { ok: false, reason: `cannot read token file ${path}` };
  }
  const token = raw.trim();
  if (token.length < 20 || token.length > 512 || !/^[\x21-\x7e]+$/.test(token)) {
    return { ok: false, reason: "token file must hold 20 to 512 printable ASCII characters" };
  }
  return { ok: true, token };
}

/** https only; http is accepted for a loopback address. No credentials, query or fragment. */
export function serviceUrl(raw: string): URL | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") return null;
  const loopback = url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]";
  if (url.protocol === "https:") return url;
  if (url.protocol === "http:" && loopback) return url;
  return null;
}

// A receipt is a few hundred bytes; the reader refuses CBOR over 64 KiB.
const MAX_ANSWER_BYTES = 256 * 1024;
const MAX_RECEIPT_BYTES = 64 * 1024;
const MAX_RECEIPT_B64 = Math.ceil(MAX_RECEIPT_BYTES / 3) * 4;

/** The body, refused once it passes `max` octets rather than held in full. */
async function boundedBytes(res: Response, max: number = MAX_ANSWER_BYTES): Promise<Buffer> {
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > max) throw new Error("answer too large");
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) {
      await reader.cancel();
      throw new Error("answer too large");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

async function boundedText(res: Response): Promise<string> {
  return (await boundedBytes(res)).toString("utf8");
}

type RegisterAnswer = {
  receipt_b64?: unknown;
  pq_receipt_b64?: unknown;
  entry_hash?: unknown;
  leaf_index?: unknown;
  tree_size?: unknown;
};

const SHA512_IDENTITY = /^[0-9a-f]{128}$/;

/** The name a service's rows are kept under: origin and path, no trailing slash. */
export function serviceNameOf(service: URL): string {
  return service.origin + service.pathname.replace(/\/+$/, "");
}

export type Registered =
  | { ok: true; row: AnchorRow; checked: boolean }
  | {
      ok: false;
      reason: "unreachable" | "unauthorized" | "wrong-receipt" | "receipt-unverified" | "register-answer-repeated-member";
      message: string;
    };

export type RegisteredSha512<R extends Sha512AnchorRow = Sha512AnchorRow> =
  | { ok: true; row: R; checked: boolean }
  | {
      ok: false;
      reason: "unreachable" | "unauthorized" | "wrong-receipt" | "receipt-unverified" | "register-answer-repeated-member";
      message: string;
    };

function repeatedMemberFile(path: string): { line: number } | null {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return null;
  }
  const line = repeatedMemberLine(text);
  return line === null ? null : { line };
}

function repeatedMemberName(dir: string, path: string): string {
  const rel = relative(resolve(dir), resolve(path));
  return rel === "" ? path : rel.replaceAll("\\", "/");
}

/** A JSON line file. `<kind>:<file>:<line>` for the first repeated member, or null. */
export function repeatedMemberJsonl(dir: string, path: string, kind: string): string | null {
  const found = repeatedMemberFile(path);
  if (!found) return null;
  return `${kind}:${repeatedMemberName(dir, path)}:${found.line}`;
}

/** One JSON document. `<kind>:<file>` when the text repeats a member, or null. */
export function repeatedMemberJson(dir: string, path: string, kind: string): string | null {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return null;
  }
  if (!repeatedMemberDocument(text)) return null;
  return `${kind}:${repeatedMemberName(dir, path)}`;
}

function authHeaders(base: Record<string, string>, token: string | null): Record<string, string> {
  if (token === null) return base;
  return { ...base, authorization: `Bearer ${token}` };
}

function assertSha512ClientArgs(serviceName: unknown, identity: unknown): void {
  if (typeof serviceName !== "string" || serviceName.trim() === "") {
    throw new Error("anchor-service-name");
  }
  if (typeof identity !== "string" || !SHA512_IDENTITY.test(identity)) {
    throw new Error("anchor-checkpoint-hash");
  }
}

function readAtMs(now: () => number): number {
  const atMs = now();
  if (typeof atMs !== "number" || !Number.isSafeInteger(atMs) || atMs < 0) {
    throw new Error("anchor-at-ms");
  }
  return atMs;
}

function decodeCanonicalReceipt(value: unknown): Buffer | null {
  if (typeof value !== "string" || value === "" || value.length > MAX_RECEIPT_B64) return null;
  const bytes = Buffer.from(value, "base64");
  if (bytes.length < 1 || bytes.length > MAX_RECEIPT_BYTES) return null;
  if (bytes.toString("base64") !== value) return null;
  return bytes;
}

type RegisterPostResult =
  | { ok: true; answer: RegisterAnswer }
  | {
      ok: false;
      reason: "unreachable" | "unauthorized" | "register-answer-repeated-member";
      message: string;
    };

async function postRegister(
  url: string,
  capsuleId: string,
  fetchImpl: typeof fetch,
  token: string | null,
): Promise<RegisterPostResult> {
  try {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: authHeaders({ "content-type": "application/json", accept: "application/json" }, token),
      body: JSON.stringify({ capsule_id: capsuleId }),
      signal: AbortSignal.timeout(15_000),
      redirect: "error",
    });
    if (res.status === 401) return { ok: false, reason: "unauthorized", message: "HTTP 401" };
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await boundedText(res);
    // The request reached the service. A repeated member keeps its last value
    // under JSON.parse, so the receipt is refused before it is kept.
    if (repeatedMemberDocument(text)) {
      return {
        ok: false,
        reason: "register-answer-repeated-member",
        message: "register-answer-repeated-member",
      };
    }
    const parsed: unknown = JSON.parse(text);
    // JSON `null` parses and is not an object: normalize non-objects to `{}` so
    // callers refuse them as `wrong-receipt` instead of throwing a TypeError.
    const answer: RegisterAnswer =
      parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as RegisterAnswer) : {};
    return { ok: true, answer };
  } catch (err) {
    return { ok: false, reason: "unreachable", message: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Registers one checkpoint hash at `serviceName` and returns the row to keep.
 * Nothing is written here; the caller appends the row. With `serviceKey` the
 * receipt must verify under it, at the tree size and leaf the service named.
 * With `token` every request carries `Authorization: Bearer …`.
 */
export async function registerCheckpoint(
  serviceName: string,
  hash: string,
  serviceKey: string | null,
  fetchImpl: typeof fetch = fetch,
  now: () => number = Date.now,
  token: string | null = null,
): Promise<Registered> {
  const entryHash = anchorEntryHash(hash, "register");
  const posted = await postRegister(`${serviceName}/register`, hash, fetchImpl, token);
  if (!posted.ok) return posted;
  const { receipt_b64, entry_hash, leaf_index, tree_size } = posted.answer;
  if (
    typeof receipt_b64 !== "string" ||
    receipt_b64.length > MAX_RECEIPT_B64 ||
    Buffer.from(receipt_b64, "base64").length > MAX_RECEIPT_BYTES ||
    entry_hash !== entryHash ||
    !Number.isSafeInteger(leaf_index) ||
    !Number.isSafeInteger(tree_size)
  ) {
    return {
      ok: false,
      reason: "wrong-receipt",
      message: "the service answered with a receipt for another entry, or no receipt",
    };
  }
  if (serviceKey) {
    const check = verifyReceipt(Buffer.from(receipt_b64, "base64"), Buffer.from(entryHash, "hex"), serviceKey);
    if (!check.ok || check.treeSize !== tree_size || check.leafIndex !== leaf_index) {
      return { ok: false, reason: "receipt-unverified", message: "receipt does not verify under the service key" };
    }
  }
  return {
    ok: true,
    checked: serviceKey !== null,
    row: {
      v: 1,
      checkpointHash: hash,
      service: serviceName,
      route: "register",
      entryHash,
      leafIndex: leaf_index as number,
      treeSize: tree_size as number,
      receiptB64: receipt_b64,
      atMs: now(),
    },
  };
}

/**
 * Registers one 64-octet SHA-512 checkpoint identity at
 * `<serviceName>/register-sha512` and returns a `v: 3` digest anchor row.
 * Never falls back to `/register`, writes nothing, and refuses any answer
 * whose receipts are not canonical base64 (1 octet to 64 KiB) or whose
 * position fails `0 <= leaf_index < tree_size`.
 */
export async function registerCheckpointSha512(
  serviceName: string,
  identity: string,
  serviceKeys: ReceiptPairKeys | null,
  fetchImpl: typeof fetch = fetch,
  now: () => number = Date.now,
  token: string | null = null,
): Promise<RegisteredSha512<Sha512DigestAnchorRow>> {
  assertSha512ClientArgs(serviceName, identity);
  const entryHash = anchorEntryHashSha512(identity);
  const posted = await postRegister(`${serviceName}/register-sha512`, identity, fetchImpl, token);
  if (!posted.ok) return posted;
  const { receipt_b64, pq_receipt_b64, entry_hash, leaf_index, tree_size } = posted.answer;
  const receiptBytes = decodeCanonicalReceipt(receipt_b64);
  const pqReceiptBytes = decodeCanonicalReceipt(pq_receipt_b64);
  if (
    receiptBytes === null ||
    pqReceiptBytes === null ||
    entry_hash !== entryHash ||
    typeof leaf_index !== "number" ||
    typeof tree_size !== "number" ||
    !Number.isSafeInteger(leaf_index) ||
    !Number.isSafeInteger(tree_size) ||
    leaf_index < 0 ||
    leaf_index >= tree_size
  ) {
    return {
      ok: false,
      reason: "wrong-receipt",
      message: "the service answered with a receipt for another entry, or no receipt",
    };
  }
  if (serviceKeys !== null) {
    const check = verifySha512ReceiptPair(
      { receipt: receiptBytes, pqReceipt: pqReceiptBytes },
      Buffer.from(entryHash, "hex"),
      serviceKeys,
    );
    if (!check.ok) {
      return {
        ok: false,
        reason: "receipt-unverified",
        message: `${check.half} ${check.stage} ${check.reason}`,
      };
    }
    if (check.treeSize !== tree_size) {
      return {
        ok: false,
        reason: "receipt-unverified",
        message: `receipt tree_size ${check.treeSize} differs from answer tree_size ${tree_size}`,
      };
    }
    if (check.leafIndex !== leaf_index) {
      return {
        ok: false,
        reason: "receipt-unverified",
        message: `receipt leaf_index ${check.leafIndex} differs from answer leaf_index ${leaf_index}`,
      };
    }
  }
  const atMs = readAtMs(now);
  return {
    ok: true,
    checked: serviceKeys !== null,
    row: {
      v: 3,
      checkpointHash: identity,
      service: serviceName,
      route: "register",
      entryHash,
      leafIndex: leaf_index,
      treeSize: tree_size,
      receiptB64: receipt_b64 as string,
      pqReceiptB64: pq_receipt_b64 as string,
      atMs,
    },
  };
}

// SCRAPI (draft-ietf-scitt-scrapi) as scitt-ccf-ledger serves it when asked
// for this api-version: POST /entries answers 303 with the entry's location,
// GET /entries/{id} answers 302 while the entry is pending and 200 with the
// receipt once it is committed.
const SCRAPI_API_VERSION = "2026-03-26";
const POLL_INTERVAL_MS = 1_000;
const POLL_ATTEMPTS = 30;

/**
 * "HTTP <status>", with the title or detail of the concise problem details
 * (RFC 9290) the service sent, so the operator reads why it refused. The text
 * is the service's: it is cut short and printable ASCII only.
 */
export async function httpFailure(res: Response): Promise<string> {
  let detail = "";
  try {
    if ((res.headers.get("content-type") ?? "").includes("concise-problem-details+cbor")) {
      const body = decodeCborItem(await boundedBytes(res, 4096));
      const text = body instanceof Map ? (body.get(-2) ?? body.get(-1)) : undefined;
      if (typeof text === "string" && text !== "") detail = `: ${text.slice(0, 200).replace(/[^\x20-\x7e]/g, "?")}`;
    } else {
      await res.body?.cancel();
    }
  } catch {
    // The status alone is still the answer.
  }
  return `HTTP ${res.status}${detail}`;
}

/** The entry id at the end of a Location the service sent; its host is not followed. */
export function entryIdFromLocation(location: string | null, serviceName: string): string | null {
  if (!location) return null;
  let url: URL;
  try {
    url = new URL(location, `${serviceName}/`);
  } catch {
    return null;
  }
  const match = /\/entries\/([^/]+)$/.exec(url.pathname);
  if (!match) return null;
  let id: string;
  try {
    id = decodeURIComponent(match[1]!);
  } catch {
    return null;
  }
  return isEntryId(id) ? id : null;
}

type SubmittedStatement =
  | { ok: true; entryId: string; receipt: Buffer; checked: boolean }
  | {
      ok: false;
      reason: "unreachable" | "unauthorized" | "wrong-receipt" | "receipt-unverified";
      message: string;
    };

async function submitStatement(
  serviceName: string,
  statement: Uint8Array,
  serviceKey: string | null,
  strictKeyCheck: boolean,
  fetchImpl: typeof fetch,
  wait: (ms: number) => Promise<void>,
  token: string | null,
): Promise<SubmittedStatement> {
  const query = `api-version=${SCRAPI_API_VERSION}`;
  let entryId: string | null;
  let receipt: Buffer | null = null;
  try {
    const res = await fetchImpl(`${serviceName}/entries?${query}`, {
      method: "POST",
      headers: authHeaders({ "content-type": "application/cose", accept: "application/scitt-receipt+cose" }, token),
      body: new Uint8Array(statement),
      signal: AbortSignal.timeout(15_000),
      redirect: "manual",
    });
    if (res.status === 401) return { ok: false, reason: "unauthorized", message: "HTTP 401" };
    if (res.status !== 303 && res.status !== 201) throw new Error(await httpFailure(res));
    entryId = entryIdFromLocation(res.headers.get("location"), serviceName);
    if (res.status === 201) receipt = await boundedBytes(res, MAX_RECEIPT_BYTES);
    else await res.body?.cancel();
    for (let attempt = 0; receipt === null && entryId !== null && attempt < POLL_ATTEMPTS; attempt += 1) {
      const got = await fetchImpl(`${serviceName}/entries/${encodeURIComponent(entryId)}?${query}`, {
        method: "GET",
        headers: authHeaders({ accept: "application/scitt-receipt+cose" }, token),
        signal: AbortSignal.timeout(15_000),
        redirect: "manual",
      });
      if (got.status === 401) return { ok: false, reason: "unauthorized", message: "HTTP 401" };
      if (got.status === 200) {
        receipt = await boundedBytes(got, MAX_RECEIPT_BYTES);
        break;
      }
      if (got.status !== 302 && got.status !== 202) throw new Error(await httpFailure(got));
      await got.body?.cancel();
      await wait(POLL_INTERVAL_MS);
    }
  } catch (err) {
    return { ok: false, reason: "unreachable", message: err instanceof Error ? err.message : String(err) };
  }
  if (entryId === null) {
    return { ok: false, reason: "wrong-receipt", message: "the service named no entry for the statement" };
  }
  if (receipt === null) {
    return { ok: false, reason: "unreachable", message: `entry ${entryId} was not committed in time` };
  }
  const digest = createHash("sha256").update(statement).digest();
  if (!readCcfReceipt(receipt, digest).ok) {
    return { ok: false, reason: "wrong-receipt", message: "the service answered with a receipt for another statement" };
  }
  const shouldVerify = strictKeyCheck ? serviceKey !== null : Boolean(serviceKey);
  if (shouldVerify && !verifyCcfReceipt(receipt, digest, serviceKey as string).ok) {
    return { ok: false, reason: "receipt-unverified", message: "receipt does not verify under the service key" };
  }
  return { ok: true, entryId, receipt, checked: serviceKey !== null };
}

/**
 * Registers one checkpoint's Signed Statement at `serviceName` over SCRAPI and
 * returns the row to keep. The receipt must commit to the SHA-256 of
 * `statement`; with `serviceKey` it must also verify under that key.
 */
export async function registerStatement(
  serviceName: string,
  hash: string,
  statement: Uint8Array,
  serviceKey: string | null,
  fetchImpl: typeof fetch = fetch,
  now: () => number = Date.now,
  wait: (ms: number) => Promise<void> = (ms) => new Promise((done) => setTimeout(done, ms)),
  token: string | null = null,
): Promise<Registered> {
  const submitted = await submitStatement(serviceName, statement, serviceKey, false, fetchImpl, wait, token);
  if (!submitted.ok) return submitted;
  return {
    ok: true,
    checked: submitted.checked,
    row: {
      v: 2,
      checkpointHash: hash,
      service: serviceName,
      route: "entries",
      entryId: submitted.entryId,
      statementB64: Buffer.from(statement).toString("base64"),
      receiptB64: submitted.receipt.toString("base64"),
      atMs: now(),
    },
  };
}

/**
 * Registers one SHA-512 checkpoint's Signed Statement (`-44`, built with
 * `checkpointStatementSha512`) over SCRAPI and returns a `v: 3` statement
 * anchor row. The external service keeps its own hash, so its receipt is still
 * held to the SHA-256 of `statement`'s octets. The statement is copied first:
 * what is sent, what the receipt is held to and what the row keeps are the
 * same octets, also when the caller changes its buffer meanwhile. Writes
 * nothing.
 */
export async function registerStatementSha512(
  serviceName: string,
  identity: string,
  statement: Uint8Array,
  serviceKey: string | null,
  fetchImpl: typeof fetch = fetch,
  now: () => number = Date.now,
  wait: (ms: number) => Promise<void> = (ms) => new Promise((done) => setTimeout(done, ms)),
  token: string | null = null,
): Promise<RegisteredSha512<Sha512StatementAnchorRow>> {
  assertSha512ClientArgs(serviceName, identity);
  const octets = types.isUint8Array(statement) ? Buffer.from(statement) : Buffer.alloc(0);
  if (octets.length === 0) throw new Error("anchor-statement-empty");
  const submitted = await submitStatement(serviceName, octets, serviceKey, true, fetchImpl, wait, token);
  if (!submitted.ok) return submitted;
  const atMs = readAtMs(now);
  return {
    ok: true,
    checked: submitted.checked,
    row: {
      v: 3,
      checkpointHash: identity,
      service: serviceName,
      route: "entries",
      entryId: submitted.entryId,
      statementB64: octets.toString("base64"),
      receiptB64: submitted.receipt.toString("base64"),
      atMs,
    },
  };
}

/**
 * Checkpoint hashes in this directory with no row at `serviceName`, in file order.
 * `checkLines` names a repeated member in the anchors file as verify does
 * (`json-duplicate-key`). Without it, the witness and `verax anchor` stop on
 * the first such line in the checkpoint file, then the anchors file, and do
 * not register from the last value.
 */
export function pendingAnchors(
  dir: string,
  serviceName: string,
  opts: { checkLines?: boolean } = {},
): { pending: string[]; problems: string[] } {
  if (opts.checkLines !== true) {
    const checkpoint = repeatedMemberJsonl(dir, checkpointsPath(dir), "checkpoint-line-repeated-member");
    if (checkpoint) return { pending: [], problems: [checkpoint] };
    const anchor = repeatedMemberJsonl(dir, anchorsPath(dir), "anchor-line-repeated-member");
    if (anchor) return { pending: [], problems: [anchor] };
  }
  const loaded = readCheckpointFile(dir);
  if (loaded.problems.length > 0) return { pending: [], problems: loaded.problems };
  const existing = readAnchors(dir, { checkLines: opts.checkLines === true });
  if (existing.problems.length > 0) return { pending: [], problems: existing.problems };
  const done = new Set(existing.rows.filter((r) => r.service === serviceName).map((r) => r.checkpointHash));
  return { pending: loaded.rows.map((row) => checkpointHash(row)).filter((hash) => !done.has(hash)), problems: [] };
}

export type StatementIssuer = { chain: Uint8Array[]; keys: { privateKeyPem: string; publicKeyPem: string } };

/**
 * The issuer chain read from `chainPem` with the witness keys in
 * `<stateDir>/keys`, when the chain's leaf holds the witness public key. The
 * keys are read, never created: a ledger with no witness has no checkpoint.
 */
export function statementIssuer(
  stateDir: string,
  chainPem: string,
): { ok: true; issuer: StatementIssuer } | { ok: false; reason: string } {
  let chain: Uint8Array[];
  try {
    chain = readIssuerChain(chainPem);
  } catch (err) {
    const code = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      reason: code === "issuer-chain-too-short"
        ? "the x5chain file must hold the witness certificate and at least one CA certificate, leaf first"
        : "the x5chain file holds something that is not a certificate",
    };
  }
  let keys: { privateKeyPem: string; publicKeyPem: string };
  try {
    keys = {
      privateKeyPem: readFileSync(join(stateDir, "keys", "witness.private.pem"), "utf8"),
      publicKeyPem: readFileSync(join(stateDir, "keys", "witness.public.pem"), "utf8"),
    };
  } catch {
    return { ok: false, reason: `no witness key in ${join(stateDir, "keys")}` };
  }
  const leafKey = new X509Certificate(chain[0]!).publicKey.export({ type: "spki", format: "der" });
  if (!leafKey.equals(createPublicKey(keys.publicKeyPem).export({ type: "spki", format: "der" }))) {
    return { ok: false, reason: "the x5chain leaf certificate does not hold this ledger's witness public key" };
  }
  return { ok: true, issuer: { chain, keys } };
}

export async function runAnchor(
  argv: readonly string[],
  out: (s: string) => void = (s) => process.stdout.write(`${s}\n`),
  fetchImpl: typeof fetch = fetch,
  now: () => number = Date.now,
  wait?: (ms: number) => Promise<void>,
): Promise<number> {
  const args = [...argv];
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    out(usage());
    return args.length === 0 ? EX_USAGE : 0;
  }
  const json = args.includes("--json");
  const take = (flag: string): string | null | undefined => {
    const at = args.indexOf(flag);
    if (at === -1) return undefined;
    const value = args[at + 1];
    if (!value || value.startsWith("-")) return null;
    args.splice(at, 2);
    return value;
  };
  const rawService = take("--service");
  if (!rawService) {
    out("anchor: --service <url> is required");
    return EX_USAGE;
  }
  const service = serviceUrl(rawService);
  if (!service) {
    out("anchor: --service must be an https URL with no credentials, query or fragment (http only on loopback)");
    return EX_USAGE;
  }
  const keyPath = take("--service-key");
  if (keyPath === null) {
    out("anchor: --service-key needs a file path");
    return EX_USAGE;
  }
  let serviceKey: string | null = null;
  if (keyPath) {
    try {
      serviceKey = readFileSync(keyPath, "utf8");
    } catch {
      out(`anchor: cannot read key file ${keyPath}`);
      return EX_USAGE;
    }
    if (serviceKey.trim() === "") {
      out(`anchor: key file ${keyPath} is empty`);
      return EX_USAGE;
    }
  }
  const chainPath = take("--x5chain");
  if (chainPath === null) {
    out("anchor: --x5chain needs a file path");
    return EX_USAGE;
  }
  const tokenPath = take("--token-file");
  if (tokenPath === null) {
    out("anchor: --token-file needs a file path");
    return EX_USAGE;
  }
  let token: string | null = null;
  if (tokenPath) {
    const got = readAnchorTokenFile(tokenPath);
    if (!got.ok) {
      out(`anchor: ${got.reason}`);
      return EX_USAGE;
    }
    token = got.token;
  }
  const dir = args.find((a) => !a.startsWith("-"));
  if (!dir) {
    out(usage());
    return EX_USAGE;
  }
  const serviceName = serviceNameOf(service);
  const { pending, problems } = pendingAnchors(dir, serviceName);
  if (problems.length > 0) {
    for (const p of problems) out(`anchor: ${p}`);
    return EX_ANCHOR_FAILED;
  }
  if (pending.length === 0) {
    out(json ? JSON.stringify({ anchored: 0, service: serviceName }) : `nothing to anchor at ${serviceName}`);
    return 0;
  }
  let issuer: StatementIssuer | null = null;
  if (chainPath) {
    let chainPem: string;
    try {
      chainPem = readFileSync(chainPath, "utf8");
    } catch {
      out(`anchor: cannot read chain file ${chainPath}`);
      return EX_USAGE;
    }
    const found = statementIssuer(dir, chainPem);
    if (!found.ok) {
      out(`anchor: ${found.reason}`);
      return EX_USAGE;
    }
    issuer = found.issuer;
  }
  let failed = 0;
  for (const hash of pending) {
    const got = issuer
      ? await registerStatement(serviceName, hash, checkpointStatement(hash, issuer.chain, issuer.keys), serviceKey, fetchImpl, now, wait, token)
      : await registerCheckpoint(serviceName, hash, serviceKey, fetchImpl, now, token);
    if (!got.ok) {
      failed += 1;
      const short = hash.slice(0, 12);
      out(
        got.reason === "unreachable"
          ? `anchor: ${short} not registered: ${got.message}`
          : got.reason === "unauthorized"
            ? `anchor: ${short} not registered: unauthorized`
            : got.reason === "wrong-receipt"
              ? `anchor: ${short} ${got.message}`
              : got.reason === "register-answer-repeated-member"
                ? `anchor: ${short} not registered: register-answer-repeated-member`
                : `anchor: ${short} receipt does not verify under --service-key; not kept`,
      );
      continue;
    }
    const row = got.row;
    appendAnchor(dir, row);
    out(
      json
        ? JSON.stringify(row)
        : `anchored ${hash.slice(0, 12)} at ${serviceName}: ${row.v === 1 ? `leaf ${row.leafIndex} of ${row.treeSize}` : `entry ${row.entryId}`}${got.checked ? ", receipt verified" : ", receipt not yet checked"}`,
    );
  }
  return failed === 0 ? 0 : EX_ANCHOR_FAILED;
}
