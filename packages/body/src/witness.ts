import { createPrivateKey, createPublicKey, randomBytes, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, unlinkSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join, relative, resolve } from "node:path";
import { writeFileAtomic } from "./atomic-write.ts";
import {
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  totalsFromDecisionRecords,
  verifyCheckpoint,
  verifyCheckpointUnderPin,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { canonical, decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";
import { coseFromHex, decodeCoseSign1, verifyCoseSign1 } from "@cedulon/cose";
import { verifyEffectExtract } from "@cedulon/effect-extract";
import {
  anchorsPath,
  appendAnchor,
  checkpointStatement,
  checkpointsPath,
  listPieceFiles,
  readIssuerChain,
  repeatedMemberDocument,
  repeatedMemberLine,
  samePublicKey,
  signEffectAttestation,
  type LedgerEffect,
} from "@verax-ai/proxy";
import {
  pendingAnchors,
  readAnchorTokenFile,
  registerCheckpoint,
  registerStatement,
  serviceNameOf,
  serviceUrl,
  statementIssuer,
  type StatementIssuer,
} from "./anchor-cli.ts";
import { assertEd25519PublicKey, assertKeyPair, writeNewKeys } from "./keys.ts";
import { appendLine, lockHolderAlive, settleTail } from "@verax-ai/proxy";
import { pidAlive } from "./unlock.ts";

const WITNESS_CLASS = "same-org" as const;

/** A file this witness would sign or register from repeats a member name. The message is the error name. */
export class WitnessRepeatedMemberError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WitnessRepeatedMemberError";
  }
}

/** No checkpoint is signed. `file` is the one to look at; `why` is the code of its failed read, `gone` or `last-row`. */
class CheckpointUnreadableError extends Error {
  readonly file: string;
  readonly why: string;
  constructor(file: string, why: string) {
    super("checkpoint-unreadable");
    this.name = "CheckpointUnreadableError";
    this.file = file;
    this.why = why;
  }
}

/** `POST /checkpoint` or `POST /sign` sent a body that repeats a member name. Nothing is signed. */
class RequestRepeatedMemberError extends Error {
  constructor() {
    super("request-repeated-member");
    this.name = "RequestRepeatedMemberError";
  }
}

/**
 * The reads a checkpoint request makes. Tests count them here, the same way
 * the ledger's own reads are counted, without replacing `node:fs`.
 */
export const witnessFileRead = {
  readFileSync,
};

/** The two signers a witness request can reach. A refused body calls neither. */
export const witnessSigners = {
  signCheckpoint,
  signEffectAttestation,
};

export type WitnessListen = {
  pid: number;
  port: number;
  token: string;
  /** The checkpoint key: it signs checkpoints and is the key anchoring registers. */
  publicKeyPem: string;
  /**
   * The key that signs every `/sign` answer. Absent in a listen file written
   * before the witness held a separate extract key; the body then checks the
   * answer under `publicKeyPem`.
   */
  extractPublicKeyPem?: string;
  startedAt: number;
  /** The Transparency Service this witness registers each checkpoint with, or absent. */
  anchorService?: string;
};

/**
 * Where `verax witness` sends each checkpoint it signs, read once at start.
 * With `chainPem` the witness registers each checkpoint over SCRAPI as a
 * Signed Statement it signs as the Issuer that chain names. With `token` every
 * request to the service carries that bearer token; the token is not written
 * to listen or status files.
 */
export type WitnessAnchor = {
  serviceName: string;
  serviceKey: string | null;
  chainPem: string | null;
  token: string | null;
};

/**
 * `VERAX_ANCHOR_SERVICE` names the service (https; http only on loopback),
 * `VERAX_ANCHOR_SERVICE_KEY` a file holding its public key,
 * `VERAX_ANCHOR_X5CHAIN` a PEM file holding the witness certificate chain,
 * leaf first, which selects SCRAPI, and `VERAX_ANCHOR_TOKEN_FILE` a file
 * holding the bearer token the service requires. None set is no anchoring. A
 * value that is set but unusable is an error, so a witness the operator meant
 * to anchor does not start without anchoring.
 */
export function witnessAnchorFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): { ok: true; anchor: WitnessAnchor | null } | { ok: false; reason: string } {
  const raw = env.VERAX_ANCHOR_SERVICE?.trim() ?? "";
  const keyPath = env.VERAX_ANCHOR_SERVICE_KEY?.trim() ?? "";
  const chainPath = env.VERAX_ANCHOR_X5CHAIN?.trim() ?? "";
  const tokenPath = env.VERAX_ANCHOR_TOKEN_FILE?.trim() ?? "";
  if (raw === "") {
    if (keyPath !== "") return { ok: false, reason: "VERAX_ANCHOR_SERVICE_KEY is set without VERAX_ANCHOR_SERVICE" };
    if (chainPath !== "") return { ok: false, reason: "VERAX_ANCHOR_X5CHAIN is set without VERAX_ANCHOR_SERVICE" };
    if (tokenPath !== "") return { ok: false, reason: "VERAX_ANCHOR_TOKEN_FILE is set without VERAX_ANCHOR_SERVICE" };
    return { ok: true, anchor: null };
  }
  let chainPem: string | null = null;
  if (chainPath !== "") {
    try {
      chainPem = readFileSync(chainPath, "utf8");
    } catch {
      return { ok: false, reason: `cannot read VERAX_ANCHOR_X5CHAIN file ${chainPath}` };
    }
    try {
      readIssuerChain(chainPem);
    } catch {
      return {
        ok: false,
        reason: `VERAX_ANCHOR_X5CHAIN file ${chainPath} must hold the witness certificate and at least one CA certificate, leaf first`,
      };
    }
  }
  const url = serviceUrl(raw);
  if (!url) {
    return {
      ok: false,
      reason: "VERAX_ANCHOR_SERVICE must be an https URL with no credentials, query or fragment (http only on loopback)",
    };
  }
  let serviceKey: string | null = null;
  if (keyPath !== "") {
    try {
      serviceKey = readFileSync(keyPath, "utf8");
    } catch {
      return { ok: false, reason: `cannot read VERAX_ANCHOR_SERVICE_KEY file ${keyPath}` };
    }
    if (serviceKey.trim() === "") return { ok: false, reason: `VERAX_ANCHOR_SERVICE_KEY file ${keyPath} is empty` };
    // A file that holds something else would start a witness that refuses
    // every receipt it is sent.
    try {
      createPublicKey(serviceKey);
    } catch {
      return { ok: false, reason: `VERAX_ANCHOR_SERVICE_KEY file ${keyPath} is not a public key` };
    }
  }
  let token: string | null = null;
  if (tokenPath !== "") {
    const got = readAnchorTokenFile(tokenPath);
    if (!got.ok) return { ok: false, reason: `VERAX_ANCHOR_TOKEN_FILE: ${got.reason}` };
    token = got.token;
  }
  return { ok: true, anchor: { serviceName: serviceNameOf(url), serviceKey, chainPem, token } };
}

/**
 * Registers every checkpoint in `stateDir` not yet anchored at the service,
 * so a failure is retried with the next checkpoint. A failure is a
 * `witness-status.jsonl` row and nothing else: the checkpoint is already
 * written and the body is not waiting for this.
 */
export async function anchorPendingCheckpoints(
  stateDir: string,
  anchor: WitnessAnchor,
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  const { pending, problems } = pendingAnchors(stateDir, anchor.serviceName);
  if (problems.length > 0) {
    // A repeated member stops before the request and before any append. The
    // unreadable status line is an append, so this stop does not write one.
    if (
      problems.every(
        (problem) =>
          problem.startsWith("checkpoint-line-repeated-member:") ||
          problem.startsWith("anchor-line-repeated-member:"),
      )
    ) {
      return;
    }
    appendStatus(stateDir, {
      atMs: Date.now(),
      result: "anchor-failed",
      service: anchor.serviceName,
      reason: "unreadable",
    });
    return;
  }
  let issuer: StatementIssuer | null = null;
  if (anchor.chainPem !== null) {
    const found = statementIssuer(stateDir, anchor.chainPem);
    if (!found.ok) {
      appendStatus(stateDir, {
        atMs: Date.now(),
        result: "anchor-failed",
        service: anchor.serviceName,
        reason: "issuer",
      });
      return;
    }
    issuer = found.issuer;
  }
  for (const hash of pending) {
    const got = issuer
      ? await registerStatement(
          anchor.serviceName,
          hash,
          checkpointStatement(hash, issuer.chain, issuer.keys),
          anchor.serviceKey,
          fetchImpl,
          Date.now,
          undefined,
          anchor.token,
        )
      : await registerCheckpoint(anchor.serviceName, hash, anchor.serviceKey, fetchImpl, Date.now, anchor.token);
    if (!got.ok) {
      appendStatus(stateDir, {
        atMs: Date.now(),
        result: "anchor-failed",
        service: anchor.serviceName,
        checkpointHash: hash,
        reason: got.reason,
      });
      continue;
    }
    appendAnchor(stateDir, got.row);
    appendStatus(stateDir, {
      atMs: Date.now(),
      result: "anchored",
      service: anchor.serviceName,
      checkpointHash: hash,
      receipt: got.checked ? "verified" : "unchecked",
    });
  }
}

type EffectRowWire = {
  ref: string;
  effectHash: string;
  effectClass: string;
  timestampMs: number;
  actor?: string;
};

function listenPath(stateDir: string): string {
  return join(stateDir, "witness.listen.json");
}

function statusPath(stateDir: string): string {
  return join(stateDir, "witness-status.jsonl");
}

/** The same writer the listen file goes through, so its test measures it. */
export const writeListenForTest = writeFileAtomic;

type WitnessKeyPair = { privateKeyPem: string; publicKeyPem: string };

/** Both files read, both written, or null when only one of them exists. */
function loadOrCreatePair(priv: string, pub: string): WitnessKeyPair | null {
  if (!existsSync(priv) && !existsSync(pub)) {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const created = {
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    };
    if (writeNewKeys([[priv, created.privateKeyPem], [pub, created.publicKeyPem]])) return created;
  }
  return existsSync(priv) && existsSync(pub)
    ? { privateKeyPem: readFileSync(priv, "utf8"), publicKeyPem: readFileSync(pub, "utf8") }
    : null;
}

/** The checkpoint key: it signs checkpoints and is the key anchoring registers. */
export function loadOrCreateWitnessKeys(stateDir: string): WitnessKeyPair {
  const dir = join(stateDir, "keys");
  const files = [join(dir, "witness.private.pem"), join(dir, "witness.public.pem")] as const;
  // A new key beside the old one's checkpoints: they are read with one key, so one part would never verify.
  // Asked in this order: another witness makes its key before it signs, so a key behind a checkpoint is seen.
  if (existsSync(checkpointsPath(stateDir)) && !files.some((path) => existsSync(path))) {
    throw new Error("witness-key-missing: this state directory holds signed checkpoints and no witness key; put the key back from a copy");
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const pair = loadOrCreatePair(...files);
  if (!pair) throw new Error("witness-keys-partial");
  assertEd25519PublicKey(pair.publicKeyPem, "witness");
  assertKeyPair(pair, "witness");
  return pair;
}

/**
 * The body's record and effect public keys this process can read: in
 * `<stateDir>/keys`, and in `VERAX_KEYS_DIR` when it is set here. A body
 * that was given its keys directory another way, or that has not made its
 * keys yet, is not seen; a missing or unreadable file is skipped.
 */
function readableBodyKeys(stateDir: string, env: NodeJS.ProcessEnv): string[] {
  const dirs = [join(stateDir, "keys")];
  const override = env.VERAX_KEYS_DIR?.trim() ?? "";
  if (override !== "") dirs.push(override);
  const found: string[] = [];
  for (const dir of dirs) {
    for (const name of ["record.public.pem", "effect.public.pem"]) {
      try {
        found.push(readFileSync(join(dir, name), "utf8"));
      } catch {
        // Not readable here: compared when it is, never a refusal on its own.
      }
    }
  }
  return found;
}

/** The public key the private file holds, or null when it does not parse. */
function publicOfPrivate(privateKeyPem: string): string | null {
  try {
    return createPublicKey(createPrivateKey(privateKeyPem)).export({ type: "spki", format: "pem" }).toString();
  } catch {
    return null;
  }
}

/**
 * The extract key signs every `/sign` answer: the per-row effect extract and
 * the COSE attestation. It is a second key, not a second trust domain: the
 * same operator holds it and the checkpoint key. A start is refused when only
 * one of its two files exists (`witness-extract-keys-partial`), and when it
 * equals the checkpoint key or a body key this process can read
 * (`witness-extract-key-not-separate`), compared for the public file and for
 * the key the private file holds.
 */
export function loadOrCreateWitnessExtractKeys(
  stateDir: string,
  checkpointPublicKeyPem: string,
  env: NodeJS.ProcessEnv = process.env,
): WitnessKeyPair {
  const dir = join(stateDir, "keys");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const pair = loadOrCreatePair(join(dir, "witness-extract.private.pem"), join(dir, "witness-extract.public.pem"));
  if (!pair) throw new Error("witness-extract-keys-partial");
  assertEd25519PublicKey(pair.publicKeyPem, "witness-extract");
  const own = [pair.publicKeyPem, publicOfPrivate(pair.privateKeyPem)];
  const others = [checkpointPublicKeyPem, ...readableBodyKeys(stateDir, env)];
  if (own.some((key) => others.some((other) => samePublicKey(key, other)))) {
    throw new Error("witness-extract-key-not-separate");
  }
  assertKeyPair(pair, "witness-extract");
  return pair;
}

export function readWitnessListen(stateDir: string): WitnessListen | null {
  try {
    const raw = JSON.parse(readFileSync(listenPath(stateDir), "utf8")) as Partial<WitnessListen>;
    if (
      typeof raw.pid !== "number" ||
      typeof raw.port !== "number" ||
      typeof raw.token !== "string" ||
      typeof raw.publicKeyPem !== "string" ||
      (raw.extractPublicKeyPem !== undefined &&
        (typeof raw.extractPublicKeyPem !== "string" || raw.extractPublicKeyPem.trim() === ""))
    ) {
      return null;
    }
    return {
      pid: raw.pid,
      port: raw.port,
      token: raw.token,
      publicKeyPem: raw.publicKeyPem,
      ...(raw.extractPublicKeyPem !== undefined ? { extractPublicKeyPem: raw.extractPublicKeyPem } : {}),
      startedAt: typeof raw.startedAt === "number" ? raw.startedAt : 0,
      ...(typeof raw.anchorService === "string" && raw.anchorService !== "" ? { anchorService: raw.anchorService } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * A note for whoever watches the witness. What it tells of has happened with or without it, so nothing
 * fails for it: a call would lose its effect row. A file in use is waited for no longer than a moment.
 */
function appendStatus(stateDir: string, row: Record<string, unknown>): void {
  try {
    appendLine(statusPath(stateDir), JSON.stringify(row), { tries: 25, mode: 0o666 });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "unknown";
    process.stderr.write(`verax-witness: a note was not written to witness-status.jsonl: ${code}\n`);
  }
}

function asRow(raw: unknown): EffectRowWire | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  if (
    typeof o.ref !== "string" ||
    typeof o.effectHash !== "string" ||
    typeof o.effectClass !== "string" ||
    typeof o.timestampMs !== "number"
  ) {
    return null;
  }
  return {
    ref: o.ref,
    effectHash: o.effectHash,
    effectClass: o.effectClass,
    timestampMs: o.timestampMs,
    ...(typeof o.actor === "string" ? { actor: o.actor } : {}),
  };
}

async function readJson(req: IncomingMessage, limit = 65_536): Promise<unknown> {
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    n += buf.length;
    if (n > limit) throw new Error("too-large");
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  // Last value would keep a second token or a second row. Refuse before any
  // state file is read and before anything is signed.
  if (text !== "" && repeatedMemberDocument(text)) throw new RequestRepeatedMemberError();
  return text === "" ? {} : JSON.parse(text);
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(text),
    "x-content-type-options": "nosniff",
  });
  res.end(text);
}

/**
 * What the body sends when a piece closes. The witness sets the epoch itself
 * from its own checkpoint file and ignores `epoch`; the body still sends it,
 * because a witness from before epoch counting refuses a request without it.
 */
export type CheckpointWindow = {
  epoch: number;
  startMs: number;
  endMs: number;
};

function memberFileName(dir: string, path: string): string {
  const rel = relative(resolve(dir), resolve(path));
  return rel === "" ? path : rel.replaceAll("\\", "/");
}

function refuseRepeatedLine(dir: string, path: string, text: string, kind: string): void {
  const line = repeatedMemberLine(text);
  if (line === null) return;
  throw new WitnessRepeatedMemberError(`${kind}:${memberFileName(dir, path)}:${line}`);
}

/** `text` is null for a missing file and for one that cannot be read; `fault` is the code of the second. */
type OptionalText = { text: string | null; fault?: string };

function readOptionalText(path: string): OptionalText {
  try {
    return { text: witnessFileRead.readFileSync(path, "utf8") };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "UNKNOWN";
    return code === "ENOENT" ? { text: null } : { text: null, fault: code };
  }
}

function recordedFromStatus(text: string | null): string | null {
  if (text === null) return null;
  let found: string | null = null;
  for (const line of text.split("\n")) {
    if (line === "") continue;
    try {
      const row = JSON.parse(line) as { checkpointHash?: unknown };
      if (typeof row.checkpointHash === "string" && row.checkpointHash !== "") found = row.checkpointHash;
    } catch {
      // A torn status line is not a hash.
    }
  }
  return found;
}

/**
 * The last row of checkpoint text already read: its hash, which the next row
 * links to, and its epoch, which the next row counts on from. Null when there
 * was none yet. A last row whose epoch is not a safe non-negative integer
 * is `checkpoint-unreadable`, like a row that does not parse.
 */
function lastFromCheckpointText(text: string | null, status: OptionalText): { hash: string; epoch: number } | null {
  const trimmed = (text ?? "").trim();
  if (trimmed === "") {
    // Before the first checkpoint there is no file, and one that a crash or a full disk cut short leaves an empty
    // file. So does somebody who takes it away or empties it. The hash of every checkpoint that was signed is in the
    // status file.
    if (status.fault !== undefined) throw new CheckpointUnreadableError("witness-status.jsonl", status.fault);
    if (recordedFromStatus(status.text) !== null) throw new CheckpointUnreadableError("checkpoints.jsonl", "gone");
    return null;
  }
  const lines = trimmed.split("\n").filter((line) => line !== "");
  try {
    const last = JSON.parse(lines[lines.length - 1] ?? "") as SignedCheckpoint;
    const epoch: unknown = last.claims.epoch;
    if (typeof last.coseHex === "string" && typeof epoch === "number" && Number.isSafeInteger(epoch) && epoch >= 0) {
      return { hash: checkpointHash(last), epoch };
    }
  } catch {
    // No checkpoint either.
  }
  throw new CheckpointUnreadableError("checkpoints.jsonl", "last-row");
}

/**
 * Everything the signature uses, each file read once. The repeated-member
 * check is that read. The manifest keeps the device and inode check inside
 * its open, and each piece path is the one `listPieceFiles` confined.
 * Status is read even when the checkpoint file already names its last row:
 * a repeated member there still stops the signature. The anchors file is
 * checked here too. The registration after the signature reads the checkpoint
 * and anchors files again on its own.
 */
function readCheckpointWindow(stateDir: string): {
  decisions: SignedDecisionRecord[];
  last: { hash: string; epoch: number } | null;
} {
  const manifestFile = join(stateDir, "ledger-manifest.json");
  const pieces = listPieceFiles(stateDir, undefined, undefined, (text) => {
    if (!repeatedMemberDocument(text)) return;
    throw new WitnessRepeatedMemberError(
      `ledger-manifest-repeated-member:${memberFileName(stateDir, manifestFile)}`,
    );
  });
  const kept: string[] = [];
  let ioError: NodeJS.ErrnoException | null = null;
  for (const piece of pieces) {
    let text: string;
    try {
      text = witnessFileRead.readFileSync(piece.decisions, "utf8");
    } catch (err) {
      const error = err as NodeJS.ErrnoException;
      if (error.code === "ENOENT") continue;
      if (!ioError) ioError = error;
      continue;
    }
    refuseRepeatedLine(stateDir, piece.decisions, text, "ledger-line-repeated-member");
    kept.push(text);
  }
  const readOnce = (path: string, kind: string): OptionalText => {
    const found = readOptionalText(path);
    if (found.text !== null) refuseRepeatedLine(stateDir, path, found.text, kind);
    return found;
  };
  const checkpoints = readOnce(checkpointsPath(stateDir), "checkpoint-line-repeated-member");
  const status = readOnce(statusPath(stateDir), "witness-status-line-repeated-member");
  readOnce(anchorsPath(stateDir), "anchor-line-repeated-member");
  if (ioError) throw ioError;
  const decisions: SignedDecisionRecord[] = [];
  for (const text of kept) {
    for (const line of text.split("\n")) {
      if (line === "") continue;
      decisions.push(JSON.parse(line) as SignedDecisionRecord);
    }
  }
  if (checkpoints.fault !== undefined) throw new CheckpointUnreadableError("checkpoints.jsonl", checkpoints.fault);
  return { decisions, last: lastFromCheckpointText(checkpoints.text, status) };
}

/**
 * Epochs are consecutive by construction (decision profile -04 section 4.4):
 * the epoch comes from the same read of the file as `prevCheckpointHash`, the
 * last row's epoch plus one, or 0 when there is no file. Rows already in the
 * file are never rewritten, so after rows written before epoch counting (all
 * epoch 0) the next row is epoch 1.
 */
function signWindowCheckpoint(
  stateDir: string,
  window: { startMs: number; endMs: number },
  keys: { privateKeyPem: string; publicKeyPem: string },
): SignedCheckpoint {
  const startMs = window.startMs;
  const endMs = window.endMs;
  const loaded = readCheckpointWindow(stateDir);
  const inWindow = loaded.decisions.filter(
    (d) => d.claims.timestampMs >= startMs && d.claims.timestampMs < endMs,
  );
  const last = loaded.last;
  const claims = buildCheckpointClaims(
    last === null ? 0 : last.epoch + 1,
    inWindow,
    startMs,
    endMs,
    last === null ? null : last.hash,
    totalsFromDecisionRecords,
    (row) => decisionRecordHash(row),
  );
  const signed = witnessSigners.signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem);
  appendLine(checkpointsPath(stateDir), JSON.stringify(signed), { exact: true, sync: true, mode: 0o666 });
  appendStatus(stateDir, {
    atMs: Date.now(),
    result: "checkpoint",
    checkpointHash: checkpointHash(signed),
  });
  return signed;
}

/** Whole checkpoint round trip, headers and body. A body that never ends is aborted. */
export const WITNESS_CHECKPOINT_BUDGET_MS = 800;
/** Whole sign round trip, headers and body. A body that never ends is aborted. */
export const WITNESS_SIGN_BUDGET_MS = 400;

export async function requestWitnessCheckpoint(
  stateDir: string,
  window: CheckpointWindow,
): Promise<SignedCheckpoint | null> {
  const listen = readWitnessListen(stateDir);
  if (!listen || !pidAlive(listen.pid)) return null;
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), WITNESS_CHECKPOINT_BUDGET_MS);
    try {
      const res = await fetch(`http://127.0.0.1:${listen.port}/checkpoint`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: listen.token, ...window }),
        signal: ac.signal,
      });
      if (!res.ok) return null;
      const body = (await res.json()) as SignedCheckpoint;
      if (typeof body.coseHex !== "string" || !body.claims) return null;
      if (!checkpointMatchesListenKey(body, listen.publicKeyPem)) {
        appendStatus(stateDir, {
          atMs: Date.now(),
          result: "checkpoint-refused",
          reason: "witness-key-mismatch",
        });
        return null;
      }
      return body;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

/** The listen file's key, not whichever key answered on the port. */
function checkpointMatchesListenKey(body: SignedCheckpoint, publicKeyPem: string): boolean {
  if (typeof body.coseHex !== "string" || body.coseHex === "" || !body.claims) return false;
  if (typeof body.publicKeyPem !== "string" || !pemSame(body.publicKeyPem, publicKeyPem)) return false;
  try {
    return verifyCheckpointUnderPin(body, publicKeyPem) && verifyCheckpoint(body, publicKeyPem);
  } catch {
    return false;
  }
}

function pemSame(left: string, right: string): boolean {
  return left.replace(/\r\n/g, "\n").trim() === right.replace(/\r\n/g, "\n").trim();
}

/**
 * The listen file's extract key, not whichever key answered on the port. A
 * listen file from a witness that had no extract key names only the
 * checkpoint key, and the answer is checked under that one.
 */
function answerMatchesListenKey(
  body: {
    receipt?: LedgerEffect["receipt"];
    attestation?: LedgerEffect["attestation"];
  },
  row: EffectRowWire,
  resultHash: string | undefined,
  publicKeyPem: string,
): boolean {
  const receipt = body.receipt;
  const coseHex = body.attestation?.coseHex;
  if (!receipt || typeof coseHex !== "string" || coseHex === "") return false;
  if (typeof receipt.publicKeyPem !== "string" || !pemSame(receipt.publicKeyPem, publicKeyPem)) return false;
  const clean = {
    ref: row.ref,
    effectHash: row.effectHash,
    effectClass: row.effectClass,
    timestampMs: row.timestampMs,
    ...(row.actor !== undefined ? { actor: row.actor } : {}),
  };
  const expected = canonical({
    ref: clean.ref,
    effectHash: clean.effectHash,
    witnessClass: WITNESS_CLASS,
    resultHash: resultHash ?? null,
  });
  try {
    const decoded = decodeCoseSign1(coseFromHex(coseHex));
    const payload = JSON.parse(Buffer.from(decoded.payload).toString("utf8")) as unknown;
    if (canonical(payload) !== expected) return false;
    if (!verifyCoseSign1(coseFromHex(coseHex), publicKeyPem, "application/json")) return false;
    if (!verifyEffectExtract(receipt, publicKeyPem)) return false;
    const signedRow = receipt.body.effects[0];
    if (signedRow == null || canonical(signedRow) !== canonical(clean)) return false;
  } catch {
    return false;
  }
  return true;
}

export async function requestWitnessSign(
  stateDir: string,
  row: EffectRowWire,
  resultHash: string | undefined,
): Promise<Pick<LedgerEffect, "receipt" | "attestation" | "witnessClass"> | null> {
  const listen = readWitnessListen(stateDir);
  if (!listen || !pidAlive(listen.pid)) {
    appendStatus(stateDir, {
      atMs: Date.now(),
      ref: row.ref,
      result: "self-fallback",
      reason: "unreachable",
    });
    return null;
  }
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), WITNESS_SIGN_BUDGET_MS);
    try {
      const res = await fetch(`http://127.0.0.1:${listen.port}/sign`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: listen.token, row, resultHash: resultHash ?? null }),
        signal: ac.signal,
      });
      if (!res.ok) {
        appendStatus(stateDir, {
          atMs: Date.now(),
          ref: row.ref,
          result: "self-fallback",
          reason: "unreachable",
        });
        return null;
      }
      const body = (await res.json()) as {
        witnessClass?: string;
        receipt?: LedgerEffect["receipt"];
        attestation?: LedgerEffect["attestation"];
      };
      if (body.witnessClass !== WITNESS_CLASS || !body.receipt || !body.attestation?.coseHex) {
        appendStatus(stateDir, {
          atMs: Date.now(),
          ref: row.ref,
          result: "self-fallback",
          reason: "unreachable",
        });
        return null;
      }
      if (!answerMatchesListenKey(body, row, resultHash, listen.extractPublicKeyPem ?? listen.publicKeyPem)) {
        appendStatus(stateDir, {
          atMs: Date.now(),
          ref: row.ref,
          result: "self-fallback",
          reason: "witness-key-mismatch",
        });
        return null;
      }
      appendStatus(stateDir, { atMs: Date.now(), ref: row.ref, result: "signed", pid: listen.pid });
      return {
        witnessClass: WITNESS_CLASS,
        receipt: body.receipt,
        attestation: body.attestation,
      };
    } finally {
      clearTimeout(timer);
    }
  } catch {
    appendStatus(stateDir, {
      atMs: Date.now(),
      ref: row.ref,
      result: "self-fallback",
      reason: "unreachable",
    });
    return null;
  }
}

/**
 * One registration run at a time: two checkpoints in quick succession must
 * not send the same pending hash twice.
 */
export function anchorInTurn(run: () => Promise<void>, onFailure: () => void): () => void {
  let running = false;
  let again = false;
  const drain = async (): Promise<void> => {
    do {
      again = false;
      try {
        await run();
      } catch {
        // Recording the failure can fail for the reason the run did (a full
        // disk). Nothing may leave this function as a rejection: an unhandled
        // one ends the witness process.
        try {
          onFailure();
        } catch {
          /* the status file was the only place to say so */
        }
      }
    } while (again);
    running = false;
  };
  // A run retries everything still pending, so checkpoints that arrive while
  // one is in flight need one more run after it, not one each.
  return () => {
    if (running) {
      again = true;
      return;
    }
    running = true;
    void drain();
  };
}

export type WitnessServer = {
  port: number;
  token: string;
  close: () => Promise<void>;
};

export async function startWitnessServer(stateDir: string): Promise<WitnessServer> {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const existing = readWitnessListen(stateDir);
  // A restarted container runs the witness under the same pid; a listen file
  // written before this process started is not a running witness.
  if (existing && lockHolderAlive({ pid: existing.pid, startedAt: existing.startedAt })) {
    process.stderr.write(`witness-already-running:${existing.pid}\n`);
    process.exit(1);
  }
  const anchorConfig = witnessAnchorFromEnv();
  if (!anchorConfig.ok) {
    process.stderr.write(`witness-anchor-config: ${anchorConfig.reason}\n`);
    process.exit(64);
  }
  const anchor = anchorConfig.anchor;
  const anchorAfterCheckpoint: () => void = anchor
    ? anchorInTurn(
        () => anchorPendingCheckpoints(stateDir, anchor),
        () =>
          appendStatus(stateDir, {
            atMs: Date.now(),
            result: "anchor-failed",
            service: anchor.serviceName,
            reason: "exception",
          }),
      )
    : () => undefined;
  const keys = loadOrCreateWitnessKeys(stateDir);
  const extractKeys = loadOrCreateWitnessExtractKeys(stateDir, keys.publicKeyPem);
  if (anchor?.chainPem) {
    // A chain for another key would start a witness whose every statement the
    // service refuses; the operator hears it here instead.
    const issuer = statementIssuer(stateDir, anchor.chainPem);
    if (!issuer.ok) {
      process.stderr.write(`witness-anchor-config: ${issuer.reason}\n`);
      process.exit(64);
    }
  }
  // No other witness runs, so a last line that is not whole will never be finished. Behind one no checkpoint is
  // signed and none is anchored.
  for (const path of [checkpointsPath(stateDir), anchorsPath(stateDir)]) settleTail(path, () => undefined, "keep");
  const token = randomBytes(16).toString("hex");
  const server = createServer((req, res) => {
    void (async () => {
      try {
        const url = new URL(req.url ?? "/", "http://127.0.0.1");
        if (req.method === "GET" && url.pathname === "/health") {
          send(res, 200, { ok: true, pid: process.pid });
          return;
        }
        if (req.method === "POST" && url.pathname === "/sign") {
          const body = (await readJson(req)) as { token?: unknown; row?: unknown; resultHash?: unknown };
          if (body.token !== token) {
            send(res, 401, { error: "unauthorized" });
            return;
          }
          const row = asRow(body.row);
          if (!row) {
            send(res, 400, { error: "row-invalid" });
            return;
          }
          const resultHash = typeof body.resultHash === "string" ? body.resultHash : undefined;
          const signed = witnessSigners.signEffectAttestation(row, WITNESS_CLASS, resultHash, extractKeys);
          send(res, 200, { witnessClass: WITNESS_CLASS, ...signed });
          return;
        }
        if (req.method === "POST" && url.pathname === "/checkpoint") {
          // A caller's `epoch` is not read: the witness counts epochs itself.
          const body = (await readJson(req)) as {
            token?: unknown;
            startMs?: unknown;
            endMs?: unknown;
          };
          if (body.token !== token) {
            send(res, 401, { error: "unauthorized" });
            return;
          }
          if (
            typeof body.startMs !== "number" ||
            typeof body.endMs !== "number" ||
            body.endMs <= body.startMs
          ) {
            send(res, 400, { error: "window-invalid" });
            return;
          }
          const signed = signWindowCheckpoint(stateDir, { startMs: body.startMs, endMs: body.endMs }, keys);
          send(res, 200, signed);
          // After the answer: the body waits 800 ms for it, a service up to 15 s.
          anchorAfterCheckpoint();
          return;
        }
        send(res, 404, { error: "not-found" });
      } catch (err) {
        if (err instanceof RequestRepeatedMemberError) {
          send(res, 400, { error: "request-repeated-member" });
          return;
        }
        if (err instanceof WitnessRepeatedMemberError) {
          // The window was valid. 409 is the same refusal as an unreadable
          // checkpoint, without the status line that refusal appends.
          send(res, 409, { error: err.message });
          return;
        }
        if (err instanceof CheckpointUnreadableError) {
          const { message: reason, file, why } = err;
          process.stderr.write(`verax-witness: no checkpoint was signed: ${file}: ${why}\n`);
          appendStatus(stateDir, { atMs: Date.now(), result: "checkpoint-refused", reason, file, why });
          send(res, 409, { error: reason, file, why });
          return;
        }
        send(res, 400, { error: "bad-request" });
      }
    })();
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    server.close();
    throw new Error("witness-bind");
  }
  const listen: WitnessListen = {
    pid: process.pid,
    port: addr.port,
    token,
    publicKeyPem: keys.publicKeyPem,
    extractPublicKeyPem: extractKeys.publicKeyPem,
    startedAt: Date.now(),
    ...(anchor ? { anchorService: anchor.serviceName } : {}),
  };
  writeFileAtomic(listenPath(stateDir), `${JSON.stringify(listen)}\n`);
  process.stderr.write(`witness-pid:${process.pid}\n`);
  process.stderr.write(`witness-port:${addr.port}\n`);
  if (anchor) process.stderr.write(`witness-anchor:${anchor.serviceName}\n`);
  const close = (): Promise<void> =>
    new Promise((resolve) => {
      try {
        unlinkSync(listenPath(stateDir));
      } catch {
        // already gone
      }
      server.close(() => resolve());
    });
  return { port: addr.port, token, close };
}

export async function runWitness(stateDir: string): Promise<void> {
  const started = await startWitnessServer(stateDir);
  await new Promise<void>((resolve) => {
    const shutdown = () => {
      void started.close().then(() => resolve());
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
}
