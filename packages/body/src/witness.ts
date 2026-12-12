import { createPublicKey, randomBytes, generateKeyPairSync } from "node:crypto";
import { appendFileSync, closeSync, existsSync, fstatSync, fsyncSync, mkdirSync, openSync, readFileSync, readSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join } from "node:path";
import { writeFileAtomic } from "./atomic-write.ts";
import {
  buildCheckpointClaims,
  checkpointHash,
  findCheckpointChainBreak,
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
  checkpointStatement,
  checkpointsPath,
  legacyCheckpointFile,
  listPieceFiles,
  nextCheckpointsPath,
  readAnchors,
  readCheckpointFile,
  readCheckpointTransition,
  readIssuerChain,
  readNextCheckpointFile,
  signCheckpointTransition,
  signEffectAttestation,
  transitionMatches,
  transitionPath,
  type CheckpointTransitionClaims,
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
import { assertEd25519PublicKey } from "./keys.ts";
import { lockHolderAlive } from "@verax-ai/proxy";
import { pidAlive } from "./unlock.ts";

const WITNESS_CLASS = "same-org" as const;
const DEFAULT_CHECKPOINT_INTERVAL_MS = 3_600_000;
const MIN_CHECKPOINT_INTERVAL_MS = 1_000;
/** Node stores a timer delay in a 32-bit signed integer. One past this becomes 1 ms. */
const MAX_CHECKPOINT_INTERVAL_MS = 2_147_483_647;
const CHECKPOINT_GRACE_MS = 2_000;

/**
 * Blank means the default. Anything else must be an integer from 1000 through
 * 2147483647. A fraction, a word, or a number outside that range refuses the start.
 */
function checkpointIntervalMs(env: NodeJS.ProcessEnv): number | null {
  const raw = env.VERAX_CHECKPOINT_INTERVAL_MS;
  if (raw === undefined || raw.trim() === "") return DEFAULT_CHECKPOINT_INTERVAL_MS;
  const text = raw.trim();
  if (!/^[0-9]+$/.test(text)) return null;
  const n = Number(text);
  if (!Number.isSafeInteger(n) || n < MIN_CHECKPOINT_INTERVAL_MS || n > MAX_CHECKPOINT_INTERVAL_MS) return null;
  return n;
}

class CheckpointUnreadable extends Error {
  readonly detail: string;
  constructor(detail: string) {
    super("checkpoint-unreadable");
    this.name = "CheckpointUnreadable";
    this.detail = detail;
  }
}

export type WitnessListen = {
  pid: number;
  port: number;
  token: string;
  publicKeyPem: string;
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
    appendDurableLine(anchorsPath(stateDir), `${JSON.stringify(got.row)}\n`);
    appendDurableLine(
      statusPath(stateDir),
      statusRowText(stateDir, {
        atMs: Date.now(),
        result: "anchored",
        service: anchor.serviceName,
        checkpointHash: hash,
        receipt: got.checked ? "verified" : "unchecked",
      }),
    );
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

function writePemAtomic(path: string, pem: string): void {
  writeFileAtomic(path, pem);
}

/** The same writer the listen file goes through, so its test measures it. */
export const writeListenForTest = writeFileAtomic;

export function loadOrCreateWitnessKeys(stateDir: string): { privateKeyPem: string; publicKeyPem: string } {
  const dir = join(stateDir, "keys");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const priv = join(dir, "witness.private.pem");
  const pub = join(dir, "witness.public.pem");
  const pair = existsSync(priv) && existsSync(pub)
    ? { privateKeyPem: readFileSync(priv, "utf8"), publicKeyPem: readFileSync(pub, "utf8") }
    : existsSync(priv) || existsSync(pub)
      ? null
      : (() => {
          const { publicKey, privateKey } = generateKeyPairSync("ed25519");
          const created = {
            publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
            privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
          };
          writePemAtomic(priv, created.privateKeyPem);
          writePemAtomic(pub, created.publicKeyPem);
          return created;
        })();
  if (!pair) throw new Error("witness-keys-partial");
  assertEd25519PublicKey(pair.publicKeyPem, "witness");
  return pair;
}

export function readWitnessListen(stateDir: string): WitnessListen | null {
  try {
    const raw = JSON.parse(readFileSync(listenPath(stateDir), "utf8")) as Partial<WitnessListen>;
    if (
      typeof raw.pid !== "number" ||
      typeof raw.port !== "number" ||
      typeof raw.token !== "string" ||
      typeof raw.publicKeyPem !== "string"
    ) {
      return null;
    }
    return {
      pid: raw.pid,
      port: raw.port,
      token: raw.token,
      publicKeyPem: raw.publicKeyPem,
      startedAt: typeof raw.startedAt === "number" ? raw.startedAt : 0,
      ...(typeof raw.anchorService === "string" && raw.anchorService !== "" ? { anchorService: raw.anchorService } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * False only when the status file is missing, empty, or known to end with a
 * newline. When its last byte cannot be read, the answer is true: an extra
 * newline is a blank line the readers skip, while a throw here would lose the
 * status row of a checkpoint that is already on disk, and a missed newline
 * would join two rows. The append itself still names a write error.
 */
function statusEndsMidLine(path: string): boolean {
  let fd: number;
  try {
    fd = openSync(path, "r");
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return false;
    const last = Buffer.alloc(1);
    return readSync(fd, last, 0, 1, size - 1) !== 1 || last[0] !== 0x0a;
  } catch {
    return true;
  } finally {
    try {
      closeSync(fd);
    } catch {
      // The answer above does not depend on the close.
    }
  }
}

/**
 * One status row as appended text. After a cut-short write the row starts on
 * a line of its own, so a complete row that lost its newline is not joined to
 * this one, and a torn row stays the only damaged line.
 */
function statusRowText(stateDir: string, row: Record<string, unknown>): string {
  return `${statusEndsMidLine(statusPath(stateDir)) ? "\n" : ""}${JSON.stringify(row)}\n`;
}

export const statusRowTextForTest = statusRowText;

function appendStatus(stateDir: string, row: Record<string, unknown>): void {
  appendFileSync(statusPath(stateDir), statusRowText(stateDir, row), { encoding: "utf8" });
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

export type CheckpointWindow = {
  /** Older bodies send it. The witness assigns the epoch itself. */
  epoch?: number;
  startMs: number;
  endMs: number;
};

/** A line is complete only once its newline is on disk. The tail without one is still being written. */
function completeJsonl(text: string): string {
  if (text.endsWith("\n")) return text;
  const cut = text.lastIndexOf("\n");
  return cut === -1 ? "" : text.slice(0, cut + 1);
}

function loadDecisions(stateDir: string): SignedDecisionRecord[] {
  const out: SignedDecisionRecord[] = [];
  for (const piece of listPieceFiles(stateDir)) {
    try {
      const text = completeJsonl(readFileSync(piece.decisions, "utf8"));
      for (const line of text.split("\n")) {
        if (line === "") continue;
        out.push(JSON.parse(line) as SignedDecisionRecord);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw err;
    }
  }
  return out;
}

/**
 * The status file. Missing (`ENOENT`) is no file. Any other read error is a
 * named refusal: a new chain must not treat "could not read" as "no checkpoint".
 */
function readStatusText(stateDir: string): string | null {
  try {
    return readFileSync(statusPath(stateDir), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new CheckpointUnreadable("status file could not be read");
  }
}

/**
 * Every non-empty line is a status row. A line that is not JSON, or not an
 * object, is a named refusal. Skipping it would hide a checkpoint whose only
 * record was the damaged line and let epoch 0 be signed. The operator removes
 * the named line after checking it; the witness does not guess what it said.
 */
function parseStatusRows(text: string): { result?: unknown; checkpointHash?: unknown }[] {
  const rows: { result?: unknown; checkpointHash?: unknown }[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line.trim() === "") continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      throw new CheckpointUnreadable(`status line ${i + 1} is not JSON`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new CheckpointUnreadable(`status line ${i + 1} is not a status row`);
    }
    rows.push(parsed as { result?: unknown; checkpointHash?: unknown });
  }
  return rows;
}

/**
 * Last checkpoint hash this process recorded. An anchor line is not a head:
 * a retry can name an older checkpoint after the head line, and that must
 * not move the chain. A missing file is no hash. An unreadable or malformed
 * file is a refusal from `readStatusText` / `parseStatusRows`, not "no hash".
 */
function recordedCheckpointHash(stateDir: string): string | null {
  const text = readStatusText(stateDir);
  if (text === null) return null;
  let found: string | null = null;
  for (const row of parseStatusRows(text)) {
    if (row.result !== "checkpoint" && row.result !== "checkpoint-transition") continue;
    if (typeof row.checkpointHash === "string" && row.checkpointHash !== "") found = row.checkpointHash;
  }
  return found;
}

const CHECKPOINT_HASH = /^[0-9a-f]{64}$/;

/**
 * Something on disk still says a checkpoint was written here, other than the
 * head lines `recordedCheckpointHash` reads. Those lines choose which hash is
 * the head. This only answers whether starting epoch 0 would hide that a
 * chain already existed. `ignoreHashes` are the verified legacy prefix only
 * (the first `legacyCount` lines). A checkpoint past that signed boundary is
 * still evidence, including when the head lines of this file are gone.
 */
function earlierCheckpointEvidence(stateDir: string, ignoreHashes: ReadonlySet<string>): boolean {
  const text = readStatusText(stateDir);
  if (text !== null) {
    for (const row of parseStatusRows(text)) {
      const hash = row.checkpointHash;
      if (typeof hash !== "string" || !CHECKPOINT_HASH.test(hash)) continue;
      if (ignoreHashes.has(hash)) continue;
      if (row.result === "anchored" || row.result === "anchor-failed") return true;
    }
  }
  try {
    const anchors = readAnchors(stateDir);
    if (anchors.rows.some((row) => !ignoreHashes.has(row.checkpointHash))) return true;
  } catch {
    return true;
  }
  try {
    if (readNextCheckpointFile(stateDir).rows.length > 0) return true;
  } catch {
    return true;
  }
  return false;
}

/**
 * A reader that returns problems did not say the file was absent. Starting
 * epoch 0 from that answer would treat a read error as "no earlier evidence".
 * The detail is the reader's own text.
 */
function readerProblem(stateDir: string): string | null {
  const next = readNextCheckpointFile(stateDir);
  if (next.problems.length > 0) return next.problems[0] ?? "checkpoint file could not be read";
  try {
    const anchors = readAnchors(stateDir);
    if (anchors.problems.length > 0) return anchors.problems[0] ?? "anchor line 1 is not an anchor row";
  } catch {
    // A throw is evidence. `earlierCheckpointEvidence` names that refusal.
    return null;
  }
  return null;
}

/**
 * Hashes of the prefix `assertLegacyLines` just accepted. The bound hash is
 * the one the transition signed. A row after `legacyCount` is not hashed into
 * this set, so an anchor of that checkpoint still refuses a fresh start.
 */
function verifiedPrefixHashes(prefix: readonly SignedCheckpoint[], boundHash: string): ReadonlySet<string> {
  const ignore = new Set<string>([boundHash]);
  for (const row of prefix) {
    try {
      ignore.add(checkpointHash(row));
    } catch {
      // A prefix row that cannot be hashed is not exempt.
    }
  }
  return ignore;
}

/** The verified prefix. Empty when this restart is not the post-transition stream. */
function restartIgnoreHashes(stream: CheckpointStream): ReadonlySet<string> {
  return stream.legacyHashes;
}

function refuseFreshStart(stateDir: string, ignoreHashes: ReadonlySet<string>): void {
  const problem = readerProblem(stateDir);
  if (problem !== null) throw new CheckpointUnreadable(problem);
  if (earlierCheckpointEvidence(stateDir, ignoreHashes)) throw new CheckpointUnreadable("prior-checkpoint");
}

type CheckpointHead = {
  signed: SignedCheckpoint;
  hash: string;
  epoch: number;
  startMs: number;
  endMs: number;
};

type CheckpointStream = {
  path: string;
  boundHash: string | null;
  legacyEndMs: number | null;
  /** Verified prefix only. Never a checkpoint past `legacyCount`. */
  legacyHashes: ReadonlySet<string>;
};

/** A v0.13 line that does not verify is named by its index. The file is not rewritten. */
function assertLegacyLines(rows: readonly SignedCheckpoint[], publicKeyPem: string): void {
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i]!;
    let verified = false;
    try {
      verified = verifyCheckpointUnderPin(row, publicKeyPem) && verifyCheckpoint(row, publicKeyPem);
    } catch {
      verified = false;
    }
    if (!verified) throw new CheckpointUnreadable(`legacy-line ${i}`);
  }
  let brk: { index: number; reason: string } | null;
  try {
    brk = findCheckpointChainBreak([...rows], publicKeyPem);
  } catch {
    throw new CheckpointUnreadable("unverified");
  }
  if (brk !== null) throw new CheckpointUnreadable(`legacy-line ${brk.index}`);
}

/**
 * Where the next checkpoint is written. A v0.13 file is verified and left
 * byte for byte; the new sequence starts in `checkpoints-next.jsonl`, bound
 * to that file by a signed transition. A file this version already writes
 * stays `checkpoints.jsonl`.
 */
function openCheckpointStream(
  stateDir: string,
  keys: { privateKeyPem: string; publicKeyPem: string },
): CheckpointStream {
  const loaded = readCheckpointFile(stateDir);
  if (loaded.problems.length > 0) throw new CheckpointUnreadable("unverified");
  const transition = readCheckpointTransition(stateDir, keys.publicKeyPem);
  if (transition.status === "invalid") throw new CheckpointUnreadable("unverified");
  if (transition.status === "ok") {
    if (!transitionMatches(transition.record, loaded.rows)) throw new CheckpointUnreadable("unverified");
    const prefix = loaded.rows.slice(0, transition.record.claims.legacyCount);
    assertLegacyLines(prefix, keys.publicKeyPem);
    // This witness writes only the new stream after a transition. A row past
    // the signed prefix was written by something else, such as an older
    // witness after a downgrade. `verify` reads those rows as a stream of
    // their own from the transition's end, and a new-stream window from that
    // same end would put a record in two windows. Refuse by name instead.
    const past = loaded.rows.length - transition.record.claims.legacyCount;
    if (past > 0) throw new CheckpointUnreadable(`checkpoint file has ${past} row(s) past the signed transition`);
    return {
      path: nextCheckpointsPath(stateDir),
      boundHash: transition.record.claims.legacyCheckpointHash,
      legacyEndMs: transition.record.claims.legacyEndMs,
      legacyHashes: verifiedPrefixHashes(prefix, transition.record.claims.legacyCheckpointHash),
    };
  }
  if (!legacyCheckpointFile(loaded.rows)) {
    return { path: checkpointsPath(stateDir), boundHash: null, legacyEndMs: null, legacyHashes: new Set() };
  }
  assertLegacyLines(loaded.rows, keys.publicKeyPem);
  const last = loaded.rows[loaded.rows.length - 1]!;
  let hash: string;
  try {
    hash = checkpointHash(last);
  } catch {
    throw new CheckpointUnreadable("unverified");
  }
  const recorded = recordedCheckpointHash(stateDir);
  // A release that wrote the checkpoint file and no status hash is not a rollback.
  // The verified file is the evidence. A hash that is present and is not this head is.
  if (recorded !== null && recorded !== hash) throw new CheckpointUnreadable("rollback");
  const endMs = last.claims.endMs;
  if (typeof endMs !== "number" || !Number.isSafeInteger(endMs)) throw new CheckpointUnreadable("unverified");
  const decisionHash = typeof last.claims.chainHeadHash === "string" ? last.claims.chainHeadHash : null;
  const claims: CheckpointTransitionClaims = {
    v: 1,
    kind: "checkpoint-transition",
    legacyCheckpointHash: hash,
    legacyDecisionHash: decisionHash,
    legacyEndMs: endMs,
    legacyCount: loaded.rows.length,
  };
  const signed = signCheckpointTransition(claims, keys.privateKeyPem, keys.publicKeyPem);
  writeFileAtomic(transitionPath(stateDir), `${JSON.stringify(signed)}\n`);
  appendStatus(stateDir, { atMs: Date.now(), result: "checkpoint-transition", checkpointHash: hash });
  return {
    path: nextCheckpointsPath(stateDir),
    boundHash: hash,
    legacyEndMs: endMs,
    legacyHashes: verifiedPrefixHashes(loaded.rows, hash),
  };
}

/**
 * The head this witness will extend. The whole file must verify under this
 * witness's key, the epochs and windows must follow, the last hash must be
 * the one the status file recorded, and that window must not end in the future.
 * Anything else is refused before a line is written. An empty new stream may
 * record the legacy hash: that is the transition, not a rollback. Anchor
 * evidence of any other checkpoint still refuses, on this stream as well.
 */
function readCheckpointHead(
  stateDir: string,
  publicKeyPem: string,
  nowMs: number,
  stream: CheckpointStream,
): CheckpointHead | null {
  const recorded = recordedCheckpointHash(stateDir);
  let text: string;
  try {
    text = readFileSync(stream.path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      if (stream.boundHash !== null) {
        if (recorded !== null && recorded !== stream.boundHash) throw new CheckpointUnreadable("rollback");
      } else if (recorded !== null) {
        throw new CheckpointUnreadable("rollback");
      }
      refuseFreshStart(stateDir, restartIgnoreHashes(stream));
      return null;
    }
    throw new CheckpointUnreadable("unverified");
  }
  const lines = text.split("\n").filter((line) => line !== "");
  if (lines.length === 0) {
    if (stream.boundHash !== null) {
      if (recorded !== null && recorded !== stream.boundHash) throw new CheckpointUnreadable("rollback");
      refuseFreshStart(stateDir, restartIgnoreHashes(stream));
      return null;
    }
    // A missing file starts a chain. Zero bytes or whitespace are not that file.
    throw new CheckpointUnreadable(recorded === null ? "unverified" : "rollback");
  }
  const rows: SignedCheckpoint[] = [];
  for (const line of lines) {
    let row: SignedCheckpoint;
    try {
      row = JSON.parse(line) as SignedCheckpoint;
    } catch {
      throw new CheckpointUnreadable("unverified");
    }
    if (!row || typeof row !== "object" || typeof row.coseHex !== "string" || !row.claims) {
      throw new CheckpointUnreadable("unverified");
    }
    let verified = false;
    try {
      verified = verifyCheckpointUnderPin(row, publicKeyPem) && verifyCheckpoint(row, publicKeyPem);
    } catch {
      verified = false;
    }
    if (!verified) throw new CheckpointUnreadable("unverified");
    const { epoch, startMs, endMs } = row.claims;
    if (
      typeof epoch !== "number" ||
      !Number.isSafeInteger(epoch) ||
      epoch < 0 ||
      typeof startMs !== "number" ||
      !Number.isFinite(startMs) ||
      typeof endMs !== "number" ||
      !Number.isFinite(endMs) ||
      !(endMs > startMs)
    ) {
      throw new CheckpointUnreadable("unverified");
    }
    rows.push(row);
  }
  let brk: { index: number; reason: string } | null;
  try {
    brk = findCheckpointChainBreak(rows, publicKeyPem);
  } catch {
    throw new CheckpointUnreadable("unverified");
  }
  if (brk !== null) throw new CheckpointUnreadable("unverified");
  for (let i = 0; i < rows.length; i += 1) {
    const claims = rows[i]!.claims;
    if (claims.epoch !== i) throw new CheckpointUnreadable("unverified");
    if (i === 0 && claims.prevCheckpointHash !== null) throw new CheckpointUnreadable("unverified");
    if (i === 0 && stream.legacyEndMs !== null && claims.startMs !== stream.legacyEndMs) {
      throw new CheckpointUnreadable("unverified");
    }
    if (i > 0 && claims.startMs !== rows[i - 1]!.claims.endMs) throw new CheckpointUnreadable("unverified");
  }
  const last = rows[rows.length - 1]!;
  let hash: string;
  try {
    hash = checkpointHash(last);
  } catch {
    throw new CheckpointUnreadable("unverified");
  }
  if (recorded === null || hash !== recorded) {
    throw new CheckpointUnreadable(recorded === null ? "unverified" : "rollback");
  }
  if (last.claims.endMs > nowMs) throw new CheckpointUnreadable("future-end");
  return {
    signed: last,
    hash,
    epoch: last.claims.epoch,
    startMs: last.claims.startMs,
    endMs: last.claims.endMs,
  };
}

function earliestDecisionMs(decisions: readonly SignedDecisionRecord[]): number | null {
  let earliest: number | null = null;
  for (const row of decisions) {
    const ts = row.claims.timestampMs;
    if (typeof ts !== "number" || !Number.isFinite(ts)) continue;
    if (earliest === null || ts < earliest) earliest = ts;
  }
  return earliest;
}

/** Open, write, fsync, close. A reader sees the line only after this returns. */
function appendDurableLine(path: string, line: string): void {
  const fd = openSync(path, "a", 0o600);
  try {
    const buf = Buffer.from(line, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      const wrote = writeSync(fd, buf, offset);
      if (wrote <= 0) throw new Error("checkpoint-write");
      offset += wrote;
    }
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/** Open, write, fsync, close. The status line is appended only after this returns. */
function appendCheckpointLine(path: string, line: string): void {
  appendDurableLine(path, line);
}

/**
 * One checkpoint at a time. The window starts where the last one ended (the
 * first starts at the earliest decision) and ends two seconds ago, so a line
 * still being written stays outside. A request whose end is already covered
 * returns that checkpoint and writes nothing. No decision in the window
 * writes nothing and does not move the start.
 */
function writeWindowCheckpoint(
  stateDir: string,
  keys: { privateKeyPem: string; publicKeyPem: string },
  requestEndMs: number | null,
  nowMs: number,
): { signed: SignedCheckpoint; written: boolean } | null {
  const stream = openCheckpointStream(stateDir, keys);
  const head = readCheckpointHead(stateDir, keys.publicKeyPem, nowMs, stream);
  if (requestEndMs !== null && head && requestEndMs <= head.endMs) {
    return { signed: head.signed, written: false };
  }
  const decisions = loadDecisions(stateDir);
  const startMs = head ? head.endMs : (stream.legacyEndMs ?? earliestDecisionMs(decisions));
  if (startMs === null) return null;
  const endMs = nowMs - CHECKPOINT_GRACE_MS;
  if (!(endMs > startMs)) return head ? { signed: head.signed, written: false } : null;
  const inWindow = decisions.filter(
    (row) => row.claims.timestampMs >= startMs && row.claims.timestampMs < endMs,
  );
  if (inWindow.length === 0) return head ? { signed: head.signed, written: false } : null;
  const claims = buildCheckpointClaims(
    head ? head.epoch + 1 : 0,
    inWindow,
    startMs,
    endMs,
    head ? head.hash : null,
    totalsFromDecisionRecords,
    (row) => decisionRecordHash(row),
  );
  const signed = signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem);
  appendCheckpointLine(stream.path, `${JSON.stringify(signed)}\n`);
  appendStatus(stateDir, {
    atMs: Date.now(),
    result: "checkpoint",
    checkpointHash: checkpointHash(signed),
  });
  return { signed, written: true };
}

/** Later calls wait until the one in front has finished, including its fsync. */
function checkpointTurn(): <T>(work: () => T) => Promise<T> {
  let chain: Promise<void> = Promise.resolve();
  return (work) => {
    const run = chain.then(() => work());
    chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
}

export async function requestWitnessCheckpoint(
  stateDir: string,
  window: CheckpointWindow,
): Promise<SignedCheckpoint | null> {
  const listen = readWitnessListen(stateDir);
  if (!listen || !pidAlive(listen.pid)) return null;
  try {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 800);
    const res = await fetch(`http://127.0.0.1:${listen.port}/checkpoint`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: listen.token, ...window }),
      signal: ac.signal,
    });
    clearTimeout(timer);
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

/** The listen file's key, not whichever key answered on the port. */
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
    const timer = setTimeout(() => ac.abort(), 400);
    const res = await fetch(`http://127.0.0.1:${listen.port}/sign`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: listen.token, row, resultHash: resultHash ?? null }),
      signal: ac.signal,
    });
    clearTimeout(timer);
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
    if (!answerMatchesListenKey(body, row, resultHash, listen.publicKeyPem)) {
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

function witnessLockPath(stateDir: string): string {
  return join(stateDir, "witness.lock");
}

function readWitnessLock(stateDir: string): { pid: number; startedAt: number } | null {
  try {
    const raw = JSON.parse(readFileSync(witnessLockPath(stateDir), "utf8")) as { pid?: unknown; startedAt?: unknown };
    if (typeof raw.pid !== "number" || typeof raw.startedAt !== "number" || !Number.isFinite(raw.startedAt)) return null;
    return { pid: raw.pid, startedAt: raw.startedAt };
  } catch {
    return null;
  }
}

/** One writer for this state directory. A dead holder's file is taken once; a live one is left alone. */
function acquireWitnessLock(stateDir: string): boolean {
  const path = witnessLockPath(stateDir);
  const body = JSON.stringify({ pid: process.pid, startedAt: Date.now() });
  const create = (): boolean => {
    try {
      writeFileSync(path, body, { encoding: "utf8", flag: "wx", mode: 0o600 });
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw err;
    }
  };
  if (create()) return true;
  const holder = readWitnessLock(stateDir);
  if (holder && lockHolderAlive(holder)) return false;
  try {
    unlinkSync(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  return create();
}

function releaseWitnessLock(stateDir: string): void {
  try {
    unlinkSync(witnessLockPath(stateDir));
  } catch {
    // already gone
  }
}

export async function runWitness(stateDir: string): Promise<void> {
  const intervalMs = checkpointIntervalMs(process.env);
  if (intervalMs === null) {
    process.stderr.write("checkpoint-interval-invalid\n");
    process.exit(64);
  }
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  if (!acquireWitnessLock(stateDir)) {
    process.stderr.write("witness-locked\n");
    process.exit(1);
  }
  try {
    await runWitnessLocked(stateDir, intervalMs);
  } finally {
    releaseWitnessLock(stateDir);
  }
}

async function runWitnessLocked(stateDir: string, intervalMs: number): Promise<void> {
  const existing = readWitnessListen(stateDir);
  // A restarted container runs the witness under the same pid; a listen file
  // written before this process started is not a running witness.
  if (existing && lockHolderAlive({ pid: existing.pid, startedAt: existing.startedAt })) {
    process.stderr.write(`witness-already-running:${existing.pid}\n`);
    releaseWitnessLock(stateDir);
    process.exit(1);
  }
  const anchorConfig = witnessAnchorFromEnv();
  if (!anchorConfig.ok) {
    process.stderr.write(`witness-anchor-config: ${anchorConfig.reason}\n`);
    releaseWitnessLock(stateDir);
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
  if (anchor?.chainPem) {
    // A chain for another key would start a witness whose every statement the
    // service refuses; the operator hears it here instead.
    const issuer = statementIssuer(stateDir, anchor.chainPem);
    if (!issuer.ok) {
      process.stderr.write(`witness-anchor-config: ${issuer.reason}\n`);
      releaseWitnessLock(stateDir);
      process.exit(64);
    }
  }
  const token = randomBytes(16).toString("hex");
  const checkpointAt = checkpointTurn();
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
          const signed = signEffectAttestation(row, WITNESS_CLASS, resultHash, keys);
          send(res, 200, { witnessClass: WITNESS_CLASS, ...signed });
          return;
        }
        if (req.method === "POST" && url.pathname === "/checkpoint") {
          const body = (await readJson(req)) as {
            token?: unknown;
            epoch?: unknown;
            startMs?: unknown;
            endMs?: unknown;
          };
          if (body.token !== token) {
            send(res, 401, { error: "unauthorized" });
            return;
          }
          // epoch and startMs are accepted and ignored. The witness owns both.
          const endMs = body.endMs;
          if (typeof endMs !== "number" || !Number.isFinite(endMs)) {
            send(res, 400, { error: "window-invalid" });
            return;
          }
          const result = await checkpointAt(() => writeWindowCheckpoint(stateDir, keys, endMs, Date.now()));
          if (!result) {
            send(res, 200, {});
            return;
          }
          send(res, 200, result.signed);
          // After the answer: the body waits 800 ms for it, a service up to 15 s.
          if (result.written) anchorAfterCheckpoint();
          return;
        }
        send(res, 404, { error: "not-found" });
      } catch (err) {
        if (err instanceof CheckpointUnreadable) {
          try {
            appendStatus(stateDir, {
              atMs: Date.now(),
              result: "checkpoint-refused",
              reason: "checkpoint-unreadable",
              detail: err.detail,
            });
          } catch {
            process.stderr.write(`checkpoint-unreadable:${err.detail}\n`);
          }
          send(res, 409, { error: "checkpoint-unreadable" });
          return;
        }
        const reason = err instanceof Error ? err.message : "";
        if (reason === "checkpoint-unreadable") {
          appendStatus(stateDir, { atMs: Date.now(), result: "checkpoint-refused", reason });
          send(res, 409, { error: reason });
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
  const noteCheckpointFailure = (err: unknown): void => {
    const unreadable = err instanceof CheckpointUnreadable;
    const reason = unreadable
      ? "checkpoint-unreadable"
      : err instanceof Error && err.message !== ""
        ? err.message
        : "exception";
    // Where the status file cannot take the row, stderr is the only place left to name the refusal.
    const fallback = unreadable ? `checkpoint-unreadable:${err.detail}` : `checkpoint-refused:${reason}`;
    try {
      appendStatus(stateDir, {
        atMs: Date.now(),
        result: "checkpoint-refused",
        reason,
        ...(unreadable ? { detail: err.detail } : {}),
      });
    } catch {
      process.stderr.write(`${fallback}\n`);
    }
  };
  try {
    await checkpointAt(() => writeWindowCheckpoint(stateDir, keys, null, Date.now()));
  } catch (err) {
    noteCheckpointFailure(err);
  }
  anchorAfterCheckpoint();
  const listen: WitnessListen = {
    pid: process.pid,
    port: addr.port,
    token,
    publicKeyPem: keys.publicKeyPem,
    startedAt: Date.now(),
    ...(anchor ? { anchorService: anchor.serviceName } : {}),
  };
  writeFileAtomic(listenPath(stateDir), `${JSON.stringify(listen)}\n`);
  process.stderr.write(`witness-pid:${process.pid}\n`);
  process.stderr.write(`witness-port:${addr.port}\n`);
  if (anchor) process.stderr.write(`witness-anchor:${anchor.serviceName}\n`);
  const cadence = setInterval(() => {
    void checkpointAt(() => writeWindowCheckpoint(stateDir, keys, null, Date.now()))
      .then(() => {
        anchorAfterCheckpoint();
      })
      .catch((err: unknown) => {
        noteCheckpointFailure(err);
        anchorAfterCheckpoint();
      });
  }, intervalMs);
  await new Promise<void>((resolve) => {
    const shutdown = () => {
      clearInterval(cadence);
      releaseWitnessLock(stateDir);
      try {
        unlinkSync(listenPath(stateDir));
      } catch {
        // already gone
      }
      server.close(() => resolve());
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
}
