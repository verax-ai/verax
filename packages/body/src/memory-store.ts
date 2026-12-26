import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { chmod, mkdir, open, rm, stat, unlink } from "node:fs/promises";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { canonical } from "@cedulon/core";
import { appendDurable, isUnsettled, laterWhenLetGo, repeatedMemberDocument, repeatedMemberLine, requireSettled, settleTail, terminalText, whenLetGo } from "@verax-ai/proxy";
import { renameLaterWhenLetGo, renameWhenLetGo } from "./atomic-write.ts";
import { canonicalizeDirPath, resolveHeadDir } from "./keys.ts";

/** A memory line or memory JSON file repeated a member name. The message is the error name. */
export class MemoryRepeatedMemberError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MemoryRepeatedMemberError";
  }
}

export const MEMORY_COMMITS_FILE = "memory-commits.jsonl";
export const MEMORY_PURPOSE = "verax.memory.v2";
export const MEMORY_HASH_SCHEMA = 2;

/**
 * Hash schema a memory commit or head signs: 2 is SHA-256, 3 is SHA-512. A `v: 1` payload has no
 * member and means 2. The reader takes it from each signed payload, never from MEMORY_HASH_SCHEMA,
 * which only names the schema this writer uses.
 */
export type MemoryHashSchema = 2 | 3;

const SCHEMA_DIGEST: Readonly<Record<MemoryHashSchema, "sha256" | "sha512">> = { 2: "sha256", 3: "sha512" };
const HEX_64 = /^[0-9a-f]{64}$/;
const SCHEMA_HEX: Readonly<Record<MemoryHashSchema, RegExp>> = { 2: HEX_64, 3: /^[0-9a-f]{128}$/ };
/**
 * A v2 commit may carry a version hash of either width. One that disagrees with the commit's signed
 * schema is refused when its object is read (memory-integrity-mismatch); the rest of the history
 * stays readable.
 */
const V2_VERSION_HASH = /^(?:[0-9a-f]{64}|[0-9a-f]{128})$/;

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const OBJECT_KEYS = new Set([
  "id",
  "revision",
  "tenantKey",
  "body",
  "source",
  "validFromMs",
  "validUntilMs",
  "versionHash",
]);
const COMMIT_PAYLOAD_KEYS = new Set([
  "v",
  "seq",
  "tenantKey",
  "id",
  "revision",
  "versionHash",
  "objectPath",
  "putRef",
  "prevCommitHash",
  "ts",
]);
const COMMIT_PAYLOAD_V2_KEYS = new Set([...COMMIT_PAYLOAD_KEYS, "hashSchema"]);
const LINE_KEYS = new Set(["payload", "sig"]);
const HEAD_PAYLOAD_KEYS = new Set(["v", "stateDirHash", "seq", "lastHash", "ts"]);
const HEAD_PAYLOAD_V2_KEYS = new Set([...HEAD_PAYLOAD_KEYS, "hashSchema"]);

export type MemoryObject = {
  id: string;
  revision: number;
  tenantKey: string;
  body: unknown;
  source: unknown;
  validFromMs: number;
  validUntilMs: number;
  versionHash: string;
};

export type MemoryIndexEntry = {
  revision: number;
  versionHash: string;
  objectPath: string;
  /** The schema the commit signs; the read recomputes the version hash under it. */
  hashSchema: MemoryHashSchema;
};

export type IntegrityReason =
  | "memory-integrity-mismatch"
  | "memory-integrity-missing"
  | "memory-integrity-unattested"
  | "memory-integrity-history-unavailable";

export type VerifiedMemory =
  | { kind: "ok"; object: MemoryObject; versionHash: string }
  | { kind: "not-found" }
  | { kind: "integrity"; reason: IntegrityReason };

type MemoryCommitFields = {
  seq: number;
  tenantKey: string;
  id: string;
  revision: number;
  versionHash: string;
  objectPath: string;
  putRef: string;
  /** Hash of the previous payload under this commit's schema, whichever schema that payload had. */
  prevCommitHash: string | null;
  ts: number;
};

export type MemoryCommitPayload =
  | ({ v: 1 } & MemoryCommitFields)
  | ({ v: 2; hashSchema: MemoryHashSchema } & MemoryCommitFields);

type MemoryHeadFields = {
  stateDirHash: string;
  seq: number;
  /** Hash of the commit at `seq` under this head's schema. */
  lastHash: string | null;
  ts: number;
};

export type MemoryHeadPayload =
  | ({ v: 1 } & MemoryHeadFields)
  | ({ v: 2; hashSchema: MemoryHashSchema } & MemoryHeadFields);

const stores = new Map<string, MemoryStore>();
const openStores = new Map<string, Set<MemoryStore>>();
const closeEpoch = new Map<string, number>();
const lockChains = new Map<string, Promise<unknown>>();
const closingDirs = new Set<string>();
const pendingByDir = new Map<string, number>();
const keysByDir = new Map<string, Set<string>>();

function noteMemoryPending(dir: string, delta: number): void {
  const next = (pendingByDir.get(dir) ?? 0) + delta;
  if (next <= 0) pendingByDir.delete(dir);
  else pendingByDir.set(dir, next);
}

function withLock<T>(key: string, stateDir: string, fn: () => Promise<T>): Promise<T> {
  const dir = resolve(stateDir);
  noteMemoryPending(dir, 1);
  let keys = keysByDir.get(dir);
  if (!keys) {
    keys = new Set();
    keysByDir.set(dir, keys);
  }
  keys.add(key);
  const previous = lockChains.get(key) ?? Promise.resolve();
  const run = previous.then(fn, fn);
  const settled = run.then(
    () => {
      noteMemoryPending(dir, -1);
    },
    () => {
      noteMemoryPending(dir, -1);
    },
  );
  lockChains.set(key, settled);
  void settled.then(() => {
    if (lockChains.get(key) === settled) lockChains.delete(key);
  });
  return run;
}

function rememberStore(store: MemoryStore): void {
  const dir = resolve(store.stateDir);
  let known = openStores.get(dir);
  if (!known) {
    known = new Set();
    openStores.set(dir, known);
  }
  known.add(store);
}

/** Refuse new memory puts for this directory. A put already in a lock chain still finishes. */
export function stopMemoryWrites(stateDir: string): void {
  const dir = resolve(stateDir);
  closeEpoch.set(dir, (closeEpoch.get(dir) ?? 0) + 1);
  closingDirs.add(dir);
  const known = openStores.get(dir);
  if (!known) return;
  for (const store of known) store.sealWrites();
}

export function memoryWritesPending(stateDir: string): number {
  return pendingByDir.get(resolve(stateDir)) ?? 0;
}

function finishMemoryClose(dir: string, epoch: number): void {
  if ((closeEpoch.get(dir) ?? 0) !== epoch) return;
  if (epoch === 0 && !closingDirs.has(dir)) return;
  closingDirs.delete(dir);
  const known = openStores.get(dir);
  if (!known) return;
  for (const store of known) {
    if (store.writesAreClosed()) known.delete(store);
  }
  if (known.size === 0) openStores.delete(dir);
}

/** Wait for the lock chains this directory has already accepted, then clear the closing mark. */
export function drainMemoryWrites(stateDir: string): Promise<void> {
  const dir = resolve(stateDir);
  const epoch = closeEpoch.get(dir) ?? 0;
  // Nothing is in a chain: the mark can drop before the caller returns, so a
  // store opened on the next line is not refused.
  if ((pendingByDir.get(dir) ?? 0) === 0) {
    finishMemoryClose(dir, epoch);
    return Promise.resolve();
  }
  const keys = keysByDir.get(dir);
  const tails = !keys || keys.size === 0 ? [] : [...keys].map((key) => lockChains.get(key) ?? Promise.resolve());
  return Promise.all(tails).then(() => {
    finishMemoryClose(dir, epoch);
  });
}

function tenantMemoryLockKey(stateDir: string, tenantKey: string): string {
  return `memory-quota:${resolve(stateDir, "tenants", tenantKey, "memory")}`;
}

function sha256Canonical(value: unknown): string {
  return createHash("sha256").update(canonical(value), "utf8").digest("hex");
}

function canonicalDigest(value: unknown, hashSchema: MemoryHashSchema): string {
  return createHash(SCHEMA_DIGEST[hashSchema]).update(canonical(value), "utf8").digest("hex");
}

/** The schema a commit or head payload signs. */
function payloadHashSchema(payload: MemoryCommitPayload | MemoryHeadPayload): MemoryHashSchema {
  return payload.v === 1 ? 2 : payload.hashSchema;
}

function storeKey(stateDir: string): string {
  return resolve(stateDir);
}

export function memoryVersionHash(
  fields: {
    tenantKey: string;
    id: string;
    revision: number;
    body: unknown;
    source: unknown;
    validFromMs: number;
    validUntilMs: number;
  },
  hashSchema: MemoryHashSchema = MEMORY_HASH_SCHEMA,
): string {
  const preimage = {
    purpose: MEMORY_PURPOSE,
    hashSchema,
    tenantKey: fields.tenantKey,
    id: fields.id,
    revision: fields.revision,
    body: fields.body,
    source: fields.source,
    validFromMs: fields.validFromMs,
    validUntilMs: fields.validUntilMs,
  };
  return canonicalDigest(preimage, hashSchema);
}

export function memoryStateDirHash(stateDir: string): string {
  return createHash("sha256").update(canonicalizeDirPath(stateDir), "utf8").digest("hex");
}

export function memoryHeadPath(stateDir: string, headDir: string): string {
  return join(headDir, `memory-head-${memoryStateDirHash(stateDir).slice(0, 16)}.json`);
}

/** Algorithm argument of the memory-head `sign` call. Null selects the record key type. */
export const MEMORY_HEAD_SIGN_ALG: null = null;

function rawSign(payload: unknown, privateKeyPem: string): string {
  const key = createPrivateKey(privateKeyPem);
  return sign(MEMORY_HEAD_SIGN_ALG, Buffer.from(canonical(payload), "utf8"), key).toString("base64");
}

/** Commit signatures. Tests count calls by replacing `sign`. */
export const recordSigner = {
  sign(payload: unknown, privateKeyPem: string): string {
    return rawSign(payload, privateKeyPem);
  },
};

/** Head signatures. Tests count calls by replacing `sign`. */
export const memorySigner = {
  sign(payload: unknown, privateKeyPem: string): string {
    return rawSign(payload, privateKeyPem);
  },
};

function verifyPayload(payload: unknown, sig: string, publicKeyPem: string): boolean {
  try {
    return verify(
      null,
      Buffer.from(canonical(payload), "utf8"),
      createPublicKey(publicKeyPem),
      Buffer.from(sig, "base64"),
    );
  } catch {
    return false;
  }
}

function closedKeys(value: object, allowed: Set<string>): boolean {
  return Object.keys(value).every((key) => allowed.has(key));
}

/** The schema a payload signs, or null when its version and members do not agree. */
function signedHashSchema(
  row: Record<string, unknown>,
  v1Keys: Set<string>,
  v2Keys: Set<string>,
): MemoryHashSchema | null {
  if (row.v === 1) return closedKeys(row, v1Keys) ? 2 : null;
  if (row.v !== 2 || !closedKeys(row, v2Keys)) return null;
  return row.hashSchema === 2 || row.hashSchema === 3 ? row.hashSchema : null;
}

function isCommitPayload(value: unknown): value is MemoryCommitPayload {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  const hashSchema = signedHashSchema(row, COMMIT_PAYLOAD_KEYS, COMMIT_PAYLOAD_V2_KEYS);
  if (hashSchema === null) return false;
  const versionHashRe = row.v === 1 ? HEX_64 : V2_VERSION_HASH;
  return (
    typeof row.seq === "number" &&
    Number.isInteger(row.seq) &&
    row.seq >= 1 &&
    typeof row.tenantKey === "string" &&
    typeof row.id === "string" &&
    ID_RE.test(row.id) &&
    typeof row.revision === "number" &&
    Number.isInteger(row.revision) &&
    row.revision >= 1 &&
    typeof row.versionHash === "string" &&
    versionHashRe.test(row.versionHash) &&
    typeof row.objectPath === "string" &&
    typeof row.putRef === "string" &&
    (row.prevCommitHash === null ||
      (typeof row.prevCommitHash === "string" && SCHEMA_HEX[hashSchema].test(row.prevCommitHash))) &&
    typeof row.ts === "number"
  );
}

function isHeadPayload(value: unknown): value is MemoryHeadPayload {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  const hashSchema = signedHashSchema(row, HEAD_PAYLOAD_KEYS, HEAD_PAYLOAD_V2_KEYS);
  if (hashSchema === null) return false;
  const lastHashOk =
    row.lastHash === null || (typeof row.lastHash === "string" && SCHEMA_HEX[hashSchema].test(row.lastHash));
  if (
    typeof row.stateDirHash !== "string" ||
    !HEX_64.test(row.stateDirHash) ||
    typeof row.seq !== "number" ||
    !Number.isInteger(row.seq) ||
    row.seq < 0 ||
    !lastHashOk ||
    typeof row.ts !== "number"
  ) {
    return false;
  }
  if (row.seq === 0) return row.lastHash === null;
  return typeof row.lastHash === "string";
}

function guardedJoin(root: string, ...parts: string[]): string | null {
  const base = resolve(root);
  const path = resolve(base, ...parts);
  const prefix = base.endsWith(sep) ? base : `${base}${sep}`;
  if (path !== base && !path.startsWith(prefix)) return null;
  return path;
}

export function relativeObjectPath(tenantKey: string, id: string, revision: number): string {
  return `tenants/${tenantKey}/memory/${id}/${revision}.json`;
}

function resolveObjectPath(stateDir: string, objectPath: string): string | null {
  if (objectPath.includes("\0")) return null;
  const parts = objectPath.split("/").filter((part) => part !== "");
  if (parts.some((part) => part === ".." || part === ".")) return null;
  if (parts.length !== 5 || parts[0] !== "tenants" || parts[2] !== "memory") return null;
  if (!parts[4]!.endsWith(".json")) return null;
  return guardedJoin(stateDir, ...parts);
}

function parseMemoryObject(raw: string): MemoryObject | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  if (!closedKeys(parsed, OBJECT_KEYS)) return null;
  const item = parsed as Record<string, unknown>;
  if (typeof item.id !== "string" || !ID_RE.test(item.id)) return null;
  if (typeof item.revision !== "number" || !Number.isInteger(item.revision) || item.revision < 1) return null;
  if (typeof item.tenantKey !== "string") return null;
  if (item.source === null || typeof item.source !== "object" || Array.isArray(item.source)) return null;
  if (typeof item.validFromMs !== "number" || typeof item.validUntilMs !== "number") return null;
  if (typeof item.versionHash !== "string") return null;
  return {
    id: item.id,
    revision: item.revision,
    tenantKey: item.tenantKey,
    body: item.body,
    source: item.source,
    validFromMs: item.validFromMs,
    validUntilMs: item.validUntilMs,
    versionHash: item.versionHash,
  };
}

function isUnsupportedDirFsync(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException).code;
  return code === "EPERM" || code === "EISDIR" || code === "EINVAL" || code === "ENOTSUP" || code === "ENOSYS";
}

async function mkdirDurable(dir: string): Promise<void> {
  const created: string[] = [];
  let current = resolve(dir);
  while (!existsSync(current)) {
    created.push(current);
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  await mkdir(dir, { recursive: true, mode: 0o700 });
  for (const path of created) await fsyncDir(path);
  await fsyncDir(current);
}

/** `wx`: a name that somebody planted is not followed. */
async function writeNewFile(path: string, payload: string): Promise<void> {
  const fh = await open(path, "wx", 0o600);
  try {
    await fh.writeFile(payload, "utf8");
    await fh.sync();
  } finally {
    await fh.close();
  }
}

async function writeFileDurable(finalPath: string, payload: string): Promise<void> {
  const dir = dirname(finalPath);
  await mkdirDurable(dir);
  const tmp = `${finalPath}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    await writeNewFile(tmp, payload);
    await renameLaterWhenLetGo(tmp, finalPath);
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw err;
  }
  try {
    await chmod(finalPath, 0o600);
  } catch {
    // Windows may refuse chmod; the file is already written.
  }
  await fsyncDir(dir);
}

async function fsyncDir(dir: string): Promise<void> {
  try {
    const fh = await open(dir, "r");
    try {
      await fh.sync();
    } finally {
      await fh.close();
    }
  } catch (err) {
    if (isUnsupportedDirFsync(err)) return;
    throw err;
  }
}

function fsyncDirSync(dir: string): void {
  try {
    const fd = openSync(dir, "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    if (isUnsupportedDirFsync(err)) return;
    throw err;
  }
}

function mkdirDurableSync(dir: string): void {
  const created: string[] = [];
  let current = resolve(dir);
  while (!existsSync(current)) {
    created.push(current);
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const path of created) fsyncDirSync(path);
  fsyncDirSync(current);
}

function writeFileDurableSync(finalPath: string, payload: string): void {
  const dir = dirname(finalPath);
  mkdirDurableSync(dir);
  const tmp = `${finalPath}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  const fd = openSync(tmp, "w", 0o600);
  try {
    writeFileSync(fd, Buffer.from(payload));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameWhenLetGo(tmp, finalPath);
  try {
    chmodSync(finalPath, 0o600);
  } catch {
    // Windows may refuse chmod; the file is already written.
  }
  fsyncDirSync(dir);
}

function encodeHeadLine(payload: MemoryHeadPayload, privateKeyPem: string): string {
  return `${JSON.stringify({ payload, sig: memorySigner.sign(payload, privateKeyPem) })}\n`;
}

function persistHeadSync(opts: {
  stateDir: string;
  headDir: string;
  privateKeyPem: string;
  seq: number;
  lastHash: string | null;
}): void {
  const payload: MemoryHeadPayload = {
    v: 1,
    stateDirHash: memoryStateDirHash(opts.stateDir),
    seq: opts.seq,
    lastHash: opts.lastHash,
    ts: Date.now(),
  };
  writeFileDurableSync(memoryHeadPath(opts.stateDir, opts.headDir), encodeHeadLine(payload, opts.privateKeyPem));
}

function readVerifiedHead(
  path: string,
  publicKeyPem: string,
  expectedStateDirHash: string,
): { kind: "missing" } | { kind: "invalid" } | { kind: "ok"; payload: MemoryHeadPayload } {
  try {
    if (!statSync(path).isFile()) return { kind: "invalid" };
    const text = whenLetGo(`read ${path}`, () => readFileSync(path, "utf8"));
    if (repeatedMemberDocument(text)) {
      throw new MemoryRepeatedMemberError(`memory-file-repeated-member:head:${basename(path)}`);
    }
    const parsed = JSON.parse(text) as unknown;
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed) || !closedKeys(parsed, LINE_KEYS)) {
      return { kind: "invalid" };
    }
    const row = parsed as { payload?: unknown; sig?: unknown };
    if (typeof row.sig !== "string" || !isHeadPayload(row.payload)) return { kind: "invalid" };
    if (!verifyPayload(row.payload, row.sig, publicKeyPem)) return { kind: "invalid" };
    if (row.payload.stateDirHash !== expectedStateDirHash) return { kind: "invalid" };
    return { kind: "ok", payload: row.payload };
  } catch (err) {
    if (err instanceof MemoryRepeatedMemberError) throw err;
    return { kind: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "invalid" };
  }
}

/**
 * Until its commit is safe an object has a name that nobody takes for an object. A put that ends before that, with the
 * body or by itself, then leaves nothing that looks planted. The object gets its own name behind the commit. It is read
 * under either: a commit is only made for an object that is safe, and says which one it is. Up to 0.13.1 a body that
 * ended before the commit left an object under its own name.
 */
/** What a look at the name of an object says when no file that memory wrote stands there: one that is too large to be read is none either. */
const NO_OBJECT = new Set<unknown>(["EISDIR", "ENOTDIR", "ELOOP", "ERR_FS_FILE_TOO_LARGE", "ERR_STRING_TOO_LONG"]);

const waitingName = (path: string): string => `${path}.tmp`;
const namesOf = (path: string): string[] => [path, waitingName(path)];

/** Whether this is the object that the commit was made for. */
function isCommitted(object: MemoryObject, tenantKey: string, id: string, committed: MemoryIndexEntry): boolean {
  try {
    const versionHash = memoryVersionHash(object, committed.hashSchema);
    return (
      object.id === id &&
      object.tenantKey === tenantKey &&
      object.revision === committed.revision &&
      object.versionHash === versionHash &&
      versionHash === committed.versionHash
    );
  } catch {
    return false;
  }
}

async function writeWaiting(path: string, payload: string): Promise<void> {
  await mkdirDurable(dirname(path));
  // Left by a put that ended before its commit.
  await rm(path, { force: true });
  await writeNewFile(path, payload);
  await fsyncDir(dirname(path));
}

/** The bytes behind the last newline. `whole` is false when they are no JSON object: the write of that line was cut. */
type CommitTail = { at: number; bytes: Buffer; whole: boolean };

/** Read from the end: the chain before the tail may be longer than one buffer can be. */
function commitTail(path: string): CommitTail | null {
  let fd: number;
  try {
    fd = whenLetGo(`read ${path}`, () => openSync(path, "r"));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
  const blocks: Buffer[] = [];
  let at: number;
  try {
    at = fstatSync(fd).size;
    for (let newline = -1; at > 0 && newline === -1; ) {
      const start = Math.max(0, at - 64 * 1024);
      const block = Buffer.alloc(at - start);
      for (let filled = 0; filled < block.length; ) {
        const got = readSync(fd, block, filled, block.length - filled, start + filled);
        if (got === 0) throw new Error("memory-commits-short-read");
        filled += got;
      }
      newline = block.lastIndexOf(0x0a);
      blocks.unshift(block.subarray(newline + 1));
      at = start + newline + 1;
    }
  } finally {
    closeSync(fd);
  }
  const bytes = Buffer.concat(blocks);
  if (bytes.length === 0) return null;
  try {
    // The start of an object is never an object, so a line that parses was written to its last brace.
    const value: unknown = JSON.parse(bytes.toString("utf8"));
    return { at, bytes, whole: value !== null && typeof value === "object" };
  } catch {
    return { at, bytes, whole: false };
  }
}

/**
 * Ends the commits file in a newline, or the next commit would stand behind the tail on the same line. A whole line
 * gets the newline. A cut one goes to `<file>.torn` and reaches the disk there before it is cut off here: its put was
 * never answered with a revision. Callers hold the ledger lock and have checked the chain before the tail. False when the
 * disk did not take it; memory then stays closed.
 */
function settleCommitTail(path: string, tail: CommitTail): boolean {
  const name = basename(path);
  try {
    if (!tail.whole) {
      // The bytes are whatever stood in the file: never into a file that a link of this name points to. Windows has no
      // such flag, and asks for an administrator before a link is made.
      const kept = openSync(`${path}.torn`, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
      try {
        writeFileSync(kept, Buffer.concat([tail.bytes, Buffer.from("\n")]));
        fsyncSync(kept);
      } finally {
        closeSync(kept);
      }
      // Its name as well, or a power cut could keep the cut below and lose the file that holds the bytes.
      fsyncDirSync(dirname(path));
    }
    const fd = openSync(path, "r+");
    try {
      const end = tail.at + tail.bytes.length;
      // The lock keeps other writers out. A file that has another length all the same is not the one that was looked at.
      if (fstatSync(fd).size !== end) throw Object.assign(new Error("memory-commits-changed"), { code: "its length changed" });
      if (tail.whole) writeSync(fd, "\n", end);
      else ftruncateSync(fd, tail.at);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "unknown";
    process.stderr.write(`verax-memory: the end of ${name} could not be settled (${code}); memory stays closed\n`);
    return false;
  }
  if (!tail.whole) {
    process.stderr.write(`verax-memory: the last line of ${name} was never finished; it was moved to ${name}.torn\n`);
  }
  return true;
}

/** The lines of the commits file, up to the byte `end` when it is given. */
function* readCommitLines(path: string, end = Number.POSITIVE_INFINITY): Generator<string> {
  const fd = whenLetGo(`read ${path}`, () => openSync(path, "r"));
  try {
    const buf = Buffer.alloc(64 * 1024);
    let acc = "";
    let left = end;
    for (;;) {
      const n = readSync(fd, buf, 0, Math.min(buf.length, left), null);
      if (n === 0) break;
      left -= n;
      acc += buf.toString("utf8", 0, n);
      let idx = acc.indexOf("\n");
      while (idx !== -1) {
        let line = acc.slice(0, idx);
        acc = acc.slice(idx + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        yield line;
        idx = acc.indexOf("\n");
      }
    }
    if (acc.length > 0) yield acc.endsWith("\r") ? acc.slice(0, -1) : acc;
  } finally {
    closeSync(fd);
  }
}

function indexKey(tenantKey: string, id: string): string {
  return `${tenantKey}|${id}`;
}

function fileExistsUnder(root: string, ...parts: string[]): boolean {
  const path = guardedJoin(root, ...parts);
  if (path === null) return false;
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

function dirHasJson(root: string, ...parts: string[]): boolean {
  const path = guardedJoin(root, ...parts);
  if (path === null) return false;
  try {
    if (!statSync(path).isDirectory()) return false;
    return readdirSync(path).some((name) => name.endsWith(".json"));
  } catch {
    return false;
  }
}

export class MemoryStore {
  readonly stateDir: string;
  readonly headDir: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
  historyUnavailable: boolean;
  private readonly index = new Map<string, MemoryIndexEntry>();
  private lastSeq = 0;
  /** SHA-256 of the tip payload: the `prevCommitHash` of the next `v: 1` commit this writer signs. */
  private chainLink: string | null = null;
  /** `lastHash` of the signed head at `lastSeq`, under the schema that head was signed with. */
  private headHash: string | null = null;
  /** The last commit is safe, and the signed head on the disk does not name it yet. */
  private headIsBehind = false;
  private writesClosed = false;

  constructor(opts: {
    stateDir: string;
    headDir: string;
    publicKeyPem: string;
    privateKeyPem: string;
    historyUnavailable: boolean;
    index: Map<string, MemoryIndexEntry>;
    lastSeq: number;
    chainLink: string | null;
    headHash: string | null;
  }) {
    this.stateDir = opts.stateDir;
    this.headDir = opts.headDir;
    this.publicKeyPem = opts.publicKeyPem;
    this.privateKeyPem = opts.privateKeyPem;
    this.historyUnavailable = opts.historyUnavailable;
    this.index = opts.index;
    this.lastSeq = opts.lastSeq;
    this.chainLink = opts.chainLink;
    this.headHash = opts.headHash;
    rememberStore(this);
  }

  /** This instance accepts no further puts. A later store on the same directory can. */
  sealWrites(): void {
    this.writesClosed = true;
  }

  writesAreClosed(): boolean {
    return this.writesClosed;
  }

  /** Before every commit, so the head is one commit behind at most, as after a crash. */
  private async bringHeadUp(): Promise<void> {
    if (!this.headIsBehind) return;
    const payload: MemoryHeadPayload = {
      v: 1,
      stateDirHash: memoryStateDirHash(this.stateDir),
      seq: this.lastSeq,
      lastHash: this.headHash,
      ts: Date.now(),
    };
    await writeFileDurable(memoryHeadPath(this.stateDir, this.headDir), encodeHeadLine(payload, this.privateKeyPem));
    this.headIsBehind = false;
  }

  rememberDecisionSnapshot(_tenantKey: string, _object: MemoryObject): void {}

  withTenantLock<T>(tenantKey: string, fn: () => Promise<T>): Promise<T> {
    return withLock(tenantMemoryLockKey(this.stateDir, tenantKey), this.stateDir, fn);
  }

  /**
   * The signed commit tip, when the store has one, with `lastHash` as the verified head signs it
   * (128 hex under a schema-3 head). Omitted from an alarm when absent.
   */
  memoryHead(): { seq: number; lastHash: string } | undefined {
    if (this.lastSeq < 1 || this.headHash === null) return undefined;
    return { seq: this.lastSeq, lastHash: this.headHash };
  }

  lookup(tenantKey: string, id: string): MemoryIndexEntry | undefined {
    return this.index.get(indexKey(tenantKey, id));
  }

  idHeldByTenant(id: string, tenantKey: string): boolean {
    if (!ID_RE.test(id)) return false;
    if (this.index.has(indexKey(tenantKey, id))) return true;
    return this.objectPresent(tenantKey, id);
  }

  idVisibleForOtherTenant(id: string, selfKey: string): boolean {
    if (!ID_RE.test(id)) return false;
    for (const key of this.index.keys()) {
      const sepAt = key.indexOf("|");
      if (sepAt <= 0) continue;
      const tk = key.slice(0, sepAt);
      const storedId = key.slice(sepAt + 1);
      if (tk !== selfKey && storedId === id) return true;
    }
    const tenantsRoot = resolve(this.stateDir, "tenants");
    if (!existsSync(tenantsRoot)) return false;
    let names: string[];
    try {
      names = readdirSync(tenantsRoot);
    } catch {
      return false;
    }
    for (const name of names) {
      if (name === selfKey) continue;
      if (this.objectPresent(name, id)) return true;
    }
    return false;
  }

  objectPresent(tenantKey: string, id: string): boolean {
    const memoryDir = guardedJoin(this.stateDir, "tenants", tenantKey, "memory");
    if (memoryDir === null) return false;
    if (fileExistsUnder(memoryDir, `${id}.json`)) return true;
    return dirHasJson(memoryDir, id);
  }

  verifiedRead(tenantKey: string, id: string): VerifiedMemory {
    if (this.historyUnavailable) {
      return { kind: "integrity", reason: "memory-integrity-history-unavailable" };
    }
    const committed = this.lookup(tenantKey, id);
    if (committed) {
      const path = resolveObjectPath(this.stateDir, committed.objectPath);
      if (path === null) return { kind: "integrity", reason: "memory-integrity-mismatch" };
      let seen = false;
      let unread: unknown = null;
      // Its own name twice: it may get it between the first two looks.
      for (const name of [...namesOf(path), path]) {
        let raw: string;
        try {
          raw = whenLetGo(`read ${name}`, () => readFileSync(name, "utf8"));
        } catch (err) {
          const { code } = err as NodeJS.ErrnoException;
          if (NO_OBJECT.has(code)) seen = true;
          else if (code !== "ENOENT") unread ??= err;
          continue;
        }
        seen = true;
        const object = parseMemoryObject(raw);
        if (object !== null && isCommitted(object, tenantKey, id, committed)) return { kind: "ok", object, versionHash: committed.versionHash };
      }
      if (seen) return { kind: "integrity", reason: "memory-integrity-mismatch" };
      // A file that cannot be read may well be the object: nothing is said of the item.
      if (unread !== null) throw unread;
      return { kind: "integrity", reason: "memory-integrity-missing" };
    }
    if (this.objectPresent(tenantKey, id)) {
      return { kind: "integrity", reason: "memory-integrity-unattested" };
    }
    return { kind: "not-found" };
  }

  async put(opts: {
    tenantKey: string;
    id: string;
    body: unknown;
    source: unknown;
    validFromMs: number;
    validUntilMs: number;
    putRef: string;
    quotaBytes: number;
    /** Runs when the turn of this write comes, before anything is written. What it throws ends the write. */
    turn?: () => void;
  }): Promise<
    | { ok: true; id: string; revision: number; versionHash: string }
    | { ok: false; error: "memory-quota" | "memory-integrity-history-unavailable" }
  > {
    if (this.writesClosed || closingDirs.has(resolve(this.stateDir))) throw new Error("ledger-closed");
    if (this.historyUnavailable) {
      return { ok: false, error: "memory-integrity-history-unavailable" };
    }
    const commitLock = `memory-commits:${storeKey(this.stateDir)}`;
    return this.withTenantLock(opts.tenantKey, async () => {
      opts.turn?.();
      const current = this.lookup(opts.tenantKey, opts.id);
      const revision = current ? current.revision + 1 : 1;
      const versionHash = memoryVersionHash({
        tenantKey: opts.tenantKey,
        id: opts.id,
        revision,
        body: opts.body,
        source: opts.source,
        validFromMs: opts.validFromMs,
        validUntilMs: opts.validUntilMs,
      });
      const object: MemoryObject = {
        id: opts.id,
        revision,
        tenantKey: opts.tenantKey,
        body: opts.body,
        source: opts.source,
        validFromMs: opts.validFromMs,
        validUntilMs: opts.validUntilMs,
        versionHash,
      };
      const objectPath = relativeObjectPath(opts.tenantKey, opts.id, revision);
      const abs = resolveObjectPath(this.stateDir, objectPath);
      if (abs === null) throw new Error("memory-object-path");
      const payload = `${JSON.stringify(object)}\n`;
      const used = await this.currentUsageBytes(opts.tenantKey, opts.id);
      if (used + Buffer.byteLength(payload) > opts.quotaBytes) {
        return { ok: false as const, error: "memory-quota" as const };
      }
      const waiting = waitingName(abs);
      const commits = join(this.stateDir, MEMORY_COMMITS_FILE);
      // The commit of an earlier put may be on the disk although that put failed. The object it names stays as it is.
      requireSettled(commits);
      let begun = false;
      const committed = withLock(commitLock, this.stateDir, async () => {
        if (this.historyUnavailable) return false;
        await this.bringHeadUp();
        await writeWaiting(waiting, payload);
        if (!existsSync(commits)) {
          await (await open(commits, "a", 0o600)).close();
          // Its name first, or a power cut could take the first commit with it.
          await fsyncDir(this.stateDir);
        }
        const commit: MemoryCommitPayload = {
          v: 1,
          seq: this.lastSeq + 1,
          tenantKey: opts.tenantKey,
          id: opts.id,
          revision,
          versionHash,
          objectPath,
          putRef: opts.putRef,
          prevCommitHash: this.chainLink,
          ts: Date.now(),
        };
        const line = `${JSON.stringify({ payload: commit, sig: recordSigner.sign(commit, this.privateKeyPem) })}\n`;
        const nextHash = sha256Canonical(commit);
        await appendDurable(commits, line, { begins: () => void (begun = true) });
        // The item is in memory from here on, whatever else fails.
        this.lastSeq = commit.seq;
        this.chainLink = nextHash;
        this.headHash = nextHash;
        this.headIsBehind = true;
        this.index.set(indexKey(opts.tenantKey, opts.id), {
          revision,
          versionHash,
          objectPath,
          hashSchema: payloadHashSchema(commit),
        });
        await this.bringHeadUp().catch((err: NodeJS.ErrnoException) => {
          process.stderr.write(
            `verax-memory: the memory head could not be written (${terminalText(err.code ?? "unknown")}); it is one commit behind, and no item is put before it is written\n`,
          );
        });
        return true;
      });
      if (!(await committed.catch(async (err: unknown) => {
        // Where its commit may stand on the disk after all, the object has to be there too.
        if (!begun || !isUnsettled(commits)) await rm(waiting, { force: true }).catch(() => undefined);
        throw err;
      }))) {
        return { ok: false as const, error: "memory-integrity-history-unavailable" as const };
      }
      await renameLaterWhenLetGo(waiting, abs).catch(() => undefined);
      if (current) {
        const last = resolveObjectPath(this.stateDir, current.objectPath);
        for (const old of last === null || last === abs ? [] : namesOf(last)) {
          // The new revision is safe by now: what cannot be removed does not make the call a failure.
          await laterWhenLetGo(() => rm(old, { force: true }), 25).catch(() => {
            process.stderr.write(`verax: ${terminalText(old)} holds an older revision of a memory item and could not be removed\n`);
          });
        }
      }
      return { ok: true as const, id: opts.id, revision, versionHash };
    });
  }

  async reattestLegacy(opts: {
    tenantKey: string;
    id: string;
    body: unknown;
    source: unknown;
    validFromMs: number;
    validUntilMs: number;
    legacyPath: string;
  }): Promise<{ id: string; revision: number; versionHash: string } | { skipped: true }> {
    if (this.historyUnavailable) throw new Error("memory-history-unavailable");
    if (this.lookup(opts.tenantKey, opts.id)) return { skipped: true };
    const result = await this.put({
      tenantKey: opts.tenantKey,
      id: opts.id,
      body: opts.body,
      source: opts.source,
      validFromMs: opts.validFromMs,
      validUntilMs: opts.validUntilMs,
      putRef: "verax.memory.reattest",
      quotaBytes: Number.MAX_SAFE_INTEGER,
    });
    if (!result.ok) throw new Error("memory-quota");
    try {
      await unlink(opts.legacyPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
    return result;
  }

  private async currentUsageBytes(tenantKey: string, excludeId: string): Promise<number> {
    let used = 0;
    for (const [key, entry] of this.index) {
      const sepAt = key.indexOf("|");
      if (sepAt <= 0) continue;
      const tk = key.slice(0, sepAt);
      const id = key.slice(sepAt + 1);
      if (tk !== tenantKey || id === excludeId) continue;
      const path = resolveObjectPath(this.stateDir, entry.objectPath);
      for (const name of path === null ? [] : namesOf(path)) {
        try {
          const info = await stat(name);
          if (info.isFile()) used += info.size;
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
        }
      }
    }
    return used;
  }
}

function openLoadedStore(
  opts: {
    stateDir: string;
    headDir: string;
    publicKeyPem: string;
    privateKeyPem: string;
  },
  loaded: {
    historyUnavailable: boolean;
    index: Map<string, MemoryIndexEntry>;
    lastSeq: number;
    chainLink: string | null;
  },
  headHash: string | null,
): MemoryStore {
  const store = new MemoryStore({
    stateDir: resolve(opts.stateDir),
    headDir: opts.headDir,
    publicKeyPem: opts.publicKeyPem,
    privateKeyPem: opts.privateKeyPem,
    historyUnavailable: loaded.historyUnavailable,
    index: loaded.index,
    lastSeq: loaded.lastSeq,
    chainLink: loaded.chainLink,
    headHash,
  });
  return store;
}

function unavailableStore(opts: {
  stateDir: string;
  headDir: string;
  publicKeyPem: string;
  privateKeyPem: string;
}): MemoryStore {
  return openLoadedStore(opts, { historyUnavailable: true, index: new Map(), lastSeq: 0, chainLink: null }, null);
}

function bindHead(
  opts: {
    stateDir: string;
    headDir: string;
    publicKeyPem: string;
    privateKeyPem: string;
  },
  loaded: {
    historyUnavailable: boolean;
    index: Map<string, MemoryIndexEntry>;
    lastSeq: number;
    chainLink: string | null;
    headCommit: MemoryCommitPayload | null;
  },
  head: ReturnType<typeof readVerifiedHead>,
): MemoryStore {
  if (loaded.historyUnavailable) return unavailableStore(opts);
  const stateDir = resolve(opts.stateDir);
  if (head.kind === "invalid") return unavailableStore(opts);
  if (head.kind === "missing") {
    if (loaded.lastSeq > 0) {
      process.stderr.write(
        `memory-head-missing: the commit chain has ${loaded.lastSeq} lines but no memory head; run "verax memory rehead ${stateDir}" with the body stopped to trust the chain as it is now\n`,
      );
      return unavailableStore(opts);
    }
    persistHeadSync({
      stateDir,
      headDir: opts.headDir,
      privateKeyPem: opts.privateKeyPem,
      seq: loaded.lastSeq,
      lastHash: loaded.chainLink,
    });
    return openLoadedStore(opts, loaded, loaded.chainLink);
  }
  if (loaded.lastSeq < head.payload.seq) return unavailableStore(opts);
  if (head.payload.seq > 0) {
    // The head names the commit at its seq by the hash of the head's own signed schema.
    const atHead =
      loaded.headCommit === null ? null : canonicalDigest(loaded.headCommit, payloadHashSchema(head.payload));
    if (atHead !== head.payload.lastHash) return unavailableStore(opts);
  }
  if (loaded.lastSeq > head.payload.seq) {
    persistHeadSync({
      stateDir,
      headDir: opts.headDir,
      privateKeyPem: opts.privateKeyPem,
      seq: loaded.lastSeq,
      lastHash: loaded.chainLink,
    });
    // The head it wrote is `v: 1`, so it names the tip by the chain link.
    return openLoadedStore(opts, loaded, loaded.chainLink);
  }
  // The head is at the tip and verified above: keep its hash as it was signed.
  return openLoadedStore(opts, loaded, head.payload.lastHash);
}

export function publishMemoryStore(store: MemoryStore): MemoryStore {
  stores.set(storeKey(store.stateDir), store);
  return store;
}

/** Same-process memory gate when the halt switch file cannot be written. */
export function markHistoryUnavailable(stateDir: string): void {
  const store = stores.get(storeKey(stateDir));
  if (store) store.historyUnavailable = true;
}

function emptyChain(): {
  historyUnavailable: false;
  index: Map<string, MemoryIndexEntry>;
  lastSeq: number;
  chainLink: string | null;
  headCommit: MemoryCommitPayload | null;
} {
  return {
    historyUnavailable: false,
    index: new Map(),
    lastSeq: 0,
    chainLink: null,
    headCommit: null,
  };
}

/**
 * Reads and checks the signed commit chain. `chainLink` is the SHA-256 of the tip payload, the link
 * a schema-2 commit of this writer and its `v: 1` head use, whatever schema the tip was signed with. `headCommit` is the payload at
 * `headSeq`, when the chain reaches it, so the head can be checked under its own schema. The bytes from `end` on are left out.
 */
function loadCommitChain(
  stateDir: string,
  publicKeyPem: string,
  headSeq = 0,
  end?: number,
): {
  historyUnavailable: boolean;
  index: Map<string, MemoryIndexEntry>;
  lastSeq: number;
  chainLink: string | null;
  headCommit: MemoryCommitPayload | null;
} {
  const path = join(stateDir, MEMORY_COMMITS_FILE);
  const unavailable = {
    historyUnavailable: true,
    index: new Map<string, MemoryIndexEntry>(),
    lastSeq: 0,
    chainLink: null as string | null,
    headCommit: null,
  };
  try {
    const found = statSync(path, { throwIfNoEntry: false });
    if (found === undefined) return emptyChain();
    if (!found.isFile()) return unavailable;
    const index = new Map<string, MemoryIndexEntry>();
    let lastSeq = 0;
    let previous: MemoryCommitPayload | null = null;
    let headCommit: MemoryCommitPayload | null = null;
    let at = 0;
    for (const line of readCommitLines(path, end)) {
      at += 1;
      if (line.trim() === "") continue;
      // The look before an open goes on without a file that it cannot read, so the lines that count are asked here.
      if (repeatedMemberDocument(line)) throw repeatedOnLine(stateDir, path, at);
      let parsed: unknown;
      try {
        parsed = JSON.parse(line) as unknown;
      } catch {
        return unavailable;
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed) || !closedKeys(parsed, LINE_KEYS)) {
        return unavailable;
      }
      const row = parsed as { payload?: unknown; sig?: unknown };
      if (typeof row.sig !== "string" || !isCommitPayload(row.payload)) {
        return unavailable;
      }
      if (!verifyPayload(row.payload, row.sig, publicKeyPem)) {
        return unavailable;
      }
      const hashSchema = payloadHashSchema(row.payload);
      const link = previous === null ? null : canonicalDigest(previous, hashSchema);
      if (row.payload.seq !== lastSeq + 1 || row.payload.prevCommitHash !== link) {
        return unavailable;
      }
      if (resolveObjectPath(stateDir, row.payload.objectPath) === null) {
        return unavailable;
      }
      previous = row.payload;
      lastSeq = row.payload.seq;
      if (lastSeq === headSeq) headCommit = row.payload;
      index.set(indexKey(row.payload.tenantKey, row.payload.id), {
        revision: row.payload.revision,
        versionHash: row.payload.versionHash,
        objectPath: row.payload.objectPath,
        hashSchema,
      });
    }
    const chainLink = previous === null ? null : sha256Canonical(previous);
    return { historyUnavailable: false, index, lastSeq, chainLink, headCommit };
  } catch (err) {
    if (err instanceof MemoryRepeatedMemberError) throw err;
    return unavailable;
  }
}

export function reheadMemoryFromChain(opts: {
  stateDir: string;
  publicKeyPem: string;
  privateKeyPem: string;
  headDir?: string;
}): { ok: true; seq: number; lastHash: string | null } | { ok: false } {
  const stateDir = resolve(opts.stateDir);
  const headDir = resolveHeadDir(stateDir, undefined, opts.headDir);
  assertMemoryStoreOpen(stateDir, headDir);
  const loaded = loadCommitChain(opts.stateDir, opts.publicKeyPem);
  if (loaded.historyUnavailable) return { ok: false };
  persistHeadSync({
    stateDir,
    headDir,
    privateKeyPem: opts.privateKeyPem,
    seq: loaded.lastSeq,
    lastHash: loaded.chainLink,
  });
  return { ok: true, seq: loaded.lastSeq, lastHash: loaded.chainLink };
}

function memoryDisplay(stateDir: string, path: string): string {
  return relative(resolve(stateDir), path).replaceAll("\\", "/");
}

function readText(path: string): string | undefined {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return undefined;
  }
}

function assertMemoryJsonl(stateDir: string, path: string): void {
  const text = readText(path);
  if (text === undefined) return;
  const line = repeatedMemberLine(text);
  if (line !== null) throw repeatedOnLine(stateDir, path, line);
}

function repeatedOnLine(stateDir: string, path: string, line: number): MemoryRepeatedMemberError {
  return new MemoryRepeatedMemberError(`memory-line-repeated-member:${memoryDisplay(stateDir, path)}:${line}`);
}

function assertMemoryNamedDocument(display: string, path: string): void {
  const text = readText(path);
  if (text === undefined) return;
  if (repeatedMemberDocument(text)) {
    throw new MemoryRepeatedMemberError(`memory-file-repeated-member:${display}`);
  }
}

export function assertMemoryDocument(stateDir: string, path: string): void {
  assertMemoryNamedDocument(memoryDisplay(stateDir, path), path);
}

/** The commits file and the head file, before a memory open writes or signs. */
export function assertMemoryStoreOpen(stateDir: string, headDir: string): void {
  assertMemoryJsonl(stateDir, join(stateDir, MEMORY_COMMITS_FILE));
  const head = memoryHeadPath(resolve(stateDir), headDir);
  assertMemoryNamedDocument(`head:${basename(head)}`, head);
}

/** Memory open, plus each legacy file when `legacy` is set. Read only. */
export function assertMemoryCommandFiles(stateDir: string, headDir: string, legacy: boolean): void {
  assertMemoryStoreOpen(stateDir, headDir);
  if (!legacy) return;
  for (const file of listLegacyMemoryFiles(stateDir)) assertMemoryDocument(stateDir, file.path);
}

export function openMemoryStoreSync(opts: {
  stateDir: string;
  publicKeyPem: string;
  privateKeyPem: string;
  headDir?: string;
}): MemoryStore {
  const stateDir = resolve(opts.stateDir);
  const headDir = resolveHeadDir(opts.stateDir, undefined, opts.headDir);
  assertMemoryStoreOpen(opts.stateDir, headDir);
  const bound = {
    stateDir: opts.stateDir,
    headDir,
    publicKeyPem: opts.publicKeyPem,
    privateKeyPem: opts.privateKeyPem,
  };
  let head: ReturnType<typeof readVerifiedHead>;
  try {
    head = readVerifiedHead(
      memoryHeadPath(stateDir, bound.headDir),
      opts.publicKeyPem,
      memoryStateDirHash(stateDir),
    );
  } catch (err) {
    // A repeated name on a chain line is named before one in the head, also when the check above could not read either file.
    if (err instanceof MemoryRepeatedMemberError) {
      assertMemoryJsonl(opts.stateDir, join(opts.stateDir, MEMORY_COMMITS_FILE));
    }
    throw err;
  }
  const commits = join(opts.stateDir, MEMORY_COMMITS_FILE);
  let tail: CommitTail | null;
  try {
    tail = commitTail(commits);
  } catch {
    // Not "no tail": the next commit could stand behind one that nobody saw.
    return unavailableStore(bound);
  }
  // Without a signed head nothing says that the lines before a cut one are all that was answered.
  const cutAt = tail !== null && !tail.whole && head.kind === "ok" ? tail.at : undefined;
  const loaded = loadCommitChain(opts.stateDir, opts.publicKeyPem, head.kind === "ok" ? head.payload.seq : 0, cutAt);
  if (loaded.historyUnavailable) return unavailableStore(bound);
  const store = bindHead(bound, loaded, head);
  if (tail !== null && !store.historyUnavailable && !settleCommitTail(commits, tail)) return unavailableStore(bound);
  // A line that this process could not take out again is settled by now, like any other.
  if (isUnsettled(commits)) settleTail(commits, () => undefined, "keep");
  return store;
}

export function memoryStoreFor(
  stateDir: string,
  keys?: { publicKeyPem: string; privateKeyPem: string; headDir?: string },
): MemoryStore {
  const existing = stores.get(storeKey(stateDir));
  if (existing) return existing;
  if (!keys) {
    throw new Error("memory-store-unopened");
  }
  return publishMemoryStore(openMemoryStoreSync({ stateDir, ...keys }));
}

export function listLegacyMemoryFiles(stateDir: string): Array<{ tenantKey: string; id: string; path: string }> {
  const out: Array<{ tenantKey: string; id: string; path: string }> = [];
  const tenantsRoot = resolve(stateDir, "tenants");
  if (!existsSync(tenantsRoot)) return out;
  let tenants: string[];
  try {
    tenants = readdirSync(tenantsRoot);
  } catch {
    return out;
  }
  for (const tenantKey of tenants) {
    const memoryDir = guardedJoin(tenantsRoot, tenantKey, "memory");
    if (memoryDir === null || !existsSync(memoryDir)) continue;
    let names: string[];
    try {
      names = readdirSync(memoryDir);
    } catch {
      continue;
    }
    for (const name of names) {
      if (!name.endsWith(".json")) continue;
      const id = name.slice(0, -".json".length);
      if (!ID_RE.test(id)) continue;
      const path = guardedJoin(memoryDir, name);
      if (path === null) continue;
      try {
        if (!statSync(path).isFile()) continue;
      } catch {
        continue;
      }
      out.push({ tenantKey, id, path });
    }
  }
  return out;
}
