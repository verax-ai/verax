/**
 * Reads for `verax crypto`.
 *
 * Two kinds of files. A file the command discovers inside the state directory
 * (a key, a piece, the manifest, a sample) is confined. The state directory is
 * resolved once with realpath at the start of the report; every component
 * below that directory must be a plain directory or a regular file. A symbolic
 * link, a junction, or another reparse point on that walk is refused. A
 * junction above the selected state directory, or a link that is the state
 * directory itself, is the operator's choice of location: realpath follows it
 * once, and it is not an escape.
 *
 * On Windows, libuv reports only a symlink, a junction, or an AppExec link as
 * a symbolic link. The directory listing marks every other reparse point.
 * A symlink, a junction, or another reparse point on the confined path is
 * refused, and the reason is `reparse-point`. An ordinary directory is not
 * refused. On Windows the directory entry is compared with the resolved path
 * case-insensitively. The reparse tag is not read.
 *
 * A file the operator names (`--env-file`, `VERAX_JWKS_FILE`, `VERAX_DOWNSTREAM`,
 * `VERAX_KEYS_DIR`) is read where it points. A final symlink to a regular file
 * is followed. Only a regular file is opened, and only through a bounded read.
 * The bound is the whole `--env-file`, not one parsed value. Ancestors of that
 * path are not confined, and the state-directory reparse rule is not applied.
 *
 * Check, then open. Identity is the device and inode from
 * `statSync(path, { bigint: true })`, compared with
 * `fstatSync(fd, { bigint: true })` on the opened handle. A mismatch, or a
 * zero device or inode, is refused. The manifest reader is given that identity
 * and does not take a second lstat. When that check finds the manifest
 * missing, the caller reports it missing and does not read it again.
 * Replacing an intermediate directory between
 * the walk and that stat is still a race, and it needs write access to the
 * state directory.
 *
 * The byte cap is the number of bytes read, not an earlier size. `cryptoFileRead`
 * is the seam tests wrap to count those bytes and the paths that were opened.
 */
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  statSync,
  type BigIntStats,
  type Dirent,
  type Stats,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { StringDecoder } from "node:string_decoder";

export type ConfineResult = "ok" | "missing" | "link" | "outside" | "not-file" | "unreadable" | "reparse-point";

export type CappedRead =
  | { ok: true; text: string; startedMidFile: boolean }
  | { ok: false; reason: "missing" | "not-file" | "limit" | "unreadable" | "link" | "outside" | "reparse-point" };

/** Device and inode from a bigint stat. Zero is not an identity. */
export type FileIdentity = { dev: bigint; ino: bigint };

const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
const ENV_CHUNK = 64 * 1024;

export const cryptoFileRead = {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
  statSync,
};

type StatePin = {
  requested: string;
  root?: string;
  failed?: "missing" | "unreadable";
};

let activePin: StatePin | null = null;

/**
 * Resolve `stateDir` once and reuse that root for every confined read in `fn`.
 * A nested call for the same directory does not resolve it again.
 */
export function withStateRoot<T>(stateDir: string, fn: (root: string) => T): T {
  if (activePin && (activePin.requested === stateDir || activePin.root === stateDir)) {
    return fn(activePin.root ?? stateDir);
  }
  const previous = activePin;
  const pin: StatePin = { requested: stateDir };
  activePin = pin;
  try {
    try {
      pin.root = cryptoFileRead.realpathSync(stateDir);
    } catch (err) {
      pin.failed = (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable";
    }
    return fn(pin.root ?? stateDir);
  } finally {
    activePin = previous;
  }
}

type IdStat = { dev: number | bigint; ino: number | bigint };

/** A safe number is accepted so a test double can stand in for a bigint stat. */
export function fileIdentity(stat: IdStat): FileIdentity | undefined {
  const dev = typeof stat.dev === "bigint" ? stat.dev : Number.isSafeInteger(stat.dev) && stat.dev >= 0 ? BigInt(stat.dev) : undefined;
  const ino = typeof stat.ino === "bigint" ? stat.ino : Number.isSafeInteger(stat.ino) && stat.ino >= 0 ? BigInt(stat.ino) : undefined;
  if (dev === undefined || ino === undefined || dev === 0n || ino === 0n) return undefined;
  return { dev, ino };
}

function sameIdentity(left: FileIdentity, right: FileIdentity): boolean {
  return left.dev === right.dev && left.ino === right.ino;
}

function byteLength(stat: { size: number | bigint }): number | undefined {
  const size = stat.size;
  if (typeof size === "bigint") {
    if (size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER)) return undefined;
    return Number(size);
  }
  if (!Number.isSafeInteger(size) || size < 0) return undefined;
  return size;
}

/** On Windows the volume may not preserve the case `realpath` kept from the caller. */
function sameEntryName(entryName: string, pathName: string): boolean {
  if (process.platform !== "win32") return entryName === pathName;
  return entryName.toLowerCase() === pathName.toLowerCase();
}

/**
 * The listing marks every reparse point, and libuv does not. On Windows the
 * entry is the one whose name matches the resolved path case-insensitively.
 * A miss, or a listing that cannot be read, is not treated as a plain file.
 * An ordinary directory is plain.
 */
function listedReparse(path: string): "reparse" | "plain" | "unreadable" {
  if (process.platform !== "win32") return "plain";
  let entries: Dirent[];
  try {
    entries = cryptoFileRead.readdirSync(dirname(path), { withFileTypes: true });
  } catch {
    return "unreadable";
  }
  const name = basename(path);
  const matches = entries.filter((item) => sameEntryName(item.name, name));
  if (matches.length === 0) return "unreadable";
  return matches.some((item) => item.isSymbolicLink()) ? "reparse" : "plain";
}

function classify(path: string, expect: "file" | "directory", confined: boolean): { result: ConfineResult; identity?: FileIdentity } {
  let listed: Stats | BigIntStats;
  try {
    listed = cryptoFileRead.lstatSync(path, { bigint: true });
  } catch (err) {
    return { result: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" };
  }
  if (listed.isSymbolicLink()) return { result: confined ? "reparse-point" : "link" };
  if (confined) {
    const reparse = listedReparse(path);
    if (reparse === "unreadable") return { result: "unreadable" };
    if (reparse === "reparse") return { result: "reparse-point" };
  }
  const listedId = fileIdentity(listed);
  if (!listedId) return { result: "link" };
  let followed: Stats | BigIntStats;
  try {
    followed = cryptoFileRead.statSync(path, { bigint: true });
  } catch {
    return { result: "unreadable" };
  }
  const followedId = fileIdentity(followed);
  if (!followedId || !sameIdentity(listedId, followedId)) return { result: "link" };
  if (expect === "directory") return listed.isDirectory() ? { result: "ok", identity: followedId } : { result: "not-file" };
  return listed.isFile() ? { result: "ok", identity: followedId } : { result: "not-file" };
}

function escapes(root: string, file: string): boolean {
  const rel = relative(resolve(root), resolve(file));
  return rel !== "" && (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel) || rel.split(sep).includes(".."));
}

type Located = { ok: true; path: string; identity: FileIdentity } | { ok: false; reason: Exclude<ConfineResult, "ok"> };

function pinnedRoot(stateDir: string): { ok: true; root: string } | { ok: false; reason: Exclude<ConfineResult, "ok"> } | undefined {
  if (!activePin || (activePin.requested !== stateDir && activePin.root !== stateDir)) return undefined;
  if (activePin.failed) return { ok: false, reason: activePin.failed };
  if (activePin.root) return { ok: true, root: activePin.root };
  return undefined;
}

/** Resolve `stateDir` once, then walk only the components below that directory. */
function locate(stateDir: string, file: string, final: "file" | "directory"): Located {
  const pinned = pinnedRoot(stateDir);
  if (pinned && !pinned.ok) return pinned;
  let root: string;
  if (pinned?.ok) {
    root = pinned.root;
  } else {
    try {
      root = cryptoFileRead.realpathSync(stateDir);
    } catch (err) {
      return { ok: false, reason: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" };
    }
  }
  const rootKind = classify(root, "directory", true);
  if (rootKind.result !== "ok" || !rootKind.identity) return { ok: false, reason: rootKind.result === "ok" ? "unreadable" : rootKind.result };
  if (escapes(stateDir, file)) return { ok: false, reason: "outside" };
  const rel = relative(resolve(stateDir), resolve(file));
  if (rel === "" || rel === ".") {
    if (final !== "directory") return { ok: false, reason: "not-file" };
    return { ok: true, path: root, identity: rootKind.identity };
  }
  const parts = rel.split(sep).filter((part) => part !== "" && part !== ".");
  let current = root;
  let identity = rootKind.identity;
  for (let i = 0; i < parts.length; i += 1) {
    current = join(current, parts[i]!);
    const kind = classify(current, i === parts.length - 1 ? final : "directory", true);
    if (kind.result !== "ok" || !kind.identity) return { ok: false, reason: kind.result === "ok" ? "unreadable" : kind.result };
    identity = kind.identity;
  }
  return { ok: true, path: current, identity };
}

/** `file` stays inside `stateDir`, and no component below that directory is a link. */
export function confineToState(stateDir: string, file: string, final: "file" | "directory"): ConfineResult {
  const found = locate(stateDir, file, final);
  return found.ok ? "ok" : found.reason;
}

/**
 * The confinement check for one path, including the bigint identity the
 * reader compares with the opened handle. The reader does not lstat again.
 */
export function confinedFile(
  stateDir: string,
  file: string,
  final: "file" | "directory",
): { ok: true; path: string; identity: FileIdentity } | { ok: false; reason: Exclude<ConfineResult, "ok"> } {
  return locate(stateDir, file, final);
}

function readWindow(fd: number, length: number, position: number): Buffer {
  const buf = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    const n = cryptoFileRead.readSync(fd, buf, offset, length - offset, position + offset);
    if (n === 0) break;
    offset += n;
  }
  return buf.subarray(0, offset);
}

/** Open the checked path and refuse when the handle is not that bigint identity. */
function openChecked(path: string, identity: FileIdentity): { fd: number } | { reason: "unreadable" | "link" } {
  let fd: number;
  try {
    fd = cryptoFileRead.openSync(path, READ_FLAGS);
  } catch {
    return { reason: "unreadable" };
  }
  try {
    const opened = cryptoFileRead.fstatSync(fd, { bigint: true });
    const got = fileIdentity(opened);
    if (!got || !sameIdentity(got, identity) || !opened.isFile()) {
      cryptoFileRead.closeSync(fd);
      return { reason: "link" };
    }
    return { fd };
  } catch {
    cryptoFileRead.closeSync(fd);
    return { reason: "unreadable" };
  }
}

function readOpened(path: string, identity: FileIdentity, limit: number, position: number, tail: boolean): CappedRead {
  const opened = openChecked(path, identity);
  if ("reason" in opened) return { ok: false, reason: opened.reason };
  try {
    const stat = cryptoFileRead.fstatSync(opened.fd, { bigint: true });
    const size = byteLength(stat);
    if (!stat.isFile() || size === undefined) return { ok: false, reason: "unreadable" };
    if (tail) {
      if (size === 0) return { ok: true, text: "", startedMidFile: false };
      const offset = size > limit ? size - limit : 0;
      const got = readWindow(opened.fd, size - offset, offset);
      return { ok: true, text: got.toString("utf8"), startedMidFile: offset > 0 };
    }
    const got = readWindow(opened.fd, limit + 1, position);
    if (got.length > limit) return { ok: false, reason: "limit" };
    return { ok: true, text: got.toString("utf8"), startedMidFile: false };
  } catch {
    return { ok: false, reason: "unreadable" };
  } finally {
    cryptoFileRead.closeSync(opened.fd);
  }
}

function refused(reason: Exclude<ConfineResult, "ok">): CappedRead {
  return { ok: false, reason };
}

type OperatorFile = { path: string; identity: FileIdentity } | { reason: "missing" | "not-file" | "unreadable" | "link" | "outside" };

/**
 * The final component may be a symlink to a regular file. That file is the
 * one opened. Ancestors are not confined to a state directory, and a reparse
 * point on this path is not the state-directory rule.
 */
function operatorFile(file: string): OperatorFile {
  let listed: Stats | BigIntStats;
  try {
    listed = cryptoFileRead.lstatSync(file, { bigint: true });
  } catch (err) {
    return { reason: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" };
  }
  if (listed.isSymbolicLink()) {
    let target: string;
    try {
      target = cryptoFileRead.realpathSync(file);
    } catch {
      return { reason: "unreadable" };
    }
    const kind = classify(target, "file", false);
    if (kind.result !== "ok" || !kind.identity) return { reason: kind.result === "ok" || kind.result === "reparse-point" ? "unreadable" : kind.result };
    return { path: target, identity: kind.identity };
  }
  const kind = classify(file, "file", false);
  if (kind.result !== "ok" || !kind.identity) return { reason: kind.result === "ok" || kind.result === "reparse-point" ? "unreadable" : kind.result };
  return { path: file, identity: kind.identity };
}

/** The final component is a regular file, or a symlink to one. The read is bounded. */
export function readCappedFile(file: string, limit: number): CappedRead {
  const found = operatorFile(file);
  if ("reason" in found) return { ok: false, reason: found.reason };
  return readOpened(found.path, found.identity, limit, 0, false);
}

/** Confined read of at most `limit` bytes. A larger file is `limit`, and the rest is not read. */
export function readStateFile(stateDir: string, file: string, limit: number): CappedRead {
  const found = locate(stateDir, file, "file");
  if (!found.ok) return refused(found.reason);
  return readOpened(found.path, found.identity, limit, 0, false);
}

/**
 * The last `tailBytes` of a confined file. The window is taken from the
 * descriptor that was opened, and only that window is read.
 */
export function readStateTail(stateDir: string, file: string, tailBytes: number): CappedRead {
  const found = locate(stateDir, file, "file");
  if (!found.ok) return refused(found.reason);
  return readOpened(found.path, found.identity, tailBytes, 0, true);
}

type EnvRead = { ok: true; text: string } | { ok: false; reason: "missing" | "not-file" | "limit" | "unreadable" | "link" | "outside" };

/**
 * Byte length of a `VERAX_JWKS_PIN` value. A partial line drops one opening
 * quote so the limit matches the value `loadEnvText` will store. A finished
 * line strips quotes only when both ends match, the same rule as that parser.
 */
function jwksPinBytes(line: string, partial: boolean): number | null {
  let trimmed = line.trim();
  if (trimmed.startsWith("export ")) trimmed = trimmed.slice("export ".length).trim();
  const eq = trimmed.indexOf("=");
  if (eq <= 0) return null;
  if (trimmed.slice(0, eq).trim() !== "VERAX_JWKS_PIN") return null;
  let value = trimmed.slice(eq + 1).trim();
  if (
    (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
    (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
  ) {
    value = value.slice(1, -1);
  } else if (partial && (value.startsWith('"') || value.startsWith("'"))) {
    value = value.slice(1);
  }
  return Buffer.byteLength(value);
}

/**
 * Read an operator-named env file as a regular file. The whole read stops at
 * `pinLimit` bytes; the rest of the file is not read. A `VERAX_JWKS_PIN` value
 * over that limit stops at the value as well.
 */
export function readEnvFile(file: string, pinLimit: number): EnvRead {
  const found = operatorFile(file);
  if ("reason" in found) return { ok: false, reason: found.reason };
  const opened = openChecked(found.path, found.identity);
  if ("reason" in opened) return { ok: false, reason: opened.reason };
  const parts: Buffer[] = [];
  const decoder = new StringDecoder("utf8");
  let pending = "";
  let position = 0;
  let total = 0;
  try {
    for (;;) {
      if (total > pinLimit) return { ok: false, reason: "limit" };
      let ask = Math.min(ENV_CHUNK, pinLimit + 1 - total);
      const pendingPin = jwksPinBytes(pending, true);
      if (pendingPin !== null) {
        const room = pinLimit + 1 - pendingPin;
        if (room <= 0) return { ok: false, reason: "limit" };
        ask = Math.min(ask, room);
      }
      if (ask <= 0) return { ok: false, reason: "limit" };
      const chunk = Buffer.alloc(ask);
      const n = cryptoFileRead.readSync(opened.fd, chunk, 0, ask, position);
      if (n === 0) break;
      position += n;
      total += n;
      const got = chunk.subarray(0, n);
      parts.push(got);
      if (total > pinLimit) return { ok: false, reason: "limit" };
      pending += decoder.write(got);
      let newline = pending.indexOf("\n");
      while (newline >= 0) {
        const line = pending.slice(0, newline);
        const pin = jwksPinBytes(line, false);
        if (pin !== null && pin > pinLimit) return { ok: false, reason: "limit" };
        pending = pending.slice(newline + 1);
        newline = pending.indexOf("\n");
      }
      const tail = jwksPinBytes(pending, true);
      if (tail !== null && tail > pinLimit) return { ok: false, reason: "limit" };
    }
    pending += decoder.end();
    const last = jwksPinBytes(pending, false);
    if (last !== null && last > pinLimit) return { ok: false, reason: "limit" };
    return { ok: true, text: Buffer.concat(parts).toString("utf8") };
  } catch {
    return { ok: false, reason: "unreadable" };
  } finally {
    cryptoFileRead.closeSync(opened.fd);
  }
}
