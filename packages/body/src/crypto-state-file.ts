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
 * a symbolic link. Other reparse points are retried as ordinary files, and
 * equal device and inode values do not name the tag. The directory listing
 * marks every reparse point. A tag is read only for those entries. A cloud
 * placeholder (`IO_REPARSE_TAG_CLOUD` through `IO_REPARSE_TAG_CLOUD_F`) may be
 * read. Any other tag, or a tag that cannot be read, is refused. Device 0 and
 * inode 0 are not an identity.
 *
 * A file the operator names (`--env-file`, `VERAX_JWKS_FILE`, `VERAX_DOWNSTREAM`,
 * `VERAX_KEYS_DIR`) is read where it points. A final symlink to a regular file
 * is followed. Only a regular file is opened, and only through a bounded read.
 * The bound is the whole `--env-file`, not one parsed value. Ancestors of that
 * path are not confined.
 *
 * Check, then open. After a confined file is opened, the handle's device and
 * inode are compared with the lstat taken during the check. A mismatch, or a
 * zero device or inode, is refused. Replacing an intermediate directory between
 * the walk and that lstat is still a race, and it needs write access to the
 * state directory.
 *
 * The byte cap is the number of bytes read, not an earlier size. `cryptoFileRead`
 * is the seam tests wrap to count those bytes and the paths that were opened.
 */
import { execFileSync } from "node:child_process";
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
  type Dirent,
  type Stats,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { StringDecoder } from "node:string_decoder";

export type ConfineResult = "ok" | "missing" | "link" | "outside" | "not-file" | "unreadable";

export type CappedRead =
  | { ok: true; text: string; startedMidFile: boolean }
  | { ok: false; reason: "missing" | "not-file" | "limit" | "unreadable" | "link" | "outside" };

/** A Windows reparse tag, or the two results of a query that did not return one. */
export type ReparseTag = number | "absent" | "unreadable";

const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
const ENV_CHUNK = 64 * 1024;
/**
 * winnt.h `IO_REPARSE_TAG_CLOUD` (0x9000001A) through `IO_REPARSE_TAG_CLOUD_F`
 * (0x9000F01A). The Cloud Files filter uses this family.
 * https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-point-tags
 */
const CLOUD_TAG = 0x9000001a;
const CLOUD_TAG_MASK = 0xffff0fff;

export const cryptoFileRead = {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
  statSync,
  reparseTag(path: string): ReparseTag {
    return queryReparseTag(path);
  },
};

type StatePin = {
  requested: string;
  root?: string;
  failed?: "missing" | "unreadable";
  dirs: Map<string, Dirent[]>;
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
  const pin: StatePin = { requested: stateDir, dirs: new Map() };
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

function comparable(stat: Stats): boolean {
  return stat.dev !== 0 && stat.ino !== 0;
}

function sameFile(left: Stats, right: Stats): boolean {
  return comparable(left) && comparable(right) && left.dev === right.dev && left.ino === right.ino;
}

function isCloudPlaceholderTag(tag: number): boolean {
  // Bitwise operators use a signed 32-bit value. `>>> 0` restores the tag.
  return ((tag & CLOUD_TAG_MASK) >>> 0) === CLOUD_TAG;
}

function tagFromFsutil(output: string): ReparseTag {
  const match = /Reparse Tag Value\s*:\s*0x([0-9a-fA-F]+)/.exec(output);
  if (!match?.[1]) return "unreadable";
  const tag = Number.parseInt(match[1], 16);
  if (!Number.isInteger(tag) || tag < 0 || tag > 0xffffffff) return "unreadable";
  return tag;
}

/**
 * `fsutil reparsepoint query`. Error 4390 is ERROR_NOT_A_REPARSE_POINT.
 * The text after the code is localized; the code is not.
 */
function queryReparseTag(file: string): ReparseTag {
  if (process.platform !== "win32") return "absent";
  const root = process.env.SystemRoot;
  if (!root || file.startsWith("-")) return "unreadable";
  const exe = join(root, "System32", "fsutil.exe");
  try {
    const output = execFileSync(exe, ["reparsepoint", "query", file], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5_000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return tagFromFsutil(output);
  } catch (err) {
    const stdout = err && typeof err === "object" && "stdout" in err ? String((err as { stdout?: unknown }).stdout ?? "") : "";
    const stderr = err && typeof err === "object" && "stderr" in err ? String((err as { stderr?: unknown }).stderr ?? "") : "";
    if (/\b4390\b/.test(`${stdout}\n${stderr}`)) return "absent";
    return "unreadable";
  }
}

function directoryEntries(parent: string): Dirent[] | undefined {
  const cached = activePin?.dirs.get(parent);
  if (cached) return cached;
  try {
    const entries = cryptoFileRead.readdirSync(parent, { withFileTypes: true });
    activePin?.dirs.set(parent, entries);
    return entries;
  } catch {
    return undefined;
  }
}

/**
 * A listing entry that is not a link is not a reparse point, so no tag is
 * queried. A link entry that lstat did not call a symbolic link, or a name
 * the listing did not show, is allowed only when the tag is absent or is a
 * cloud placeholder this query could read.
 */
function windowsReparseAllowed(path: string): boolean {
  if (process.platform !== "win32") return true;
  const entries = directoryEntries(dirname(path));
  const name = basename(path).toLowerCase();
  const entry = entries?.find((item) => item.name.toLowerCase() === name);
  if (entry && !entry.isSymbolicLink()) return true;
  const tag = cryptoFileRead.reparseTag(path);
  if (tag === "absent") return true;
  return typeof tag === "number" && isCloudPlaceholderTag(tag);
}

function classify(path: string, expect: "file" | "directory"): { result: ConfineResult; listed?: Stats } {
  let listed: Stats;
  try {
    listed = cryptoFileRead.lstatSync(path);
  } catch (err) {
    return { result: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" };
  }
  if (listed.isSymbolicLink()) return { result: "link", listed };
  if (!windowsReparseAllowed(path)) return { result: "link", listed };
  if (process.platform === "win32") {
    try {
      if (!sameFile(listed, cryptoFileRead.statSync(path))) return { result: "link", listed };
    } catch {
      return { result: "unreadable" };
    }
  }
  if (expect === "directory") return listed.isDirectory() ? { result: "ok", listed } : { result: "not-file", listed };
  return listed.isFile() ? { result: "ok", listed } : { result: "not-file", listed };
}

function escapes(root: string, file: string): boolean {
  const rel = relative(resolve(root), resolve(file));
  return rel !== "" && (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel) || rel.split(sep).includes(".."));
}

type Located = { ok: true; path: string; listed: Stats } | { ok: false; reason: ConfineResult };

function pinnedRoot(stateDir: string): { ok: true; root: string } | { ok: false; reason: ConfineResult } | undefined {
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
  const rootKind = classify(root, "directory");
  if (rootKind.result !== "ok") return { ok: false, reason: rootKind.result };
  if (escapes(stateDir, file)) return { ok: false, reason: "outside" };
  const rel = relative(resolve(stateDir), resolve(file));
  if (rel === "" || rel === ".") {
    if (final !== "directory" || !rootKind.listed) return { ok: false, reason: "not-file" };
    return { ok: true, path: root, listed: rootKind.listed };
  }
  const parts = rel.split(sep).filter((part) => part !== "" && part !== ".");
  let current = root;
  let listed = rootKind.listed;
  for (let i = 0; i < parts.length; i += 1) {
    current = join(current, parts[i]!);
    const kind = classify(current, i === parts.length - 1 ? final : "directory");
    if (kind.result !== "ok" || !kind.listed) return { ok: false, reason: kind.result };
    listed = kind.listed;
  }
  if (!listed) return { ok: false, reason: "unreadable" };
  return { ok: true, path: current, listed };
}

/** `file` stays inside `stateDir`, and no component below that directory is a link. */
export function confineToState(stateDir: string, file: string, final: "file" | "directory"): ConfineResult {
  const found = locate(stateDir, file, final);
  return found.ok ? "ok" : found.reason;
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

/** Open the checked path and refuse when the handle is not the lstat'd file. */
function openChecked(path: string, listed: Stats): { fd: number } | { reason: "unreadable" | "link" } {
  let fd: number;
  try {
    fd = cryptoFileRead.openSync(path, READ_FLAGS);
  } catch {
    return { reason: "unreadable" };
  }
  try {
    const opened = cryptoFileRead.fstatSync(fd);
    if (!sameFile(opened, listed)) {
      cryptoFileRead.closeSync(fd);
      return { reason: "link" };
    }
    return { fd };
  } catch {
    cryptoFileRead.closeSync(fd);
    return { reason: "unreadable" };
  }
}

function readOpened(path: string, listed: Stats, limit: number, position: number, tail: boolean): CappedRead {
  const opened = openChecked(path, listed);
  if ("reason" in opened) return { ok: false, reason: opened.reason };
  try {
    const stat = cryptoFileRead.fstatSync(opened.fd);
    if (!stat.isFile()) return { ok: false, reason: "not-file" };
    if (tail) {
      if (stat.size === 0) return { ok: true, text: "", startedMidFile: false };
      const offset = stat.size > limit ? stat.size - limit : 0;
      const got = readWindow(opened.fd, stat.size - offset, offset);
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

function refused(reason: ConfineResult): CappedRead {
  if (reason === "ok") return { ok: false, reason: "unreadable" };
  return { ok: false, reason };
}

/**
 * The final component may be a symlink to a regular file. That file is the
 * one opened. Ancestors are not confined to a state directory.
 */
function operatorFile(file: string): { path: string; listed: Stats } | { reason: ConfineResult } {
  let listed: Stats;
  try {
    listed = cryptoFileRead.lstatSync(file);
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
    const kind = classify(target, "file");
    if (kind.result !== "ok" || !kind.listed) return { reason: kind.result === "ok" ? "unreadable" : kind.result };
    return { path: target, listed: kind.listed };
  }
  const kind = classify(file, "file");
  if (kind.result !== "ok" || !kind.listed) return { reason: kind.result };
  return { path: file, listed: kind.listed };
}

/** The final component is a regular file, or a symlink to one. The read is bounded. */
export function readCappedFile(file: string, limit: number): CappedRead {
  const found = operatorFile(file);
  if ("reason" in found) return refused(found.reason);
  return readOpened(found.path, found.listed, limit, 0, false);
}

/** Confined read of at most `limit` bytes. A larger file is `limit`, and the rest is not read. */
export function readStateFile(stateDir: string, file: string, limit: number): CappedRead {
  const found = locate(stateDir, file, "file");
  if (!found.ok) return refused(found.reason);
  return readOpened(found.path, found.listed, limit, 0, false);
}

/**
 * The last `tailBytes` of a confined file. The window is taken from the
 * descriptor that was opened, and only that window is read.
 */
export function readStateTail(stateDir: string, file: string, tailBytes: number): CappedRead {
  const found = locate(stateDir, file, "file");
  if (!found.ok) return refused(found.reason);
  return readOpened(found.path, found.listed, tailBytes, 0, true);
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
  if ("reason" in found) return { ok: false, reason: found.reason === "ok" ? "unreadable" : found.reason };
  const opened = openChecked(found.path, found.listed);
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
