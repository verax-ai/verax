/**
 * Reads for `verax crypto`.
 *
 * Two kinds of files. A file the command discovers inside the state directory
 * (a key, a piece, the manifest, a sample) is confined. The state directory is
 * resolved once with realpath; every component below that directory must be a
 * plain directory or a regular file. A symbolic link, a junction, or another
 * reparse point on that walk is refused. A junction above the selected state
 * directory, or a link that is the state directory itself, is the operator's
 * choice of location: realpath follows it, and it is not an escape.
 *
 * A file the operator names (`--env-file`, `VERAX_JWKS_FILE`, `VERAX_DOWNSTREAM`,
 * `VERAX_KEYS_DIR`) is read where it points. Only a regular file is opened, and
 * only through a bounded read. Ancestors of that path are not confined.
 *
 * Check, then open. After a confined file is opened, the handle's device and
 * inode are compared with the lstat taken during the check. A mismatch is
 * refused. Replacing an intermediate directory between the walk and that lstat
 * is still a race, and it needs write access to the state directory.
 *
 * A cloud placeholder, such as a OneDrive file, is not a link. When lstat and
 * stat name the same file, the read is allowed.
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
  readSync,
  realpathSync,
  statSync,
  type Stats,
} from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { StringDecoder } from "node:string_decoder";

export type ConfineResult = "ok" | "missing" | "link" | "outside" | "not-file" | "unreadable";

export type CappedRead =
  | { ok: true; text: string; startedMidFile: boolean }
  | { ok: false; reason: "missing" | "not-file" | "limit" | "unreadable" | "link" | "outside" };

const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
const ENV_CHUNK = 64 * 1024;

export const cryptoFileRead = {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
  statSync,
};

function sameFile(left: Stats, right: Stats): boolean {
  if (left.ino === 0 || right.ino === 0) return true;
  return left.dev === right.dev && left.ino === right.ino;
}

function classify(path: string, expect: "file" | "directory"): { result: ConfineResult; listed?: Stats } {
  let listed: Stats;
  try {
    listed = cryptoFileRead.lstatSync(path);
  } catch (err) {
    return { result: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" };
  }
  if (listed.isSymbolicLink()) return { result: "link", listed };
  if (process.platform === "win32") {
    try {
      // A cloud placeholder shares this identity and is read. A reparse whose
      // stat and lstat identities differ is refused. Inode 0 does not prove either.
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

/** Resolve `stateDir` once, then walk only the components below that directory. */
function locate(stateDir: string, file: string, final: "file" | "directory"): Located {
  let root: string;
  try {
    root = cryptoFileRead.realpathSync(stateDir);
  } catch (err) {
    return { ok: false, reason: (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable" };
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
    if (opened.dev !== listed.dev || opened.ino !== listed.ino) {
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

/** The final component is a regular file. Ancestors are not confined to a state directory. */
export function readCappedFile(file: string, limit: number): CappedRead {
  const kind = classify(file, "file");
  if (kind.result !== "ok" || !kind.listed) return refused(kind.result);
  return readOpened(file, kind.listed, limit, 0, false);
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
 * Read an operator-named env file as a regular file. A `VERAX_JWKS_PIN` value
 * longer than `pinLimit` stops the read; the rest of the file is not read.
 */
export function readEnvFile(file: string, pinLimit: number): EnvRead {
  const kind = classify(file, "file");
  if (kind.result !== "ok" || !kind.listed) return { ok: false, reason: kind.result === "ok" ? "unreadable" : kind.result };
  const opened = openChecked(file, kind.listed);
  if ("reason" in opened) return { ok: false, reason: opened.reason };
  const parts: Buffer[] = [];
  const decoder = new StringDecoder("utf8");
  let pending = "";
  let position = 0;
  try {
    for (;;) {
      let ask = ENV_CHUNK;
      const pendingPin = jwksPinBytes(pending, true);
      if (pendingPin !== null) {
        const room = pinLimit + 1 - pendingPin;
        if (room <= 0) return { ok: false, reason: "limit" };
        ask = Math.min(ask, room);
      }
      const chunk = Buffer.alloc(ask);
      const n = cryptoFileRead.readSync(opened.fd, chunk, 0, ask, position);
      if (n === 0) break;
      position += n;
      const got = chunk.subarray(0, n);
      parts.push(got);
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
