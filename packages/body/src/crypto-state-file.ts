/**
 * Reads for `verax crypto`. A state file is opened only after every component
 * from the selected directory down to that file is a real directory or, for
 * the last component, the kind the caller asked for. A symbolic link, a
 * junction, or another reparse point is refused before it is followed.
 * The byte cap is the number of bytes read, not an earlier size.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, statSync, type Stats } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

export type ConfineResult = "ok" | "missing" | "link" | "outside" | "not-file" | "unreadable";

export type CappedRead =
  | { ok: true; text: string; startedMidFile: boolean }
  | { ok: false; reason: "missing" | "not-file" | "limit" | "unreadable" | "link" | "outside" };

const READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);

function sameFile(left: Stats, right: Stats): boolean {
  if (left.ino === 0 || right.ino === 0) return true;
  return left.dev === right.dev && left.ino === right.ino;
}

function classify(path: string, expect: "file" | "directory"): ConfineResult {
  let listed: Stats;
  try {
    listed = lstatSync(path);
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? "missing" : "unreadable";
  }
  if (listed.isSymbolicLink()) return "link";
  if (process.platform === "win32") {
    try {
      if (!sameFile(listed, statSync(path))) return "link";
    } catch {
      return "unreadable";
    }
  }
  if (expect === "directory") return listed.isDirectory() ? "ok" : "not-file";
  return listed.isFile() ? "ok" : "not-file";
}

/** `file` stays inside `stateDir`, and no component of that relative path is a link. */
export function confineToState(stateDir: string, file: string, final: "file" | "directory"): ConfineResult {
  const root = resolve(stateDir);
  const target = resolve(file);
  const rel = relative(root, target);
  if (rel !== "" && (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel) || rel.split(sep).includes(".."))) return "outside";
  const rootKind = classify(root, "directory");
  if (rootKind !== "ok") return rootKind;
  if (rel === "") return final === "directory" ? "ok" : "not-file";
  const parts = rel.split(sep).filter((part) => part !== "" && part !== ".");
  let current = root;
  for (let i = 0; i < parts.length; i += 1) {
    current = join(current, parts[i]!);
    const kind = classify(current, i === parts.length - 1 ? final : "directory");
    if (kind !== "ok") return kind;
  }
  return "ok";
}

function readWindow(fd: number, length: number, position: number): Buffer {
  const buf = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    const n = readSync(fd, buf, offset, length - offset, position + offset);
    if (n === 0) break;
    offset += n;
  }
  return buf.subarray(0, offset);
}

function readFrom(file: string, limit: number, offset: number): { text: string } | { reason: "limit" | "unreadable" } {
  let fd: number;
  try {
    fd = openSync(file, READ_FLAGS);
  } catch {
    return { reason: "unreadable" };
  }
  try {
    const got = readWindow(fd, limit + 1, offset);
    if (got.length > limit) return { reason: "limit" };
    return { text: got.toString("utf8") };
  } catch {
    return { reason: "unreadable" };
  } finally {
    closeSync(fd);
  }
}

function refused(reason: ConfineResult): CappedRead {
  if (reason === "ok") return { ok: false, reason: "unreadable" };
  return { ok: false, reason };
}

/** The final component is not a link. Ancestors are not required to sit inside a state directory. */
export function readCappedFile(file: string, limit: number): CappedRead {
  const kind = classify(file, "file");
  if (kind !== "ok") return refused(kind);
  const read = readFrom(file, limit, 0);
  if ("reason" in read) return { ok: false, reason: read.reason };
  return { ok: true, text: read.text, startedMidFile: false };
}

/** Confined read of at most `limit` bytes. A larger file is `limit`, and the rest is not read. */
export function readStateFile(stateDir: string, file: string, limit: number): CappedRead {
  const confined = confineToState(stateDir, file, "file");
  if (confined !== "ok") return refused(confined);
  const read = readFrom(file, limit, 0);
  if ("reason" in read) return { ok: false, reason: read.reason };
  return { ok: true, text: read.text, startedMidFile: false };
}

/**
 * The last `tailBytes` of a confined file. The window is taken from the
 * descriptor that was opened, and only that window is read.
 */
export function readStateTail(stateDir: string, file: string, tailBytes: number): CappedRead {
  const confined = confineToState(stateDir, file, "file");
  if (confined !== "ok") return refused(confined);
  let fd: number;
  try {
    fd = openSync(file, READ_FLAGS);
  } catch {
    return { ok: false, reason: "unreadable" };
  }
  try {
    const listed = fstatSync(fd);
    if (!listed.isFile()) return { ok: false, reason: "not-file" };
    if (listed.size === 0) return { ok: true, text: "", startedMidFile: false };
    const offset = listed.size > tailBytes ? listed.size - tailBytes : 0;
    const length = listed.size - offset;
    const got = readWindow(fd, length, offset);
    return { ok: true, text: got.toString("utf8"), startedMidFile: offset > 0 };
  } catch {
    return { ok: false, reason: "unreadable" };
  } finally {
    closeSync(fd);
  }
}
