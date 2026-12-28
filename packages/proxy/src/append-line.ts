import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, rmdirSync, statSync, writeFileSync, writeSync } from "node:fs";
import { open } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";

import { whenLetGo } from "./file-in-use.ts";
import { terminalText } from "./policy.ts";

export type AppendLine = {
  /**
   * False for a line that need not be on the disk when this returns: one that the next start makes again, or that
   * nothing goes by. Any other is there, and so is the name of its file.
   */
  sync?: boolean;
  /**
   * For a file in which half a line does harm. Whoever writes it has to ask for this. The line is answered for when the
   * file grew by its bytes and by no others. What the disk took of one that is not is made empty lines, which every
   * reader passes over, when it is known to be these bytes. Without this nothing in the file is changed again: a line
   * that somebody found whole there, or signed, stays.
   */
  exact?: boolean;
  /**
   * For a file that its reader takes by giving it another name. The answer is false when the line does not stand in the
   * file that has this name now: whoever took the other may have read it before the line came.
   */
  named?: boolean;
  /** How often a file in use is tried, when it is not worth the usual wait. */
  tries?: number;
  /** Of a file that is not there yet. With 0o666 the umask says who can read it, as with the ledger. */
  mode?: number;
  /** How many bytes the file may have. A line that would make it longer is not written, and the answer is false. */
  most?: number;
  /** For a file that not everything may stand in for. Opens it to read and to append. */
  open?: (path: string) => number;
};

/**
 * Adds one line to a file of lines, whole and on a line of its own. A crash or a full disk leaves half a line at the
 * end of such a file: what is written right behind that is lost with it. When this throws, the line may stand there.
 * Of two processes that add the very same line at the same moment, one line can stand for both.
 */
export function appendLine(
  path: string,
  line: string,
  { sync = true, exact, named, tries, mode = 0o600, most = Infinity, open = (at) => openSync(at, "a+", mode) }: AppendLine = {},
): boolean {
  const fd = whenLetGo(`append ${path}`, () => open(path), tries);
  let size = 0;
  // How many bytes behind `size` are known to be of this line.
  let own = 0;
  // What became of the line is known before the handle is closed.
  let known = false;
  try {
    ({ size } = fstatSync(fd));
    const bytes = Buffer.from(`${size > 0 && byteAt(fd, size - 1) !== 0x0a ? "\n" : ""}${line}\n`);
    if (size + bytes.length > most) return false;
    const took = whenLetGo(`write ${path}`, () => writeSync(fd, bytes), tries);
    // Such a file only grows. When it did by these bytes, nobody else wrote.
    const alone = fstatSync(fd).size === size + took;
    if (alone) own = took;
    // The rest is not sent after it: between the two another process can write a line of its own.
    if (took < bytes.length) throw Object.assign(new Error(`ENOSPC: the disk took ${took} of ${bytes.length} bytes, write`), { code: "ENOSPC" });
    if (!alone && exact) throw Object.assign(new Error("EBUSY: another process wrote to the file at the same moment, write"), { code: "EBUSY" });
    // On Linux and macOS Node sends the rest of a short write itself, and does not say so: the line of the other process
    // can stand in the middle of this one. Or the disk took a part of the other, and this one is behind it.
    if (!alone && !stands(fd, line, size)) {
      throw Object.assign(new Error("ENOSPC: the disk took a line in parts, this one or that of another process before it, write"), { code: "ENOSPC" });
    }
    if (sync) {
      fsyncSync(fd);
      // Also when the file is not new: whoever made it may have failed here.
      syncName(path);
      known = true;
    }
    return !named || hasName(fd, path);
  } catch (err) {
    known = true;
    if (exact && own > 0) blank(path, fd, size, own);
    throw err;
  } finally {
    try {
      closeSync(fd);
    } catch (err) {
      if (!known) throw err;
    }
  }
}

/**
 * Opens a file of lines to read and to append, for root in a directory of another account. A link is not followed, and
 * a hard link would carry the line to another file: this name has to be the only one that the file has. The file can
 * lose a name after it was opened, so one look tells both: that it still has this name, and that it has no other.
 */
export function openOnlyName(path: string, lost = `${path} lost its name each time it was opened`): number {
  // To append also when the file is new: another process can have added a line before this one is written.
  const fd = openSync(path, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    const named = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (named?.ino !== fstatSync(fd, { bigint: true }).ino) throw Object.assign(new Error(lost), { code: "EBUSY" });
    if (!named.isFile() || named.nlink !== 1n) throw new Error(`refusing: ${path} is not a single-link file`);
    return fd;
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

/** Adds `bytes` to the end of a file that nobody else writes. */
export function appendBytes(path: string, bytes: Buffer): void {
  const fd = whenLetGo(`append ${path}`, () => openSync(path, "a"));
  try {
    // `writeSync` may stop before the last byte, and only says so.
    for (let took = 0; took < bytes.length; ) took += whenLetGo(`write ${path}`, () => writeSync(fd, bytes, took));
  } finally {
    closeSync(fd);
  }
}

/**
 * Writes the whole of a file, and it is on the disk when this returns. Its name need not be: that is for `syncName`.
 * Text goes as bytes, because Node 24 passes over `flush` when it is given text together with the name of its encoding.
 */
export function writeSynced(file: string | number, text: string | Uint8Array, how: { flag?: string; mode?: number } = {}): void {
  writeFileSync(file, typeof text === "string" ? Buffer.from(text) : text, { ...how, flush: true });
}

/** The names beside `path`, and its own, reach the disk. A power cut could lose a new file and keep what follows it. */
export function syncName(path: string): void {
  for (const [at, flag, fine] of syncsOf(path)) {
    let fd: number | undefined;
    try {
      fd = openSync(at, flag);
      fsyncSync(fd);
    } catch (err) {
      if (!fine.includes((err as NodeJS.ErrnoException).code)) throw err;
    } finally {
      letGo(fd);
    }
  }
}

/** The same for a body that has other calls to go on with while it waits. */
export async function laterSyncName(path: string): Promise<void> {
  for (const [at, flag, fine] of syncsOf(path)) {
    try {
      const fh = await open(at, flag);
      try {
        await fh.sync();
      } finally {
        await fh.close().catch(() => undefined);
      }
    } catch (err) {
      if (!fine.includes((err as NodeJS.ErrnoException).code)) throw err;
    }
  }
}

/** What is synced for a name, how it is opened, and which errors are passed over. */
function syncsOf(path: string): [at: string, flag: string, fine: (string | undefined)[]][] {
  // Some file systems cannot sync a directory, and the one that the keys stand in may be closed to whoever writes them.
  // A disk that failed is another matter.
  const fine = ["EACCES", "EBADF", "EINVAL", "EISDIR", "ENOSYS", "ENOTSUP", "EPERM"];
  if (process.platform !== "win32") return [[dirname(path), "r", fine]];
  // Windows does not say what the sync of a directory is good for. There the file is synced again too, under the name
  // that it has now, unless it is gone by now. What another program holds is passed over.
  fine.push("EBUSY");
  return [[path, "r+", [...fine, "ENOENT"]], [dirname(path), "r+", fine]];
}

/**
 * Makes `dir` and what is missing above it. The names of all that it made are on the disk when this returns: a power cut
 * would take a directory away with everything in it. When it cannot make them all, or a name does not get there, those
 * that it made go again. Returns what it made, the outermost first. One that somebody else made meanwhile is not named:
 * that is why each is made by itself, and not by Node, which says of all of them only which was its first.
 */
export function makeDirs(dir: string, mode = 0o700): string[] {
  const missing: string[] = [];
  // By the text, as `join` takes the names of the files in it: behind a link, `..` is another place for the system.
  const whole = resolve(dir);
  for (let at = whole, up = dirname(at); !isDirectory(at); at = up, up = dirname(at)) {
    missing.unshift(at);
    // A drive that is not there has nothing above it.
    if (at === up) break;
  }
  const made: string[] = [];
  try {
    for (const at of missing) {
      try {
        makeDir(at, mode);
        made.push(at);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST" || !isDirectory(at)) throw err;
      }
    }
  } catch (err) {
    takeAway([...made].reverse());
    throw err;
  }
  nameFound(whole);
  return made;
}

const isDirectory = (path: string): boolean => statSync(path, { throwIfNoEntry: false })?.isDirectory() === true;

/** The same for one directory. It must not be there yet, and what is above it must. */
export function makeDir(dir: string, mode = 0o700): void {
  const at = resolve(dir);
  mkdirSync(at, { mode });
  try {
    syncName(at);
  } catch (err) {
    takeAway([at]);
    throw err;
  }
  named.add(at);
  nameFound(dirname(at));
}

/** The innermost first. One that somebody put something in by now stays, with all that it stands in, and stderr names it. */
function takeAway(made: readonly string[]): void {
  for (const at of made) {
    try {
      rmdirSync(at);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        process.stderr.write(`verax: ${terminalText(at)} was made and stays: ${terminalText(String(err))}\n`);
        return;
      }
    }
    named.delete(at);
  }
}

/** The directories whose names this process brought to the disk. */
const named = new Set<string>();
/** Those of which stderr has said that it did not work. */
const unnamed = new Set<string>();

/**
 * The names of `dir` and of what it stands in, once in each process. Whoever made one of them may have ended before its
 * name was on the disk, or not have asked for that. When it does not work, what the caller does goes on: stderr says so
 * once, and it is tried again the next time. What `syncName` passes over is not: until this account may open such a
 * directory, the system has long written the name by itself. Nor is one asked for that takes the place of another while
 * the process runs. To see that, each call would have to look, and neither the number nor the birth time that a system
 * gives tells the two apart everywhere.
 */
function nameFound(dir: string): void {
  for (let at = dir, up = dirname(at); at !== up; at = up, up = dirname(at)) {
    if (named.has(at)) continue;
    try {
      // The place where a file system is mounted has its name on another one.
      if (statSync(at).dev !== statSync(up).dev) return;
      syncName(at);
      named.add(at);
    } catch (err) {
      if (!unnamed.has(at)) process.stderr.write(`verax: the name of ${terminalText(at)} may not be on the disk: ${terminalText(String(err))}\n`);
      unnamed.add(at);
      return;
    }
  }
}

/** The same for each directory from that of `path` up to `top`, which it stands in. */
export function syncNames(path: string, top: string): void {
  for (let at = relative(top, path); at !== "."; at = dirname(at)) syncName(join(top, at));
}

/** Whether the file behind `fd` is the one of this name. What cannot be looked at is not known to be. */
function hasName(fd: number, path: string): boolean {
  try {
    return lstatSync(path, { bigint: true }).ino === fstatSync(fd, { bigint: true }).ino;
  } catch {
    return false;
  }
}

/** Closes a handle whose work is done, or has failed. What became of it is known by then. */
function letGo(fd: number | undefined): void {
  try {
    if (fd !== undefined) closeSync(fd);
  } catch {
    // It says nothing about that.
  }
}

function byteAt(fd: number, at: number): number | undefined {
  const one = Buffer.alloc(1);
  return readSync(fd, one, 0, 1, at) === 1 ? one[0] : undefined;
}

/** Whether `line` stands whole, and on a line of its own, in what was added to the file since it had `size` bytes. */
function stands(fd: number, line: string, size: number): boolean {
  const added = [Buffer.from(size === 0 ? "\n" : "")];
  // From the byte before it on: what follows a line end is a line of its own.
  for (let at = Math.max(0, size - 1), n = 1; n > 0; at += n) {
    const some = Buffer.alloc(65_536);
    n = readSync(fd, some, 0, some.length, at);
    added.push(some.subarray(0, n));
  }
  return Buffer.concat(added).includes(`\n${line}\n`);
}

/**
 * Makes empty lines of the `length` bytes at `from`, which were written through `fd`. They are not cut off: another
 * process may have added a line behind them by now.
 */
function blank(path: string, fd: number, from: number, length: number): void {
  let over: number | undefined;
  try {
    // A handle that was opened to append writes nowhere else. By now the name may be that of another file.
    over = openSync(path, "r+");
    const file = fstatSync(fd, { bigint: true });
    const named = fstatSync(over, { bigint: true });
    if (named.dev !== file.dev || named.ino !== file.ino) return;
    for (let done = 0; done < length; ) done += writeSync(over, Buffer.alloc(length - done, "\n"), 0, length - done, from + done);
  } catch {
    // The fault that stopped the line says more.
  } finally {
    letGo(over);
  }
}
