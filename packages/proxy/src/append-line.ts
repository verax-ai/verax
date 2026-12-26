import { closeSync, fstatSync, fsyncSync, lstatSync, openSync, readSync, writeSync } from "node:fs";
import { dirname } from "node:path";

import { whenLetGo } from "./file-in-use.ts";

export type AppendLine = {
  /** The line is on the disk before this returns, and so is the name of its file. */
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
  { sync, exact, named, tries, mode = 0o600, most = Infinity, open = (at) => openSync(at, "a+", mode) }: AppendLine = {},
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

/** The names beside `path`, and its own, reach the disk. A power cut could lose a new file and keep what follows it. */
export function syncName(path: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(dirname(path), "r");
    fsyncSync(fd);
  } catch (err) {
    // Windows and some file systems cannot sync a directory. A disk that failed is another matter.
    if (!["EPERM", "EISDIR", "EINVAL", "ENOTSUP", "ENOSYS"].includes((err as NodeJS.ErrnoException).code ?? "")) throw err;
  } finally {
    letGo(fd);
  }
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
