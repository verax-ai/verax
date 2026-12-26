import { closeSync, fstatSync, fsyncSync, openSync, readSync, writeSync } from "node:fs";
import { dirname } from "node:path";

import { whenLetGo } from "./file-in-use.ts";

export type AppendLine = {
  /** The line is on the disk before this returns, and the name of a file that is new. */
  sync?: boolean;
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
 * end of such a file: what is written right behind that is lost with it. A line that the disk does not take whole
 * is taken back.
 */
export function appendLine(
  path: string,
  line: string,
  { sync, tries, mode = 0o600, most = Infinity, open = (at) => openSync(at, "a+", mode) }: AppendLine = {},
): boolean {
  const fd = whenLetGo(`append ${path}`, () => open(path), tries);
  try {
    const { size } = fstatSync(fd);
    const bytes = Buffer.from(`${size > 0 && byteAt(fd, size - 1) !== 0x0a ? "\n" : ""}${line}\n`);
    if (size + bytes.length > most) return false;
    writeAll(path, fd, bytes, (took) => takeBack(path, fd, size, bytes.subarray(0, took)));
    if (sync) {
      fsyncSync(fd);
      if (size === 0) syncName(path);
    }
    return true;
  } finally {
    closeSync(fd);
  }
}

/** Adds `bytes` to the end of a file. */
export function appendBytes(path: string, bytes: Buffer): void {
  const fd = whenLetGo(`append ${path}`, () => openSync(path, "a"));
  try {
    writeAll(path, fd, bytes);
  } finally {
    closeSync(fd);
  }
}

/**
 * Goes on until the last byte is written. `writeSync` may stop before that, and only says so. After a wait for another
 * program it goes on where it was, and writes nothing twice. `stopped` hears how much the disk took when it takes no more.
 */
function writeAll(path: string, fd: number, bytes: Buffer, stopped?: (took: number) => void): void {
  let took = 0;
  try {
    while (took < bytes.length) took += whenLetGo(`append ${path}`, () => writeSync(fd, bytes, took, bytes.length - took));
  } catch (err) {
    stopped?.(took);
    throw err;
  }
}

/** The name of a new file beside `path` reaches the disk, or a power cut could lose the file and keep what follows it. */
export function syncName(path: string): void {
  try {
    const fd = openSync(dirname(path), "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    // Windows and some file systems cannot sync a directory. A disk that failed is another matter.
    if (!["EPERM", "EISDIR", "EINVAL", "ENOTSUP", "ENOSYS"].includes((err as NodeJS.ErrnoException).code ?? "")) throw err;
  }
}

function byteAt(fd: number, at: number): number | undefined {
  const one = Buffer.alloc(1);
  return readSync(fd, one, 0, 1, at) === 1 ? one[0] : undefined;
}

/**
 * Makes empty lines of the half that the disk took, if it stands where it was written: every reader passes over them.
 * It is not cut off. Other processes add lines to some of these files, and a cut could take one that they wrote
 * meanwhile.
 */
function takeBack(path: string, fd: number, from: number, half: Buffer): void {
  let own: number | undefined;
  try {
    const there = Buffer.alloc(half.length);
    if (readSync(fd, there, 0, there.length, from) !== there.length || !there.equals(half)) return;
    // A handle that was opened to append writes nowhere else. By now the name may be that of another file.
    own = openSync(path, "r+");
    const file = fstatSync(fd, { bigint: true });
    const named = fstatSync(own, { bigint: true });
    if (named.dev === file.dev && named.ino === file.ino) writeSync(own, Buffer.alloc(half.length, "\n"), 0, half.length, from);
  } catch {
    // The fault that stopped the line says more.
  } finally {
    if (own !== undefined) closeSync(own);
  }
}
