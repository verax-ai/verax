import { closeSync, fstatSync, fsyncSync, ftruncateSync, openSync, readSync, writeFileSync } from "node:fs";

import { whenLetGo } from "./file-in-use.ts";

export type AppendLine = {
  /** The line is on the disk before this returns. */
  sync?: boolean;
  /** How often a file in use is tried, when it is not worth the usual wait. */
  tries?: number;
  /** Of a file that is not there yet. */
  mode?: number;
  /** For a file that not everything may stand in for. Opens it to read and to append. */
  open?: (path: string) => number;
};

/**
 * Adds one line to a file of lines, whole and on a line of its own. A crash or a full disk leaves half a line at the
 * end of such a file: what is written right behind that is lost with it. A line that the disk does not take whole
 * is taken back.
 */
export function appendLine(path: string, line: string, { sync, tries, mode = 0o600, open = (at) => openSync(at, "a+", mode) }: AppendLine = {}): void {
  const fd = whenLetGo(`append ${path}`, () => open(path), tries);
  try {
    const { size } = fstatSync(fd);
    const bytes = Buffer.from(`${size > 0 && byteAt(fd, size - 1) !== 0x0a ? "\n" : ""}${line}\n`);
    try {
      // Goes on until the last byte is written. `writeSync` may stop before that, and only says so.
      writeFileSync(fd, bytes);
    } catch (err) {
      takeBack(path, fd, size, bytes);
      throw err;
    }
    if (sync) fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function byteAt(fd: number, at: number): number | undefined {
  const one = Buffer.alloc(1);
  return readSync(fd, one, 0, 1, at) === 1 ? one[0] : undefined;
}

/** Cuts what the disk took of `bytes`, unless something else stands behind it by now. The next line begins on one of its own. */
function takeBack(path: string, fd: number, from: number, bytes: Buffer): void {
  let own = fd;
  try {
    const there = Buffer.alloc(fstatSync(fd).size - from);
    if (there.length >= bytes.length || readSync(fd, there, 0, there.length, from) !== there.length) return;
    if (!there.equals(bytes.subarray(0, there.length))) return;
    // Windows cuts no file through a handle that was opened to append.
    if (process.platform === "win32") own = openSync(path, "r+");
    ftruncateSync(own, from);
  } catch {
    // The fault that stopped the line says more.
  } finally {
    if (own !== fd) closeSync(own);
  }
}
