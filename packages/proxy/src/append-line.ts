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
 * end of such a file: what is written right behind that is lost with it. What the disk took of a line that this does
 * not answer for is taken back.
 */
export function appendLine(
  path: string,
  line: string,
  { sync, tries, mode = 0o600, most = Infinity, open = (at) => openSync(at, "a+", mode) }: AppendLine = {},
): boolean {
  const fd = whenLetGo(`append ${path}`, () => open(path), tries);
  let sent = Buffer.alloc(0);
  let begin: number | undefined;
  // Where the line went. The handle moves when it is asked, so it is asked once.
  const begins = (): number => (begin ??= standsAt(fd) - sent.length);
  // What became of the line is known before the handle is closed.
  let known = false;
  try {
    const { size } = fstatSync(fd);
    const bytes = Buffer.from(`${size > 0 && byteAt(fd, size - 1) !== 0x0a ? "\n" : ""}${line}\n`);
    if (size + bytes.length > most) return false;
    const took = whenLetGo(`write ${path}`, () => writeSync(fd, bytes), tries);
    sent = bytes.subarray(0, took);
    // The rest is not sent after it: between the two another process can write a line of its own.
    if (took < bytes.length) throw Object.assign(new Error(`ENOSPC: the disk took ${took} of ${bytes.length} bytes, write`), { code: "ENOSPC" });
    // Another process wrote here too. On Linux and macOS Node sends the rest of a short write itself, and does not say
    // so: the other line can stand in the middle of this one. Or the disk took a part of the other, and this one is behind it.
    if (fstatSync(fd).size !== size + took && !(standsIn(fd, sent, begins()) && standsAlone(fd, sent, begins()))) {
      throw Object.assign(new Error("ENOSPC: the disk took a line in parts, this one or that of another process before it, write"), { code: "ENOSPC" });
    }
    if (sync) {
      fsyncSync(fd);
      if (size === 0) syncName(path);
      known = true;
    }
    return true;
  } catch (err) {
    known = true;
    if (sent.length > 0) takeBack(path, fd, sent, begins);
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

/** Whether `bytes` stand at `from`, in one piece. */
function standsIn(fd: number, bytes: Buffer, from: number): boolean {
  const there = Buffer.alloc(bytes.length);
  let n = 1;
  for (let read = 0; n > 0 && read < there.length; read += n) n = readSync(fd, there, read, there.length - read, from + read);
  return there.equals(bytes);
}

/** Whether nothing stands between `from` and the line end before it. */
function standsAlone(fd: number, bytes: Buffer, from: number): boolean {
  return bytes[0] === 0x0a || from === 0 || byteAt(fd, from - 1) === 0x0a;
}

/**
 * Makes empty lines of `sent`, the bytes that were just written through `fd`: every reader passes over them. They are not
 * cut off. Other processes add lines to some of these files, and a cut could take one that they wrote meanwhile.
 */
function takeBack(path: string, fd: number, sent: Buffer, begins: () => number): void {
  let own: number | undefined;
  try {
    const from = begins();
    // In parts, and a line of another process stands between them.
    if (!standsIn(fd, sent, from)) return;
    // A handle that was opened to append writes nowhere else. By now the name may be that of another file.
    own = openSync(path, "r+");
    const file = fstatSync(fd, { bigint: true });
    const named = fstatSync(own, { bigint: true });
    if (named.dev !== file.dev || named.ino !== file.ino) return;
    const end = from + sent.length;
    for (let left = sent.length; left > 0; ) left -= writeSync(own, Buffer.alloc(left, "\n"), 0, left, end - left);
  } catch {
    // The fault that stopped the line says more.
  } finally {
    if (own !== undefined) closeSync(own);
  }
}

/**
 * The byte that `fd` stands at: right behind what was last written through it, wherever in the file that went. Node
 * does not say it, so what others wrote behind it is read and counted from the end.
 */
function standsAt(fd: number): number {
  const rest = Buffer.alloc(65_536);
  let behind = 0;
  for (let size = fstatSync(fd).size; ; ) {
    for (let n = 1; n > 0; behind += n) n = readSync(fd, rest, 0, rest.length, null);
    const now = fstatSync(fd).size;
    if (now === size) return size - behind;
    size = now;
  }
}
