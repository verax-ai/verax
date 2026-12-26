import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { rename } from "node:fs/promises";
import { dirname } from "node:path";

import { laterWhenLetGo, terminalText, whenLetGo } from "@verax-ai/proxy";

/**
 * Replace a file's contents in one step, so a reader sees the old bytes or the
 * new ones and never a half-written file.
 *
 * Writing in place is not that: measured on 11 Sep 2026, a reader polling this
 * path every 20 ms while the file was rewritten 60 times got 12 unparseable
 * reads. The listen file is read by another process - that is its whole job -
 * and a torn read becomes `null`, which the caller cannot tell from "nothing
 * is running".
 *
 * The rename needs the retry. On Windows it fails with EPERM while a reader
 * holds the destination open, and in the same measurement 26 of 60 plain
 * renames failed that way. Retrying briefly lost none of them and still let no
 * torn read through.
 *
 * The temporary name carries this process and a random suffix. A fixed `.tmp`
 * next to the destination is what two writers, or a crashed writer, collide
 * on. `prepare` gets that name before the rename: what the destination must
 * not lack for a moment, such as its access list, is given to the file there.
 *
 * The temporary file is opened with `wx`, so a planted name is not followed
 * or truncated. The mode is set on that file before the rename.
 */
const napper = new Int32Array(new SharedArrayBuffer(4));

/**
 * Sleep without spinning. The first version of the retry below burned the
 * processor between attempts, which is the worst thing to do while waiting for
 * another process to let go of a file: under the unit suite's own load the
 * spin starved the reader it was waiting on, the retries ran out in 200 ms,
 * and the write threw EPERM. Atomics.wait yields the core instead.
 */
function napSync(ms: number): void {
  Atomics.wait(napper, 0, 0, ms);
}

/** Half a second for whoever still reads what is being removed. False when it did not work until then. */
export function onceLetGo(remove: () => void): boolean {
  for (let attempt = 0; ; attempt += 1) {
    try {
      remove();
      return true;
    } catch {
      if (attempt >= 25) return false;
      napSync(20);
    }
  }
}

/** What stood at a path before it was written over: a file, or a link. Null where there was nothing. */
export type Before = { bytes: Buffer; mode: number } | { link: Buffer } | null;

/**
 * Throws when the disk cannot say what is there, or when it is no file: nothing is written over that could not be put
 * back. A link is remembered as the link it is. Whoever can change the directory chose what it points to, and could
 * not always read that. `through`: a file that is written through its link is read through it as well.
 */
export function asBefore(path: string, through = false): Before {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (st === undefined) return null;
  // Its target is bytes, and need not be text.
  if (!through && st.isSymbolicLink()) return { link: readlinkSync(path, "buffer") };
  // What takes its place after that look is neither followed nor waited for.
  const flags = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (through ? 0 : (constants.O_NOFOLLOW ?? 0));
  return whenLetGo(`read ${path}`, () => {
    const fd = openSync(path, flags);
    try {
      const there = fstatSync(fd);
      if (!there.isFile()) throw new Error(`refusing: ${terminalText(path)} is not a file`);
      return { bytes: readFileSync(fd), mode: there.mode & 0o777 };
    } finally {
      closeSync(fd);
    }
  });
}

/** Puts back what `asBefore` saw, in one step. */
export function putBackAtomic(path: string, was: Before, prepare?: (tmp: string) => void): void {
  if (was === null) rmSync(path, { force: true });
  else if ("bytes" in was) writeFileAtomic(path, was.bytes, prepare, was.mode);
  else inOneStep(path, (tmp) => symlinkSync(was.link, tmp));
}

/** `before` is asked ahead of every try, and what it throws ends them unless it says that the file is held. */
export function renameWhenLetGo(from: string, to: string, before?: () => void): void {
  whenLetGo(`rename ${to}`, () => {
    before?.();
    renameSync(from, to);
  });
}

/** The same for a body that has other calls to go on with while it waits. */
export async function renameLaterWhenLetGo(from: string, to: string, tries?: number): Promise<void> {
  await laterWhenLetGo(() => rename(from, to), tries);
}

export function writeFileAtomic(path: string, text: string | Uint8Array, prepare?: (tmp: string) => void, mode = 0o600, before?: () => void): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const make = (tmp: string): void => {
    writeFileSync(tmp, text, { encoding: "utf8", mode, flag: "wx" });
    chmodSync(tmp, mode);
    prepare?.(tmp);
  };
  inOneStep(path, make, before);
}

/** What `make` writes beside `path` takes its place in one step. */
function inOneStep(path: string, make: (tmp: string) => void, before?: () => void): void {
  const tmp = `${path}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    make(tmp);
    renameWhenLetGo(tmp, path, before);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {
      // rename may already have moved it
    }
    throw err;
  }
}
