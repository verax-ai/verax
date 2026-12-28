import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  type Stats,
  symlinkSync,
  unlinkSync,
} from "node:fs";
import { rename } from "node:fs/promises";
import { dirname } from "node:path";

import { laterWhenLetGo, makeDirs, syncName, terminalText, whenLetGo, writeSynced } from "@verax-ai/proxy";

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
 *
 * The bytes are on the disk before the rename, and the name before the caller
 * goes on. A power cut could leave a name with nothing behind it, or bring back
 * what was replaced: a pairing code that is spent, settings that were put back.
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

/** What has that name: a file, a directory, or a link wherever it leads. Throws when the disk cannot say, for that is no "nothing". */
export function lookAt(path: string | Buffer): Stats | undefined {
  try {
    return lstatSync(path, { throwIfNoEntry: false });
  } catch (err) {
    // Of a name below a file Linux and macOS say this, also to a caller that asks for no error.
    if ((err as NodeJS.ErrnoException).code === "ENOTDIR") return undefined;
    throw err;
  }
}

export const stands = (path: string | Buffer): boolean => lookAt(path) !== undefined;

/** What stood at a path before it was written over: a file, or a link. Null where there was nothing. */
export type Before = { bytes: Buffer; mode: number } | { link: Buffer } | null;

/**
 * Throws when the disk cannot say what is there, or when it is no file: nothing is written over that could not be put
 * back. A link is remembered as the link it is. Whoever can change the directory chose what it points to, and could
 * not always read that.
 */
export function asBefore(path: string): Before {
  const st = lookAt(path);
  if (st === undefined) return null;
  // Its target is bytes, and need not be text.
  if (st.isSymbolicLink()) return { link: readlinkSync(path, "buffer") };
  // What takes its place after that look is neither followed nor waited for.
  const flags = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0);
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

/** Puts back what `asBefore` saw, in one step, and it is on the disk then. `before` as in `renameWhenLetGo`. */
export function putBackAtomic(path: string, was: Before, prepare?: (tmp: string) => void, before?: () => void): void {
  if (was === null) {
    whenLetGo(`remove ${path}`, () => {
      before?.();
      rmSync(path, { force: true });
    });
    syncName(path);
  } else if ("bytes" in was) writeFileAtomic(path, was.bytes, prepare, was.mode, before);
  else {
    inOneStep(path, (tmp) => symlinkSync(was.link, tmp), before);
    syncName(path);
  }
}

/** The files that a run changed: what it left there, null where it took one away, and what stood there before. */
export type Changed = Map<string, { was: Before; left: Buffer | null }>;

const isLeft = (there: Before, left: Buffer | null): boolean => (there === null ? left === null : left !== null && "bytes" in there && there.bytes.equals(left));

function note(changed: Changed, path: string, was: Before, left: Buffer | null): void {
  const first = changed.get(path);
  // The way back begins with what was written last.
  changed.delete(path);
  // What the run itself left there is not what stood there before it.
  changed.set(path, { was: first && isLeft(was, first.left) ? first.was : was, left });
}

/**
 * `replaceFile` for a run that takes its files back when a later step fails. What comes back is what stands there at
 * the last look, right before the one step that takes its place. What somebody saves between those two is lost, as it
 * is when the run succeeds: no step compares a file and replaces it at once.
 */
export function replaceNoted(changed: Changed, path: string, text: string, mode: number, prepare?: (tmp: string) => void, before?: () => void): void {
  let was: Before = null;
  replaceFile(path, text, prepare, mode, () => {
    before?.();
    was = asBefore(path);
  });
  // Not before it stands there: what somebody else put there meanwhile is not this run's to take back.
  note(changed, path, was, Buffer.from(text));
}

/** The same for a file that goes. */
export function removeNoted(changed: Changed, path: string): void {
  let was: Before = null;
  whenLetGo(`remove ${path}`, () => {
    was = asBefore(path);
    if (was !== null) unlinkSync(path);
  });
  if (was !== null) note(changed, path, was, null);
}

/**
 * Puts back everything that `changed` names, the last one first. What somebody changed since is theirs and stays: each
 * file is looked at right before the step that takes its place, at every try. `fail` hears what did not come back.
 */
export function putBackChanged(changed: Changed, fail: (path: string, why: string) => void, prepare?: (tmp: string) => void): void {
  for (const [path, { was, left }] of [...changed].reverse()) {
    try {
      putBackAtomic(path, was, prepare, () => {
        const there = asBefore(path);
        // Where nothing stood before, nothing is missing.
        if (!isLeft(there, left) && (there !== null || was !== null)) throw new Error("it was changed meanwhile, and is left as it is");
      });
    } catch (err) {
      fail(path, err instanceof Error ? err.message : String(err));
    }
  }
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

export function writeFileAtomic(path: string, text: string | Uint8Array, prepare?: (tmp: string) => void, mode?: number, before?: () => void): void {
  replaceFile(path, text, prepare, mode, before);
  syncName(path);
}

/**
 * The same, but for the last step: the name is on the disk after `syncName`. For whoever takes its files back when a
 * step fails, and so has to note first that this one stands there.
 */
export function replaceFile(path: string, text: string | Uint8Array, prepare?: (tmp: string) => void, mode = 0o600, before?: () => void): void {
  makeDirs(dirname(path));
  const make = (tmp: string): void => {
    writeSynced(tmp, text, { mode, flag: "wx" });
    chmodSync(tmp, mode);
    prepare?.(tmp);
  };
  inOneStep(path, make, before);
}

/**
 * Writes a file whose name says what is in it. One that is there stays as it is, but for one that has only the beginning
 * of these bytes: a stop or a full disk cut that short, and nothing else would mend it. False when it says something else.
 */
export function writeNamed(path: string, bytes: Buffer, mode?: number): boolean {
  let there: Buffer | undefined;
  try {
    there = whenLetGo(`read ${path}`, () => readFileSync(path));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (there?.equals(bytes)) {
    // Whoever wrote it may have failed at one of these steps.
    syncName(path);
    makeDirs(dirname(path));
    return true;
  }
  if (there !== undefined) {
    if (!bytes.subarray(0, there.length).equals(there)) return false;
    process.stderr.write(`verax: ${terminalText(path)} had only the first ${there.length} of ${bytes.length} bytes; it is written again\n`);
  }
  writeFileAtomic(path, bytes, undefined, mode);
  return true;
}

/** What `make` writes beside `path` takes its place in one step. */
function inOneStep(path: string, make: (tmp: string) => void, before?: () => void): void {
  const tmp = `${path}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    make(tmp);
    renameWhenLetGo(tmp, path, before);
  } catch (err) {
    // It can hold a key, and nobody would look for it.
    if (!onceLetGo(() => rmSync(tmp, { force: true }))) process.stderr.write(`verax: ${terminalText(tmp)} could not be removed; take it away\n`);
    throw err;
  }
}
