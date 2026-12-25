/**
 * The files of a ledger as they stood at one moment.
 *
 * A body goes on writing while its ledger is verified, and one call writes to
 * several files: its inputs, its decision, its effect, and a line of the index
 * for each. Files read one after another are then read at different moments,
 * and a row written in between is in one file and not in the other, which is
 * also what a removed or added row looks like. No order of reading avoids it:
 * an effect names a decision before it, and a result record names an effect
 * before it.
 *
 * The files are appended to, or replaced by a new file. One thing is changed in
 * place: a body that starts cuts a torn last line off the index, and the index
 * without it says no less than with it. Every file is looked at
 * twice, the second time in the opposite order. When each is then the same file
 * at the same length, every file was that at the moment between the two rounds,
 * so reading each one up to there reads the ledger as it was at that moment. A
 * file that is no longer the one that was measured, or is shorter, is not that
 * moment: everything is measured and read again. The disk is taken at its word:
 * one that is late to say how long a file has become, as a network share can
 * be, hides the last rows of it.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readSync, statSync, type BigIntStats } from "node:fs";
import { resolve } from "node:path";
import { setTimeout as pause } from "node:timers/promises";

/** A path may be given in any form, also relative: one file is one file. */
export type LedgerCut<T> = {
  /** What the listing said at that moment. */
  listed: T;
  /**
   * False when no such moment was found. What is read may then be a ledger
   * that never was, so a reader must not call it verified.
   */
  settled: boolean;
  exists(path: string): boolean;
  link(path: string): boolean;
  /** The file's text at that moment. Throws with the code `ENOENT` when the file was not there then, and only then. */
  text(path: string): string;
};

export type LedgerListing<T> = {
  listed: T;
  /** Equal as JSON for two listings when nothing changed between them. */
  key: unknown;
  /** Those that change most last: the two looks at the last one are the closest together. */
  paths: readonly string[];
  /** Those of `paths` that are read when they are symbolic links. */
  follow?: readonly string[];
};

const PAUSE_MS = 5;
/** For a ledger whose writer leaves no gap to measure in. */
const MEASUREMENTS = 200;
/** For one last line with no newline: either it is being written, or a crash left it and it stays so. */
const UNFINISHED_MEASUREMENTS = 20;
/** For a file replaced or cut short between the measurement and the read. */
const READS = 5;

/**
 * A file is known by its place on the disk and its length. Where the disk
 * gives no place, or does not let the file be looked at, it is known by what
 * is in it.
 */
type Held = { length: number; id: string } | { length: number; hash: string; last: number | undefined };

/**
 * `refused` is what is there and is not read as a file: a directory, or a file
 * that does not open. Of a link that is not followed nothing more is asked,
 * not even whether it leads anywhere.
 */
type Mark = { link: boolean; held: Held | "absent" | "refused" | "not followed" };

const codeOf = (err: unknown) => (err as NodeJS.ErrnoException).code;
const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
/** Device 0 and inode 0 say nothing, as for the manifest. */
const idOf = (stat: BigIntStats) => (stat.dev === 0n || stat.ino === 0n ? null : `${stat.dev}:${stat.ino}`);

function markOf(path: string, follow: boolean): Mark {
  let link = false;
  try {
    let stat = lstatSync(path, { bigint: true });
    link = stat.isSymbolicLink();
    if (link && !follow) return { link, held: "not followed" };
    if (link) stat = statSync(path, { bigint: true });
    if (!stat.isFile()) return { link, held: "refused" };
    const id = idOf(stat);
    if (id !== null) return { link, held: { length: Number(stat.size), id } };
  } catch (err) {
    if (codeOf(err) === "ENOENT") return { link, held: "absent" };
  }
  try {
    const bytes = readFileSync(path);
    return { link, held: { length: bytes.length, hash: sha256(bytes), last: bytes.at(-1) } };
  } catch {
    return { link, held: "refused" };
  }
}

/** Runs `read` on the measured file, or returns null when the path no longer leads to it. */
function withMeasured<R>(path: string, link: boolean, id: string, read: (fd: number) => R): R | null {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (link ? 0 : (constants.O_NOFOLLOW ?? 0)));
  } catch (err) {
    const { held } = markOf(path, link);
    if (typeof held === "string" || !("id" in held) || held.id !== id) return null;
    throw err;
  }
  try {
    return idOf(fstatSync(fd, { bigint: true })) === id ? read(fd) : null;
  } finally {
    closeSync(fd);
  }
}

/** The first `length` bytes, or null when the file has fewer. */
function readFirst(fd: number, length: number): Buffer | null {
  const bytes = Buffer.allocUnsafe(length);
  let at = 0;
  while (at < length) {
    const n = readSync(fd, bytes, at, length - at, at);
    if (n === 0) return null;
    at += n;
  }
  return bytes;
}

/** The measured bytes, or null when they are no longer there. */
function readHeld(path: string, link: boolean, held: Held): Buffer | null {
  if ("id" in held) {
    let more = false;
    const first = withMeasured(path, link, held.id, (fd) => {
      more = readSync(fd, Buffer.alloc(1), 0, 1, held.length) === 1;
      return readFirst(fd, held.length);
    });
    // What goes on past its length has grown since, or the disk does not say how long it is.
    return more && JSON.stringify(markOf(path, link).held) === JSON.stringify(held) ? null : first;
  }
  try {
    const bytes = readFileSync(path).subarray(0, held.length);
    return sha256(bytes) === held.hash ? bytes : null;
  } catch {
    return null;
  }
}

/** True for a file of lines whose last byte is not a newline. One that cannot be read is left to its reader. */
function unfinished(path: string, { link, held }: Mark): boolean {
  if (typeof held === "string" || held.length === 0 || !path.endsWith(".jsonl")) return false;
  if ("hash" in held) return held.last !== 0x0a;
  try {
    const last = Buffer.alloc(1);
    const got = withMeasured(path, link, held.id, (fd) => readSync(fd, last, 0, 1, held.length - 1));
    return got === 1 && last[0] !== 0x0a;
  } catch {
    return false;
  }
}

/** `marks` is by the whole path, however the listing or a reader writes it. */
async function measure<T>(list: () => LedgerListing<T>): Promise<{ listed: T; marks: Map<string, Mark>; settled: boolean }> {
  let moved = 0;
  let waited = 0;
  /** The last lines with no newline, and how often these same ones were waited for. Others get a wait of their own. */
  let unended = "";
  let stood = 0;
  for (;;) {
    const { listed, key, paths, follow = [] } = list();
    const followed = new Set(follow.map((path) => resolve(path)));
    const look = (path: string) => markOf(path, followed.has(path));
    const marks = new Map([...new Set(paths.map((path) => resolve(path)))].map((path) => [path, look(path)] as const));
    const settled =
      [...marks].reverse().every(([path, mark]) => JSON.stringify(look(path)) === JSON.stringify(mark)) &&
      JSON.stringify(list().key) === JSON.stringify(key);
    if (!settled) moved += 1;
    else {
      const half = [...marks].filter(([path, mark]) => unfinished(path, mark));
      const now = JSON.stringify(half.map(([path, { held }]) => [path, held]));
      if (now !== unended) stood = 0;
      unended = now;
      if (half.length === 0 || stood >= UNFINISHED_MEASUREMENTS) return { listed, marks, settled };
      stood += 1;
      waited += 1;
    }
    // Lines that go on being others, each of them half written, are a ledger that is not standing still either.
    if (moved >= MEASUREMENTS || waited >= MEASUREMENTS) return { listed, marks, settled: false };
    await pause(PAUSE_MS);
  }
}

/**
 * Runs `read` on the ledger as it was at one moment, and again on a later one
 * when a file it read was no longer the file that was measured. What an
 * abandoned run returned or threw is dropped, so `read` must not print. The
 * cut is good for that run only and refuses to answer after it.
 *
 * `list` names the files, and is asked again at every measurement: a ledger
 * that closes a piece goes on in new files.
 *
 * When no moment can be read, the last run gets a cut that is not `settled`.
 */
export async function withLedgerCut<T, R>(list: () => LedgerListing<T>, read: (cut: LedgerCut<T>) => Promise<R>): Promise<R> {
  for (let reads = 1; ; reads += 1) {
    const { listed, marks, settled } = await measure(list);
    let changed = false;
    let over = false;
    const hashes = new Map<string, string>();
    const markAt = (path: string): Mark => {
      if (over) throw new Error("the ledger is no longer read at this moment");
      const mark = marks.get(resolve(path));
      if (mark === undefined) throw new Error(`not measured with the ledger: ${path}`);
      return mark;
    };
    const cut: LedgerCut<T> = {
      listed,
      settled: settled && reads <= READS,
      exists: (path) => markAt(path).held !== "absent",
      link: (path) => markAt(path).link,
      text: (path) => {
        const { link, held } = markAt(path);
        if (held === "absent") throw Object.assign(new Error(`ENOENT: not there when the ledger was measured: ${path}`), { code: "ENOENT" });
        if (held === "not followed") throw new Error(`symbolic link: ${path}`);
        const file = resolve(path);
        let bytes: Buffer | null = null;
        try {
          // What is refused fails here as it does for a reader without a cut. When it does not, the file is another one by now.
          if (held === "refused") readFileSync(file);
          else bytes = readHeld(file, link, held);
        } catch (err) {
          // It was there when it was measured, so "not there" is a change and not an answer, whichever call says it.
          if (codeOf(err) !== "ENOENT") throw err;
        }
        // Read a second time, it has to say the same.
        const hash = bytes && sha256(bytes);
        if (bytes === null || hash === null || (hashes.get(file) ?? hash) !== hash) {
          changed = true;
          throw new Error(`changed while the ledger was read: ${path}`);
        }
        hashes.set(file, hash);
        return bytes.toString("utf8");
      },
    };
    try {
      const result = await read(cut);
      if (!changed || !cut.settled) return result;
    } catch (err) {
      if (!changed || !cut.settled) throw err;
    } finally {
      over = true;
    }
  }
}
