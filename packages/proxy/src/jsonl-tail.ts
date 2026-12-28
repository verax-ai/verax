// A JSON-lines file read from its end. The ledger files are append-only, so what a reader usually wants (the last day, the last N
// rows) sits at the end, and reading the whole file to get there costs the
// whole file: measured on 17 Sep 2026, a 100k-decision ledger answered a
// 24-hour window in 1.5 s, 40% of the time it took to answer everything.
//
// The file is walked backwards in chunks. Each row goes to a visitor, newest
// first, which says take, skip or stop. What was taken comes back in file
// order. A chunk is cut at its first newline: what lies before it is the tail
// of a row that continues further up and is carried to the next chunk; what
// lies after it is whole rows. Newlines are single bytes that never occur
// inside a multibyte character, so a chunk boundary inside one changes nothing.

import { open as fsOpen } from "node:fs/promises";

import { ledgerLineVerdict } from "./ledger-lines.ts";

export type TailVisit = "take" | "skip" | "stop";

export type TailOpts = {
  /**
   * Bytes read per step from the end. Default 64 KiB: measured on a 194 MB
   * file, 64 KiB, 256 KiB and 1 MiB read the whole of it in the same time,
   * and the small step keeps a small window's cost small.
   */
  chunkBytes?: number;
  /** The file opener, so a seam or a test can count what was read. */
  open?: typeof fsOpen;
  /**
   * Walk backwards from this byte instead of the file's end. A window that
   * starts inside a piece uses this after a timestamp seek so the walk does
   * not cross every later row.
   */
  endOffset?: number;
  /** Walk no further up than this byte, the start of a row, instead of the file's top. */
  startOffset?: number;
  /**
   * Unset, every line is parsed. Set, a line
   * with a repeated member name is not parsed: `readJsonlTail` calls this
   * once for each such line it reaches and goes on, and
   * `seekOffsetByTimestamp` passes over it as it passes over a blank line.
   */
  leftOut?: (line: string, start: number) => void;
  /** Pass over half a row at the end of the file: one that is being written, or was never finished. */
  passHalf?: boolean;
};

const NEWLINE = 0x0a;

export async function readJsonlTail<T>(
  path: string,
  visit: (row: T, start: number) => TailVisit,
  opts: TailOpts = {},
): Promise<T[]> {
  const chunkBytes = Math.max(1, Math.floor(opts.chunkBytes ?? 64 * 1024));
  const openFile = opts.open ?? fsOpen;
  let fh: Awaited<ReturnType<typeof fsOpen>>;
  try {
    fh = await openFile(path, "r");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  // Newest first while reading; reversed once at the end.
  const taken: T[] = [];
  let stopped = false;
  // Only the first line the walk meets, the last of the file, can be without its newline.
  let mayBeHalf = opts.passHalf === true;
  // The whole rows of `data`, whose first byte stands at `base` in the file.
  const emitRows = (data: Buffer, base: number): void => {
    for (let end = data.length; end > 0 && !stopped; ) {
      const newline = data.lastIndexOf(NEWLINE, end - 1);
      const line = data.toString("utf8", newline + 1, end);
      const half = mayBeHalf;
      mayBeHalf = false;
      end = newline;
      if (line.trim() === "") continue;
      if (opts.leftOut !== undefined && ledgerLineVerdict(line) === "leave-out") {
        opts.leftOut(line, base + newline + 1);
        continue;
      }
      let row: T;
      try {
        row = JSON.parse(line) as T;
      } catch (err) {
        if (half) continue;
        throw err;
      }
      const verdict = visit(row, base + newline + 1);
      if (verdict === "take") taken.push(row);
      if (verdict === "stop") stopped = true;
    }
    mayBeHalf = false;
  };
  try {
    const { size } = await fh.stat();
    const end =
      opts.endOffset === undefined ? size : Math.min(size, Math.max(0, Math.floor(opts.endOffset)));
    const top = Math.min(end, Math.max(0, Math.floor(opts.startOffset ?? 0)));
    let pos = end;
    // The bytes before the first newline of the chunk just read: the tail of
    // a row whose head is still further up the file.
    let carry: Buffer = Buffer.alloc(0);
    while (pos > top && !stopped) {
      const len = Math.min(chunkBytes, pos - top);
      pos -= len;
      const buf = Buffer.allocUnsafe(len);
      let got = 0;
      while (got < len) {
        const r = await fh.read(buf, got, len - got, pos + got);
        if (r.bytesRead === 0) break;
        got += r.bytesRead;
      }
      const data = carry.length > 0 ? Buffer.concat([buf.subarray(0, got), carry]) : buf.subarray(0, got);
      const first = data.indexOf(NEWLINE);
      if (first === -1) {
        // No row ends in this chunk: all of it belongs to a row further up,
        // unless this is the top, where it is the first row.
        if (pos === top) emitRows(data, pos);
        else carry = Buffer.from(data);
        continue;
      }
      emitRows(data.subarray(first + 1), pos + first + 1);
      if (stopped) break;
      if (pos === top) {
        if (first > 0) emitRows(data.subarray(0, first), pos);
        carry = Buffer.alloc(0);
      } else {
        carry = Buffer.from(data.subarray(0, first));
      }
    }
  } finally {
    await fh.close();
  }
  return taken.reverse();
}

/** The byte after the last newline that stands before `end`: where the whole rows of a file end. */
export async function endOfRows(path: string, end: number, openFile: typeof fsOpen = fsOpen): Promise<number> {
  return onFile(path, openFile, 0, async (fh, size) => {
    const buf = Buffer.allocUnsafe(64 * 1024);
    for (let pos = Math.min(size, end); pos > 0; ) {
      const len = Math.min(buf.length, pos);
      pos -= len;
      const { bytesRead } = await fh.read(buf, 0, len, pos);
      const newline = buf.subarray(0, bytesRead).lastIndexOf(NEWLINE);
      if (newline !== -1) return pos + newline + 1;
    }
    return 0;
  });
}

/** Whether a row can start at `offset`: at the top of the file, or right after a newline in it. */
export async function isRowStart(path: string, offset: number, openFile: typeof fsOpen = fsOpen): Promise<boolean> {
  if (offset === 0) return true;
  return onFile(path, openFile, false, async (fh, size) => {
    if (offset > size) return false;
    const { buffer, bytesRead } = await fh.read(Buffer.alloc(1), 0, 1, offset - 1);
    return bytesRead === 1 && buffer[0] === NEWLINE;
  });
}

async function onFile<R>(
  path: string,
  openFile: typeof fsOpen,
  absent: R,
  read: (fh: Awaited<ReturnType<typeof fsOpen>>, size: number) => Promise<R>,
): Promise<R> {
  let fh: Awaited<ReturnType<typeof fsOpen>>;
  try {
    fh = await openFile(path, "r");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return absent;
    throw err;
  }
  try {
    return await read(fh, (await fh.stat()).size);
  } finally {
    await fh.close();
  }
}

/**
 * The start of a row whose stamp is at or after `targetMs`, or the end
 * (`endOffset`, else the file's) when the search meets none. In a file whose stamps only grow it is the first
 * such row. Where the clock was set back it is one of them: what a caller may
 * say of the rows after it depends on how far back the clock went.
 * Each probe reads from the mid offset until the first complete line.
 */
export async function seekOffsetByTimestamp<T>(
  path: string,
  targetMs: number,
  tsOf: (row: T) => number,
  opts: TailOpts = {},
): Promise<number> {
  const chunkBytes = Math.max(1, Math.floor(opts.chunkBytes ?? 64 * 1024));
  const openFile = opts.open ?? fsOpen;
  let fh: Awaited<ReturnType<typeof fsOpen>>;
  try {
    fh = await openFile(path, "r");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return 0;
    throw err;
  }
  try {
    const size = Math.min((await fh.stat()).size, opts.endOffset ?? Number.MAX_SAFE_INTEGER);
    if (size === 0) return 0;

    const readRange = async (from: number, len: number): Promise<Buffer> => {
      if (len <= 0) return Buffer.alloc(0);
      const buf = Buffer.allocUnsafe(len);
      let got = 0;
      while (got < len) {
        const r = await fh.read(buf, got, len - got, from + got);
        if (r.bytesRead === 0) break;
        got += r.bytesRead;
      }
      return buf.subarray(0, got);
    };

    const probe = Math.min(4096, chunkBytes);

    const parseLine = (
      start: number,
      text: string,
      end: number,
    ): { start: number; end: number; row: T } | null => {
      if (text.trim() === "") return null;
      if (opts.leftOut !== undefined && ledgerLineVerdict(text) === "leave-out") return null;
      return { start, end, row: JSON.parse(text) as T };
    };

    const firstCompleteLine = async (
      mid: number,
    ): Promise<{ start: number; end: number; row: T } | null> => {
      const from = mid > 0 ? mid - 1 : 0;
      let collected = await readRange(from, Math.min(probe, size - from));
      if (collected.length === 0) return null;

      let start: number;
      let rel = 0;
      if (mid <= 0) {
        start = 0;
        rel = 0;
      } else if (collected[0] === NEWLINE) {
        start = mid;
        rel = 1;
      } else {
        let pos = from;
        let buf = collected;
        let found = false;
        for (;;) {
          const nl = buf.indexOf(NEWLINE, pos === from ? 1 : 0);
          if (nl !== -1) {
            start = pos + nl + 1;
            collected = buf;
            rel = nl + 1;
            found = true;
            break;
          }
          pos += buf.length;
          if (pos >= size) return null;
          buf = await readRange(pos, Math.min(probe, size - pos));
          if (buf.length === 0) return null;
        }
        if (!found) return null;
      }
      if (start >= size) return null;

      const after = collected.subarray(rel);
      const nl = after.indexOf(NEWLINE);
      if (nl !== -1) {
        const parsed = parseLine(start, after.subarray(0, nl).toString("utf8"), start + nl + 1);
        return parsed ?? firstCompleteLine(start + nl + 1);
      }

      let acc = Buffer.from(after);
      let pos = start + after.length;
      while (pos < size) {
        const chunk = await readRange(pos, Math.min(probe, size - pos));
        if (chunk.length === 0) break;
        const n2 = chunk.indexOf(NEWLINE);
        if (n2 !== -1) {
          const parsed = parseLine(
            start,
            Buffer.concat([acc, chunk.subarray(0, n2)]).toString("utf8"),
            start + acc.length + n2 + 1,
          );
          return parsed ?? firstCompleteLine(start + acc.length + n2 + 1);
        }
        acc = Buffer.concat([acc, chunk]);
        pos += chunk.length;
      }
      return parseLine(start, acc.toString("utf8"), size);
    };

    let lo = 0;
    let hi = size;
    let found = size;
    while (lo < hi) {
      const mid = lo + Math.floor((hi - lo) / 2);
      const line = await firstCompleteLine(mid);
      if (line === null || line.start >= hi) {
        hi = mid;
        continue;
      }
      if (tsOf(line.row) >= targetMs) {
        found = line.start;
        hi = mid;
      } else {
        lo = line.end > lo ? line.end : lo + 1;
      }
    }
    return found;
  } finally {
    await fh.close();
  }
}

/**
 * The ledger file at `path` read from its end, as the tail reader does, with
 * each line it reaches checked first. Rows come back in file order; `unread`
 * counts the lines the walk reached and left out.
 */
export async function readLedgerTailLines<T>(
  path: string,
  visit: (row: T) => TailVisit,
  opts: Omit<TailOpts, "leftOut"> = {},
): Promise<{ rows: T[]; unread: number }> {
  let unread = 0;
  const rows = await readJsonlTail<T>(path, visit, {
    ...opts,
    passHalf: true,
    leftOut: () => {
      unread += 1;
    },
  });
  return { rows, unread };
}
