/**
 * One line of a file of lines. A process that was cut off, or a disk that ran full, leaves half a line at the end of
 * such a file, and what is written right behind that is lost with it.
 */
import assert from "node:assert/strict";
import fs, { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { appendLine } from "../src/append-line.ts";

const realWrite = fs.writeSync;
const home = mkdtempSync(join(tmpdir(), "verax-append-line-"));
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
function file(text?: string): string {
  const path = join(home, `${(made += 1)}.jsonl`);
  if (text !== undefined) writeFileSync(path, text);
  return path;
}

type Write = (fd: number, bytes: Buffer, offset: number, length: number, position?: number | null) => number;

/** What a half that was taken back leaves: a line that every reader passes over. */
const BLANK = "\n".repeat(5);

/** While `run` runs, the disk takes what is written the way `write` says. */
function disk(write: (real: Write) => Write, run: () => void): void {
  const real = fs.writeSync;
  fs.writeSync = write(real as Write) as typeof fs.writeSync;
  syncBuiltinESMExports();
  try {
    run();
  } finally {
    fs.writeSync = real;
    syncBuiltinESMExports();
  }
}

/** A line of another process, past the disk of the test. */
function another(path: string, text: string): void {
  const fd = openSync(path, "a");
  realWrite(fd, text);
  closeSync(fd);
}

const full = (): Error => Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });

/** Five bytes, then `then`, and nothing more. What stands in the file already can be written over. */
const fiveBytes = (then: () => void) => (real: Write): Write => {
  let first = true;
  return (fd, bytes, offset, length, position) => {
    if (typeof position === "number") return real(fd, bytes, offset, length, position);
    if (!first) throw full();
    first = false;
    const n = real(fd, bytes, offset, 5);
    then();
    return n;
  };
};

describe("a line that is added to a file", () => {
  it("stands on a line of its own, whatever stands before it", () => {
    for (const [before, now] of [
      [undefined, "new\n"],
      ["", "new\n"],
      ["old\n", "old\nnew\n"],
      ['{"half":', '{"half":\nnew\n'],
      ["old\nhal", "old\nhal\nnew\n"],
    ]) {
      const path = file(before);
      appendLine(path, "new");
      assert.equal(readFileSync(path, "utf8"), now);
    }
  });

  it("goes to the disk in one piece, and is taken back when the disk takes less", () => {
    const path = file("old\n");
    // Between two pieces another process adds a line of its own.
    const pieces = (real: Write): Write => (fd, bytes, offset, length, position) => {
      if (typeof position === "number") return real(fd, bytes, offset, Math.min(length, 2), position);
      const n = real(fd, bytes, offset, Math.min(length ?? bytes.length, 5));
      if (typeof offset === "number" || length === undefined) another(path, "\nother\n");
      return n;
    };
    assert.throws(() => disk(pieces, () => appendLine(path, "a longer line")), { code: "ENOSPC" });
    assert.equal(readFileSync(path, "utf8"), `old\n${BLANK}\nother\n`);
  });

  it("is not told as written when a line of another process stands in the middle of it, and that one is left alone", () => {
    // Counted back from its end, the line would begin at an "o", or behind the "x" of the other process.
    for (const [sync, other] of [[false, "other\n"], [true, "other\n"], [true, "x\nabcd\n"]] as const) {
      const path = file("old\n");
      // On Linux and macOS Node sends the rest of a short write itself, and answers with the whole length.
      const inTwo = (real: Write): Write => (fd, bytes, offset, length, position) => {
        if (typeof position === "number") return real(fd, bytes, offset, length, position);
        real(fd, bytes, 0, 5);
        another(path, other);
        return 5 + real(fd, bytes, 5, bytes.length - 5);
      };
      assert.throws(() => disk(inTwo, () => appendLine(path, "a longer line", { sync })), { code: "ENOSPC" });
      assert.equal(readFileSync(path, "utf8"), `old\na lon${other}ger line\n`);
    }
  });

  it("is not told as written behind the half of a line that another process left meanwhile", () => {
    const path = file("old\n");
    const late = (real: Write): Write => (fd, bytes, offset, length, position) => {
      if (typeof position !== "number") another(path, "hal");
      return real(fd, bytes, offset, length, position);
    };
    assert.throws(() => disk(late, () => appendLine(path, "new")), { code: "ENOSPC" });
    // The next line of anybody stands on a line of its own again.
    assert.equal(readFileSync(path, "utf8"), "old\nhal\n\n\n\n");
    assert.equal(appendLine(path, "new"), true);
    assert.equal(readFileSync(path, "utf8"), "old\nhal\n\n\n\nnew\n");
    // A line that brings its own line end stands alone behind such a half.
    const torn = file("old\nha");
    disk((real) => (fd, bytes, offset, length, position) => {
      if (typeof position !== "number") another(torn, "l");
      return real(fd, bytes, offset, length, position);
    }, () => assert.equal(appendLine(torn, "new"), true));
    assert.equal(readFileSync(torn, "utf8"), "old\nhal\nnew\n");
  });

  it("is written when other processes add lines before and behind it", () => {
    const path = file("old\n");
    const between = (real: Write): Write => (fd, bytes, offset, length, position) => {
      another(path, "before\n");
      const n = real(fd, bytes, offset, length, position);
      another(path, "behind\n");
      return n;
    };
    disk(between, () => assert.equal(appendLine(path, "new", { sync: true }), true));
    assert.equal(readFileSync(path, "utf8"), "old\nbefore\nnew\nbehind\n");
    // The first line of a file has nothing before it.
    const first = file();
    const behind = (real: Write): Write => (fd, bytes, offset, length, position) => {
      const n = real(fd, bytes, offset, length, position);
      another(first, "behind\n");
      return n;
    };
    disk(behind, () => assert.equal(appendLine(first, "new"), true));
    assert.equal(readFileSync(first, "utf8"), "new\nbehind\n");
  });

  it("is taken back when it is not safe on the disk, also when others added lines before and behind it", () => {
    const real = fs.fsyncSync;
    const path = file("old\n");
    const between = (write: Write): Write => (fd, bytes, offset, length, position) => {
      if (typeof position === "number") return write(fd, bytes, offset, length, position);
      another(path, "before\n");
      const n = write(fd, bytes, offset, length, position);
      another(path, "behind\n");
      return n;
    };
    fs.fsyncSync = () => {
      another(path, "last\n");
      throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO" });
    };
    try {
      disk(between, () => assert.throws(() => appendLine(path, "new", { sync: true }), { code: "EIO" }));
    } finally {
      fs.fsyncSync = real;
      syncBuiltinESMExports();
    }
    assert.equal(readFileSync(path, "utf8"), "old\nbefore\n\n\n\n\nbehind\nlast\n");
  });

  it("is on the disk when only the close fails after a sync, and in doubt when nothing was synced", () => {
    const real = fs.closeSync;
    const path = file("old\n");
    fs.closeSync = (fd) => {
      real(fd);
      throw Object.assign(new Error("EIO: i/o error, close"), { code: "EIO" });
    };
    syncBuiltinESMExports();
    try {
      assert.equal(appendLine(path, "new", { sync: true }), true);
      assert.throws(() => appendLine(path, "more"), { code: "EIO" });
    } finally {
      fs.closeSync = real;
      syncBuiltinESMExports();
    }
    assert.equal(readFileSync(path, "utf8"), "old\nnew\nmore\n");
  });

  it("is safe before the call comes back when that is asked for", () => {
    const path = file("old\n");
    const real = fs.fsyncSync;
    const safe: string[] = [];
    fs.fsyncSync = (fd) => {
      real(fd);
      safe.push(readFileSync(path, "utf8"));
    };
    syncBuiltinESMExports();
    try {
      appendLine(path, "one");
      appendLine(path, "two", { sync: true });
    } finally {
      fs.fsyncSync = real;
      syncBuiltinESMExports();
    }
    assert.deepEqual(safe, ["old\none\ntwo\n"]);
  });

  it("leaves no half of itself when the disk is full", () => {
    for (const before of ["old\n", "", '{"half":']) {
      const path = file(before);
      assert.throws(() => disk(fiveBytes(() => undefined), () => appendLine(path, "a longer line")), { code: "ENOSPC" });
      assert.equal(readFileSync(path, "utf8"), before + BLANK);
      appendLine(path, "new");
      assert.equal(readFileSync(path, "utf8"), `${before}${BLANK}new\n`);
    }
  });

  it("takes back its own half and no line of anybody else, whenever that one is written", () => {
    for (const when of ["behind the half", "while the half is looked for", "while it is taken back"]) {
      const path = file("old\n");
      const other = () => another(path, "\nother\n");
      const real = { readSync: fs.readSync, openSync: fs.openSync };
      let done = when === "behind the half";
      const once = (now: boolean) => {
        if (!now || done) return;
        done = true;
        other();
      };
      fs.readSync = ((fd: number, into: Buffer, ...rest: [number, number, number | null]) => {
        const n = real.readSync(fd, into, ...rest);
        once(when === "while the half is looked for" && n === 0);
        return n;
      }) as typeof fs.readSync;
      fs.openSync = ((at: string, flags: string, mode?: number) => {
        const fd = real.openSync(at, flags, mode);
        once(when === "while it is taken back" && at === path && flags === "r+");
        return fd;
      }) as typeof fs.openSync;
      try {
        assert.throws(() => disk(fiveBytes(when === "behind the half" ? other : () => undefined), () => appendLine(path, "a longer line")), { code: "ENOSPC" });
      } finally {
        Object.assign(fs, real);
        syncBuiltinESMExports();
      }
      assert.ok(done, when);
      assert.equal(readFileSync(path, "utf8"), `old\n${BLANK}\nother\n`, when);
    }
  });

  it("takes back its own half behind a line that somebody else was faster with, also when that one begins the same", () => {
    for (const faster of ["faster\n", "a lonely line\n"]) {
      const path = file("old\n");
      const late = (real: Write): Write => {
        let first = true;
        return (fd, bytes, offset, length, position) => {
          if (typeof position === "number") return real(fd, bytes, offset, length, position);
          if (!first) throw full();
          first = false;
          another(path, faster);
          return real(fd, bytes, 0, 5);
        };
      };
      assert.throws(() => disk(late, () => appendLine(path, "a longer line")), { code: "ENOSPC" });
      assert.equal(readFileSync(path, "utf8"), `old\n${faster}${BLANK}`);
    }
  });

  it("is taken back when it is not safe on the disk", () => {
    const real = fs.fsyncSync;
    for (const [before, fails] of [["old\n", 1], ["", 1], ["", 2]] as const) {
      const path = file(before);
      let n = 0;
      fs.fsyncSync = (fd) => {
        if ((n += 1) === fails) throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO" });
        try {
          real(fd);
        } catch {
          // Windows cannot do that with a directory.
        }
      };
      syncBuiltinESMExports();
      try {
        assert.throws(() => appendLine(path, "new", { sync: true }), { code: "EIO" });
      } finally {
        fs.fsyncSync = real;
        syncBuiltinESMExports();
      }
      assert.equal(readFileSync(path, "utf8"), `${before}\n\n\n\n`);
    }
  });

  it("holds nobody up twice when its file can be opened and not written", () => {
    const path = file("old\n");
    let tries = 0;
    const held = (): Write => () => {
      tries += 1;
      throw Object.assign(new Error("EBUSY: resource busy or locked, write"), { code: "EBUSY" });
    };
    for (const now of [4, 5]) {
      assert.throws(() => disk(held, () => appendLine(path, "new", { tries: 3 })), { code: "EBUSY" });
      assert.equal(tries, now);
    }
    appendLine(path, "new");
    assert.equal(readFileSync(path, "utf8"), "old\nnew\n");
  });

  it("goes into another file no more than into its own, when a file takes the place of this one", () => {
    const path = file("old\n");
    const swapped = () => {
      fs.renameSync(path, `${path}.moved`);
      writeFileSync(path, "old\na lonely line\n");
    };
    assert.throws(() => disk(fiveBytes(swapped), () => appendLine(path, "a longer line")), { code: "ENOSPC" });
    assert.equal(readFileSync(path, "utf8"), "old\na lonely line\n");
  });

  it("says what stopped it, also when its half cannot be taken back", () => {
    const path = file("old\n");
    const real = fs.openSync;
    fs.openSync = ((at: string, flags: string, mode?: number) => {
      if (flags === "r+") throw Object.assign(new Error("EIO: i/o error, open"), { code: "EIO" });
      return real(at, flags, mode);
    }) as typeof fs.openSync;
    syncBuiltinESMExports();
    try {
      assert.throws(() => disk(fiveBytes(() => undefined), () => appendLine(path, "a longer line")), { code: "ENOSPC" });
    } finally {
      fs.openSync = real;
      syncBuiltinESMExports();
    }
    appendLine(path, "new");
    assert.equal(readFileSync(path, "utf8"), "old\na lon\nnew\n");
  });
});
