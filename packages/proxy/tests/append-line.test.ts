/**
 * One line of a file of lines. A process that was cut off, or a disk that ran full, leaves half a line at the end of
 * such a file, and what is written right behind that is lost with it.
 */
import assert from "node:assert/strict";
import fs, { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, it } from "node:test";

import { appendLine, makeDir, makeDirs, writeSynced } from "../src/append-line.ts";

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

/** While `run` runs, the `nth` call of `name` does its work and then says that the disk failed. `first` runs before it says so. */
function faulty(name: "fsyncSync" | "closeSync", nth: number, run: () => void, first = (): void => undefined): void {
  const real = fs[name];
  let n = 0;
  fs[name] = (fd: number) => {
    real(fd);
    if ((n += 1) !== nth) return;
    first();
    throw Object.assign(new Error(`EIO: i/o error, ${name}`), { code: "EIO" });
  };
  syncBuiltinESMExports();
  try {
    run();
  } finally {
    fs[name] = real;
    syncBuiltinESMExports();
  }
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

  it("goes to the disk in one piece: what is left of it is not sent behind the line of another process", () => {
    for (const exact of [false, true]) {
      const path = file("old\n");
      const pieces = (real: Write): Write => (fd, bytes, offset, length, position) => {
        if (typeof position === "number") return real(fd, bytes, offset, length, position);
        const n = real(fd, bytes, 0, 5);
        another(path, "\nother\n");
        return n;
      };
      assert.throws(() => disk(pieces, () => appendLine(path, "a longer line", { exact })), { code: "ENOSPC" });
      assert.equal(readFileSync(path, "utf8"), "old\na lon\nother\n");
    }
  });

  it("changes no byte of a file that several programs write, whatever becomes of it", () => {
    const half = file("old\n");
    const onlyBehind = (real: Write): Write => (fd, bytes, _offset, _length, position) => {
      assert.notEqual(typeof position, "number", "written over");
      return real(fd, bytes, 0, 5);
    };
    assert.throws(() => disk(onlyBehind, () => appendLine(half, "a longer line")), { code: "ENOSPC" });
    assert.equal(readFileSync(half, "utf8"), "old\na lon");
    appendLine(half, "new");
    assert.equal(readFileSync(half, "utf8"), "old\na lon\nnew\n");
    // Somebody may have read a whole line, and signed it, by the time that the sync fails.
    const whole = file("old\n");
    faulty("fsyncSync", 1, () => assert.throws(() => appendLine(whole, "new", { sync: true }), { code: "EIO" }));
    assert.equal(readFileSync(whole, "utf8"), "old\nnew\n");
  });

  it("is answered for by `exact` only when the file grew by its bytes and by no others", () => {
    // Two lines that begin alike: the first byte of this one, two of the other, and the rest of this one, which stands
    // behind the byte of the other as if it were whole. Whoever left that half may take it back.
    for (const exact of [false, true]) {
      const path = file("old\n");
      const inTwo = (real: Write): Write => (fd, bytes, offset, length, position) => {
        if (typeof position === "number") return real(fd, bytes, offset, length, position);
        real(fd, bytes, 0, 1);
        another(path, "\n{");
        return 1 + real(fd, bytes, 1, bytes.length - 1);
      };
      const add = () => disk(inTwo, () => assert.equal(appendLine(path, '{"name":"A"}', { exact }), true));
      if (exact) assert.throws(add, { code: "EBUSY" });
      else add();
      assert.equal(readFileSync(path, "utf8"), 'old\n{\n{"name":"A"}\n');
    }
    const beside = file("old\n");
    const between = (real: Write): Write => (fd, bytes, offset, length, position) => {
      const n = real(fd, bytes, offset, length, position);
      another(beside, "behind\n");
      return n;
    };
    assert.throws(() => disk(between, () => appendLine(beside, "new", { exact: true, sync: true })), { code: "EBUSY" });
    assert.equal(readFileSync(beside, "utf8"), "old\nnew\nbehind\n");
  });

  it("is taken back by `exact` also when another process wrote after it was known to be alone", () => {
    const path = file("old\n");
    faulty("fsyncSync", 1, () => assert.throws(() => appendLine(path, "new", { exact: true, sync: true }), { code: "EIO" }), () => another(path, "last\n"));
    assert.equal(readFileSync(path, "utf8"), "old\n\n\n\n\nlast\n");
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
    assert.equal(readFileSync(path, "utf8"), "old\nhalnew\n");
    assert.equal(appendLine(path, "new"), true);
    assert.equal(readFileSync(path, "utf8"), "old\nhalnew\nnew\n");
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

  it("is on the disk when only the close fails after a sync, and in doubt when nothing was synced", () => {
    const real = fs.closeSync;
    const path = file("old\n");
    fs.closeSync = (fd) => {
      real(fd);
      throw Object.assign(new Error("EIO: i/o error, close"), { code: "EIO" });
    };
    syncBuiltinESMExports();
    try {
      assert.equal(appendLine(path, "new"), true);
      assert.throws(() => appendLine(path, "more", { sync: false }), { code: "EIO" });
    } finally {
      fs.closeSync = real;
      syncBuiltinESMExports();
    }
    assert.equal(readFileSync(path, "utf8"), "old\nnew\nmore\n");
  });

  it("is safe before the call comes back, unless the caller can do without that", () => {
    const path = file("old\n");
    const real = fs.fsyncSync;
    const safe: string[] = [];
    fs.fsyncSync = (fd) => {
      real(fd);
      safe.push(readFileSync(path, "utf8"));
    };
    syncBuiltinESMExports();
    try {
      appendLine(path, "one", { sync: false });
      assert.deepEqual(safe, []);
      appendLine(path, "two");
    } finally {
      fs.fsyncSync = real;
      syncBuiltinESMExports();
    }
    // The line, and then its name.
    assert.deepEqual([...new Set(safe)], ["old\none\ntwo\n"]);
  });

  it("leaves no half of itself with `exact` when the disk is full", () => {
    for (const before of ["old\n", "", '{"half":']) {
      const path = file(before);
      // The line ends that go over the half are taken two at a time.
      const inParts = (real: Write): Write => {
        const five = fiveBytes(() => undefined)(real);
        return (fd, bytes, offset, length, position) => five(fd, bytes, offset, typeof position === "number" ? Math.min(length, 2) : length, position);
      };
      assert.throws(() => disk(inParts, () => appendLine(path, "a longer line", { exact: true })), { code: "ENOSPC" });
      assert.equal(readFileSync(path, "utf8"), before + BLANK);
      appendLine(path, "new");
      assert.equal(readFileSync(path, "utf8"), `${before}${BLANK}new\n`);
    }
  });

  it("takes back its own half and no line that somebody else writes meanwhile", () => {
    const path = file("old\n");
    const real = fs.openSync;
    fs.openSync = ((at: string, flags: string, mode?: number) => {
      const fd = real(at, flags, mode);
      if (at === path && flags === "r+") another(path, "\nother\n");
      return fd;
    }) as typeof fs.openSync;
    try {
      assert.throws(() => disk(fiveBytes(() => undefined), () => appendLine(path, "a longer line", { exact: true })), { code: "ENOSPC" });
    } finally {
      fs.openSync = real;
      syncBuiltinESMExports();
    }
    assert.equal(readFileSync(path, "utf8"), `old\n${BLANK}\nother\n`);
  });

  it("leaves its half where it is behind a line that somebody else was faster with", () => {
    for (const exact of [false, true]) {
      const path = file("old\n");
      const late = (real: Write): Write => (fd, bytes, offset, length, position) => {
        if (typeof position === "number") return real(fd, bytes, offset, length, position);
        another(path, "a lonely line\n");
        return real(fd, bytes, 0, 5);
      };
      assert.throws(() => disk(late, () => appendLine(path, "a longer line", { exact })), { code: "ENOSPC" });
      assert.equal(readFileSync(path, "utf8"), "old\na lonely line\na lon");
    }
  });

  it("is taken back with `exact` when it, or the name of its file, is not safe on the disk", () => {
    const real = fs.fsyncSync;
    // The line, on Windows the file once more under its name, and the directory.
    const syncs = process.platform === "win32" ? 3 : 2;
    for (const [before, fails] of ["old\n", ""].flatMap((text) => Array.from({ length: syncs }, (_, at) => [text, at + 1] as const))) {
      const path = file(before);
      let n = 0;
      fs.fsyncSync = (fd) => {
        if ((n += 1) === fails) throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO" });
        real(fd);
      };
      syncBuiltinESMExports();
      try {
        assert.throws(() => appendLine(path, "new", { exact: true }), { code: "EIO" });
        assert.equal(n, fails);
        // Neither is safe yet. The file is not empty any more, and is not taken for one whose name is.
        assert.equal(appendLine(path, "new", { exact: true }), true);
        assert.equal(n, fails + syncs);
      } finally {
        fs.fsyncSync = real;
        syncBuiltinESMExports();
      }
      assert.equal(readFileSync(path, "utf8"), `${before}\n\n\n\nnew\n`);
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
    assert.throws(() => disk(fiveBytes(swapped), () => appendLine(path, "a longer line", { exact: true })), { code: "ENOSPC" });
    assert.equal(readFileSync(path, "utf8"), "old\na lonely line\n");
  });

  it("is not answered for with `named` when the file has lost its name by then", () => {
    for (const [after, stands] of [
      [(): void => undefined, true],
      [(path: string): void => fs.renameSync(path, `${path}.taken`), false],
      [(path: string): void => (fs.renameSync(path, `${path}.taken`), writeFileSync(path, "new\n")), false],
      [(path: string): void => fs.rmSync(path), false],
    ] as const) {
      const path = file("old\n");
      let told: boolean | undefined;
      disk((real) => (fd, ...rest) => {
        const took = real(fd, ...rest);
        after(path);
        return took;
      }, () => (told = appendLine(path, "line", { named: true })));
      assert.equal(told, stands, String(after));
      if (!stands && fs.existsSync(`${path}.taken`)) assert.equal(readFileSync(`${path}.taken`, "utf8"), "old\nline\n");
    }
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
      assert.throws(() => disk(fiveBytes(() => undefined), () => appendLine(path, "a longer line", { exact: true })), { code: "ENOSPC" });
    } finally {
      fs.openSync = real;
      syncBuiltinESMExports();
    }
    appendLine(path, "new");
    assert.equal(readFileSync(path, "utf8"), "old\na lon\nnew\n");
    // Nor does the close of the handle that takes it back speak in its place.
    const other = file("old\n");
    disk(fiveBytes(() => undefined), () =>
      faulty("closeSync", 1, () => assert.throws(() => appendLine(other, "a longer line", { exact: true }), { code: "ENOSPC" })),
    );
    assert.equal(readFileSync(other, "utf8"), `old\n${BLANK}`);
    // Nor that of its own.
    const third = file("old\n");
    disk(fiveBytes(() => undefined), () => faulty("closeSync", 1, () => assert.throws(() => appendLine(third, "a longer line"), { code: "ENOSPC" })));
    assert.equal(readFileSync(third, "utf8"), "old\na lon");
  });
});

describe("the directories that a file stands in", () => {
  /** The directories that are synced while `run` runs. Everything from `mount` on is another file system. */
  function synced(mount: string, run: () => void): string[] {
    const real = { openSync: fs.openSync, statSync: fs.statSync };
    const names: string[] = [];
    Object.assign(fs, {
      openSync: (at: string) => {
        names.push(at);
        throw Object.assign(new Error("a directory"), { code: "EISDIR" });
      },
      statSync: (at: string) => ({ dev: at === mount || at.startsWith(join(mount, "/")) ? 2 : 1, isDirectory: () => true }),
    });
    syncBuiltinESMExports();
    try {
      run();
    } finally {
      Object.assign(fs, real);
      syncBuiltinESMExports();
    }
    return names;
  }

  it("have their names on the disk, also those that were there before, up to where their file system is mounted", () => {
    const mount = join(home, "mount");
    const dir = join(mount, "a", "b");
    mkdirSync(dir, { recursive: true });
    const names = synced(mount, () => makeDirs(dir));
    assert.ok(names.includes(dirname(dir)) && names.includes(mount) && !names.includes(home), names.join());
    assert.deepEqual(synced(mount, () => makeDirs(dir)), []);
    const found = join(home, "found");
    mkdirSync(found);
    assert.ok(synced(home, () => makeDir(join(found, "new"))).includes(home));
  });
});

describe("a file that is written as a whole", () => {
  it("is on the disk before that returns, be it text or bytes, by its name or by a handle", () => {
    const text = "\u00fcber\n".repeat(3_000);
    const ways: Record<string, (path: string) => void> = {
      "text, by name": (path) => writeSynced(path, text),
      "bytes, by name": (path) => writeSynced(path, Buffer.from(text), { mode: 0o600, flag: "wx" }),
      "text, by a handle": (path) => {
        const fd = openSync(path, "wx");
        try {
          writeSynced(fd, text);
        } finally {
          closeSync(fd);
        }
      },
    };
    for (const [way, write] of Object.entries(ways)) {
      const path = file();
      let atSync = "";
      assert.throws(() => faulty("fsyncSync", 1, () => write(path), () => (atSync = readFileSync(path, "utf8"))), /EIO: i\/o error, fsyncSync/, way);
      assert.equal(atSync, text, way);
    }
  });
});
