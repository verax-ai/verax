/**
 * One line of a file of lines. A process that was cut off, or a disk that ran full, leaves half a line at the end of
 * such a file, and what is written right behind that is lost with it.
 */
import assert from "node:assert/strict";
import fs, { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { appendLine } from "../src/append-line.ts";

const home = mkdtempSync(join(tmpdir(), "verax-append-line-"));
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
function file(text?: string): string {
  const path = join(home, `${(made += 1)}.jsonl`);
  if (text !== undefined) writeFileSync(path, text);
  return path;
}

type Write = (fd: number, bytes: Buffer, offset: number, length: number) => number;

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

const full = (): Error => Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });

/** Five bytes, then `then`, and nothing more. */
const fiveBytes = (then: () => void) => (real: Write): Write => {
  let first = true;
  return (fd, bytes, offset) => {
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

  it("is whole when the disk takes a few bytes at a time", () => {
    const path = file("old\n");
    const line = JSON.stringify({ text: "ş".repeat(40) });
    disk((real) => (fd, bytes, offset, length) => real(fd, bytes, offset, Math.min(length, 7)), () => appendLine(path, line, { sync: true }));
    assert.equal(readFileSync(path, "utf8"), `old\n${line}\n`);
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
      assert.equal(readFileSync(path, "utf8"), before);
    }
  });

  it("takes nothing back that somebody else has written by then", () => {
    const path = file("old\n");
    const other = () => fs.appendFileSync(path, "\nother\n");
    assert.throws(() => disk(fiveBytes(other), () => appendLine(path, "a longer line")), { code: "ENOSPC" });
    assert.equal(readFileSync(path, "utf8"), "old\na lon\nother\n");
  });

  it("says what stopped it, also when its half cannot be taken back", () => {
    const path = file("old\n");
    const real = fs.ftruncateSync;
    fs.ftruncateSync = () => {
      throw Object.assign(new Error("EIO: i/o error, ftruncate"), { code: "EIO" });
    };
    syncBuiltinESMExports();
    try {
      assert.throws(() => disk(fiveBytes(() => undefined), () => appendLine(path, "a longer line")), { code: "ENOSPC" });
    } finally {
      fs.ftruncateSync = real;
      syncBuiltinESMExports();
    }
    appendLine(path, "new");
    assert.equal(readFileSync(path, "utf8"), "old\na lon\nnew\n");
  });
});
