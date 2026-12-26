import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

import { whenLetGo } from "./file-in-use.ts";

/**
 * Replace a file's contents in one step, so a reader sees the old bytes or the
 * new ones and never a half-written file.
 *
 * Writing in place is not that: measured on 11 Sep 2026, a reader polling this
 * path every 20 ms while the file was rewritten 60 times got 12 unparseable
 * reads. The listen file is read by another process — that is its whole job —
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
 * on.
 */
export function writeFileAtomic(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    writeFileSync(tmp, text, { encoding: "utf8", mode: 0o600 });
    chmodSync(tmp, 0o600);
    // Nothing comes after the rename: a caller that is told of a fault has the old file.
    whenLetGo(`rename ${path}`, () => renameSync(tmp, path));
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {
      // the fault that is thrown says more
    }
    throw err;
  }
}
