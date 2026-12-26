/**
 * What the witness did is noted in `witness-status.jsonl`, by the body and by the witness. It has happened with
 * or without the note: a disk that refuses the note, or a program that has the file open, must not cost a call
 * its effect row, nor a checkpoint its answer.
 */
import assert from "node:assert/strict";
import fs, { readFileSync, rmSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { requestWitnessCheckpoint, requestWitnessSign, startWitnessServer } from "../packages/body/src/witness.ts";
import { privateTempDir } from "./private-temp.ts";

const home = privateTempDir("verax-witness-note-");
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
const stateDir = (): string => {
  const dir = join(home, String((made += 1)));
  fs.mkdirSync(dir);
  return dir;
};
const ROW = { ref: "r-1", effectHash: "ab".repeat(32), effectClass: "memory.get", timestampMs: 1 };
const notes = (dir: string) =>
  readFileSync(join(dir, "witness-status.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => (JSON.parse(line) as { result: string }).result);

/** While `run` runs, a note is refused `times` times with `code`. What standard error says meanwhile comes back too. */
async function refused<T>(code: string, times: number, run: () => Promise<T>): Promise<{ got: T; met: number; said: string }> {
  const real = { append: fs.appendFileSync, write: process.stderr.write };
  let met = 0;
  let said = "";
  fs.appendFileSync = ((path: string, ...rest: [string]) => {
    if (path.endsWith("witness-status.jsonl") && met < times) {
      met += 1;
      throw Object.assign(new Error(`${code}: open '${path}'`), { code });
    }
    real.append(path, ...rest);
  }) as typeof fs.appendFileSync;
  syncBuiltinESMExports();
  process.stderr.write = ((text: string) => {
    said += text;
    return true;
  }) as typeof process.stderr.write;
  try {
    return { got: await run(), met, said };
  } finally {
    fs.appendFileSync = real.append;
    process.stderr.write = real.write;
    syncBuiltinESMExports();
  }
}

describe("a note of the witness that cannot be written", () => {
  it("leaves the effect of a call without a witness to the body's own signature", async () => {
    const dir = stateDir();
    const { got, met, said } = await refused("ENOSPC", Infinity, () => requestWitnessSign(dir, ROW, undefined));
    assert.deepEqual([got, met], [null, 1]);
    assert.match(said, /^[^\n]*witness-status\.jsonl[^\n]*ENOSPC[^\n]*\n$/);
    assert.ok(!said.includes(dir), said);
  });

  it("keeps the signature of the witness, and the answer to a checkpoint", async () => {
    const dir = stateDir();
    const witness = await startWitnessServer(dir);
    try {
      const { got: signed } = await refused("ENOSPC", Infinity, () => requestWitnessSign(dir, ROW, undefined));
      assert.equal(signed?.witnessClass, "same-org");
      const { got: checkpoint } = await refused("ENOSPC", Infinity, () => requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: 2 }));
      assert.equal(checkpoint?.claims.epoch, 0);
      assert.equal((await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 2, endMs: 3 }))?.claims.epoch, 1);
      assert.deepEqual(notes(dir), ["checkpoint"]);
    } finally {
      await witness.close();
    }
  });

  it("is written after all when the file was only in use", async () => {
    for (const code of ["EBUSY", "EPERM", "EACCES"]) {
      const dir = stateDir();
      const { got, met, said } = await refused(code, 3, () => requestWitnessSign(dir, ROW, undefined));
      assert.deepEqual([got, met, said, notes(dir)], [null, 3, "", ["self-fallback"]], code);
    }
  });

  it("holds a call up for a moment only when the file stays in use", async () => {
    const dir = stateDir();
    const from = performance.now();
    const { got, said } = await refused("EBUSY", Infinity, () => requestWitnessSign(dir, ROW, undefined));
    assert.equal(got, null);
    assert.match(said, /EBUSY/);
    assert.ok(performance.now() - from < 1_800);
  });
});
