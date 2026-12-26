/**
 * A step that another program holds up is tried again for a while, and nothing else in the process runs meanwhile.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { setImmediate as nextTurn } from "node:timers/promises";

import { whenLetGo } from "../src/file-in-use.ts";

const TRIES = 8;

/** A step that is let through after `refusals`, and how often it was tried. */
function step(name: string, refusals: number) {
  const seen = { tries: 0 };
  const run = () =>
    whenLetGo(name, () => {
      if ((seen.tries += 1) <= refusals) throw Object.assign(new Error("EBUSY: open"), { code: "EBUSY" });
      return name;
    }, TRIES);
  return { seen, run };
}

describe("steps that other programs hold up", () => {
  it("wait each for itself as long as they are let through", () => {
    for (const name of ["a", "b", "c"]) {
      const { seen, run } = step(name, TRIES);
      assert.deepEqual([run(), seen.tries], [name, TRIES + 1]);
    }
  });

  it("wait half as long after each one that was not, and never less than a second try", async () => {
    const held = ["d", "e", "f", "g", "h", "i"].map((name) => step(name, Infinity));
    const tries = () => held.map(({ seen }) => seen.tries);
    for (const { run } of held) assert.throws(run, { code: "EBUSY" });
    assert.deepEqual(tries(), [9, 5, 3, 2, 2, 2]);
    // One that is held for a moment gets through behind all of these.
    assert.equal(step("j", 1).run(), "j");
    // Others had their turn: what had its wait gets one try, and a new one waits as long as the first.
    await nextTurn();
    for (const { run } of held) assert.throws(run, { code: "EBUSY" });
    assert.deepEqual(tries(), [10, 6, 4, 3, 3, 3]);
    assert.equal(step("k", TRIES).run(), "k");
  });

  it("get their second try behind any number that were not let through", async () => {
    await nextTurn();
    const wait = Atomics.wait;
    // Without the naps: a thousand of them take half a minute.
    Atomics.wait = () => "timed-out";
    try {
      for (let n = 0; n < 1_100; n += 1) assert.throws(step(`m${n}`, Infinity).run, { code: "EBUSY" });
      assert.equal(step("n", 1).run(), "n");
    } finally {
      Atomics.wait = wait;
    }
  });

  it("have their wait again once they were let through", async () => {
    await nextTurn();
    const { seen, run } = step("l", TRIES + 2);
    assert.throws(run, { code: "EBUSY" });
    assert.throws(run, { code: "EBUSY" });
    assert.deepEqual([run(), seen.tries], ["l", TRIES + 3]);
    await nextTurn();
    seen.tries = 2;
    assert.deepEqual([run(), seen.tries], ["l", TRIES + 3]);
  });
});
