import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { matchCanary } from "../src/canary.ts";

const value = "vx_live_0123456789abcdefghijklmnop";
const canaries = [{ id: "c1", value }];
const nested = (depth: number, leaf: string): unknown => JSON.parse(`${"[".repeat(depth)}${leaf}${"]".repeat(depth)}`);

describe("the canary check on a deeply nested value", () => {
  it("takes time by the size of the value and not by the square of its depth", () => {
    // About 1 MB, the largest body the door takes. A copy of the path at each level took 41 s at 80,000 levels.
    const from = performance.now();
    assert.equal(matchCanary({ x: nested(500_000, "0") }, canaries, "memory.put"), "too-wide");
    const took = performance.now() - from;
    assert.ok(took < 5_000, `${Math.round(took)} ms`);
  });

  it("still finds a canary there, and names the way to one that a person can follow", () => {
    const found = (args: Record<string, unknown>) => matchCanary(args, canaries, "memory.put");
    assert.deepEqual(found({ x: nested(100_000, `"${value}"`) }), { id: "c1", where: "arguments", subject: "memory.put" });
    assert.deepEqual(found({ x: nested(31, `"${value}"`) }), { id: "c1", where: `arguments.x${".0".repeat(31)}`, subject: "memory.put" });
    assert.deepEqual(found({ x: nested(32, `"${value}"`) }), { id: "c1", where: "arguments", subject: "memory.put" }, "one step more");
    assert.deepEqual(found({ a: [{ b: "no" }, { b: value }], c: 1 }), { id: "c1", where: "arguments.a.1.b", subject: "memory.put" });
  });
});
