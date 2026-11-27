import { strict as assert } from "node:assert";
import { describe, it } from "node:test";
import { CANARY_CHECK_BOUND_MS, matchCanary, type CanaryNeedle } from "../src/canary.ts";

/**
 * The check a call runs before the tool. The ledger append is not in this
 * figure: it is the same with or without canaries, and it is larger than the
 * compare. 50 canaries, about 4 KiB of argument text, one unrelated base64
 * token so the decoder runs. Median of 50 calls after a warmup.
 */
describe("canary check cost", () => {
  it(`adds no more than ${CANARY_CHECK_BOUND_MS} ms to a call`, () => {
    const canaries: CanaryNeedle[] = Array.from({ length: 50 }, (_, index) => ({
      id: `cny_${index.toString(16).padStart(16, "0")}`,
      value: `sk-CanaryPerf${index.toString(16).padStart(4, "0")}${"x".repeat(36)}`,
    }));
    const noise = Buffer.from("unrelated token text!!", "utf8").toString("base64");
    const args = { text: `${"lorem ".repeat(700)}${noise}` };
    for (let i = 0; i < 20; i += 1) matchCanary(args, canaries, "message.send");
    const samples: number[] = [];
    for (let i = 0; i < 50; i += 1) {
      const started = performance.now();
      const hit = matchCanary(args, canaries, "message.send");
      samples.push(performance.now() - started);
      assert.equal(hit, null);
    }
    samples.sort((a, b) => a - b);
    const median = samples[Math.floor(samples.length / 2)]!;
    console.log(`canary-check median_ms=${median.toFixed(3)} bound_ms=${CANARY_CHECK_BOUND_MS} n=50`);
    assert.ok(median <= CANARY_CHECK_BOUND_MS, `median ${median.toFixed(3)} ms exceeds ${CANARY_CHECK_BOUND_MS} ms`);
  });
});
