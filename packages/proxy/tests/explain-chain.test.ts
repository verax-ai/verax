import { strict as assert } from "node:assert";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";

import { explain } from "../src/explain.ts";
import { inputsLogFor } from "../src/inputs.ts";
import { CLASSIC_PROFILE } from "../src/signing-profile.ts";
import type { Ledger, LedgerEffect } from "../src/types.ts";
import { runGoldenScenario } from "./golden-scenario.ts";

/** A read-only ledger over records and effect rows as given, a tampered signature included. */
function recordedLedger(decisions: SignedDecisionRecord[], effects: LedgerEffect[]): Ledger {
  return {
    signingProfile: () => CLASSIC_PROFILE,
    appendDecisionChained: async () => {
      throw new Error("read-only");
    },
    appendEffect: async () => {
      throw new Error("read-only");
    },
    decisions: async () => [...decisions],
    effects: async () => [...effects],
    lastDecisionHash: async () => {
      const last = decisions.at(-1);
      return last ? decisionRecordHash(last) : null;
    },
    exportExtract: async () => {
      throw new Error("read-only");
    },
  };
}

function flipCoseHex(hex: string): string {
  const last = hex.slice(-1);
  const flipped = last === "0" ? "1" : "0";
  return `${hex.slice(0, -1)}${flipped}`;
}

describe("3 ancestor chain break is visible on later refs", () => {
  it("explain(n3) after n2 signature flip is receipt-chain-break at n2; n1 stays clean", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-chain-break-"));
    const golden = await runGoldenScenario(dir);
    const decisions = await golden.decisions();
    const effects = await golden.effects();
    const n2 = decisions.find((d) => d.claims.ref === "n2");
    assert.ok(n2);
    n2.coseHex = flipCoseHex(n2.coseHex);
    // The seam signs every record it writes, so the flipped record reaches
    // explain through a ledger that only this test builds.
    const ledger = recordedLedger(decisions, effects);
    const srcInputs = inputsLogFor(golden);
    const dstInputs = inputsLogFor(ledger);
    for (const d of decisions) {
      const ref = d.claims.ref;
      if (!ref) continue;
      const doc = await srcInputs.get(ref);
      if (doc) await dstInputs.append(ref, doc);
    }

    const n3 = await explain(ledger, "n3");
    assert.deepEqual(
      {
        code: n3.finding.code,
        balanced: n3.balanced,
        intact: n3.chain.intact,
        breakAt: n3.chain.breakAt,
      },
      {
        code: "receipt-chain-break",
        balanced: false,
        intact: false,
        breakAt: "n2",
      },
    );
    assert.equal(n3.finding.detail?.includes("n2"), true, n3.finding.detail ?? "");

    const n1 = await explain(ledger, "n1");
    assert.deepEqual(
      { code: n1.finding.code, balanced: n1.balanced, intact: n1.chain.intact, breakAt: n1.chain.breakAt },
      { code: null, balanced: true, intact: true, breakAt: null },
    );
  });
});
