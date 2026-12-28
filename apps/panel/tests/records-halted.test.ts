import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { chainFor } from "../src/blackbox/recorder.ts";
import { spendFields } from "../src/records/spend.ts";
import { kindOf, statusWord } from "../src/records/line.ts";
import type { RailAction } from "../src/rail/types.ts";

const here = dirname(fileURLToPath(import.meta.url));
const en = JSON.parse(readFileSync(join(here, "..", "src", "copy", "en.json"), "utf8")) as Record<string, string>;
const tr = JSON.parse(readFileSync(join(here, "..", "src", "copy", "tr.json"), "utf8")) as Record<string, string>;

function haltedAllow(): RailAction {
  return {
    record: {
      claims: {
        subject: "memory.get",
        decision: "allow",
        reasonCode: "rule",
        timestampMs: 1,
        decider: "verax-proxy",
        ref: "halt-1",
        policyHash: "f7",
        effectHash: "ed",
      },
    },
    effect: {
      row: {
        ref: "halt-1",
        effectClass: "memory.get:halted",
        effectHash: "ed",
        timestampMs: 2,
      },
    },
    rule: { id: "get", tool: "memory.get", text: "read" },
    finding: null,
  };
}

describe("panel :halted is its own outcome", () => {
  it("kindOf and statusWord name halted in every language", () => {
    const action = haltedAllow();
    assert.equal(kindOf(action), "halted");
    assert.equal(statusWord(en, "halted"), en["status.halted"]);
    assert.equal(statusWord(tr, "halted"), tr["status.halted"]);
    assert.notEqual(en["status.halted"], tr["status.halted"]);
    assert.notEqual(en["rec.say.effect.halted"], tr["rec.say.effect.halted"]);
    assert.match(tr["rec.say.effect.halted"], /çalışmadı|durduruldu/);
  });

  it("the chain says the tool did not run because it was halted", () => {
    const action = haltedAllow();
    const links = chainFor(action, [action], []);
    const effect = links.find((link) => link.id === "effect");
    assert.equal(effect?.say, "effect.halted");
    assert.equal(effect?.state, "stopped");
    assert.notEqual(effect?.say, "effect");
  });
});

describe("a refusal that closes a held call", () => {
  it("does not say that a call never ran that was approved and started, and whose end is not on record", () => {
    const held = haltedAllow();
    const action: RailAction = {
      ...held,
      record: { claims: { ...held.record.claims, decision: "deny", reasonCode: "outcome-unknown" } },
      effect: null,
      inputs: { principal: { brain: "agent-1", scopes: [] }, inputs: [], approver: { id: "verax-proxy", via: "proxy", resolves: "d-1" } },
    };
    const said = (rows: RailAction[]) => chainFor(action, rows, []).slice(3).map(({ id, say, state, detail }) => [id, say, state, detail]);
    const first = (decision: "allow" | "defer"): RailAction => ({ ...held, record: { claims: { ...held.record.claims, ref: "d-1", decision } } });
    const effect = ["effect", "effect.unknown", "missing", null];
    assert.deepEqual(said([action, first("defer")]), [["approval", "approval.done", "done", null], effect]);
    // A rule let that call through, or its row is not here: nobody is said to have approved it.
    assert.deepEqual(said([action, first("allow")]), [effect]);
    assert.deepEqual(said([action]), [effect]);
    for (const copy of [en, tr]) assert.ok(copy["rec.say.effect.unknown"]);
  });

  it("is not drawn as an approval, whoever the record names", () => {
    for (const [reasonCode, say] of [["expired", "approval.expired"], ["tenant-mismatch", "approval.refused"]] as const) {
      const held = haltedAllow();
      const action: RailAction = {
        ...held,
        record: { claims: { ...held.record.claims, subject: "spend", decision: "deny", reasonCode } },
        effect: null,
        inputs: { principal: { brain: "agent-1", scopes: [] }, inputs: [], approver: { id: "verax-proxy", via: "proxy", resolves: "d-1" } },
      };
      const link = chainFor(action, [action], []).find(({ id }) => id === "approval");
      assert.deepEqual([link?.say, link?.state, link?.detail, link?.code], [say, "stopped", null, "d-1"]);
      for (const copy of [en, tr] as Record<string, string>[]) {
        assert.ok(copy[`rec.say.${say}`]);
        assert.equal(spendFields(copy, action, [], null, "en")?.approver, copy["spend.approver.none"]);
      }
    }
  });
});
