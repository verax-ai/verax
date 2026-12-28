import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { MemoryInputsLog } from "../../../packages/proxy/src/inputs.ts";
import { MemoryLedger } from "../../../packages/proxy/src/ledger.ts";
import { CLASSIC_PROFILE } from "../../../packages/proxy/src/signing-profile.ts";
import { isTakeUp as proxyIsTakeUp, recordTakeUp } from "../../../packages/proxy/src/take-up.ts";
import { RECORD_SIGNER } from "../../../packages/proxy/tests/helpers.ts";
import { chainFor, layTape, recordHealth } from "../src/blackbox/recorder.ts";
import type { RailAction, RailDecision, RailInputs } from "../src/rail/types.ts";
import { filterActions } from "../src/records/filter.ts";
import { recordLine } from "../src/records/line.ts";
import { countRecords } from "../src/records/summary.ts";
import { isTakeUp } from "../src/records/take-up.ts";

const here = dirname(fileURLToPath(import.meta.url));
const words = (lang: string) =>
  JSON.parse(readFileSync(join(here, "..", "src", "copy", `${lang}.json`), "utf8")) as Record<string, string>;
const en = words("en");
const tr = words("tr");

const principal = { brain: "agent-1", scopes: [] };

function row(
  ref: string,
  decision: "allow" | "deny" | "defer",
  reasonCode: string,
  inputs: Partial<RailInputs> = {},
): RailAction {
  const claims = {
    subject: "memory.put",
    effectClass: "memory.put",
    decision,
    reasonCode,
    timestampMs: 5,
    decider: "verax-proxy",
    ref,
    policyHash: "a".repeat(64),
    effectHash: null,
  };
  return { record: { claims }, effect: null, rule: null, finding: null, inputs: { principal, inputs: [], ...inputs } };
}

const approver = { id: "op-1", via: "cli", resolves: "held-1", takeUp: "recorded" as const };
const held = row("held-1", "defer", "approval-required");
const allow = row("allow-1", "allow", "approved-by-operator", { approver });
const refused = row("no-1", "deny", "scope-missing");

describe("the record that an approval was used", () => {
  let used: RailAction;

  before(async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const inputsLog = new MemoryInputsLog();
    await recordTakeUp({
      ledger,
      inputsLog,
      profile: CLASSIC_PROFILE,
      policyHash: "a".repeat(64),
      ref: "used-1",
      principal,
      takeUp: { allow: "allow-1", hold: "held-1" },
      timestampMs: 9,
    });
    const [record] = await ledger.decisions();
    const inputs = (await inputsLog.get("used-1")) as unknown as RailInputs;
    used = { record: record as RailDecision, effect: null, rule: null, finding: null, inputs };
  });

  it("is the one the proxy writes, and nothing close to it", () => {
    const { claims } = used.record;
    const others = [
      { ...claims, effectClass: "verax.approval" },
      { ...claims, subject: "verax.halt" },
      { ...claims, reasonCode: "expired" },
      refused.record.claims,
    ];
    for (const [i, other] of [claims, ...others].entries()) {
      assert.equal(isTakeUp({ ...used, record: { claims: other } }), i === 0, JSON.stringify(other));
      assert.equal(proxyIsTakeUp(other), i === 0);
    }
  });

  it("is not counted as a refusal", () => {
    const rows = [used, refused, allow, held];
    assert.deepEqual(countRecords(rows, [], null), { decisions: 4, denied: 1, pending: 0, unmatched: null });
    assert.equal(recordHealth(rows, []).denied, 1);
  });

  it("has a name of its own in the list, in the filter and on the tape", () => {
    const line = recordLine(en, used);
    assert.equal(line.kind, "used");
    assert.match(line.outcome, /^Approval used/);
    assert.match(recordLine(tr, used).outcome, /^Onay kullanıldı/);
    assert.deepEqual(filterActions([used, refused], [], { kind: "deny" }), [refused]);
    assert.deepEqual(filterActions([used, refused], [], { kind: "used" }), [used]);
    assert.deepEqual(layTape([refused, used]).marks.map((mark) => mark.decision), ["deny", "used"]);
  });

  it("does not say of the call it is for that it was refused or never ran", () => {
    const links = chainFor(used, [used, allow, held], []);
    assert.deepEqual(
      links.map(({ id, state, say, code }) => [id, state, say, code]),
      [
        ["request", "done", "request.used", null],
        ["decision", "done", "decision.used", null],
        ["approval", "done", "approval.done", "allow-1"],
      ],
    );
  });

  it("tells an approval nobody came back for from one that was used and has no result", () => {
    const effectOf = (rows: RailAction[], of: RailAction) => {
      const { state, say } = chainFor(of, rows, []).find((link) => link.id === "effect")!;
      return [state, say];
    };
    assert.deepEqual(effectOf([allow, held], allow), ["waiting", "effect.open"]);
    assert.deepEqual(effectOf([used, allow, held], allow), ["missing", "effect.none"]);
    // An older body does not say whether anybody came back.
    const older = row("allow-1", "allow", "approved-by-operator", { approver: { id: "op-1", via: "cli", resolves: "held-1" } });
    assert.deepEqual(effectOf([older, held], older), ["missing", "effect.none"]);
  });

  it("has every line it says in both languages", () => {
    for (const key of ["status.used", "outcome.deny approval-taken-up", "rec.legend.used", "rec.say.request.used", "rec.say.decision.used", "rec.say.effect.open"]) {
      assert.ok(en[key], `en ${key}`);
      assert.ok(tr[key], `tr ${key}`);
    }
  });
});
