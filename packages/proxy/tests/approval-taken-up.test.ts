// A call that an operator approved runs when its caller comes back for it. Until
// then the ledger holds an allow without an effect, and so it does when the
// effect row of a call that ran was taken out. What tells the two apart is a
// record of its own on the chain, signed before the tool starts: the approval
// was taken up. Without one the call never started, however long ago it was
// approved.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";

import { approvePending } from "../src/approvals.ts";
import { explain } from "../src/explain.ts";
import { markStarted } from "../src/in-flight-log.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import { CLASSIC_PROFILE } from "../src/signing-profile.ts";
import { recordTakeUp } from "../src/take-up.ts";
import type { Ledger, Principal } from "../src/types.ts";
import { verifyLedger } from "../src/verify-ledger.ts";
import { asDecisionFixture } from "../../../tests/signing-observe-decision.mjs";
import { EFFECT_SIGNER, RECORD_SIGNER } from "./helpers.ts";

const MINUTE = 60_000;
const DAY = 86_400_000;
const realOpen = ledgerFs.open;
const eio = () => Object.assign(new Error("EIO: i/o error"), { code: "EIO" });

/** Lines for a file whose path ends like this are refused, `times` times. */
function refuse(path: RegExp, times = Infinity): void {
  let left = times;
  ledgerFs.open = (async (file: string, flags: string) => {
    if (flags === "a" && path.test(file.replaceAll("\\", "/")) && left > 0) {
      left -= 1;
      throw eio();
    }
    return realOpen(file, flags);
  }) as typeof realOpen;
}
const healed = (): void => {
  ledgerFs.open = realOpen;
};
afterEach(healed);

const POLICY = loadPolicy({
  version: 1,
  default: "deny",
  rules: [
    { id: "get", tool: "memory.get", requires: ["verax:read"], text: "Reads are allowed." },
    { id: "put", tool: "memory.put", requires: ["verax:read"], mode: "approve", text: "A write waits for the operator." },
    {
      id: "pay",
      tool: "spend",
      requires: ["verax:read"],
      mode: "approve",
      text: "A payment waits for the operator.",
      spend: { currency: "TRY", maxAmountMinor: 5_000, payees: ["shop"], dailyMaxMinor: 6_000 },
    },
  ],
});

/** A ledger whose operator allows do not say that their use is recorded, as those signed before 0.14.0. */
function asBefore(ledger: FileLedger): Ledger {
  const plain = (writer: Pick<Ledger, "appendDecisionChained">): Ledger["appendDecisionChained"] => (profile, entry, build) => {
    const { takeUp: _, ...approver } = entry.inputs.approver!;
    const inputs = { ...entry.inputs, approver };
    const inputsHash = profile.digest(inputs);
    return asDecisionFixture(() =>
      writer.appendDecisionChained(profile, { ...entry, inputs, inputsHash }, (own) => ({ ...build(own), inputsHash })),
    );
  };
  return new Proxy(ledger, {
    get(target, name) {
      if (name === "appendDecisionChained") return plain(target);
      if (name === "exclusive") {
        const exclusive: FileLedger["exclusive"] = (work) =>
          target.exclusive((writer) => work({ ...writer, appendDecisionChained: plain(writer) }));
        return exclusive;
      }
      const value = Reflect.get(target, name, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function world(who: Partial<Principal> = {}) {
  const dir = mkdtempSync(join(tmpdir(), "verax-taken-up-"));
  let ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  let at = 1_700_000_000_000;
  let nonce = 0;
  const now = () => (at += 1);
  let whileChecking = (): void => {};
  const ran: { ref: unknown; lastReason: string | undefined; ok: boolean; deferred: string[] }[] = [];
  const open = () =>
    createProxy({
      policy: POLICY,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now,
      nonce: () => `n-${(nonce += 1)}`,
      // Asked while the call is being checked, after the first look at the halt switch.
      modelIdentity: async () => {
        whileChecking();
        return null;
      },
      inner: async (call) => {
        // What the ledger says at the moment the tool runs.
        const { ok, effectsDeferred: deferred } = await verifyLedger(dir);
        ran.push({ ref: call.arguments.id, lastReason: (await ledger.decisions()).at(-1)?.claims.reasonCode, ok, deferred });
        return { content: [{ type: "text", text: "done" }], isError: false };
      },
    });
  let proxy = open();
  const call = async (name: string, args: Record<string, unknown>): Promise<string> => {
    const { content } = await proxy.call({ name, arguments: args }, { brain: "owner", scopes: new Set(["verax:read"]), ...who });
    return content.map((part) => ("text" in part ? part.text : part.type)).join();
  };
  const path = (file: string) => join(dir, file);
  const lines = (file: string) => readFileSync(path(file), "utf8").split("\n").filter(Boolean);
  const w = {
    ran,
    lines,
    later: (ms: number) => (at += ms),
    get: (ref: string) => call("memory.get", { id: ref, _ref: ref }),
    put: () => call("memory.put", { id: "held", body: "b", _ref: "held" }),
    pay: () => call("spend", { amountMinor: 1_000, currency: "TRY", payee: "shop", reference: "r", _ref: "pay" }),
    approve: (ref = "held", on: Ledger = ledger) =>
      approvePending({
        ledger: on,
        now,
        nonce: () => `allow-${ref}`,
        ref,
        approverId: "op",
        via: "cli",
        policyHash: POLICY.hash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      }),
    approveAsBefore: () => w.approve("held", asBefore(ledger)),
    /** Signs once more that the approval was used. */
    useAgain: () =>
      recordTakeUp({
        ledger,
        inputsLog: proxy.inputsLog,
        profile: CLASSIC_PROFILE,
        policyHash: POLICY.hash,
        ref: "again",
        principal: { brain: "owner", scopes: [] },
        takeUp: { allow: "allow-held", hold: "held" },
        timestampMs: now(),
      }),
    haltWhileChecking: () => (whileChecking = () => writeFileSync(path("halted"), "1\n")),
    forgetStart: () => rmSync(path("in-flight"), { recursive: true }),
    /** What 0.13.1 leaves of a call that was started and did not end: this mark alone. */
    leaveStart: () => assert.equal(markStarted(dir, "held", "memory.put"), true),
    /** The body stops, somebody may touch its files, and it starts again. */
    async restart(meanwhile?: () => void): Promise<void> {
      await ledger.close();
      meanwhile?.();
      ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      proxy = open();
    },
    change(file: string, which: (row: Record<string, any>) => boolean, how: (row: Record<string, any>) => void): void {
      const changed = lines(file).map((line) => {
        const row = JSON.parse(line);
        if (which(row)) how(row);
        return JSON.stringify(row);
      });
      writeFileSync(path(file), changed.map((line) => `${line}\n`).join(""));
    },
    /** Takes rows out of a signed file, and the unsigned index that would name them with it. */
    drop(file: string, which: (row: Record<string, any>) => boolean): void {
      writeFileSync(path(file), lines(file).filter((line) => !which(JSON.parse(line))).map((line) => `${line}\n`).join(""));
      rmSync(path("index.jsonl"), { force: true });
    },
    lastRef: async () => (await ledger.decisions()).at(-1)!.claims.ref!,
    takenUp: async () => (await ledger.decisions()).filter((d) => d.claims.reasonCode === "approval-taken-up").map((d) => d.claims),
    effect: async (ref: string) => (await ledger.effects()).filter((e) => e.row.ref === ref).map((e) => e.row.effectClass),
    async explain(ref: string): Promise<{ balanced: boolean; code: string | null }> {
      const { balanced, finding } = await explain(ledger, ref);
      return { balanced, code: finding.code };
    },
    whole: () => verifyLedger(dir),
    async verify(): Promise<{ ok: boolean; problems: string[]; unused: string[] | undefined }> {
      const { ok, problems, approvalsUnused } = await verifyLedger(dir);
      return { ok, problems, unused: approvalsUnused };
    },
    inputsOf: (ref: string) => lines("inputs.jsonl").map((line) => JSON.parse(line)).find((row) => row.ref === ref)?.inputs,
    /** Asks a ledger that is read again from its files. */
    async reread<T>(ask: (ref: string) => Promise<T>, ref: string): Promise<T> {
      ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      try {
        return await ask(ref);
      } finally {
        await ledger.close();
      }
    },
    close: () => ledger.close(),
  };
  return w;
}

const FINE = { ok: true, problems: [], unused: undefined };

describe("an approval and the call it is for", () => {
  it("is no problem while nobody came back for the call, however long ago it was approved", async () => {
    const w = world();
    assert.equal(await w.put(), "deferred:approval-required:held");
    assert.deepEqual(await w.approve(), { ok: true, allowRef: "allow-held" });
    // No allow on this ledger expects an effect row, so none is said to be missing one.
    assert.equal((await w.whole()).completeness.source, "no-allows");
    for (const wait of [30 * MINUTE, 2 * DAY, 30 * DAY]) {
      w.later(wait);
      assert.equal(await w.get(`other-${wait}`), "done");
      assert.deepEqual(await w.verify(), { ...FINE, unused: ["allow-held"] });
    }
    // Too late now. The caller is told so, and nothing ran.
    assert.match(await w.put(), /^denied:expired:/);
    w.later(30 * MINUTE);
    await w.get("last");
    assert.deepEqual([await w.verify(), await w.takenUp()], [{ ...FINE, unused: ["allow-held"] }, []]);
    assert.ok(!w.ran.some((run) => run.ref === "held"));
    await w.close();
  });

  it("is on the chain as taken up before the tool starts, once, with who came back for it", async () => {
    const w = world();
    await w.put();
    await w.approve();
    w.later(30 * MINUTE);
    assert.equal(await w.put(), "done");
    // Its effect is expected from now on, not from the time of the approval.
    assert.deepEqual(w.ran, [{ ref: "held", lastReason: "approval-taken-up", ok: true, deferred: ["allow-held"] }]);
    // The call made again gets what is on record. Nothing more is taken up.
    assert.equal(await w.put(), "allowed:allow-held");
    const [row, ...more] = await w.takenUp();
    assert.deepEqual(more, []);
    assert.deepEqual(
      [row!.decider, row!.subject, row!.effectClass, row!.decision, row!.effectHash],
      ["verax-proxy", "verax.approval", "verax.control", "deny", null],
    );
    const inputs = w.inputsOf(row!.ref!);
    assert.deepEqual([inputs.principal.brain, inputs.takeUp], ["owner", { allow: "allow-held", hold: "held" }]);
    assert.deepEqual(await w.verify(), FINE);
    await w.close();
  });

  it("names a call that ran when its effect row is taken out, also after the body started again", async () => {
    const w = world();
    await w.put();
    await w.approve();
    await w.put();
    await w.restart(() => {
      w.drop("effects.jsonl", (row) => row.row.ref === "allow-held");
      w.drop("evidence-copy/effects.jsonl", (row) => row.row.ref === "allow-held");
    });
    for (const wait of [30 * MINUTE, 2 * DAY]) {
      w.later(wait);
      await w.get(`other-${wait}`);
      await w.put();
      assert.deepEqual((await w.verify()).problems, ["decision-without-effect allow-held"]);
    }
    await w.close();
  });

  it("does not start a call twice when its end is not on record: not without its start mark, and not past its time", async () => {
    const w = world();
    await w.put();
    await w.approve();
    refuse(/\/effects\.jsonl$/);
    assert.equal(await w.put(), "effect-unrecorded:allow-held");
    // The body ended before the disk took the row, and the mark beside the ledger is gone. The chain still says that
    // the call was started.
    await w.restart(() => {
      healed();
      w.forgetStart();
    });
    for (const wait of [0, 30 * MINUTE, 2 * DAY]) {
      w.later(wait);
      assert.match(await w.put(), /^denied:outcome-unknown:/);
    }
    assert.equal(w.ran.length, 1);
    assert.deepEqual([(await w.takenUp()).length, (await w.verify()).problems], [1, ["decision-without-effect allow-held"]]);
    await w.close();
  });

  it("takes the mark that 0.13.1 left for a start, also past the time of the approval", async () => {
    const w = world();
    await w.put();
    await w.approve();
    await w.restart(w.leaveStart);
    for (const wait of [0, 30 * MINUTE, 2 * DAY]) {
      w.later(wait);
      assert.match(await w.put(), /^denied:outcome-unknown:/);
    }
    assert.deepEqual([w.ran.length, (await w.takenUp()).length], [0, 0]);
    await w.close();
  });

  it("says that the outcome is unknown also where an earlier release called the started call expired", async () => {
    const w = world();
    await w.put();
    await w.approve();
    w.later(2 * DAY);
    assert.match(await w.put(), /^denied:expired:/);
    await w.restart(w.leaveStart);
    for (const wait of [0, 2 * DAY]) {
      w.later(wait);
      assert.match(await w.put(), /^denied:outcome-unknown:/);
    }
    assert.deepEqual([w.ran.length, (await w.verify()).problems], [0, []]);
    await w.close();
  });

  it("starts one call for callers that come back together", async () => {
    const w = world();
    await w.put();
    await w.approve();
    const answers = await Promise.all(Array.from({ length: 8 }, () => w.put()));
    assert.deepEqual([w.ran.length, (await w.takenUp()).length], [1, 1]);
    assert.ok(answers.every((answer) => answer === "done" || answer === "allowed:allow-held"), answers.join());
    assert.deepEqual(await w.verify(), FINE);
    await w.close();
  });

  it("names an approval that two records say was taken up", async () => {
    const w = world();
    await w.put();
    await w.approve();
    await w.put();
    await w.useAgain();
    assert.deepEqual((await w.verify()).problems, ["approval-taken-up-twice allow-held"]);
    await w.close();
  });

  it("is used under the rules of today when it was given by an earlier version", async () => {
    for (const used of [true, false]) {
      const w = world();
      await w.put();
      assert.deepEqual(await w.approveAsBefore(), { ok: true, allowRef: "allow-held" });
      assert.equal(w.inputsOf("allow-held").approver.takeUp, undefined);
      w.later(30 * MINUTE);
      if (used) assert.equal(await w.put(), "done");
      await w.get("other");
      // Only an allow that says its use is recorded can be told from one whose effect is gone.
      const problems = used ? [] : ["decision-without-effect allow-held"];
      assert.deepEqual([(await w.takenUp()).length, await w.verify()], [used ? 1 : 0, { ...FINE, ok: used, problems }]);
      await w.close();
    }
  });

  it("is found again for a caller that a token names, under the ref that caller has", async () => {
    const w = world({ iss: "https://issuer.example", tenant: "acme", jti: "t-1" });
    assert.equal(await w.put(), "deferred:approval-required:held");
    const held = await w.lastRef();
    assert.notEqual(held, "held");
    assert.deepEqual(await w.approve(held), { ok: true, allowRef: `allow-${held}` });
    assert.deepEqual([await w.explain(`allow-${held}`), await w.verify()], [
      { balanced: true, code: null },
      { ...FINE, unused: [`allow-${held}`] },
    ]);
    assert.equal(await w.put(), "done");
    assert.equal((await w.takenUp()).length, 1);
    assert.deepEqual([await w.explain(`allow-${held}`), await w.verify()], [{ balanced: true, code: null }, FINE]);
    await w.close();
  });

  it("breaks the chain when the record that it was taken up goes too", async () => {
    const w = world();
    await w.put();
    await w.approve();
    await w.put();
    await w.get("next");
    await w.close();
    w.drop("effects.jsonl", (row) => row.row.ref === "allow-held");
    w.drop("decisions.jsonl", (row) => row.claims.reasonCode === "approval-taken-up");
    const { ok, problems } = await w.verify();
    assert.equal(ok, false);
    assert.ok(problems.some((p) => /chain|broken/.test(p)), problems.join("\n"));
  });

  it("is not called unused when the inputs row of its record goes too", async () => {
    const w = world();
    await w.put();
    await w.approve();
    await w.put();
    w.later(30 * MINUTE);
    await w.get("next");
    await w.close();
    w.drop("effects.jsonl", (row) => row.row.ref === "allow-held");
    w.drop("inputs.jsonl", (row) => row.inputs.takeUp !== undefined);
    const { ok, problems, unused } = await w.verify();
    assert.deepEqual([ok, unused, problems[0]], [false, undefined, "decision-without-effect allow-held"]);
    assert.match(problems[1]!, /^inputs row missing: /);
  });

  it("names an effect of a call that no record says was taken up", async () => {
    const w = world();
    await w.put();
    await w.approve();
    await w.put();
    await w.close();
    // The last decision, so the chain holds without it.
    w.drop("decisions.jsonl", (row) => row.claims.reasonCode === "approval-taken-up");
    assert.deepEqual((await w.verify()).problems.filter((p) => /take-up/.test(p)), ["effect-without-take-up allow-held"]);
  });

  it("keeps the approval when the record cannot be written, and runs the call when it can", async () => {
    const w = world();
    await w.put();
    await w.approve();
    refuse(/\/decisions\.jsonl$/);
    await assert.rejects(w.put(), /EIO/);
    healed();
    assert.deepEqual([w.ran, await w.takenUp(), await w.effect("allow-held")], [[], [], []]);
    assert.equal(await w.put(), "done");
    assert.equal((await w.takenUp()).length, 1);
    assert.deepEqual(await w.verify(), FINE);
    await w.close();
  });

  it("is closed and not called used when the body is halted while the call is checked", async () => {
    const w = world();
    await w.put();
    await w.approve();
    w.haltWhileChecking();
    assert.equal(await w.put(), "denied:halted:allow-held");
    assert.deepEqual([w.ran, await w.takenUp(), await w.effect("allow-held")], [[], [], ["memory.put:halted"]]);
    assert.deepEqual(await w.verify(), FINE);
    await w.close();
  });

  it("says that the call did not run when the disk refuses what goes with the record", async () => {
    const w = world();
    await w.put();
    await w.approve();
    refuse(/\/evidence-copy\/decisions\.jsonl$/);
    await assert.rejects(w.put(), /EIO/);
    healed();
    assert.deepEqual([w.ran, await w.effect("allow-held")], [[], ["memory.put:halted"]]);
    assert.equal(await w.put(), "denied:not-run-halted:allow-held");
    w.later(DAY);
    assert.deepEqual(await w.verify(), FINE);
    await w.close();
  });

  it("closes the approval of a payment whose row the disk refused", async () => {
    const w = world();
    await w.pay();
    refuse(/\/approvals\.jsonl$/, 1);
    await assert.rejects(w.approve("pay"), /EIO/);
    assert.deepEqual(await w.effect("allow-pay"), ["spend:halted"]);
    assert.match(await w.pay(), /^denied:not-run-halted:/);
    w.later(30 * MINUTE);
    await w.get("other");
    assert.deepEqual(await w.verify(), FINE);
    await w.close();
  });

  it("has nothing to take up in a payment: its effect goes with its approval", async () => {
    const w = world();
    await w.pay();
    await w.approve("pay");
    assert.equal(await w.pay(), "allowed:allow-pay");
    assert.deepEqual([await w.takenUp(), await w.verify()], [[], FINE]);
    // Taken out, the row is missed, as it always was.
    w.later(30 * MINUTE);
    await w.get("other");
    await w.close();
    w.drop("effects.jsonl", (row) => row.row.ref === "allow-pay");
    assert.deepEqual((await w.verify()).problems, ["decision-without-effect allow-pay"]);
  });

  it("is explained as verify has it, and not by what a changed record says", async () => {
    const isTakeUp = (row: Record<string, any>) => row.claims.reasonCode === "approval-taken-up";
    const isEffect = (row: Record<string, any>) => row.row.ref === "allow-held";
    const fine = { balanced: true, code: null };
    const missing = { balanced: false, code: "decision-without-effect" };
    const cases: [string, (w: ReturnType<typeof world>) => void, { balanced: boolean; code: string | null }][] = [
      ["as it was written", () => {}, fine],
      ["the effect row is gone", (w) => w.drop("effects.jsonl", isEffect), missing],
      [
        "the record of the take-up is gone too",
        (w) => {
          w.drop("effects.jsonl", isEffect);
          w.drop("decisions.jsonl", isTakeUp);
        },
        missing,
      ],
      [
        "the record of the take-up says something else",
        (w) => {
          w.drop("effects.jsonl", isEffect);
          w.change("decisions.jsonl", isTakeUp, (row) => (row.claims.reasonCode = "expired"));
        },
        missing,
      ],
    ];
    for (const [name, change, expected] of cases) {
      const w = world();
      await w.put();
      await w.approve();
      assert.deepEqual(await w.explain("allow-held"), fine, "nobody came back yet");
      await w.put();
      await w.get("later");
      const [used] = await w.takenUp();
      assert.deepEqual(await w.explain(used!.ref!), fine);
      const before = await w.explain("allow-held");
      assert.deepEqual(before, fine);
      await w.close();
      change(w);
      assert.deepEqual(await w.reread((ref) => w.explain(ref), "allow-held"), expected, name);
    }
  });
});
