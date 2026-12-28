import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { current, dayStart, isEmpty, NO_READINGS, todayOf, took, utcDay, waitingOf, type Readings } from "../src/overview/readings.ts";
import { checkedOf, type Checked, type NoReport } from "../src/overview/report.ts";
import { intactSays, runningSays } from "../src/overview/say.ts";

const at = 1_788_800_000_000;
const good = { ok: true, decisions: 3, effects: 1, lock: "held" };
const read = <T,>(value: T, failed: "silent" | "refused" | null = null) => ({ value, atMs: at, failed });
const all: Readings = { ...NO_READINGS, health: read(good), halt: read({ halted: false }) };
const says = (over: Partial<Readings>) => {
  const said = runningSays({ ...all, ...over });
  return `${said.tone} ${said.key}`;
};
const copy = (["en", "tr"] as const).map(
  (lang) => JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), `../src/copy/${lang}.json`), "utf8")) as Record<string, string>,
);

describe("whether it is working", () => {
  it("says yes only when the body answers, holds its ledger and is known not to be stopped", () => {
    const rows: [string, Partial<Readings>][] = [
      ["ok over.running.yes", {}],
      ["ok over.running.yes", { health: read({ ...good, lock: { held: true, pid: 1 } }) }],
      ["unknown over.asking", { health: null }],
      ["unknown over.asking", { halt: null }],
      ["bad over.running.silent", { health: read(good, "silent") }],
      ["bad over.running.refused", { health: read(good, "refused") }],
      ["bad over.running.silent", { health: { value: null, atMs: at, failed: "silent" } }],
      ["bad over.running.unsettled", { health: read({ ok: false, decisions: 3, ledgerUnsettled: true, lock: "held" }) }],
      ["attention over.running.unreadable", { health: read({ ok: false, ledgerUnreadable: "decisions.jsonl:7", lock: "free" }) }],
      ["attention over.running.noLock", { health: read({ ...good, lock: "free" }) }],
      ["attention over.running.noLock", { health: read({ ...good, lock: { held: false } }) }],
      ["attention over.running.noLock", { health: read({ ok: true, decisions: 3 }) }],
      ["attention over.running.haltUnknown", { halt: read({ halted: false }, "refused") }],
      ["attention over.running.haltUnknown", { halt: read({ halted: true }, "silent") }],
      ["bad over.running.halted", { halt: read({ halted: true }) }],
      ["bad over.running.halted", { halt: read({ halted: true }), health: null }],
      ["bad over.running.halted", { halt: read({ halted: true }), health: read(good, "refused") }],
    ];
    for (const [expected, over] of rows) {
      assert.equal(says(over), expected, JSON.stringify(over));
      for (const table of copy) assert.ok(table[expected.split(" ")[1]!], expected);
    }
  });
});

describe("whether the records are intact", () => {
  const report = (verification: unknown, headHash: unknown = "ab") => checkedOf({ headHash, verification }, "2026-12-24", at);
  const never: NoReport[] = ["busy", "closing", "too-slow", "failed", "silent"];

  it("says consistent for a report that says so, and for nothing else", () => {
    assert.deepEqual(intactSays(report({ ok: true, problems: [] }), false), { tone: "ok", key: "over.intact.consistent" });
    const others: [Checked | NoReport | null, object | null, string][] = [
      [null, good, "unknown over.intact.never"],
      [null, { ...good, decisions: 0 }, "unknown over.intact.empty"],
      [null, null, "unknown over.intact.never"],
      [report({ ok: false, problems: ["a"] }), good, "bad over.intact.notShown"],
      [report({ ok: false, problems: [] }), good, "bad over.intact.notShown"],
      // A report that says yes and names a problem has not said yes.
      [report({ ok: true, problems: ["a"] }), good, "bad over.intact.notShown"],
      [report({ ok: false, problems: ["ledger-unsettled"] }), good, "attention over.intact.unsettled"],
      [report({ ok: false, problems: ["no decisions found"] }), { ...good, decisions: 0 }, "unknown over.intact.empty"],
      // The report found nothing where the body has counted three.
      [report({ ok: false, problems: ["no decisions found"] }), good, "bad over.intact.notShown"],
      [report({ ok: false, problems: ["no decisions found", "a"] }), { ...good, decisions: 0 }, "bad over.intact.notShown"],
      [report({ ok: false, problems: ["no decisions found"] }), { ok: false, decisions: 0, ledgerUnreadable: "x:1" }, "bad over.intact.notShown"],
      ...never.map((name): [NoReport, object, string] => [name, good, `unknown over.noReport.${name}`]),
    ];
    for (const [checked, health, expected] of others) {
      const said = intactSays(checked, isEmpty(health));
      assert.equal(`${said.tone} ${said.key}`, expected);
      for (const table of copy) assert.ok(table[said.key], said.key);
    }
  });

  it("takes no answer for a report that is not one", () => {
    for (const body of [null, 1, "x", [], {}, { verification: null }, { verification: { ok: "true", problems: [] } }, { verification: { ok: true } }, { verification: { ok: true, problems: [1] } }]) {
      assert.equal(checkedOf(body, "2026-12-24", at), null, JSON.stringify(body));
    }
    assert.equal(report({ ok: true, problems: [] }, null)?.headHash, null);
  });

  it("uses the word for a good result in no other sentence of the table", () => {
    const word = [/\bconsistent\b/i, /tutarlı/i];
    copy.forEach((table, i) => {
      const with_ = Object.keys(table).filter((key) => /^(over|files|connect)\./.test(key) && word[i]!.test(table[key]!));
      assert.deepEqual(with_.sort(), ["over.intact.consistent", "over.intact.notShown"]);
    });
  });
});

describe("what a reading is worth", () => {
  it("keeps the last good answer with its age when the next attempt fails, and never as of now", () => {
    let held = took(NO_READINGS, "health", good, at);
    assert.equal(current(held.health), good);
    held = took(held, "health", "silent", at + 5_000);
    assert.deepEqual(held.health, { value: good, atMs: at, failed: "silent" });
    assert.equal(current(held.health), null);
    held = took(held, "health", "refused", at + 10_000);
    assert.deepEqual(held.health, { value: good, atMs: at, failed: "refused" });
    assert.equal(took(NO_READINGS, "halt", "silent", at).halt?.value, null);
  });

  it("remembers an empty ledger it has seen, and calls none empty that was not counted", () => {
    const empty = took(NO_READINGS, "health", { ...good, decisions: 0 }, at);
    assert.equal(empty.sawEmpty, true);
    assert.equal(took(empty, "health", good, at).sawEmpty, true);
    assert.equal(took(NO_READINGS, "health", good, at).sawEmpty, false);
    for (const health of [null, {}, { ok: false, ledgerUnreadable: "decisions.jsonl:1", decisions: 0 }]) assert.equal(isEmpty(health), false);
  });

  it("takes the totals of an answer that has them, and no zero in place of one that does not", () => {
    const body = { fromMs: 0, toMs: at, agents: [], unattributed: 0 };
    assert.equal(todayOf(body), null);
    assert.equal(todayOf({ ...body, totals: { allowed: 1, denied: 2 } } as never), null);
    assert.deepEqual(todayOf({ ...body, totals: { allowed: 1, denied: 2, deferred: 3 }, ledgerUnreadLines: 4 }), { toMs: at, allowed: 1, denied: 2, deferred: 3, unread: 4 });
  });

  it("lists what waits by what runs out first", () => {
    const held = (ref: string, over: object) => ({ ref, requestHash: "h", subject: "t", brain: "a", bound: true, status: "pending", expiresAtMs: at + 1, ...over }) as never;
    const rows = [held("late", {}), held("over", { status: "expired" }), held("done", { status: "approved" }), held("loose", { bound: false }), held("soon", { expiresAtMs: at + 0.5 })];
    assert.deepEqual(waitingOf(rows).map((r) => r.ref), ["soon", "late"]);
  });
});

describe("the reader's day", () => {
  it("begins at midnight where the reader is, also on the days that have 23 or 25 hours", () => {
    const was = process.env.TZ;
    try {
      process.env.TZ = "Europe/Berlin";
      const hours = (from: string, to: string) => (dayStart(Date.parse(to)) - dayStart(Date.parse(from))) / 3_600_000;
      assert.equal(new Date(dayStart(Date.parse("2026-03-29T12:00:00Z"))).toISOString(), "2026-03-28T23:00:00.000Z");
      assert.equal(hours("2026-03-29T12:00:00Z", "2026-03-30T12:00:00Z"), 23);
      assert.equal(hours("2026-10-25T12:00:00Z", "2026-10-26T12:00:00Z"), 25);
      assert.equal(hours("2026-12-24T12:00:00Z", "2026-12-25T12:00:00Z"), 24);
      // Half past midnight in Berlin is the day before in UTC, which is the day a report counts.
      const early = Date.parse("2026-12-23T23:30:00Z");
      assert.equal(new Date(dayStart(early)).toISOString(), "2026-12-23T23:00:00.000Z");
      assert.equal(utcDay(early), "2026-12-23");
    } finally {
      if (was === undefined) delete process.env.TZ;
      else process.env.TZ = was;
    }
  });
});
