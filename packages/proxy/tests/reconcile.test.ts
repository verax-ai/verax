import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import type { ApprovalRow } from "../src/approvals.ts";
import { sha256Canonical } from "../src/hash.ts";
import { parseCardCsv, parseChannelJsonl, reconcile } from "../src/reconcile.ts";
import type { LedgerEffect } from "../src/types.ts";

function signedApproval(row: Omit<ApprovalRow, "requestHash">): ApprovalRow {
  return { ...row, requestHash: sha256Canonical({ name: row.subject, arguments: row.args }) };
}

/** The allow record carries the hash of the queue row's subject and arguments. */
function requestHashesOf(approvals: readonly ApprovalRow[] | undefined): Map<string, string> {
  const map = new Map<string, string>();
  for (const row of approvals ?? []) {
    if (row.allowRef) map.set(row.allowRef, sha256Canonical({ name: row.subject, arguments: row.args }));
  }
  return map;
}

/** These fixtures name the effect ref as its decision. The attack test does not. */
function reconcileDecided(
  channelRows: Parameters<typeof reconcile>[0],
  effects: Parameters<typeof reconcile>[1],
  opts?: Parameters<typeof reconcile>[2],
) {
  return reconcile(channelRows, effects, {
    ...opts,
    decisionRefs: opts?.decisionRefs ?? new Set(effects.map((e) => e.row.ref)),
    decisionRequestHashes: opts?.decisionRequestHashes ?? requestHashesOf(opts?.approvals),
  });
}

const here = dirname(fileURLToPath(import.meta.url));
const goldenEffects = join(here, "fixtures", "ledger-golden", "effects.jsonl");
const sentPath = join(here, "fixtures", "channel-sent.jsonl");

function loadEffects(): LedgerEffect[] {
  return readFileSync(goldenEffects, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as LedgerEffect);
}

describe("reconcile channel export against the ledger", () => {
  it("sent fixture: 3 matched, 2 ghost, 1 unsent, 0 outOfScope; msg-far is ghost", () => {
    const channel = parseChannelJsonl(readFileSync(sentPath, "utf8"));
    assert.equal(channel.length, 5);
    const report = reconcileDecided(channel, loadEffects());
    assert.deepEqual(report.scope, {
      channel: "sent",
      windowStartMs: 20,
      windowEndMs: 180100,
      rowCount: 5,
    });
    assert.equal(report.matched.length, 3);
    assert.deepEqual(
      report.matched.map((m) => m.effect.ref),
      ["n1", "n2", "n3"],
    );
    assert.equal(report.ghost.length, 2);
    assert.deepEqual(
      report.ghost.map((g) => g.externalId).sort(),
      ["msg-far", "msg-ghost"],
    );
    assert.equal(
      report.ghost.find((g) => g.externalId === "msg-far")?.nearestEffectDtMs !== undefined,
      true,
    );
    assert.equal(report.unsent.length, 1);
    assert.equal(report.unsent[0]?.ref, "n6");
    assert.equal(report.outOfScope.length, 0);
  });

  it("a class match outside toleranceMs is ghost when no explicit window", () => {
    const channel = parseChannelJsonl(readFileSync(sentPath, "utf8"));
    const tight = reconcileDecided(channel, loadEffects(), { toleranceMs: 1 });
    assert.equal(tight.outOfScope.length, 0);
    assert.ok(tight.ghost.some((r) => r.externalId === "msg-far"));
    const loose = reconcileDecided(channel, loadEffects(), { toleranceMs: 200_000 });
    assert.equal(
      loose.ghost.some((r) => r.externalId === "msg-far"),
      false,
    );
    assert.ok(loose.matched.some((m) => m.effect.ref === "n6"));
  });

  it("a statement with no rows is for the window that was named", () => {
    const at = (ref: string, timestampMs: number, effectClass: string) =>
      ({ row: { ref, timestampMs, effectClass, effectHash: "11".repeat(32) }, witnessClass: "self" }) as LedgerEffect;
    const day = 86_400_000;
    const ledger = [at("s-1", day, "spend"), at("m-1", day, "message.send"), at("s-9", 9 * day, "spend"), at("m-9", 9 * day, "message.send")];
    const named = reconcile([], ledger, { window: { startMs: 9 * day, endMs: 10 * day } });
    assert.deepEqual([named.authorizedUnpaid.map((row) => row.ref), named.unsent.map((row) => row.ref)], [["s-9"], ["m-9"]]);
    assert.deepEqual(named.scope, { channel: "", windowStartMs: 9 * day, windowEndMs: 10 * day, rowCount: 0 });
    // Nothing says what time it is for: all of it.
    const any = reconcile([], ledger);
    assert.deepEqual([any.authorizedUnpaid.length, any.unsent.length], [2, 2]);
    assert.deepEqual(any.scope, { channel: "", windowStartMs: 0, windowEndMs: 0, rowCount: 0 });
  });

  it("an explicit window puts rows outside it in outOfScope", () => {
    const channel = parseChannelJsonl(readFileSync(sentPath, "utf8"));
    const report = reconcileDecided(channel, loadEffects(), { window: { startMs: 20, endMs: 60 } });
    assert.deepEqual(report.scope, {
      channel: "sent",
      windowStartMs: 20,
      windowEndMs: 60,
      rowCount: 5,
    });
    assert.equal(report.outOfScope.length, 1);
    assert.equal(report.outOfScope[0]?.externalId, "msg-far");
    assert.ok(report.ghost.some((r) => r.externalId === "msg-ghost"));
    assert.equal(
      report.ghost.some((r) => r.externalId === "msg-far"),
      false,
    );
  });
});

describe("card:", () => {
  const noon = Date.UTC(2026, 8, 6, 12);
  const csvPath = join(here, "fixtures", "card-statement.csv");

  it("parseCardCsv reads a Turkish bank row and treats refunds as credits", () => {
    const rows = parseCardCsv(readFileSync(csvPath, "utf8"), { currency: "TRY" });
    assert.equal(rows.length, 4);
    assert.equal(rows[0]!.channel, "card");
    assert.equal(rows[0]!.subject, "spend");
    assert.equal(rows[0]!.ref, "d1");
    assert.equal(rows[0]!.amountMinor, 125_050);
    assert.equal(rows[0]!.currency, "TRY");
    assert.equal(rows[0]!.occurredAtMs, noon);
    const dotted = parseCardCsv("Date,Desc,Amt\n2026-09-06,TRUE verax:x,-1250.50\n", {
      currency: "TRY",
      columns: { date: "Date", amount: "Amt", description: "Desc" },
      delimiter: ",",
      decimal: ".",
      dateFormat: "YYYY-MM-DD",
    });
    assert.equal(dotted[0]!.amountMinor, 125_050);
    const refund = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026;IADE;100,00\n", { currency: "TRY" });
    assert.equal(refund[0]!.credit, true);
    assert.equal(refund[0]!.amountMinor, 10_000);
  });

  it("fixture statement: 3 matched, 1 ghost, 1 authorizedUnpaid", () => {
    const channel = parseCardCsv(readFileSync(csvPath, "utf8"), { currency: "TRY" });
    const spend = (ref: string, allowRef: string, amountMinor: number): { effect: LedgerEffect; approval: ApprovalRow } => ({
      effect: {
        row: {
          ref: allowRef,
          effectHash: "11".repeat(32),
          effectClass: "spend",
          timestampMs: noon,
        },
        witnessClass: "self",
      },
      approval: signedApproval({
        ref,
        subject: "spend",
        args: { amountMinor, currency: "TRY", payee: "true-ads", reference: `verax:${ref}` },
        ruleId: "spend-true",
        ruleText: "Spends need operator approval.",
        inputsSummary: { count: 0, ids: [] },
        amount: amountMinor,
        payee: "true-ads",
        currency: "TRY",
        createdAtMs: noon,
        expiresAtMs: noon + 86_400_000,
        status: "approved",
        brain: "brain-1",
        allowRef,
      }),
    });
    const d1 = spend("d1", "a1", 125_050);
    const d2 = spend("d2", "a2", 10_000);
    const d3 = spend("d3", "a3", 5_000);
    const unpaid = spend("d4", "a4", 9_000);
    const report = reconcileDecided(channel, [d1.effect, d2.effect, d3.effect, unpaid.effect], {
      toleranceMs: 3 * 86_400_000,
      approvals: [d1.approval, d2.approval, d3.approval, unpaid.approval],
    });
    assert.equal(report.matched.length, 3);
    assert.equal(report.ghost.length, 1);
    assert.equal(report.authorizedUnpaid.length, 1);
    assert.equal(report.authorizedUnpaid[0]?.ref, "a4");
    const refundRows = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026;IADE;100,00\n", { currency: "TRY" });
    const refunded = reconcileDecided(refundRows, [], { toleranceMs: 3 * 86_400_000 });
    assert.equal(refunded.outOfScope.length, 1);
  });

  it("D4: a verax ref with the wrong amount is ghost, not matched", () => {
    const noon = Date.UTC(2026, 8, 6, 12);
    const channel = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026;TRUE REKLAM verax:d1;-2.000,00\n", {
      currency: "TRY",
    });
    const approval = signedApproval({
      ref: "d1",
      subject: "spend",
      args: { amountMinor: 125_050, currency: "TRY", payee: "true-ads", reference: "verax:d1" },
      ruleId: "spend-true",
      ruleText: "t",
      inputsSummary: { count: 0, ids: [] },
      amount: 125_050,
      createdAtMs: noon,
      expiresAtMs: noon + 86_400_000,
      status: "approved",
      brain: "brain-1",
      allowRef: "g1",
    });
    const effect: LedgerEffect = {
      row: { ref: "g1", effectHash: "11".repeat(32), effectClass: "spend", timestampMs: noon },
      witnessClass: "self",
    };
    const report = reconcileDecided(channel, [effect], { toleranceMs: 3 * 86_400_000, approvals: [approval] });
    assert.equal(report.matched.some((m) => m.channel.ref === "d1"), false);
    assert.equal(report.ghost.length, 1);
    assert.equal(report.ghost[0]!.reason, "amount-mismatch");
    assert.ok(report.ghost[0]!.nearestEffectDtMs !== undefined);
    assert.equal(report.authorizedUnpaid.length, 1);
    assert.equal(report.authorizedUnpaid[0]!.ref, "g1");
  });

  it("D1q: a quoted cell with the delimiter parses; a bad row is skipped", () => {
    const quoted = parseCardCsv('Tarih;Açıklama;Tutar\n06.09.2026;"TRUE; REKLAM verax:d3";-50,00\n', {
      currency: "TRY",
    });
    assert.equal(quoted.length, 1);
    assert.equal(quoted[0]!.ref, "d3");
    assert.equal(quoted[0]!.amountMinor, 5_000);
    const mixed = parseCardCsv(
      "Tarih;Açıklama;Tutar\nnot-a-date;x;-1,00\n06.09.2026;TRUE verax:d1;-1,00\n",
      { currency: "TRY" },
    );
    assert.equal(mixed.length, 1);
    assert.equal(mixed[0]!.ref, "d1");
    assert.equal(mixed.skipped.length, 1);
    assert.equal(mixed.skipped[0]!.line, 2);
  });

  it("S2F-1: a priced row does not match an unpriced snapshot", () => {
    const noon = Date.UTC(2026, 8, 6, 12);
    const channel = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026;UNKNOWN MERCHANT;-10,00\n", {
      currency: "TRY",
    });
    const effect: LedgerEffect = {
      row: { ref: "probe-x", effectHash: "11".repeat(32), effectClass: "spend", timestampMs: noon },
      witnessClass: "self",
    };
    const report = reconcileDecided(channel, [effect], { toleranceMs: 3 * 86_400_000, approvals: [] });
    assert.equal(report.matched.length, 0);
    assert.equal(report.ghost.length, 1);
    assert.equal(report.ghost[0]!.reason, "amount-unknown");
    assert.equal(report.authorizedUnpaid.length, 1);
    assert.equal(report.authorizedUnpaid[0]!.ref, "probe-x");
  });

  it("S2F-1 sent: both unpriced sides still match on class and time", () => {
    const channel = parseChannelJsonl(
      JSON.stringify({
        channel: "sent",
        externalId: "msg-1",
        occurredAtMs: 20,
        subject: "message.read",
      }),
    );
    const effect: LedgerEffect = {
      row: { ref: "n1", effectHash: "11".repeat(32), effectClass: "message.read", timestampMs: 20 },
      witnessClass: "self",
    };
    const report = reconcileDecided(channel, [effect]);
    assert.equal(report.matched.length, 1);
    assert.equal(report.ghost.length, 0);
    assert.equal(report.matched[0]!.effect.ref, "n1");
  });

  it("C1: an unknown statement stamp is ghost descriptor-mismatch, not a silent match", () => {
    const noon = Date.UTC(2026, 8, 6, 12);
    const channel = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026;ACME STORE;-10,00\n", {
      currency: "TRY",
    });
    const approval = signedApproval({
      ref: "d1",
      subject: "spend",
      args: { amountMinor: 1_000, currency: "TRY", payee: "ads-platform", reference: "verax:d1" },
      ruleId: "spend-true",
      ruleText: "t",
      inputsSummary: { count: 0, ids: [] },
      amount: 1_000,
      payee: "ads-platform",
      currency: "TRY",
      createdAtMs: noon,
      expiresAtMs: noon + 86_400_000,
      status: "approved",
      brain: "brain-1",
      allowRef: "a1",
    });
    const effect: LedgerEffect = {
      row: { ref: "a1", effectHash: "11".repeat(32), effectClass: "spend", timestampMs: noon },
      witnessClass: "self",
    };
    const report = reconcileDecided(channel, [effect], {
      toleranceMs: 3 * 86_400_000,
      approvals: [approval],
      descriptorsByPayee: { "ads-platform": ["FB.ME/ADS", "FACEBK"] },
    });
    assert.equal(report.matched.length, 0);
    assert.equal(report.ghost.length, 1);
    assert.equal(report.ghost[0]!.reason, "descriptor-mismatch");
  });

  it("C1: a configured stamp on the statement strengthens a no-ref match", () => {
    const noon = Date.UTC(2026, 8, 6, 12);
    const channel = parseCardCsv(
      "Tarih;Açıklama;Tutar\n06.09.2026;Facebk *Heb3r4jdd4 Fb.Me/Ads;-10,00\n",
      { currency: "TRY" },
    );
    const approval = signedApproval({
      ref: "d1",
      subject: "spend",
      args: { amountMinor: 1_000, currency: "TRY", payee: "ads-platform", reference: "verax:d1" },
      ruleId: "spend-true",
      ruleText: "t",
      inputsSummary: { count: 0, ids: [] },
      amount: 1_000,
      payee: "ads-platform",
      currency: "TRY",
      createdAtMs: noon,
      expiresAtMs: noon + 86_400_000,
      status: "approved",
      brain: "brain-1",
      allowRef: "a1",
    });
    const effect: LedgerEffect = {
      row: { ref: "a1", effectHash: "11".repeat(32), effectClass: "spend", timestampMs: noon },
      witnessClass: "self",
    };
    const report = reconcileDecided(channel, [effect], {
      toleranceMs: 3 * 86_400_000,
      approvals: [approval],
      descriptorsByPayee: { "ads-platform": ["FB.ME/ADS", "FACEBK"] },
    });
    assert.equal(report.matched.length, 1);
    assert.equal(report.ghost.length, 0);
    assert.equal(report.matched[0]!.effect.ref, "a1");
  });

  it("C2: a printed time is only a minute window when the statement's offset is given", () => {
    // A statement prints local wall-clock time. Without an offset the body cannot place
    // that time on the clock, so the row stays a day row and keeps the wide window.
    const naive = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026 14:30;FACEBK FB.ME/ADS;-10,00\n", {
      currency: "TRY",
    });
    assert.equal(naive[0]!.datePrecision, "day");
    assert.equal(naive[0]!.occurredAtMs, Date.UTC(2026, 8, 6, 12, 0, 0));

    const timed = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026 14:30;FACEBK FB.ME/ADS;-10,00\n", {
      currency: "TRY",
      tzOffsetMinutes: 180,
    });
    assert.equal(timed[0]!.datePrecision, "minute");
    assert.equal(timed[0]!.occurredAtMs, Date.UTC(2026, 8, 6, 11, 30, 0));
    const day = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026;FACEBK FB.ME/ADS;-10,00\n", {
      currency: "TRY",
    });
    assert.equal(day[0]!.datePrecision, "day");
    assert.equal(day[0]!.occurredAtMs, Date.UTC(2026, 8, 6, 12, 0, 0));

    const farEffect: LedgerEffect = {
      row: {
        ref: "a1",
        effectHash: "11".repeat(32),
        effectClass: "spend",
        timestampMs: Date.UTC(2026, 8, 7, 12, 0, 0),
      },
      witnessClass: "self",
    };
    const approval = signedApproval({
      ref: "d1",
      subject: "spend",
      args: { amountMinor: 1_000, currency: "TRY", payee: "ads-platform", reference: "verax:d1" },
      ruleId: "s",
      ruleText: "t",
      inputsSummary: { count: 0, ids: [] },
      amount: 1_000,
      payee: "ads-platform",
      currency: "TRY",
      createdAtMs: Date.UTC(2026, 8, 6, 12),
      expiresAtMs: Date.UTC(2026, 8, 7, 12),
      status: "approved",
      brain: "brain-1",
      allowRef: "a1",
    });
    const dayReport = reconcileDecided(day, [farEffect], {
      toleranceMs: 3 * 86_400_000,
      approvals: [approval],
    });
    assert.equal(dayReport.matched.length, 1);
    assert.equal(dayReport.matched[0]!.datePrecision, "day");
    assert.equal(dayReport.matched[0]!.toleranceMs, 3 * 86_400_000);
    const timedReport = reconcileDecided(timed, [farEffect], {
      toleranceMs: 3 * 86_400_000,
      approvals: [approval],
    });
    assert.equal(timedReport.matched.length, 0);
    assert.equal(timedReport.ghost.length, 1);
    assert.equal(timedReport.ghost[0]!.datePrecision, "minute");
    assert.ok((timedReport.ghost[0]!.toleranceMs ?? 0) < 86_400_000);
  });

  it("C2: with the offset given, a timed row matches the effect at that instant", () => {
    // 14:30 in Istanbul is 11:30 UTC; the effect is written at the true instant.
    const timed = parseCardCsv("Tarih;Açıklama;Tutar\n06.09.2026 14:30;FACEBK FB.ME/ADS;-10,00\n", {
      currency: "TRY",
      tzOffsetMinutes: 180,
    });
    const effect: LedgerEffect = {
      row: {
        ref: "a1",
        effectHash: "11".repeat(32),
        effectClass: "spend",
        timestampMs: Date.UTC(2026, 8, 6, 11, 30, 30),
      },
      witnessClass: "self",
    };
    const approval = signedApproval({
      ref: "d1",
      subject: "spend",
      args: { amountMinor: 1_000, currency: "TRY", payee: "ads-platform", reference: "verax:d1" },
      ruleId: "s",
      ruleText: "t",
      inputsSummary: { count: 0, ids: [] },
      amount: 1_000,
      payee: "ads-platform",
      currency: "TRY",
      createdAtMs: Date.UTC(2026, 8, 6, 11),
      expiresAtMs: Date.UTC(2026, 8, 7, 11),
      status: "approved",
      brain: "brain-1",
      allowRef: "a1",
    });
    const report = reconcileDecided(timed, [effect], { toleranceMs: 3 * 86_400_000, approvals: [approval] });
    assert.equal(report.matched.length, 1);
    assert.equal(report.matched[0]!.datePrecision, "minute");
    assert.equal(report.matched[0]!.toleranceMs, 120_000);
  });
});

describe("P1-l: a not-run effect does not cover an external row", () => {
  function sendRow(ref: string): Parameters<typeof reconcile>[0][number] {
    return {
      channel: "sent",
      externalId: "msg-ghost-send",
      occurredAtMs: 50,
      subject: "message.send",
      ref,
    };
  }

  function sendEffect(ref: string, effectClass: string): LedgerEffect {
    return {
      row: {
        ref,
        effectHash: "aa".repeat(32),
        effectClass,
        timestampMs: 50,
      },
      witnessClass: "self",
    };
  }

  it("a :halted row with the same ref stays unmatched; the statement is ghost", () => {
    const report = reconcileDecided([sendRow("halt-ref")], [sendEffect("halt-ref", "message.send:halted")]);
    assert.equal(report.matched.length, 0, JSON.stringify(report.matched));
    assert.equal(report.ghost.length, 1);
    assert.equal(report.ghost[0]!.externalId, "msg-ghost-send");
    assert.equal(report.unsent.length, 1);
    assert.equal(report.unsent[0]!.effectClass, "message.send:halted");
  });

  it("a :threw row with the same ref stays unmatched; the statement is ghost", () => {
    const report = reconcileDecided([sendRow("threw-ref")], [sendEffect("threw-ref", "message.send:threw")]);
    assert.equal(report.matched.length, 0, JSON.stringify(report.matched));
    assert.equal(report.ghost.length, 1);
    assert.equal(report.ghost[0]!.externalId, "msg-ghost-send");
  });

  it("a completed message.send with the same ref still matches", () => {
    const report = reconcileDecided([sendRow("ran-ref")], [sendEffect("ran-ref", "message.send")]);
    assert.equal(report.matched.length, 1);
    assert.equal(report.matched[0]!.effect.ref, "ran-ref");
    assert.equal(report.ghost.length, 0);
  });
});
