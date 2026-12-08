import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { sha256Canonical } from "../src/hash.ts";
import { MemoryLedger } from "../src/ledger.ts";
import { loadPolicy, parsePolicyDocument } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import type { PolicyDecision, Principal } from "../src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce } from "./helpers.ts";

const caller: Principal = { brain: "brain-1", scopes: new Set(["verax:pay"]) };

function refundPolicy(amount: Record<string, unknown>, mode?: "allow" | "approve") {
  return {
    version: 1 as const,
    default: "deny" as const,
    rules: [
      {
        id: "refund",
        tool: "bank.refund",
        requires: ["verax:pay"],
        text: "A refund at or below the maximum follows the rule mode.",
        ...(mode ? { mode } : {}),
        amount,
      },
    ],
  };
}

const cap = {
  argument: "amountTry",
  currency: "TRY",
  currencyArgument: "currency",
  max: "500.00",
  above: "approve" as const,
};

function decide(amount: Record<string, unknown>, args: Record<string, unknown>, mode?: "allow" | "approve"): PolicyDecision {
  return loadPolicy(refundPolicy(amount, mode)).evaluate({ name: "bank.refund", arguments: args }, caller);
}

describe("amount condition on an ordinary rule", () => {
  it("allows exactly the maximum and records the within branch", () => {
    const got = decide(cap, { amountTry: "500.00", currency: "TRY" });
    assert.deepEqual(got, { decision: "allow", reasonCode: "amount-within", rule: "refund" });
  });

  it("treats a shorter fraction as the same minor units", () => {
    const got = decide(cap, { amountTry: "500", currency: "TRY" });
    assert.deepEqual(got, { decision: "allow", reasonCode: "amount-within", rule: "refund" });
  });

  it("holds one minor unit above when the rule says approve", () => {
    const got = decide(cap, { amountTry: "500.01", currency: "TRY" });
    assert.deepEqual(got, { decision: "defer", reasonCode: "amount-above", rule: "refund" });
  });

  it("denies one minor unit above when the rule says deny", () => {
    const got = decide({ ...cap, above: "deny" }, { amountTry: "500.01", currency: "TRY" });
    assert.deepEqual(got, { decision: "deny", reasonCode: "amount-above", rule: "refund" });
  });

  it("holds at the maximum when the rule mode is approve", () => {
    const got = decide(cap, { amountTry: "500.00", currency: "TRY" }, "approve");
    assert.deepEqual(got, { decision: "defer", reasonCode: "amount-within", rule: "refund" });
  });

  it("does not allow a malformed amount, an exponent, a negative, or a longer fraction", () => {
    const samples: unknown[] = ["1e2", "1E+2", "-1.00", "500.001", "500,00", " 500.00", "+500.00", "", "500.", ".50"];
    for (const amountTry of samples) {
      const got = decide(cap, { amountTry, currency: "TRY" });
      assert.deepEqual(got, { decision: "deny", reasonCode: "amount-invalid", rule: "refund" }, JSON.stringify(amountTry));
    }
    const asNumber = decide(cap, { amountTry: 500, currency: "TRY" });
    assert.deepEqual(asNumber, { decision: "deny", reasonCode: "amount-invalid", rule: "refund" });
  });

  it("does not allow a missing amount argument", () => {
    const got = decide(cap, { currency: "TRY" });
    assert.deepEqual(got, { decision: "deny", reasonCode: "amount-invalid", rule: "refund" });
  });

  it("does not allow a currency that differs, or a missing currency argument", () => {
    const mismatch = decide(cap, { amountTry: "10.00", currency: "USD" });
    assert.deepEqual(mismatch, { decision: "deny", reasonCode: "amount-currency", rule: "refund" });
    const missing = decide(cap, { amountTry: "10.00" });
    assert.deepEqual(missing, { decision: "deny", reasonCode: "amount-currency", rule: "refund" });
  });

  it("uses a fixed currency when the rule names no currency argument", () => {
    const fixed = { argument: "amountTry", currency: "TRY", max: "500.00", above: "deny" };
    const got = decide(fixed, { amountTry: "500.00" });
    assert.deepEqual(got, { decision: "allow", reasonCode: "amount-within", rule: "refund" });
  });

  it("does not allow the call's own currency when it is not the rule currency and the rule names no currency argument", async () => {
    const fixed = { argument: "amount", currency: "TRY", max: "500.00", above: "deny" as const };
    const mismatch = decide(fixed, { amount: "500.00", currency: "BTC" });
    assert.deepEqual(mismatch, { decision: "deny", reasonCode: "amount-currency", rule: "refund" });
    const notString = decide(fixed, { amount: "500.00", currency: 1 });
    assert.deepEqual(notString, { decision: "deny", reasonCode: "amount-currency", rule: "refund" });
    const same = decide(fixed, { amount: "500.00", currency: "TRY" });
    assert.deepEqual(same, { decision: "allow", reasonCode: "amount-within", rule: "refund" });
    let ran = 0;
    const proxy = createProxy({
      policy: loadPolicy(refundPolicy(fixed)),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger: new MemoryLedger(),
      now: () => 1_000,
      nonce: queuedNonce(["btc", "num"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ran" }], isError: false };
      },
    });
    const btc = await proxy.call(
      { name: "bank.refund", arguments: { amount: "500.00", currency: "BTC" } },
      caller,
    );
    const btcText = btc.content[0]?.type === "text" ? btc.content[0].text : "";
    assert.match(btcText, /^denied:amount-currency:/);
    assert.equal(btc.isError, true);
    const numeric = await proxy.call(
      { name: "bank.refund", arguments: { amount: "500.00", currency: 1 } },
      caller,
    );
    const numericText = numeric.content[0]?.type === "text" ? numeric.content[0].text : "";
    assert.match(numericText, /^denied:amount-currency:/);
    assert.equal(ran, 0);
  });

  it("refuses an amount block that does not state the currency, the maximum, or the above branch", () => {
    assert.throws(() => loadPolicy(refundPolicy({ argument: "amountTry", max: "500.00", above: "approve" })), /policy-rule-amount/);
    assert.throws(() => loadPolicy(refundPolicy({ ...cap, max: "1e2" })), /policy-rule-amount/);
    assert.throws(() => loadPolicy(refundPolicy({ ...cap, max: "-1.00" })), /policy-rule-amount/);
    assert.throws(() => loadPolicy(refundPolicy({ ...cap, above: "allow" })), /policy-rule-amount/);
  });

  it("refuses an unknown amount key and an amount block on spend", () => {
    assert.throws(
      () => loadPolicy(refundPolicy({ ...cap, dailyMax: "1.00" })),
      /policy-rule-amount-unknown-key:refund:dailyMax/,
    );
    assert.throws(
      () =>
        loadPolicy({
          version: 1,
          default: "deny",
          rules: [
            {
              id: "pay",
              tool: "spend",
              requires: [],
              mode: "approve",
              text: "Pay a listed payee.",
              spend: { maxAmountMinor: 100, currency: "TRY", payees: ["acme"] },
              amount: cap,
            },
          ],
        }),
      /policy-rule-amount-on-spend:pay/,
    );
  });

  it("runs the tool only on the within branch and records that branch", async () => {
    let ran = 0;
    const ledger = new MemoryLedger();
    const policy = loadPolicy(refundPolicy(cap));
    const proxy = createProxy({
      policy,
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 1_000,
      nonce: queuedNonce(["within", "above", "bad", "fx"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "refund recorded" }], isError: false };
      },
    });
    const within = await proxy.call(
      { name: "bank.refund", arguments: { amountTry: "500.00", currency: "TRY" } },
      caller,
    );
    assert.equal(within.isError, false);
    assert.equal(ran, 1);
    const above = await proxy.call(
      { name: "bank.refund", arguments: { amountTry: "500.01", currency: "TRY" } },
      caller,
    );
    assert.match(above.content[0]?.type === "text" ? above.content[0].text : "", /^deferred:approval-required:/);
    const bad = await proxy.call(
      { name: "bank.refund", arguments: { amountTry: "1e2", currency: "TRY" } },
      caller,
    );
    assert.match(bad.content[0]?.type === "text" ? bad.content[0].text : "", /^denied:amount-invalid:/);
    const fx = await proxy.call(
      { name: "bank.refund", arguments: { amountTry: "1.00", currency: "USD" } },
      caller,
    );
    assert.match(fx.content[0]?.type === "text" ? fx.content[0].text : "", /^denied:amount-currency:/);
    assert.equal(ran, 1);
    const reasons = (await ledger.decisions()).map((d) => d.claims.reasonCode);
    assert.deepEqual(reasons, ["amount-within", "amount-above", "amount-invalid", "amount-currency"]);
  });

  it("does not treat an amount carried only on the prototype as the call's amount", async () => {
    const inherited = Object.create({ amountTry: "1.00", currency: "TRY" }) as Record<string, unknown>;
    let ran = 0;
    const decision = decide(cap, inherited);
    if (decision.decision === "allow") ran += 1;
    assert.equal(decision.reasonCode, "amount-invalid");
    assert.equal(ran, 0);

    const currencyInherited = Object.create({ currency: "TRY" }) as Record<string, unknown>;
    currencyInherited.amountTry = "10.00";
    let currencyRan = 0;
    const currencyDecision = decide(cap, currencyInherited);
    if (currencyDecision.decision === "allow") currencyRan += 1;
    assert.equal(currencyDecision.reasonCode, "amount-currency");
    assert.equal(currencyRan, 0);

    let proxyRan = 0;
    const proxy = createProxy({
      policy: loadPolicy(refundPolicy(cap)),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger: new MemoryLedger(),
      now: () => 1_000,
      nonce: queuedNonce(["proto"]),
      inner: async () => {
        proxyRan += 1;
        return { content: [{ type: "text", text: "ran" }], isError: false };
      },
    });
    // The proxy leg passes because toolCallOf copies only the call's own
    // properties, so a prototype amount never reaches the gate. The decide()
    // leg above is the one that exercises ownArgument.
    const out = await proxy.call({ name: "bank.refund", arguments: inherited }, caller);
    const text = out.content[0]?.type === "text" ? out.content[0].text : "";
    assert.match(text, /^denied:amount-invalid:/);
    assert.equal(proxyRan, 0);
  });

  it("denies a proxy call above the maximum when the rule says deny, and the tool does not run", async () => {
    let ran = 0;
    const proxy = createProxy({
      policy: loadPolicy(refundPolicy({ ...cap, above: "deny" })),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger: new MemoryLedger(),
      now: () => 1_000,
      nonce: queuedNonce(["above-deny"]),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ran" }], isError: false };
      },
    });
    const out = await proxy.call(
      { name: "bank.refund", arguments: { amountTry: "500.01", currency: "TRY" } },
      caller,
    );
    const text = out.content[0]?.type === "text" ? out.content[0].text : "";
    assert.match(text, /^denied:amount-above:/);
    assert.equal(ran, 0);
    assert.equal(out.isError, true);
  });
});

describe("a policy with no amount condition", () => {
  const doc = {
    version: 1 as const,
    default: "deny" as const,
    rules: [{ id: "read", tool: "memory.get", requires: ["verax:read"], text: "Read." }],
  };

  it("parses and decides byte-for-byte as the document that was written", async () => {
    const parsed = parsePolicyDocument(doc);
    const policy = loadPolicy(doc);
    assert.equal(policy.hash, sha256Canonical(doc));
    assert.equal(sha256Canonical(parsed), sha256Canonical(doc));
    assert.deepEqual(
      policy.evaluate({ name: "memory.get", arguments: { id: "a" } }, { brain: "b", scopes: new Set(["verax:read"]) }),
      { decision: "allow", reasonCode: "allow", rule: "read" },
    );
    const ledger = new MemoryLedger();
    const proxy = createProxy({
      policy,
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 10,
      nonce: queuedNonce(["n1"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const out = await proxy.call(
      { name: "memory.get", arguments: { id: "a" } },
      { brain: "b", scopes: new Set(["verax:read"]) },
    );
    assert.equal(out.isError, false);
    const rec = (await ledger.decisions())[0]!;
    assert.equal(rec.claims.decision, "allow");
    assert.equal(rec.claims.reasonCode, "allow");
    assert.equal(rec.claims.ref, "n1");
    assert.equal(rec.claims.policyHash, sha256Canonical(doc));
    assert.equal(rec.claims.effectHash, sha256Canonical({ tool: "memory.get", arguments: { id: "a" } }));
  });

  it("includes the amount block in the policy hash, and a policy without one hashes as on origin/main", () => {
    const bare = {
      version: 1 as const,
      default: "deny" as const,
      rules: [{ id: "read", tool: "memory.get", requires: ["verax:read"], text: "Read." }],
    };
    // origin/main hashes sha256Canonical of the parsed document. This document
    // has no amount block, and the parser emits it unchanged, so the hash is
    // the one that tree produces: ba0fbb2e…c99016.
    const originMain = "ba0fbb2ef6eb9a618c90b5c785789f8fc769a9e8f1975cb8aee3603ba3c99016";
    assert.equal(loadPolicy(bare).hash, originMain);
    assert.equal(loadPolicy(bare).hash, sha256Canonical(bare));
    const low = loadPolicy(refundPolicy({ argument: "amount", currency: "TRY", max: "500.00", above: "deny" }));
    const high = loadPolicy(refundPolicy({ argument: "amount", currency: "TRY", max: "501.00", above: "deny" }));
    assert.notEqual(low.hash, high.hash);
    assert.notEqual(low.hash, originMain);
  });
});
