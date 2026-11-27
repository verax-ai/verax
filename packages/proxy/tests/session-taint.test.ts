import { strict as assert } from "node:assert";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { decisionRecordHash, verifyDecisionRecord } from "@cedulon/core";

import { approvePending } from "../src/approvals.ts";
import { explain } from "../src/explain.ts";
import { FileLedger, MemoryLedger } from "../src/ledger.ts";
import { loadPolicy, parsePolicyDocument } from "../src/policy.ts";
import { appendTaintClearLine } from "../src/session-taint.ts";
import { createProxy } from "../src/proxy.ts";
import type { Principal, ToolCall, ToolResult } from "../src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./helpers.ts";

const POLICY = {
  version: 1,
  default: "deny",
  egress: ["mail.example"],
  rules: [
    {
      id: "message-read",
      tool: "message.read",
      requires: ["verax:read"],
      text: "Reading the inbox needs the read scope.",
    },
    {
      id: "message-send",
      tool: "message.send",
      requires: ["verax:act"],
      text: "Sending a message needs the act scope.",
      egress: true,
    },
    {
      id: "memory-get",
      tool: "memory.get",
      requires: ["verax:read"],
      text: "Reading memory needs the read scope.",
    },
    {
      id: "web-fetch",
      tool: "web.fetch",
      requires: ["verax:act"],
      text: "Fetching the web needs the act scope.",
    },
    {
      id: "pay",
      tool: "spend",
      requires: ["verax:pay"],
      text: "A payment needs the pay scope.",
      mode: "approve",
      spend: { maxAmountMinor: 5000, currency: "USD", payees: ["acme"], dailyMaxMinor: 5000 },
    },
  ],
} as const;

const reader: Principal = { brain: "brain-1", scopes: new Set(["verax:act", "verax:read", "verax:pay"]), jti: "tok-1" };

function ok(): ToolResult {
  return { content: [{ type: "text", text: "ok" }], isError: false };
}

function proxyOf(opts: {
  ledger: MemoryLedger | FileLedger;
  nonce: () => string;
  policy?: unknown;
  downstreamTools?: ReadonlySet<string>;
  now?: () => number;
}) {
  const seen: string[] = [];
  const proxy = createProxy({
    policy: loadPolicy(opts.policy ?? POLICY),
    recordSigner: RECORD_SIGNER,
    effectSigner: EFFECT_SIGNER,
    ledger: opts.ledger,
    now: opts.now ?? tickingNow(),
    nonce: opts.nonce,
    ...(opts.downstreamTools ? { downstreamTools: opts.downstreamTools } : {}),
    inner: async (call) => {
      seen.push(call.name);
      return ok();
    },
  });
  return { proxy, seen };
}

const readCall: ToolCall = { name: "message.read", arguments: {} };
const sendCall: ToolCall = { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-1" } };

describe("session taint", () => {
  it("holds an egress call after an untrusted read and names that call", async () => {
    const ledger = new MemoryLedger();
    const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1"]) });
    const read = await proxy.call(readCall, reader);
    assert.equal(read.isError, false);
    const send = await proxy.call(sendCall, reader);
    assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-1/);
    assert.deepEqual(seen, ["message.read"]);
    const decisions = await ledger.decisions();
    const readRec = decisions.find((d) => d.claims.ref === "read-1")!;
    const sendRec = decisions.find((d) => d.claims.ref === "send-1")!;
    assert.equal(sendRec.claims.decision, "defer");
    assert.equal(sendRec.claims.reasonCode, "session-tainted");
    const inputs = await proxy.inputsLog.get("send-1");
    assert.equal(inputs?.sessionTaint?.sourceRecordId, decisionRecordHash(readRec));
    assert.equal(inputs?.sessionTaint?.sourceRef, "read-1");
    assert.equal(inputs?.sessionTaint?.rule, "message-send");
    assert.equal(inputs?.sessionTaint?.ruleText, "Sending a message needs the act scope.");
    const explained = await explain(ledger, "send-1");
    assert.equal(explained.sessionTaint?.sourceRecordId, decisionRecordHash(readRec));
    assert.equal(explained.sessionTaint?.rule, "message-send");
  });

  it("decides the same egress call as the policy does when the session never read untrusted content", async () => {
    const ledger = new MemoryLedger();
    const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["send-fresh"]) });
    const fresh: Principal = { ...reader, jti: "tok-2" };
    const send = await proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
      fresh,
    );
    assert.equal(send.isError, false);
    assert.equal(send.content[0]?.text, "ok");
    assert.deepEqual(seen, ["message.send"]);
    const rec = (await ledger.decisions())[0]!;
    assert.equal(rec.claims.decision, "allow");
    assert.equal(rec.claims.reasonCode, "allow");
    const inputs = await proxy.inputsLog.get("send-fresh");
    assert.equal(inputs?.session, "tok-2");
    assert.equal(inputs?.sessionTaint, undefined);

    const bare = new MemoryLedger();
    const bareProxy = proxyOf({ ledger: bare, nonce: queuedNonce(["send-bare"]) });
    const noJti: Principal = { brain: "brain-1", scopes: reader.scopes };
    await bareProxy.proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
      noJti,
    );
    const bareInputs = await bareProxy.proxy.inputsLog.get("send-bare");
    assert.equal(bareInputs !== null && "session" in bareInputs, false);
    assert.equal((await bare.decisions())[0]?.claims.decision, "allow");
  });

  it("runs a held call the operator approves, and the next egress call stays held", async () => {
    const ledger = new MemoryLedger();
    const now = tickingNow();
    const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1"]), now });
    await proxy.call(readCall, reader);
    const held = await proxy.call(sendCall, reader);
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:send-1/);
    const approved = await approvePending({
      ledger,
      recordSigner: RECORD_SIGNER,
      now,
      nonce: queuedNonce(["allow-1"]),
      ref: "send-1",
      approverId: "op-1",
      via: "cli",
      policyHash: (await ledger.decisions()).find((d) => d.claims.ref === "send-1")!.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true);
    const ran = await proxy.call(sendCall, reader);
    assert.equal(ran.isError, false);
    assert.equal(ran.content[0]?.text, "ok");
    assert.deepEqual(seen, ["message.read", "message.send"]);
    const allow = (await ledger.decisions()).find((d) => d.claims.reasonCode === "approved-by-operator")!;
    assert.equal(allow.claims.decision, "allow");
    const again = await proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-2" } },
      reader,
    );
    assert.match(again.content[0]?.text ?? "", /deferred:approval-required:send-2/);
    assert.equal((await proxy.inputsLog.get("send-2"))?.sessionTaint?.sourceRef, "read-1");
    assert.deepEqual(seen, ["message.read", "message.send"]);
  });

  it("lets the operator clear the taint with a signed record, and the next egress call follows the policy", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-clear-"));
    const ledger = new FileLedger(dir);
    try {
      const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1", "clear-1"]) });
      await proxy.call(readCall, reader);
      appendTaintClearLine(dir, { session: "tok-1", by: "operator", atMs: 50 });
      const send = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-1" } },
        reader,
      );
      assert.equal(send.isError, false);
      assert.equal(send.content[0]?.text, "ok");
      assert.deepEqual(seen, ["message.read", "message.send"]);
      const cleared = (await ledger.decisions()).find((d) => d.claims.reasonCode === "taint-cleared");
      assert.ok(cleared);
      assert.equal(cleared.claims.decision, "allow");
      assert.equal(cleared.claims.subject, "verax.taint-clear");
      assert.equal(verifyDecisionRecord(cleared), true);
      const effect = (await ledger.effects()).find((e) => e.row.ref === cleared.claims.ref);
      assert.equal(effect?.row.effectHash, cleared.claims.effectHash);
      assert.equal(effect?.row.effectClass, "verax.control");
    } finally {
      ledger.close();
    }
  });

  it("does not let a tool call clear the taint or replace its source", async () => {
    const ledger = new MemoryLedger();
    const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1", "read-2", "get-1", "no-rule"]) });
    await proxy.call(readCall, reader);
    const source = decisionRecordHash((await ledger.decisions())[0]!);
    await proxy.call(readCall, reader);
    await proxy.call({ name: "memory.get", arguments: { id: "n1", clearSession: true } }, reader);
    const fake = await proxy.call({ name: "taint.clear", arguments: { session: "tok-1" } }, reader);
    assert.match(fake.content[0]?.text ?? "", /denied:no-rule:/);
    const send = await proxy.call(sendCall, reader);
    assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-1/);
    assert.equal((await proxy.inputsLog.get("send-1"))?.sessionTaint?.sourceRecordId, source);
    assert.equal((await proxy.inputsLog.get("send-1"))?.sessionTaint?.sourceRef, "read-1");
    assert.deepEqual(seen, ["message.read", "message.read", "memory.get"]);
  });

  it("treats an unlabelled downstream tool as both labels", async () => {
    const ledger = new MemoryLedger();
    const { proxy, seen } = proxyOf({
      ledger,
      nonce: queuedNonce(["web-1"]),
      downstreamTools: new Set(["web.fetch"]),
    });
    const first = await proxy.call({ name: "web.fetch", arguments: { q: "a" } }, reader);
    assert.equal(first.isError, false);
    assert.deepEqual(seen, ["web.fetch"]);
    const second = await proxy.call(
      { name: "web.fetch", arguments: { q: "b", _ref: "web-2" } },
      reader,
    );
    assert.match(second.content[0]?.text ?? "", /deferred:approval-required:web-2/);
    assert.equal((await proxy.inputsLog.get("web-2"))?.sessionTaint?.sourceRef, "web-1");
    assert.deepEqual(seen, ["web.fetch"]);
  });

  it("lets an explicit empty label replace the built-in, and sessionTaint deny refuses instead of holding", async () => {
    const quiet = new MemoryLedger();
    const labelled = proxyOf({
      ledger: quiet,
      nonce: queuedNonce(["read-1", "send-ok"]),
      policy: { ...POLICY, toolLabels: { "message.read": [] } },
    });
    await labelled.proxy.call(readCall, reader);
    const send = await labelled.proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
      reader,
    );
    assert.equal(send.isError, false);
    assert.equal((await quiet.decisions()).find((d) => d.claims.ref === "send-ok")?.claims.decision, "allow");
    assert.deepEqual(labelled.seen, ["message.read", "message.send"]);

    const denied = new MemoryLedger();
    const blocking = proxyOf({
      ledger: denied,
      nonce: queuedNonce(["read-1", "send-no"]),
      policy: { ...POLICY, sessionTaint: "deny" },
    });
    await blocking.proxy.call(readCall, reader);
    const refused = await blocking.proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
      reader,
    );
    assert.match(refused.content[0]?.text ?? "", /denied:session-tainted:send-no/);
    assert.deepEqual(blocking.seen, ["message.read"]);
    const rec = (await denied.decisions()).find((d) => d.claims.ref === "send-no")!;
    assert.equal(rec.claims.decision, "deny");
    assert.equal(rec.claims.reasonCode, "session-tainted");
  });

  it("keeps a spend defer on approval-required and still names the taint source", async () => {
    const ledger = new MemoryLedger();
    const { proxy } = proxyOf({ ledger, nonce: queuedNonce(["read-1", "pay-1"]) });
    await proxy.call(readCall, reader);
    const spent = await proxy.call(
      { name: "spend", arguments: { amountMinor: 100, currency: "USD", payee: "acme", reference: "r1" } },
      reader,
    );
    assert.match(spent.content[0]?.text ?? "", /deferred:approval-required:pay-1/);
    const rec = (await ledger.decisions()).find((d) => d.claims.ref === "pay-1")!;
    assert.equal(rec.claims.decision, "defer");
    assert.equal(rec.claims.reasonCode, "approval-required");
    assert.equal((await proxy.inputsLog.get("pay-1"))?.sessionTaint?.sourceRef, "read-1");
  });

  it("leaves a policy hash unchanged until a new key is written", () => {
    const plain = loadPolicy(POLICY);
    assert.equal(loadPolicy(POLICY).hash, plain.hash);
    const labelled = loadPolicy({ ...POLICY, toolLabels: { "message.read": [] } });
    assert.notEqual(labelled.hash, plain.hash);
    assert.throws(() => parsePolicyDocument({ ...POLICY, toolLabel: {} }), /policy-unknown-key:toolLabel/);
    assert.equal(plain.toolLabels["message.read"], undefined);
    assert.equal(plain.sessionTaint, "hold");
    assert.equal(plain.unlabelledDownstream, "both");
  });

  it("still denies a blocked host, and records the session on that deny", async () => {
    const ledger = new MemoryLedger();
    const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["blocked"]) });
    const out = await proxy.call(
      { name: "message.send", arguments: { to: "a@evil.example", text: "hi" } },
      reader,
    );
    assert.match(out.content[0]?.text ?? "", /denied:egress-blocked:blocked/);
    assert.deepEqual(seen, []);
    const inputs = await proxy.inputsLog.get("blocked");
    assert.equal(inputs?.session, "tok-1");
    assert.equal(inputs?.toolLabels?.egress, true);
    assert.equal(inputs?.sessionTaint, undefined);
  });
});
