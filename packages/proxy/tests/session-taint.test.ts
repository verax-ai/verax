import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { decisionRecordHash, verifyDecisionRecord } from "@cedulon/core";
import { generateEffectExtractKeys, signEffectExtract } from "@cedulon/effect-extract";

import { approvePending } from "../src/approvals.ts";
import { explain } from "../src/explain.ts";
import { effectDescriptor, sha256Canonical } from "../src/hash.ts";
import { FileLedger, MemoryLedger } from "../src/ledger.ts";
import { loadPolicy, parsePolicyDocument } from "../src/policy.ts";
import { policyHashUnder } from "../src/signing-profile.ts";
import {
  appendTaintClearLine,
  applyTaintClearFile,
  createTaintMemory,
  noteTaintReturn,
  sessionIdOf,
  taintReplayHooks,
} from "../src/session-taint.ts";
import { tenantKey } from "../src/tenant.ts";
import { createProxy } from "../src/proxy.ts";
import type { DecisionInputs, Principal, ToolCall, ToolResult } from "../src/types.ts";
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

const toolKeys = generateEffectExtractKeys();
const toolReceipt = (call: ToolCall, ref: string) =>
  signEffectExtract(
    {
      deciderId: "verax-proxy",
      channelId: "tool",
      windowStartMs: 1,
      windowEndMs: 2,
      effects: [{ ref, effectHash: sha256Canonical(effectDescriptor(call.name, call.arguments)), effectClass: call.name, timestampMs: 1 }],
    },
    toolKeys.privateKeyPem,
    toolKeys.publicKeyPem,
  );

function proxyOf(opts: {
  ledger: MemoryLedger | FileLedger;
  nonce: () => string;
  policy?: unknown;
  downstreamTools?: ReadonlySet<string>;
  now?: () => number;
  /** The tools sign their own effect rows. */
  toolsSign?: boolean;
}) {
  const seen: string[] = [];
  const proxy = createProxy({
    policy: loadPolicy(opts.policy ?? POLICY),
    effectSigner: EFFECT_SIGNER,
    ledger: opts.ledger,
    now: opts.now ?? tickingNow(),
    nonce: opts.nonce,
    ...(opts.downstreamTools ? { downstreamTools: opts.downstreamTools } : {}),
    inner: async (call, _principal, ref) => {
      seen.push(call.name);
      return opts.toolsSign ? { ...ok(), effectReceipt: toolReceipt(call, ref!) } : ok();
    },
  });
  return { proxy, seen };
}

const readCall: ToolCall = { name: "message.read", arguments: {} };
const sendCall: ToolCall = { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-1" } };

describe("session taint", { concurrency: 1 }, () => {
  it("holds an egress call after an untrusted read and names that call", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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

    const bare = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const bareProxy = proxyOf({ ledger: bare, nonce: queuedNonce(["send-bare"]) });
    const noJti: Principal = { brain: "brain-1", scopes: reader.scopes };
    const bareSend = await bareProxy.proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
      noJti,
    );
    assert.equal(bareSend.isError, false);
    assert.equal(bareSend.content[0]?.text, "ok");
    assert.deepEqual(bareProxy.seen, ["message.send"]);
    const bareInputs = await bareProxy.proxy.inputsLog.get("send-bare");
    assert.equal(bareInputs !== null && "session" in bareInputs, false);
    const bareRec = (await bare.decisions())[0]!;
    assert.equal(bareRec.claims.decision, "allow");
    assert.equal(bareRec.claims.reasonCode, "allow");
  });

  it("runs a held call the operator approves, and the next egress call stays held", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const now = tickingNow();
    const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1", "used-1"]), now });
    await proxy.call(readCall, reader);
    const held = await proxy.call(sendCall, reader);
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:send-1/);
    const approved = await approvePending({
      ledger,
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
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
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
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    const quiet = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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

    const denied = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    assert.equal(plain.toolLabels?.["message.read"], undefined);
    assert.equal(plain.sessionTaint, "hold");
    assert.equal(plain.unlabelledDownstream, "both");
  });

  it("still denies a blocked host, and records the session on that deny", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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

  it("holds a long jti and a jti that contains a control character", async () => {
    const failures: string[] = [];
    for (const jti of ["j".repeat(257), "tab\there"]) {
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1"]) });
      const principal: Principal = { ...reader, jti };
      const read = await proxy.call(readCall, principal);
      const send = await proxy.call(sendCall, principal);
      const text = send.content[0]?.text ?? "";
      const inputs = await proxy.inputsLog.get("send-1");
      if (read.isError || !/deferred:approval-required:send-1/.test(text) || seen.join(",") !== "message.read" || inputs?.session !== jti || inputs?.sessionTaint?.sourceRef !== "read-1") {
        failures.push(`${JSON.stringify(jti)} readError=${read.isError} send=${text} seen=${seen.join(",")} session=${inputs?.session ?? ""} source=${inputs?.sessionTaint?.sourceRef ?? ""}`);
      }
    }
    assert.deepEqual(failures, []);
  });

  it("does not track an outgoing call when no jti is present", async () => {
    const failures: string[] = [];
    for (const jti of [undefined, ""] as const) {
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["send-none"]) });
      const noJti: Principal = { brain: "brain-1", scopes: reader.scopes, ...(jti === "" ? { jti } : {}) };
      const send = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
        noJti,
      );
      const text = send.content[0]?.text ?? "";
      const rec = (await ledger.decisions())[0];
      const inputs = await proxy.inputsLog.get("send-none");
      if (
        send.isError ||
        text !== "ok" ||
        seen.join(",") !== "message.send" ||
        rec?.claims.decision !== "allow" ||
        rec?.claims.reasonCode !== "allow" ||
        (inputs !== null && "session" in inputs)
      ) {
        failures.push(`${jti === undefined ? "absent" : "empty"} send=${text} decision=${rec?.claims.decision} reason=${rec?.claims.reasonCode}`);
      }
    }
    assert.deepEqual(failures, []);
    const deniedLedger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const deniedProxy = proxyOf({
      ledger: deniedLedger,
      nonce: queuedNonce(["send-deny"]),
      policy: { ...POLICY, sessionTaint: "deny" },
    });
    const denied = await deniedProxy.proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
      { brain: "brain-1", scopes: reader.scopes },
    );
    assert.equal(denied.isError, false);
    assert.equal(denied.content[0]?.text, "ok");
    assert.deepEqual(deniedProxy.seen, ["message.send"]);
    const deniedRec = (await deniedLedger.decisions())[0]!;
    assert.equal(deniedRec.claims.decision, "allow");
    assert.equal(deniedRec.claims.reasonCode, "allow");
  });

  it("does not hold one issuer because another issuer read on the same jti", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-a", "send-b"]) });
    const shared = "shared-jti";
    const a: Principal = { brain: "alice", iss: "https://issuer-a.example", scopes: reader.scopes, jti: shared };
    const b: Principal = { brain: "alice", iss: "https://issuer-b.example", scopes: reader.scopes, jti: shared };
    await proxy.call(readCall, a);
    const sent = await proxy.call(
      { name: "message.send", arguments: { to: "a@mail.example", text: "hi" } },
      b,
    );
    assert.equal(sent.isError, false);
    assert.equal(sent.content[0]?.text, "ok");
    assert.deepEqual(seen, ["message.read", "message.send"]);
  });

  it("one clear does not open the other issuer's session", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-tenants-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const { proxy, seen } = proxyOf({
        ledger,
        nonce: queuedNonce(["read-a", "read-b", "clear-a"]),
      });
      const shared = "shared-jti";
      const a: Principal = { brain: "alice", iss: "https://issuer-a.example", scopes: reader.scopes, jti: shared };
      const b: Principal = { brain: "alice", iss: "https://issuer-b.example", scopes: reader.scopes, jti: shared };
      const keyOf = (principal: Principal) =>
        createHash("sha256").update(tenantKey(principal) + (principal.jti ?? ""), "utf8").digest("hex");
      assert.notEqual(keyOf(a), keyOf(b));
      await proxy.call(readCall, a);
      await proxy.call(readCall, b);
      appendTaintClearLine(dir, { session: keyOf(a), by: "operator", atMs: 50 });
      const opened = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-a" } },
        a,
      );
      assert.equal(opened.isError, false);
      assert.equal(opened.content[0]?.text, "ok");
      const held = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-b" } },
        b,
      );
      assert.match(held.content[0]?.text ?? "", /deferred:approval-required:send-b/);
      assert.deepEqual(seen, ["message.read", "message.read", "message.send"]);
      const heldRec = (await ledger.decisions()).find((d) => d.claims.ref?.endsWith(":send-b"));
      assert.equal(heldRec?.claims.reasonCode, "session-tainted");
      assert.equal(sessionIdOf(a), keyOf(a));
      assert.equal(sessionIdOf(b), keyOf(b));
    } finally {
      ledger.close();
    }
  });

  it("skips a clear line whose atMs is not a non-negative safe integer", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-bad-at-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const errLines: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      errLines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1", "read-2"]) });
      await proxy.call(readCall, reader);
      writeFileSync(
        join(dir, "taint-clear.jsonl"),
        [
          '{"session":"tok-1","by":"op","via":"cli","atMs":-1}',
          '{"session":"tok-1","by":"op","via":"cli","atMs":1.5}',
          '{"session":"tok-1","by":"op","via":"cli","atMs":1e308}',
        ].join("\n") + "\n",
        "utf8",
      );
      const again = await proxy.call(readCall, reader);
      assert.equal(again.isError, false);
      const send = await proxy.call(sendCall, reader);
      assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-1/);
      assert.deepEqual(seen, ["message.read", "message.read"]);
      const stderr = errLines.join("");
      assert.match(stderr, /taint-clear skipped taint-clear\.jsonl:1/);
      assert.match(stderr, /taint-clear skipped taint-clear\.jsonl:2/);
      assert.match(stderr, /taint-clear skipped taint-clear\.jsonl:3/);
      assert.equal(
        (await ledger.decisions()).some((d) => d.claims.reasonCode === "taint-cleared"),
        false,
      );
    } finally {
      process.stderr.write = orig;
      ledger.close();
    }
  });

  it("skips a clear line whose atMs is the max safe integer", async () => {
    const atMs = 9007199254740991;
    assert.equal(Number.isSafeInteger(atMs), true);
    assert.equal(Number.isSafeInteger(atMs + 1), false);
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-max-at-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const errLines: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      errLines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      const { proxy, seen } = proxyOf({
        ledger,
        nonce: queuedNonce(["read-1", "send-1", "send-2", "send-3", "pay-1"]),
      });
      await proxy.call(readCall, reader);
      writeFileSync(
        join(dir, "taint-clear.jsonl"),
        `${JSON.stringify({ session: "tok-1", by: "op", via: "cli", atMs })}\n`,
        "utf8",
      );
      const sends: ToolResult[] = [];
      for (const ref of ["send-1", "send-2", "send-3"]) {
        sends.push(
          await proxy.call(
            { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: ref } },
            reader,
          ),
        );
      }
      const spent = await proxy.call(
        { name: "spend", arguments: { amountMinor: 100, currency: "USD", payee: "acme", reference: "r1", _ref: "pay-1" } },
        reader,
      );
      for (const send of sends) {
        assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-/);
      }
      assert.match(spent.content[0]?.text ?? "", /deferred:approval-required:pay-1/);
      assert.deepEqual(seen, ["message.read"]);
      const skips = errLines.join("").split("\n").filter((line) => line.includes("taint-clear skipped"));
      assert.deepEqual(skips, ["verax-proxy: taint-clear skipped taint-clear.jsonl:1"]);
      assert.equal(
        (await ledger.decisions()).some((d) => d.claims.reasonCode === "taint-cleared"),
        false,
      );
      assert.equal((await proxy.inputsLog.get("pay-1"))?.sessionTaint?.sourceRef, "read-1");
    } finally {
      process.stderr.write = orig;
      ledger.close();
    }
  });

  it("does not sign a clear line again when its effect row throws", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-effect-throw-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const errLines: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      errLines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      const { proxy, seen } = proxyOf({ ledger, nonce: queuedNonce(["read-1", "clear-1", "send-1", "send-2"]) });
      await proxy.call(readCall, reader);
      const origAppend = ledger.appendEffect.bind(ledger);
      ledger.appendEffect = async (row, witnessClass, resultHash, externalReceipt) => {
        if (row.effectClass === "verax.control") throw new Error("effect-down");
        return origAppend(row, witnessClass, resultHash, externalReceipt);
      };
      writeFileSync(
        join(dir, "taint-clear.jsonl"),
        `${JSON.stringify({ session: "tok-1", by: "op", via: "cli", atMs: 50 })}\n`,
        "utf8",
      );
      const first = await proxy.call(sendCall, reader);
      const second = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-2" } },
        reader,
      );
      assert.match(first.content[0]?.text ?? "", /deferred:approval-required:send-1/);
      assert.match(second.content[0]?.text ?? "", /deferred:approval-required:send-2/);
      assert.deepEqual(seen, ["message.read"]);
      const clears = (await ledger.decisions()).filter((d) => d.claims.reasonCode === "taint-cleared");
      assert.equal(clears.length, 1);
      const failed = errLines.join("").split("\n").filter((line) => line.includes("taint-clear failed"));
      assert.deepEqual(failed, ["verax-proxy: taint-clear failed taint-clear.jsonl:1: effect-down"]);
    } finally {
      process.stderr.write = orig;
      ledger.close();
    }
  });

  it("replays 4000 records in bounded time without blocking another session", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-replay-"));
    const total = 4000;
    const seedRef = "read-seed";
    const seedInputs: DecisionInputs = {
      principal: { brain: "brain-1", scopes: ["verax:act", "verax:pay", "verax:read"] },
      inputs: [],
      session: "tok-1",
      toolLabels: { readsUntrusted: true },
    };
    const decisionLines: string[] = [];
    const inputLines: string[] = [];
    for (let i = 0; i < total - 1; i += 1) {
      const inputs: DecisionInputs = {
        principal: { brain: "filler", scopes: [] },
        inputs: [],
        n: i,
        pad: "0123456789".repeat(20),
      } as DecisionInputs;
      const ref = `f${i}`;
      inputLines.push(JSON.stringify({ ref, inputs }));
      decisionLines.push(
        JSON.stringify({
          claims: {
            ref,
            requestHash: "ab".repeat(32),
            inputsHash: sha256Canonical(inputs),
            policyHash: "cd".repeat(32),
            decision: "deny",
            reasonCode: "no-rule",
            subject: "memory.get",
            timestampMs: 1_700_000_000_000,
            nonce: ref,
            prevRecordHash: null,
            effectHash: null,
            effectClass: null,
            decider: "verax-proxy",
          },
          publicKeyPem: "test",
          encoding: "cose",
          coseHex: "00",
        }),
      );
    }
    inputLines.push(JSON.stringify({ ref: seedRef, inputs: seedInputs }));
    decisionLines.push(
      JSON.stringify({
        claims: {
          ref: seedRef,
          requestHash: "ef".repeat(32),
          inputsHash: sha256Canonical(seedInputs),
          policyHash: "cd".repeat(32),
          decision: "allow",
          reasonCode: "allow",
          subject: "message.read",
          timestampMs: 1_700_000_000_000,
          nonce: seedRef,
          prevRecordHash: null,
          effectHash: "11".repeat(32),
          effectClass: "message.read",
          decider: "verax-proxy",
        },
        publicKeyPem: "test",
        encoding: "cose",
        coseHex: "00",
      }),
    );
    writeFileSync(join(dir, "decisions.jsonl"), `${decisionLines.join("\n")}\n`, "utf8");
    writeFileSync(join(dir, "inputs.jsonl"), `${inputLines.join("\n")}\n`, "utf8");
    writeFileSync(
      join(dir, "effects.jsonl"),
      `${JSON.stringify({
        row: {
          ref: seedRef,
          effectHash: "11".repeat(32),
          effectClass: "message.read",
          timestampMs: 1_700_000_000_000,
          actor: "brain-1",
        },
        witnessClass: "self",
      })}\n`,
      "utf8",
    );
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const { proxy } = proxyOf({ ledger, nonce: queuedNonce(["spare-1", "spare-2"]) });
      let reads = 0;
      const orig = ledger.decisions.bind(ledger);
      let notifyReplay = (): void => {};
      const replayStarted = new Promise<void>((resolve) => {
        notifyReplay = resolve;
      });
      ledger.decisions = async () => {
        reads += 1;
        // The first read is the control sync, outside the admission queue.
        // The second is the taint replay.
        if (reads === 2) notifyReplay();
        return orig();
      };
      const markedStarted = performance.now();
      const marked = proxy.call(sendCall, reader);
      await replayStarted;
      const other: Principal = { brain: "brain-2", scopes: new Set(["verax:read"]), jti: "other-1" };
      const unmarkedStarted = performance.now();
      const got = await proxy.call({ name: "memory.get", arguments: { id: "m1", _ref: "get-1" } }, other);
      const unmarkedMs = performance.now() - unmarkedStarted;
      const sent = await marked;
      const markedMs = performance.now() - markedStarted;
      assert.equal(got.isError, false);
      assert.match(sent.content[0]?.text ?? "", /deferred:approval-required:send-1/);
      assert.equal((await proxy.inputsLog.get("send-1"))?.sessionTaint?.sourceRef, seedRef);
      assert.ok(
        markedMs < 3000 && unmarkedMs < 1000,
        `replay ${markedMs.toFixed(0)} ms over ${total} records; unmarked call waited ${unmarkedMs.toFixed(0)} ms`,
      );
    } finally {
      ledger.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("replays a clear that finished before the read, and ignores a halted read", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-order-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    let release!: () => void;
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    let started!: () => void;
    const readStarted = new Promise<void>((resolve) => {
      started = resolve;
    });
    const proxy = createProxy({
      policy: loadPolicy(POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(),
      nonce: queuedNonce(["read-1"]),
      inner: async (call) => {
        if (call.name === "message.read") {
          started();
          await hold;
        }
        return ok();
      },
    });
    const pending = proxy.call(readCall, reader);
    await readStarted;
    appendTaintClearLine(dir, { session: "tok-1", by: "op-1", atMs: 1_700_000_000_000 });
    await applyTaintClearFile({
      stateDir: dir,
      now: () => 2_000_000_000_000,
      nonce: queuedNonce(["clear-1"]),
      policyHash: (profile) => policyHashUnder(loadPolicy(POLICY), profile),
      inputsLog: proxy.inputsLog,
      ledger,
      memory: createTaintMemory(),
    });
    release();
    const read = await pending;
    assert.equal(read.isError, false);
    ledger.close();
    const restarted = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const next = proxyOf({ ledger: restarted, nonce: queuedNonce(["send-9"]) });
      const send = await next.proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-9" } },
        reader,
      );
      // The policy would allow message.send. The hold's wire text stays
      // approval-required; the reason and the signed inputs name the taint.
      assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-9/);
      const sendInputs = await next.proxy.inputsLog.get("send-9");
      assert.equal(sendInputs?.sessionTaint?.sourceRef, "read-1");
      assert.equal(typeof sendInputs?.sessionTaint?.sourceRecordId, "string");
      const sendRec = (await restarted.decisions()).find((d) => d.claims.ref === "send-9");
      assert.equal(sendRec?.claims.decision, "defer");
      assert.equal(sendRec?.claims.reasonCode, "session-tainted");
    } finally {
      restarted.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not taint a session whose approved read was only halted", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-halted-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const readApprove = {
      ...POLICY,
      rules: POLICY.rules.map((rule) => (rule.tool === "message.read" ? { ...rule, mode: "approve" as const } : rule)),
    };
    const tokenB: Principal = { ...reader, jti: "tok-B" };
    try {
      const { proxy } = proxyOf({
        ledger,
        policy: readApprove,
        nonce: queuedNonce(["read-1", "allow-1"]),
      });
      const held = await proxy.call({ name: "message.read", arguments: { _ref: "read-1" } }, reader);
      assert.match(held.content[0]?.text ?? "", /deferred:approval-required:read-1/);
      const approved = await approvePending({
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["allow-1"]),
        ref: "read-1",
        approverId: "op-1",
        via: "cli",
        policyHash: (await ledger.decisions()).find((d) => d.claims.ref === "read-1")!.claims.policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true);
      writeFileSync(join(dir, "halted"), "");
      const stopped = await proxy.call({ name: "message.read", arguments: { _ref: "read-1" } }, tokenB);
      assert.match(stopped.content[0]?.text ?? "", /denied:halted/);
      // The switch is already on when the retry enters, so the pre-queue halt
      // denies it. That path does not append message.read:halted. The read
      // never returned, which is what keeps the session clean.
      const returned = (await ledger.effects()).some(
        (effect) => effect.row.effectClass === "message.read" || effect.row.effectClass === "message.read:threw",
      );
      assert.equal(returned, false);
      rmSync(join(dir, "halted"));
      ledger.close();
      const restarted = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      try {
        const next = proxyOf({
          ledger: restarted,
          policy: readApprove,
          nonce: queuedNonce(["resume-1", "send-b"]),
        });
        const send = await next.proxy.call(
          { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-b" } },
          tokenB,
        );
        assert.equal(send.isError, false, send.content[0]?.text);
        assert.equal(send.content[0]?.text, "ok");
        assert.equal((await next.proxy.inputsLog.get("send-b"))?.sessionTaint, undefined);
      } finally {
        restarted.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  for (const toolsSign of [false, true]) it(`taints the session that ran an approved read, including after a restart${toolsSign ? ", also when the tool signed the effect row" : ""}`, async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-receiver-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    const readApprove = {
      ...POLICY,
      rules: POLICY.rules.map((rule) => (rule.tool === "message.read" ? { ...rule, mode: "approve" as const } : rule)),
    };
    const tokenA: Principal = { ...reader, jti: "tok-A" };
    const tokenB: Principal = { ...reader, jti: "tok-B" };
    const sendFor = (ref: string) => ({ name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: ref } });
    try {
      const { proxy } = proxyOf({
        ledger,
        policy: readApprove,
        nonce: queuedNonce(["read-1", "allow-1", "send-b", "send-a"]),
        toolsSign,
      });
      const held = await proxy.call({ name: "message.read", arguments: { _ref: "read-1" } }, tokenA);
      assert.match(held.content[0]?.text ?? "", /deferred:approval-required:read-1/);
      const approved = await approvePending({
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["allow-1"]),
        ref: "read-1",
        approverId: "op-1",
        via: "cli",
        policyHash: (await ledger.decisions()).find((d) => d.claims.ref === "read-1")!.claims.policyHash,
        approvals: proxy.approvals,
        inputsLog: proxy.inputsLog,
      });
      assert.equal(approved.ok, true);
      const ran = await proxy.call({ name: "message.read", arguments: { _ref: "read-1" } }, tokenB);
      assert.equal(ran.isError, false, ran.content[0]?.text);
      const sendB = await proxy.call(sendFor("send-b"), tokenB);
      assert.match(sendB.content[0]?.text ?? "", /deferred:approval-required:send-b/);
      assert.equal((await proxy.inputsLog.get("send-b"))?.sessionTaint?.sourceRef, "allow-1");
      const sendBRec = (await ledger.decisions()).find((d) => d.claims.ref === "send-b");
      assert.equal(sendBRec?.claims.decision, "defer");
      assert.equal(sendBRec?.claims.reasonCode, "session-tainted");
      const sendA = await proxy.call(sendFor("send-a"), tokenA);
      assert.equal(sendA.isError, false, sendA.content[0]?.text);
      assert.equal(sendA.content[0]?.text, "ok");
      assert.equal((await proxy.inputsLog.get("send-a"))?.sessionTaint, undefined);
      assert.equal((await ledger.effects())[0]!.witnessClass, toolsSign ? "third-party" : "self");
      ledger.close();
      const restarted = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      try {
        const next = proxyOf({
          ledger: restarted,
          policy: readApprove,
          nonce: queuedNonce(["send-b2", "send-a2"]),
        });
        const againB = await next.proxy.call(sendFor("send-b2"), tokenB);
        assert.match(againB.content[0]?.text ?? "", /deferred:approval-required:send-b2/);
        assert.equal((await next.proxy.inputsLog.get("send-b2"))?.sessionTaint?.sourceRef, "allow-1");
        const againBRec = (await restarted.decisions()).find((d) => d.claims.ref === "send-b2");
        assert.equal(againBRec?.claims.reasonCode, "session-tainted");
        const againA = await next.proxy.call(sendFor("send-a2"), tokenA);
        assert.equal(againA.isError, false, againA.content[0]?.text);
        assert.equal(againA.content[0]?.text, "ok");
        assert.equal((await next.proxy.inputsLog.get("send-a2"))?.sessionTaint, undefined);
      } finally {
        restarted.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stamps a clear when it is written, so a window still returns the earlier row", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-window-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const { proxy } = proxyOf({
        ledger,
        nonce: queuedNonce(["read-1"]),
        now: () => 1_000_000,
      });
      const read = await proxy.call(readCall, reader);
      assert.equal(read.isError, false);
      appendTaintClearLine(dir, { session: "tok-1", by: "op-1", atMs: 1 });
      await applyTaintClearFile({
        stateDir: dir,
        now: () => 2_000_000,
        nonce: queuedNonce(["clear-1"]),
        policyHash: (profile) => policyHashUnder(loadPolicy(POLICY), profile),
        inputsLog: proxy.inputsLog,
        ledger,
        memory: createTaintMemory(),
      });
      const decisions = await ledger.decisionsWindow(900_000, 2_500_000);
      assert.equal(decisions.more, false);
      assert.equal(decisions.rows.length, 2);
      const effects = await ledger.effectsWindow(900_000, 2_500_000);
      assert.equal(effects.length, 2);
      const clear = (await ledger.decisions()).find((row) => row.claims.reasonCode === "taint-cleared");
      if (!clear) assert.fail("missing taint-cleared decision");
      assert.equal(clear.claims.timestampMs, 2_000_000);
      const inputs = await proxy.inputsLog.get(String(clear.claims.ref));
      assert.equal(inputs?.taintClear?.atMs, 1);
    } finally {
      ledger.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("accepts a policy object that omits the labels added after f7fe6cf", async () => {
    const loaded = loadPolicy(POLICY);
    const legacy = { ...loaded };
    delete (legacy as { toolLabels?: unknown }).toolLabels;
    delete (legacy as { sessionTaint?: unknown }).sessionTaint;
    delete (legacy as { unlabelledDownstream?: unknown }).unlabelledDownstream;
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const proxy = createProxy({
      policy: legacy,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(),
      nonce: queuedNonce(["read-1"]),
      inner: async () => ok(),
    });
    const read = await proxy.call(readCall, reader);
    assert.equal(read.isError, false);
    assert.equal(read.content[0]?.text, "ok");
  });

  it("taints a read whose effect is :threw", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-taint-threw-"));
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(POLICY),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["read-1"]),
        inner: async () => {
          throw new Error("boom");
        },
      });
      await assert.rejects(() => proxy.call(readCall, reader));
      const threw = (await ledger.effects()).some((effect) => effect.row.effectClass === "message.read:threw");
      assert.equal(threw, true);
      ledger.close();
      const restarted = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
      try {
        const next = proxyOf({ ledger: restarted, nonce: queuedNonce(["send-1"]) });
        const send = await next.proxy.call(sendCall, reader);
        assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-1/);
        const sendInputs = await next.proxy.inputsLog.get("send-1");
        assert.equal(sendInputs?.sessionTaint?.sourceRef, "read-1");
        assert.equal(typeof sendInputs?.sessionTaint?.sourceRecordId, "string");
        const sendRec = (await restarted.decisions()).find((d) => d.claims.ref === "send-1");
        assert.equal(sendRec?.claims.decision, "defer");
        assert.equal(sendRec?.claims.reasonCode, "session-tainted");
      } finally {
        restarted.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    // The other branch: message.send is already approve, so the reason stays
    // approval-required and the signed inputs still name the thrown read.
    const dirHeld = mkdtempSync(join(tmpdir(), "verax-taint-threw-held-"));
    const sendApprove = {
      ...POLICY,
      rules: POLICY.rules.map((rule) => (rule.tool === "message.send" ? { ...rule, mode: "approve" as const } : rule)),
    };
    const ledgerHeld = new FileLedger(dirHeld, { recordSigner: RECORD_SIGNER });
    try {
      const proxy = createProxy({
        policy: loadPolicy(sendApprove),
        effectSigner: EFFECT_SIGNER,
        ledger: ledgerHeld,
        now: tickingNow(),
        nonce: queuedNonce(["read-2"]),
        inner: async () => {
          throw new Error("boom");
        },
      });
      await assert.rejects(() => proxy.call(readCall, reader));
      ledgerHeld.close();
      const restarted = new FileLedger(dirHeld, { recordSigner: RECORD_SIGNER });
      try {
        const next = proxyOf({
          ledger: restarted,
          policy: sendApprove,
          nonce: queuedNonce(["send-2"]),
        });
        const send = await next.proxy.call(
          { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-2" } },
          reader,
        );
        assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-2/);
        assert.equal((await next.proxy.inputsLog.get("send-2"))?.sessionTaint?.sourceRef, "read-2");
        const heldRec = (await restarted.decisions()).find((d) => d.claims.ref === "send-2");
        assert.equal(heldRec?.claims.decision, "defer");
        assert.equal(heldRec?.claims.reasonCode, "approval-required");
      } finally {
        restarted.close();
      }
    } finally {
      rmSync(dirHeld, { recursive: true, force: true });
    }
  });

  it("keeps a return the retried replay did not see, and holds the next egress on that source", async () => {
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    let reads = 0;
    const realEffects = ledger.effects.bind(ledger);
    (ledger as { effects: typeof ledger.effects }).effects = async () => {
      reads += 1;
      if (reads === 1) throw new Error("EIO");
      return realEffects();
    };
    const { proxy, seen } = proxyOf({
      ledger,
      nonce: queuedNonce(["send-unreadable", "read-1", "send-held"]),
    });
    const first = await proxy.call({ name: "message.send", arguments: { to: "a@mail.example", text: "hi" } }, reader);
    assert.match(first.content[0]?.text ?? "", /deferred:approval-required:send-unreadable/);
    const failed = (await ledger.decisions()).find((row) => row.claims.ref === "send-unreadable");
    assert.equal(failed?.claims.reasonCode, "taint-unreadable");
    assert.deepEqual(seen, []);
    const session = sessionIdOf(reader);
    assert.ok(session);
    taintReplayHooks.afterRead = (memory) => {
      noteTaintReturn(memory, session, { sourceRecordId: "record-unseen", sourceRef: "read-unseen" }, reader.jti);
    };
    try {
      const read = await proxy.call(readCall, reader);
      assert.equal(read.isError, false);
      const send = await proxy.call({ name: "message.send", arguments: { to: "a@mail.example", text: "later" } }, reader);
      assert.match(send.content[0]?.text ?? "", /deferred:approval-required:send-held/);
      assert.deepEqual(seen, ["message.read"]);
      const inputs = await proxy.inputsLog.get("send-held");
      assert.equal(inputs?.sessionTaint?.sourceRecordId, "record-unseen");
      assert.equal(inputs?.sessionTaint?.sourceRef, "read-unseen");
      const held = (await ledger.decisions()).find((row) => row.claims.ref === "send-held");
      assert.equal(held?.claims.decision, "defer");
      assert.equal(held?.claims.reasonCode, "session-tainted");
    } finally {
      taintReplayHooks.afterRead = null;
    }
  });
});
