import { strict as assert } from "node:assert";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { approvePending, approvalsLogFor } from "../packages/proxy/src/approvals.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { appendTaintClearLine } from "../packages/proxy/src/session-taint.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "../packages/proxy/tests/helpers.ts";

const approvePolicy = loadPolicy({
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
  ],
});

const taintPolicy = loadPolicy({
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
  ],
});

describe("product reader verifies remaining decision types", () => {
  it("verifyLedger verifies an approval-model-refusal record", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-refusal-"));
    const ledger = new FileLedger(dir);
    try {
      const proxy = createProxy({
        policy: approvePolicy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["hold-1"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const held = await proxy.call(
        { name: "memory.put", arguments: { id: "n1", body: { n: 1 }, _ref: "hold-1" } },
        { brain: "brain-1", scopes: new Set(["verax:memory"]) },
      );
      assert.match(held.content[0]?.text ?? "", /deferred:approval-required:hold-1/);
      const outcome = await approvePending({
        ledger,
        recordSigner: RECORD_SIGNER,
        now: () => 100,
        nonce: () => "refuse-1",
        ref: "hold-1",
        approverId: "operator-1",
        via: "cli",
        policyHash: approvePolicy.hash,
        approvals: approvalsLogFor(ledger),
        modelIdentity: async () => ({
          id: "local-1",
          digest: null,
          source: "declared",
          refusal: "model-weights-changed:brain-1",
        }),
      });
      assert.equal(outcome.ok, false);
      ledger.close();
      const verified = await verifyLedger(dir, {
        publicKeyPem: RECORD_SIGNER.publicKeyPem,
        effectPublicKeyPem: EFFECT_SIGNER.publicKeyPem,
      });
      assert.equal(verified.ok, true, JSON.stringify(verified));
      assert.ok(verified.signaturesValid > 0);
      assert.equal(verified.signaturesInvalid, 0);
      const decisions = readFileDecisions(dir);
      assert.ok(decisions.some((row) => row.reasonCode === "model-weights-changed:brain-1"));
    } finally {
      try {
        ledger.close();
      } catch {
        // Already closed after the writes.
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("verifyLedger verifies a taint-clear-decision record", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-taint-"));
    const ledger = new FileLedger(dir);
    try {
      const proxy = createProxy({
        policy: taintPolicy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["read-1", "clear-1"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const reader = { brain: "brain-1", scopes: new Set(["verax:act", "verax:read"]), jti: "tok-1" };
      await proxy.call({ name: "message.read", arguments: {} }, reader);
      appendTaintClearLine(dir, { session: "tok-1", by: "operator", atMs: 50 });
      const send = await proxy.call(
        { name: "message.send", arguments: { to: "a@mail.example", text: "hi", _ref: "send-1" } },
        reader,
      );
      assert.equal(send.isError, false);
      ledger.close();
      const verified = await verifyLedger(dir, {
        publicKeyPem: RECORD_SIGNER.publicKeyPem,
        effectPublicKeyPem: EFFECT_SIGNER.publicKeyPem,
      });
      assert.equal(verified.ok, true, JSON.stringify(verified));
      assert.ok(verified.signaturesValid > 0);
      assert.equal(verified.signaturesInvalid, 0);
      const decisions = readFileDecisions(dir);
      assert.ok(decisions.some((row) => row.reasonCode === "taint-cleared"));
    } finally {
      try {
        ledger.close();
      } catch {
        // Already closed after the writes.
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

function readFileDecisions(dir: string): Array<{ reasonCode?: string }> {
  return readFileSync(join(dir, "decisions.jsonl"), "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim() !== "")
    .map((line) => {
      const parsed = JSON.parse(line) as { claims?: { reasonCode?: string } };
      return { reasonCode: parsed.claims?.reasonCode };
    });
}
