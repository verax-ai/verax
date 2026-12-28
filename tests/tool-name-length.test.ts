// The name of a tool goes into the signed record twice, and a record has an upper size its reader
// takes. A name with no upper size of its own wrote a record that nobody could read again, and the
// chain of the ledger was broken from there on.

import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";

import { signDecisionRecord } from "@cedulon/core";
import { FileLedger, MAX_TOOL_NAME_BYTES, sha256Canonical, TOOL_NAME_TOO_LONG, verifyLedger } from "@verax-ai/proxy";

import { haltBody, resumeBody } from "../packages/body/src/halt.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import type { DecisionInputs } from "../packages/proxy/src/types.ts";

const pems = () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
};
const agent = { brain: "agent-a", scopes: new Set(["verax:read", "verax:memory"]) };

describe("the length of a tool name", () => {
  let base: string;
  let policyFile: string;
  let n = 0;

  before(() => {
    base = mkdtempSync(join(tmpdir(), "verax-name-"));
    policyFile = join(base, "policy.json");
    writeFileSync(
      policyFile,
      JSON.stringify({
        version: 1,
        default: "deny",
        rules: [{ id: "read", tool: "memory.get", requires: ["verax:read"], mode: "allow", text: "An agent may read." }],
      }),
    );
  });
  after(() => rmSync(base, { recursive: true, force: true }));

  const open = () => {
    const stateDir = join(base, `state-${(n += 1)}`);
    mkdirSync(stateDir, { mode: 0o700 });
    const keys = pems();
    return { stateDir, services: createBodyServices({ stateDir, policyFile, recordSigner: keys, effectSigner: keys }) };
  };
  const said = (answer: { content?: { text?: string }[] }) => answer.content?.[0]?.text ?? "";
  const claimsOf = (stateDir: string) =>
    readFileSync(join(stateDir, "decisions.jsonl"), "utf8")
      .split("\n")
      .filter(Boolean)
      .map((line) => (JSON.parse(line) as { claims: { subject: string; effectClass: string; reasonCode: string; requestHash: string } }).claims);
  const read = { name: "memory.get", arguments: { id: "none" } };

  it("refuses one past the limit under a word of its own, and the ledger still verifies", async () => {
    for (const name of ["x".repeat(MAX_TOOL_NAME_BYTES + 1), "x".repeat(8_000), "x".repeat(500_000), "\u{1F600}".repeat(MAX_TOOL_NAME_BYTES / 4 + 1)]) {
      const { stateDir, services } = open();
      try {
        await services.proxy.call(read, agent);
        const refused = await services.proxy.call({ name, arguments: { note: "kept in the hash" } }, agent);
        assert.equal(refused.isError, true);
        assert.match(said(refused), new RegExp(`^denied:${TOOL_NAME_TOO_LONG}:`));
        await services.proxy.call(read, agent);
      } finally {
        await services.ledger.close();
      }
      const report = await verifyLedger(stateDir);
      assert.deepEqual(report.problems, [], String(name.length));
      assert.equal(report.ok, true);
      const claims = claimsOf(stateDir)[1]!;
      assert.equal(claims.reasonCode, TOOL_NAME_TOO_LONG);
      assert.equal(claims.subject, TOOL_NAME_TOO_LONG);
      assert.equal(claims.effectClass, TOOL_NAME_TOO_LONG);
      // Which name it was is still held by the record: the request it signs is the one that came in.
      assert.equal(claims.requestHash, sha256Canonical({ name, arguments: { note: "kept in the hash" } }));
    }
  });

  it("decides one at the limit as before, by its bytes and not by its letters", async () => {
    for (const name of ["x".repeat(MAX_TOOL_NAME_BYTES), "\u{1F600}".repeat(MAX_TOOL_NAME_BYTES / 4)]) {
      const { stateDir, services } = open();
      try {
        assert.match(said(await services.proxy.call({ name, arguments: {} }, agent)), /^denied:no-rule:/);
      } finally {
        await services.ledger.close();
      }
      assert.deepEqual((await verifyLedger(stateDir)).problems, []);
      assert.equal(claimsOf(stateDir)[0]!.subject, name);
    }
  });

  it("keeps the ledger sound where another refusal comes before it", async () => {
    const name = "x".repeat(8_000);
    const { stateDir, services } = open();
    try {
      haltBody(stateDir, "operator-1", "cli", Date.now());
      assert.match(said(await services.proxy.call({ name, arguments: {} }, agent)), /^denied:halted:/);
      resumeBody(stateDir, "operator-1", "cli", Date.now());
      // The credential went while the call waited.
      assert.match(said(await services.proxy.call({ name, arguments: {} }, agent, () => "token-revoked")), /^denied:token-revoked:/);
      assert.match(said(await services.proxy.call({ name, arguments: { _ref: "not a ref" } }, agent)), /^denied:/);
    } finally {
      await services.ledger.close();
    }
    const report = await verifyLedger(stateDir);
    assert.deepEqual(report.problems, []);
    assert.ok(claimsOf(stateDir).every((claims) => claims.subject.length < 100));
  });

  it("writes no record that its own reader would refuse, whatever made it long", async () => {
    const stateDir = join(base, `state-${(n += 1)}`);
    mkdirSync(stateDir, { mode: 0o700 });
    const ledger = new FileLedger(stateDir, { recordSigner: pems() });
    const profile = ledger.signingProfile();
    const inputs: DecisionInputs = { principal: { brain: "agent-a", scopes: [] }, inputs: [] };
    const inputsHash = profile.digest(inputs);
    const append = (ref: string, subject: string) =>
      ledger.appendDecisionChained(profile, { ref, inputs, inputsHash }, () => ({
        decider: "verax-proxy",
        subject,
        requestHash: "11".repeat(32),
        policyHash: "22".repeat(32),
        inputsHash,
        decision: "deny" as const,
        reasonCode: "no-rule",
        ref,
        effectHash: null,
        effectClass: subject,
        timestampMs: 1_800_000_000_000,
        nonce: ref,
      }));
    try {
      await append("r-1", "memory.get");
      await assert.rejects(append("r-2", "x".repeat(9_000)), /decision-record-unreadable:cbor-too-large/);
      await append("r-3", "memory.get");
    } finally {
      ledger.close();
    }
    assert.equal(claimsOf(stateDir).length, 2);
    assert.equal(readFileSync(join(stateDir, "inputs.jsonl"), "utf8").includes("r-2"), false);
    const report = await verifyLedger(stateDir);
    assert.deepEqual(report.problems, []);
  });

  it("says of a record an older body wrote that it is too large to be read back", async () => {
    const stateDir = join(base, `state-${(n += 1)}`);
    mkdirSync(stateDir, { mode: 0o700 });
    const keys = pems();
    const row = (ref: string, subject: string) =>
      signDecisionRecord(
        {
          decider: "verax-proxy",
          subject,
          requestHash: "11".repeat(32),
          policyHash: "22".repeat(32),
          inputsHash: "33".repeat(32),
          decision: "deny",
          reasonCode: "no-rule",
          ref,
          effectHash: null,
          effectClass: subject,
          timestampMs: 1_800_000_000_000,
          nonce: ref,
          prevRecordHash: null,
        },
        keys.privateKeyPem,
        keys.publicKeyPem,
      );
    const large = row("r-1", "x".repeat(9_000));
    const changed = { ...row("r-2", "memory.get"), coseHex: row("r-3", "memory.put").coseHex };
    const notes = async (record: unknown) => {
      writeFileSync(join(stateDir, "decisions.jsonl"), `${JSON.stringify(record)}\n`);
      const report = await verifyLedger(stateDir);
      assert.equal(report.ok, false);
      return report.problems.filter((problem) => problem.startsWith("signature does not verify: record 0"));
    };
    assert.match((await notes(large))[0] ?? "", /\(ref r-1\): it is too large to be read back/);
    // A row that was changed gets no such excuse.
    assert.deepEqual(await notes(changed), ["signature does not verify: record 0 (ref r-2)"]);
  });
});
