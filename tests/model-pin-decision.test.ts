import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";

import { verifyDecisionRecord } from "@cedulon/core";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { createModelGate, runModelPin } from "../packages/body/src/model-pin.ts";
import { renderVerify } from "../packages/body/src/verify-cli.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger, MemoryLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";

const policy = loadPolicy(readFileSync(new URL("../packages/proxy/policy/default.json", import.meta.url), "utf8"));
const brain = "brain-1";
const modelId = "local-1";
const principal = { brain, scopes: new Set(["verax:read"]) };
const call = { name: "memory.get", arguments: { id: "item-1" } };
const original = "pinned weights";
const changed = "replacement weights";
const expectedDigest = createHash("sha256").update(original).digest("hex");
const measuredDigest = createHash("sha256").update(changed).digest("hex");

async function pinnedWeights(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "verax-model-decision-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const weights = join(dir, "weights.bin");
  const inventoryFile = join(dir, "roster.json");
  const model: { id: string; weights: string; pin?: string } = { id: modelId, weights: "weights.bin" };
  const roster = {
    takenAtMs: 1,
    source: "test",
    groups: [{ id: "g", label: "G" }],
    agents: [{ id: brain, label: brain, groupId: "g", kind: "worker", lastRunMs: 1, state: "live", model }],
    orphans: [],
  };
  writeFileSync(weights, original);
  writeFileSync(inventoryFile, JSON.stringify(roster));
  const output: string[] = [];
  const pinCode = await runModelPin({ file: inventoryFile, brain }, {
    out: (line) => output.push(line),
    ask: async () => "yes",
  });
  assert.equal(pinCode, 0, output.join(""));
  const pin = output.join("").match(/"pin": "(sha256:[0-9a-f]{64})"/)?.[1];
  assert.ok(pin, output.join(""));
  model.pin = pin;
  writeFileSync(inventoryFile, JSON.stringify(roster));
  const stateDir = join(dir, "state");
  const gate = createModelGate({ inventoryFile, stateDir, ...RECORD_SIGNER });
  await gate.assertStart();
  return { weights, stateDir, gate };
}

it("signs a model denial and skips dispatch when weights change during admission", async (t) => {
  const { weights, gate } = await pinnedWeights(t);
  const ledger = new MemoryLedger();
  let runs = 0;
  const proxy = createProxy({
    policy,
    recordSigner: RECORD_SIGNER,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: tickingNow(),
    nonce: () => "late-model-change",
    modelIdentity: gate.identity,
    // This admission hook runs after the early model checks and before signing.
    checkTenantMismatch: async () => {
      writeFileSync(weights, changed);
      return false;
    },
    inner: async () => {
      runs += 1;
      return { content: [{ type: "text", text: "ok" }], isError: false };
    },
  });

  const result = await proxy.call(call, principal);
  const decisions = await ledger.decisions();
  assert.equal(decisions.length, 1);
  const denial = decisions[0]!;
  assert.equal(denial.claims.decision, "deny");
  assert.equal(denial.claims.reasonCode, `model-weights-changed:${brain}`);
  assert.equal(denial.claims.effectHash, null);
  assert.equal(verifyDecisionRecord(denial, RECORD_SIGNER.publicKeyPem), true);
  const ref = denial.claims.ref;
  assert.ok(ref);
  const inputs = await inputsLogFor(ledger).get(ref);
  assert.ok(inputs);
  assert.equal(inputs.model?.digest, measuredDigest);
  assert.equal(denial.claims.inputsHash, sha256Canonical(inputs));
  assert.equal(runs, 0);
  assert.equal(result.isError, true);
});

it("signs the expected and measured digests on a model refusal and shows both in verify and explain", async (t) => {
  const { weights, stateDir, gate } = await pinnedWeights(t);
  const ledger = new FileLedger(stateDir);
  const ref = "model-refusal";
  writeFileSync(weights, changed);
  try {
    const proxy = createProxy({
      policy,
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: tickingNow(),
      nonce: () => ref,
      modelIdentity: gate.identity,
      inner: async () => assert.fail("model refusal dispatched the tool"),
    });
    const result = await proxy.call(call, principal);
    assert.equal(result.isError, true);
    const [denial] = await ledger.decisions();
    assert.ok(denial);
    assert.equal(denial.claims.reasonCode, `model-weights-changed:${brain}`);
    assert.equal(verifyDecisionRecord(denial, RECORD_SIGNER.publicKeyPem), true);
    const inputs = await inputsLogFor(ledger).get(ref);
    assert.ok(inputs);
    assert.deepEqual(inputs.model, { id: modelId, digest: measuredDigest, expectedDigest, source: "measured" });
    assert.equal(denial.claims.inputsHash, sha256Canonical(inputs));
  } finally {
    ledger.close();
  }

  const verified = await verifyLedger(stateDir);
  assert.equal(verified.ok, true, JSON.stringify(verified.problems));
  assert.deepEqual(verified.models, [{ ref, id: modelId, digest: measuredDigest, expectedDigest, source: "measured" }]);
  const verifyLine = renderVerify(verified).split("\n").find((line) => line.startsWith(`model ${ref} `));
  assert.ok(verifyLine?.includes(measuredDigest) && verifyLine.includes(expectedDigest), verifyLine);

  const explained: string[] = [];
  assert.equal(await runExplain([stateDir, ref], { write: (out: string) => explained.push(out) }, { write: (out: string) => explained.push(out) }), 0, explained.join(""));
  const explainLine = explained.find((line) => line.startsWith(`model ${modelId} `));
  assert.ok(explainLine?.includes(measuredDigest) && explainLine.includes(expectedDigest), explained.join(""));
});
