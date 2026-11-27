// Model identity: an optional roster declaration, a pin that writes only after
// "yes", a mismatch that is a finding and an incident, and the same fields on
// the ledger. Control characters are built with fromCharCode so this file
// stays ASCII, the same way the downstream pin tests do.

import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { canonical } from "@cedulon/core";
import { parseInventory } from "../packages/inventory/src/index.ts";
import { escapeOperatorLine } from "../packages/body/src/downstream-pin.ts";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { createModelGate, hashWeightsFile, runModelPin, type ModelGate } from "../packages/body/src/model-pin.ts";
import { renderVerify } from "../packages/body/src/verify-cli.ts";
import { inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger, MemoryLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import type { DecisionInputs, Ledger } from "../packages/proxy/src/types.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policy = loadPolicy(readFileSync(join(root, "packages", "proxy", "policy", "default.json"), "utf8"));
const samplePath = join(root, "packages", "inventory", "tests", "fixtures", "inventory-sample.json");
const golden = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden");
const ESC = String.fromCharCode(0x1b);
const RLO = String.fromCharCode(0x202e);
const BACKSLASH = String.fromCharCode(0x5c);

const dirs: string[] = [];
const ledgers: { close(): void }[] = [];
after(() => {
  for (const ledger of ledgers) {
    try {
      ledger.close();
    } catch {
      /* closed already */
    }
  }
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function temp(): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-model-"));
  dirs.push(dir);
  return dir;
}

function resolved(inventoryFile: string, declared: string): string {
  return isAbsolute(declared) ? declared : join(dirname(inventoryFile), declared);
}

function agent(id: string, model?: Record<string, string>): Record<string, unknown> {
  const row: Record<string, unknown> = {
    id,
    label: id,
    groupId: "g",
    kind: "worker",
    lastRunMs: 1,
    state: "live",
  };
  if (model !== undefined) row.model = model;
  return row;
}

function writeRoster(dir: string, agents: Record<string, unknown>[]): string {
  const file = join(dir, "roster.json");
  writeFileSync(
    file,
    JSON.stringify({
      takenAtMs: 1,
      source: "test",
      groups: [{ id: "g", label: "G" }],
      agents,
      orphans: [],
    }),
  );
  return file;
}

function applyPin(file: string, brain: string, pin: string): void {
  const doc = JSON.parse(readFileSync(file, "utf8")) as {
    agents: { id: string; model: { pin?: string } }[];
  };
  const row = doc.agents.find((item) => item.id === brain);
  assert.ok(row);
  row.model.pin = pin;
  writeFileSync(file, JSON.stringify(doc));
}

function printedPin(text: string): string {
  const match = text.match(/"pin": "(sha256:[0-9a-f]{64})"/);
  assert.ok(match, text);
  return match[1]!;
}

async function pin(file: string, brain: string, answer: string): Promise<{ code: number; text: string }> {
  const lines: string[] = [];
  const code = await runModelPin({ file, brain }, { out: (s) => lines.push(s), ask: async () => answer });
  return { code, text: lines.join("") };
}

function openProxy(
  ledger: Ledger,
  identity?: ModelGate["identity"],
  onInner?: () => void,
) {
  let n = 0;
  return createProxy({
    policy,
    recordSigner: RECORD_SIGNER,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: tickingNow(),
    nonce: () => `ref-${n++}`,
    ...(identity ? { modelIdentity: identity } : {}),
    inner: async () => {
      onInner?.();
      return { content: [{ type: "text", text: "ok" }], isError: false };
    },
  });
}

const readScope = (brain: string) => ({ brain, scopes: new Set(["verax:read"]) });

async function decisionInputs(ledger: Ledger): Promise<DecisionInputs> {
  const decisions = await ledger.decisions();
  const ref = decisions[0]?.claims.ref;
  assert.equal(typeof ref, "string");
  const inputs = await inputsLogFor(ledger).get(ref!);
  assert.ok(inputs);
  return inputs;
}

describe("model pin", () => {
  it("a roster with no model field parses and decides as before", async () => {
    const parsed = parseInventory(JSON.parse(readFileSync(samplePath, "utf8")) as unknown);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    for (const row of parsed.value.agents) assert.equal("model" in row, false);

    const bare = new MemoryLedger();
    const bareProxy = openProxy(bare);
    const bareResult = await bareProxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("agent-1"));
    assert.equal(bareResult.isError, false);
    const bareInputs = await decisionInputs(bare);

    const dir = temp();
    const file = join(dir, "roster.json");
    copyFileSync(samplePath, file);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    const gated = new MemoryLedger();
    let ran = 0;
    const gatedProxy = openProxy(gated, (brain) => gate.identity(brain), () => {
      ran += 1;
    });
    const gatedResult = await gatedProxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("agent-1"));
    assert.equal(gatedResult.isError, false);
    assert.equal(ran, 1);
    const gatedInputs = await decisionInputs(gated);
    assert.equal("model" in bareInputs, false);
    assert.equal("model" in gatedInputs, false);
    assert.deepEqual(gatedInputs, bareInputs);
  });

  it("writes a local weights digest only after yes", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const before = readFileSync(file);
    const fileHash = createHash("sha256").update("hello").digest("hex");

    for (const answer of ["no", "y", "YES", "yes "]) {
      const refused = await pin(file, "brain-1", answer);
      assert.equal(refused.code, 1, answer);
      assert.equal(existsSync(join(dir, "models")), false, answer);
      assert.ok(readFileSync(file).equals(before), answer);
    }

    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0);
    assert.ok(readFileSync(file).equals(before));
    assert.match(accepted.text, new RegExp(`sha256 ${fileHash}`));
    assert.match(accepted.text, /size 5/);
    assert.match(accepted.text, /path w\.bin/);
    const pinName = printedPin(accepted.text);
    const manifestPath = join(dir, "models", `${pinName.slice("sha256:".length)}.json`);
    const bytes = readFileSync(manifestPath);
    const manifest = JSON.parse(bytes.toString("utf8")) as {
      measured: boolean;
      weights: { path: string; size: number; sha256: string };
    };
    assert.equal(bytes.toString("utf8"), canonical(manifest));
    assert.equal(createHash("sha256").update(bytes).digest("hex"), pinName.slice("sha256:".length));
    assert.equal(manifest.measured, true);
    assert.equal(manifest.weights.path, "w.bin");
    assert.equal(manifest.weights.size, 5);
    assert.equal(manifest.weights.sha256, fileHash);
  });

  it("escapes model names and paths the way downstream pin does", async () => {
    const dir = temp();
    const id = `m${ESC}${RLO}`;
    const declared = `weights${BACKSLASH}brain.bin`;
    const file = writeRoster(dir, [agent("brain-1", { id, weights: declared })]);
    const weights = resolved(file, declared);
    mkdirSync(dirname(weights), { recursive: true });
    writeFileSync(weights, "hello");
    const shown = await pin(file, "brain-1", "no");
    assert.equal(shown.code, 1);
    assert.equal(shown.text.startsWith(`${escapeOperatorLine(`model ${id}`)}\n`), true, JSON.stringify(shown.text));
    assert.ok(shown.text.includes(`${escapeOperatorLine(`path ${declared}`)}\n`), JSON.stringify(shown.text));
    assert.equal(shown.text.includes(ESC), false, JSON.stringify(shown.text));
    assert.equal(shown.text.includes(RLO), false, JSON.stringify(shown.text));
    assert.equal(existsSync(join(dir, "models")), false);
  });

  it("records a hosted model as declared and never as measured", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1", { id: "hosted-1" })]);
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0);
    assert.ok(accepted.text.includes("Verax cannot measure a hosted model."));
    const pinName = printedPin(accepted.text);
    const manifest = JSON.parse(readFileSync(join(dir, "models", `${pinName.slice("sha256:".length)}.json`), "utf8")) as {
      measured: boolean;
      weights: null;
    };
    assert.equal(manifest.measured, false);
    assert.equal(manifest.weights, null);
    applyPin(file, "brain-1", pinName);

    let hashes = 0;
    const gate = createModelGate({
      inventoryFile: file,
      stateDir: temp(),
      hashFile: async (path) => {
        hashes += 1;
        return hashWeightsFile(path);
      },
    });
    await gate.assertStart();
    assert.equal(hashes, 0);
    const view = await gate.identity("brain-1");
    assert.deepEqual(view, { id: "hosted-1", digest: null, source: "declared", refusal: null });

    const ledger = new MemoryLedger();
    const proxy = openProxy(ledger, (brain) => gate.identity(brain));
    const result = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(result.isError, false);
    const inputs = await decisionInputs(ledger);
    assert.deepEqual(inputs.model, { id: "hosted-1", digest: null, source: "declared" });
    assert.notEqual(inputs.model?.source, "measured");
  });

  it("records an unpinned local model as declared and does not hash it", async () => {
    const dir = temp();
    writeFileSync(join(dir, "w.bin"), "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    let hashes = 0;
    const gate = createModelGate({
      inventoryFile: file,
      stateDir: temp(),
      hashFile: async (path) => {
        hashes += 1;
        return hashWeightsFile(path);
      },
    });
    await gate.assertStart();
    const ledger = new MemoryLedger();
    const proxy = openProxy(ledger, (brain) => gate.identity(brain));
    const result = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(result.isError, false);
    assert.equal(hashes, 0);
    const inputs = await decisionInputs(ledger);
    assert.deepEqual(inputs.model, { id: "local-1", digest: null, source: "declared" });
  });

  it("a changed weights file is a finding, an incident, and a refused decision", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0);
    applyPin(file, "brain-1", printedPin(accepted.text));
    const stateDir = temp();
    const gate = createModelGate({ inventoryFile: file, stateDir });
    await gate.assertStart();
    writeFileSync(weights, "hellp");

    await assert.rejects(() => gate.assertStart(), /model-weights-changed:brain-1/);
    const findings = readFileSync(join(stateDir, "model-findings.jsonl"), "utf8");
    assert.match(findings, /"code":"model-weights-changed:brain-1"/);
    const incidentDir = join(stateDir, "model-incidents");
    const names = readdirSync(incidentDir);
    assert.equal(names.length, 1);
    const incident = JSON.parse(readFileSync(join(incidentDir, names[0]!), "utf8")) as {
      purpose: string;
      triggerCode: string;
      enforcementState: string;
      finding: string;
    };
    assert.equal(incident.purpose, "verax.incident.v1");
    assert.equal(incident.triggerCode, "model-weights-changed");
    assert.equal(incident.enforcementState, "refused");
    assert.equal(incident.finding, "model-weights-changed:brain-1");

    let ran = 0;
    const ledger = new MemoryLedger();
    const proxy = openProxy(ledger, (brain) => gate.identity(brain), () => {
      ran += 1;
    });
    const result = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(ran, 0);
    assert.equal(result.isError, true);
    assert.match(result.content[0]?.text ?? "", /model-weights-changed:brain-1/);
    const decisions = await ledger.decisions();
    assert.equal(decisions[0]?.claims.decision, "deny");
    assert.equal(decisions[0]?.claims.reasonCode, "model-weights-changed:brain-1");
    const inputs = await decisionInputs(ledger);
    assert.equal(inputs.model?.source, "measured");
    assert.equal(inputs.model?.digest, createHash("sha256").update("hello").digest("hex"));
  });

  it("hashes at start and when size or mtime changes, and refuses only that brain", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [
      agent("brain-1", { id: "local-1", weights: "w.bin" }),
      agent("brain-2"),
    ]);
    const accepted = await pin(file, "brain-1", "yes");
    applyPin(file, "brain-1", printedPin(accepted.text));
    let hashes = 0;
    const stateDir = temp();
    const gate = createModelGate({
      inventoryFile: file,
      stateDir,
      hashFile: async (path) => {
        hashes += 1;
        return hashWeightsFile(path);
      },
    });
    await gate.assertStart();
    assert.equal(hashes, 1);

    const ledger = new MemoryLedger();
    let ran = 0;
    const proxy = openProxy(ledger, (brain) => gate.identity(brain), () => {
      ran += 1;
    });
    assert.equal((await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"))).isError, false);
    assert.equal((await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"))).isError, false);
    assert.equal(hashes, 1);
    assert.equal(ran, 2);
    assert.equal(existsSync(join(stateDir, "model-incidents")), false);

    writeFileSync(weights, "hellp");
    const later = new Date(Date.now() + 10_000);
    utimesSync(weights, later, later);
    const refused = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(refused.isError, true);
    assert.match(refused.content[0]?.text ?? "", /model-weights-changed:brain-1/);
    assert.equal(hashes, 2);
    assert.equal(ran, 2);
    assert.equal(existsSync(join(stateDir, "model-incidents")), true);

    const other = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-2"));
    assert.equal(other.isError, false);
    assert.equal(ran, 3);
    assert.equal(hashes, 2);
    const decisions = await ledger.decisions();
    const otherRef = decisions.find((row) => row.claims.decision === "allow" && decisions.indexOf(row) === decisions.length - 1)?.claims.ref;
    assert.equal(typeof otherRef, "string");
    const otherInputs = await inputsLogFor(ledger).get(otherRef!);
    assert.ok(otherInputs);
    assert.equal("model" in otherInputs, false);
  });

  it("puts the model on the ledger, and an old ledger without it still verifies", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const id = `m${ESC}`;
    const file = writeRoster(dir, [agent("brain-1", { id, weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    applyPin(file, "brain-1", printedPin(accepted.text));
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();

    const ledgerDir = temp();
    const ledger = new FileLedger(ledgerDir);
    ledgers.push(ledger);
    const proxy = openProxy(ledger, (brain) => gate.identity(brain));
    const result = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(result.isError, false);
    const decisions = await ledger.decisions();
    const ref = decisions[0]?.claims.ref;
    assert.equal(typeof ref, "string");
    ledger.close();

    const digest = createHash("sha256").update("hello").digest("hex");
    const verified = await verifyLedger(ledgerDir);
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
    assert.deepEqual(verified.models, [{ ref, id, digest, source: "measured" }]);
    const shown = renderVerify(verified);
    assert.ok(shown.includes(escapeOperatorLine(`model ${ref} ${id} digest ${digest} measured`)), shown);
    assert.equal(shown.includes(ESC), false, JSON.stringify(shown));

    let explained = "";
    const explainCode = await runExplain([ledgerDir, ref!], (s) => {
      explained += s;
    });
    assert.equal(explainCode, 0, explained);
    assert.ok(explained.includes(escapeOperatorLine(`model ${id} digest ${digest} measured`)), explained);
    assert.equal(explained.includes(ESC), false, JSON.stringify(explained));

    const oldDir = temp();
    for (const name of ["decisions.jsonl", "effects.jsonl", "inputs.jsonl"]) {
      copyFileSync(join(golden, name), join(oldDir, name));
    }
    const old = await verifyLedger(oldDir);
    assert.equal(old.ok, true, JSON.stringify(old.problems));
    assert.equal("models" in old, false);
  });
});
