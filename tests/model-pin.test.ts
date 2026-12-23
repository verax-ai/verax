// Model identity: an optional roster declaration, a pin that writes only after
// "yes", a mismatch that is a finding and an incident, and the same fields on
// the ledger. Control characters are built with fromCharCode so this file
// stays ASCII, the same way the downstream pin tests do.

import { strict as assert } from "node:assert";
import { createHash, createPublicKey, verify as verifySig } from "node:crypto";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { canonical } from "@cedulon/core";
import { parseInventory } from "../packages/inventory/src/index.ts";
import { runApprove } from "../packages/body/src/approve-cli.ts";
import { runDoctor } from "../packages/body/src/doctor.ts";
import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { escapeOperatorLine } from "../packages/body/src/downstream-pin.ts";
import { runExplain } from "../packages/body/src/explain-cli.ts";
import { createModelGate, hashWeightsFile, runModelPin, type ModelGate } from "../packages/body/src/model-pin.ts";
import { listen } from "../packages/body/src/server.ts";
import { renderVerify, runVerify } from "../packages/body/src/verify-cli.ts";
import { startDevIssuer } from "./issuer-helper.ts";
import { approvePending, approvalsLogFor, loadApprovalsFromDir } from "../packages/proxy/src/approvals.ts";
import { inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger, MemoryLedger } from "../packages/proxy/src/ledger.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import type { DecisionInputs, Ledger } from "../packages/proxy/src/types.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, tickingNow } from "../packages/proxy/tests/helpers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");
const policy = loadPolicy(readFileSync(policyFile, "utf8"));
const audience = "http://127.0.0.1/verax-model-pin";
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

function breakOneJsonCharacter(file: string): void {
  const text = readFileSync(file, "utf8");
  const at = text.indexOf(":");
  assert.ok(at > 0);
  writeFileSync(file, `${text.slice(0, at)};${text.slice(at + 1)}`);
}

/** A content-addressed file in `models/`, which is what `verax model pin` writes. */
function plantManifest(dir: string): void {
  const folder = join(dir, "models");
  mkdirSync(folder, { recursive: true });
  const body = "{\"v\":1}\n";
  const digest = createHash("sha256").update(body).digest("hex");
  writeFileSync(join(folder, `${digest}.json`), body);
}

async function closeServer(server: Server): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

/** Start must throw. A start that opens is closed, then the assertion fails. */
async function assertStartRefused(inventoryFile: string, stateDir: string, pattern: RegExp): Promise<void> {
  const issuer = await startDevIssuer(0, audience);
  let server: Server | undefined;
  try {
    server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
      inventoryFile,
    });
    assert.fail(`listen opened on ${inventoryFile}`);
  } catch (err) {
    if (err instanceof assert.AssertionError) throw err;
    assert.match(err instanceof Error ? err.message : String(err), pattern);
  } finally {
    try {
      if (server) await closeServer(server);
    } finally {
      await issuer.close();
    }
  }
}

/** Start must open. A listen that throws still closes the issuer. */
async function assertStartOpens(inventoryFile: string, stateDir: string): Promise<void> {
  const issuer = await startDevIssuer(0, audience);
  let server: Server | undefined;
  try {
    server = await listen({
      issuer: issuer.issuer,
      jwksUrl: issuer.jwksUrl,
      audience,
      stateDir,
      bindHost: "127.0.0.1",
      bindPort: 0,
      policyFile,
      tlsTerminated: false,
      inventoryFile,
    });
    assert.equal(typeof (server.address() as { port: number }).port, "number");
  } finally {
    try {
      if (server) await closeServer(server);
    } finally {
      await issuer.close();
    }
  }
}

async function alarmCatcher(): Promise<{ url: string; posts: unknown[]; close(): Promise<void> }> {
  const posts: unknown[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      try {
        posts.push(JSON.parse(raw) as unknown);
      } catch {
        posts.push(raw);
      }
      res.writeHead(204);
      res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}/alarm`,
    posts,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

function openProxy(
  ledger: Ledger,
  identity?: ModelGate["identity"],
  onInner?: () => void,
) {
  let n = 0;
  return createProxy({
    policy,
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

    const bare = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const bareProxy = openProxy(bare);
    const bareResult = await bareProxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("agent-1"));
    assert.equal(bareResult.isError, false);
    const bareInputs = await decisionInputs(bare);

    const dir = temp();
    const file = join(dir, "roster.json");
    copyFileSync(samplePath, file);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    const gated = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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

    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    const gate = createModelGate({
      inventoryFile: file,
      stateDir,
      publicKeyPem: RECORD_SIGNER.publicKeyPem,
      privateKeyPem: RECORD_SIGNER.privateKeyPem,
    });
    await gate.assertStart();
    writeFileSync(weights, "hellp");

    await assert.rejects(() => gate.assertStart(), /model-weights-changed:brain-1/);
    const findings = readFileSync(join(stateDir, "model-findings.jsonl"), "utf8");
    assert.match(findings, /"code":"model-weights-changed:brain-1"/);
    const incidentDir = join(stateDir, "model-incidents");
    const names = readdirSync(incidentDir);
    assert.equal(names.length, 1);
    const incident = JSON.parse(readFileSync(join(incidentDir, names[0]!), "utf8")) as {
      payload: {
        purpose: string;
        triggerCode: string;
        enforcementState: string;
        finding: string;
        scopeKind: string;
        measured: string;
      };
      sig: string;
    };
    assert.equal(incident.payload.purpose, "verax.model-incident.v1");
    assert.equal(typeof incident.sig, "string");
    assert.ok(incident.sig.length > 0);
    assert.equal(incident.payload.triggerCode, "model-weights-changed");
    assert.equal(incident.payload.scopeKind, "brain");
    assert.equal(incident.payload.enforcementState, "refused");
    assert.equal(incident.payload.finding, "model-weights-changed:brain-1");
    assert.equal(incident.payload.measured, createHash("sha256").update("hellp").digest("hex"));

    let ran = 0;
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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
    assert.equal(inputs.model?.digest, createHash("sha256").update("hellp").digest("hex"));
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
      publicKeyPem: RECORD_SIGNER.publicKeyPem,
      privateKeyPem: RECORD_SIGNER.privateKeyPem,
      hashFile: async (path) => {
        hashes += 1;
        return hashWeightsFile(path);
      },
    });
    await gate.assertStart();
    assert.equal(hashes, 1);

    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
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

  it("refuses weights that change during every hash and never caches an unstable digest", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0, accepted.text);
    applyPin(file, "brain-1", printedPin(accepted.text));

    // The old retry reads the approved bytes on its second attempt, then
    // caches that digest against stat data from the changed file.
    writeFileSync(weights, "not-approved");
    let hashes = 0;
    const gate = createModelGate({
      inventoryFile: file,
      stateDir: temp(),
      hashFile: async (path) => {
        const digest = await hashWeightsFile(path);
        hashes += 1;
        if (hashes === 1) writeFileSync(path, "hello");
        else appendFileSync(path, "!");
        return digest;
      },
    });
    await assert.rejects(() => gate.assertStart(), /model-weights-changed:brain-1/);
    assert.equal(hashes, 2);
    const view = await gate.identity("brain-1");
    assert.equal(view?.refusal, "model-weights-changed:brain-1");
    assert.equal(view?.digest, null);
    assert.ok(hashes > 2, "a later check must hash again after an unstable read");
  });

  it("keeps restored weights refused across gates until the operator pins them again", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const approved = await pin(file, "brain-1", "yes");
    assert.equal(approved.code, 0, approved.text);
    applyPin(file, "brain-1", printedPin(approved.text));
    const stateDir = temp();
    const gate = createModelGate({ inventoryFile: file, stateDir });
    await gate.assertStart();

    const changedAt = new Date("2026-11-28T12:00:00Z");
    writeFileSync(weights, "hellp");
    utimesSync(weights, changedAt, changedAt);
    assert.equal((await gate.identity("brain-1"))?.refusal, "model-weights-changed:brain-1");
    writeFileSync(weights, "hello");
    const restoredAt = new Date("2026-11-28T12:01:00Z");
    utimesSync(weights, restoredAt, restoredAt);
    assert.equal((await gate.identity("brain-1"))?.refusal, "model-weights-changed:brain-1");
    const restarted = createModelGate({ inventoryFile: file, stateDir });
    await assert.rejects(() => restarted.assertStart(), /model-weights-changed:brain-1/);

    const rejected = await pin(file, "brain-1", "no");
    assert.equal(rejected.code, 1, rejected.text);
    assert.equal((await restarted.identity("brain-1"))?.refusal, "model-weights-changed:brain-1");
    const reapproved = await pin(file, "brain-1", "yes");
    assert.equal(reapproved.code, 0, reapproved.text);
    applyPin(file, "brain-1", printedPin(reapproved.text));
    await restarted.assertStart();
    assert.equal((await gate.identity("brain-1"))?.refusal, null);
    assert.equal((await restarted.identity("brain-1"))?.digest, createHash("sha256").update("hello").digest("hex"));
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
    const ledger = new FileLedger(ledgerDir, { recordSigner: RECORD_SIGNER });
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
    const explainCode = await runExplain([ledgerDir, ref!], { write: (out: string) => (explained += out) }, { write: (out: string) => (explained += out) });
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

  it("a one-character JSON error in the roster stops start with model-roster-invalid", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1" })]);
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0);
    breakOneJsonCharacter(file);
    await assertStartRefused(file, temp(), /model-roster-invalid:json/);
  });

  it("an invalid state on another agent stops start with model-roster-invalid", async () => {
    const dir = temp();
    const other = agent("brain-2");
    other.state = "not-a-state";
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" }), other]);
    plantManifest(dir);
    await assertStartRefused(file, temp(), /model-roster-invalid/);
  });

  it("a broken roster with no model manifest starts", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1" })]);
    mkdirSync(join(dir, "models"));
    writeFileSync(join(dir, "models", "notes.txt"), "not a manifest");
    breakOneJsonCharacter(file);
    await assertStartOpens(file, temp());
  });

  it("an invalid state with no model manifest does not stop start", async () => {
    const dir = temp();
    const other = agent("brain-2");
    other.state = "not-a-state";
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" }), other]);
    await assertStartOpens(file, temp());
  });

  it("a broken roster with a model manifest present stops start with model-roster-invalid", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1" })]);
    plantManifest(dir);
    breakOneJsonCharacter(file);
    await assertStartRefused(file, temp(), /model-roster-invalid:json/);
  });

  it("a BOM and an empty roster without pins start", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1")]);
    writeFileSync(file, `\uFEFF${readFileSync(file, "utf8")}`, "utf8");
    await assertStartOpens(file, temp());
    const empty = join(dir, "empty.json");
    writeFileSync(empty, "");
    await assertStartOpens(empty, temp());
  });

  it("a missing roster starts as before", async () => {
    const stateDir = temp();
    await assertStartOpens(join(stateDir, "absent-roster.json"), stateDir);
  });

  it("a roster that cannot be reread after start refuses with model-roster-invalid", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1" })]);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    const before = await gate.identity("brain-1");
    assert.deepEqual(before, { id: "local-1", digest: null, source: "declared", refusal: null });
    breakOneJsonCharacter(file);
    const after = await gate.identity("brain-1");
    assert.match(after?.refusal ?? "", /model-roster-invalid/);
    assert.notEqual(after, null);
  });

  it("a half-written roster refuses only the brains that declared a model", async () => {
    const dir = temp();
    const file = writeRoster(dir, [
      agent("brain-1", { id: "local-1" }),
      agent("brain-2"),
    ]);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    breakOneJsonCharacter(file);

    const pinned = await gate.identity("brain-1");
    assert.match(pinned?.refusal ?? "", /model-roster-invalid:json/);
    assert.equal(await gate.identity("brain-2"), null);
    assert.equal(await gate.identity("brain-not-listed"), null);
    await assert.rejects(() => gate.assertStart(), /model-roster-invalid:json/);

    let ran = 0;
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const proxy = openProxy(ledger, (brain) => gate.identity(brain), () => {
      ran += 1;
    });
    const refused = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(refused.isError, true);
    assert.match(refused.content[0]?.text ?? "", /model-roster-invalid:json/);
    assert.equal(ran, 0);
    const allowed = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-2"));
    assert.equal(allowed.isError, false);
    assert.equal(ran, 1);
    const stranger = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-not-listed"));
    assert.equal(stranger.isError, false);
    assert.equal(ran, 2);

    const decisions = await ledger.decisions();
    const denied = decisions.find((row) => row.claims.reasonCode.startsWith("model-roster-invalid"));
    assert.ok(denied);
    assert.equal(denied.claims.reasonCode, "model-roster-invalid:json");
    const deniedRef = denied.claims.ref;
    assert.equal(typeof deniedRef, "string");
    const deniedInputs = await inputsLogFor(ledger).get(deniedRef!);
    assert.ok(deniedInputs);
    assert.equal("model" in deniedInputs, false);
  });

  it("a half-written roster with no model fields does not refuse any brain", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1"), agent("brain-2")]);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    breakOneJsonCharacter(file);
    assert.equal(await gate.identity("brain-1"), null);
    assert.equal(await gate.identity("brain-not-listed"), null);
    await gate.assertStart();

    let ran = 0;
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const proxy = openProxy(ledger, (brain) => gate.identity(brain), () => {
      ran += 1;
    });
    assert.equal((await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"))).isError, false);
    assert.equal((await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-not-listed"))).isError, false);
    assert.equal(ran, 2);
  });

  it("a brain that dropped its model is not refused when the roster is then half-written", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1" }), agent("brain-2")]);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    writeRoster(dir, [agent("brain-1"), agent("brain-2")]);
    assert.equal(await gate.identity("brain-1"), null);
    breakOneJsonCharacter(file);
    assert.equal(await gate.identity("brain-1"), null);
    assert.equal(await gate.identity("brain-2"), null);
  });

  it("a manifest does not refuse brains that declared no model, and a later start still stops", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1")]);
    plantManifest(dir);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    breakOneJsonCharacter(file);
    assert.equal(await gate.identity("brain-1"), null);
    assert.equal(await gate.identity("brain-not-listed"), null);
    await assert.rejects(() => gate.assertStart(), /model-roster-invalid:json/);
  });

  it("a roster deleted after start is no declaration", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1" })]);
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    rmSync(file);
    assert.equal(await gate.identity("brain-1"), null);
    await gate.assertStart();
  });

  it("a startup weights mismatch is a signed incident the webhook receives and verify and doctor show", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0);
    applyPin(file, "brain-1", printedPin(accepted.text));
    writeFileSync(weights, "hellp");
    const stateDir = temp();
    const hook = await alarmCatcher();
    const issuer = await startDevIssuer(0, audience);
    let server: Server | undefined;
    try {
      await assert.rejects(
        () =>
          listen({
            issuer: issuer.issuer,
            jwksUrl: issuer.jwksUrl,
            audience,
            stateDir,
            bindHost: "127.0.0.1",
            bindPort: 0,
            policyFile,
            tlsTerminated: false,
            inventoryFile: file,
            alarmWebhookUrl: hook.url,
          }).then((opened) => {
            server = opened;
            return opened;
          }),
        /model-weights-changed:brain-1/,
      );
      assert.equal(hook.posts.length, 1, JSON.stringify(hook.posts));
      const envelope = hook.posts[0] as { payload?: Record<string, unknown>; sig?: string };
      assert.equal(typeof envelope.sig, "string");
      assert.ok(envelope.sig && envelope.sig.length > 0);
      assert.equal(envelope.payload?.purpose, "verax.model-incident.v1");
      assert.equal(envelope.payload?.triggerCode, "model-weights-changed");
      assert.equal(envelope.payload?.brain, "brain-1");
      assert.equal(envelope.payload?.scopeKind, "brain");
      assert.equal(envelope.payload?.enforcementState, "refused");
      const pem = readFileSync(join(stateDir, "keys", "record.public.pem"), "utf8");
      assert.equal(
        verifySig(
          null,
          Buffer.from(canonical(envelope.payload), "utf8"),
          createPublicKey(pem),
          Buffer.from(envelope.sig!, "base64"),
        ),
        true,
      );
      let shown = "";
      await runVerify([stateDir], (line) => {
        shown += `${line}\n`;
      });
      assert.match(shown, /model-incident/);
      assert.match(shown, /model-weights-changed/);
      assert.match(shown, /signature verifies/);
      const checks = runDoctor(
        {
          VERAX_STATE_DIR: stateDir,
          VERAX_ISSUER: issuer.issuer,
          VERAX_JWKS_URL: issuer.jwksUrl,
          VERAX_AUDIENCE: audience,
          VERAX_POLICY_FILE: policyFile,
        },
        [],
      );
      const incident = checks.find((check) => check.id.startsWith("model-incident"));
      assert.ok(incident, checks.map((check) => check.id).join(","));
      assert.match(incident.detail, /model-weights-changed/);
      assert.match(incident.detail, /signature verifies/);
    } finally {
      try {
        if (server) await closeServer(server);
      } finally {
        try {
          await issuer.close();
        } finally {
          await hook.close();
        }
      }
    }
  });

  it("a deleted weights file does not record the pinned digest as measured", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    applyPin(file, "brain-1", printedPin(accepted.text));
    const pinned = createHash("sha256").update("hello").digest("hex");
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    rmSync(weights);
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const proxy = openProxy(ledger, (brain) => gate.identity(brain));
    const result = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(result.isError, true);
    const inputs = await decisionInputs(ledger);
    assert.equal(inputs.model?.id, "local-1");
    assert.equal(inputs.model?.digest, null);
    assert.notEqual(inputs.model?.source, "measured");
    assert.notEqual(inputs.model?.digest, pinned);
  });

  it("explain prints model unverified when the inputs model id is edited after signing", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const id = "measured-local";
    const file = writeRoster(dir, [agent("brain-1", { id, weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    applyPin(file, "brain-1", printedPin(accepted.text));
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    const ledgerDir = temp();
    const ledger = new FileLedger(ledgerDir, { recordSigner: RECORD_SIGNER });
    ledgers.push(ledger);
    const proxy = openProxy(ledger, (brain) => gate.identity(brain));
    const result = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(result.isError, false);
    const decisions = await ledger.decisions();
    const ref = decisions[0]?.claims.ref;
    assert.equal(typeof ref, "string");
    ledger.close();
    const inputsPath = join(ledgerDir, "inputs.jsonl");
    const raw = readFileSync(inputsPath, "utf8");
    const edited = raw.replaceAll(id, "EVIL-MODEL");
    assert.notEqual(edited, raw);
    writeFileSync(inputsPath, edited);
    let explained = "";
    const code = await runExplain([ledgerDir, ref!], { write: (out: string) => (explained += out) }, { write: (out: string) => (explained += out) });
    assert.equal(code, 0, explained);
    assert.match(explained, /^model unverified\n/);
    assert.equal(explained.includes("EVIL-MODEL"), false, explained);
  });
});

describe("model pin c4", () => {
  const spendPolicy = {
    version: 1,
    default: "deny",
    rules: [
      {
        id: "spend-true",
        tool: "spend",
        requires: ["verax:pay"],
        mode: "approve",
        text: "Spends need operator approval.",
        spend: { maxAmountMinor: 200_000, currency: "TRY", payees: ["true-ads"], dailyMaxMinor: 300_000 },
      },
    ],
  };
  const payer = { brain: "brain-1", scopes: new Set(["verax:pay"]) };

  async function approveHeld(opts: {
    declareModel: boolean;
    breakRoster: "json" | "missing" | "none";
    changeWeights: boolean;
    breakManifest?: boolean;
  }): Promise<{ code: number; err: string; out: string; stateDir: string }> {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const model = opts.declareModel ? { id: "local-1", weights: "w.bin" } : undefined;
    const roster = writeRoster(dir, [agent("brain-1", model)]);
    let manifestPath: string | undefined;
    if (opts.declareModel) {
      const accepted = await pin(roster, "brain-1", "yes");
      assert.equal(accepted.code, 0, accepted.text);
      const named = printedPin(accepted.text);
      applyPin(roster, "brain-1", named);
      manifestPath = join(dir, "models", `${named.slice("sha256:".length)}.json`);
    }
    const stateDir = temp();
    const policyPath = join(stateDir, "policy.json");
    writeFileSync(policyPath, JSON.stringify(spendPolicy));
    const signers = loadOrCreateSigners(stateDir);
    const ledger = new FileLedger(stateDir, { recordSigner: signers.recordSigner });
    ledgers.push(ledger);
    const gate = createModelGate({ inventoryFile: roster, stateDir });
    if (opts.breakRoster === "none" || opts.breakManifest) await gate.assertStart();
    const proxy = createProxy({
      policy: loadPolicy(spendPolicy),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => "pay-1",
      ...(opts.declareModel ? { modelIdentity: (brain: string) => gate.identity(brain) } : {}),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const held = await proxy.call(
      { name: "spend", arguments: { amountMinor: 100, currency: "TRY", payee: "true-ads", reference: "r1" } },
      payer,
    );
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:pay-1/);
    if (opts.declareModel) {
      const prior = await proxy.inputsLog.get("pay-1");
      assert.equal(prior?.model?.source, "measured");
      assert.equal(typeof prior?.model?.digest, "string");
    }
    ledger.close();
    if (opts.breakRoster === "json") breakOneJsonCharacter(roster);
    if (opts.breakRoster === "missing") rmSync(roster);
    if (opts.breakManifest) {
      assert.ok(manifestPath);
      breakOneJsonCharacter(manifestPath);
      const restarted = createModelGate({ inventoryFile: roster, stateDir });
      await assert.rejects(() => restarted.assertStart(), /model-roster-invalid:json/);
    }
    if (opts.changeWeights) writeFileSync(weights, "other-bytes");
    const err: string[] = [];
    const out: string[] = [];
    const code = await runApprove(
      ["approve", stateDir, "pay-1"],
      (line) => err.push(line),
      (line) => out.push(line),
      { isTTY: true, ask: async () => "100" },
      { elevated: () => false, env: { ...process.env, VERAX_POLICY_FILE: policyPath, VERAX_INVENTORY_FILE: roster } },
    );
    return { code, err: err.join(""), out: out.join(""), stateDir };
  }

  async function allowModel(stateDir: string): Promise<{ source?: string; digest?: string | null; id?: string }> {
    const ledger = new FileLedger(stateDir);
    ledgers.push(ledger);
    try {
      const allow = (await ledger.decisions()).find((row) => row.claims.reasonCode === "approved-by-operator");
      if (!allow) assert.fail("missing approved-by-operator decision");
      const inputs = await inputsLogFor(ledger).get(String(allow.claims.ref));
      return {
        source: inputs?.model?.source,
        digest: inputs?.model?.digest,
        id: inputs?.model?.id,
      };
    } finally {
      ledger.close();
    }
  }

  it("refuses approve when the roster is broken and a manifest names the brain", async () => {
    const changed = await approveHeld({ declareModel: true, breakRoster: "json", changeWeights: true });
    assert.equal(changed.code, 1, changed.err + changed.out);
    assert.match(changed.err, /model-roster-invalid/);
    const same = await approveHeld({ declareModel: true, breakRoster: "json", changeWeights: false });
    assert.equal(same.code, 1, same.err + same.out);
    assert.match(same.err, /model-roster-invalid/);
  });

  it("keeps the request pending and signs nothing when both the roster and trusted pin manifest are broken", async () => {
    const broken = await approveHeld({
      declareModel: true,
      breakRoster: "json",
      breakManifest: true,
      changeWeights: false,
    });
    assert.equal(broken.code, 1, broken.err + broken.out);
    assert.match(broken.err, /model-roster-invalid/);
    assert.equal(loadApprovalsFromDir(broken.stateDir).find((row) => row.ref === "pay-1")?.status, "pending");
    const ledger = new FileLedger(broken.stateDir);
    ledgers.push(ledger);
    const decisions = await ledger.decisions();
    assert.deepEqual(decisions.map((row) => [row.claims.ref, row.claims.decision]), [["pay-1", "defer"]]);
    ledger.close();
  });

  it("does not call a carried digest measured when the gate returns nothing", async () => {
    const changed = await approveHeld({ declareModel: true, breakRoster: "missing", changeWeights: true });
    assert.equal(changed.code, 0, changed.err + changed.out);
    const changedModel = await allowModel(changed.stateDir);
    assert.equal(changedModel.source, "declared");
    assert.equal(changedModel.digest, null);
    assert.equal(changedModel.id, "local-1");
    const same = await approveHeld({ declareModel: true, breakRoster: "missing", changeWeights: false });
    assert.equal(same.code, 0, same.err + same.out);
    const sameModel = await allowModel(same.stateDir);
    assert.equal(sameModel.source, "declared");
    assert.equal(sameModel.digest, null);
  });

  it("still approves when a broken roster has no manifest", async () => {
    const dir = temp();
    const roster = writeRoster(dir, [agent("brain-1")]);
    breakOneJsonCharacter(roster);
    const stateDir = temp();
    const gate = createModelGate({ inventoryFile: roster, stateDir });
    await gate.assertStart();
    const approved = await approveHeld({ declareModel: false, breakRoster: "json", changeWeights: false });
    assert.equal(approved.code, 0, approved.err + approved.out);
  });
});

describe("model pin c5", () => {
  const spendPolicy = {
    version: 1,
    default: "deny",
    approvalTtlMs: 30,
    rules: [
      {
        id: "spend-true",
        tool: "spend",
        requires: ["verax:pay"],
        mode: "approve",
        text: "Spends need operator approval.",
        spend: { maxAmountMinor: 200_000, currency: "TRY", payees: ["true-ads"], dailyMaxMinor: 300_000 },
      },
    ],
  };
  const payer = { brain: "brain-1", scopes: new Set(["verax:pay"]) };

  function plantNamedManifest(dir: string, brain: string): void {
    const folder = join(dir, "models");
    mkdirSync(folder, { recursive: true });
    const body = `${JSON.stringify({ v: 1, brain })}\n`;
    const digest = createHash("sha256").update(body).digest("hex");
    writeFileSync(join(folder, `${digest}.json`), body);
  }

  async function expirePinnedSpend(opts: { changeWeights: boolean; forge: boolean }): Promise<{
    stateDir: string;
    model: { id?: string; digest?: string | null; source?: string };
  }> {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const roster = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(roster, "brain-1", "yes");
    assert.equal(accepted.code, 0, accepted.text);
    applyPin(roster, "brain-1", printedPin(accepted.text));
    const stateDir = temp();
    const gate = createModelGate({ inventoryFile: roster, stateDir });
    await gate.assertStart();
    let nowMs = 1_700_000_000_000;
    const ledger = new FileLedger(stateDir, { recordSigner: RECORD_SIGNER });
    ledgers.push(ledger);
    const proxy = createProxy({
      policy: loadPolicy(spendPolicy),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => nowMs,
      nonce: () => "pay-1",
      modelIdentity: (brain: string) => gate.identity(brain),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const held = await proxy.call(
      { name: "spend", arguments: { amountMinor: 100, currency: "TRY", payee: "true-ads", reference: "r1" } },
      payer,
    );
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:pay-1/);
    const prior = await proxy.inputsLog.get("pay-1");
    assert.equal(prior?.model?.source, "measured");
    assert.equal(prior?.model?.id, "local-1");
    if (opts.changeWeights) writeFileSync(weights, "other-bytes");
    if (opts.forge) {
      appendFileSync(
        join(stateDir, "inputs.jsonl"),
        `${JSON.stringify({
          ref: "pay-1",
          inputs: {
            principal: { brain: "brain-1", scopes: ["verax:pay"] },
            inputs: [],
            model: { id: "forged-model", digest: "a".repeat(64), source: "measured" },
          },
        })}\n`,
      );
    }
    nowMs += 31;
    const expired = await approvePending({
      ledger,
      now: () => nowMs,
      nonce: () => "exp-1",
      ref: "pay-1",
      approverId: "op-1",
      via: "cli",
      policyHash: (await ledger.decisions()).find((row) => row.claims.ref === "pay-1")!.claims.policyHash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    if (expired.ok) assert.fail("approval did not expire");
    assert.equal(expired.reason, "expired");
    const row = await proxy.inputsLog.get("exp-1");
    ledger.close();
    return {
      stateDir,
      model: { id: row?.model?.id, digest: row?.model?.digest ?? null, source: row?.model?.source },
    };
  }

  it("an expired approval does not sign a measured digest after the weights change", async () => {
    const expired = await expirePinnedSpend({ changeWeights: true, forge: false });
    assert.equal(expired.model.source, "declared");
    assert.equal(expired.model.digest, null);
    assert.equal(expired.model.id, "local-1");
    const verified = await verifyLedger(expired.stateDir);
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
    const row = (verified.models ?? []).find((model) => model.ref === "exp-1");
    assert.equal(row?.source, "declared");
    assert.equal(row?.digest, null);
    assert.equal(row?.id, "local-1");
    let explained = "";
    const code = await runExplain([expired.stateDir, "exp-1"], { write: (out: string) => (explained += out) }, { write: (out: string) => (explained += out) });
    assert.equal(code, 0, explained);
    assert.match(explained, /model local-1 digest none declared/);
  });

  it("an expired approval keeps the signed model when a measured line is appended", async () => {
    const expired = await expirePinnedSpend({ changeWeights: false, forge: true });
    assert.equal(expired.model.id, "local-1");
    assert.equal(expired.model.source, "declared");
    assert.equal(expired.model.digest, null);
    const verified = await verifyLedger(expired.stateDir);
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
    const row = (verified.models ?? []).find((model) => model.ref === "exp-1");
    assert.equal(row?.id, "local-1");
    assert.notEqual(row?.id, "forged-model");
    assert.equal(row?.source, "declared");
    assert.equal(row?.digest, null);
  });

  it("a good read with no model does not refuse a brain a manifest names", async () => {
    const dir = temp();
    const file = writeRoster(dir, [agent("brain-1")]);
    plantNamedManifest(dir, "brain-1");
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    breakOneJsonCharacter(file);
    assert.equal(await gate.identity("brain-1"), null);
  });

  it("a gate that started with no roster does not refuse a brain a later manifest names", async () => {
    const dir = temp();
    const file = join(dir, "roster.json");
    const gate = createModelGate({ inventoryFile: file, stateDir: temp() });
    await gate.assertStart();
    writeFileSync(file, "{");
    plantNamedManifest(dir, "brain-1");
    assert.equal(await gate.identity("brain-1"), null);
  });
});

describe("model pin c8", () => {
  const spendPolicy = {
    version: 1,
    default: "deny",
    rules: [
      {
        id: "spend-true",
        tool: "spend",
        requires: ["verax:pay"],
        mode: "approve",
        text: "Spends need operator approval.",
        spend: { maxAmountMinor: 200_000, currency: "TRY", payees: ["true-ads"], dailyMaxMinor: 300_000 },
      },
    ],
  };
  const payer = { brain: "brain-1", scopes: new Set(["verax:pay"]) };

  function setWeightsPath(file: string, brain: string, weights: string): void {
    const doc = JSON.parse(readFileSync(file, "utf8")) as {
      agents: { id: string; model?: { weights?: string } }[];
    };
    const row = doc.agents.find((item) => item.id === brain);
    assert.ok(row?.model);
    row.model.weights = weights;
    writeFileSync(file, JSON.stringify(doc));
  }

  it("a restarted gate refuses a known pin when the roster is broken and the manifest is gone", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0, accepted.text);
    applyPin(file, "brain-1", printedPin(accepted.text));
    const stateDir = temp();
    const gate = createModelGate({ inventoryFile: file, stateDir });
    await gate.assertStart();
    assert.equal((await gate.identity("brain-1"))?.refusal, null);
    rmSync(join(dir, "models"), { recursive: true, force: true });
    breakOneJsonCharacter(file);

    const restarted = createModelGate({ inventoryFile: file, stateDir });
    await assert.rejects(() => restarted.assertStart(), /model-roster-invalid:json/);
    const view = await restarted.identity("brain-1");
    assert.match(view?.refusal ?? "", /model-roster-invalid:json/);

    let ran = 0;
    const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
    const proxy = openProxy(ledger, (brain) => restarted.identity(brain), () => {
      ran += 1;
    });
    const result = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(result.isError, true);
    assert.match(result.content[0]?.text ?? "", /model-roster-invalid:json/);
    assert.equal(ran, 0);
    const decisions = await ledger.decisions();
    assert.equal(decisions[0]?.claims.decision, "deny");
    assert.equal(decisions[0]?.claims.reasonCode, "model-roster-invalid:json");
  });

  it("keeps a measured defer pending when the roster and manifest are broken and the pin state is gone", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const roster = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(roster, "brain-1", "yes");
    assert.equal(accepted.code, 0, accepted.text);
    const named = printedPin(accepted.text);
    applyPin(roster, "brain-1", named);
    const stateDir = temp();
    const policyPath = join(stateDir, "policy.json");
    writeFileSync(policyPath, JSON.stringify(spendPolicy));
    const signers = loadOrCreateSigners(stateDir);
    const ledger = new FileLedger(stateDir, { recordSigner: signers.recordSigner });
    ledgers.push(ledger);
    const gate = createModelGate({ inventoryFile: roster, stateDir });
    await gate.assertStart();
    const proxy = createProxy({
      policy: loadPolicy(spendPolicy),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => "pay-1",
      modelIdentity: (brain: string) => gate.identity(brain),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const held = await proxy.call(
      { name: "spend", arguments: { amountMinor: 100, currency: "TRY", payee: "true-ads", reference: "r1" } },
      payer,
    );
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:pay-1/);
    const prior = await proxy.inputsLog.get("pay-1");
    assert.equal(prior?.model?.source, "measured");
    assert.equal(typeof prior?.model?.digest, "string");
    ledger.close();

    const pinState = join(stateDir, "model-pin-state");
    assert.equal(existsSync(pinState), true);
    rmSync(pinState, { recursive: true, force: true });
    breakOneJsonCharacter(roster);
    breakOneJsonCharacter(join(dir, "models", `${named.slice("sha256:".length)}.json`));

    const err: string[] = [];
    const out: string[] = [];
    const code = await runApprove(
      ["approve", stateDir, "pay-1"],
      (line) => err.push(line),
      (line) => out.push(line),
      { isTTY: true, ask: async () => "100" },
      { elevated: () => false, env: { ...process.env, VERAX_POLICY_FILE: policyPath, VERAX_INVENTORY_FILE: roster } },
    );
    assert.equal(code, 1, err.join("") + out.join(""));
    assert.match(err.join(""), /model-roster-invalid/);
    assert.equal(loadApprovalsFromDir(stateDir).find((row) => row.ref === "pay-1")?.status, "pending");
    const again = new FileLedger(stateDir);
    ledgers.push(again);
    const decisions = await again.decisions();
    assert.equal(
      decisions.some((row) => row.claims.reasonCode === "approved-by-operator"),
      false,
    );
    assert.deepEqual(decisions.map((row) => [row.claims.ref, row.claims.decision]), [["pay-1", "defer"]]);
    again.close();
  });

  it("an older weights check does not lock a pin approved while that check was hashing", { timeout: 15_000 }, async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0, accepted.text);
    applyPin(file, "brain-1", printedPin(accepted.text));
    let releaseFirst: (() => void) | undefined;
    let markStarted: (() => void) | undefined;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    let holdNext = false;
    const release = (): void => {
      const done = releaseFirst;
      releaseFirst = undefined;
      done?.();
    };
    const gate = createModelGate({
      inventoryFile: file,
      stateDir: temp(),
      hashFile: async (path) => {
        const digest = await hashWeightsFile(path);
        if (holdNext) {
          holdNext = false;
          markStarted?.();
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
        }
        return digest;
      },
    });
    await gate.assertStart();
    holdNext = true;
    writeFileSync(weights, "world!");
    const later = new Date(Date.now() + 10_000);
    utimesSync(weights, later, later);
    const digestV2 = createHash("sha256").update("world!").digest("hex");
    const first = gate.identity("brain-1");
    try {
      await started;
      const reapproved = await pin(file, "brain-1", "yes");
      assert.equal(reapproved.code, 0, reapproved.text);
      applyPin(file, "brain-1", printedPin(reapproved.text));
      const acceptedNow = await gate.identity("brain-1");
      assert.equal(acceptedNow?.refusal, null);
      assert.equal(acceptedNow?.digest, digestV2);
      release();
      const finished = await first;
      assert.equal(finished?.refusal, null);
      assert.equal(finished?.digest, digestV2);
      const again = await gate.identity("brain-1");
      assert.equal(again?.refusal, null);
      assert.equal(again?.digest, digestV2);
      assert.equal(again?.expectedDigest, undefined);
    } finally {
      release();
    }
  });

  it("a path mismatch records the manifest digest on the call refusal and the approval refusal", async () => {
    const dir = temp();
    const weights = join(dir, "w.bin");
    writeFileSync(weights, "hello");
    const roster = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const accepted = await pin(roster, "brain-1", "yes");
    assert.equal(accepted.code, 0, accepted.text);
    applyPin(roster, "brain-1", printedPin(accepted.text));
    const expectedDigest = createHash("sha256").update("hello").digest("hex");
    const stateDir = temp();
    const policyPath = join(stateDir, "policy.json");
    writeFileSync(policyPath, JSON.stringify(spendPolicy));
    const signers = loadOrCreateSigners(stateDir);
    const ledger = new FileLedger(stateDir, { recordSigner: signers.recordSigner });
    ledgers.push(ledger);
    const gate = createModelGate({ inventoryFile: roster, stateDir, ...signers.recordSigner });
    await gate.assertStart();
    let n = 0;
    let ran = 0;
    const proxy = createProxy({
      policy: loadPolicy(spendPolicy),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => {
        n += 1;
        return n === 1 ? "pay-1" : `call-${n}`;
      },
      modelIdentity: (brain: string) => gate.identity(brain),
      inner: async () => {
        ran += 1;
        return { content: [{ type: "text", text: "ok" }], isError: false };
      },
    });
    const held = await proxy.call(
      { name: "spend", arguments: { amountMinor: 100, currency: "TRY", payee: "true-ads", reference: "r1" } },
      payer,
    );
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:pay-1/);
    setWeightsPath(roster, "brain-1", "other.bin");
    const refused = await proxy.call({ name: "memory.get", arguments: { id: "item-1" } }, readScope("brain-1"));
    assert.equal(refused.isError, true);
    assert.match(refused.content[0]?.text ?? "", /model-pin-invalid:brain-1/);
    assert.equal(ran, 0);
    ledger.close();

    const err: string[] = [];
    const out: string[] = [];
    const code = await runApprove(
      ["approve", stateDir, "pay-1"],
      (line) => err.push(line),
      (line) => out.push(line),
      { isTTY: true, ask: async () => "100" },
      { elevated: () => false, env: { ...process.env, VERAX_POLICY_FILE: policyPath, VERAX_INVENTORY_FILE: roster } },
    );
    assert.equal(code, 1, err.join("") + out.join(""));
    assert.match(err.join(""), /model-pin-invalid:brain-1/);

    const again = new FileLedger(stateDir);
    ledgers.push(again);
    try {
      const denials = (await again.decisions()).filter((row) => row.claims.reasonCode === "model-pin-invalid:brain-1");
      assert.equal(denials.length, 2);
      for (const denial of denials) {
        const inputs = await inputsLogFor(again).get(String(denial.claims.ref));
        assert.deepEqual(inputs?.model, {
          id: "local-1",
          digest: null,
          source: "declared",
          expectedDigest,
        });
      }
    } finally {
      again.close();
    }
  });
});

describe("model pin c9", () => {
  const spendPolicy = {
    version: 1,
    default: "deny",
    rules: [
      {
        id: "spend-true",
        tool: "spend",
        requires: ["verax:pay"],
        mode: "approve",
        text: "Spends need operator approval.",
        spend: { maxAmountMinor: 200_000, currency: "TRY", payees: ["true-ads"], dailyMaxMinor: 300_000 },
      },
    ],
  };
  const payer = { brain: "brain-1", scopes: new Set(["verax:pay"]) };

  function replaceModel(file: string, model: { id: string; weights?: string; pin?: string }): void {
    const doc = JSON.parse(readFileSync(file, "utf8")) as {
      agents: { id: string; model?: { id: string; weights?: string; pin?: string } }[];
    };
    const row = doc.agents.find((item) => item.id === "brain-1");
    assert.ok(row);
    row.model = model;
    writeFileSync(file, JSON.stringify(doc));
  }

  function readPinRecord(stateDir: string, brain: string): {
    refusal?: {
      pin: string;
      view: { id: string; digest: string | null; source: string; refusal: string; expectedDigest?: string };
    };
  } {
    const key = createHash("sha256").update(brain).digest("hex");
    return JSON.parse(readFileSync(join(stateDir, "model-pin-state", `${key}.json`), "utf8")) as {
      refusal?: {
        pin: string;
        view: { id: string; digest: string | null; source: string; refusal: string; expectedDigest?: string };
      };
    };
  }

  function assertTrace(
    stateDir: string,
    pinName: string,
    view: { id: string; digest: string | null; source: string; refusal: string; expectedDigest?: string },
    pinned: string,
    measured: string | null,
  ): void {
    const record = readPinRecord(stateDir, "brain-1");
    assert.equal(record.refusal?.pin, pinName);
    assert.equal(record.refusal?.view.id, view.id);
    assert.equal(record.refusal?.view.digest, view.digest);
    assert.equal(record.refusal?.view.source, view.source);
    assert.equal(record.refusal?.view.refusal, view.refusal);
    assert.equal(record.refusal?.view.expectedDigest, view.expectedDigest);
    const findings = readFileSync(join(stateDir, "model-findings.jsonl"), "utf8");
    assert.ok(findings.includes(`"code":"${view.refusal}"`));
    const names = readdirSync(join(stateDir, "model-incidents"));
    assert.equal(names.length, 1);
    const incident = JSON.parse(readFileSync(join(stateDir, "model-incidents", names[0]!), "utf8")) as {
      payload: {
        purpose: string;
        brain: string;
        finding: string;
        pinned: string;
        measured: string | null;
        triggerCode: string;
      };
      sig: string;
    };
    assert.equal(incident.payload.purpose, "verax.model-incident.v1");
    assert.equal(incident.payload.brain, "brain-1");
    assert.equal(incident.payload.finding, view.refusal);
    assert.equal(incident.payload.pinned, pinned);
    assert.equal(incident.payload.measured, measured);
    assert.equal(
      incident.payload.triggerCode,
      view.refusal.startsWith("model-pin-invalid:") ? "model-pin-invalid" : "model-weights-changed",
    );
    assert.equal(
      verifySig(
        null,
        Buffer.from(canonical(incident.payload), "utf8"),
        createPublicKey(RECORD_SIGNER.publicKeyPem),
        Buffer.from(incident.sig, "base64"),
      ),
      true,
    );
  }

  async function pinCurrent(file: string): Promise<string> {
    const accepted = await pin(file, "brain-1", "yes");
    assert.equal(accepted.code, 0, accepted.text);
    return printedPin(accepted.text);
  }

  async function trusted(): Promise<{
    dir: string;
    file: string;
    stateDir: string;
    gate: ModelGate;
    pinA: string;
    hashes: { n: number };
  }> {
    const dir = temp();
    writeFileSync(join(dir, "w.bin"), "hello");
    const file = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const pinA = await pinCurrent(file);
    applyPin(file, "brain-1", pinA);
    const stateDir = temp();
    const hashes = { n: 0 };
    const gate = createModelGate({
      inventoryFile: file,
      stateDir,
      publicKeyPem: RECORD_SIGNER.publicKeyPem,
      privateKeyPem: RECORD_SIGNER.privateKeyPem,
      hashFile: async (path) => {
        hashes.n += 1;
        return hashWeightsFile(path);
      },
    });
    await gate.assertStart();
    assert.equal((await gate.identity("brain-1"))?.refusal, null);
    hashes.n = 0;
    return { dir, file, stateDir, gate, pinA, hashes };
  }

  async function assertHolds(
    gate: ModelGate,
    file: string,
    pinA: string,
    reason: string,
    stateDir: string,
    refusedPin: string,
  ): Promise<void> {
    replaceModel(file, { id: "local-1", weights: "w.bin", pin: pinA });
    const held = await gate.identity("brain-1");
    assert.equal(held?.refusal, reason);
    assert.equal(readPinRecord(stateDir, "brain-1").refusal?.pin, refusedPin);
  }

  it("a pin the roster moves to records a weights change, and the refusal holds when the roster moves back", async () => {
    const setup = await trusted();
    writeFileSync(join(setup.dir, "v.bin"), "other");
    replaceModel(setup.file, { id: "local-1", weights: "v.bin", pin: setup.pinA });
    const pinB = await pinCurrent(setup.file);
    writeFileSync(join(setup.dir, "v.bin"), "other!");
    applyPin(setup.file, "brain-1", pinB);
    await assert.rejects(() => setup.gate.assertStart(), /model-weights-changed:brain-1/);
    assert.equal(setup.hashes.n, 1);
    const expectedDigest = createHash("sha256").update("other").digest("hex");
    const measured = createHash("sha256").update("other!").digest("hex");
    const view = await setup.gate.identity("brain-1");
    assert.equal(view?.refusal, "model-weights-changed:brain-1");
    assert.equal(view?.id, "local-1");
    assert.equal(view?.source, "measured");
    assert.equal(view?.digest, measured);
    assert.equal(view?.expectedDigest, expectedDigest);
    assertTrace(
      setup.stateDir,
      pinB,
      {
        id: "local-1",
        digest: measured,
        source: "measured",
        refusal: "model-weights-changed:brain-1",
        expectedDigest,
      },
      expectedDigest,
      measured,
    );
    await assertHolds(setup.gate, setup.file, setup.pinA, "model-weights-changed:brain-1", setup.stateDir, pinB);
  });

  it("a pin with no manifest is a recorded refusal, and the refusal holds when the roster moves back", async () => {
    const setup = await trusted();
    const missing = `sha256:${"ab".repeat(32)}`;
    replaceModel(setup.file, { id: "local-1", weights: "w.bin", pin: missing });
    await assert.rejects(() => setup.gate.assertStart(), /model-pin-invalid:brain-1/);
    assert.equal(setup.hashes.n, 0);
    const view = await setup.gate.identity("brain-1");
    assert.equal(view?.id, "local-1");
    assert.equal(view?.source, "declared");
    assert.equal(view?.digest, null);
    assert.equal(view?.expectedDigest, undefined);
    assert.equal(view?.refusal, "model-pin-invalid:brain-1");
    assertTrace(
      setup.stateDir,
      missing,
      { id: "local-1", digest: null, source: "declared", refusal: "model-pin-invalid:brain-1" },
      "pin",
      null,
    );
    await assertHolds(setup.gate, setup.file, setup.pinA, "model-pin-invalid:brain-1", setup.stateDir, missing);
  });

  it("a path mismatch on a pin the roster moves to records the manifest digest, and the refusal holds when the roster moves back", async () => {
    const setup = await trusted();
    writeFileSync(join(setup.dir, "v.bin"), "other");
    replaceModel(setup.file, { id: "local-1", weights: "v.bin", pin: setup.pinA });
    const pinB = await pinCurrent(setup.file);
    replaceModel(setup.file, { id: "local-1", weights: "w.bin", pin: pinB });
    await assert.rejects(() => setup.gate.assertStart(), /model-pin-invalid:brain-1/);
    assert.equal(setup.hashes.n, 0);
    const expectedDigest = createHash("sha256").update("other").digest("hex");
    const view = await setup.gate.identity("brain-1");
    assert.equal(view?.id, "local-1");
    assert.equal(view?.source, "declared");
    assert.equal(view?.digest, null);
    assert.equal(view?.expectedDigest, expectedDigest);
    assert.equal(view?.refusal, "model-pin-invalid:brain-1");
    assertTrace(
      setup.stateDir,
      pinB,
      {
        id: "local-1",
        digest: null,
        source: "declared",
        refusal: "model-pin-invalid:brain-1",
        expectedDigest,
      },
      expectedDigest,
      null,
    );
    await assertHolds(setup.gate, setup.file, setup.pinA, "model-pin-invalid:brain-1", setup.stateDir, pinB);
  });

  it("a started gate keeps a measured defer pending when the roster is broken and no manifest or pin state remains", async () => {
    const dir = temp();
    writeFileSync(join(dir, "w.bin"), "hello");
    const roster = writeRoster(dir, [agent("brain-1", { id: "local-1", weights: "w.bin" })]);
    const named = await pinCurrent(roster);
    applyPin(roster, "brain-1", named);
    const stateDir = temp();
    const signers = loadOrCreateSigners(stateDir);
    const ledger = new FileLedger(stateDir, { recordSigner: signers.recordSigner });
    ledgers.push(ledger);
    const gate = createModelGate({ inventoryFile: roster, stateDir });
    await gate.assertStart();
    const proxy = createProxy({
      policy: loadPolicy(spendPolicy),
      effectSigner: signers.effectSigner,
      ledger,
      now: () => Date.now(),
      nonce: () => "pay-1",
      modelIdentity: (brain: string) => gate.identity(brain),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const held = await proxy.call(
      { name: "spend", arguments: { amountMinor: 100, currency: "TRY", payee: "true-ads", reference: "r1" } },
      payer,
    );
    assert.match(held.content[0]?.text ?? "", /deferred:approval-required:pay-1/);
    const prior = await proxy.inputsLog.get("pay-1");
    assert.equal(prior?.model?.source, "measured");
    assert.match(prior?.model?.digest ?? "", /^[0-9a-f]{64}$/);
    ledger.close();

    rmSync(join(stateDir, "model-pin-state"), { recursive: true, force: true });
    rmSync(join(dir, "models"), { recursive: true, force: true });
    breakOneJsonCharacter(roster);
    const body = createModelGate({ inventoryFile: roster, stateDir });
    await body.assertStart();

    const again = new FileLedger(stateDir);
    ledgers.push(again);
    try {
      const defer = (await again.decisions()).find((row) => row.claims.ref === "pay-1");
      assert.ok(defer);
      const outcome = await approvePending({
        ledger: again,
        now: () => Date.now(),
        nonce: () => "allow-1",
        ref: "pay-1",
        approverId: "op-1",
        via: "http",
        policyHash: defer.claims.policyHash,
        approvals: approvalsLogFor(again),
        modelIdentity: (brain, evidence) => body.identity(brain, evidence),
      });
      if (outcome.ok) assert.fail("approved-by-operator");
      assert.equal(outcome.reason, "model-roster-invalid:json");
      assert.equal(loadApprovalsFromDir(stateDir).find((row) => row.ref === "pay-1")?.status, "pending");
      const decisions = await again.decisions();
      assert.equal(
        decisions.some((row) => row.claims.reasonCode === "approved-by-operator"),
        false,
      );
      assert.deepEqual(decisions.map((row) => [row.claims.ref, row.claims.decision]), [["pay-1", "defer"]]);
    } finally {
      again.close();
    }
  });

  it("a roster that drops the weights field keeps the manifest digest on the refusal", async () => {
    const setup = await trusted();
    const expectedDigest = createHash("sha256").update("hello").digest("hex");
    const doc = JSON.parse(readFileSync(setup.file, "utf8")) as {
      agents: { model: { weights?: string } }[];
    };
    const model = doc.agents[0]?.model;
    assert.ok(model);
    delete model.weights;
    writeFileSync(setup.file, JSON.stringify(doc));
    const view = await setup.gate.identity("brain-1");
    assert.equal(view?.refusal, "model-pin-invalid:brain-1");
    assert.equal(view?.id, "local-1");
    assert.equal(view?.digest, null);
    assert.equal(view?.source, "declared");
    assert.equal(view?.expectedDigest, expectedDigest);
    const record = readPinRecord(setup.stateDir, "brain-1");
    assert.equal(record.refusal?.pin, setup.pinA);
    assert.equal(record.refusal?.view.expectedDigest, expectedDigest);
    assert.equal(record.refusal?.view.digest, null);
    assert.equal(record.refusal?.view.id, "local-1");
  });
});
