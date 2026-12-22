/**
 * The ledger writer stops on a repeated member name. A reader may leave the
 * line out. The writer may not: skipping it would change the next line.
 */
import { strict as assert, AssertionError } from "node:assert";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import net from "node:net";

import type { SignedDecisionRecord } from "@cedulon/core";

import { listen } from "../packages/body/src/server.ts";
import { approvePending } from "../packages/proxy/src/approvals.ts";
import { syncHaltControl, createControlMemory } from "../packages/proxy/src/control-sync.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger, ledgerFs, type LedgerWriter } from "../packages/proxy/src/ledger.ts";
import { LEGACY_PIECE_ID, listPieceFiles } from "../packages/proxy/src/ledger-manifest.ts";
import { syncOperatorRemovalControl, createOperatorRemovalMemory, operatorRemovalMark, OPERATOR_REMOVED_DIR } from "../packages/proxy/src/operator-removal-sync.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { syncRevokeControl, createRevokeMemory } from "../packages/proxy/src/revoke-sync.ts";
import { applyTaintClearFile, appendTaintClearLine, createTaintMemory } from "../packages/proxy/src/session-taint.ts";
import { tenantKey } from "../packages/proxy/src/tenant.ts";
import type { DecisionInputs, Ledger, Principal } from "../packages/proxy/src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce } from "../packages/proxy/tests/helpers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

type Kind = "plain" | "escaped" | "nested";
const KINDS: readonly Kind[] = ["plain", "escaped", "nested"];

function poisonLine(line: string, kind: Kind): string {
  assert.equal(line.startsWith("{"), true, line.slice(0, 40));
  const rest = line.slice(1);
  if (kind === "plain") return `{"ref":"a","ref":"b",${rest}`;
  if (kind === "escaped") return `{"ref":"a","\\u0072ef":"b",${rest}`;
  return `{"wrap":{"ref":"a","ref":"b"},${rest}`;
}

function poisonFile(path: string, kind: Kind): void {
  const text = readFileSync(path, "utf8");
  const lines = text.split("\n");
  const at = lines.findIndex((line) => line !== "");
  assert.ok(at >= 0, path);
  lines[at] = poisonLine(lines[at]!, kind);
  writeFileSync(path, lines.join("\n"));
}

function poisonDocument(path: string, kind: Kind): void {
  writeFileSync(path, poisonLine(readFileSync(path, "utf8"), kind));
}

/** Last line, complete JSON, with the trailing newline removed. */
function poisonTail(path: string, kind: Kind): void {
  let text = readFileSync(path, "utf8");
  assert.equal(text.endsWith("\n"), true, path);
  text = text.slice(0, -1);
  const lines = text.split("\n");
  lines[lines.length - 1] = poisonLine(lines[lines.length - 1]!, kind);
  writeFileSync(path, lines.join("\n"));
}

function stripTrailingNewline(path: string): void {
  const buf = readFileSync(path);
  assert.equal(buf[buf.length - 1], 0x0a, path);
  writeFileSync(path, buf.subarray(0, buf.length - 1));
}

function snapshot(dir: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  const walk = (current: string): void => {
    for (const name of readdirSync(current)) {
      if (name === "ledger.lock") continue;
      const path = join(current, name);
      if (statSync(path).isDirectory()) walk(path);
      else out.set(relative(dir, path).replaceAll("\\", "/"), readFileSync(path));
    }
  };
  walk(dir);
  return out;
}

function sameSnapshot(before: Map<string, Buffer>, after: Map<string, Buffer>, label: string): void {
  assert.deepEqual([...after.keys()].sort(), [...before.keys()].sort(), label);
  for (const [name, bytes] of before) assert.ok(after.get(name)!.equals(bytes), `${label} ${name}`);
}

function expectStop(dir: string, message: string): void {
  const before = snapshot(dir);
  console.log(`snapshot-keys ${message} ${[...before.keys()].sort().join(",")}`);
  let opened: FileLedger | undefined;
  try {
    opened = new FileLedger(dir);
    assert.fail(`opened ${message}`);
  } catch (err) {
    if (err instanceof AssertionError) throw err;
    const error = err as Error;
    assert.equal(error.name, "LedgerRepeatedMemberError", `${message} name ${error.name} ${error.message}`);
    assert.equal(error.message, message);
  } finally {
    opened?.close();
  }
  sameSnapshot(before, snapshot(dir), message);
  assert.equal(existsSync(join(dir, "ledger.lock")), false, message);
}

function record(i: number, prev: string | null, inputsHash = "00".repeat(32)): SignedDecisionRecord {
  return {
    claims: {
      decider: "verax-proxy",
      subject: "memory.get",
      requestHash: "00".repeat(32),
      policyHash: "11".repeat(32),
      inputsHash,
      decision: "allow",
      reasonCode: "allow",
      ref: `r-${i}`,
      effectClass: "memory.get",
      effectHash: "22".repeat(32),
      timestampMs: 1_700_000_000_000 + i,
      nonce: `n-${i}`,
      prevRecordHash: prev,
    },
    publicKeyPem: "pub",
    encoding: "cose",
    coseHex: "ab",
  };
}

async function oneDecision(label: string, withEffect: boolean): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), `verax-wrm-${label}-`));
  const ledger = new FileLedger(dir);
  ledger.effectSigner = EFFECT_SIGNER;
  try {
    await ledger.appendDecisionChained((prev) => record(0, prev));
    if (withEffect) {
      await ledger.appendEffect(
        { ref: "r-0", effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: 1 },
        "self",
        "33".repeat(32),
      );
    }
  } finally {
    ledger.close();
  }
  return dir;
}

/** Two closed pieces. The newer one holds an effect. The stamp names that piece. */
async function rotatedWithEffect(label: string, retargetStamp = true): Promise<{ dir: string; effects: string; pieceId: string }> {
  const dir = mkdtempSync(join(tmpdir(), `verax-wrm-${label}-`));
  const ledger = new FileLedger(dir, { pieceMaxRows: 1 });
  ledger.effectSigner = EFFECT_SIGNER;
  try {
    await ledger.appendDecisionChained((prev) => record(0, prev));
    await ledger.appendEffect(
      { ref: "r-0", effectHash: "22".repeat(32), effectClass: "memory.get", timestampMs: 2 },
      "self",
      "33".repeat(32),
    );
    await ledger.appendDecisionChained((prev) => record(1, prev));
  } finally {
    ledger.close();
  }
  const stamped = new FileLedger(dir, { pieceMaxRows: 1 });
  stamped.close();
  const closed = listPieceFiles(dir).filter((piece) => piece.closed && piece.id !== LEGACY_PIECE_ID);
  assert.equal(closed.length, 1, listPieceFiles(dir).map((piece) => `${piece.id}:${piece.closed}`).join(","));
  const piece = closed[0]!;
  if (retargetStamp) {
    const stampPath = join(dir, "index-format.json");
    const stamp = JSON.parse(readFileSync(stampPath, "utf8")) as { piece: string | null };
    stamp.piece = LEGACY_PIECE_ID;
    writeFileSync(stampPath, `${JSON.stringify(stamp)}\n`);
  }
  return { dir, effects: piece.effects, pieceId: piece.id };
}

const MEMORY_POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "memory-put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
  ],
} as const;

const owner: Principal = { brain: "owner", scopes: new Set(["verax:memory"]) };

async function countingInputs<T>(fn: () => Promise<T>): Promise<{ reads: number; result: T }> {
  let reads = 0;
  const origRead = ledgerFs.readFile.bind(ledgerFs);
  const origSync = ledgerFs.readFileSync.bind(ledgerFs);
  const origOpen = ledgerFs.open.bind(ledgerFs);
  const note = (path: unknown) => {
    if (String(path).replaceAll("\\", "/").endsWith("inputs.jsonl")) reads += 1;
  };
  ledgerFs.readFile = (async (path: Parameters<typeof origRead>[0], ...rest: unknown[]) => {
    note(path);
    return origRead(path, ...(rest as []));
  }) as typeof ledgerFs.readFile;
  ledgerFs.readFileSync = ((path: Parameters<typeof origSync>[0], ...rest: unknown[]) => {
    note(path);
    return origSync(path, ...(rest as []));
  }) as typeof ledgerFs.readFileSync;
  ledgerFs.open = (async (path: Parameters<typeof origOpen>[0], ...rest: unknown[]) => {
    if (String(rest[0]) !== "a") note(path);
    return origOpen(path, ...(rest as []));
  }) as typeof ledgerFs.open;
  try {
    return { reads, result: await fn() };
  } finally {
    ledgerFs.readFile = origRead;
    ledgerFs.readFileSync = origSync;
    ledgerFs.open = origOpen;
  }
}

function assertInputsObject(value: unknown): void {
  const row = value as { principal?: { brain?: unknown } };
  assert.equal(typeof row?.principal?.brain, "string", JSON.stringify(value));
}

function spyAppend(ledger: FileLedger): { seen: unknown[]; reads: () => number; restore: () => void } {
  const orig = ledger.appendDecisionChained.bind(ledger);
  const origExclusive = ledger.exclusive.bind(ledger);
  const seen: unknown[] = [];
  let reads = 0;
  const wrap = (
    append: FileLedger["appendDecisionChained"],
  ): FileLedger["appendDecisionChained"] => {
    return async (build, inputs) => {
      seen.push(inputs);
      const counted = await countingInputs(() => append(build, inputs));
      reads += counted.reads;
      return counted.result;
    };
  };
  ledger.appendDecisionChained = wrap(orig);
  ledger.exclusive = async (fn) =>
    origExclusive(async (writer) => {
      const origWriter = writer.appendDecisionChained.bind(writer);
      writer.appendDecisionChained = wrap(origWriter);
      return fn(writer);
    });
  return {
    seen,
    reads: () => reads,
    restore: () => {
      ledger.appendDecisionChained = orig;
      ledger.exclusive = origExclusive;
    },
  };
}

describe("ledger writer repeated member", { concurrency: 1 }, () => {
  for (const kind of KINDS) {
    it(`open stops on active decisions (${kind})`, async () => {
      const dir = await oneDecision(`dec-${kind}`, false);
      poisonFile(join(dir, "decisions.jsonl"), kind);
      expectStop(dir, "ledger-line-repeated-member:decisions.jsonl:1");
    });

    it(`open stops on active effects (${kind})`, async () => {
      const dir = await oneDecision(`eff-${kind}`, true);
      poisonFile(join(dir, "effects.jsonl"), kind);
      expectStop(dir, "ledger-line-repeated-member:effects.jsonl:1");
    });

    it(`open stops on the index (${kind})`, async () => {
      const dir = await oneDecision(`idx-${kind}`, false);
      poisonFile(join(dir, "index.jsonl"), kind);
      expectStop(dir, "ledger-line-repeated-member:index.jsonl:1");
    });

    it(`open stops on an index tail with no newline (${kind})`, async () => {
      const dir = await oneDecision(`tail-${kind}`, false);
      poisonTail(join(dir, "index.jsonl"), kind);
      expectStop(dir, "ledger-line-repeated-member:index.jsonl:1");
      const index = readFileSync(join(dir, "index.jsonl"));
      assert.notEqual(index[index.length - 1], 0x0a);
    });

    it(`open stops on index-format.json (${kind})`, async () => {
      const dir = await oneDecision(`fmt-${kind}`, false);
      poisonDocument(join(dir, "index-format.json"), kind);
      expectStop(dir, "ledger-manifest-repeated-member:index-format.json");
    });

    it(`open stops on inputs.jsonl when the index is rebuilt (${kind})`, async () => {
      const dir = await oneDecision(`in-${kind}`, false);
      const row: DecisionInputs = { principal: { brain: "brain-1", scopes: ["verax:memory"] }, inputs: [] };
      appendFileSync(join(dir, "inputs.jsonl"), `${JSON.stringify({ ref: "r-0", inputs: row })}\n`);
      unlinkSync(join(dir, "index.jsonl"));
      unlinkSync(join(dir, "index-format.json"));
      poisonFile(join(dir, "inputs.jsonl"), kind);
      expectStop(dir, "ledger-line-repeated-member:inputs.jsonl:1");
      assert.equal(existsSync(join(dir, "index.jsonl")), false);
    });

    it(`open stops on the manifest (${kind})`, async () => {
      const { dir } = await rotatedWithEffect(`man-${kind}`);
      poisonDocument(join(dir, "ledger-manifest.json"), kind);
      expectStop(dir, "ledger-manifest-repeated-member:ledger-manifest.json");
    });

    it(`open stops on a closed piece the stamp still scans (${kind})`, async () => {
      const { dir, effects, pieceId } = await rotatedWithEffect(`piece-${kind}`);
      poisonFile(effects, kind);
      expectStop(dir, `ledger-line-repeated-member:pieces/${pieceId}/effects.jsonl:1`);
    });
  }

  it("a repeated line in active decisions is not an unreadable index", async () => {
    const dir = await oneDecision("catch-dec", false);
    poisonFile(join(dir, "decisions.jsonl"), "plain");
    const chunks: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => {
      chunks.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      expectStop(dir, "ledger-line-repeated-member:decisions.jsonl:1");
      assert.equal(chunks.join("").includes("index repair unreadable"), false, chunks.join(""));
    } finally {
      process.stderr.write = orig;
    }
  });

  it("a closed piece's effects stay a repeated-member error", async () => {
    const { dir, effects, pieceId } = await rotatedWithEffect("catch-piece");
    poisonFile(effects, "plain");
    expectStop(dir, `ledger-line-repeated-member:pieces/${pieceId}/effects.jsonl:1`);
  });

  it("settling the index tail does not run before active effects are checked", async () => {
    const dir = await oneDecision("order-effects", true);
    stripTrailingNewline(join(dir, "index.jsonl"));
    poisonFile(join(dir, "effects.jsonl"), "plain");
    expectStop(dir, "ledger-line-repeated-member:effects.jsonl:1");
    const index = readFileSync(join(dir, "index.jsonl"));
    assert.notEqual(index[index.length - 1], 0x0a);
  });

  it("settling the index tail does not run before a closed piece is checked", async () => {
    const { dir, effects, pieceId } = await rotatedWithEffect("order-piece");
    stripTrailingNewline(join(dir, "index.jsonl"));
    poisonFile(effects, "plain");
    expectStop(dir, `ledger-line-repeated-member:pieces/${pieceId}/effects.jsonl:1`);
    const index = readFileSync(join(dir, "index.jsonl"));
    assert.notEqual(index[index.length - 1], 0x0a);
  });

  it("a call that already holds its inputs does not read inputs.jsonl to append the decision", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-wrm-mem-"));
    const ledger = new FileLedger(dir);
    ledger.effectSigner = EFFECT_SIGNER;
    const policy = loadPolicy(MEMORY_POLICY);
    const proxy = createProxy({
      policy,
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      now: () => 1_700_000_000_000,
      nonce: queuedNonce(["hold-1"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    try {
      const held = await proxy.call(
        { name: "memory.put", arguments: { id: "n1", body: "hello", _ref: "hold-1" } },
        owner,
      );
      assert.match(held.content[0]?.type === "text" ? held.content[0].text : "", /deferred:approval-required:hold-1/);
      const spy = spyAppend(ledger);
      try {
        const expired = await approvePending({
          ledger,
          recordSigner: RECORD_SIGNER,
          now: () => 1_700_000_000_000 + 86_400_000 + 1,
          nonce: queuedNonce(["exp-1"]),
          ref: "hold-1",
          approverId: "op",
          via: "cli",
          policyHash: policy.hash,
          approvals: proxy.approvals,
          inputsLog: proxy.inputsLog,
        });
        assert.equal(expired.ok, false);
        if (!expired.ok) assert.equal(expired.reason, "expired");
        assert.equal(spy.seen.length, 1);
        assertInputsObject(spy.seen[0]);
        assert.equal(spy.reads(), 0);
      } finally {
        spy.restore();
      }
    } finally {
      ledger.close();
    }
  });

  it("a model refusal and an allow pass the inputs object and do not read inputs.jsonl", async () => {
    async function held(ref: string): Promise<{ dir: string; ledger: FileLedger; policy: ReturnType<typeof loadPolicy>; proxy: ReturnType<typeof createProxy> }> {
      const dir = mkdtempSync(join(tmpdir(), `verax-wrm-${ref}-`));
      const ledger = new FileLedger(dir);
      const policy = loadPolicy(MEMORY_POLICY);
      const proxy = createProxy({
        policy,
        recordSigner: RECORD_SIGNER,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: () => 1_700_000_000_000,
        nonce: queuedNonce([ref]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call({ name: "memory.put", arguments: { id: "n1", body: "hello", _ref: ref } }, owner);
      return { dir, ledger, policy, proxy };
    }
    const refused = await held("hold-model");
    const allowed = await held("hold-allow");
    try {
      const modelSpy = spyAppend(refused.ledger);
      const model = await approvePending({
        ledger: refused.ledger,
        recordSigner: RECORD_SIGNER,
        now: () => 1_700_000_000_000,
        nonce: queuedNonce(["model-1"]),
        ref: "hold-model",
        approverId: "op",
        via: "cli",
        policyHash: refused.policy.hash,
        approvals: refused.proxy.approvals,
        inputsLog: refused.proxy.inputsLog,
        modelIdentity: async () => ({ id: "m", digest: null, source: "declared", refusal: "model-pin-invalid:m" }),
      });
      assert.equal(model.ok, false);
      if (!model.ok) assert.equal(model.reason, "model-pin-invalid:m");
      assert.equal(modelSpy.seen.length, 1);
      assertInputsObject(modelSpy.seen[0]);
      assert.equal(modelSpy.reads(), 0);
      modelSpy.restore();

      const allowSpy = spyAppend(allowed.ledger);
      const allow = await approvePending({
        ledger: allowed.ledger,
        recordSigner: RECORD_SIGNER,
        now: () => 1_700_000_000_000,
        nonce: queuedNonce(["allow-1"]),
        ref: "hold-allow",
        approverId: "op",
        via: "cli",
        policyHash: allowed.policy.hash,
        approvals: allowed.proxy.approvals,
        inputsLog: allowed.proxy.inputsLog,
        modelIdentity: async () => ({ id: "m", digest: null, source: "declared", refusal: null }),
      });
      assert.equal(allow.ok, true);
      assert.equal(allowSpy.seen.length, 1);
      assertInputsObject(allowSpy.seen[0]);
      assert.equal(allowSpy.reads(), 0);
      allowSpy.restore();
    } finally {
      refused.ledger.close();
      allowed.ledger.close();
    }
  });

  it("halt, removal, revoke and taint pass the inputs object through the writer", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-wrm-sync-"));
    const ledger = new FileLedger(dir);
    ledger.effectSigner = EFFECT_SIGNER;
    const inputsLog = inputsLogFor(ledger);
    const policyHash = "ab".repeat(32);
    const base = {
      stateDir: dir,
      now: () => 1_700_000_000_000,
      policyHash,
      recordSigner: RECORD_SIGNER,
      inputsLog,
      decisions: () => ledger.decisions(),
    };
    try {
      writeFileSync(join(dir, "halt-history.jsonl"), `${JSON.stringify({ action: "halt", atMs: 1, by: "op", via: "cli" })}\n`);
      writeFileSync(join(dir, "halted"), "");
      const halt = await runWriter(ledger, (writer) =>
        syncHaltControl({ ...base, nonce: queuedNonce(["halt-1"]), memory: createControlMemory(), writer }),
      );
      assert.equal(halt.seen.length, 1, JSON.stringify(halt.seen));
      assertInputsObject(halt.seen[0]);
      assert.equal(halt.reads, 0);

      const mark = operatorRemovalMark("op-1");
      mkdirSync(join(dir, OPERATOR_REMOVED_DIR));
      writeFileSync(join(dir, OPERATOR_REMOVED_DIR, mark), "");
      const removal = await runWriter(ledger, (writer) =>
        syncOperatorRemovalControl({
          ...base,
          nonce: queuedNonce(["rm-1"]),
          memory: createOperatorRemovalMemory(),
          writer,
        }),
      );
      assert.equal(removal.seen.length, 1);
      assertInputsObject(removal.seen[0]);
      assert.equal(removal.reads, 0);

      writeFileSync(join(dir, "revoked-jti.jsonl"), `${JSON.stringify({ jti: "j1", by: "op", atMs: 1 })}\n`);
      const revoke = await runWriter(ledger, (writer) =>
        syncRevokeControl({ ...base, nonce: queuedNonce(["rv-1"]), memory: createRevokeMemory(), writer }),
      );
      assert.equal(revoke.seen.length, 1);
      assertInputsObject(revoke.seen[0]);
      assert.equal(revoke.reads, 0);

      appendTaintClearLine(dir, { session: "sess-1", by: "op", atMs: 1 });
      const spy = spyAppend(ledger);
      try {
        await applyTaintClearFile({
          ...base,
          nonce: queuedNonce(["taint-1"]),
          ledger,
          memory: createTaintMemory(),
        });
        assert.equal(spy.seen.length, 1);
        assertInputsObject(spy.seen[0]);
        assert.equal(spy.reads(), 0);
      } finally {
        spy.restore();
      }
    } finally {
      ledger.close();
    }
  });

  it("a ledger with no exclusive still receives the inputs object from the proxy", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-wrm-nox-"));
    const inner = new FileLedger(dir);
    inner.effectSigner = EFFECT_SIGNER;
    const ledger = new NoExclusive(inner);
    const seen: unknown[] = [];
    let reads = 0;
    const orig = ledger.appendDecisionChained.bind(ledger);
    ledger.appendDecisionChained = async (build, inputs) => {
      seen.push(inputs);
      const counted = await countingInputs(() => orig(build, inputs));
      reads += counted.reads;
      return counted.result;
    };
    const proxy = createProxy({
      policy: loadPolicy({ version: 1, default: "deny", rules: [] }),
      recordSigner: RECORD_SIGNER,
      effectSigner: EFFECT_SIGNER,
      ledger,
      inputsLog: inputsLogFor(inner),
      now: () => 1_700_000_000_000,
      nonce: () => `n-${seen.length + 1}`,
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    try {
      writeFileSync(join(dir, "halt-history.jsonl"), `${JSON.stringify({ action: "halt", atMs: 1, by: "op", via: "cli" })}\n`);
      const result = await proxy.call(
        { name: "memory.get", arguments: { id: "x" } },
        { brain: "brain-1", scopes: new Set() },
      );
      assert.match(result.content[0]?.type === "text" ? result.content[0].text : "", /denied:/);
      assert.ok(seen.length >= 2, `appends ${seen.length}`);
      for (const item of seen) assertInputsObject(item);
      assert.equal(reads, 0);
    } finally {
      inner.close();
    }
  });

  it("exclusive forwards a disk handle, and a repeated inputs line stops before build", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-wrm-disk-"));
    const ledger = new FileLedger(dir);
    const match: DecisionInputs = { principal: { brain: "brain-1", scopes: ["verax:memory"] }, inputs: [] };
    const hash = sha256Canonical(match);
    const inputsPath = ledger.inputsPaths().active;
    try {
      appendFileSync(inputsPath, `${JSON.stringify({ ref: "r-alias", inputs: match })}\n`);
      let builds = 0;
      await ledger.exclusive(async (writer) => {
        await writer.appendDecisionChained((prev) => {
          builds += 1;
          return record(1, prev, hash);
        }, { ref: "r-alias", inputsHash: hash });
      });
      assert.equal(builds, 1);
      assert.equal(ledger.lookupByRef(`${tenantKey({ brain: "brain-1" })}:r-1`)?.ref, "r-1");

      appendFileSync(inputsPath, `${poisonLine(JSON.stringify({ ref: "r-stop", inputs: match }), "plain")}\n`);
      const before = snapshot(dir);
      let stopped = 0;
      await assert.rejects(
        () => ledger.appendDecisionChained(() => {
          stopped += 1;
          return record(2, null, hash);
        }, { ref: "r-stop", inputsHash: hash }),
        (err: unknown) => {
          const error = err as Error;
          assert.equal(error.name, "LedgerRepeatedMemberError");
          assert.equal(error.message, "ledger-line-repeated-member:inputs.jsonl:2");
          return true;
        },
      );
      assert.equal(stopped, 0);
      sameSnapshot(before, snapshot(dir), "chained disk");

      const signed = record(3, null, hash);
      signed.claims.ref = "r-stop";
      await assert.rejects(
        () => ledger.appendDecision(signed),
        (err: unknown) => {
          const error = err as Error;
          assert.equal(error.name, "LedgerRepeatedMemberError");
          assert.equal(error.message, "ledger-line-repeated-member:inputs.jsonl:2");
          return true;
        },
      );
      sameSnapshot(before, snapshot(dir), "signed disk");
    } finally {
      ledger.close();
    }
  });

  it("the same inputs line on disk, without a repeated name, still aliases the tenant", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-wrm-alias-"));
    const ledger = new FileLedger(dir);
    const match: DecisionInputs = { principal: { brain: "brain-1", scopes: ["verax:memory"] }, inputs: [] };
    const hash = sha256Canonical(match);
    try {
      appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref: "r-alias", inputs: match })}\n`);
      await ledger.appendDecision(record(4, null, hash));
      // record() names the ref r-4. The inputs line names r-alias, so this
      // decision's hash matches a different ref and must not take that alias.
      const signed = record(5, null, hash);
      signed.claims.ref = "r-alias";
      await ledger.appendDecision(signed);
      assert.equal(ledger.lookupByRef(`${tenantKey({ brain: "brain-1" })}:r-alias`)?.ref, "r-alias");
    } finally {
      ledger.close();
    }
  });

  it("a whitespace-only line in the inputs file is passed over, not parsed", async () => {
    for (const blank of ["\r", "   "]) {
      const dir = mkdtempSync(join(tmpdir(), "verax-wrm-blank-"));
      const ledger = new FileLedger(dir);
      const match: DecisionInputs = { principal: { brain: "brain-1", scopes: ["verax:memory"] }, inputs: [] };
      const hash = sha256Canonical(match);
      try {
        appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref: "r-1", inputs: match })}\n${blank}\n`);
        await ledger.appendDecisionChained((prev) => record(1, prev, hash), { ref: "r-1", inputsHash: hash });
        assert.equal(ledger.lookupByRef(`${tenantKey({ brain: "brain-1" })}:r-1`)?.ref, "r-1", JSON.stringify(blank));
      } finally {
        ledger.close();
      }
    }
  });

  it("listen rejects and binds no port", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-wrm-listen-"));
    writeFileSync(join(dir, "decisions.jsonl"), '{"ref":"a","ref":"b"}\n');
    const before = ledgerFiles(dir);
    console.log(`snapshot-keys listen ${[...before.keys()].sort().join(",")}`);
    let binds = 0;
    const orig = net.Server.prototype.listen;
    net.Server.prototype.listen = function (this: net.Server, ...args: unknown[]) {
      binds += 1;
      return (orig as (...a: unknown[]) => net.Server).apply(this, args);
    } as typeof net.Server.prototype.listen;
    try {
      await assert.rejects(
        () => listen({
          issuer: "http://127.0.0.1/issuer",
          jwksUrl: "http://127.0.0.1/jwks",
          audience: "verax-test",
          stateDir: dir,
          bindHost: "127.0.0.1",
          bindPort: 0,
          policyFile,
          tlsTerminated: false,
        }),
        (err: unknown) => {
          const error = err as Error;
          assert.equal(error.name, "LedgerRepeatedMemberError");
          assert.equal(error.message, "ledger-line-repeated-member:decisions.jsonl:1");
          return true;
        },
      );
      assert.equal(binds, 0);
      sameSnapshot(before, ledgerFiles(dir), "listen");
    } finally {
      net.Server.prototype.listen = orig;
    }
  });

  it("a clean append matches the base bytes, and a second open does not rewrite them", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-wrm-clean-"));
    const ledger = new FileLedger(dir);
    const row: DecisionInputs = { principal: { brain: "brain-1", scopes: ["verax:memory"] }, inputs: [] };
    try {
      await inputsLogFor(ledger).append("r-1", row);
      await ledger.appendDecisionChained((prev) => ({
        claims: {
          decider: "verax-proxy",
          subject: "memory.get",
          requestHash: "00".repeat(32),
          policyHash: "11".repeat(32),
          inputsHash: sha256Canonical(row),
          decision: "allow",
          reasonCode: "allow",
          ref: "r-1",
          effectClass: "memory.get",
          effectHash: "22".repeat(32),
          timestampMs: 1_700_000_000_000,
          nonce: "n-1",
          prevRecordHash: prev,
        },
        publicKeyPem: "pub",
        encoding: "cose",
        coseHex: "ab",
      }), row);
      assert.equal(ledger.lookupByRef(`${tenantKey({ brain: "brain-1" })}:r-1`)?.ref, "r-1");
      assert.equal(existsSync(join(dir, "effects.jsonl")), false);
      const expect: Record<string, { sha256: string; len: number }> = {
        "decisions.jsonl": { sha256: "b593d87e3cb262e9f4109b2e761c723f98a52fe9fd6baea841471b4f4314fd0d", len: 578 },
        "inputs.jsonl": { sha256: "e04ed72c945b11fa92ccb26932620a92cadc47d97ea7a1d86460250b523fd70a", len: 95 },
        "index.jsonl": { sha256: "95d313f4aab96406a26d64a8902331eaa4b269260bf12bcd548c20527643dade", len: 463 },
        "index-format.json": { sha256: "e973d5b84a04a952bd98e8555b27f4ab3bdf4ca8014617c1d480c94fa06344a6", len: 112 },
      };
      const first = new Map<string, Buffer>();
      for (const name of Object.keys(expect)) {
        const bytes = readFileSync(join(dir, name));
        first.set(name, bytes);
        const sum = createHash("sha256").update(bytes).digest("hex");
        assert.equal(bytes.length, expect[name]!.len, name);
        assert.equal(sum, expect[name]!.sha256, name);
      }
      ledger.close();
      const again = new FileLedger(dir);
      again.close();
      for (const name of ["decisions.jsonl", "inputs.jsonl", "index.jsonl"]) {
        assert.ok(readFileSync(join(dir, name)).equals(first.get(name)!), name);
      }
      const stamp = readFileSync(join(dir, "index-format.json"));
      const third = new FileLedger(dir);
      third.close();
      assert.ok(readFileSync(join(dir, "index-format.json")).equals(stamp), "index-format.json");
      for (const name of ["decisions.jsonl", "inputs.jsonl", "index.jsonl"]) {
        assert.ok(readFileSync(join(dir, name)).equals(first.get(name)!), name);
      }
    } finally {
      ledger.close();
    }
  });

  it("a second open of a rotated ledger does not change the piece bytes", async () => {
    const { dir } = await rotatedWithEffect("reopen", false);
    const before = snapshot(dir);
    const again = new FileLedger(dir);
    again.close();
    sameSnapshot(before, snapshot(dir), "reopen");
  });
});

function ledgerFiles(dir: string): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  const take = (rel: string): void => {
    const path = join(dir, rel);
    if (!existsSync(path)) return;
    if (statSync(path).isDirectory()) {
      for (const name of readdirSync(path)) take(join(rel, name));
      return;
    }
    out.set(rel.replaceAll("\\", "/"), readFileSync(path));
  };
  for (const name of ["decisions.jsonl", "effects.jsonl", "inputs.jsonl", "index.jsonl", "index-format.json", "ledger-manifest.json", "pieces", "evidence-copy"]) {
    take(name);
  }
  return out;
}

async function runWriter(
  ledger: FileLedger,
  run: (writer: LedgerWriter) => Promise<void>,
): Promise<{ seen: unknown[]; reads: number }> {
  const seen: unknown[] = [];
  let reads = 0;
  await ledger.exclusive(async (writer) => {
    const orig = writer.appendDecisionChained.bind(writer);
    writer.appendDecisionChained = async (build, inputs) => {
      seen.push(inputs);
      const counted = await countingInputs(() => orig(build, inputs));
      reads += counted.reads;
      return counted.result;
    };
    await run(writer);
  });
  return { seen, reads };
}

class NoExclusive implements Ledger {
  effectSigner?: typeof EFFECT_SIGNER;
  private readonly inner: FileLedger;
  constructor(inner: FileLedger) {
    this.inner = inner;
  }
  get dir(): string {
    return this.inner.dir;
  }
  appendDecision: Ledger["appendDecision"] = (signed) => this.inner.appendDecision(signed);
  appendDecisionChained: Ledger["appendDecisionChained"] = (build, inputs) => this.inner.appendDecisionChained(build, inputs);
  appendEffect: Ledger["appendEffect"] = (row, witnessClass, resultHash, externalReceipt) => {
    this.inner.effectSigner = this.effectSigner;
    return this.inner.appendEffect(row, witnessClass, resultHash, externalReceipt);
  };
  decisions: Ledger["decisions"] = () => this.inner.decisions();
  effects: Ledger["effects"] = () => this.inner.effects();
  lastDecisionHash: Ledger["lastDecisionHash"] = () => this.inner.lastDecisionHash();
  exportExtract: Ledger["exportExtract"] = (window, signer) => this.inner.exportExtract(window, signer);
}
