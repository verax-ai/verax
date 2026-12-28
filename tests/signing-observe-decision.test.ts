/**
 * Decision-writer observation tests: fixtures, all ten product writers,
 * ledger/build wrappers, in-place/copy/added/removed claim mutations,
 * concurrent appends, state cleanup & nesting, build-outside-seal,
 * unprepared modules, prepared package paths, verification pairing with
 * fixture keys, result records (including --no-async-stack-traces), and
 * dist execution.
 *
 * Cases that intentionally trigger final-check failures (changed product
 * claims without helper, build-outside-seal without helper, unprepared
 * modules, or unclassified product records) run in a child process whose
 * VERAX_SIGNING_OBSERVE_DIR and VERAX_SIGNING_OBSERVE_RUN_DIR both point
 * at a temporary directory, keeping those records out of the unit run.
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import type { SignedDecisionRecord } from "@cedulon/core";
import { signingCoverageMatrix } from "../packages/body/src/signing-coverage.ts";
import { approvePending, approvalsLogFor } from "../packages/proxy/src/approvals.ts";
import { createControlMemory, syncHaltControl } from "../packages/proxy/src/control-sync.ts";
import { inputsLogFor } from "../packages/proxy/src/inputs.ts";
import { FileLedger, MemoryLedger } from "../packages/proxy/src/ledger.ts";
import {
  createOperatorRemovalMemory,
  OPERATOR_REMOVED_DIR,
  operatorRemovalMark,
  syncOperatorRemovalControl,
} from "../packages/proxy/src/operator-removal-sync.ts";
import { loadPolicy } from "../packages/proxy/src/policy.ts";
import { createProxy } from "../packages/proxy/src/proxy.ts";
import { createRevokeMemory, syncRevokeControl } from "../packages/proxy/src/revoke-sync.ts";
import { appendTaintClearLine } from "../packages/proxy/src/session-taint.ts";
import {
  sealDecision,
  type DecisionBuild,
  type DecisionClaims,
  type DecisionEntry,
  type SigningProfile,
} from "../packages/proxy/src/signing-profile.ts";
import type { DecisionInputs, Ledger } from "../packages/proxy/src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "../packages/proxy/tests/helpers.ts";
import { findDirectSigningCalls } from "./signing-coverage-scan.ts";
import { asDecisionFixture, type Observation } from "./signing-observe-capture.ts";
import { checkObservedCoverage, countVerifierAmbiguities, matrixFromObservations } from "./signing-observe-check.ts";
import { installDecisionRuntime, wrapProductDecisionBuild } from "./signing-observe-decision.mjs";
import { applyProxyDecisionInsertions } from "./signing-observe-insert.mjs";
import { readObserveRun } from "./signing-observe-io.ts";
import { ensureObserveMaps, observePlacesPath } from "./signing-observe-maps.ts";
import { defaultDecisionWriterFor } from "./signing-observe-writers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const preloadUrl = pathToFileURL(join(root, "tests", "signing-observe-preload.mjs")).href;

const SEAL_OWNER_PATH = "packages/proxy/src/signing-profile.ts";
const ZERO_HASH = "0".repeat(64);

function makeFakeClaims(ref: string, inputsHash: string, overrides: Partial<DecisionClaims> = {}): DecisionClaims {
  return {
    decider: "verax-proxy",
    subject: "memory.get",
    requestHash: ZERO_HASH,
    policyHash: ZERO_HASH,
    inputsHash,
    decision: "allow",
    reasonCode: "allow",
    ref,
    effectHash: ZERO_HASH,
    effectClass: "memory.get",
    timestampMs: 1_700_000_000_000,
    nonce: `n-${ref}`,
    ...overrides,
  };
}

async function appendFakeRecord(
  target: {
    signingProfile(): SigningProfile;
    appendDecisionChained(profile: SigningProfile, entry: DecisionEntry, build: DecisionBuild): Promise<unknown>;
  },
  ref: string,
  overrides: Partial<DecisionClaims> = {},
) {
  const profile = target.signingProfile();
  const inputs: DecisionInputs = { principal: { brain: "test-brain", scopes: [] }, inputs: [] };
  const inputsHash = profile.digest(inputs);
  return target.appendDecisionChained(
    profile,
    { ref, inputs, inputsHash },
    () => makeFakeClaims(ref, inputsHash, overrides),
  );
}

class CustomSealLedger implements Ledger {
  private readonly inner: MemoryLedger;
  private readonly records: SignedDecisionRecord[] = [];
  private tail: Promise<unknown> = Promise.resolve();
  constructor(inner: MemoryLedger) {
    this.inner = inner;
  }
  signingProfile: Ledger["signingProfile"] = () => this.inner.signingProfile();
  appendDecisionChained: Ledger["appendDecisionChained"] = (profile, entry, build) => {
    const run = this.tail.then(async () => {
      const last = this.records.at(-1);
      const signed = sealDecision(profile, RECORD_SIGNER, entry, last ? profile.identity(last) : null, build);
      await (entry.inputsLog ?? inputsLogFor(this)).append(entry.ref, entry.inputs, entry.inputsHash);
      this.records.push(signed);
      return { ref: entry.ref, recordHash: profile.identity(signed), profile };
    });
    this.tail = run.catch(() => undefined);
    return run;
  };
  appendEffect: Ledger["appendEffect"] = (...args) => this.inner.appendEffect(...args);
  decisions: Ledger["decisions"] = async () => [...this.records];
  effects: Ledger["effects"] = () => this.inner.effects();
  lastDecisionHash: Ledger["lastDecisionHash"] = async () => {
    const last = this.records.at(-1);
    return last ? this.signingProfile().identity(last) : null;
  };
  exportExtract: Ledger["exportExtract"] = (...args) => this.inner.exportExtract(...args);
}

function withLocalDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const prevDir = process.env.VERAX_SIGNING_OBSERVE_DIR;
  const dir = mkdtempSync(join(tmpdir(), "verax-observe-dec-"));
  process.env.VERAX_SIGNING_OBSERVE_DIR = dir;
  return fn(dir).finally(() => {
    if (prevDir === undefined) delete process.env.VERAX_SIGNING_OBSERVE_DIR;
    else process.env.VERAX_SIGNING_OBSERVE_DIR = prevDir;
    rmSync(dir, { recursive: true, force: true });
  });
}

function runIsolatedChild(
  script: string,
  extraArgs: string[] = [],
  extraEnv: Record<string, string> = {},
): {
  status: number | null;
  stdout: string;
  stderr: string;
  run: ReturnType<typeof readObserveRun>;
} {
  ensureObserveMaps(root);
  const dir = mkdtempSync(join(tmpdir(), "verax-observe-iso-"));
  try {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      ...extraEnv,
      VERAX_SIGNING_OBSERVE_DIR: dir,
      VERAX_SIGNING_OBSERVE_RUN_DIR: dir,
    };
    const ran = spawnSync(
      process.execPath,
      [...extraArgs, "--experimental-strip-types", "--import", preloadUrl, "--input-type=module", "-e", script],
      { cwd: root, encoding: "utf8", env, windowsHide: true, timeout: 30_000 },
    );
    const run = readObserveRun(dir);
    return { status: ran.status, stdout: ran.stdout, stderr: ran.stderr, run };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function sealSigns(observations: readonly Observation[]): Observation[] {
  return observations.filter((row) => row.kind === "sign" && row.owner?.path === SEAL_OWNER_PATH);
}

/** One product signature for each site of each matrix row, as the unit run would have seen it. */
function productSignsForMatrix(): Observation[] {
  return signingCoverageMatrix().flatMap((row) =>
    row.sites.map((site): Observation => {
      const owner = { path: site.path, line: site.line, column: site.column, function: site.function };
      return {
        kind: "sign",
        primitive: "crypto.sign",
        algorithm: row.algorithm,
        messageDigest: `msg-${row.recordType}-${site.line}`,
        signatureDigest: `sig-${row.recordType}-${site.line}`,
        ok: true,
        site: owner,
        owner,
        ownerKind: "product",
        callers: [],
        frames: [owner],
        product: true,
        recordType: row.recordType,
        bytesRecordType: row.recordType,
        classifyHow: "bytes",
        classifyReason: null,
        distUnmapped: null,
        decisionWriter: site.path === SEAL_OWNER_PATH ? defaultDecisionWriterFor(row.recordType) : null,
        node: process.version,
      };
    }),
  );
}

describe("signing observe decision writers", () => {
  it("marks made-up claims via FileLedger, MemoryLedger, exclusive, and custom sealDecision ledger as fixtures", async () => {
    await withLocalDir(async (dir) => {
      const ledgerDir = mkdtempSync(join(tmpdir(), "verax-obs-file-"));
      const fileLedger = new FileLedger(ledgerDir, { recordSigner: RECORD_SIGNER });
      const memLedger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const customLedger = new CustomSealLedger(new MemoryLedger({ recordSigner: RECORD_SIGNER }));
      try {
        await appendFakeRecord(fileLedger, "f1");
        await appendFakeRecord(memLedger, "m1");
        await memLedger.exclusive((writer) => appendFakeRecord(writer, "ex1"));
        await fileLedger.exclusive((writer) => appendFakeRecord(writer, "fex1"));
        await appendFakeRecord(customLedger, "c1");

        const run = readObserveRun(dir);
        const signs = sealSigns(run.observations);
        assert.equal(signs.length, 5, JSON.stringify(signs));
        for (const sign of signs) {
          assert.equal(sign.product, false, JSON.stringify(sign));
          assert.equal(sign.ownerKind, "fixture", JSON.stringify(sign));
          assert.deepEqual(sign.decisionWriter, { kind: "fixture" });
        }
        const checked = checkObservedCoverage(root, signingCoverageMatrix(), run.observations);
        assert.equal(
          checked.failures.some(
            (f) =>
              f.reason === "unclassified-signature" ||
              f.reason === "decision-writer-unknown" ||
              f.reason === "proxy-module-unprepared" ||
              f.reason === "proxy-module-load-missing",
          ),
          false,
          JSON.stringify(checked.failures),
        );
      } finally {
        fileLedger.close();
        rmSync(ledgerDir, { recursive: true, force: true });
      }
    });
  });

  it("identifies all ten product writers with their expected writer calls", async () => {
    await withLocalDir(async (dir) => {
      const stateDir = mkdtempSync(join(tmpdir(), "verax-obs-ten-"));
      const ledger = new FileLedger(stateDir, { recordSigner: RECORD_SIGNER });
      try {
        const approvePolicy = loadPolicy({
          version: 1,
          default: "deny",
          approvalTtlMs: 1_000,
          egress: ["mail.example"],
          rules: [
            { id: "put", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "approve" },
            { id: "read", tool: "message.read", requires: ["verax:read"], text: "read" },
            { id: "send", tool: "message.send", requires: ["verax:act"], egress: true, text: "send" },
          ],
        });
        let clock = 10_000;
        let seq = 0;
        const nextNonce = () => `n-${++seq}`;
        const proxy = createProxy({
          policy: approvePolicy,
          effectSigner: EFFECT_SIGNER,
          ledger,
          now: () => clock,
          nonce: nextNonce,
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });

        // 1. proxy.ts:440 (tool-decision: defer)
        await proxy.call(
          { name: "memory.put", arguments: { id: "a", body: { x: 1 }, _ref: "hold-allow" } },
          { brain: "b1", scopes: new Set(["verax:memory"]) },
        );
        // 2. approvals.ts:890 (approval-allow)
        const approved = await approvePending({
          ledger,
          now: () => clock + 10,
          nonce: nextNonce,
          ref: "hold-allow",
          approverId: "op1",
          via: "cli",
          policyHash: approvePolicy.hash,
          approvals: approvalsLogFor(ledger),
        });
        assert.equal(approved.ok, true);

        // 3. take-up.ts:46 (approval-taken-up): the held call comes back
        const ran = await proxy.call(
          { name: "memory.put", arguments: { id: "a", body: { x: 1 }, _ref: "hold-allow" } },
          { brain: "b1", scopes: new Set(["verax:memory"]) },
        );
        assert.equal(ran.isError, false, JSON.stringify(ran));

        // 4. approvals.ts:831 (approval-model-refusal, including model-unknown)
        await proxy.call(
          { name: "memory.put", arguments: { id: "b", body: { x: 2 }, _ref: "hold-refuse" } },
          { brain: "b1", scopes: new Set(["verax:memory"]) },
        );
        const refused = await approvePending({
          ledger,
          now: () => clock + 10,
          nonce: nextNonce,
          ref: "hold-refuse",
          approverId: "op1",
          via: "cli",
          policyHash: approvePolicy.hash,
          approvals: approvalsLogFor(ledger),
          modelIdentity: async () => ({ id: "m1", digest: null, source: "declared", refusal: "model-unknown" }),
        });
        assert.equal(refused.ok, false);

        // 5. approvals.ts:752 (approval-expired-deny)
        await proxy.call(
          { name: "memory.put", arguments: { id: "c", body: { x: 3 }, _ref: "hold-exp-op" } },
          { brain: "b1", scopes: new Set(["verax:memory"]) },
        );
        const expiredByOp = await approvePending({
          ledger,
          now: () => clock + 5_000,
          nonce: nextNonce,
          ref: "hold-exp-op",
          approverId: "op1",
          via: "cli",
          policyHash: approvePolicy.hash,
          approvals: approvalsLogFor(ledger),
        });
        assert.equal(expiredByOp.ok, false);

        // 6. proxy.ts:430 (expired hold written by proxy)
        await proxy.call(
          { name: "memory.put", arguments: { id: "d", body: { x: 4 }, _ref: "hold-exp-proxy" } },
          { brain: "b1", scopes: new Set(["verax:memory"]) },
        );
        clock += 5_000;
        await proxy.call(
          { name: "memory.put", arguments: { id: "d", body: { x: 4 }, _ref: "hold-exp-proxy" } },
          { brain: "b1", scopes: new Set(["verax:memory"]) },
        );

        // 7. session-taint.ts:335 (taint-clear-decision) — run before creating the halt switch
        const reader = { brain: "b1", scopes: new Set(["verax:read", "verax:act"]), jti: "tok-taint" };
        await proxy.call({ name: "message.read", arguments: {} }, reader);
        appendTaintClearLine(stateDir, { session: "tok-taint", by: "op1", atMs: clock + 1 });
        await proxy.call({ name: "message.send", arguments: { to: "a@mail.example", text: "hi" } }, reader);

        // 8. control-sync.ts:502 (halt-resume-control)
        writeFileSync(join(stateDir, "halted"), "1\n", "utf8");
        await ledger.exclusive((writer) =>
          syncHaltControl({
            stateDir,
            now: () => clock,
            nonce: nextNonce,
            policyHash: () => approvePolicy.hash,
            inputsLog: inputsLogFor(ledger),
            decisions: () => ledger.decisions(),
            memory: createControlMemory(),
            writer,
          }),
        );

        // 9. operator-removal-sync.ts:187 (operator-removal-decision)
        mkdirSync(join(stateDir, OPERATOR_REMOVED_DIR), { recursive: true });
        writeFileSync(join(stateDir, OPERATOR_REMOVED_DIR, operatorRemovalMark("cred-1")), "", "utf8");
        await ledger.exclusive((writer) =>
          syncOperatorRemovalControl({
            stateDir,
            now: () => clock,
            nonce: nextNonce,
            policyHash: () => approvePolicy.hash,
            inputsLog: inputsLogFor(ledger),
            decisions: () => ledger.decisions(),
            memory: createOperatorRemovalMemory(),
            writer,
          }),
        );

        // 10. revoke-sync.ts:214 (revoke-control)
        writeFileSync(
          join(stateDir, "revoked-jti.jsonl"),
          `${JSON.stringify({ jti: "jti-1", by: "op1", via: "file", atMs: clock })}\n`,
          "utf8",
        );
        await ledger.exclusive((writer) =>
          syncRevokeControl({
            stateDir,
            now: () => clock,
            nonce: nextNonce,
            policyHash: () => approvePolicy.hash,
            inputsLog: inputsLogFor(ledger),
            decisions: () => ledger.decisions(),
            memory: createRevokeMemory(),
            writer,
          }),
        );

        const run = readObserveRun(dir);
        const signs = sealSigns(run.observations).filter((s) => s.product);
        const seen = new Map<string, Set<string>>();
        for (const s of signs) {
          assert.equal(s.decisionWriter?.kind, "product", JSON.stringify(s));
          assert.ok(s.recordType, `unclassified product sign: ${JSON.stringify(s)}`);
          const set = seen.get(s.decisionWriter.writer) ?? new Set<string>();
          set.add(s.recordType);
          seen.set(s.decisionWriter.writer, set);
        }

        const expected: Array<[string, string]> = [
          ["packages/proxy/src/proxy.ts:440", "tool-decision"],
          ["packages/proxy/src/proxy.ts:430", "tool-decision"],
          ["packages/proxy/src/approvals.ts:910", "approval-allow"],
          ["packages/proxy/src/approvals.ts:772", "approval-expired-deny"],
          ["packages/proxy/src/approvals.ts:851", "approval-model-refusal"],
          ["packages/proxy/src/take-up.ts:48", "approval-taken-up"],
          ["packages/proxy/src/control-sync.ts:517", "halt-resume-control"],
          ["packages/proxy/src/operator-removal-sync.ts:187", "operator-removal-decision"],
          ["packages/proxy/src/revoke-sync.ts:214", "revoke-control"],
          ["packages/proxy/src/session-taint.ts:349", "taint-clear-decision"],
        ];
        for (const [writer, recordType] of expected) {
          assert.equal(
            seen.get(writer)?.has(recordType),
            true,
            `missing (${writer}, ${recordType}) in ${JSON.stringify([...seen.entries()].map(([k, v]) => [k, [...v]]))}`,
          );
        }
        const checked = checkObservedCoverage(root, signingCoverageMatrix(), run.observations);
        assert.equal(
          checked.failures.some(
            (f) =>
              f.reason === "decision-writer-mismatch" ||
              f.reason === "decision-writer-unknown" ||
              f.reason === "unclassified-signature" ||
              f.reason === "proxy-module-unprepared",
          ),
          false,
          JSON.stringify(checked.failures),
        );
      } finally {
        ledger.close();
        rmSync(stateDir, { recursive: true, force: true });
      }
    });
  });

  it("tracks product records through plain, forwarded, bound, copied, rebuilt, and same-object build wrappers", async () => {
    async function forwardWithoutAwait(
      target: { appendDecisionChained: Ledger["appendDecisionChained"] },
      profile: SigningProfile,
      entry: DecisionEntry,
      build: DecisionBuild,
    ) {
      await 0;
      return target.appendDecisionChained(profile, entry, build);
    }

    const wrappers: Array<{ name: string; wrap: (l: MemoryLedger) => MemoryLedger; expectKinds: Array<"fixture" | "product"> }> = [
      { name: "plain", wrap: (l) => l, expectKinds: ["product"] },
      {
        name: "helper-return-forward",
        wrap: (l) => {
          const saved = { appendDecisionChained: l.appendDecisionChained.bind(l) };
          l.appendDecisionChained = (p, e, b) => forwardWithoutAwait(saved, p, e, b);
          return l;
        },
        expectKinds: ["product"],
      },
      {
        name: "bound-own-then-product",
        wrap: (l) => {
          const saved = l.appendDecisionChained.bind(l);
          let k = 0;
          l.appendDecisionChained = async (p, e, b) => {
            await appendFakeRecord({ signingProfile: () => l.signingProfile(), appendDecisionChained: saved }, `pre-${++k}`);
            return saved(p, e, b);
          };
          return l;
        },
        expectKinds: ["fixture", "product"],
      },
      {
        name: "entry-spread-copy",
        wrap: (l) => {
          const saved = l.appendDecisionChained.bind(l);
          l.appendDecisionChained = (p, e, b) => saved(p, { ...e }, b);
          return l;
        },
        expectKinds: ["product"],
      },
      {
        name: "entry-rebuilt-member-by-member",
        wrap: (l) => {
          const saved = l.appendDecisionChained.bind(l);
          l.appendDecisionChained = (p, e, b) =>
            saved(p, { ref: e.ref, inputs: e.inputs, inputsHash: e.inputsHash, inputsLog: e.inputsLog }, b);
          return l;
        },
        expectKinds: ["product"],
      },
      {
        name: "build-wrapped-same-object",
        wrap: (l) => {
          const saved = l.appendDecisionChained.bind(l);
          l.appendDecisionChained = (p, e, b) =>
            saved(p, e, (ctx) => {
              const out = b(ctx);
              return out;
            });
          return l;
        },
        expectKinds: ["product"],
      },
    ];

    const policy = loadPolicy({ version: 1, default: "deny", rules: [] });
    for (const item of wrappers) {
      await withLocalDir(async (dir) => {
        const ledger = item.wrap(new MemoryLedger({ recordSigner: RECORD_SIGNER }));
        const proxy = createProxy({
          policy,
          effectSigner: EFFECT_SIGNER,
          ledger,
          now: tickingNow(),
          nonce: queuedNonce(["w1"]),
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
        const signs = sealSigns(readObserveRun(dir).observations);
        assert.deepEqual(
          signs.map((s) => s.decisionWriter?.kind),
          item.expectKinds,
          item.name,
        );
        const prod = signs.at(-1)!;
        assert.equal(prod.product, true, item.name);
        assert.deepEqual(prod.decisionWriter, {
          kind: "product",
          writer: "packages/proxy/src/proxy.ts:440",
          hasResultOf: false,
        });
      });
    }
  });

  it("fails the final check when a product record through a wrapper has claims of no known shape", () => {
    const script = `
      import { MemoryLedger } from "./packages/proxy/src/ledger.ts";
      import { loadPolicy } from "./packages/proxy/src/policy.ts";
      import { createProxy } from "./packages/proxy/src/proxy.ts";
      import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./packages/proxy/tests/helpers.ts";
      const base = loadPolicy({ version: 1, default: "deny", rules: [] });
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const saved = ledger.appendDecisionChained.bind(ledger);
      ledger.appendDecisionChained = (p, e, b) => saved(p, { ...e }, (ctx) => b(ctx));
      const proxy = createProxy({
        policy: { ...base, evaluate: () => ({ decision: "deny", reasonCode: "halt-history-mismatch", rule: null }) },
        effectSigner: EFFECT_SIGNER, ledger, now: tickingNow(), nonce: queuedNonce(["u1"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
    `;
    const res = runIsolatedChild(script);
    assert.equal(res.status, 0, res.stderr);
    const signs = sealSigns(res.run.observations);
    assert.equal(signs.length, 1);
    assert.equal(signs[0]!.product, true);
    assert.equal(signs[0]!.recordType, null);
    const checked = checkObservedCoverage(root, signingCoverageMatrix(), res.run.observations);
    assert.equal(checked.ok, false);
    assert.ok(checked.failures.some((f) => f.reason === "unclassified-signature"), JSON.stringify(checked.failures));
  });

  it("flags changed product claims (new object, in-place change, added member, removed member) as decision-writer-unknown, and as fixture with helper", async () => {
    // Without helper -> isolated child so failures never enter the main run.
    const script = `
      import { MemoryLedger } from "./packages/proxy/src/ledger.ts";
      import { loadPolicy } from "./packages/proxy/src/policy.ts";
      import { createProxy } from "./packages/proxy/src/proxy.ts";
      import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./packages/proxy/tests/helpers.ts";
      import { wrapProductDecisionBuild } from "./tests/signing-observe-decision.mjs";
      const policy = loadPolicy({ version: 1, default: "deny", rules: [] });
      async function runCase(mutate) {
        const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
        const saved = ledger.appendDecisionChained.bind(ledger);
        ledger.appendDecisionChained = (p, e, b) => saved(p, e, (ctx) => mutate(b(ctx)));
        const proxy = createProxy({
          policy, effectSigner: EFFECT_SIGNER, ledger, now: tickingNow(), nonce: queuedNonce(["c1"]),
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
      }
      // 1. new object
      await runCase((c) => ({ ...c, subject: "memory.put", effectClass: "memory.put" }));
      // 2. changed in place (still classifies as tool-decision)
      await runCase((c) => { c.subject = "memory.put"; c.effectClass = "memory.put"; return c; });
      // 3. added member
      await runCase((c) => { c.extraAdded = "x"; return c; });
      // 4. removed member (test-only product build adds extra enumerable member before observer snapshot)
      const ledger4 = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const p4 = ledger4.signingProfile();
      const inputs4 = { principal: { brain: "b1", scopes: [] }, inputs: [] };
      const inputsHash4 = p4.digest(inputs4);
      const h = "0".repeat(64);
      const productBuild = wrapProductDecisionBuild(() => ({
        decider: "verax-proxy", subject: "memory.get", requestHash: h, policyHash: h, inputsHash: inputsHash4,
        decision: "deny", reasonCode: "no-rule", ref: "rem1", effectHash: null, effectClass: "memory.get",
        timestampMs: 1, nonce: "rem1", removableExtra: 42,
      }), "packages/proxy/src/proxy.ts:440");
      await ledger4.appendDecisionChained(p4, { ref: "rem1", inputs: inputs4, inputsHash: inputsHash4 }, (ctx) => {
        const obj = productBuild(ctx);
        delete obj.removableExtra;
        return obj;
      });
    `;
    const withoutHelper = runIsolatedChild(script);
    assert.equal(withoutHelper.status, 0, withoutHelper.stderr);
    const unknownSigns = sealSigns(withoutHelper.run.observations);
    assert.equal(unknownSigns.length, 4, JSON.stringify(unknownSigns));
    for (const sign of unknownSigns) {
      assert.ok(sign.signatureDigest && sign.signatureDigest.length > 0, "signature must be made");
      assert.equal(sign.product, false);
      assert.deepEqual(sign.decisionWriter, { kind: "unknown", reason: "decision-writer-unknown" });
    }
    const checked = checkObservedCoverage(root, signingCoverageMatrix(), withoutHelper.run.observations);
    assert.equal(checked.ok, false);
    const unknownFailures = checked.failures.filter((f) => f.reason === "decision-writer-unknown");
    assert.equal(unknownFailures.length, 4, JSON.stringify(checked.failures));
    assert.equal(checked.counts.product, 0);
    assert.equal(checked.counts.fixture, 0);

    // Same four cases WITH asDecisionFixture -> all fixtures, no decision-writer-unknown!
    await withLocalDir(async (dir) => {
      const policy = loadPolicy({ version: 1, default: "deny", rules: [] });
      async function runWithHelper(mutate: (c: Record<string, unknown>) => DecisionClaims) {
        const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
        const saved = ledger.appendDecisionChained.bind(ledger);
        ledger.appendDecisionChained = (p, e, b) =>
          asDecisionFixture(() => saved(p, e, (ctx) => mutate(b(ctx) as unknown as Record<string, unknown>)));
        const proxy = createProxy({
          policy,
          effectSigner: EFFECT_SIGNER,
          ledger,
          now: tickingNow(),
          nonce: queuedNonce(["h1"]),
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
      }
      await runWithHelper((c) => ({ ...c, subject: "memory.put", effectClass: "memory.put" }) as unknown as DecisionClaims);
      await runWithHelper((c) => {
        c.subject = "memory.put";
        c.effectClass = "memory.put";
        return c as unknown as DecisionClaims;
      });
      await runWithHelper((c) => {
        c.extraAdded = "x";
        return c as unknown as DecisionClaims;
      });
      const ledger4 = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const p4 = ledger4.signingProfile();
      const inputs4: DecisionInputs = { principal: { brain: "b1", scopes: [] }, inputs: [] };
      const inputsHash4 = p4.digest(inputs4);
      const productBuild = wrapProductDecisionBuild(
        (_ctx: unknown) =>
          ({
            decider: "verax-proxy",
            subject: "memory.get",
            requestHash: ZERO_HASH,
            policyHash: ZERO_HASH,
            inputsHash: inputsHash4,
            decision: "deny",
            reasonCode: "no-rule",
            ref: "rem-h",
            effectHash: null,
            effectClass: "memory.get",
            timestampMs: 1,
            nonce: "rem-h",
            removableExtra: 42,
          }) as DecisionClaims & { removableExtra?: number },
        "packages/proxy/src/proxy.ts:440",
      );
      await asDecisionFixture(() =>
        ledger4.appendDecisionChained(p4, { ref: "rem-h", inputs: inputs4, inputsHash: inputsHash4 }, (ctx) => {
          const obj = productBuild(ctx) as DecisionClaims & { removableExtra?: number };
          delete obj.removableExtra;
          return obj;
        }),
      );

      const run = readObserveRun(dir);
      const signs = sealSigns(run.observations);
      assert.equal(signs.length, 4);
      for (const sign of signs) {
        assert.ok(sign.signatureDigest && sign.signatureDigest.length > 0);
        assert.equal(sign.product, false);
        assert.equal(sign.decisionWriter?.kind, "fixture");
      }
      const res = checkObservedCoverage(root, signingCoverageMatrix(), run.observations);
      assert.equal(
        res.failures.some((f) => f.reason === "decision-writer-unknown"),
        false,
        JSON.stringify(res.failures),
      );
      assert.equal(res.counts.fixture, 4);
    });
  });

  it("treats a wrapper that never calls the product build as a fixture and not matrix evidence", async () => {
    await withLocalDir(async (dir) => {
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const saved = ledger.appendDecisionChained.bind(ledger);
      ledger.appendDecisionChained = (p, e, _b) =>
        saved(p, e, () =>
          makeFakeClaims(e.ref, e.inputsHash, {
            nonce: e.ref,
            decision: "deny",
            reasonCode: "no-rule",
            effectHash: null,
          }),
        );
      const proxy = createProxy({
        policy: loadPolicy({ version: 1, default: "deny", rules: [] }),
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["nc1"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
      const run = readObserveRun(dir);
      const signs = sealSigns(run.observations);
      assert.equal(signs.length, 1);
      assert.equal(signs[0]!.product, false);
      assert.deepEqual(signs[0]!.decisionWriter, { kind: "fixture" });
      const matrix = matrixFromObservations(run.observations, findDirectSigningCalls(root), root);
      assert.equal(matrix.some((row) => row.recordType === "tool-decision"), false);
    });
  });

  it("does not count a made-up record in the exact shape of a tool decision as evidence for tool-decision", async () => {
    await withLocalDir(async (dir) => {
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      await appendFakeRecord(ledger, "exact-tool", {
        nonce: "exact-tool",
        decision: "allow",
        reasonCode: "allowed",
      });
      const run = readObserveRun(dir);
      const signs = sealSigns(run.observations);
      assert.equal(signs.length, 1);
      assert.equal(signs[0]!.recordType, "tool-decision");
      assert.equal(signs[0]!.product, false);
      assert.deepEqual(signs[0]!.decisionWriter, { kind: "fixture" });
      const matrix = matrixFromObservations(run.observations, findDirectSigningCalls(root), root);
      assert.equal(matrix.some((row) => row.recordType === "tool-decision"), false);
      const checked = checkObservedCoverage(root, signingCoverageMatrix(), run.observations);
      assert.ok(
        checked.failures.some((f) => f.reason === "matrix-row-not-observed" && f.site === "tool-decision"),
        JSON.stringify(checked.failures),
      );
    });
  });

  it("counts a made-up record as a fixture however sealDecision is called, up to the final matrix check", async () => {
    const seam = await import("../packages/proxy/src/signing-profile.ts");
    const holder = { sealDecision: seam.sealDecision };
    const calls: Array<[string, typeof sealDecision]> = [
      ["direct", (...args) => sealDecision(...args)],
      ["namespace", (...args) => seam.sealDecision(...args)],
      ["object", (...args) => holder.sealDecision(...args)],
    ];
    for (const [label, call] of calls) {
      await withLocalDir(async (dir) => {
        const profile = new MemoryLedger({ recordSigner: RECORD_SIGNER }).signingProfile();
        const inputs: DecisionInputs = { principal: { brain: "test-brain", scopes: [] }, inputs: [] };
        const inputsHash = profile.digest(inputs);
        const ref = `form-${label}`;
        call(profile, RECORD_SIGNER, { ref, inputs, inputsHash }, null, () =>
          makeFakeClaims(ref, inputsHash, { nonce: ref, reasonCode: "allowed" }),
        );
        const run = readObserveRun(dir);
        const signs = run.observations.filter((row) => row.kind === "sign");
        assert.equal(signs.length, 1, label);
        assert.equal(signs[0]!.owner?.path, SEAL_OWNER_PATH, label);
        assert.equal(signs[0]!.recordType, "tool-decision", label);
        assert.equal(signs[0]!.product, false, label);
        assert.equal(signs[0]!.ownerKind, "fixture", label);
        // Every row but tool-decision has its product signature; the made-up record is all there is for that one.
        const others = productSignsForMatrix().filter((row) => row.recordType !== "tool-decision");
        const checked = checkObservedCoverage(root, signingCoverageMatrix(), [...others, ...signs]);
        assert.ok(
          checked.failures.some((f) => f.reason === "matrix-row-not-observed" && f.site === "tool-decision"),
          `${label}: ${JSON.stringify(checked.failures)}`,
        );
        assert.equal(checked.counts.product, others.length, label);
        assert.equal(checked.counts.fixture, 1, label);
      });
    }
  });

  it("follows a writer loaded with require before any import", () => {
    const script = `
      import { generateKeyPairSync } from "node:crypto";
      import { createRequire } from "node:module";
      const require = createRequire(${JSON.stringify(pathToFileURL(join(root, "tests", "x.mjs")).href)});
      const { createProxy } = require("../packages/proxy/dist/proxy.js");
      const m = require("../packages/proxy/dist/index.js");
      const key = () => {
        const k = generateKeyPairSync("ed25519");
        return { publicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }), privateKeyPem: k.privateKey.export({ type: "pkcs8", format: "pem" }) };
      };
      const ledger = new m.MemoryLedger({ recordSigner: key() });
      const proxy = createProxy({
        policy: m.loadPolicy({ version: 1, default: "deny", rules: [] }), effectSigner: key(), ledger,
        now: () => 1000, nonce: () => "r1", inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b", scopes: new Set() });
    `;
    const res = runIsolatedChild(script);
    assert.equal(res.status, 0, res.stderr);
    assert.ok(res.run.moduleLoads.some((load) => load.canonicalRel === "packages/proxy/dist/proxy.js" && load.prepared));
    const signs = sealSigns(res.run.observations);
    assert.equal(signs.length, 1);
    assert.deepEqual(signs[0]!.decisionWriter, {
      kind: "product",
      writer: "packages/proxy/src/proxy.ts:440",
      hasResultOf: false,
    });
  });

  it("gives a directory chosen during the run every module load that came before", () => {
    const at = (path: string) => JSON.stringify(pathToFileURL(join(root, path)).href);
    // One module is loaded before each change of directory, the rest after it.
    // The third directory gets a signature and no load of its own, and the
    // second is used again after that.
    const body = (dirs: string[]) => `
      import { generateKeyPairSync } from "node:crypto";
      const dirs = ${JSON.stringify(dirs)};
      const use = (i) => { process.env.VERAX_SIGNING_OBSERVE_DIR = dirs[i]; };
      await import(${at("packages/proxy/dist/signing-profile.js")});
      use(0);
      const { createProxy } = await import(${at("packages/proxy/dist/proxy.js")});
      const m = await import(${at("packages/proxy/dist/index.js")});
      const key = () => {
        const k = generateKeyPairSync("ed25519");
        return { publicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }), privateKeyPem: k.privateKey.export({ type: "pkcs8", format: "pem" }) };
      };
      let n = 0;
      const ledger = new m.MemoryLedger({ recordSigner: key() });
      const proxy = createProxy({
        policy: m.loadPolicy({ version: 1, default: "deny", rules: [] }), effectSigner: key(), ledger,
        now: () => 1000, nonce: () => "d" + (n += 1), inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      const call = () => proxy.call({ name: "memory.get", arguments: {} }, { brain: "b", scopes: new Set() });
      await call();
      use(1);
      await call();
      use(0);
      await call();
    `;
    const inWorker = (script: string) => `
      import { Worker } from "node:worker_threads";
      const w = new Worker(new URL("data:text/javascript," + encodeURIComponent(${JSON.stringify(script)})));
      await new Promise((done, failed) => { w.on("exit", done); w.on("error", failed); });
    `;
    for (const place of ["main", "worker"]) {
      const dirs = [0, 1].map(() => mkdtempSync(join(tmpdir(), "verax-observe-moved-")));
      try {
        const res = runIsolatedChild(place === "main" ? body(dirs) : inWorker(body(dirs)));
        assert.equal(res.status, 0, res.stderr);
        const loads = (run: ReturnType<typeof readObserveRun>) => run.moduleLoads.map((load) => load.canonicalRel).sort();
        const whole = loads(res.run);
        assert.ok(whole.includes("packages/proxy/dist/signing-profile.js") && whole.includes("packages/proxy/dist/proxy.js"));
        assert.equal(new Set(whole).size, whole.length, `${place}: a load is written once`);
        for (const [i, dir] of dirs.entries()) {
          const run = readObserveRun(dir);
          assert.deepEqual(loads(run), whole, `${place}: directory ${i}`);
          const signs = run.observations.filter((row) => row.kind === "sign");
          assert.deepEqual(
            signs.map((row) => [row.owner?.path, row.product, row.decisionWriter?.kind]),
            Array(i === 0 ? 2 : 1).fill([SEAL_OWNER_PATH, true, "product"]),
            `${place}: directory ${i}`,
          );
          const { failures } = checkObservedCoverage(root, signingCoverageMatrix(), run.observations);
          const wrong = failures.map((f) => f.reason ?? "").filter((reason) => /owner|decision-writer|proxy-module/.test(reason));
          assert.deepEqual(wrong, [], `${place}: directory ${i}`);
        }
      } finally {
        for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("writes an early build where its signature goes, also when the preload is evaluated twice", () => {
    const at = (path: string) => JSON.stringify(pathToFileURL(join(root, path)).href);
    // The run directory variable is not set, so each evaluation of the preload
    // would take its own starting directory.
    const noRunDir = "data:text/javascript,delete process.env.VERAX_SIGNING_OBSERVE_RUN_DIR;";
    const other = mkdtempSync(join(tmpdir(), "verax-observe-twice-"));
    const body = `
      await import(${at("packages/proxy/src/signing-profile.ts")});
      process.env.VERAX_SIGNING_OBSERVE_DIR = ${JSON.stringify(other)};
      await import(${JSON.stringify(`${preloadUrl}?again`)});
      const { MemoryLedger } = await import(${at("packages/proxy/src/ledger.ts")});
      const { loadPolicy } = await import(${at("packages/proxy/src/policy.ts")});
      const { createProxy } = await import(${at("packages/proxy/src/proxy.ts")});
      const { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } = await import(${at("packages/proxy/tests/helpers.ts")});
      for (const nonce of ["moved", "cleared"]) {
        if (nonce === "cleared") delete process.env.VERAX_SIGNING_OBSERVE_DIR;
        const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
        const saved = ledger.appendDecisionChained.bind(ledger);
        ledger.appendDecisionChained = (p, e, b) => {
          const early = b({ prevRecordHash: null, profile: p, notBeforeMs: null });
          return saved(p, e, () => early);
        };
        const proxy = createProxy({
          policy: loadPolicy({ version: 1, default: "deny", rules: [] }), effectSigner: EFFECT_SIGNER, ledger,
          now: tickingNow(), nonce: queuedNonce([nonce]),
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
      }
    `;
    try {
      const res = runIsolatedChild(body, ["--import", noRunDir], { NODE_OPTIONS: "" });
      assert.equal(res.status, 0, res.stderr);
      const seen = (run: ReturnType<typeof readObserveRun>) => [sealSigns(run.observations).length, run.buildOutsideSeal.length];
      assert.deepEqual(seen(res.run), [2, 2], "the directory the process started with");
      assert.deepEqual(seen(readObserveRun(other)), [1, 1], "the directory chosen during the run");
      const reasons = checkObservedCoverage(root, signingCoverageMatrix(), res.run.observations).failures.map((f) => f.reason);
      assert.equal(reasons.filter((reason) => reason === "decision-build-outside-seal").length, 2);
    } finally {
      rmSync(other, { recursive: true, force: true });
    }
  });

  it("stops when Node cannot hook module loads, instead of missing writers", () => {
    const strip = `data:text/javascript,import m from "node:module"; delete m.registerHooks; m.syncBuiltinESMExports();`;
    const res = runIsolatedChild("console.log('ran');", ["--import", strip], { NODE_OPTIONS: "" });
    assert.equal(res.status, 1, res.stdout);
    assert.match(res.stderr, /signing-observe: .*registerHooks/);
    assert.equal(res.stdout.includes("ran"), false);
  });

  it("refuses a decision answer on a signature that another place owns, and load rows of another thread", () => {
    const sealSite = { path: SEAL_OWNER_PATH, line: 128, column: 18, function: "sealDecision" };
    const testSite = { path: "packages/proxy/tests/helpers.ts", line: 10, column: 5, function: "append" };
    const mk = (owner: typeof sealSite, ownerKind: "product" | "fixture"): Observation => ({
      kind: "sign",
      primitive: "crypto.sign",
      algorithm: "Ed25519",
      messageDigest: "m-owner",
      signatureDigest: "s-owner",
      ok: true,
      site: owner,
      owner,
      ownerKind,
      callers: [],
      frames: [owner],
      product: ownerKind === "product",
      recordType: "tool-decision",
      bytesRecordType: "tool-decision",
      classifyHow: "bytes",
      classifyReason: null,
      distUnmapped: null,
      decisionWriter: { kind: "product", writer: "packages/proxy/src/proxy.ts:440", hasResultOf: false },
      pid: 4242,
      threadId: 1,
      node: process.version,
    });
    const load = (threadId: number) => ({
      kind: "module-load" as const,
      pid: 4242,
      threadId,
      file: "/x/packages/proxy/dist/proxy.js",
      canonicalRel: "packages/proxy/dist/proxy.js",
      prepared: true,
      expectedPlaces: 2,
      actualPlaces: 2,
      reason: null,
    });
    const reasons = (item: Observation, threadId: number) =>
      checkObservedCoverage(root, signingCoverageMatrix(), [item], undefined, undefined, "index", process.versions.node, false, {
        moduleLoads: [load(threadId)],
        buildOutsideSeal: [],
      }).failures.map((f) => f.reason);
    assert.ok(reasons(mk(testSite, "fixture"), 1).includes("decision-writer-owner-mismatch"));
    assert.equal(reasons(mk(sealSite, "product"), 1).includes("decision-writer-owner-mismatch"), false);
    assert.equal(reasons(mk(sealSite, "product"), 1).includes("proxy-module-load-missing"), false);
    assert.ok(reasons(mk(sealSite, "product"), 0).includes("proxy-module-load-missing"));
  });

  it("keeps concurrent test appends and proxy calls separate on one ledger and on two ledgers", async () => {
    const policy = loadPolicy({ version: 1, default: "deny", rules: [] });
    // One ledger
    await withLocalDir(async (dir) => {
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["conc-1"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await Promise.all([
        proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() }),
        ledger.exclusive((writer) => appendFakeRecord(writer, "conc-ex")),
      ]);
      const signs = sealSigns(readObserveRun(dir).observations);
      assert.equal(signs.length, 2);
      assert.equal(signs.filter((s) => s.decisionWriter?.kind === "product").length, 1);
      assert.equal(signs.filter((s) => s.decisionWriter?.kind === "fixture").length, 1);
    });
    // Two ledgers
    await withLocalDir(async (dir) => {
      const l1 = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const l2 = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger: l1,
        now: tickingNow(),
        nonce: queuedNonce(["conc-2"]),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await Promise.all([
        proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() }),
        appendFakeRecord(l2, "conc-l2"),
      ]);
      const signs = sealSigns(readObserveRun(dir).observations);
      assert.equal(signs.length, 2);
      assert.equal(signs.filter((s) => s.decisionWriter?.kind === "product").length, 1);
      assert.equal(signs.filter((s) => s.decisionWriter?.kind === "fixture").length, 1);
    });
  });

  it("clears sealDecision state after signing and after throw, and restores nested sealDecision calls", () => {
    const tmpPkg = mkdtempSync(join(root, "tests", ".signing-unprep-seal-"));
    try {
      const distDir = join(tmpPkg, "packages", "proxy", "dist");
      mkdirSync(distDir, { recursive: true });
      cpSync(join(root, "packages", "proxy", "dist"), distDir, { recursive: true });
      const unprepFile = join(distDir, "signing-profile.js");
      writeFileSync(unprepFile, `${readFileSync(unprepFile, "utf8")}\n// unprepared-for-test\n`, "utf8");
      const unprepUrl = pathToFileURL(unprepFile).href;

      const script = `
        import { MemoryLedger } from "./packages/proxy/src/ledger.ts";
        import { loadPolicy } from "./packages/proxy/src/policy.ts";
        import { createProxy } from "./packages/proxy/src/proxy.ts";
        import { sealDecision } from "./packages/proxy/src/signing-profile.ts";
        import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./packages/proxy/tests/helpers.ts";
        const { sealDecision: unprepSeal } = await import(${JSON.stringify(unprepUrl)});
        const policy = loadPolicy({ version: 1, default: "deny", rules: [] });
        const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
        const p = ledger.signingProfile();
        const inputs = { principal: { brain: "b1", scopes: [] }, inputs: [] };
        const inputsHash = p.digest(inputs);
        const h = "0".repeat(64);
        const fake = (ref) => ({
          decider: "verax-proxy", subject: "memory.get", requestHash: h, policyHash: h, inputsHash,
          decision: "deny", reasonCode: "no-rule", ref, effectHash: null, effectClass: "memory.get",
          timestampMs: 1, nonce: ref,
        });
        // 1. Prepared product call
        const proxy = createProxy({
          policy, effectSigner: EFFECT_SIGNER, ledger, now: tickingNow(), nonce: queuedNonce(["ok1", "throw1", "nest1"]),
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
        // 2. Unprepared sealDecision right after signed product call -> decision-writer-unknown
        unprepSeal(p, RECORD_SIGNER, { ref: "u1", inputs, inputsHash }, null, () => fake("u1"));
        // 3. Prepared product call whose build throws
        const saved = ledger.appendDecisionChained.bind(ledger);
        ledger.appendDecisionChained = (pr, en, b) => saved(pr, en, (ctx) => { b(ctx); throw new Error("boom-in-build"); });
        try {
          await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
        } catch {}
        // 4. Unprepared sealDecision right after throw -> decision-writer-unknown
        unprepSeal(p, RECORD_SIGNER, { ref: "u2", inputs, inputsHash }, null, () => fake("u2"));
        // 5. Nested prepared sealDecision inside a product build: inner fixture, outer product
        ledger.appendDecisionChained = (pr, en, b) => saved(pr, en, (ctx) => {
          const claims = b(ctx);
          sealDecision(p, RECORD_SIGNER, { ref: "inner-fix", inputs, inputsHash }, null, () => fake("inner-fix"));
          return claims;
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
      `;
      const res = runIsolatedChild(script);
      assert.equal(res.status, 0, res.stderr);
      const signs = sealSigns(res.run.observations);
      assert.equal(signs.length, 5, JSON.stringify(signs.map((s) => s.decisionWriter)));
      assert.equal(signs[0]!.decisionWriter?.kind, "product");
      assert.deepEqual(signs[1]!.decisionWriter, { kind: "unknown", reason: "decision-writer-unknown" });
      assert.deepEqual(signs[2]!.decisionWriter, { kind: "unknown", reason: "decision-writer-unknown" });
      assert.deepEqual(signs[3]!.decisionWriter, { kind: "fixture" });
      assert.equal(signs[4]!.decisionWriter?.kind, "product");
    } finally {
      rmSync(tmpPkg, { recursive: true, force: true });
    }
  });

  it("marks a second append returning the identical product claims object as a fixture for tool and result decisions", async () => {
    await withLocalDir(async (dir) => {
      const policy = loadPolicy({
        version: 2,
        default: "deny",
        resultClasses: { tckn: "mask" },
        rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "read" }],
      });
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      const saved = ledger.appendDecisionChained.bind(ledger);
      const captured: Array<{ entry: DecisionEntry; claims: DecisionClaims }> = [];
      ledger.appendDecisionChained = (p, e, b) =>
        saved(p, e, (ctx) => {
          const c = b(ctx);
          captured.push({ entry: e, claims: c });
          return c;
        });
      const proxy = createProxy({
        policy,
        effectSigner: EFFECT_SIGNER,
        ledger,
        now: tickingNow(),
        nonce: queuedNonce(["tool-1", "res-1"]),
        inner: async () => ({ content: [{ type: "text", text: "10000000146" }], isError: false }),
      });
      await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set(["verax:read"]) });
      assert.equal(captured.length, 2);

      // Re-append the EXACT same claims objects in new calls (both tool and result).
      const p = ledger.signingProfile();
      await saved(p, captured[0]!.entry, () => captured[0]!.claims);
      await saved(p, captured[1]!.entry, () => captured[1]!.claims);

      const signs = sealSigns(readObserveRun(dir).observations);
      assert.equal(signs.length, 4);
      assert.deepEqual(signs[0]!.decisionWriter, {
        kind: "product",
        writer: "packages/proxy/src/proxy.ts:440",
        hasResultOf: false,
      });
      assert.deepEqual(signs[1]!.decisionWriter, {
        kind: "product",
        writer: "packages/proxy/src/proxy.ts:440",
        hasResultOf: true,
      });
      assert.deepEqual(signs[2]!.decisionWriter, { kind: "fixture" });
      assert.deepEqual(signs[3]!.decisionWriter, { kind: "fixture" });
    });
  });

  it("fails with decision-build-outside-seal when build runs before sealDecision, and passes as fixtures with helper", async () => {
    const script = `
      import { MemoryLedger } from "./packages/proxy/src/ledger.ts";
      import { loadPolicy } from "./packages/proxy/src/policy.ts";
      import { createProxy } from "./packages/proxy/src/proxy.ts";
      import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./packages/proxy/tests/helpers.ts";
      const policy = loadPolicy({ version: 1, default: "deny", rules: [] });
      for (const mode of ["same", "copy", "changed"]) {
        const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
        const saved = ledger.appendDecisionChained.bind(ledger);
        ledger.appendDecisionChained = (p, e, b) => {
          const early = b({ prevRecordHash: null, profile: p, notBeforeMs: null });
          if (mode === "same") return saved(p, e, () => early);
          if (mode === "copy") return saved(p, e, () => ({ ...early }));
          return saved(p, e, () => ({ ...early, subject: "memory.put", effectClass: "memory.put" }));
        };
        const proxy = createProxy({
          policy, effectSigner: EFFECT_SIGNER, ledger, now: tickingNow(), nonce: queuedNonce([mode]),
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
      }
    `;
    const res = runIsolatedChild(script);
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.run.buildOutsideSeal.length, 3, JSON.stringify(res.run.buildOutsideSeal));
    assert.equal(res.run.buildOutsideSeal.every((r) => r.declared === false), true);
    const checked = checkObservedCoverage(root, signingCoverageMatrix(), res.run.observations);
    assert.equal(checked.ok, false);
    const outsideFailures = checked.failures.filter((f) => f.reason === "decision-build-outside-seal");
    assert.equal(outsideFailures.length, 3, JSON.stringify(checked.failures));
    for (const sign of sealSigns(res.run.observations)) {
      assert.equal(sign.product, false);
      assert.deepEqual(sign.decisionWriter, { kind: "fixture" });
    }

    // With helper: no decision-build-outside-seal failure, all fixtures.
    await withLocalDir(async (dir) => {
      const policy = loadPolicy({ version: 1, default: "deny", rules: [] });
      for (const mode of ["same", "copy", "changed"] as const) {
        const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
        const saved = ledger.appendDecisionChained.bind(ledger);
        ledger.appendDecisionChained = (p, e, b) =>
          asDecisionFixture(() => {
            const early = b({ prevRecordHash: null, profile: p, notBeforeMs: null });
            if (mode === "same") return saved(p, e, () => early);
            if (mode === "copy") return saved(p, e, () => ({ ...early }));
            return saved(p, e, () => ({ ...early, subject: "memory.put", effectClass: "memory.put" }));
          });
        const proxy = createProxy({
          policy,
          effectSigner: EFFECT_SIGNER,
          ledger,
          now: tickingNow(),
          nonce: queuedNonce([`h-${mode}`]),
          inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
        });
        await proxy.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set() });
      }
      const run = readObserveRun(dir);
      assert.equal(run.buildOutsideSeal.length, 3);
      assert.equal(run.buildOutsideSeal.every((r) => r.declared === true), true);
      const checkedWithHelper = checkObservedCoverage(root, signingCoverageMatrix(), run.observations);
      assert.equal(
        checkedWithHelper.failures.some((f) => f.reason === "decision-build-outside-seal"),
        false,
        JSON.stringify(checkedWithHelper.failures),
      );
      for (const sign of sealSigns(run.observations)) {
        assert.equal(sign.product, false);
        assert.deepEqual(sign.decisionWriter, { kind: "fixture" });
      }
    });
  });

  it("fails and names the file when proxy alone, signing-profile alone, or node_modules/@verax-ai/proxy/dist is loaded unprepared", () => {
    const cases: Array<{ label: string; subPath: string; tamperFile: string; expectNeedle: string }> = [
      { label: "proxy-alone", subPath: "proxy/dist", tamperFile: "proxy.js", expectNeedle: "proxy/dist/proxy.js" },
      {
        label: "signing-profile-alone",
        subPath: "proxy/dist",
        tamperFile: "signing-profile.js",
        expectNeedle: "proxy/dist/signing-profile.js",
      },
      {
        label: "node_modules-copy",
        subPath: "node_modules/@verax-ai/proxy/dist",
        tamperFile: "proxy.js",
        expectNeedle: "node_modules/@verax-ai/proxy/dist/proxy.js",
      },
    ];
    for (const item of cases) {
      const tmp = mkdtempSync(join(root, "tests", `.signing-unprep-${item.label}-`));
      try {
        const targetDist = join(tmp, item.subPath);
        mkdirSync(targetDist, { recursive: true });
        cpSync(join(root, "packages", "proxy", "dist"), targetDist, { recursive: true });
        const tampered = join(targetDist, item.tamperFile);
        writeFileSync(tampered, `${readFileSync(tampered, "utf8")}\n// tampered\n`, "utf8");
        const entryUrl = pathToFileURL(join(targetDist, "index.js")).href;
        const res = runIsolatedChild(`await import(${JSON.stringify(entryUrl)});`);
        assert.equal(res.status, 0, `${item.label}: ${res.stderr}`);
        const checked = checkObservedCoverage(root, signingCoverageMatrix(), res.run.observations);
        assert.equal(checked.ok, false, item.label);
        const unprep = checked.failures.filter((f) => f.reason === "proxy-module-unprepared");
        assert.ok(
          unprep.some((f) => f.site.includes(item.expectNeedle)),
          `${item.label}: expected ${item.expectNeedle} in ${JSON.stringify(unprep)}`,
        );
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    }

    // Also: a process that has a sealDecision signature with NO module-load row fails.
    const fakeObs: Observation = {
      kind: "sign",
      primitive: "crypto.sign",
      algorithm: "Ed25519",
      messageDigest: "m1",
      signatureDigest: "s1",
      ok: true,
      site: { path: SEAL_OWNER_PATH, line: 128, column: 18, function: "sealDecision" },
      owner: { path: SEAL_OWNER_PATH, line: 128, column: 18, function: "sealDecision" },
      ownerKind: "product",
      callers: [],
      frames: [{ path: SEAL_OWNER_PATH, line: 128, column: 18, function: "sealDecision" }],
      product: true,
      recordType: "tool-decision",
      bytesRecordType: "tool-decision",
      classifyHow: "bytes",
      classifyReason: null,
      distUnmapped: null,
      decisionWriter: { kind: "product", writer: "packages/proxy/src/proxy.ts:440", hasResultOf: false },
      pid: 999999,
      node: process.version,
    };
    const missingLoad = checkObservedCoverage(root, signingCoverageMatrix(), [fakeObs], undefined, undefined, "index", process.versions.node, false, {
      moduleLoads: [],
      buildOutsideSeal: [],
    });
    assert.ok(
      missingLoad.failures.some((f) => f.reason === "proxy-module-load-missing" && f.site.includes("pid:999999")),
      JSON.stringify(missingLoad.failures),
    );
  });

  it("preserves canonical owner, writer, product flag, and matrix evidence from a prepared node_modules/@verax-ai/proxy/dist path", () => {
    const tmp = mkdtempSync(join(root, "tests", ".signing-pkg-prepared-"));
    try {
      const pkgRoot = join(tmp, "node_modules", "@verax-ai", "proxy");
      const distDir = join(pkgRoot, "dist");
      mkdirSync(distDir, { recursive: true });
      cpSync(join(root, "packages", "proxy", "dist"), distDir, { recursive: true });
      cpSync(join(root, "packages", "proxy", "package.json"), join(pkgRoot, "package.json"));
      const entryUrl = pathToFileURL(join(distDir, "index.js")).href;
      const sealUrl = pathToFileURL(join(distDir, "signing-profile.js")).href;

      const script = `
        import { generateKeyPairSync } from "node:crypto";
        const m = await import(${JSON.stringify(entryUrl)});
        const { sealDecision } = await import(${JSON.stringify(sealUrl)});
        const key = () => {
          const k = generateKeyPairSync("ed25519");
          return {
            publicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }),
            privateKeyPem: k.privateKey.export({ type: "pkcs8", format: "pem" }),
          };
        };
        const recordSigner = key();
        const effectSigner = key();
        const policy = m.loadPolicy({
          version: 2, default: "deny",
          resultClasses: { tckn: "mask" },
          rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "read" }],
        });
        // 1. MemoryLedger from prepared package path
        const mem = new m.MemoryLedger({ recordSigner });
        let n = 0;
        const p1 = m.createProxy({
          policy, effectSigner, ledger: mem, now: () => 1_700_000_000_000, nonce: () => "m" + (++n),
          inner: async () => ({ content: [{ type: "text", text: "10000000146" }], isError: false }),
        });
        await p1.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set(["verax:read"]) });
        // 2. Test's own ledger calling sealDecision from prepared package path
        const mem2 = new m.MemoryLedger({ recordSigner });
        const records = [];
        const customLedger = {
          signingProfile: () => mem2.signingProfile(),
          appendDecisionChained: async (profile, entry, build) => {
            const last = records.at(-1);
            const signed = sealDecision(profile, recordSigner, entry, last ? profile.identity(last) : null, build);
            records.push(signed);
            return { ref: entry.ref, recordHash: profile.identity(signed), profile };
          },
          appendEffect: (...a) => mem2.appendEffect(...a),
          decisions: async () => [...records],
          effects: () => mem2.effects(),
          lastDecisionHash: async () => { const last = records.at(-1); return last ? mem2.signingProfile().identity(last) : null; },
          exportExtract: (...a) => mem2.exportExtract(...a),
        };
        const p2 = m.createProxy({
          policy, effectSigner, ledger: customLedger, now: () => 1_700_000_000_000, nonce: () => "c" + (++n),
          inner: async () => ({ content: [{ type: "text", text: "10000000146" }], isError: false }),
        });
        await p2.call({ name: "memory.get", arguments: {} }, { brain: "b1", scopes: new Set(["verax:read"]) });
      `;
      const res = runIsolatedChild(script);
      assert.equal(res.status, 0, res.stderr);
      assert.ok(res.run.moduleLoads.length >= 2);
      assert.equal(res.run.moduleLoads.every((l) => l.prepared === true), true, JSON.stringify(res.run.moduleLoads));
      assert.ok(res.run.moduleLoads.some((l) => l.file.includes("node_modules/@verax-ai/proxy/dist/signing-profile.js")));

      const signs = sealSigns(res.run.observations);
      assert.equal(signs.length, 4, JSON.stringify(signs));
      for (const s of signs) {
        assert.equal(s.owner?.path, SEAL_OWNER_PATH);
        assert.equal(s.owner?.line, 128);
        assert.equal(s.owner?.column, 18);
        assert.equal(s.owner?.function, "sealDecision");
        assert.equal(s.product, true);
        assert.equal(s.decisionWriter?.kind, "product");
        assert.equal(s.decisionWriter.writer, "packages/proxy/src/proxy.ts:440");
      }
      assert.equal(signs.filter((s) => s.recordType === "tool-decision" && s.decisionWriter?.kind === "product" && !s.decisionWriter.hasResultOf).length, 2);
      assert.equal(signs.filter((s) => s.recordType === "result-decision" && s.decisionWriter?.kind === "product" && s.decisionWriter.hasResultOf).length, 2);

      const matrix = matrixFromObservations(res.run.observations, findDirectSigningCalls(root), root);
      for (const rt of ["tool-decision", "result-decision"]) {
        const row = matrix.find((r) => r.recordType === rt);
        assert.ok(row, `missing matrix row for ${rt}`);
        assert.ok(
          row.sites.some((s) => s.path === SEAL_OWNER_PATH && s.line === 128 && s.column === 18 && s.function === "sealDecision"),
          JSON.stringify(row),
        );
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("keeps verification pairing when a product signature and fixture share a digestKey, and skips fixture-only verifications", () => {
    const sealSite = { path: SEAL_OWNER_PATH, line: 128, column: 18, function: "sealDecision" };
    const verifySite = { path: "packages/proxy/src/verify-ledger.ts", line: 2198, column: 10, function: "verifyLedgerUnchecked" };
    const sharedProd: Observation = {
      kind: "sign",
      primitive: "crypto.sign",
      algorithm: "Ed25519",
      messageDigest: "shared-msg",
      signatureDigest: "shared-sig",
      ok: true,
      site: sealSite,
      owner: sealSite,
      ownerKind: "product",
      callers: [],
      frames: [sealSite],
      product: true,
      recordType: "tool-decision",
      bytesRecordType: "tool-decision",
      classifyHow: "bytes",
      classifyReason: null,
      distUnmapped: null,
      decisionWriter: { kind: "product", writer: "packages/proxy/src/proxy.ts:440", hasResultOf: false },
      node: process.version,
    };
    const sharedFixture: Observation = {
      ...sharedProd,
      ownerKind: "fixture",
      product: false,
      recordType: "result-decision",
      bytesRecordType: "result-decision",
      decisionWriter: { kind: "fixture" },
    };
    const sharedVerify: Observation = {
      ...sharedProd,
      kind: "verify",
      primitive: "crypto.verify",
      site: verifySite,
      owner: verifySite,
      frames: [verifySite],
      recordType: "tool-decision",
      bytesRecordType: "tool-decision",
      decisionWriter: null,
    };
    const fixtureOnlySign: Observation = {
      ...sharedFixture,
      messageDigest: "fix-only-msg",
      signatureDigest: "fix-only-sig",
      recordType: null,
      bytesRecordType: null,
      classifyHow: "unclassified",
    };
    const fixtureOnlyVerify: Observation = {
      ...sharedVerify,
      messageDigest: "fix-only-msg",
      signatureDigest: "fix-only-sig",
      recordType: null,
      bytesRecordType: null,
      classifyHow: "unclassified",
    };

    const obs = [sharedProd, sharedFixture, sharedVerify, fixtureOnlySign, fixtureOnlyVerify];
    // Assert both product and fixture carry the shared digestKey.
    assert.equal(
      obs.filter((o) => o.kind === "sign" && o.messageDigest === "shared-msg" && o.signatureDigest === "shared-sig").length,
      2,
    );

    const matrix = matrixFromObservations(obs, findDirectSigningCalls(root), root);
    const toolRow = matrix.find((r) => r.recordType === "tool-decision");
    assert.ok(toolRow, JSON.stringify(matrix));
    assert.deepEqual(toolRow.verifiers, [{ module: verifySite.path, function: verifySite.function }]);
    assert.equal(matrix.some((r) => r.recordType === "result-decision"), false);

    const ambig = countVerifierAmbiguities(obs);
    assert.equal(ambig.total, 0);

    const checked = checkObservedCoverage(root, signingCoverageMatrix(), obs);
    assert.equal(
      checked.failures.some(
        (f) => f.reason === "unclassified-verification" || f.reason === "verifier-record-type-ambiguous",
      ),
      false,
      JSON.stringify(checked.failures),
    );
  });

  it("classifies masked, blocked, and thrown-error result records as result-decision, with and without --no-async-stack-traces", () => {
    const script = `
      import { MemoryLedger } from "./packages/proxy/src/ledger.ts";
      import { loadPolicy } from "./packages/proxy/src/policy.ts";
      import { createProxy } from "./packages/proxy/src/proxy.ts";
      import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./packages/proxy/tests/helpers.ts";
      const principal = { brain: "b1", scopes: new Set(["verax:read"]) };
      const ledger = new MemoryLedger({ recordSigner: RECORD_SIGNER });
      // 1. masked
      const maskPolicy = loadPolicy({ version: 2, default: "deny", resultClasses: { tckn: "mask" }, rules: [{ id: "g", tool: "memory.get", requires: ["verax:read"], text: "r" }] });
      await createProxy({
        policy: maskPolicy, effectSigner: EFFECT_SIGNER, ledger, now: tickingNow(), nonce: queuedNonce(["m-call", "m-res"]),
        inner: async () => ({ content: [{ type: "text", text: "10000000146" }], isError: false }),
      }).call({ name: "memory.get", arguments: {} }, principal);
      // 2. blocked
      const blockPolicy = loadPolicy({ version: 2, default: "deny", resultClasses: { tckn: "block" }, rules: [{ id: "g", tool: "memory.get", requires: ["verax:read"], text: "r" }] });
      await createProxy({
        policy: blockPolicy, effectSigner: EFFECT_SIGNER, ledger, now: tickingNow(), nonce: queuedNonce(["b-call", "b-res"]),
        inner: async () => ({ content: [{ type: "text", text: "10000000146" }], isError: false }),
      }).call({ name: "memory.get", arguments: {} }, principal);
      // 3. thrown error
      try {
        await createProxy({
          policy: maskPolicy, effectSigner: EFFECT_SIGNER, ledger, now: tickingNow(), nonce: queuedNonce(["e-call", "e-res"]),
          inner: async () => { throw new Error("leaked 10000000146"); },
        }).call({ name: "memory.get", arguments: {} }, principal);
      } catch {}
    `;
    for (const extraArgs of [[], ["--no-async-stack-traces"]]) {
      const res = runIsolatedChild(script, extraArgs);
      assert.equal(res.status, 0, `${extraArgs.join(" ")}: ${res.stderr}`);
      const signs = sealSigns(res.run.observations);
      assert.equal(signs.length, 6, JSON.stringify(signs));
      const results = signs.filter((s) => s.recordType === "result-decision");
      assert.equal(results.length, 3, JSON.stringify(signs));
      for (const r of results) {
        assert.equal(r.product, true);
        assert.deepEqual(r.decisionWriter, {
          kind: "product",
          writer: "packages/proxy/src/proxy.ts:440",
          hasResultOf: true,
        });
      }
    }
  });

  it("observes a test append, a proxy call, and an approval refusal from packages/proxy/dist", () => {
    const distUrl = pathToFileURL(join(root, "packages", "proxy", "dist", "index.js")).href;
    const script = `
      import { generateKeyPairSync } from "node:crypto";
      const m = await import(${JSON.stringify(distUrl)});
      const key = () => {
        const k = generateKeyPairSync("ed25519");
        return {
          publicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }),
          privateKeyPem: k.privateKey.export({ type: "pkcs8", format: "pem" }),
        };
      };
      const ledger = new m.MemoryLedger({ recordSigner: key() });
      const policy = m.loadPolicy({
        version: 1, default: "deny", approvalTtlMs: 60_000,
        rules: [{ id: "put", tool: "memory.put", requires: ["verax:memory"], mode: "approve", text: "approve" }],
      });
      // 1. Test append -> fixture
      const p = ledger.signingProfile();
      const inputs = { principal: { brain: "b", scopes: [] }, inputs: [] };
      const inputsHash = p.digest(inputs);
      const h = "0".repeat(64);
      await ledger.appendDecisionChained(p, { ref: "t-dist", inputs, inputsHash }, () => ({
        decider: "verax-proxy", subject: "memory.get", requestHash: h, policyHash: h, inputsHash,
        decision: "allow", reasonCode: "allow", ref: "t-dist", effectHash: h, effectClass: "memory.get",
        timestampMs: 1, nonce: "n-dist",
      }));
      // 2. Proxy call -> tool-decision (defer)
      let seq = 0;
      const proxy = m.createProxy({
        policy, effectSigner: key(), ledger, now: () => 10_000, nonce: () => "d" + (++seq),
        inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
      });
      await proxy.call(
        { name: "memory.put", arguments: { id: "x", body: { a: 1 }, _ref: "dist-hold" } },
        { brain: "b1", scopes: new Set(["verax:memory"]) },
      );
      // 3. Approval refusal (model-unknown) -> approval-model-refusal
      await m.approvePending({
        ledger, now: () => 10_010, nonce: () => "d" + (++seq), ref: "dist-hold",
        approverId: "op1", via: "cli", policyHash: policy.hash, approvals: m.approvalsLogFor(ledger),
        modelIdentity: async () => ({ id: "m1", digest: null, source: "declared", refusal: "model-unknown" }),
      });
    `;
    const res = runIsolatedChild(script);
    assert.equal(res.status, 0, res.stderr);
    assert.ok(res.run.observations.length > 0, "expected observations > 0");
    assert.equal(res.run.moduleLoads.every((l) => l.prepared === true), true, JSON.stringify(res.run.moduleLoads));
    const signs = sealSigns(res.run.observations);
    assert.equal(signs.length, 3, JSON.stringify(signs));
    assert.deepEqual(signs[0]!.decisionWriter, { kind: "fixture" });
    assert.equal(signs[0]!.product, false);
    assert.deepEqual(signs[1]!.decisionWriter, {
      kind: "product",
      writer: "packages/proxy/src/proxy.ts:440",
      hasResultOf: false,
    });
    assert.equal(signs[1]!.recordType, "tool-decision");
    assert.deepEqual(signs[2]!.decisionWriter, {
      kind: "product",
      writer: "packages/proxy/src/approvals.ts:851",
      hasResultOf: false,
    });
    assert.equal(signs[2]!.recordType, "approval-model-refusal");
  });

  it("names no writer when two writers return the same claims object, and reads an undefined resultOf as absent", () => {
    const runtime = installDecisionRuntime();
    const claims = { decision: "allow" };
    const answerFor = (entry: unknown, writers: readonly string[]) => {
      runtime.enter(entry);
      try {
        for (const writer of writers) runtime.wrap(() => claims, writer)();
        runtime.built(claims);
        return runtime.currentAnswer();
      } finally {
        runtime.leave();
      }
    };
    assert.deepEqual(answerFor({ inputs: {} }, ["a.ts:1", "b.ts:2"]), {
      kind: "unknown",
      reason: "decision-writer-unknown",
    });
    assert.deepEqual(answerFor({ inputs: {} }, ["a.ts:1", "a.ts:1"]), {
      kind: "product",
      writer: "a.ts:1",
      hasResultOf: false,
    });
    for (const [inputs, hasResultOf] of [
      [{ resultOf: undefined }, false],
      [{ resultOf: "call-1" }, true],
    ] as const) {
      assert.deepEqual(answerFor({ inputs }, ["a.ts:1"]), { kind: "product", writer: "a.ts:1", hasResultOf });
    }
  });

  it("does not prepare a module whose table names too few, too many or unknown places", () => {
    ensureObserveMaps(root);
    const rel = "packages/proxy/src/proxy.ts";
    const file = join(root, rel);
    const text = readFileSync(file, "utf8");
    const sound = JSON.parse(readFileSync(observePlacesPath(root), "utf8")) as {
      version: number;
      files: Record<string, { places: { kind: string }[] }>;
    };
    const dir = mkdtempSync(join(tmpdir(), "verax-observe-places-"));
    try {
      const apply = (name: string, change: (places: { kind: string }[]) => { kind: string }[]) => {
        const table = structuredClone(sound);
        table.files[rel]!.places = change(table.files[rel]!.places);
        const path = join(dir, `${name}.json`);
        writeFileSync(path, JSON.stringify(table));
        const applied = applyProxyDecisionInsertions(file, text, path);
        assert.ok(applied.matched);
        return applied;
      };
      assert.equal(apply("sound", (places) => places).prepared, true);
      for (const [name, change, reason] of [
        ["few", (places: { kind: string }[]) => places.slice(1), "place-count-mismatch"],
        ["many", (places: { kind: string }[]) => [...places, places[0]!], "place-count-mismatch"],
        ["unknown", (places: { kind: string }[]) => places.map((place) => ({ ...place, kind: "x" })), "unknown-place-kind"],
        ["repeated", (places: { kind: string }[]) => places.map(() => places[0]!), "place-repeated"],
        [
          "one site twice",
          (places: { kind: string }[]) => places.map((place) => ({ ...place, writerSite: "packages/proxy/src/proxy.ts:430" })),
          "place-repeated",
        ],
        [
          "other file",
          (places: { kind: string }[]) => places.map((place, i) => ({ ...place, writerSite: `packages/proxy/src/ledger.ts:${i + 1}` })),
          "invalid-place",
        ],
      ] as const) {
        const applied = apply(name, change);
        assert.equal(applied.prepared, false, name);
        assert.equal(applied.reason, reason, name);
        assert.equal(applied.source, text, name);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses same-file wrong-call and wrong-resultOf decision writers with decision-writer-mismatch", () => {
    const sealSite = { path: SEAL_OWNER_PATH, line: 128, column: 18, function: "sealDecision" };
    const mk = (recordType: string, writer: string, hasResultOf: boolean): Observation => ({
      kind: "sign",
      primitive: "crypto.sign",
      algorithm: "Ed25519",
      messageDigest: `m-${recordType}-${writer}-${hasResultOf}`,
      signatureDigest: `s-${recordType}-${writer}-${hasResultOf}`,
      ok: true,
      site: sealSite,
      owner: sealSite,
      ownerKind: "product",
      callers: [],
      frames: [sealSite],
      product: true,
      recordType,
      bytesRecordType: recordType,
      classifyHow: "bytes",
      classifyReason: null,
      distUnmapped: null,
      decisionWriter: { kind: "product", writer, hasResultOf },
      node: process.version,
    });

    // Same file (approvals.ts), wrong call (:886 instead of :749)
    const wrongCall = checkObservedCoverage(root, signingCoverageMatrix(), [
      mk("approval-expired-deny", "packages/proxy/src/approvals.ts:910", false),
    ]);
    assert.ok(
      wrongCall.failures.some((f) => f.reason === "decision-writer-mismatch"),
      JSON.stringify(wrongCall.failures),
    );

    // Same call (proxy.ts:440), wrong hasResultOf (false for result-decision, true for tool-decision)
    const wrongResultOf1 = checkObservedCoverage(root, signingCoverageMatrix(), [
      mk("result-decision", "packages/proxy/src/proxy.ts:440", false),
    ]);
    assert.ok(
      wrongResultOf1.failures.some((f) => f.reason === "decision-writer-mismatch"),
      JSON.stringify(wrongResultOf1.failures),
    );
    const wrongResultOf2 = checkObservedCoverage(root, signingCoverageMatrix(), [
      mk("tool-decision", "packages/proxy/src/proxy.ts:440", true),
    ]);
    assert.ok(
      wrongResultOf2.failures.some((f) => f.reason === "decision-writer-mismatch"),
      JSON.stringify(wrongResultOf2.failures),
    );
  });
});
