import { strict as assert } from "node:assert";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { audit, DECISION_PROFILE, type Finding } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  signCheckpoint,
  totalsFromDecisionRecords,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { decisionRecordHash, signDecisionRecord, verifyDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import { coseDecodeRefusalHex } from "@cedulon/cose";
import { signEffectExtract, type EffectRow } from "@cedulon/effect-extract";

import * as explainModule from "../src/explain.ts";
import { sha256Canonical } from "../src/hash.ts";
import { FileLedger } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import type { ExplainOpts, Ledger, LedgerEffect, Principal, ToolCall, ToolResult } from "../src/types.ts";
import { verifyLedger } from "../src/verify-ledger.ts";

const { explain } = explainModule;

type FindingReading = {
  by: "ref" | "row" | "nonce";
  ref: string | null;
  records: SignedDecisionRecord[];
};

type AuditFindingLike = {
  code: string;
  id: string;
  detail?: string;
  severity?: "fail" | "warn";
  needs?: Finding["needs"];
};

type ClassifyFn = (
  findings: readonly AuditFindingLike[],
  acceptedRecords: readonly SignedDecisionRecord[],
  allRecords: readonly SignedDecisionRecord[],
  rows: ReadonlyArray<{ ref: string }>,
) => FindingReading[][];

function getClassifier(): ClassifyFn {
  const fn = (explainModule as Record<string, unknown>).classifyAuditFindings;
  assert.equal(typeof fn, "function", "classifyAuditFindings must be exported from explain.ts");
  return fn as ClassifyFn;
}

function getVerificationCount(): number {
  const fn = (explainModule as Record<string, unknown>).classicKeyRoleVerificationCount;
  assert.equal(typeof fn, "function", "classicKeyRoleVerificationCount must be exported from explain.ts");
  return (fn as () => number)();
}

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

type KeyPair = { privateKeyPem: string; publicKeyPem: string };

function seededEd25519(byte: number): KeyPair {
  const priv = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.alloc(32, byte)]),
    format: "der",
    type: "pkcs8",
  });
  const pub = createPublicKey(priv);
  return {
    privateKeyPem: priv.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: pub.export({ type: "spki", format: "pem" }).toString(),
  };
}

const KEY_R = seededEd25519(0x11);
const KEY_W = seededEd25519(0x22);
const KEY_X = seededEd25519(0x33);
const KEY_FOREIGN = seededEd25519(0x44);

const TOOL = "media.read";
const TCKN = "10000000146";
const PRINCIPAL: Principal = { brain: "brain-1", scopes: new Set(["verax:read"]) };
const POLICY = loadPolicy(
  JSON.stringify({
    version: 2,
    default: "deny",
    resultClasses: { tckn: "mask" },
    rules: [{ id: "media-read", tool: TOOL, requires: ["verax:read"], text: "Reading needs the read scope." }],
  }),
);

function withTempDir<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  return fn(dir).finally(() => rmSync(dir, { recursive: true, force: true }));
}

const PINNED_OPTS: ExplainOpts = {
  issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
  checkpointPublicKeyPem: KEY_W.publicKeyPem,
};

type DecisionSpec = {
  ref: string;
  nonce: string;
  decision: "allow" | "deny" | "defer";
  ts?: number;
  signer?: KeyPair;
  carriedKey?: string;
  effectHash?: string | null;
  effectClass?: string | null;
  requestHash?: string;
  subject?: string;
  inputsHash?: string | null;
};

type CustomLedgerOpts = {
  withCheckpoint?: boolean;
  checkpointStartMs?: number;
  checkpointEndMs?: number;
  checkpointRecordsFilter?: (r: SignedDecisionRecord) => boolean;
  uppercaseNonce?: string;
  inputs?: Array<{ ref: string; inputs: Record<string, unknown> }>;
  resultHashByRef?: Record<string, string>;
};

function writeCustomLedger(
  dir: string,
  specs: readonly DecisionSpec[],
  rows: readonly EffectRow[],
  opts?: CustomLedgerOpts,
): { decisions: SignedDecisionRecord[]; effects: LedgerEffect[]; checkpoint: SignedCheckpoint | null } {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const decisions: SignedDecisionRecord[] = [];
  for (let i = 0; i < specs.length; i += 1) {
    const s = specs[i]!;
    const prev = decisions[decisions.length - 1];
    const allow = s.decision === "allow";
    const signer = s.signer ?? KEY_R;
    const claims = {
      decider: "verax-proxy",
      subject: s.subject ?? TOOL,
      requestHash: s.requestHash ?? sha256Canonical({ req: s.nonce, i }),
      policyHash: sha256Canonical({ policy: true }),
      decision: s.decision,
      reasonCode: s.decision,
      effectClass: s.effectClass !== undefined ? s.effectClass : allow ? TOOL : null,
      effectHash: s.effectHash !== undefined ? s.effectHash : allow ? sha256Canonical({ eff: s.ref }) : null,
      inputsHash: s.inputsHash !== undefined ? s.inputsHash : null,
      prevRecordHash: prev === undefined ? null : decisionRecordHash(prev),
      timestampMs: s.ts ?? 1000 + i * 100,
      ref: s.ref,
      nonce: s.nonce,
    };
    const signed = signDecisionRecord(claims as never, signer.privateKeyPem, signer.publicKeyPem);
    decisions.push(s.carriedKey === undefined ? signed : { ...signed, publicKeyPem: s.carriedKey });
  }
  if (opts?.uppercaseNonce !== undefined) {
    for (const d of decisions) {
      if (d.claims.nonce === opts.uppercaseNonce) d.coseHex = d.coseHex.toUpperCase();
    }
  }
  writeFileSync(
    join(dir, "decisions.jsonl"),
    decisions.map((d) => JSON.stringify(d)).join("\n") + (decisions.length > 0 ? "\n" : ""),
    "utf8",
  );
  const effects: LedgerEffect[] = rows.map((row) => ({
    row,
    witnessClass: "self",
    ...(opts?.resultHashByRef?.[row.ref] ? { resultHash: opts.resultHashByRef[row.ref] } : {}),
  }));
  writeFileSync(
    join(dir, "effects.jsonl"),
    effects.map((e) => JSON.stringify(e)).join("\n") + (effects.length > 0 ? "\n" : ""),
    "utf8",
  );
  if (opts?.inputs) {
    writeFileSync(join(dir, "inputs.jsonl"), opts.inputs.map((x) => JSON.stringify(x)).join("\n") + "\n", "utf8");
  }
  let checkpoint: SignedCheckpoint | null = null;
  if (opts?.withCheckpoint !== false) {
    const covered = opts?.checkpointRecordsFilter ? decisions.filter(opts.checkpointRecordsFilter) : decisions;
    const startMs = opts?.checkpointStartMs ?? 0;
    const endMs = opts?.checkpointEndMs ?? 10_000;
    const cpClaims = buildCheckpointClaims(
      0,
      covered,
      startMs,
      endMs,
      null,
      totalsFromDecisionRecords,
      decisionRecordHash,
    );
    checkpoint = signCheckpoint(cpClaims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
    writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(checkpoint)}\n`, "utf8");
  }
  return { decisions, effects, checkpoint };
}

function openLedgerOrMemory(
  dir: string,
  built: { decisions: SignedDecisionRecord[]; effects: LedgerEffect[] },
  useMemoryWrapper: boolean,
): { ledger: Ledger; close: () => void } {
  if (useMemoryWrapper) {
    // FileLedger hashes the last record on load, which refuses uppercase coseHex.
    const ledger = {
      dir,
      decisions: async () => built.decisions,
      effects: async () => built.effects,
    } as unknown as Ledger;
    return { ledger, close: () => {} };
  }
  const fl = new FileLedger(dir);
  return { ledger: fl, close: () => fl.close() };
}

function resignChainAndCheckpoint(dir: string, decisions: SignedDecisionRecord[]): void {
  const rebuilt: SignedDecisionRecord[] = [];
  for (const d of decisions) {
    const prev = rebuilt[rebuilt.length - 1];
    const claims = { ...d.claims, prevRecordHash: prev === undefined ? null : decisionRecordHash(prev) };
    rebuilt.push(signDecisionRecord(claims as never, KEY_R.privateKeyPem, KEY_R.publicKeyPem));
  }
  writeFileSync(join(dir, "decisions.jsonl"), rebuilt.map((d) => JSON.stringify(d)).join("\n") + "\n", "utf8");
  const cp = signCheckpoint(
    buildCheckpointClaims(0, rebuilt, 0, 5000, null, totalsFromDecisionRecords, decisionRecordHash),
    KEY_W.privateKeyPem,
    KEY_W.publicKeyPem,
  );
  writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`, "utf8");
}

function readJsonl<T>(path: string): T[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim() !== "")
    .map((l) => JSON.parse(l) as T);
}

async function writeEx2Ledger(dir: string, fromMs = 0): Promise<void> {
  const fl = new FileLedger(dir);
  try {
    const clock = [1000, 1000, 1010, 1100, 1100, 1110, 1200, 1200, 1210].map((ms) => fromMs + ms);
    const nonces = ["c1", "s1", "c2", "s2", "c3", "s3"];
    const proxy = createProxy({
      policy: POLICY,
      recordSigner: KEY_R,
      effectSigner: KEY_X,
      ledger: fl,
      now: () => {
        const next = clock.shift();
        if (next === undefined) throw new Error("clock-exhausted");
        return next;
      },
      nonce: () => {
        const next = nonces.shift();
        if (next === undefined) throw new Error("nonce-exhausted");
        return next;
      },
      inner: async (call: ToolCall): Promise<ToolResult> => {
        const kind = (call.arguments as { kind: string }).kind;
        if (kind === "throws") throw new Error(`TC ${TCKN}`);
        return { content: [{ type: "text", text: `TC ${TCKN}` }], isError: kind === "isError" };
      },
    });
    await proxy.call({ name: TOOL, arguments: { kind: "ok" } }, PRINCIPAL);
    await proxy.call({ name: TOOL, arguments: { kind: "isError" } }, PRINCIPAL);
    try {
      await proxy.call({ name: TOOL, arguments: { kind: "throws" } }, PRINCIPAL);
    } catch {
      // expected throw from tool
    }
    const decs = await fl.decisions();
    const cp = signCheckpoint(
      buildCheckpointClaims(0, decs, 0, fromMs + 5000, null, totalsFromDecisionRecords, decisionRecordHash),
      KEY_W.privateKeyPem,
      KEY_W.publicKeyPem,
    );
    writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`, "utf8");
  } finally {
    fl.close();
  }
}

function stripStoredExtracts(dir: string): void {
  const rows = readJsonl<LedgerEffect>(join(dir, "effects.jsonl")).map(({ receipt: _r, ...rest }) => rest);
  writeFileSync(join(dir, "effects.jsonl"), rows.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
}

function noncesOf(readings: readonly FindingReading[]): Array<{ by: FindingReading["by"]; ref: string | null; nonces: string[] }> {
  return readings.map((r) => ({ by: r.by, ref: r.ref, nonces: r.records.map((rec) => rec.claims.nonce) }));
}

/**
 * Measured on base commit 3fa2562 by running `explain` on every (deny, k, m)
 * ledger built by `writeCustomLedger` (signed with KEY_R, checkpoint with KEY_W,
 * nonces n0 for deny and n1..nk for allow, ref "r", PINNED_OPTS).
 */
const BASE_GRID_ANSWERS: Record<string, { balanced: boolean; code: string | null }> = {
  "deny=0,k=1,m=0": { balanced: true, code: null },
  "deny=0,k=1,m=1": { balanced: true, code: null },
  "deny=0,k=1,m=2": { balanced: false, code: "duplicate-ref" },
  "deny=0,k=1,m=3": { balanced: false, code: "duplicate-ref" },
  "deny=0,k=2,m=0": { balanced: true, code: null },
  "deny=0,k=2,m=1": { balanced: false, code: "decision-without-effect" },
  "deny=0,k=2,m=2": { balanced: false, code: "duplicate-ref" },
  "deny=0,k=2,m=3": { balanced: false, code: "duplicate-ref" },
  "deny=0,k=3,m=0": { balanced: true, code: null },
  "deny=0,k=3,m=1": { balanced: false, code: "decision-without-effect" },
  "deny=0,k=3,m=2": { balanced: false, code: "duplicate-ref" },
  "deny=0,k=3,m=3": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=0,m=0": { balanced: true, code: null },
  "deny=1,k=0,m=1": { balanced: false, code: "effect-against-refusal" },
  "deny=1,k=0,m=2": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=0,m=3": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=1,m=0": { balanced: true, code: null },
  "deny=1,k=1,m=1": { balanced: true, code: null },
  "deny=1,k=1,m=2": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=1,m=3": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=2,m=0": { balanced: true, code: null },
  "deny=1,k=2,m=1": { balanced: false, code: "decision-without-effect" },
  "deny=1,k=2,m=2": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=2,m=3": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=3,m=0": { balanced: true, code: null },
  "deny=1,k=3,m=1": { balanced: false, code: "decision-without-effect" },
  "deny=1,k=3,m=2": { balanced: false, code: "duplicate-ref" },
  "deny=1,k=3,m=3": { balanced: false, code: "duplicate-ref" },
};

/**
 * Measured on base commit 3fa2562 by running `explain` for each ref on the
 * cross-ref-nonce ledgers built by `writeCustomLedger` with the same keys and
 * options as the test below.
 */
const BASE_CROSS_ANSWERS: Record<string, Record<string, { balanced: boolean; code: string | null }>> = {
  "r-1-1-s-nonce-r-nonresult": {
    r: { balanced: false, code: "decision-without-effect" },
    s: { balanced: true, code: null },
  },
  "r-1-1-s-nonce-r-valid-result": {
    r: { balanced: false, code: "decision-without-effect" },
    s: { balanced: true, code: null },
  },
  "r-3-2-s-nonce-r": {
    r: { balanced: false, code: "duplicate-ref" },
    s: { balanced: true, code: null },
  },
  "r-2-2-s-nonce-r": {
    r: { balanced: false, code: "duplicate-ref" },
    s: { balanced: true, code: null },
  },
  "window-coverage-s-nonce-r": {
    r: { balanced: false, code: "window-coverage" },
    s: { balanced: true, code: null },
  },
  "uppercase-refused-s-nonce-r-unpinned": {
    r: { balanced: false, code: "decision-without-effect" },
    s: { balanced: true, code: null },
  },
  "foreign-refused-s-nonce-r-no-cp": {
    r: { balanced: false, code: "decision-without-effect" },
    s: { balanced: false, code: "issuer-key-mismatch" },
  },
  "carried-key-s-nonce-r-no-cp": {
    r: { balanced: false, code: "decision-without-effect" },
    s: { balanced: true, code: null },
  },
};

/**
 * Measured on base commit 3fa2562 by running `explain` on `s1` after each
 * single fault on the no-extract EX2 ledger.
 */
const BASE_EX2_FAULT_ANSWERS: Record<string, { balanced: boolean; code: string | null; summary: string }> = {
  "requestHash-differs": { balanced: false, code: "result-record-mismatch", summary: "audit: 2 finding(s) → FAIL" },
  "subject-mismatch": { balanced: false, code: "result-record-mismatch", summary: "audit: 2 finding(s) → FAIL" },
  "resultClasses-bad-shape": { balanced: false, code: "result-record-mismatch", summary: "audit: 2 finding(s) → FAIL" },
  "second-result-same-call": { balanced: false, code: "result-record-mismatch", summary: "audit: 2 finding(s) → FAIL" },
  "inputs-missing": { balanced: false, code: "inputs-document-missing", summary: "audit: 2 finding(s) → FAIL" },
  "inputs-hash-mismatch": { balanced: false, code: "inputs-hash-mismatch", summary: "audit: 2 finding(s) → FAIL" },
  "inputsHash-null-with-row": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "shared-nonce-deny": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "second-result-inputs-missing": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "second-result-inputs-altered": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "second-result-deny-inputs-missing": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "no-ref-deny-same-hash": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "no-ref-deny-other-hash": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "no-ref-defer-same-hash": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "no-ref-defer-other-hash": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "later-allow-shown-with-null-hash": { balanced: false, code: "decision-without-effect", summary: "audit: 3 finding(s) → FAIL" },
  "later-allow-shown-with-null-hash-no-checkpoint": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
  "later-deny-shown-without-hash": { balanced: false, code: "decision-without-effect", summary: "audit: 3 finding(s) → FAIL" },
  "later-record-off-the-chain": { balanced: false, code: "decision-without-effect", summary: "audit: 1 finding(s) → FAIL" },
};

/**
 * Faults whose second record signs the hash of `s1`'s own document. Base has
 * no row to read and answers `decision-without-effect`; the hash alone says
 * that both records name one call.
 */
const SAME_HASH_FAULTS = new Set([
  "second-result-inputs-missing",
  "second-result-inputs-altered",
  "second-result-deny-inputs-missing",
  "no-ref-deny-same-hash",
  "no-ref-defer-same-hash",
]);

/** Shows the last record with other claims than the ones it signs. */
function showLastRecordWith(d: string, change: (claims: Record<string, unknown>) => void): void {
  const path = join(d, "decisions.jsonl");
  const decs = readJsonl<SignedDecisionRecord>(path);
  change(decs[decs.length - 1]!.claims as unknown as Record<string, unknown>);
  writeFileSync(path, decs.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
}

/** Adds a signed record without a ref that signs an inputs document no log can name. */
function addRecordWithoutRef(d: string, decision: "deny" | "defer", inputsHash: "same" | "other" | "none"): void {
  const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
  const s1 = decs.find((x) => x.claims.ref === "s1")!;
  const hash = inputsHash === "same" ? s1.claims.inputsHash : inputsHash === "other" ? sha256Canonical({ other: true }) : null;
  decs.push({
    ...s1,
    claims: {
      ...s1.claims,
      decision,
      reasonCode: "no-rule",
      effectClass: null,
      effectHash: null,
      ref: null,
      nonce: "t1",
      inputsHash: hash,
      timestampMs: 1300,
    } as never,
  });
  resignChainAndCheckpoint(d, decs);
}

/** Adds a second signed record over the result document of `s1`, under its own ref and nonce. */
function addSecondResult(d: string, decision: "allow" | "deny", inputs: "missing" | "altered"): void {
  const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
  const s1 = decs.find((x) => x.claims.ref === "s1")!;
  const refused = decision === "deny" ? { reasonCode: "no-rule", effectClass: null, effectHash: null } : {};
  decs.push({ ...s1, claims: { ...s1.claims, ...refused, decision, ref: "t1", nonce: "t1", timestampMs: 1300 } as never });
  resignChainAndCheckpoint(d, decs);
  if (inputs === "missing") return;
  const inps = readJsonl<{ ref: string; inputs: Record<string, unknown> }>(join(d, "inputs.jsonl"));
  const row = inps.find((x) => x.ref === "s1")!;
  inps.push({ ref: "t1", inputs: { ...row.inputs, altered: true } });
  writeFileSync(join(d, "inputs.jsonl"), inps.map((x) => JSON.stringify(x)).join("\n") + "\n", "utf8");
}

describe("EX2: result-of-call exemption in explain", () => {
  it("writer ledger with stored extract: all three result refs balanced and verified; thrown call keeps effect-mismatch (green pin)", async () => {
    await withTempDir("verax-ex2-ext-", async (dir) => {
      await writeEx2Ledger(dir);
      const verified = await verifyLedger(dir, {
        publicKeyPem: KEY_R.publicKeyPem,
        effectPublicKeyPem: KEY_X.publicKeyPem,
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      assert.equal(verified.ok, true, `verifyLedger failed: ${verified.problems.join("; ")}`);

      const fl = new FileLedger(dir);
      try {
        for (const ref of ["c1", "s1", "c2", "s2", "s3"]) {
          const res = await explain(fl, ref, PINNED_OPTS);
          assert.equal(res.balanced, true, `${ref} should be balanced with stored extract`);
          assert.equal(res.finding.code, null, `${ref} should have no finding code`);
        }
        const thrown = await explain(fl, "c3", PINNED_OPTS);
        assert.equal(thrown.balanced, false, "thrown call c3 must stay not balanced");
        assert.equal(thrown.finding.code, "effect-mismatch");
      } finally {
        fl.close();
      }
    });
  });

  it("writer ledger without stored extract: all three result refs balanced; thrown call keeps effect-mismatch (red on base)", async () => {
    await withTempDir("verax-ex2-noext-", async (dir) => {
      await writeEx2Ledger(dir);
      stripStoredExtracts(dir);

      const fl = new FileLedger(dir);
      try {
        for (const ref of ["c1", "s1", "c2", "s2", "s3"]) {
          const res = await explain(fl, ref, PINNED_OPTS);
          assert.equal(res.balanced, true, `${ref} must be balanced without stored extract`);
          assert.equal(res.finding.code, null, `${ref} should have no finding code`);
        }
        const thrown = await explain(fl, "c3", PINNED_OPTS);
        assert.equal(thrown.balanced, false);
        assert.equal(thrown.finding.code, "effect-mismatch");
      } finally {
        fl.close();
      }
    });
  });

  it("without the stored extract verify refuses the call's row and has nothing against the result records", async () => {
    await withTempDir("verax-ex2-noext-verify-", async (dir) => {
      await writeEx2Ledger(dir);
      stripStoredExtracts(dir);
      const verified = await verifyLedger(dir, {
        publicKeyPem: KEY_R.publicKeyPem,
        effectPublicKeyPem: KEY_X.publicKeyPem,
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      assert.equal(verified.ok, false);
      assert.ok(verified.problems.some((p) => p.includes("effect attestation does not cover the row: ref c1")), verified.problems.join("; "));
      assert.deepEqual(verified.problems.filter((p) => /\bs[123]\b/.test(p)), []);
    });
  });

  it("a presented extract wider than the stored one: the result record is balanced when the call's row is on it, not when it is absent", async () => {
    await withTempDir("verax-ex2-wide-", async (dir) => {
      // Far from both edges of the presented window, where Cedulon defers.
      await writeEx2Ledger(dir, 500_000);
      const stored = readJsonl<LedgerEffect>(join(dir, "effects.jsonl")).map((e) => e.row);
      const presented = (effects: EffectRow[]) =>
        signEffectExtract(
          { deciderId: "verax-proxy", channelId: "verax-body", windowStartMs: 0, windowEndMs: 1_000_000, effects },
          KEY_X.privateKeyPem,
          KEY_X.publicKeyPem,
        );
      const fl = new FileLedger(dir);
      try {
        const whole = await explain(fl, "s1", { ...PINNED_OPTS, extract: presented(stored) });
        assert.equal(whole.finding.code, null);
        assert.equal(whole.balanced, true);
        const without = await explain(fl, "s1", { ...PINNED_OPTS, extract: presented(stored.filter((row) => row.ref !== "c1")) });
        assert.equal(without.finding.code, "decision-without-effect");
        assert.equal(without.balanced, false);
      } finally {
        fl.close();
      }
    });
  });

  it("a record without a ref that signs no inputs document leaves the exemption", async () => {
    await withTempDir("verax-ex2-noref-", async (dir) => {
      await writeEx2Ledger(dir);
      stripStoredExtracts(dir);
      addRecordWithoutRef(dir, "deny", "none");
      const fl = new FileLedger(dir);
      try {
        assert.equal((await explain(fl, "s1", PINNED_OPTS)).balanced, true);
      } finally {
        fl.close();
      }
    });
  });

  it("two records that sign the same ref and inputs, with one inputs row: the document is known and the exemption stays", async () => {
    await withTempDir("verax-ex2-onerow-", async (dir) => {
      await writeEx2Ledger(dir);
      stripStoredExtracts(dir);
      const decs = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      const s1 = decs.find((x) => x.claims.ref === "s1")!;
      const inputs = { note: "no result" };
      for (const nonce of ["u", "v"]) {
        decs.push({
          ...s1,
          claims: { ...s1.claims, decision: "deny", reasonCode: "no-rule", effectClass: null, effectHash: null, ref: "t", nonce, inputsHash: sha256Canonical(inputs), timestampMs: 1300 } as never,
        });
      }
      resignChainAndCheckpoint(dir, decs);
      const inps = readJsonl<unknown>(join(dir, "inputs.jsonl"));
      const write = (rows: unknown[]) => writeFileSync(join(dir, "inputs.jsonl"), rows.map((x) => JSON.stringify(x)).join("\n") + "\n", "utf8");
      for (const [rows, balanced] of [[0, false], [1, true], [2, true]] as const) {
        write([...inps, ...Array.from({ length: rows }, () => ({ ref: "t", inputs }))]);
        const fl = new FileLedger(dir);
        try {
          assert.equal((await explain(fl, "s1", PINNED_OPTS)).balanced, balanced, `${rows} row(s)`);
        } finally {
          fl.close();
        }
      }
    });
  });

  it("a second record that signs the same result document counts without a row of its own, stored extract kept (red on base)", async () => {
    await withTempDir("verax-ex2-samehash-", async (work) => {
      const clean = join(work, "clean");
      await writeEx2Ledger(clean);
      for (const [name, change] of [
        ["allow", (d: string) => addSecondResult(d, "allow", "missing")],
        ["deny", (d: string) => addSecondResult(d, "deny", "missing")],
        ["no ref", (d: string) => addRecordWithoutRef(d, "deny", "same")],
      ] as const) {
        const d = join(work, name);
        mkdirSync(d, { recursive: true, mode: 0o700 });
        cpSync(clean, d, { recursive: true });
        change(d);
        const fl = new FileLedger(d);
        try {
          const res = await explain(fl, "s1", PINNED_OPTS);
          assert.equal(res.balanced, false, name);
          assert.equal(res.finding.code, "result-record-mismatch", name);
          assert.equal((await explain(fl, "s2", PINNED_OPTS)).balanced, true, `${name}: another call's result record`);
        } finally {
          fl.close();
        }
      }
    });
  });

  it("refused exemptions: each single fault on the no-extract ledger stays not balanced, with base's answer or the second result named", async () => {
    await withTempDir("verax-ex2-faults-", async (work) => {
      const cleanDir = join(work, "clean");
      await writeEx2Ledger(cleanDir);
      stripStoredExtracts(cleanDir);

      const faults: Array<{ name: string; mutate: (dir: string) => void }> = [
        {
          name: "requestHash-differs",
          mutate: (d) => {
            const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
            const s1 = decs.find((x) => x.claims.ref === "s1")!;
            const bad = sha256Canonical({ wrong: true });
            s1.claims = { ...s1.claims, requestHash: bad, effectHash: bad };
            resignChainAndCheckpoint(d, decs);
          },
        },
        {
          name: "subject-mismatch",
          mutate: (d) => {
            const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
            const s1 = decs.find((x) => x.claims.ref === "s1")!;
            s1.claims = { ...s1.claims, subject: "other.tool" };
            resignChainAndCheckpoint(d, decs);
          },
        },
        {
          name: "resultClasses-bad-shape",
          mutate: (d) => {
            const inps = readJsonl<{ ref: string; inputs: Record<string, unknown> }>(join(d, "inputs.jsonl"));
            const row = inps.find((x) => x.ref === "s1")!;
            row.inputs = {
              ...row.inputs,
              resultClasses: { returnedHash: "not-hex", masked: {}, withheld: {}, transcribed: 0 },
            };
            writeFileSync(join(d, "inputs.jsonl"), inps.map((x) => JSON.stringify(x)).join("\n") + "\n", "utf8");
            const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
            const s1 = decs.find((x) => x.claims.ref === "s1")!;
            s1.claims = { ...s1.claims, inputsHash: sha256Canonical(row.inputs) };
            resignChainAndCheckpoint(d, decs);
          },
        },
        {
          name: "second-result-same-call",
          mutate: (d) => {
            const inps = readJsonl<{ ref: string; inputs: Record<string, unknown> }>(join(d, "inputs.jsonl"));
            const row = inps.find((x) => x.ref === "s1")!;
            inps.push({ ref: "s1-dup", inputs: row.inputs });
            writeFileSync(join(d, "inputs.jsonl"), inps.map((x) => JSON.stringify(x)).join("\n") + "\n", "utf8");
            const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
            const s1 = decs.find((x) => x.claims.ref === "s1")!;
            decs.push({
              ...s1,
              claims: { ...s1.claims, ref: "s1-dup", nonce: "s1-dup", timestampMs: 1300 },
            });
            resignChainAndCheckpoint(d, decs);
          },
        },
        {
          name: "inputs-missing",
          mutate: (d) => {
            const inps = readJsonl<{ ref: string; inputs: Record<string, unknown> }>(join(d, "inputs.jsonl")).filter(
              (x) => x.ref !== "s1",
            );
            writeFileSync(join(d, "inputs.jsonl"), inps.map((x) => JSON.stringify(x)).join("\n") + "\n", "utf8");
          },
        },
        {
          name: "inputs-hash-mismatch",
          mutate: (d) => {
            const inps = readJsonl<{ ref: string; inputs: Record<string, unknown> }>(join(d, "inputs.jsonl"));
            const row = inps.find((x) => x.ref === "s1")!;
            row.inputs = { ...row.inputs, tampered: true };
            writeFileSync(join(d, "inputs.jsonl"), inps.map((x) => JSON.stringify(x)).join("\n") + "\n", "utf8");
          },
        },
        {
          name: "inputsHash-null-with-row",
          mutate: (d) => {
            const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
            const s1 = decs.find((x) => x.claims.ref === "s1")!;
            s1.claims = { ...s1.claims, inputsHash: null };
            resignChainAndCheckpoint(d, decs);
          },
        },
        {
          name: "shared-nonce-deny",
          mutate: (d) => {
            const decs = readJsonl<SignedDecisionRecord>(join(d, "decisions.jsonl"));
            const s1 = decs.find((x) => x.claims.ref === "s1")!;
            decs.push({
              ...s1,
              claims: {
                ...s1.claims,
                ref: "other-deny",
                nonce: s1.claims.nonce,
                decision: "deny",
                reasonCode: "no-rule",
                effectClass: null,
                effectHash: null,
                inputsHash: null,
                timestampMs: 1300,
              },
            });
            resignChainAndCheckpoint(d, decs);
          },
        },
        { name: "second-result-inputs-missing", mutate: (d) => addSecondResult(d, "allow", "missing") },
        { name: "second-result-inputs-altered", mutate: (d) => addSecondResult(d, "allow", "altered") },
        { name: "second-result-deny-inputs-missing", mutate: (d) => addSecondResult(d, "deny", "missing") },
        { name: "no-ref-deny-same-hash", mutate: (d) => addRecordWithoutRef(d, "deny", "same") },
        { name: "no-ref-deny-other-hash", mutate: (d) => addRecordWithoutRef(d, "deny", "other") },
        { name: "no-ref-defer-same-hash", mutate: (d) => addRecordWithoutRef(d, "defer", "same") },
        { name: "no-ref-defer-other-hash", mutate: (d) => addRecordWithoutRef(d, "defer", "other") },
        {
          name: "later-allow-shown-with-null-hash",
          mutate: (d) => {
            addSecondResult(d, "allow", "missing");
            showLastRecordWith(d, (claims) => {
              claims.inputsHash = null;
            });
          },
        },
        {
          name: "later-allow-shown-with-null-hash-no-checkpoint",
          mutate: (d) => {
            addSecondResult(d, "allow", "missing");
            showLastRecordWith(d, (claims) => {
              claims.inputsHash = null;
            });
            rmSync(join(d, "checkpoints.jsonl"));
          },
        },
        {
          name: "later-deny-shown-without-hash",
          mutate: (d) => {
            addSecondResult(d, "deny", "missing");
            showLastRecordWith(d, (claims) => {
              delete claims.inputsHash;
            });
          },
        },
        {
          name: "later-record-off-the-chain",
          mutate: (d) => {
            addRecordWithoutRef(d, "deny", "none");
            const path = join(d, "decisions.jsonl");
            const decs = readJsonl<SignedDecisionRecord>(path);
            const last = decs[decs.length - 1]!;
            const { prevRecordHash: _prev, ...claims } = last.claims;
            decs[decs.length - 1] = signDecisionRecord({ ...claims, prevRecordHash: "0".repeat(64) }, KEY_R.privateKeyPem, KEY_R.publicKeyPem);
            writeFileSync(path, decs.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
          },
        },
      ];

      for (const fault of faults) {
        const d = join(work, fault.name);
        mkdirSync(d, { recursive: true, mode: 0o700 });
        cpSync(cleanDir, d, { recursive: true });
        fault.mutate(d);
        const fl = new FileLedger(d);
        try {
          const res = await explain(fl, "s1", PINNED_OPTS);
          const base = SAME_HASH_FAULTS.has(fault.name)
            ? BASE_EX2_FAULT_ANSWERS["second-result-same-call"]!
            : BASE_EX2_FAULT_ANSWERS[fault.name]!;
          assert.equal(res.balanced, false, `${fault.name}: must stay not balanced`);
          assert.equal(res.finding.code, base.code, `${fault.name}: code should match base`);
          assert.equal(res.finding.summary, base.summary, `${fault.name}: finding count must match base`);
        } finally {
          fl.close();
        }
      }

      // Also verify an allow sharing the result record's nonce blocks exemption.
      const allowDupDir = join(work, "shared-nonce-allow");
      mkdirSync(allowDupDir, { recursive: true, mode: 0o700 });
      cpSync(cleanDir, allowDupDir, { recursive: true });
      {
        const decs = readJsonl<SignedDecisionRecord>(join(allowDupDir, "decisions.jsonl"));
        const s1 = decs.find((x) => x.claims.ref === "s1")!;
        decs.push({
          ...s1,
          claims: {
            ...s1.claims,
            ref: "other-allow",
            nonce: s1.claims.nonce,
            inputsHash: null,
            timestampMs: 1300,
          },
        });
        resignChainAndCheckpoint(allowDupDir, decs);
      }
      const fl = new FileLedger(allowDupDir);
      try {
        const res = await explain(fl, "s1", PINNED_OPTS);
        assert.equal(res.balanced, false, "shared-nonce-allow must stay not balanced");
        assert.equal(res.finding.code, "decision-without-effect");
      } finally {
        fl.close();
      }
    });
  });
});

describe("EX3: end-to-end explain on nonces differing from ref", () => {
  const effR = sha256Canonical({ eff: "r" });
  const rowR = (ts: number): EffectRow => ({ ref: "r", effectHash: effR, effectClass: TOOL, timestampMs: ts });

  it("two allows (n1, n2) of r with one row: aggregate finding, not balanced (green pin)", async () => {
    await withTempDir("verax-ex3-2a1r-", async (dir) => {
      writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "allow" },
          { ref: "r", nonce: "n2", decision: "allow" },
        ],
        [rowR(1050)],
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", PINNED_OPTS);
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "decision-without-effect");
        assert.equal(res.finding.summary, "audit: 1 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });

  it("two allows (n1, n2) of r with no row: two findings, not balanced (red on base)", async () => {
    await withTempDir("verax-ex3-2a0r-", async (dir) => {
      writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "allow" },
          { ref: "r", nonce: "n2", decision: "allow" },
        ],
        [],
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", PINNED_OPTS);
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "decision-without-effect");
        assert.equal(res.finding.summary, "audit: 2 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });

  it("one deny (n1) and one allow (n2) of r with one row: balanced (green pin)", async () => {
    await withTempDir("verax-ex3-da1r-", async (dir) => {
      writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "deny" },
          { ref: "r", nonce: "n2", decision: "allow" },
        ],
        [rowR(1050)],
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.equal(res.finding.code, null);
      } finally {
        fl.close();
      }
    });
  });

  it("one deny (n1) and one allow (n2) of r with no row: not balanced (red on base)", async () => {
    await withTempDir("verax-ex3-da0r-", async (dir) => {
      writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "deny" },
          { ref: "r", nonce: "n2", decision: "allow" },
        ],
        [],
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", PINNED_OPTS);
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "decision-without-effect");
        assert.equal(res.finding.summary, "audit: 1 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });

  it("one deny (n1) of r and two rows: duplicate-ref and effect-against-refusal twice, not balanced (green pin)", async () => {
    await withTempDir("verax-ex3-d2r-", async (dir) => {
      writeCustomLedger(dir, [{ ref: "r", nonce: "n1", decision: "deny" }], [rowR(1050), rowR(1060)]);
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", PINNED_OPTS);
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "duplicate-ref");
        assert.equal(res.finding.summary, "audit: 3 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });
});

describe("EX3: classifier readings against Cedulon audit", () => {
  const effR = sha256Canonical({ eff: "r" });
  const rowR = (ts: number, overrides?: Partial<EffectRow>): EffectRow => ({
    ref: "r",
    effectHash: effR,
    effectClass: TOOL,
    timestampMs: ts,
    ...overrides,
  });

  function runAudit(
    dir: string,
    specs: readonly DecisionSpec[],
    rows: readonly EffectRow[],
    opts?: CustomLedgerOpts & { extract?: ReturnType<typeof signEffectExtract>; trustKey?: string },
  ) {
    const built = writeCustomLedger(dir, specs, rows, opts);
    const rep = audit({
      receipts: built.decisions,
      checkpoints: built.checkpoint ? [built.checkpoint] : [],
      settlements: [...rows],
      profile: DECISION_PROFILE,
      issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
      ...(opts?.extract ? { extract: opts.extract } : {}),
      ...(opts?.trustKey ? { trust: { publicKeyPem: opts.trustKey } } : {}),
    });
    return { ...built, report: rep };
  }

  it("deciding shapes: deny+allow with 2 rows, deny+2 allows with 1 row, refusal-only, mismatch and class-mismatch", async () => {
    const classify = getClassifier();
    await withTempDir("verax-cls-shapes-", async (work) => {
      // 1. deny n1, allow n2, 2 rows -> duplicate-ref r, effect-without-decision r, both by ref with [n2]
      {
        const d = join(work, "da-2r");
        const { decisions, report } = runAudit(
          d,
          [
            { ref: "r", nonce: "n1", decision: "deny" },
            { ref: "r", nonce: "n2", decision: "allow" },
          ],
          [rowR(1050), rowR(1060)],
        );
        assert.deepEqual(
          report.findings.map((f) => `${f.code} ${f.id}`),
          ["duplicate-ref r", "effect-without-decision r"],
        );
        const readings = classify(report.findings, decisions, decisions, [rowR(1050), rowR(1060)]);
        assert.deepEqual(noncesOf(readings[0]!), [{ by: "ref", ref: "r", nonces: ["n2"] }]);
        assert.deepEqual(noncesOf(readings[1]!), [{ by: "ref", ref: "r", nonces: ["n2"] }]);
      }

      // 2. deny n1, allow n2, n3, 1 row -> decision-without-effect r, by ref with [n2, n3]
      {
        const d = join(work, "daa-1r");
        const { decisions, report } = runAudit(
          d,
          [
            { ref: "r", nonce: "n1", decision: "deny" },
            { ref: "r", nonce: "n2", decision: "allow" },
            { ref: "r", nonce: "n3", decision: "allow" },
          ],
          [rowR(1050)],
        );
        assert.deepEqual(
          report.findings.map((f) => `${f.code} ${f.id}`),
          ["decision-without-effect r"],
        );
        const readings = classify(report.findings, decisions, decisions, [rowR(1050)]);
        assert.deepEqual(noncesOf(readings[0]!), [{ by: "ref", ref: "r", nonces: ["n2", "n3"] }]);
      }

      // 3. deny n1, 2 rows -> duplicate-ref r and effect-against-refusal r twice, all by row with []
      {
        const d = join(work, "d-2r");
        const rows = [rowR(1050), rowR(1060)];
        const { decisions, report } = runAudit(d, [{ ref: "r", nonce: "n1", decision: "deny" }], rows);
        assert.deepEqual(
          report.findings.map((f) => `${f.code} ${f.id}`),
          ["duplicate-ref r", "effect-against-refusal r", "effect-against-refusal r"],
        );
        const readings = classify(report.findings, decisions, decisions, rows);
        for (const r of readings) {
          assert.deepEqual(noncesOf(r), [{ by: "row", ref: "r", nonces: [] }]);
        }
      }

      // 4. 2 allows (n1, n2), 0 rows -> decision-without-effect n1 and n2, each by nonce
      {
        const d = join(work, "2a-0r");
        const { decisions, report } = runAudit(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow" },
          ],
          [],
        );
        assert.deepEqual(
          report.findings.map((f) => `${f.code} ${f.id}`),
          ["decision-without-effect n1", "decision-without-effect n2"],
        );
        const readings = classify(report.findings, decisions, decisions, []);
        assert.deepEqual(noncesOf(readings[0]!), [{ by: "nonce", ref: "r", nonces: ["n1"] }]);
        assert.deepEqual(noncesOf(readings[1]!), [{ by: "nonce", ref: "r", nonces: ["n2"] }]);
      }

      // 5. deny n1, allow n2, 0 rows -> decision-without-effect n2, by nonce with [n2]
      {
        const d = join(work, "da-0r");
        const { decisions, report } = runAudit(
          d,
          [
            { ref: "r", nonce: "n1", decision: "deny" },
            { ref: "r", nonce: "n2", decision: "allow" },
          ],
          [],
        );
        assert.deepEqual(
          report.findings.map((f) => `${f.code} ${f.id}`),
          ["decision-without-effect n2"],
        );
        const readings = classify(report.findings, decisions, decisions, []);
        assert.deepEqual(noncesOf(readings[0]!), [{ by: "nonce", ref: "r", nonces: ["n2"] }]);
      }

      // 6. effect-mismatch and effect-class-mismatch with nonce n1 and ref r
      {
        const d = join(work, "mismatch");
        const badRow = rowR(1050, { effectHash: sha256Canonical({ other: 1 }) });
        const { decisions, report } = runAudit(d, [{ ref: "r", nonce: "n1", decision: "allow" }], [badRow]);
        assert.deepEqual(
          report.findings.map((f) => `${f.code} ${f.id}`),
          ["effect-mismatch r"],
        );
        const readings = classify(report.findings, decisions, decisions, [badRow]);
        assert.deepEqual(noncesOf(readings[0]!), [{ by: "ref", ref: "r", nonces: ["n1"] }]);
      }
      {
        const d = join(work, "class-mismatch");
        const badRow = rowR(1050, { effectClass: "other.class" });
        const { decisions, report } = runAudit(d, [{ ref: "r", nonce: "n1", decision: "allow" }], [badRow]);
        assert.deepEqual(
          report.findings.map((f) => `${f.code} ${f.id}`),
          ["effect-class-mismatch r"],
        );
        const readings = classify(report.findings, decisions, decisions, [badRow]);
        assert.deepEqual(noncesOf(readings[0]!), [{ by: "ref", ref: "r", nonces: ["n1"] }]);
      }
    });
  });

  it("both forms of boundary-deferred (row and record) and extract-scope-mismatch (including refused extract)", async () => {
    const classify = getClassifier();
    await withTempDir("verax-cls-bd-", async (work) => {
      // Form 1: boundary-deferred on a row (needs.evidence === "receipts"): deny n1, row at window start
      {
        const d = join(work, "bd-row");
        const rRow = rowR(1000);
        const ext = signEffectExtract(
          {
            deciderId: "verax-proxy",
            channelId: "verax-body",
            windowStartMs: 1000,
            windowEndMs: 100_000,
            effects: [rRow],
          },
          KEY_X.privateKeyPem,
          KEY_X.publicKeyPem,
        );
        const { decisions, report } = runAudit(d, [{ ref: "r", nonce: "n1", decision: "deny", ts: 50_000 }], [rRow], {
          checkpointStartMs: 0,
          checkpointEndMs: 100_000,
          extract: ext,
        });
        const bd = report.warnings.find((w) => w.code === "boundary-deferred");
        assert.ok(bd, "expected row boundary-deferred warning");
        assert.equal(bd.needs?.evidence, "receipts");
        assert.equal(bd.id, "r");
        const readings = classify(report.warnings, decisions, decisions, [rRow]);
        const idx = report.warnings.indexOf(bd);
        assert.deepEqual(noncesOf(readings[idx]!), [{ by: "row", ref: "r", nonces: [] }]);
      }

      // Form 2: boundary-deferred on a record (needs.evidence === "nextExtract"): allow n1 of r near closing edge
      {
        const d = join(work, "bd-rec");
        const otherRow: EffectRow = {
          ref: "other",
          effectHash: sha256Canonical({ eff: "other" }),
          effectClass: TOOL,
          timestampMs: 50_000,
        };
        const ext = signEffectExtract(
          {
            deciderId: "verax-proxy",
            channelId: "verax-body",
            windowStartMs: 0,
            windowEndMs: 100_000,
            effects: [otherRow],
          },
          KEY_X.privateKeyPem,
          KEY_X.publicKeyPem,
        );
        const { decisions, report } = runAudit(
          d,
          [
            { ref: "other", nonce: "o1", decision: "allow", ts: 50_000 },
            { ref: "r", nonce: "n1", decision: "allow", ts: 99_500 },
          ],
          [otherRow],
          {
            checkpointStartMs: 0,
            checkpointEndMs: 100_000,
            extract: ext,
          },
        );
        const bd = report.warnings.find((w) => w.code === "boundary-deferred");
        assert.ok(bd, "expected record boundary-deferred warning");
        assert.equal(bd.needs?.evidence, "nextExtract");
        assert.equal(bd.id, "n1");
        assert.equal(bd.needs?.ref, "r");
        const readings = classify(report.warnings, decisions, decisions, [otherRow]);
        const idx = report.warnings.indexOf(bd);
        assert.deepEqual(noncesOf(readings[idx]!), [{ by: "nonce", ref: "r", nonces: ["n1"] }]);

        // End-to-end: explain picks up boundary-deferred warning on r even though id is n1 !== r
        const fl = new FileLedger(d);
        try {
          const res = await explain(fl, "r", { ...PINNED_OPTS, extract: ext });
          assert.equal(res.balanced, true);
          assert.equal(res.finding.code, "boundary-deferred");
        } finally {
          fl.close();
        }
      }

      // extract-scope-mismatch: row outside window, ALSO when the extract is refused afterwards by trust key
      {
        const d = join(work, "esm");
        const inRow = rowR(2000);
        const signedExt = signEffectExtract(
          {
            deciderId: "verax-proxy",
            channelId: "verax-body",
            windowStartMs: 1000,
            windowEndMs: 5000,
            effects: [inRow],
          },
          KEY_X.privateKeyPem,
          KEY_X.publicKeyPem,
        );
        const outRow = rowR(200_000);
        const ext = {
          ...signedExt,
          body: { ...signedExt.body, effects: [outRow] },
        };
        const { decisions, report } = runAudit(d, [{ ref: "r", nonce: "n1", decision: "allow", ts: 2000 }], [outRow], {
          checkpointStartMs: 0,
          checkpointEndMs: 10_000,
          extract: ext,
          trustKey: KEY_FOREIGN.publicKeyPem,
        });
        assert.ok(
          report.findings.some((f) => f.code === "extract-key-mismatch"),
          "extract should be refused by mismatched trust key",
        );
        const esm = report.findings.find((f) => f.code === "extract-scope-mismatch" && f.id === "r");
        assert.ok(esm, "expected extract-scope-mismatch for row ref r even when refused afterwards");
        const readings = classify(report.findings, decisions, decisions, [outRow]);
        assert.deepEqual(noncesOf(readings[report.findings.indexOf(esm)]!), [{ by: "row", ref: "r", nonces: [] }]);

        // extract-scope-mismatch for id "extract" (no row with ref "extract") -> ref: null
        const synthetic: AuditFindingLike[] = [
          { code: "extract-scope-mismatch", id: "extract", detail: "window mismatch" },
        ];
        assert.deepEqual(noncesOf(classify(synthetic, decisions, decisions, [outRow])[0]!), [
          { by: "row", ref: null, nonces: [] },
        ]);
      }
    });
  });

  it("Cedulon's boundary-deferred warnings of one nonce and one ref share one reading", async () => {
    const classify = getClassifier();
    await withTempDir("verax-bd-growth-", async (work) => {
      for (const n of [8, 32]) {
        const ext = signEffectExtract(
          { deciderId: "verax-proxy", channelId: "verax-body", windowStartMs: 0, windowEndMs: 1_000_000, effects: [] },
          KEY_X.privateKeyPem,
          KEY_X.publicKeyPem,
        );
        const specs = Array.from({ length: n }, (_, i): DecisionSpec => ({ ref: i % 2 ? "r" : "s", nonce: "z", decision: "allow", ts: 1000 + i }));
        const { decisions, report } = runAudit(join(work, `n${n}`), specs, [], {
          checkpointStartMs: 0,
          checkpointEndMs: 1_000_000,
          extract: ext,
        });
        const deferred = report.warnings.filter((w) => w.code === "boundary-deferred");
        assert.equal(deferred.length, n);
        assert.deepEqual([...new Set(deferred.map((w) => w.needs?.ref))].sort(), ["r", "s"]);
        const readings = classify(deferred, decisions, decisions, []);
        assert.equal(new Set(readings).size, 2, `${n} records`);
        deferred.forEach((w, i) => {
          assert.deepEqual(noncesOf(readings[i]!), [{ by: "nonce", ref: w.needs!.ref!, nonces: Array.from({ length: n / 2 }, () => "z") }]);
          assert.equal(readings[i]![0]!.records.every((rec) => rec.claims.ref === w.needs!.ref), true);
        });
      }
    });
  });

  it("grid of k allows (0..3) and m rows (0..3), with and without a deny first: Cedulon matches table on every cell", async () => {
    const classify = getClassifier();
    await withTempDir("verax-cls-grid-", async (work) => {
      let cells = 0;
      for (const refusals of [0, 1]) {
        for (let k = 0; k <= 3; k++) {
          for (let m = 0; m <= 3; m++) {
            if (k === 0 && refusals === 0 && m === 0) continue;
            cells += 1;
            const d = join(work, `g-${refusals}-${k}-${m}`);
            const allowNonces = Array.from({ length: k }, (_, i) => `n${i + 1}`);
            const specs: DecisionSpec[] = [
              ...(refusals ? [{ ref: "r", nonce: "n0", decision: "deny" as const }] : []),
              ...allowNonces.map((nonce) => ({ ref: "r", nonce, decision: "allow" as const })),
            ];
            const rows: EffectRow[] = Array.from({ length: m }, (_, i) => rowR(2000 + i * 10));
            const { decisions, report } = runAudit(d, specs, rows);

            // Expected Cedulon findings from the table
            const expectedRaw: string[] = [];
            if (m >= 2) expectedRaw.push("duplicate-ref r");
            if (k === 0) {
              const code = refusals > 0 ? "effect-against-refusal" : "effect-without-decision";
              for (let i = 0; i < m; i++) expectedRaw.push(`${code} r`);
            } else if (m === 0) {
              for (const n of allowNonces) expectedRaw.push(`decision-without-effect ${n}`);
            } else if (k > m) {
              expectedRaw.push("decision-without-effect r");
            } else if (k < m) {
              expectedRaw.push("effect-without-decision r");
            }
            assert.deepEqual(
              report.findings.map((f) => `${f.code} ${f.id}`),
              expectedRaw,
              `Cedulon findings mismatch at deny=${refusals} k=${k} m=${m}`,
            );

            // Check classifier readings against the table
            const allReadings = classify(report.findings, decisions, decisions, rows);
            assert.equal(allReadings.length, report.findings.length);
            for (let i = 0; i < report.findings.length; i += 1) {
              const f = report.findings[i]!;
              const got = noncesOf(allReadings[i]!);
              if (f.code === "decision-without-effect") {
                if (m === 0) {
                  assert.deepEqual(
                    got,
                    [{ by: "nonce", ref: "r", nonces: [f.id] }],
                    `deny=${refusals} k=${k} m=${m} ${f.code} ${f.id}`,
                  );
                } else {
                  assert.deepEqual(
                    got,
                    [{ by: "ref", ref: "r", nonces: allowNonces }],
                    `deny=${refusals} k=${k} m=${m} ${f.code} ${f.id}`,
                  );
                }
              } else {
                if (k > 0) {
                  assert.deepEqual(
                    got,
                    [{ by: "ref", ref: "r", nonces: allowNonces }],
                    `deny=${refusals} k=${k} m=${m} ${f.code} ${f.id}`,
                  );
                } else {
                  assert.deepEqual(
                    got,
                    [{ by: "row", ref: "r", nonces: [] }],
                    `deny=${refusals} k=${k} m=${m} ${f.code} ${f.id}`,
                  );
                }
              }
            }
          }
        }
      }
      assert.equal(cells, 31);
    });
  });

  it("classifier edge cases: more zero-row allows than N - A, and N - A > 0 with zero matching allows", () => {
    const classify = getClassifier();
    const mkAllow = (ref: string, nonce: string): SignedDecisionRecord =>
      signDecisionRecord(
        {
          decider: "verax-proxy",
          subject: TOOL,
          requestHash: sha256Canonical({ ref, nonce }),
          policyHash: sha256Canonical({ p: 1 }),
          decision: "allow",
          reasonCode: "allow",
          effectClass: TOOL,
          effectHash: sha256Canonical({ eff: ref }),
          inputsHash: null,
          prevRecordHash: null,
          timestampMs: 1000,
          ref,
          nonce,
        } as never,
        KEY_R.privateKeyPem,
        KEY_R.publicKeyPem,
      );
    const s1 = mkAllow("s1", "shared");
    const s2 = mkAllow("s2", "shared");

    // Two records with nonce "shared" and m=0, but only N=1 finding (N - A = 1 < 2): both get the reading
    const moreRecords = classify(
      [{ code: "decision-without-effect", id: "shared", detail: "synthetic" }],
      [s1, s2],
      [s1, s2],
      [],
    );
    assert.deepEqual(noncesOf(moreRecords[0]!), [
      { by: "nonce", ref: "s1", nonces: ["shared"] },
      { by: "nonce", ref: "s2", nonces: ["shared"] },
    ]);

    // N - A > 0 and no zero-row accepted allow with that nonce: read as ref id and every record with that nonce
    const denyShared = signDecisionRecord(
      {
        decider: "verax-proxy",
        subject: TOOL,
        requestHash: sha256Canonical({ d: 1 }),
        policyHash: sha256Canonical({ p: 1 }),
        decision: "deny",
        reasonCode: "no-rule",
        effectClass: null,
        effectHash: null,
        inputsHash: null,
        prevRecordHash: null,
        timestampMs: 1000,
        ref: "d1",
        nonce: "ghost",
      } as never,
      KEY_R.privateKeyPem,
      KEY_R.publicKeyPem,
    );
    const fallback = classify(
      [{ code: "decision-without-effect", id: "ghost", detail: "synthetic" }],
      [denyShared],
      [denyShared],
      [],
    );
    assert.deepEqual(noncesOf(fallback[0]!), [
      { by: "ref", ref: "ghost", nonces: [] },
      { by: "nonce", ref: "d1", nonces: ["ghost"] },
    ]);
  });
});

describe("One id, two things; refused records; no double count; deny findings; cross-ref nonces", () => {
  const effR = sha256Canonical({ eff: "r" });
  const rowR = (ts: number, overrides?: Partial<EffectRow>): EffectRow => ({
    ref: "r",
    effectHash: effR,
    effectClass: TOOL,
    timestampMs: ts,
    ...overrides,
  });

  it("r (3 allows, 2 rows) + s (allow nonce r, 0 rows): two findings, neither r nor s balanced (red on base for s)", async () => {
    const classify = getClassifier();
    await withTempDir("verax-1id-32-", async (dir) => {
      const rows = [rowR(1050), rowR(1060)];
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "allow" },
          { ref: "r", nonce: "n2", decision: "allow" },
          { ref: "r", nonce: "n3", decision: "allow" },
          { ref: "s", nonce: "r", decision: "allow" },
        ],
        rows,
      );
      const raw = audit({
        receipts: built.decisions,
        checkpoints: [built.checkpoint!],
        settlements: [...rows],
        profile: DECISION_PROFILE,
        issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
      });
      const dwes = raw.findings.filter((f) => f.code === "decision-without-effect" && f.id === "r");
      assert.equal(dwes.length, 2, "Cedulon must emit decision-without-effect r twice");
      const readings = classify(raw.findings, built.decisions, built.decisions, rows);
      const dweReadings = raw.findings
        .map((f, i) => ({ f, r: readings[i]! }))
        .filter((x) => x.f.code === "decision-without-effect");
      assert.deepEqual(noncesOf(dweReadings[0]!.r), [{ by: "ref", ref: "r", nonces: ["n1", "n2", "n3"] }]);
      assert.deepEqual(noncesOf(dweReadings[1]!.r), [{ by: "nonce", ref: "s", nonces: ["r"] }]);

      const fl = new FileLedger(dir);
      try {
        const resR = await explain(fl, "r", PINNED_OPTS);
        const resS = await explain(fl, "s", PINNED_OPTS);
        assert.equal(resR.balanced, false);
        assert.equal(resR.finding.code, "duplicate-ref");
        assert.equal(resR.finding.summary, "audit: 2 finding(s) → FAIL");
        assert.equal(resS.balanced, false);
        assert.equal(resS.finding.code, "decision-without-effect");
        assert.equal(resS.finding.summary, "audit: 1 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });

  it("r (2 allows, 2 rows) + s (allow nonce r, 0 rows): one decision-without-effect r is about s alone; r has only duplicate-ref", async () => {
    const classify = getClassifier();
    await withTempDir("verax-1id-22-", async (dir) => {
      const rows = [rowR(1050), rowR(1060)];
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "allow" },
          { ref: "r", nonce: "n2", decision: "allow" },
          { ref: "s", nonce: "r", decision: "allow" },
        ],
        rows,
      );
      const raw = audit({
        receipts: built.decisions,
        checkpoints: [built.checkpoint!],
        settlements: [...rows],
        profile: DECISION_PROFILE,
        issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
      });
      assert.deepEqual(
        raw.findings.map((f) => `${f.code} ${f.id}`),
        ["duplicate-ref r", "decision-without-effect r"],
      );
      const readings = classify(raw.findings, built.decisions, built.decisions, rows);
      assert.deepEqual(noncesOf(readings[0]!), [{ by: "ref", ref: "r", nonces: ["n1", "n2"] }]);
      assert.deepEqual(noncesOf(readings[1]!), [{ by: "nonce", ref: "s", nonces: ["r"] }]);

      const fl = new FileLedger(dir);
      try {
        const resR = await explain(fl, "r", PINNED_OPTS);
        const resS = await explain(fl, "s", PINNED_OPTS);
        assert.equal(resR.balanced, false);
        assert.equal(resR.finding.code, "duplicate-ref");
        assert.equal(resR.finding.summary, "audit: 1 finding(s) → FAIL");
        assert.equal(resS.balanced, false);
        assert.equal(resS.finding.code, "decision-without-effect");
        assert.equal(resS.finding.summary, "audit: 1 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });

  it("r (3 allows, 2 rows) + s (nonce r, 0 rows) with extract: s outside window and s at window edge are not charged with r's aggregate", async () => {
    const classify = getClassifier();
    await withTempDir("verax-1id-ext-", async (work) => {
      // (a) s outside presented extract window
      {
        const d = join(work, "outside");
        const rows = [rowR(10_000), rowR(10_100)];
        const built = writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow", ts: 10_000 },
            { ref: "r", nonce: "n2", decision: "allow", ts: 10_050 },
            { ref: "r", nonce: "n3", decision: "allow", ts: 10_100 },
            { ref: "s", nonce: "r", decision: "allow", ts: 500_000 },
          ],
          rows,
          { checkpointStartMs: 0, checkpointEndMs: 600_000 },
        );
        const ext = signEffectExtract(
          {
            deciderId: "verax-proxy",
            channelId: "verax-body",
            windowStartMs: 0,
            windowEndMs: 100_000,
            effects: rows,
          },
          KEY_X.privateKeyPem,
          KEY_X.publicKeyPem,
        );
        const raw = audit({
          receipts: built.decisions,
          checkpoints: [built.checkpoint!],
          settlements: [...rows],
          extract: ext,
          profile: DECISION_PROFILE,
          issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
        });
        assert.deepEqual(
          raw.findings.map((f) => `${f.code} ${f.id}`),
          ["duplicate-ref r", "decision-without-effect r"],
        );
        const readings = classify(raw.findings, built.decisions, built.decisions, rows);
        assert.deepEqual(noncesOf(readings[1]!), [{ by: "ref", ref: "r", nonces: ["n1", "n2", "n3"] }]);

        const fl = new FileLedger(d);
        try {
          const resR = await explain(fl, "r", { ...PINNED_OPTS, extract: ext });
          const resS = await explain(fl, "s", { ...PINNED_OPTS, extract: ext });
          assert.equal(resR.balanced, false);
          assert.equal(resR.finding.code, "duplicate-ref");
          assert.equal(resS.balanced, true, "s outside extract window must not be charged with r's aggregate");
          assert.equal(resS.finding.code, null);
        } finally {
          fl.close();
        }
      }

      // (b) s at edge of presented extract window (boundary-deferred)
      {
        const d = join(work, "edge");
        const rows = [rowR(10_000), rowR(10_100)];
        const built = writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow", ts: 10_000 },
            { ref: "r", nonce: "n2", decision: "allow", ts: 10_050 },
            { ref: "r", nonce: "n3", decision: "allow", ts: 10_100 },
            { ref: "s", nonce: "r", decision: "allow", ts: 99_500 },
          ],
          rows,
          { checkpointStartMs: 0, checkpointEndMs: 200_000 },
        );
        const ext = signEffectExtract(
          {
            deciderId: "verax-proxy",
            channelId: "verax-body",
            windowStartMs: 0,
            windowEndMs: 100_000,
            effects: rows,
          },
          KEY_X.privateKeyPem,
          KEY_X.publicKeyPem,
        );
        const raw = audit({
          receipts: built.decisions,
          checkpoints: [built.checkpoint!],
          settlements: [...rows],
          extract: ext,
          profile: DECISION_PROFILE,
          issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
        });
        assert.deepEqual(
          raw.findings.map((f) => `${f.code} ${f.id}`),
          ["duplicate-ref r", "decision-without-effect r"],
        );
        assert.ok(
          raw.warnings.some((w) => w.code === "boundary-deferred" && w.id === "r" && w.needs?.ref === "s"),
          "expected boundary-deferred warning for s",
        );

        const fl = new FileLedger(d);
        try {
          const resR = await explain(fl, "r", { ...PINNED_OPTS, extract: ext });
          const resS = await explain(fl, "s", { ...PINNED_OPTS, extract: ext });
          assert.equal(resR.balanced, false);
          assert.equal(resR.finding.code, "duplicate-ref");
          assert.equal(resS.balanced, true, "s deferred at edge must not be charged with r's aggregate");
          assert.equal(resS.finding.code, "boundary-deferred");
        } finally {
          fl.close();
        }
      }
    });
  });

  it("refused allow of r is not in k: foreign key (with and without checkpoint) and unpinned uppercase coseHex", async () => {
    const classify = getClassifier();
    await withTempDir("verax-refused-k-", async (work) => {
      // (a) Foreign allow of r, WITH checkpoint and WITHOUT checkpoint
      for (const withCheckpoint of [true, false]) {
        const d = join(work, `foreign-${withCheckpoint ? "cp" : "nocp"}`);
        const rows = [rowR(1050)];
        const built = writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow", signer: KEY_FOREIGN },
          ],
          rows,
          {
            withCheckpoint,
            checkpointRecordsFilter: (rec) => rec.claims.nonce !== "n2",
          },
        );
        const accepted = built.decisions.filter((rec) => rec.claims.nonce !== "n2");
        const raw = audit({
          receipts: built.decisions,
          checkpoints: built.checkpoint ? [built.checkpoint] : [],
          settlements: [...rows],
          profile: DECISION_PROFILE,
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        });
        const dweIdx = raw.findings.findIndex((f) => f.code === "decision-without-effect" && f.id === "r");
        assert.ok(dweIdx >= 0, "expected decision-without-effect r from s");
        const readings = classify(raw.findings, accepted, built.decisions, rows);
        assert.deepEqual(noncesOf(readings[dweIdx]!), [{ by: "nonce", ref: "s", nonces: ["r"] }]);

        const fl = new FileLedger(d);
        try {
          const resR = await explain(fl, "r", PINNED_OPTS);
          const resS = await explain(fl, "s", PINNED_OPTS);
          // r takes only its own issuer-key-mismatch (and window-coverage when checkpoint is present
          // and unwidened), never s's decision-without-effect r; s takes decision-without-effect r.
          assert.equal(resR.balanced, false);
          assert.equal(
            resR.finding.code,
            "issuer-key-mismatch",
            `withCheckpoint=${withCheckpoint}: r must not take s's decision-without-effect`,
          );
          assert.equal(
            resR.finding.summary,
            withCheckpoint ? "audit: 3 finding(s) → FAIL" : "audit: 2 finding(s) → FAIL",
          );
          assert.equal(resS.balanced, false);
          assert.equal(
            resS.finding.code,
            "decision-without-effect",
            `withCheckpoint=${withCheckpoint}: s must take its decision-without-effect`,
          );
          assert.equal(
            resS.finding.summary,
            withCheckpoint ? "audit: 3 finding(s) → FAIL" : "audit: 2 finding(s) → FAIL",
          );
        } finally {
          fl.close();
        }
      }

      // (b) No pin, uppercase coseHex beside 1 sound allow + 1 row, and s (nonce r, 0 rows): finding is about s
      {
        const d = join(work, "upper-1row");
        const rows = [rowR(1050)];
        const built = writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow" },
          ],
          rows,
          { withCheckpoint: false, uppercaseNonce: "n2" },
        );
        const badRec = built.decisions.find((rec) => rec.claims.nonce === "n2")!;
        assert.notEqual(coseDecodeRefusalHex(badRec.coseHex), null, "uppercase coseHex must be refused by coseDecodeRefusalHex");
        const raw = audit({
          receipts: built.decisions,
          checkpoints: [],
          settlements: [...rows],
          profile: DECISION_PROFILE,
        });
        assert.deepEqual(
          raw.findings.filter((f) => f.code !== "window-coverage").map((f) => `${f.code} ${f.id}`),
          ["decision-without-effect r", "receipt-chain-break n2"],
        );
        const accepted = built.decisions.filter((rec) => coseDecodeRefusalHex(rec.coseHex) === null);
        const dweIdx = raw.findings.findIndex((f) => f.code === "decision-without-effect" && f.id === "r");
        const rcbIdx = raw.findings.findIndex((f) => f.code === "receipt-chain-break" && f.id === "n2");
        const readings = classify(raw.findings, accepted, built.decisions, rows);
        assert.deepEqual(noncesOf(readings[dweIdx]!), [{ by: "nonce", ref: "s", nonces: ["r"] }]);
        assert.deepEqual(noncesOf(readings[rcbIdx]!), [{ by: "nonce", ref: "r", nonces: ["n2"] }]);
        const { ledger, close } = openLedgerOrMemory(d, built, true);
        try {
          const resR = await explain(ledger, "r", {});
          const resS = await explain(ledger, "s", {});
          // r takes only its own receipt-chain-break on n2, never s's decision-without-effect r;
          // s takes decision-without-effect r.
          assert.equal(resR.balanced, false);
          assert.equal(resR.finding.code, "receipt-chain-break", "uppercase refused record must not enter k(r)");
          assert.equal(resR.finding.summary, "audit: 1 finding(s) → FAIL");
          assert.equal(resS.balanced, false);
          assert.equal(resS.finding.code, "decision-without-effect");
          assert.equal(resS.finding.summary, "audit: 1 finding(s) → FAIL");
        } finally {
          close();
        }
      }

      // (c) Same uppercase record beside 1 sound allow of r and 2 rows of r (no pin):
      // duplicate-ref and effect-without-decision both name the sound record [n1] alone
      {
        const d = join(work, "upper-2rows");
        const rows = [rowR(1050), rowR(1060)];
        const built = writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow" },
          ],
          rows,
          { withCheckpoint: false, uppercaseNonce: "n2" },
        );
        const raw = audit({
          receipts: built.decisions,
          checkpoints: [],
          settlements: [...rows],
          profile: DECISION_PROFILE,
        });
        const accepted = built.decisions.filter((rec) => coseDecodeRefusalHex(rec.coseHex) === null);
        assert.deepEqual(
          accepted.map((rec) => rec.claims.nonce),
          ["n1"],
        );
        const dupIdx = raw.findings.findIndex((f) => f.code === "duplicate-ref" && f.id === "r");
        const ewdIdx = raw.findings.findIndex((f) => f.code === "effect-without-decision" && f.id === "r");
        assert.ok(dupIdx >= 0 && ewdIdx >= 0, "expected duplicate-ref r and effect-without-decision r");
        const readings = classify(raw.findings, accepted, built.decisions, rows);
        assert.deepEqual(noncesOf(readings[dupIdx]!), [{ by: "ref", ref: "r", nonces: ["n1"] }]);
        assert.deepEqual(noncesOf(readings[ewdIdx]!), [{ by: "ref", ref: "r", nonces: ["n1"] }]);
      }
    });
  });

  it("no double count: valid :threw call (ref c, nonce n) + valid result record (ref s, nonce c)", async () => {
    const classify = getClassifier();
    await withTempDir("verax-nodouble-", async (dir) => {
      const resHash = sha256Canonical({ threw: true, masked: true });
      const returnedHash = sha256Canonical({ returned: true });
      const resInputs = {
        resultOf: "c",
        resultClasses: { returnedHash, masked: { tckn: 1 }, withheld: {}, transcribed: 0 },
      };
      const rows: EffectRow[] = [
        {
          ref: "c",
          effectHash: sha256Canonical({ eff: "c", threw: true }),
          effectClass: `${TOOL}:threw`,
          timestampMs: 1050,
        },
      ];
      const built = writeCustomLedger(
        dir,
        [
          {
            ref: "c",
            nonce: "n",
            decision: "allow",
            effectHash: sha256Canonical({ eff: "c" }),
            effectClass: TOOL,
            subject: TOOL,
          },
          {
            ref: "s",
            nonce: "c",
            decision: "allow",
            requestHash: resHash,
            effectHash: resHash,
            effectClass: TOOL,
            subject: TOOL,
            inputsHash: sha256Canonical(resInputs),
          },
        ],
        rows,
        {
          inputs: [{ ref: "s", inputs: resInputs }],
          resultHashByRef: { c: resHash },
        },
      );

      const raw = audit({
        receipts: built.decisions,
        checkpoints: [built.checkpoint!],
        settlements: [...rows],
        profile: DECISION_PROFILE,
        issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
      });
      const emIdx = raw.findings.findIndex((f) => f.code === "effect-mismatch" && f.id === "c");
      assert.ok(emIdx >= 0, "expected effect-mismatch c");
      const readings = classify(raw.findings, built.decisions, built.decisions, rows);
      assert.deepEqual(noncesOf(readings[emIdx]!), [{ by: "ref", ref: "c", nonces: ["n"] }]);

      const fl = new FileLedger(dir);
      try {
        const resC = await explain(fl, "c", PINNED_OPTS);
        const resS = await explain(fl, "s", PINNED_OPTS);
        assert.equal(resC.balanced, false);
        assert.equal(resC.finding.code, "effect-mismatch");
        assert.equal(resS.balanced, true, "result record s with nonce c must stay balanced");
        assert.equal(resS.finding.code, null);
      } finally {
        fl.close();
      }
    });
  });

  it("a deny keeps its record findings: deny (ref r, nonce r) outside every checkpoint window", async () => {
    await withTempDir("verax-deny-wc-", async (dir) => {
      const otherRow: EffectRow = {
        ref: "other",
        effectHash: sha256Canonical({ eff: "other" }),
        effectClass: TOOL,
        timestampMs: 1050,
      };
      writeCustomLedger(
        dir,
        [
          { ref: "other", nonce: "other", decision: "allow", ts: 1000 },
          { ref: "r", nonce: "r", decision: "deny", ts: 20_000 },
        ],
        [otherRow],
        {
          checkpointStartMs: 0,
          checkpointEndMs: 5000,
          checkpointRecordsFilter: (rec) => rec.claims.timestampMs < 5000,
        },
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", PINNED_OPTS);
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "window-coverage");
      } finally {
        fl.close();
      }
    });
  });

  it("another ref's record with nonce r outside checkpoint window: window-coverage counts against the other ref, not r", async () => {
    await withTempDir("verax-wc-other-", async (dir) => {
      const rows: EffectRow[] = [
        rowR(1050),
        { ref: "s", effectHash: sha256Canonical({ eff: "s" }), effectClass: TOOL, timestampMs: 20_050 },
      ];
      writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "allow", ts: 1000 },
          { ref: "s", nonce: "r", decision: "allow", ts: 20_000 },
        ],
        rows,
        {
          checkpointStartMs: 0,
          checkpointEndMs: 5000,
          checkpointRecordsFilter: (rec) => rec.claims.timestampMs < 5000,
        },
      );
      const fl = new FileLedger(dir);
      try {
        const resR = await explain(fl, "r", PINNED_OPTS);
        const resS = await explain(fl, "s", PINNED_OPTS);
        assert.equal(resR.balanced, true, "window-coverage for s (nonce r) must not count against r");
        assert.equal(resR.finding.code, null);
        assert.equal(resS.balanced, false, "window-coverage for s (nonce r) must count against s");
        assert.equal(resS.finding.code, "window-coverage");
      } finally {
        fl.close();
      }
    });
  });
});

describe("One nonce on many records", () => {
  it("a defer and an allow with one nonce: window-coverage counts against both, and the detail says so", async () => {
    await withTempDir("verax-defer-nonce-", async (dir) => {
      const row: EffectRow = { ref: "r", effectHash: sha256Canonical({ eff: "r" }), effectClass: TOOL, timestampMs: 1050 };
      writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "z", decision: "allow", ts: 1000 },
          { ref: "s", nonce: "z", decision: "defer", ts: 20_000 },
        ],
        [row],
        { checkpointStartMs: 0, checkpointEndMs: 5000, checkpointRecordsFilter: (rec) => rec.claims.timestampMs < 5000 },
      );
      const fl = new FileLedger(dir);
      try {
        for (const ref of ["r", "s"]) {
          const res = await explain(fl, ref, PINNED_OPTS);
          assert.equal(res.balanced, false, ref);
          assert.match(res.finding.detail!, / \(more than one record of this ledger carries the id z\)$/);
          assert.equal(res.finding.detail!.startsWith("id z"), false, "Cedulon's own text stays in front");
        }
      } finally {
        fl.close();
      }
    });
  });

  it("a general finding keeps its text when a record's nonce equals its id", async () => {
    await withTempDir("verax-issuer-nonce-", async (dir) => {
      writeCustomLedger(
        dir,
        [
          { ref: "a", nonce: "issuer", decision: "deny", ts: 1000 },
          { ref: "b", nonce: "issuer", decision: "deny", ts: 1100 },
          { ref: "c", nonce: "c", decision: "deny", ts: 1200 },
        ],
        [],
      );
      const fl = new FileLedger(dir);
      try {
        const unpinned = await explain(fl, "a");
        assert.equal(unpinned.finding.code, "unauthenticated-issuer");
        assert.match(unpinned.finding.detail!, /^no verifier-supplied .* \(more than one record of this ledger carries the id issuer\)$/s);
        const unreadable = await explain(fl, "c", { issuerTrust: { publicKeyPem: "not a key" } });
        assert.equal(unreadable.finding.code, "trust-key-unreadable");
        assert.match(unreadable.finding.detail!, /^no pinned issuer key could be read as a public key/);
        assert.equal(unreadable.finding.detail!.includes("more than one record"), false);
      } finally {
        fl.close();
      }
    });
  });

  it("the readings grow with the records, not with their square", () => {
    const classify = getClassifier();
    for (const n of [8, 64, 512]) {
      const records = Array.from({ length: n }, (_, i) => ({ claims: { ref: `r${i}`, nonce: "z", decision: "allow" } }) as unknown as SignedDecisionRecord);
      const findings = ["decision-without-effect", "window-coverage", "boundary-deferred"].flatMap((code) => records.map(() => ({ code, id: "z" })));
      const readings = classify(findings, records, records, []);
      assert.equal(readings.length, 3 * n);
      assert.equal(readings.every((list) => list.length === n), true);
      assert.equal(new Set(readings.flatMap((list) => [...new Set(list)].slice(0, 2))).size <= 6, true);
      assert.equal(new Set(readings).size, 3, `${n} records`);
    }
  });
});

describe("No answer reads better than base 3fa2562, except the two named cases", () => {
  const effR = sha256Canonical({ eff: "r" });
  const rowR = (ts: number): EffectRow => ({ ref: "r", effectHash: effR, effectClass: TOOL, timestampMs: ts });

  it("grid (deny=0..1, k=0..3, m=0..3): no cell reads better than base; k>=1, m=0 flips from balanced to not balanced", async () => {
    await withTempDir("verax-monotone-grid-", async (work) => {
      for (const refusals of [0, 1]) {
        for (let k = 0; k <= 3; k++) {
          for (let m = 0; m <= 3; m++) {
            if (k === 0 && refusals === 0) continue;
            const key = `deny=${refusals},k=${k},m=${m}`;
            const base = BASE_GRID_ANSWERS[key]!;
            const d = join(work, `g-${refusals}-${k}-${m}`);
            const specs: DecisionSpec[] = [
              ...(refusals ? [{ ref: "r", nonce: "n0", decision: "deny" as const }] : []),
              ...Array.from({ length: k }, (_, i) => ({ ref: "r", nonce: `n${i + 1}`, decision: "allow" as const })),
            ];
            const rows: EffectRow[] = Array.from({ length: m }, (_, i) => rowR(2000 + i * 10));
            writeCustomLedger(d, specs, rows);
            const fl = new FileLedger(d);
            try {
              const res = await explain(fl, "r", PINNED_OPTS);
              if (!base.balanced) {
                assert.equal(res.balanced, false, `${key}: must never read better than base`);
                assert.equal(res.finding.code, base.code, `${key}: code must stay ${base.code}`);
              } else if (k >= 1 && m === 0) {
                // Base missed decision-without-effect n1..nk because id !== "r"
                assert.equal(res.balanced, false, `${key}: must now catch decision-without-effect by nonce`);
                assert.equal(res.finding.code, "decision-without-effect");
              } else {
                assert.equal(res.balanced, true, `${key}: must stay balanced`);
              }
            } finally {
              fl.close();
            }
          }
        }
      }
    });
  });

  it("ref-equals-other-nonce shapes: every improvement over base is a by-nonce finding now counting against the other ref (or item 3)", async () => {
    const classify = getClassifier();
    await withTempDir("verax-monotone-cross-", async (work) => {
      const resHash = sha256Canonical({ result: "ok" });
      const returnedHash = sha256Canonical({ returned: "ok" });
      const resultInputs = {
        resultOf: "r",
        resultClasses: { returnedHash, masked: { tckn: 1 }, withheld: {}, transcribed: 0 },
      };

      type CrossShape = {
        name: string;
        specs: DecisionSpec[];
        rows: EffectRow[];
        opts?: CustomLedgerOpts;
        pinned?: boolean;
        validResultRefs?: Set<string>;
      };

      const shapes: CrossShape[] = [
        {
          name: "r-1-1-s-nonce-r-nonresult",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
          ],
          rows: [rowR(1050)],
        },
        {
          name: "r-1-1-s-nonce-r-valid-result",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow" },
            {
              ref: "s",
              nonce: "r",
              decision: "allow",
              requestHash: resHash,
              effectHash: resHash,
              effectClass: TOOL,
              subject: TOOL,
              inputsHash: sha256Canonical(resultInputs),
            },
          ],
          rows: [rowR(1050)],
          opts: { inputs: [{ ref: "s", inputs: resultInputs }], resultHashByRef: { r: resHash } },
          validResultRefs: new Set(["s"]),
        },
        {
          name: "r-3-2-s-nonce-r",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow" },
            { ref: "r", nonce: "n3", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
          ],
          rows: [rowR(1050), rowR(1060)],
        },
        {
          name: "r-2-2-s-nonce-r",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
          ],
          rows: [rowR(1050), rowR(1060)],
        },
        {
          name: "window-coverage-s-nonce-r",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow", ts: 1000 },
            { ref: "s", nonce: "r", decision: "allow", ts: 20_000 },
          ],
          rows: [rowR(1050), { ref: "s", effectHash: sha256Canonical({ eff: "s" }), effectClass: TOOL, timestampMs: 20_050 }],
          opts: {
            checkpointStartMs: 0,
            checkpointEndMs: 5000,
            checkpointRecordsFilter: (rec) => rec.claims.timestampMs < 5000,
          },
        },
        {
          name: "uppercase-refused-s-nonce-r-unpinned",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow" },
          ],
          rows: [rowR(1050)],
          opts: { withCheckpoint: false, uppercaseNonce: "n2" },
          pinned: false,
        },
        {
          name: "foreign-refused-s-nonce-r-no-cp",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow", signer: KEY_FOREIGN },
          ],
          rows: [rowR(1050)],
          opts: { withCheckpoint: false },
        },
        {
          // Signed by the pinned key and carrying another one: audit accepts it, so it counts in k.
          name: "carried-key-s-nonce-r-no-cp",
          specs: [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow", carriedKey: KEY_FOREIGN.publicKeyPem },
          ],
          rows: [rowR(1050)],
          opts: { withCheckpoint: false },
        },
      ];

      let sawNonResultReattribution = false;
      let sawResultExemptedReattribution = false;

      for (const shape of shapes) {
        const d = join(work, shape.name);
        const built = writeCustomLedger(d, shape.specs, shape.rows, shape.opts);
        const explainOpts = shape.pinned === false ? {} : PINNED_OPTS;
        const { ledger, close } = openLedgerOrMemory(d, built, Boolean(shape.opts?.uppercaseNonce));
        try {
          const results: Record<string, { balanced: boolean; code: string | null }> = {};
          for (const ref of ["r", "s"]) {
            const res = await explain(ledger, ref, explainOpts);
            results[ref] = { balanced: res.balanced, code: res.finding.code };
          }
          const raw = audit({
            receipts: built.decisions,
            checkpoints: built.checkpoint ? [built.checkpoint] : [],
            settlements: shape.rows,
            profile: DECISION_PROFILE,
            ...(shape.pinned === false
              ? {}
              : {
                  issuerTrust: {
                    publicKeyPem: built.checkpoint ? [KEY_R.publicKeyPem, KEY_W.publicKeyPem] : KEY_R.publicKeyPem,
                  },
                }),
          });
          const accepted =
            shape.pinned === false
              ? built.decisions.filter((rec) => coseDecodeRefusalHex(rec.coseHex) === null)
              : built.decisions.filter((rec) => verifyDecisionRecord(rec, KEY_R.publicKeyPem));
          const readings = classify(raw.findings, accepted, built.decisions, shape.rows);

          if (shape.name === "carried-key-s-nonce-r-no-cp") {
            assert.equal(accepted.length, 3);
            assert.equal(results.r!.code, "decision-without-effect", "the record with another carried key counts in k");
          }
          for (const ref of ["r", "s"]) {
            const base = BASE_CROSS_ANSWERS[shape.name]![ref]!;
            const now = results[ref]!;
            if (now.balanced && !base.balanced) {
              // Must be either a valid result record OR base had counted a by-nonce finding about another ref
              if (shape.validResultRefs?.has(ref)) continue;
              const movedIdx = raw.findings.findIndex(
                (f, i) => f.id === ref && readings[i]!.some((rd) => rd.by === "nonce" && rd.ref !== null && rd.ref !== ref),
              );
              assert.ok(
                movedIdx >= 0,
                `${shape.name} ref=${ref} became balanced without a by-nonce finding moving to another ref`,
              );
              const movedReading = readings[movedIdx]!.find((rd) => rd.by === "nonce" && rd.ref !== null && rd.ref !== ref)!;
              const otherRef = movedReading.ref!;
              if (shape.validResultRefs?.has(otherRef)) {
                assert.equal(results[otherRef]!.balanced, true, `${shape.name}: valid result ref ${otherRef} exempted by item 3`);
                sawResultExemptedReattribution = true;
              } else {
                assert.equal(results[otherRef]!.balanced, false, `${shape.name}: other ref ${otherRef} must not be balanced`);
                sawNonResultReattribution = true;
              }
            }
          }
        } finally {
          close();
        }
      }
      assert.equal(sawNonResultReattribution, true, "expected at least one non-result reattribution shape");
      assert.equal(sawResultExemptedReattribution, true, "expected the valid-result reattribution shape");
    });
  });
});

describe("Presented extract covering one of two records of r", () => {
  const effR = sha256Canonical({ eff: "r" });

  it("extract carries one row of r while n2 sits outside window: ref membership admits both allows -> aggregate decision-without-effect r", async () => {
    const classify = getClassifier();
    await withTempDir("verax-ext-one-of-two-row-", async (dir) => {
      const row1: EffectRow = { ref: "r", effectHash: effR, effectClass: TOOL, timestampMs: 100 };
      const row2: EffectRow = { ref: "r", effectHash: effR, effectClass: TOOL, timestampMs: 5000 };
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r", nonce: "n1", decision: "allow", ts: 100 },
          { ref: "r", nonce: "n2", decision: "allow", ts: 5000 },
        ],
        [row1, row2],
        { checkpointStartMs: 0, checkpointEndMs: 10_000 },
      );
      const ext = signEffectExtract(
        {
          deciderId: "verax-proxy",
          channelId: "verax-body",
          windowStartMs: 100,
          windowEndMs: 101,
          effects: [row1],
        },
        KEY_X.privateKeyPem,
        KEY_X.publicKeyPem,
      );
      const raw = audit({
        receipts: built.decisions,
        checkpoints: [built.checkpoint!],
        settlements: [row1, row2],
        extract: ext,
        profile: DECISION_PROFILE,
        issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
      });
      // In Cedulon, ref membership wins over the extract window (index.js:3208-3228),
      // so both n1 and n2 enter inScope against the extract's 1 row -> aggregate decision-without-effect r.
      assert.deepEqual(
        raw.findings.map((f) => `${f.code} ${f.id}`),
        ["extract-settlement-mismatch extract", "decision-without-effect r"],
      );
      const readings = classify(raw.findings, built.decisions, built.decisions, [row1]);
      assert.deepEqual(noncesOf(readings[1]!), [{ by: "ref", ref: "r", nonces: ["n1", "n2"] }]);

      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", { ...PINNED_OPTS, extract: ext });
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "decision-without-effect");
        // The second one: the ledger's other row of r is not in the extract.
        assert.equal(res.finding.summary, "audit: 2 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });

  it("extract carries no row of r and its window covers n1 only (n2 outside): time sieve admits n1 alone -> 1 finding by nonce", async () => {
    const classify = getClassifier();
    await withTempDir("verax-ext-one-of-two-norow-", async (dir) => {
      const otherRow: EffectRow = {
        ref: "other",
        effectHash: sha256Canonical({ eff: "other" }),
        effectClass: TOOL,
        timestampMs: 500_000,
      };
      const built = writeCustomLedger(
        dir,
        [
          { ref: "other", nonce: "o1", decision: "allow", ts: 500_000 },
          { ref: "r", nonce: "n1", decision: "allow", ts: 500_000 },
          { ref: "r", nonce: "n2", decision: "allow", ts: 1_500_000 },
        ],
        [otherRow],
        { checkpointStartMs: 0, checkpointEndMs: 2_000_000 },
      );
      const ext = signEffectExtract(
        {
          deciderId: "verax-proxy",
          channelId: "verax-body",
          windowStartMs: 0,
          windowEndMs: 1_000_000,
          effects: [otherRow],
        },
        KEY_X.privateKeyPem,
        KEY_X.publicKeyPem,
      );
      const raw = audit({
        receipts: built.decisions,
        checkpoints: [built.checkpoint!],
        settlements: [otherRow],
        extract: ext,
        profile: DECISION_PROFILE,
        issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
      });
      assert.deepEqual(
        raw.findings.map((f) => `${f.code} ${f.id}`),
        ["decision-without-effect n1"],
      );
      const readings = classify(raw.findings, built.decisions, built.decisions, [otherRow]);
      assert.deepEqual(noncesOf(readings[0]!), [{ by: "nonce", ref: "r", nonces: ["n1"] }]);

      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r", { ...PINNED_OPTS, extract: ext });
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "decision-without-effect");
        assert.equal(res.finding.summary, "audit: 1 finding(s) → FAIL");
      } finally {
        fl.close();
      }
    });
  });
});

describe("Signature verification cost and reuse between role check and classifier", () => {
  const effR = sha256Canonical({ eff: "r" });
  const rowR = (ts: number): EffectRow => ({ ref: "r", effectHash: effR, effectClass: TOOL, timestampMs: ts });

  it("costs no more signature checks than P0a when no finding names accepted records, and verifies no record twice", async () => {
    await withTempDir("verax-vcount-", async (work) => {
      // 1. Sound ledger WITH checkpoint (2 records, 1 checkpoint): exact P0a count = 2 + 1 = 3
      {
        const d = join(work, "sound-cp");
        writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "d1", nonce: "n2", decision: "deny" },
          ],
          [rowR(1050)],
        );
        const fl = new FileLedger(d);
        try {
          const before = getVerificationCount();
          const res = await explain(fl, "r", PINNED_OPTS);
          const delta = getVerificationCount() - before;
          assert.equal(res.balanced, true);
          assert.equal(delta, 3, "sound ledger with checkpoint must run exactly 2 record + 1 checkpoint checks");
        } finally {
          fl.close();
        }
      }

      // 2. Sound ledger WITHOUT checkpoint (only window-coverage): 0 checks, same as P0a
      {
        const d = join(work, "sound-nocp");
        writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "d1", nonce: "n2", decision: "deny" },
          ],
          [rowR(1050)],
          { withCheckpoint: false },
        );
        const fl = new FileLedger(d);
        try {
          const before = getVerificationCount();
          const res = await explain(fl, "r", PINNED_OPTS);
          const delta = getVerificationCount() - before;
          assert.equal(res.balanced, true);
          assert.equal(delta, 0, "sound ledger without checkpoint must run 0 signature checks");
        } finally {
          fl.close();
        }
      }

      // 3. Ledger WITH checkpoint + decision-without-effect + foreign record:
      //    role check runs 3 record checks + 1 checkpoint-key check on foreign record + 1 checkpoint check = 5;
      //    classifier reuses role check's verified result with 0 extra checks.
      {
        const d = join(work, "reuse-cp");
        writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow", signer: KEY_FOREIGN },
          ],
          [rowR(1050)],
          { checkpointRecordsFilter: (rec) => rec.claims.nonce !== "n2" },
        );
        const fl = new FileLedger(d);
        try {
          const before = getVerificationCount();
          const res = await explain(fl, "s", PINNED_OPTS);
          const delta = getVerificationCount() - before;
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "decision-without-effect");
          assert.equal(delta, 5, "classifier must reuse role check result without re-verifying any record");
        } finally {
          fl.close();
        }
      }

      // 4. Ledger WITHOUT checkpoint + decision-without-effect + foreign record:
      //    lazy verification runs ONCE across the 3 records (delta = 3), never twice.
      {
        const d = join(work, "lazy-nocp");
        writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "s", nonce: "r", decision: "allow" },
            { ref: "r", nonce: "n2", decision: "allow", signer: KEY_FOREIGN },
          ],
          [rowR(1050)],
          { withCheckpoint: false },
        );
        const fl = new FileLedger(d);
        try {
          const before = getVerificationCount();
          const res = await explain(fl, "s", PINNED_OPTS);
          const delta = getVerificationCount() - before;
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "decision-without-effect");
          assert.equal(delta, 3, "lazy accepted-record check without checkpoint must verify each record once");
        } finally {
          fl.close();
        }
      }

      // 5. Ledger WITHOUT checkpoint + ONLY issuer-key-mismatch (no finding among the 7 codes): 0 checks
      {
        const d = join(work, "only-ikm-nocp");
        writeCustomLedger(
          d,
          [
            { ref: "r", nonce: "n1", decision: "allow" },
            { ref: "f1", nonce: "n2", decision: "deny", signer: KEY_FOREIGN },
          ],
          [rowR(1050)],
          { withCheckpoint: false },
        );
        const fl = new FileLedger(d);
        try {
          const before = getVerificationCount();
          const res = await explain(fl, "r", PINNED_OPTS);
          const delta = getVerificationCount() - before;
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "issuer-key-mismatch");
          assert.equal(delta, 0, "issuer-key-mismatch alone must not trigger accepted-record verification");
        } finally {
          fl.close();
        }
      }
    });
  });
});
