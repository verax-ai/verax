import { strict as assert } from "node:assert";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { AUDIT_MAX_SETTLEMENTS, audit, DECISION_PROFILE, type Finding } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  redactCheckpointTotals,
  signCheckpoint,
  totalsFromDecisionRecords,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { decisionRecordHash, signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import { signEffectExtract, type EffectRow, type SignedEffectExtract } from "@cedulon/effect-extract";

import { createBodyServices } from "../../body/src/wiring.ts";
import { approvePending } from "../src/approvals.ts";
import {
  classicKeyRoleVerificationCount,
  classifyAuditFindings,
  explain,
  type AuditFindingLike,
} from "../src/explain.ts";
import { sha256Canonical } from "../src/hash.ts";
import { FileLedger } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import type { ExplainOpts, ExplainResult, Ledger, LedgerEffect, Principal, ToolCall, ToolResult } from "../src/types.ts";
import { verifyLedger } from "../src/verify-ledger.ts";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..", "..", "..");
const validFullDir = join(repoRoot, "test-vectors", "v1", "valid-full");
const validFullRecordKey = readFileSync(join(validFullDir, "pins", "record-key.pem"), "utf8");
const validFullWitnessKey = readFileSync(join(validFullDir, "pins", "witness-key.pem"), "utf8");
const defaultPolicyFile = join(here, "..", "policy", "default.json");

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
const KEY_TP = seededEd25519(0x44);

const TOOL = "media.read";
const TCKN = "10000000146";
const PRINCIPAL: Principal = { brain: "brain-1", scopes: new Set(["verax:read"]) };
const EX2_POLICY = loadPolicy(
  JSON.stringify({
    version: 2,
    default: "deny",
    resultClasses: { tckn: "mask" },
    rules: [{ id: "media-read", tool: TOOL, requires: ["verax:read"], text: "Reading needs the read scope." }],
  }),
);

const PINNED_OPTS: ExplainOpts = {
  issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
  checkpointPublicKeyPem: KEY_W.publicKeyPem,
};

const VALID_FULL_OPTS: ExplainOpts = {
  issuerTrust: { publicKeyPem: validFullRecordKey },
  checkpointPublicKeyPem: validFullWitnessKey,
};

const ITEM_0_CODES = new Set([
  "checkpoint-total-mismatch",
  "checkpoint-head-mismatch",
  "checkpoint-totals-redacted",
  "equivocation",
  "malformed-prev-checkpoint-hash",
  "malformed-chain-head-hash",
  "retention-before-window-end",
  "retention-short",
  "extract-settlement-mismatch",
]);

function withTempDir<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  return fn(dir).finally(() => rmSync(dir, { recursive: true, force: true }));
}

function readJsonl<T>(path: string): T[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim() !== "")
    .map((l) => JSON.parse(l) as T);
}

function writeJsonl(path: string, rows: readonly unknown[]): void {
  writeFileSync(path, rows.map((r) => JSON.stringify(r)).join("\n") + (rows.length > 0 ? "\n" : ""), "utf8");
}

function copyValidFull(dir: string): void {
  cpSync(join(validFullDir, "ledger"), dir, { recursive: true });
}

function signExtract(
  effects: EffectRow[],
  windowStartMs: number,
  windowEndMs: number,
  signer: KeyPair = KEY_X,
): SignedEffectExtract {
  return signEffectExtract(
    {
      deciderId: "verax-proxy",
      channelId: "verax-body",
      windowStartMs,
      windowEndMs,
      effects,
    },
    signer.privateKeyPem,
    signer.publicKeyPem,
  );
}

function makeRow(ref: string, ts: number, overrides?: Partial<EffectRow>): EffectRow {
  return {
    ref,
    effectHash: sha256Canonical({ eff: ref }),
    effectClass: TOOL,
    timestampMs: ts,
    ...overrides,
  };
}

type DecisionSpec = {
  ref: string | null;
  nonce: string;
  decision: "allow" | "deny" | "defer";
  ts?: number;
  effectHash?: string | null;
  effectClass?: string | null;
  inputsHash?: string | null;
};

type CustomLedgerOpts = {
  withCheckpoint?: boolean;
  checkpointStartMs?: number;
  checkpointEndMs?: number;
  checkpoints?: SignedCheckpoint[];
  modifyCheckpoint?: (
    claims: ReturnType<typeof buildCheckpointClaims>,
    decisions: SignedDecisionRecord[],
  ) => ReturnType<typeof buildCheckpointClaims>;
  storeReceipts?: boolean;
  witnessClass?: LedgerEffect["witnessClass"];
  receiptSigner?: KeyPair;
  inputs?: Array<{ ref: string; inputs: Record<string, unknown> }>;
};

/** The row a ledger writes when it refuses a second effect for the row's ref. */
function refusedDuplicateOf(row: EffectRow, ts: number): EffectRow {
  return makeRow(row.ref, ts, {
    effectClass: "duplicate-effect",
    effectHash: sha256Canonical({ refused: "duplicate-effect", ref: row.ref }),
  });
}

function writeCustomLedger(
  dir: string,
  specs: readonly DecisionSpec[],
  rows: readonly EffectRow[],
  opts?: CustomLedgerOpts,
): { decisions: SignedDecisionRecord[]; effects: LedgerEffect[]; checkpoints: SignedCheckpoint[] } {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const decisions: SignedDecisionRecord[] = [];
  for (let i = 0; i < specs.length; i += 1) {
    const s = specs[i]!;
    const prev = decisions[decisions.length - 1];
    const allow = s.decision === "allow";
    const claims = {
      decider: "verax-proxy",
      subject: TOOL,
      requestHash: sha256Canonical({ req: s.nonce, i }),
      policyHash: sha256Canonical({ policy: true }),
      decision: s.decision,
      reasonCode: s.decision,
      effectClass: s.effectClass !== undefined ? s.effectClass : allow ? TOOL : null,
      effectHash: s.effectHash !== undefined ? s.effectHash : allow ? sha256Canonical({ eff: s.ref }) : null,
      inputsHash: s.inputsHash !== undefined ? s.inputsHash : null,
      prevRecordHash: prev === undefined ? null : decisionRecordHash(prev),
      timestampMs: s.ts ?? 1_000 + i * 100,
      ref: s.ref,
      nonce: s.nonce,
    };
    decisions.push(signDecisionRecord(claims as never, KEY_R.privateKeyPem, KEY_R.publicKeyPem));
  }
  writeJsonl(join(dir, "decisions.jsonl"), decisions);

  const witnessClass = opts?.witnessClass ?? "self";
  const receiptSigner = opts?.receiptSigner ?? KEY_X;
  const effects: LedgerEffect[] = rows.map((row) => ({
    row,
    witnessClass,
    ...(opts?.storeReceipts
      ? { receipt: signExtract([row], row.timestampMs, row.timestampMs + 1, receiptSigner) }
      : {}),
  }));
  writeJsonl(join(dir, "effects.jsonl"), effects);

  if (opts?.inputs) {
    writeJsonl(join(dir, "inputs.jsonl"), opts.inputs);
  }

  let checkpoints: SignedCheckpoint[] = [];
  if (opts?.checkpoints !== undefined) {
    checkpoints = opts.checkpoints;
    if (checkpoints.length > 0) writeJsonl(join(dir, "checkpoints.jsonl"), checkpoints);
  } else if (opts?.withCheckpoint !== false) {
    const startMs = opts?.checkpointStartMs ?? 0;
    const endMs = opts?.checkpointEndMs ?? 10_000;
    let claims = buildCheckpointClaims(
      0,
      decisions,
      startMs,
      endMs,
      null,
      totalsFromDecisionRecords,
      decisionRecordHash,
    );
    if (opts?.modifyCheckpoint) {
      claims = opts.modifyCheckpoint(claims, decisions);
    }
    const cp = signCheckpoint(claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
    checkpoints = [cp];
    writeJsonl(join(dir, "checkpoints.jsonl"), checkpoints);
  }
  return { decisions, effects, checkpoints };
}

async function writeEx2Ledger(dir: string): Promise<void> {
  const fl = new FileLedger(dir, { recordSigner: KEY_R });
  try {
    const clock = [1000, 1000, 1010, 1100, 1100, 1110];
    const nonces = ["c1", "s1", "c2", "s2"];
    const proxy = createProxy({
      policy: EX2_POLICY,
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
      inner: async (_call: ToolCall): Promise<ToolResult> => ({
        content: [{ type: "text", text: `TC ${TCKN}` }],
        isError: false,
      }),
    });
    await proxy.call({ name: TOOL, arguments: { kind: "ok" } }, PRINCIPAL);
    await proxy.call({ name: TOOL, arguments: { kind: "ok2" } }, PRINCIPAL);
    const decs = await fl.decisions();
    const cp = signCheckpoint(
      buildCheckpointClaims(0, decs, 0, 5_000, null, totalsFromDecisionRecords, decisionRecordHash),
      KEY_W.privateKeyPem,
      KEY_W.publicKeyPem,
    );
    writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);
  } finally {
    fl.close();
  }
}

function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

type ScenarioSetup = {
  opts: ExplainOpts;
  refs?: string[];
  perRefOpts?: (ref: string) => ExplainOpts;
};

export type ScenarioDef = {
  name: string;
  build: (dir: string) => Promise<ScenarioSetup>;
};

export const LEDGER_SCENARIOS: readonly ScenarioDef[] = [
  {
    name: "valid-full-whole",
    build: async (dir) => {
      copyValidFull(dir);
      return { opts: VALID_FULL_OPTS };
    },
  },
  {
    name: "valid-full-last-removed",
    build: async (dir) => {
      copyValidFull(dir);
      const decs = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      writeJsonl(join(dir, "decisions.jsonl"), decs.slice(0, -1));
      return { opts: VALID_FULL_OPTS };
    },
  },
  {
    name: "valid-full-fourth-removed",
    build: async (dir) => {
      copyValidFull(dir);
      const decs = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      decs.splice(3, 1);
      writeJsonl(join(dir, "decisions.jsonl"), decs);
      return { opts: VALID_FULL_OPTS };
    },
  },
  {
    name: "wrong-count-alone",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 1_100);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
        ],
        [r1, r2],
        {
          storeReceipts: true,
          modifyCheckpoint: (claims) => ({ ...claims, receiptCount: 9 }),
        },
      );
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "wrong-head-alone",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 1_100);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
        ],
        [r1, r2],
        {
          storeReceipts: true,
          modifyCheckpoint: (claims) => ({ ...claims, chainHeadHash: "0".repeat(64) }),
        },
      );
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "late-record-in-window",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 1_000);
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_000 },
        ],
        [r1, r2],
        {
          storeReceipts: true,
          withCheckpoint: false,
        },
      );
      const cp = signCheckpoint(
        buildCheckpointClaims(0, [built.decisions[0]!], 0, 5_000, null, totalsFromDecisionRecords, decisionRecordHash),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "two-epoch-0-adjacent",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 2_000);
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 2_000 },
        ],
        [r1, r2],
        {
          storeReceipts: true,
          withCheckpoint: false,
        },
      );
      const cpA = signCheckpoint(
        buildCheckpointClaims(
          0,
          [built.decisions[0]!],
          0,
          1_500,
          null,
          totalsFromDecisionRecords,
          decisionRecordHash,
        ),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      const cpB = signCheckpoint(
        buildCheckpointClaims(
          0,
          [built.decisions[1]!],
          1_500,
          3_000,
          null,
          totalsFromDecisionRecords,
          decisionRecordHash,
        ),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(dir, "checkpoints.jsonl"), [cpA, cpB]);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "nonce-equals-epoch-0-count",
    build: async (dir) => {
      const r1 = makeRow("epoch-0-count", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "epoch-0-count", nonce: "epoch-0-count", decision: "allow", ts: 1_000 }],
        [r1],
        {
          storeReceipts: true,
          modifyCheckpoint: (claims) => ({ ...claims, receiptCount: 9 }),
        },
      );
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "nonce-equals-extract",
    build: async (dir) => {
      const r1 = makeRow("extract", 1_000);
      const r2 = makeRow("r2", 1_100);
      writeCustomLedger(
        dir,
        [
          { ref: "extract", nonce: "extract", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "r2", decision: "allow", ts: 1_100 },
        ],
        [r1, r2],
        { storeReceipts: true },
      );
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "nonce-equals-epoch-0-window-coverage",
    build: async (dir) => {
      const r1 = makeRow("epoch-0", 1_000);
      const r2 = makeRow("r2", 8_000);
      const built = writeCustomLedger(
        dir,
        [
          { ref: "epoch-0", nonce: "epoch-0", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "r2", decision: "allow", ts: 8_000 },
        ],
        [r1, r2],
        { storeReceipts: true, withCheckpoint: false },
      );
      const cp = signCheckpoint(
        buildCheckpointClaims(
          0,
          [built.decisions[1]!],
          5_000,
          10_000,
          null,
          totalsFromDecisionRecords,
          decisionRecordHash,
        ),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "redacted-checkpoint-totals",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1],
        {
          storeReceipts: true,
          modifyCheckpoint: (claims) => redactCheckpointTotals(claims),
        },
      );
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "result-record-no-extract-wrong-count",
    build: async (dir) => {
      await writeEx2Ledger(dir);
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl")).map(({ receipt: _r, ...rest }) => rest);
      writeJsonl(join(dir, "effects.jsonl"), effects);
      const decs = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      const baseClaims = buildCheckpointClaims(0, decs, 0, 5_000, null, totalsFromDecisionRecords, decisionRecordHash);
      const cp = signCheckpoint({ ...baseClaims, receiptCount: 99 }, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "no-checkpoint",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1],
        { storeReceipts: true, withCheckpoint: false },
      );
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "other-ref-and-refless-findings",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2Bad = makeRow("r2", 8_000, { effectHash: "f".repeat(64) });
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "other-secret-nonce-r2", decision: "allow", ts: 8_000 },
          { ref: null, nonce: "other-secret-nonce-refless", decision: "deny", ts: 9_000 },
        ],
        [r1, r2Bad],
        {
          storeReceipts: false,
          withCheckpoint: false,
        },
      );
      const cp = signCheckpoint(
        buildCheckpointClaims(
          0,
          [built.decisions[0]!],
          0,
          5_000,
          null,
          totalsFromDecisionRecords,
          decisionRecordHash,
        ),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "fault-2-tampered-row-caller-extract",
    build: async (dir) => {
      const r1Good = makeRow("r1", 1_000);
      const r2Good = makeRow("r2", 1_100);
      const r1Bad = makeRow("r1", 1_000, { effectHash: "0".repeat(64) });
      const callerExtract = signExtract([r1Good, r2Good], 0, 5_000);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
        ],
        [r1Bad, r2Good],
        { storeReceipts: false },
      );
      return { opts: { ...PINNED_OPTS, extract: callerExtract } };
    },
  },
  {
    name: "ledger-row-removed-caller-extract",
    build: async (dir) => {
      const r1Good = makeRow("r1", 1_000);
      const r2Good = makeRow("r2", 1_100);
      const callerExtract = signExtract([r1Good, r2Good], 0, 5_000);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
        ],
        [r2Good],
        { storeReceipts: false },
      );
      return { opts: { ...PINNED_OPTS, extract: callerExtract } };
    },
  },
  {
    name: "r2-receipt-stored-on-r1-outside-window",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 500_000);
      const r2Receipt = signExtract([r2], 500_000, 500_001);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 500_000 },
        ],
        [r1, r2],
        { storeReceipts: true, checkpointStartMs: 0, checkpointEndMs: 1_000_000 },
      );
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      effects[0]!.receipt = r2Receipt;
      writeJsonl(join(dir, "effects.jsonl"), effects);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "stored-receipt-empty-outside-window",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1],
        { storeReceipts: false },
      );
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      effects[0]!.receipt = signExtract([], 500_000, 500_001);
      writeJsonl(join(dir, "effects.jsonl"), effects);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "stored-receipt-non-array-effects",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1],
        { storeReceipts: true },
      );
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      (effects[0]!.receipt as unknown as { body: { effects: unknown } }).body.effects = "not-an-array";
      writeJsonl(join(dir, "effects.jsonl"), effects);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "row-contradicts-own-stored-receipt",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 1_100);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
        ],
        [r1, r2],
        { storeReceipts: true },
      );
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      effects[0]!.row.effectHash = "0".repeat(64);
      writeJsonl(join(dir, "effects.jsonl"), effects);
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "extract-carries-ref-twice-one-equal-one-not",
    build: async (dir) => {
      const r1Good = makeRow("r1", 1_000);
      const r1Alt = makeRow("r1", 1_000, { effectHash: "0".repeat(64) });
      const callerExtract = signExtract([r1Good, r1Alt], 0, 5_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1Good],
        { storeReceipts: false },
      );
      return { opts: { ...PINNED_OPTS, extract: callerExtract } };
    },
  },
  {
    name: "caller-extract-only-other-refs",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 500_000);
      const otherOnly = signExtract([r2], 500_000, 500_001);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 500_000 },
        ],
        [r1, r2],
        { storeReceipts: false, checkpointStartMs: 0, checkpointEndMs: 1_000_000 },
      );
      return { opts: { ...PINNED_OPTS, extract: otherOnly } };
    },
  },
  {
    name: "third-party-receipt-pinned",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1],
        { storeReceipts: true, witnessClass: "third-party", receiptSigner: KEY_TP },
      );
      return {
        opts: {
          ...PINNED_OPTS,
          thirdPartyTrust: { publicKeyPem: KEY_TP.publicKeyPem, party: "vendor", independent: true },
        },
      };
    },
  },
  {
    name: "third-party-receipt-unpinned",
    build: async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1],
        { storeReceipts: true, witnessClass: "third-party", receiptSigner: KEY_TP },
      );
      return { opts: PINNED_OPTS };
    },
  },
  {
    name: "result-record-call-row-contradicts-receipt",
    build: async (dir) => {
      await writeEx2Ledger(dir);
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      effects[0]!.row.effectHash = "0".repeat(64);
      writeJsonl(join(dir, "effects.jsonl"), effects);
      return { opts: PINNED_OPTS };
    },
  },
];

type BaseRefSnapshot = {
  balanced: boolean;
  code: string | null;
  guarantee: "unconditional" | "conditional";
  summary: string;
  sha256: string;
  presentForeignTokens: string[];
};

function rawAuditForScenario(
  decisions: SignedDecisionRecord[],
  effects: LedgerEffect[],
  checkpoints: SignedCheckpoint[],
  record: SignedDecisionRecord,
  effect: LedgerEffect | null,
  opts: ExplainOpts,
): { findings: Finding[]; warnings: Finding[]; presentedExtract: unknown } {
  const presentedExtract = opts.extract ?? effect?.receipt;
  const issuerKeys = opts.issuerTrust
    ? typeof opts.issuerTrust.publicKeyPem === "string"
      ? [opts.issuerTrust.publicKeyPem]
      : [...opts.issuerTrust.publicKeyPem]
    : [];
  const cpKey = opts.checkpointPublicKeyPem ?? checkpoints[0]?.publicKeyPem;
  const keys = cpKey && issuerKeys.length > 0 ? [...issuerKeys, cpKey] : issuerKeys;
  const report = audit({
    receipts: decisions,
    checkpoints,
    settlements: effects.map((e) => e.row),
    profile: DECISION_PROFILE,
    ...(keys.length > 0 ? { issuerTrust: { publicKeyPem: keys } } : {}),
    ...(presentedExtract ? { extract: presentedExtract } : {}),
  });
  void record;
  return { findings: report.findings, warnings: report.warnings, presentedExtract };
}

export function foreignTokensFor(
  decisions: SignedDecisionRecord[],
  record: SignedDecisionRecord,
  rawFindings: readonly Finding[],
): string[] {
  const ref = record.claims.ref;
  const nonce = record.claims.nonce;
  const tokens = new Set<string>();
  const otherIds = new Set<string>();
  for (const other of decisions) {
    if (other === record) continue;
    if (typeof other.claims.ref === "string" && other.claims.ref !== ref) {
      tokens.add(other.claims.ref);
      otherIds.add(other.claims.ref);
    }
    if (typeof other.claims.nonce === "string" && other.claims.nonce !== nonce && other.claims.nonce !== ref) {
      tokens.add(other.claims.nonce);
      otherIds.add(other.claims.nonce);
    }
  }
  for (const f of rawFindings) {
    if (otherIds.has(f.id) && f.id !== ref && f.id !== nonce && typeof f.detail === "string" && f.detail.length > 0) {
      tokens.add(f.detail);
    }
  }
  return [...tokens].sort();
}

/**
 * Measured on base commit 6ded314 before any P0c code changes.
 * Used to verify valid-full byte equality, no-better-than-base invariant,
 * and no foreign ref/nonce/detail leakage.
 */
const BASE_SNAPSHOTS: Record<string, Record<string, BaseRefSnapshot>> = {
  "valid-full-whole": {
    "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unsigned)",
      "sha256": "005a7d8903a987abd8df595f0ff7621df9f2fbb8c01d0b3f893a27b22d01239e",
      "presentForeignTokens": [
        "1316a41a-3a6f-4a77-9ea2-605a70977eb9"
      ]
    },
    "1316a41a-3a6f-4a77-9ea2-605a70977eb9": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "252f119444271c17470c0b6f2eb340d59531ccf4286b4d99cb5a183202d445dc",
      "presentForeignTokens": [
        "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1"
      ]
    },
    "e643e682-ee6c-4b0c-b054-0630e0f6c704": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "352effe80cf3bbbf863e067cf40cd02a6e4a455914dccd0362d2a28a8cad866a",
      "presentForeignTokens": []
    },
    "099612c7-83e3-45a2-a201-efe48f44f3d5": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unsigned)",
      "sha256": "a3439e06c16fea313a5fd57e380ee895e8c98336b4ec2b969290b75cad12d207",
      "presentForeignTokens": []
    },
    "b96d69ca-1e59-462c-a226-7ff526a8ffca": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "efce3f310e20d6e26d6a1cf5fe084c18c718590554a93b87982d5e60437b6900",
      "presentForeignTokens": []
    },
    "ba3015ab-fabe-463b-8b09-dad2de80036c": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unsigned)",
      "sha256": "8fd98cd48f38f1d73417d43b97346fa5d6531e66b1aae04ef5326af793425cc0",
      "presentForeignTokens": []
    },
    "8012d938-68e1-4164-9753-cc182efdb21a": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "c4426589a9a21a17c3cdb9296bfe67759b4a9979d8d240494f477c66609fe6b7",
      "presentForeignTokens": []
    },
    "2caf3c34-6939-4b92-89c4-89f7a2b6f8bd": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "9c5d94a5070238826cc976b0bbe2f5834852055e819e5a4964b6896a1e4f26b1",
      "presentForeignTokens": []
    }
  },
  "valid-full-last-removed": {
    "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unsigned)",
      "sha256": "005a7d8903a987abd8df595f0ff7621df9f2fbb8c01d0b3f893a27b22d01239e",
      "presentForeignTokens": [
        "1316a41a-3a6f-4a77-9ea2-605a70977eb9"
      ]
    },
    "1316a41a-3a6f-4a77-9ea2-605a70977eb9": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "252f119444271c17470c0b6f2eb340d59531ccf4286b4d99cb5a183202d445dc",
      "presentForeignTokens": [
        "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1"
      ]
    },
    "e643e682-ee6c-4b0c-b054-0630e0f6c704": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "352effe80cf3bbbf863e067cf40cd02a6e4a455914dccd0362d2a28a8cad866a",
      "presentForeignTokens": []
    },
    "099612c7-83e3-45a2-a201-efe48f44f3d5": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unsigned)",
      "sha256": "a3439e06c16fea313a5fd57e380ee895e8c98336b4ec2b969290b75cad12d207",
      "presentForeignTokens": []
    },
    "b96d69ca-1e59-462c-a226-7ff526a8ffca": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "efce3f310e20d6e26d6a1cf5fe084c18c718590554a93b87982d5e60437b6900",
      "presentForeignTokens": []
    },
    "ba3015ab-fabe-463b-8b09-dad2de80036c": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unsigned)",
      "sha256": "8fd98cd48f38f1d73417d43b97346fa5d6531e66b1aae04ef5326af793425cc0",
      "presentForeignTokens": []
    },
    "8012d938-68e1-4164-9753-cc182efdb21a": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "c4426589a9a21a17c3cdb9296bfe67759b4a9979d8d240494f477c66609fe6b7",
      "presentForeignTokens": []
    }
  },
  "valid-full-fourth-removed": {
    "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unsigned)",
      "sha256": "005a7d8903a987abd8df595f0ff7621df9f2fbb8c01d0b3f893a27b22d01239e",
      "presentForeignTokens": [
        "1316a41a-3a6f-4a77-9ea2-605a70977eb9"
      ]
    },
    "1316a41a-3a6f-4a77-9ea2-605a70977eb9": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "252f119444271c17470c0b6f2eb340d59531ccf4286b4d99cb5a183202d445dc",
      "presentForeignTokens": [
        "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1"
      ]
    },
    "e643e682-ee6c-4b0c-b054-0630e0f6c704": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: same-party witness; extract unpinned)",
      "sha256": "352effe80cf3bbbf863e067cf40cd02a6e4a455914dccd0362d2a28a8cad866a",
      "presentForeignTokens": []
    },
    "b96d69ca-1e59-462c-a226-7ff526a8ffca": {
      "balanced": false,
      "code": "receipt-chain-break",
      "guarantee": "conditional",
      "summary": "audit: 1 finding(s) → FAIL",
      "sha256": "0258e7dd114cc038f9c16a152d7c2d8bf73aa41fcbbb07916687fb61230a471a",
      "presentForeignTokens": []
    },
    "ba3015ab-fabe-463b-8b09-dad2de80036c": {
      "balanced": false,
      "code": "receipt-chain-break",
      "guarantee": "conditional",
      "summary": "audit: 1 finding(s) → FAIL",
      "sha256": "1614dd9bb08a153ee44e1fb19cc7e7079efde6c23859b200fd003d96cdaf3373",
      "presentForeignTokens": [
        "b96d69ca-1e59-462c-a226-7ff526a8ffca"
      ]
    },
    "8012d938-68e1-4164-9753-cc182efdb21a": {
      "balanced": false,
      "code": "receipt-chain-break",
      "guarantee": "conditional",
      "summary": "audit: 1 finding(s) → FAIL",
      "sha256": "22ce78e3533d9d462564d260c0000d8f20399c15c0103fbb91f06759c035c02d",
      "presentForeignTokens": [
        "b96d69ca-1e59-462c-a226-7ff526a8ffca"
      ]
    },
    "2caf3c34-6939-4b92-89c4-89f7a2b6f8bd": {
      "balanced": false,
      "code": "receipt-chain-break",
      "guarantee": "conditional",
      "summary": "audit: 1 finding(s) → FAIL",
      "sha256": "ddb61a8867b1ac000c15e274c0352f8ebcd020a69392b1085d9ccb7c80638062",
      "presentForeignTokens": [
        "b96d69ca-1e59-462c-a226-7ff526a8ffca"
      ]
    }
  },
  "wrong-count-alone": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "bf964a9d4abbaff2bd15ffb8051e23b87bbf4639be33e160a7a3dda23716358c",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "69aa135a7a1cb4c36c00924e471238d3033b8d093e91c77e94c7d0512150184f",
      "presentForeignTokens": []
    }
  },
  "wrong-head-alone": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "bf964a9d4abbaff2bd15ffb8051e23b87bbf4639be33e160a7a3dda23716358c",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "69aa135a7a1cb4c36c00924e471238d3033b8d093e91c77e94c7d0512150184f",
      "presentForeignTokens": []
    }
  },
  "late-record-in-window": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "bf964a9d4abbaff2bd15ffb8051e23b87bbf4639be33e160a7a3dda23716358c",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "81f4025d9d8da74acd967ef4840201ce46cea09eb129b4e8b46a1c498b3b13d7",
      "presentForeignTokens": []
    }
  },
  "two-epoch-0-adjacent": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "bf964a9d4abbaff2bd15ffb8051e23b87bbf4639be33e160a7a3dda23716358c",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "286bd6acbce4d9c3d20b72c617599a502e7890d657e2e2aa3237623329389dd9",
      "presentForeignTokens": []
    }
  },
  "nonce-equals-epoch-0-count": {
    "epoch-0-count": {
      "balanced": false,
      "code": "checkpoint-total-mismatch",
      "guarantee": "conditional",
      "summary": "audit: 1 finding(s) → FAIL",
      "sha256": "aa40139f2601ae19c27a9e671f817c1c27283b6810f314949c7b378305c22cae",
      "presentForeignTokens": []
    }
  },
  "nonce-equals-extract": {
    "extract": {
      "balanced": false,
      "code": "extract-settlement-mismatch",
      "guarantee": "conditional",
      "summary": "audit: 1 finding(s) → FAIL",
      "sha256": "4bfa6799b162d2824d828bd8e9af15fcc8182899f2791a539e93bab093404a0e",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "d295789589e6556c97d0e56ceb247b6822442c068bbab04c09f0355a56a0c205",
      "presentForeignTokens": [
        "extract"
      ]
    }
  },
  "nonce-equals-epoch-0-window-coverage": {
    "epoch-0": {
      "balanced": false,
      "code": "window-coverage",
      "guarantee": "conditional",
      "summary": "audit: 1 finding(s) → FAIL",
      "sha256": "d910007a10b6fefc0790c0c7d70759f6f00940ae2d4a6532bef099ec771442d5",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "1b8256f80ae59be97573b0f06c0e91ec6c3cd182de7ce52d35b442fe2aa7e2c0",
      "presentForeignTokens": []
    }
  },
  "redacted-checkpoint-totals": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "bf964a9d4abbaff2bd15ffb8051e23b87bbf4639be33e160a7a3dda23716358c",
      "presentForeignTokens": []
    }
  },
  "result-record-no-extract-wrong-count": {
    "c1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unsigned)",
      "sha256": "86390642c176ee9a974a5d45c5facd66fe9293b01c804cc6086b6fc2098822dd",
      "presentForeignTokens": [
        "c2"
      ]
    },
    "s1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unsigned)",
      "sha256": "f2b31361432cc515e49d7ef7e03d5cbb64fcbb6cd648d4667c64de95b6fb67e4",
      "presentForeignTokens": [
        "c1",
        "c2"
      ]
    },
    "c2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unsigned)",
      "sha256": "b51b9d17f8fe6c4704ff9ab0c0500caff02bcfde5ff4e7165619d15665e28a10",
      "presentForeignTokens": [
        "c1"
      ]
    },
    "s2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unsigned)",
      "sha256": "d7645aa1f741532ef97f5fccd8f5ae1f9ec510a8a6b00b16e22f7b7331f16647",
      "presentForeignTokens": [
        "c1",
        "c2"
      ]
    }
  },
  "no-checkpoint": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "3b495b97f4da3fa224f36893111db3ed9310963fbae1126a5a0575310a98c08c",
      "presentForeignTokens": []
    }
  },
  "other-ref-and-refless-findings": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unsigned)",
      "sha256": "eb9530e186b46eacacdb8f44fe76bb751ef9d89b4c4f3407594612331acfd329",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": false,
      "code": "effect-mismatch",
      "guarantee": "conditional",
      "summary": "audit: 2 finding(s) → FAIL",
      "sha256": "552aa6420f2f9a9a1ec8d03e5d59aef2d12814e7c2c1af046d45460bfd6448f1",
      "presentForeignTokens": []
    }
  },
  "fault-2-tampered-row-caller-extract": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "a858f1a38ed152692ef1a6f616a3c50e19378b16f0a16b9908850a732e716b56",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "7ef671ea3eee2cd7cb2fb25333d75ba98aa53bbb9c4876646488ae78206aa8ef",
      "presentForeignTokens": []
    }
  },
  "ledger-row-removed-caller-extract": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: extract unpinned)",
      "sha256": "176d83f2e490b621a024737ad2b1781b5633516b4d5e4d160d4c9a539f8f45aa",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "7ef671ea3eee2cd7cb2fb25333d75ba98aa53bbb9c4876646488ae78206aa8ef",
      "presentForeignTokens": []
    }
  },
  "r2-receipt-stored-on-r1-outside-window": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "84cba2000f8c320fe059bce613ec750b4df7717ec22bd66b22c6e36fc64e321f",
      "presentForeignTokens": [
        "r2"
      ]
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "2aee6bd2ae795d0516f957a8716776caed89839506fd5f341c18e39050ca00c7",
      "presentForeignTokens": []
    }
  },
  "stored-receipt-empty-outside-window": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "9ef4c3b9832dfffea5238dac6355d1aad685ea26ba10424b133bef7137a44a6d",
      "presentForeignTokens": []
    }
  },
  "stored-receipt-non-array-effects": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness)",
      "sha256": "dc6159e46e79be451e4d17b753de1649abb6632a678504c85cee274337562f27",
      "presentForeignTokens": []
    }
  },
  "row-contradicts-own-stored-receipt": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "672ee02505c911518d45b8478676b345f0448f7842be5e21e91d00ce7d25ece9",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "69aa135a7a1cb4c36c00924e471238d3033b8d093e91c77e94c7d0512150184f",
      "presentForeignTokens": []
    }
  },
  "extract-carries-ref-twice-one-equal-one-not": {
    "r1": {
      "balanced": false,
      "code": "duplicate-ref",
      "guarantee": "conditional",
      "summary": "audit: 2 finding(s) → FAIL",
      "sha256": "6705da9beb8476f99a9fe082c7af5525c7b5303175328c5b802befc77defb40d",
      "presentForeignTokens": []
    }
  },
  "caller-extract-only-other-refs": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "ff7d0f7795b1351468570b295f7b59e04dc34ec9ce92c545604be2dadbec7221",
      "presentForeignTokens": []
    },
    "r2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "e3819e8430765d1ed2b501e83af74ed0b292f491cb1c71efc66708059405b396",
      "presentForeignTokens": []
    }
  },
  "third-party-receipt-pinned": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: audit window unstated; audit scope unstated)",
      "sha256": "a3cc937a762412f05096e27fe34bdfa36ab080d063179ec9195d37deb6a63a44",
      "presentForeignTokens": []
    }
  },
  "third-party-receipt-unpinned": {
    "r1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: third-party witness unpinned; extract unpinned)",
      "sha256": "a4dec3c7208977d22e9cfb746382b24684a56cc6eda43909bbf6eaa353f70e0f",
      "presentForeignTokens": []
    }
  },
  "result-record-call-row-contradicts-receipt": {
    "c1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "a4f587ec2e52f9457ebe839d5048be926ef320bfe558655375f5c71b2a4d834c",
      "presentForeignTokens": [
        "c2"
      ]
    },
    "s1": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "92cb4d4dcf1d4ecceb51e8a9e05031a52c8a39c8dda1d2eee60e66acfcd10081",
      "presentForeignTokens": [
        "c1",
        "c2"
      ]
    },
    "c2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "a93e54ff0116bbb9308902b08e3cf77622db0b87921a39c8ef3aebb0d28d855c",
      "presentForeignTokens": [
        "c1"
      ]
    },
    "s2": {
      "balanced": true,
      "code": null,
      "guarantee": "conditional",
      "summary": "audit: balanced (conditional: self witness; extract unpinned)",
      "sha256": "fa56fa88d4483462a0471decbd0b4036abe69b188794c8f9ae93f6420af4e1c0",
      "presentForeignTokens": [
        "c1",
        "c2"
      ]
    }
  }
};

describe("P0c: explain auditContext and per-effect extract check", () => {
  it("item 0 classifier: all 9 non-record codes return ref: null even when a record shares their id; 4 shared codes keep nonce reading", () => {
    const rec = (ref: string, nonce: string): SignedDecisionRecord =>
      signDecisionRecord(
        {
          decider: "verax-proxy",
          subject: TOOL,
          requestHash: sha256Canonical({ req: nonce }),
          policyHash: sha256Canonical({ policy: true }),
          decision: "allow",
          reasonCode: "allow",
          effectClass: TOOL,
          effectHash: sha256Canonical({ eff: ref }),
          inputsHash: null,
          prevRecordHash: null,
          timestampMs: 1_000,
          ref,
          nonce,
        } as never,
        KEY_R.privateKeyPem,
        KEY_R.publicKeyPem,
      );

    const item0Cases: Array<{ code: string; id: string }> = [
      { code: "checkpoint-total-mismatch", id: "epoch-0-count" },
      { code: "checkpoint-head-mismatch", id: "epoch-0-head" },
      { code: "checkpoint-totals-redacted", id: "epoch-0" },
      { code: "equivocation", id: "epoch-0" },
      { code: "malformed-prev-checkpoint-hash", id: "epoch-0" },
      { code: "malformed-chain-head-hash", id: "epoch-0" },
      { code: "retention-before-window-end", id: "epoch-0" },
      { code: "retention-short", id: "epoch-0" },
      { code: "extract-settlement-mismatch", id: "extract" },
    ];

    for (const c of item0Cases) {
      const r = rec(c.id, c.id);
      const readings = classifyAuditFindings([c], [r], [r], [{ ref: c.id }]);
      assert.deepEqual(
        readings[0],
        [{ by: "nonce", ref: null, records: [] }],
        `${c.code} (${c.id}) must give a single ref: null reading`,
      );
    }

    const sharedCodes = [
      "window-coverage",
      "issuer-key-mismatch",
      "carried-key-mismatch",
      "classic-key-role-mismatch",
    ];
    for (const code of sharedCodes) {
      const r = rec("epoch-0", "epoch-0");
      const readings = classifyAuditFindings([{ code, id: "epoch-0" }], [r], [r], [{ ref: "epoch-0" }]);
      assert.equal(readings[0]!.length, 1, code);
      assert.equal(readings[0]![0]!.ref, "epoch-0", `${code} must still match record with nonce epoch-0`);
      assert.deepEqual(readings[0]![0]!.records, [r], code);
    }
  });

  it("valid-full whole: every answer equals base byte-for-byte, auditContext absent (green pin)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-vf-whole-", async (dir) => {
      copyValidFull(dir);
      const fl = new FileLedger(dir);
      try {
        const decs = await fl.decisions();
        assert.equal(decs.length, 8);
        for (const d of decs) {
          const ref = d.claims.ref!;
          const res = await explain(fl, ref, VALID_FULL_OPTS);
          assert.equal(res.balanced, true, ref);
          assert.equal("auditContext" in res.finding, false, `${ref} must not have auditContext`);
          const base = BASE_SNAPSHOTS["valid-full-whole"]?.[ref];
          assert.ok(base, `missing base snapshot for valid-full-whole/${ref}`);
          assert.equal(sha256Text(JSON.stringify(res)), base.sha256, `${ref} must match base byte-for-byte`);
        }
      } finally {
        fl.close();
      }
    });
  });

  it("valid-full last decision removed: all 7 refs balanced, list 3 findings, summary names 3 more", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-vf-last-", async (dir) => {
      copyValidFull(dir);
      const decs = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      writeJsonl(join(dir, "decisions.jsonl"), decs.slice(0, -1));
      const fl = new FileLedger(dir);
      try {
        const left = await fl.decisions();
        assert.equal(left.length, 7);
        for (const d of left) {
          const ref = d.claims.ref!;
          const res = await explain(fl, ref, VALID_FULL_OPTS);
          assert.equal(res.balanced, true, ref);
          assert.equal(res.finding.code, null, ref);
          assert.deepEqual(res.finding.auditContext, {
            findings: [
              { code: "checkpoint-total-mismatch", id: "epoch-0" },
              { code: "checkpoint-total-mismatch", id: "epoch-0-count" },
              { code: "checkpoint-head-mismatch", id: "epoch-0-head" },
            ],
            warnings: [],
          });
          assert.ok(
            res.finding.summary.endsWith("; 3 more finding(s) about the ledger"),
            `${ref}: ${res.finding.summary}`,
          );
        }
      } finally {
        fl.close();
      }
    });
  });

  it("valid-full fourth decision removed: all 7 list 2 findings; 3 before gap stay balanced, 4 after keep receipt-chain-break", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-vf-fourth-", async (dir) => {
      copyValidFull(dir);
      const decs = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      decs.splice(3, 1);
      writeJsonl(join(dir, "decisions.jsonl"), decs);
      const fl = new FileLedger(dir);
      try {
        const left = await fl.decisions();
        assert.equal(left.length, 7);
        for (let i = 0; i < left.length; i += 1) {
          const ref = left[i]!.claims.ref!;
          const res = await explain(fl, ref, VALID_FULL_OPTS);
          assert.deepEqual(res.finding.auditContext, {
            findings: [
              { code: "checkpoint-total-mismatch", id: "epoch-0" },
              { code: "checkpoint-total-mismatch", id: "epoch-0-count" },
            ],
            warnings: [],
          });
          if (i < 3) {
            assert.equal(res.balanced, true, `before gap ${i} (${ref})`);
            assert.equal(res.finding.code, null, ref);
            assert.ok(
              res.finding.summary.endsWith("; 2 more finding(s) about the ledger"),
              `${ref}: ${res.finding.summary}`,
            );
          } else {
            assert.equal(res.balanced, false, `after gap ${i} (${ref})`);
            assert.equal(res.finding.code, "receipt-chain-break", ref);
            assert.doesNotMatch(res.finding.summary, /more finding\(s\) about the ledger/, ref);
          }
        }
      } finally {
        fl.close();
      }
    });
  });

  it("checkpoint with wrong count alone and wrong head alone: listed as epoch-0-count and epoch-0-head", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-count-head-", async (work) => {
      const countDir = join(work, "count");
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 1_100);
      writeCustomLedger(
        countDir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
        ],
        [r1, r2],
        { storeReceipts: true, modifyCheckpoint: (claims) => ({ ...claims, receiptCount: 9 }) },
      );
      const flCount = new FileLedger(countDir);
      try {
        const res = await explain(flCount, "r1", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.deepEqual(res.finding.auditContext, {
          findings: [{ code: "checkpoint-total-mismatch", id: "epoch-0-count" }],
          warnings: [],
        });
        assert.ok(res.finding.summary.endsWith("; 1 more finding(s) about the ledger"), res.finding.summary);
      } finally {
        flCount.close();
      }

      const headDir = join(work, "head");
      writeCustomLedger(
        headDir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
        ],
        [r1, r2],
        { storeReceipts: true, modifyCheckpoint: (claims) => ({ ...claims, chainHeadHash: "0".repeat(64) }) },
      );
      const flHead = new FileLedger(headDir);
      try {
        const res = await explain(flHead, "r1", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.deepEqual(res.finding.auditContext, {
          findings: [{ code: "checkpoint-head-mismatch", id: "epoch-0-head" }],
          warnings: [],
        });
        assert.ok(res.finding.summary.endsWith("; 1 more finding(s) about the ledger"), res.finding.summary);
      } finally {
        flHead.close();
      }
    });
  });

  it("record appended after checkpoint with time inside window: verify passes, both refs balanced, findings listed", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-late-", async (dir) => {
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "deny", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "deny", ts: 1_000 },
        ],
        [],
        { withCheckpoint: false },
      );
      const cp = signCheckpoint(
        buildCheckpointClaims(0, [built.decisions[0]!], 0, 5_000, null, totalsFromDecisionRecords, decisionRecordHash),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);

      const verified = await verifyLedger(dir, {
        publicKeyPem: KEY_R.publicKeyPem,
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      assert.equal(verified.ok, true, verified.problems.join("; "));

      const fl = new FileLedger(dir);
      try {
        for (const ref of ["r1", "r2"]) {
          const res = await explain(fl, ref, PINNED_OPTS);
          assert.equal(res.balanced, true, ref);
          assert.deepEqual(res.finding.auditContext, {
            findings: [
              { code: "checkpoint-total-mismatch", id: "epoch-0" },
              { code: "checkpoint-total-mismatch", id: "epoch-0-count" },
              { code: "checkpoint-head-mismatch", id: "epoch-0-head" },
            ],
            warnings: [],
          });
          assert.ok(res.finding.summary.endsWith("; 3 more finding(s) about the ledger"), res.finding.summary);
        }
      } finally {
        fl.close();
      }
    });
  });

  it("two checkpoints of epoch 0 with adjacent windows: findings listed, charged to neither record", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-equiv-", async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2 = makeRow("r2", 2_000);
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "n2", decision: "allow", ts: 2_000 },
        ],
        [r1, r2],
        { storeReceipts: true, withCheckpoint: false },
      );
      const cpA = signCheckpoint(
        buildCheckpointClaims(0, [built.decisions[0]!], 0, 1_500, null, totalsFromDecisionRecords, decisionRecordHash),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      const cpB = signCheckpoint(
        buildCheckpointClaims(0, [built.decisions[1]!], 1_500, 3_000, null, totalsFromDecisionRecords, decisionRecordHash),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(dir, "checkpoints.jsonl"), [cpA, cpB]);

      const fl = new FileLedger(dir);
      try {
        for (const ref of ["r1", "r2"]) {
          const res = await explain(fl, ref, PINNED_OPTS);
          assert.equal(res.balanced, true, ref);
          assert.equal(res.finding.code, null, ref);
          assert.deepEqual(res.finding.auditContext, {
            findings: [
              { code: "checkpoint-total-mismatch", id: "checkpoint-chain-1" },
              { code: "window-coverage", id: "epoch-0" },
              { code: "equivocation", id: "epoch-0" },
            ],
            warnings: [],
          });
          assert.ok(res.finding.summary.endsWith("; 3 more finding(s) about the ledger"), res.finding.summary);
        }
      } finally {
        fl.close();
      }
    });
  });

  it("nonce collisions: epoch-0-count and extract stay balanced; real epoch-0 window-coverage stays charged (pin)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-nonce-col-", async (work) => {
      const d1 = join(work, "count");
      writeCustomLedger(
        d1,
        [{ ref: "epoch-0-count", nonce: "epoch-0-count", decision: "allow", ts: 1_000 }],
        [makeRow("epoch-0-count", 1_000)],
        { storeReceipts: true, modifyCheckpoint: (claims) => ({ ...claims, receiptCount: 9 }) },
      );
      const fl1 = new FileLedger(d1);
      try {
        const res = await explain(fl1, "epoch-0-count", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.equal(res.finding.code, null);
        assert.deepEqual(res.finding.auditContext, {
          findings: [{ code: "checkpoint-total-mismatch", id: "epoch-0-count" }],
          warnings: [],
        });
      } finally {
        fl1.close();
      }

      const d2 = join(work, "extract");
      writeCustomLedger(
        d2,
        [
          { ref: "extract", nonce: "extract", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "r2", decision: "allow", ts: 1_100 },
        ],
        [makeRow("extract", 1_000), makeRow("r2", 1_100)],
        { storeReceipts: true },
      );
      const fl2 = new FileLedger(d2);
      try {
        const res = await explain(fl2, "extract", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.notEqual(res.finding.code, "extract-settlement-mismatch");
        assert.equal("auditContext" in res.finding, false);
      } finally {
        fl2.close();
      }

      const d3 = join(work, "win");
      const built3 = writeCustomLedger(
        d3,
        [
          { ref: "epoch-0", nonce: "epoch-0", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "r2", decision: "allow", ts: 8_000 },
        ],
        [makeRow("epoch-0", 1_000), makeRow("r2", 8_000)],
        { storeReceipts: true, withCheckpoint: false },
      );
      const cp3 = signCheckpoint(
        buildCheckpointClaims(
          0,
          [built3.decisions[1]!],
          5_000,
          10_000,
          null,
          totalsFromDecisionRecords,
          decisionRecordHash,
        ),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(d3, "checkpoints.jsonl"), [cp3]);
      const fl3 = new FileLedger(d3);
      try {
        const res = await explain(fl3, "epoch-0", PINNED_OPTS);
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "window-coverage");
      } finally {
        fl3.close();
      }
    });
  });

  it("checkpoint with totals: null puts checkpoint-totals-redacted in auditContext.warnings and adds no finding to summary", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-redacted-", async (dir) => {
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [makeRow("r1", 1_000)],
        { storeReceipts: true, modifyCheckpoint: (claims) => redactCheckpointTotals(claims) },
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r1", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.deepEqual(res.finding.auditContext, {
          findings: [],
          warnings: [{ code: "checkpoint-totals-redacted", id: "epoch-0" }],
        });
        assert.doesNotMatch(res.finding.summary, /more finding\(s\) about the ledger/);
      } finally {
        fl.close();
      }
    });
  });

  it("valid result record without stored extract and wrong checkpoint count: balanced and count finding listed", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-res-count-", async (dir) => {
      await writeEx2Ledger(dir);
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl")).map(({ receipt: _r, ...rest }) => rest);
      writeJsonl(join(dir, "effects.jsonl"), effects);
      const decs = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      const baseClaims = buildCheckpointClaims(0, decs, 0, 5_000, null, totalsFromDecisionRecords, decisionRecordHash);
      const cp = signCheckpoint({ ...baseClaims, receiptCount: 99 }, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);

      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "s1", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.equal(res.finding.code, null);
        assert.deepEqual(res.finding.auditContext, {
          findings: [{ code: "checkpoint-total-mismatch", id: "epoch-0-count" }],
          warnings: [],
        });
        assert.ok(res.finding.summary.endsWith("; 1 more finding(s) about the ledger"), res.finding.summary);
      } finally {
        fl.close();
      }
    });
  });

  it("no checkpoint at all: window-coverage stays in notApplicable and auditContext is absent (green pin)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-nocp-", async (dir) => {
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [makeRow("r1", 1_000)],
        { storeReceipts: true, withCheckpoint: false },
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r1", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.deepEqual(res.finding.notApplicable, ["window-coverage"]);
        assert.equal("auditContext" in res.finding, false);
      } finally {
        fl.close();
      }
    });
  });

  it("another record's nonce that is no text is not carried into auditContext", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    for (const nonce of [{ ref: "r2", detail: "OTHERDETAIL" }, ["OTHERDETAIL"], 771_177]) {
      await withTempDir("verax-p0c-nonce-", async (dir) => {
        const { decisions } = writeCustomLedger(
          dir,
          [
            { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
            { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
          ],
          [makeRow("r1", 1_000), makeRow("r2", 1_100)],
          { withCheckpoint: false },
        );
        const changed = structuredClone(decisions[1]!) as unknown as { claims: { nonce: unknown } };
        changed.claims.nonce = nonce;
        writeJsonl(join(dir, "decisions.jsonl"), [decisions[0]!, changed]);
        const fl = new FileLedger(dir);
        try {
          const res = await explain(fl, "r1", PINNED_OPTS);
          const text = JSON.stringify(res.finding);
          assert.ok(res.finding.auditContext?.findings.some((f) => f.id === "unnamed-record"), text);
          assert.equal(/OTHERDETAIL|771177|"r2"/.test(text), false, text);
          for (const f of [...(res.finding.auditContext?.findings ?? []), ...(res.finding.auditContext?.warnings ?? [])]) {
            assert.equal(typeof f.id, "string", text);
          }
        } finally {
          fl.close();
        }
      });
    }
  });

  it("an extract row whose ref is no text gives auditContext no raw id", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-row-ref-", async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [r1], { withCheckpoint: false });
      const fl = new FileLedger(dir);
      try {
        // Outside the extract window, so the audit names the row by its ref.
        const extract = structuredClone(signExtract([r1], 0, 5_000)) as unknown as { body: { effects: unknown[] } };
        extract.body.effects.push({ ...makeRow("x", 9_000), ref: 771_177 });
        const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: extract as unknown as SignedEffectExtract });
        const text = JSON.stringify(res.finding);
        assert.ok(res.finding.auditContext?.findings.some((f) => f.id === "unnamed-record"), text);
        assert.equal(text.includes("771177"), false, text);
      } finally {
        fl.close();
      }
    });
  });

  it("a finding about another ref is not listed, one about a record without a ref is listed unnamed, and neither leaks a ref, nonce or detail", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-other-ref-", async (dir) => {
      const r1 = makeRow("r1", 1_000);
      const r2Bad = makeRow("r2", 8_000, { effectHash: "f".repeat(64) });
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "r2", nonce: "other-secret-nonce-r2", decision: "allow", ts: 8_000 },
          { ref: null, nonce: "other-secret-nonce-refless", decision: "deny", ts: 9_000 },
        ],
        [r1, r2Bad],
        { storeReceipts: false, withCheckpoint: false },
      );
      const cp = signCheckpoint(
        buildCheckpointClaims(
          0,
          [built.decisions[0]!],
          0,
          5_000,
          null,
          totalsFromDecisionRecords,
          decisionRecordHash,
        ),
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r1", PINNED_OPTS);
        assert.equal(res.balanced, true);
        // No ref can be asked for that record, so no other answer shows its finding.
        assert.deepEqual(res.finding.auditContext, {
          findings: [{ code: "window-coverage", id: "unnamed-record" }],
          warnings: [],
        });
        const text = JSON.stringify(res);
        assert.equal(text.includes("other-secret-nonce-r2"), false);
        assert.equal(text.includes("other-secret-nonce-refless"), false);
        assert.equal(text.includes("r2"), false);
      } finally {
        fl.close();
      }
    });
  });

  describe("item 3: extract compared against the explained effect's ledger row", () => {
    it("fault 2: tampered ledger row of r1 with original caller extract is extract-settlement-mismatch for r1, balanced for r2", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-fault2-", async (dir) => {
        const r1Good = makeRow("r1", 1_000);
        const r2Good = makeRow("r2", 1_100);
        const r1Bad = makeRow("r1", 1_000, { effectHash: "0".repeat(64) });
        const callerExtract = signExtract([r1Good, r2Good], 0, 5_000);
        writeCustomLedger(
          dir,
          [
            { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
            { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
          ],
          [r1Bad, r2Good],
          { storeReceipts: false },
        );
        const fl = new FileLedger(dir);
        try {
          const res1 = await explain(fl, "r1", { ...PINNED_OPTS, extract: callerExtract });
          assert.equal(res1.balanced, false);
          assert.equal(res1.finding.code, "extract-settlement-mismatch");
          assert.ok(res1.finding.detail?.includes("r1"), res1.finding.detail ?? "");
          assert.equal(res1.finding.summary, "audit: 1 finding(s) → FAIL");
          assert.equal("auditContext" in res1.finding, false);

          const res2 = await explain(fl, "r2", { ...PINNED_OPTS, extract: callerExtract });
          assert.equal(res2.balanced, true);
          assert.equal(res2.finding.code, null);
        } finally {
          fl.close();
        }
      });
    });

    it("ledger row of r1 removed with original caller extract: extract-settlement-mismatch", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-removed-row-", async (dir) => {
        const r1Good = makeRow("r1", 1_000);
        const r2Good = makeRow("r2", 1_100);
        const callerExtract = signExtract([r1Good, r2Good], 0, 5_000);
        writeCustomLedger(
          dir,
          [
            { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
            { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
          ],
          [r2Good],
          { storeReceipts: false },
        );
        const fl = new FileLedger(dir);
        try {
          const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: callerExtract });
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "extract-settlement-mismatch");
          assert.ok(res.finding.detail?.includes("r1"), res.finding.detail ?? "");
          assert.equal(res.finding.summary, "audit: 1 finding(s) → FAIL");
        } finally {
          fl.close();
        }
      });
    });

    it("receipt of r2 stored on row of r1 with r1 outside its window: mismatch; same extract as caller extract: silent", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-r2-on-r1-", async (dir) => {
        const r1 = makeRow("r1", 1_000);
        const r2 = makeRow("r2", 500_000);
        const otherOnly = signExtract([r2], 500_000, 500_001);
        writeCustomLedger(
          dir,
          [
            { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
            { ref: "r2", nonce: "n2", decision: "allow", ts: 500_000 },
          ],
          [r1, r2],
          { storeReceipts: false, checkpointStartMs: 0, checkpointEndMs: 1_000_000 },
        );

        const flCaller = new FileLedger(dir);
        try {
          const callerRes = await explain(flCaller, "r1", { ...PINNED_OPTS, extract: otherOnly });
          assert.equal(callerRes.balanced, true);
          assert.equal(callerRes.finding.code, null);
        } finally {
          flCaller.close();
        }

        const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        effects[0]!.receipt = otherOnly;
        writeJsonl(join(dir, "effects.jsonl"), effects);

        const flStored = new FileLedger(dir);
        try {
          const storedRes = await explain(flStored, "r1", PINNED_OPTS);
          assert.equal(storedRes.balanced, false);
          assert.equal(storedRes.finding.code, "extract-settlement-mismatch");
          assert.ok(storedRes.finding.detail?.includes("r1"), storedRes.finding.detail ?? "");
          assert.equal(storedRes.finding.summary, "audit: 1 finding(s) → FAIL");
        } finally {
          flStored.close();
        }
      });
    });

    it("stored receipt with no row and stored receipt with non-array effects: not balanced, no throw", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-empty-nonarray-", async (work) => {
        const dEmpty = join(work, "empty");
        const r1 = makeRow("r1", 1_000);
        writeCustomLedger(dEmpty, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [r1], {
          storeReceipts: false,
        });
        const effEmpty = readJsonl<LedgerEffect>(join(dEmpty, "effects.jsonl"));
        effEmpty[0]!.receipt = signExtract([], 500_000, 500_001);
        writeJsonl(join(dEmpty, "effects.jsonl"), effEmpty);
        const flEmpty = new FileLedger(dEmpty);
        try {
          const res = await explain(flEmpty, "r1", PINNED_OPTS);
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "extract-settlement-mismatch");
          assert.ok(res.finding.detail?.includes("r1"), res.finding.detail ?? "");
        } finally {
          flEmpty.close();
        }

        for (const bad of ["not-an-array", null, 42, {}]) {
          const dBad = join(work, `bad-${String(bad)}`);
          writeCustomLedger(dBad, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [r1], {
            storeReceipts: true,
          });
          const effBad = readJsonl<LedgerEffect>(join(dBad, "effects.jsonl"));
          (effBad[0]!.receipt as unknown as { body: { effects: unknown } }).body.effects = bad;
          writeJsonl(join(dBad, "effects.jsonl"), effBad);
          const flBad = new FileLedger(dBad);
          try {
            const res = await explain(flBad, "r1", PINNED_OPTS);
            assert.equal(res.balanced, false, `bad=${String(bad)}`);
          } finally {
            flBad.close();
          }
        }
      });
    });

    it("row contradicting its own stored receipt is extract-settlement-mismatch", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-own-receipt-", async (dir) => {
        writeCustomLedger(
          dir,
          [
            { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
            { ref: "r2", nonce: "n2", decision: "allow", ts: 1_100 },
          ],
          [makeRow("r1", 1_000), makeRow("r2", 1_100)],
          { storeReceipts: true },
        );
        const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        effects[0]!.row.effectHash = "0".repeat(64);
        writeJsonl(join(dir, "effects.jsonl"), effects);
        const fl = new FileLedger(dir);
        try {
          const res = await explain(fl, "r1", PINNED_OPTS);
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "extract-settlement-mismatch");
          assert.ok(res.finding.detail?.includes("r1"), res.finding.detail ?? "");
        } finally {
          fl.close();
        }
      });
    });

    it("every compared field changed one at a time matches Cedulon's own answer for that one row and extract", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-fields-", async (work) => {
        const goodRow = makeRow("r1", 1_000);
        const goodExtract = signExtract([goodRow], 0, 5_000);
        const variants: Array<{
          name: string;
          ledgerRow: EffectRow;
          extract: SignedEffectExtract;
          asCaller: boolean;
        }> = [
          {
            name: "effectHash",
            ledgerRow: { ...goodRow, effectHash: "0".repeat(64) },
            extract: goodExtract,
            asCaller: true,
          },
          {
            name: "effectClass",
            ledgerRow: { ...goodRow, effectClass: "other.tool" },
            extract: goodExtract,
            asCaller: true,
          },
          {
            name: "timestampMs",
            ledgerRow: { ...goodRow, timestampMs: 1_001 },
            extract: goodExtract,
            asCaller: true,
          },
          {
            name: "ref",
            ledgerRow: { ...goodRow, ref: "other-ref" },
            extract: goodExtract,
            asCaller: true,
          },
          {
            name: "ref-on-stored-receipt",
            ledgerRow: goodRow,
            extract: signExtract([{ ...goodRow, ref: "other-ref", timestampMs: 500_000 }], 500_000, 500_001),
            asCaller: false,
          },
          {
            name: "uncompared-actor",
            ledgerRow: { ...goodRow, actor: "different-actor" } as EffectRow,
            extract: goodExtract,
            asCaller: true,
          },
        ];

        for (const v of variants) {
          const d = join(work, v.name);
          const built = writeCustomLedger(
            d,
            [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
            [v.ledgerRow],
            { storeReceipts: false },
          );
          if (!v.asCaller) {
            const effects = readJsonl<LedgerEffect>(join(d, "effects.jsonl"));
            effects[0]!.receipt = v.extract;
            writeJsonl(join(d, "effects.jsonl"), effects);
          }

          const cedulon = audit({
            receipts: built.decisions,
            checkpoints: built.checkpoints,
            settlements: [v.ledgerRow],
            extract: v.extract,
            profile: DECISION_PROFILE,
            issuerTrust: { publicKeyPem: [KEY_R.publicKeyPem, KEY_W.publicKeyPem] },
          });
          const cedulonMismatch = cedulon.findings.some((f) => f.code === "extract-settlement-mismatch");

          const fl = new FileLedger(d);
          try {
            const res = await explain(fl, "r1", v.asCaller ? { ...PINNED_OPTS, extract: v.extract } : PINNED_OPTS);
            const explainMismatch = res.finding.code === "extract-settlement-mismatch";
            assert.equal(
              explainMismatch,
              cedulonMismatch,
              `${v.name}: explainMismatch=${explainMismatch} vs cedulonMismatch=${cedulonMismatch} (code=${res.finding.code})`,
            );
          } finally {
            fl.close();
          }
        }
      });
    });

    it("extract carrying ref twice (once equal, once not): not reported by item 3; Cedulon reports duplicate-ref", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-twice-", async (dir) => {
        const r1Good = makeRow("r1", 1_000);
        const r1Alt = makeRow("r1", 1_000, { effectHash: "0".repeat(64) });
        const ext = signExtract([r1Good, r1Alt], 0, 5_000);
        writeCustomLedger(
          dir,
          [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
          [r1Good],
          { storeReceipts: false },
        );

        const flCaller = new FileLedger(dir);
        try {
          const res = await explain(flCaller, "r1", { ...PINNED_OPTS, extract: ext });
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "duplicate-ref");
          // Cedulon reports duplicate-ref + effect-without-decision (2 findings), not 3 from item 3.
          assert.equal(res.finding.summary, "audit: 2 finding(s) → FAIL");
        } finally {
          flCaller.close();
        }

        const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        effects[0]!.receipt = ext;
        writeJsonl(join(dir, "effects.jsonl"), effects);
        const flStored = new FileLedger(dir);
        try {
          const res = await explain(flStored, "r1", PINNED_OPTS);
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "duplicate-ref");
          assert.equal(res.finding.summary, "audit: 2 finding(s) → FAIL");
        } finally {
          flStored.close();
        }
      });
    });

    it("sound third-party receipt, pinned and unpinned: no mismatch (green pin)", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-tp-", async (dir) => {
        writeCustomLedger(
          dir,
          [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
          [makeRow("r1", 1_000)],
          { storeReceipts: true, witnessClass: "third-party", receiptSigner: KEY_TP },
        );
        const fl = new FileLedger(dir);
        try {
          const pinned = await explain(fl, "r1", {
            ...PINNED_OPTS,
            thirdPartyTrust: { publicKeyPem: KEY_TP.publicKeyPem, party: "vendor", independent: true },
          });
          assert.equal(pinned.balanced, true);
          assert.equal(pinned.finding.code, null);
          assert.equal("auditContext" in pinned.finding, false);

          const unpinned = await explain(fl, "r1", PINNED_OPTS);
          assert.equal(unpinned.balanced, true);
          assert.equal(unpinned.finding.code, null);
          assert.equal("auditContext" in unpinned.finding, false);
        } finally {
          fl.close();
        }
      });
    });

    it("caller's extract with rows that are no objects: an answer, not a throw (red on 6ded314)", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-caller-rows-", async (dir) => {
        const r1 = makeRow("r1", 1_000);
        writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [r1], { storeReceipts: true });
        const withRows = (rows: unknown[]): SignedEffectExtract => {
          const extract = structuredClone(signExtract([r1], 0, 5_000)) as unknown as { body: { effects: unknown[] } };
          extract.body.effects = rows;
          return extract as unknown as SignedEffectExtract;
        };
        const fl = new FileLedger(dir);
        try {
          // The audit reads none of these, so it checked nothing: never balanced.
          for (const rows of [[null], [5, "x", null], [undefined, []], [null, r1], [null, { ref: "r1" }]]) {
            const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: withRows(rows) });
            assert.equal(res.balanced, false, JSON.stringify(rows));
            assert.equal(res.finding.code, "presented-object-malformed", JSON.stringify(rows));
            assert.equal(res.trustRoot.issuerMatches, null, JSON.stringify(rows));
            assert.match(res.finding.detail ?? "", /no report could be computed/);
            assert.match(res.finding.summary, /FAIL/);
            assert.equal("auditContext" in res.finding, false, JSON.stringify(res.finding));
          }
          for (const extract of [{}, withRows("text" as never)]) {
            const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: extract as SignedEffectExtract });
            assert.equal(res.balanced, false);
            assert.equal(res.finding.code, "presented-object-malformed");
          }
        } finally {
          fl.close();
        }
      });
    });

    it("a stored receipt the audit cannot read does not hide a record signed by another key", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-unread-receipt-", async (dir) => {
        const r1 = makeRow("r1", 1_000);
        const { decisions } = writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [r1], {
          storeReceipts: true,
          withCheckpoint: false,
        });
        writeJsonl(join(dir, "decisions.jsonl"), [
          signDecisionRecord(decisions[0]!.claims, KEY_X.privateKeyPem, KEY_X.publicKeyPem),
        ]);
        const ask = async () => {
          const fl = new FileLedger(dir);
          try {
            return await explain(fl, "r1", PINNED_OPTS);
          } finally {
            fl.close();
          }
        };
        const readable = await ask();
        assert.equal(readable.balanced, false);
        assert.equal(readable.trustRoot.issuerMatches, false);

        const rows = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        (rows[0]!.receipt as unknown as { body: { effects: unknown[] } }).body.effects = [null, rows[0]!.row];
        writeJsonl(join(dir, "effects.jsonl"), rows);
        const unread = await ask();
        assert.equal(unread.balanced, false);
        assert.equal(unread.finding.code, "presented-object-malformed");
        assert.notEqual(unread.trustRoot.issuerMatches, true);
      });
    });

    it("an extract whose body the audit refuses hides no changed effect", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-skipped-", async (dir) => {
        const changed = makeRow("r1", 1_000, { effectHash: "0".repeat(64) });
        writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [changed]);
        const fl = new FileLedger(dir);
        try {
          assert.equal((await explain(fl, "r1", PINNED_OPTS)).balanced, false);
          for (const extract of [{ body: {} }, { body: { effects: null } }]) {
            const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: extract as unknown as SignedEffectExtract });
            assert.equal(res.balanced, false, JSON.stringify(extract));
            assert.equal(res.finding.code, "settlement-comparison-skipped", JSON.stringify(extract));
            assert.match(res.finding.detail ?? "", /were not reconciled/);
            assert.equal(res.trustRoot.issuerMatches, true);
            assert.match(res.finding.summary, /1 finding\(s\) → FAIL/);
          }
        } finally {
          fl.close();
        }
      });
    });

    it("an audit that could not run is one finding, also for a record whose nonce is its id", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      for (const nonce of ["n1", "input"]) {
        await withTempDir("verax-p0c-input-", async (dir) => {
          const { decisions } = writeCustomLedger(
            dir,
            [
              { ref: "r0", nonce: "n0", decision: "deny", ts: 900 },
              { ref: "r1", nonce, decision: "allow", ts: 1_000 },
            ],
            [makeRow("r1", 1_000)],
            { withCheckpoint: false },
          );
          const ask = async () => {
            const fl = new FileLedger(dir);
            try {
              return await explain(fl, "r1", { ...PINNED_OPTS, extract: {} as SignedEffectExtract });
            } finally {
              fl.close();
            }
          };
          const whole = await ask();
          assert.equal(whole.finding.code, "presented-object-malformed", nonce);
          assert.match(whole.finding.summary, /1 finding\(s\) → FAIL/, nonce);
          // The broken chain is a second one.
          writeJsonl(join(dir, "decisions.jsonl"), decisions.slice(1));
          const broken = await ask();
          assert.equal(broken.finding.code, "receipt-chain-break", nonce);
          assert.match(broken.finding.summary, /2 finding\(s\) → FAIL/, nonce);
          assert.deepEqual(broken.finding.auditContext?.findings, [{ code: "presented-object-malformed", id: "input" }], nonce);
        });
      }
    });

    it("a tool named duplicate-effect has an effect like any other", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-tool-name-", async (work) => {
        const row = makeRow("r1", 1_000, { effectClass: "duplicate-effect" });
        const spec: DecisionSpec = { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000, effectClass: "duplicate-effect" };
        const ask = async (name: string, rows: EffectRow[]) => {
          const dir = join(work, name);
          writeCustomLedger(dir, [spec], rows);
          const fl = new FileLedger(dir);
          try {
            return await explain(fl, "r1", { ...PINNED_OPTS, extract: signExtract([row], 0, 5_000) });
          } finally {
            fl.close();
          }
        };
        const sound = await ask("sound", [row]);
        assert.equal(sound.effect?.row.effectHash, row.effectHash);
        assert.notEqual(sound.finding.code, "extract-settlement-mismatch");
        for (const [name, rows] of [["removed", []], ["changed", [{ ...row, effectHash: "0".repeat(64) }]]] as const) {
          const res = await ask(name, [...rows]);
          assert.equal(res.balanced, false, name);
          if (name === "removed") assert.equal(res.effect, null);
        }
        assert.equal((await ask("removed-2", [])).finding.code, "extract-settlement-mismatch");
      });
    });

    it("a result record is held to the effect the answer shows, wherever another row of the call stands", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-result-hash-", async (dir) => {
        await writeEx2Ledger(dir);
        const rows = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        const c1 = rows.find((e) => e.row.ref === "c1")!;
        const forged = { ...c1, resultHash: "0".repeat(64) };
        const extract = signExtract([c1.row], 0, 5_000);
        const ask = async (effects: LedgerEffect[], presented: boolean) => {
          writeJsonl(join(dir, "effects.jsonl"), effects);
          const fl = new FileLedger(dir);
          try {
            return await explain(fl, "s1", { ...PINNED_OPTS, ...(presented ? { extract } : {}) });
          } finally {
            fl.close();
          }
        };
        for (const presented of [false, true]) {
          const sound = await ask(rows, presented);
          assert.equal(sound.balanced, true);
          assert.equal(sound.effect?.resultHash, sound.record.claims.requestHash);
          for (const [name, effects] of [
            ["before", [forged, ...rows]],
            ["after", [...rows, forged]],
            ["alone", [forged, ...rows.filter((e) => e !== c1)]],
          ] as const) {
            const res = await ask([...effects], presented);
            assert.equal(res.balanced, false, `${name} ${presented}`);
            assert.equal(res.finding.code, "result-record-mismatch", `${name} ${presented}`);
          }
        }
        const otherClass = { ...c1, row: { ...c1.row, effectClass: "other.read" } };
        const res = await ask([...rows, otherClass], false);
        assert.equal(res.balanced, false);
        assert.equal(res.finding.code, "result-record-mismatch");
      });
    });

    it("a refused second effect keeps its own result hash and changes no result record's answer", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-refused-hash-", async (dir) => {
        await writeEx2Ledger(dir);
        const fl = new FileLedger(dir);
        try {
          const c1 = (await fl.effects()).find((e) => e.row.ref === "c1")!;
          await assert.rejects(fl.appendEffect(c1.row, "self", "0".repeat(64)), /duplicate-effect:c1/);
          const refused = (await fl.effects()).at(-1)!;
          assert.equal(refused.row.effectClass, "duplicate-effect");
          assert.equal(refused.resultHash, "0".repeat(64));
          const res = await explain(fl, "s1", PINNED_OPTS);
          assert.notEqual(res.finding.code, "result-record-mismatch");
          assert.equal(res.balanced, true);
          assert.equal(res.effect?.resultHash, c1.resultHash);
        } finally {
          fl.close();
        }
      });
    });

    it("effects that are no list: an answer, not a throw, whatever their length says", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-length-", async (dir) => {
        writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [makeRow("r1", 1_000)], {
          storeReceipts: true,
        });
        const rows = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        const sound = structuredClone(rows[0]!.receipt!);
        const lengths: unknown[] = [{ toString: null }, "x", null, { valueOf: null, toString: null }, "4097", ["5000"], "1e9", 4_097, 1, 0];
        for (const effects of [...lengths.map((length) => ({ length })), {}, "", "x", 0, 5, false, true] as unknown[]) {
          const bad = { ...sound, body: { ...sound.body, effects } } as unknown as SignedEffectExtract;
          const fl = new FileLedger(dir);
          try {
            const stored = Object.assign(Object.create(fl) as FileLedger, {
              effects: async () => [{ ...rows[0]!, receipt: bad }],
            });
            for (const [name, run] of [
              ["stored", () => explain(stored, "r1", PINNED_OPTS)],
              ["presented", () => explain(fl, "r1", { ...PINNED_OPTS, extract: bad })],
            ] as const) {
              const res = await run();
              const label = `${name} ${JSON.stringify(effects)}`;
              assert.equal(res.balanced, false, label);
              assert.equal(res.finding.code, "presented-object-malformed", label);
              assert.equal(res.trustRoot.issuerMatches, null, label);
            }
          } finally {
            fl.close();
          }
        }
      });
    });

    it("another row whose ref has no canonical form does not stop a result record's answer", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-surrogate-", async (dir) => {
        await writeEx2Ledger(dir);
        const ask = async () => {
          const fl = new FileLedger(dir);
          try {
            return await explain(fl, "s1", PINNED_OPTS);
          } finally {
            fl.close();
          }
        };
        assert.equal((await ask()).balanced, true);
        const rows = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        const row = { ref: "\ud800", effectClass: "duplicate-effect", effectHash: "0".repeat(64), timestampMs: 10_000_000 };
        writeJsonl(join(dir, "effects.jsonl"), [...rows, { row, witnessClass: "self" }]);
        assert.equal((await ask()).balanced, true);
      });
    });

    it("a refused duplicate's row is not the call's effect for a result record", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-result-dup-", async (dir) => {
        await writeEx2Ledger(dir);
        const c1 = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"))[0]!.row;
        const from = c1.timestampMs - 1_000_000;
        const to = c1.timestampMs + 1_000_000;
        const fl = new FileLedger(dir);
        try {
          const ask = (rows: EffectRow[]) =>
            explain(fl, "s1", { ...PINNED_OPTS, extract: signExtract(rows, from, to) });
          assert.equal((await ask([c1])).balanced, true);
          for (const [name, rows] of [
            ["none", []],
            ["another ref", [makeRow("elsewhere", c1.timestampMs)]],
            ["refused duplicate only", [refusedDuplicateOf(c1, c1.timestampMs)]],
          ] as const) {
            const res = await ask([...rows]);
            assert.equal(res.balanced, false, name);
            assert.equal(res.finding.code, "decision-without-effect", name);
          }
        } finally {
          fl.close();
        }
      });
    });

    it("a ledger whose effects hold an entry without a row: an answer for the caller's extract, not a throw", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-rowless-", async (dir) => {
        const r1 = makeRow("r1", 1_000);
        writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [r1], { storeReceipts: true });
        const fl = new FileLedger(dir);
        try {
          const sound = await fl.effects();
          for (const bad of [{ row: null }, {}]) {
            // FileLedger refuses to load such a line; another ledger may hold one.
            const ledger = Object.assign(Object.create(fl) as FileLedger, {
              effects: async () => [bad as unknown as LedgerEffect, ...sound, bad as unknown as LedgerEffect],
            });
            const res = await explain(ledger, "r1", { ...PINNED_OPTS, extract: signExtract([r1], 0, 5_000) });
            assert.notEqual(res.finding.code, "extract-settlement-mismatch", JSON.stringify(bad));
            assert.equal(res.effect?.row.ref, "r1");
          }
        } finally {
          fl.close();
        }
      });
    });

    it("a mismatch adds one to the finding count when the chain is broken too", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-count-", async (work) => {
        const count = async (name: string, row: EffectRow): Promise<number> => {
          const dir = join(work, name);
          const { decisions } = writeCustomLedger(
            dir,
            [
              { ref: "r0", nonce: "n0", decision: "deny", ts: 900 },
              { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
            ],
            [row],
            { withCheckpoint: false },
          );
          writeJsonl(join(dir, "decisions.jsonl"), decisions.slice(1));
          const fl = new FileLedger(dir);
          try {
            const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: signExtract([makeRow("r1", 1_000)], 0, 5_000) });
            assert.equal(res.finding.code, "receipt-chain-break", name);
            return Number(/(\d+) finding/.exec(res.finding.summary)?.[1]);
          } finally {
            fl.close();
          }
        };
        const base = await count("same-time", makeRow("r1", 1_000));
        // Only the row's time differs, so the audit itself charges r1 with nothing new.
        assert.equal(await count("other-time", makeRow("r1", 1_002)), base + 1);
      });
    });

    it("a second row for the ref, before or after the real one, is a mismatch with the caller's extract", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-second-row-", async (work) => {
        const r1 = makeRow("r1", 1_000);
        const forged = makeRow("r1", 1_000, { effectHash: sha256Text("another effect") });
        const refused = refusedDuplicateOf(r1, 1_001);
        const extract = signExtract([r1], 0, 5_000);
        const ask = async (name: string, rows: EffectRow[], presented: SignedEffectExtract) => {
          const dir = join(work, name);
          writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], rows);
          const fl = new FileLedger(dir);
          try {
            return await explain(fl, "r1", { ...PINNED_OPTS, extract: presented });
          } finally {
            fl.close();
          }
        };
        assert.notEqual((await ask("sound", [r1], extract)).finding.code, "extract-settlement-mismatch");
        for (const [name, rows] of [["before", [forged, r1]], ["after", [r1, forged]]] as const) {
          const res = await ask(name, [...rows], extract);
          assert.equal(res.balanced, false, name);
          assert.equal(res.finding.code, "extract-settlement-mismatch", name);
        }
        // The ledger's own row for a refused duplicate is no second effect, in either place.
        for (const [name, presented] of [["refused-row", extract], ["refused-extract", signExtract([refused], 0, 5_000)]] as const) {
          const res = await ask(name, [r1, refused], presented);
          assert.notEqual(res.finding.code, "extract-settlement-mismatch", name);
        }
      });
    });

    it("result record whose call row contradicts its receipt: not balanced with extract-settlement-mismatch naming call ref", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-result-contra-", async (dir) => {
        await writeEx2Ledger(dir);
        const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        effects[0]!.row.effectHash = "0".repeat(64);
        writeJsonl(join(dir, "effects.jsonl"), effects);
        const fl = new FileLedger(dir);
        try {
          const res = await explain(fl, "s1", PINNED_OPTS);
          assert.equal(res.balanced, false);
          assert.equal(res.finding.code, "extract-settlement-mismatch");
          assert.ok(res.finding.detail?.includes("c1"), res.finding.detail ?? "");
        } finally {
          fl.close();
        }
      });
    });

    it("4097 ledger rows still throw audit-too-large (green pin)", async () => {
      delete process.env.VERAX_RECORD_PUBKEY_PIN;
      await withTempDir("verax-p0c-4097-", async (dir) => {
        const r1 = makeRow("r1", 1_000);
        const built = writeCustomLedger(
          dir,
          [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
          [r1],
          { storeReceipts: true },
        );
        const tooMany: LedgerEffect[] = Array.from({ length: AUDIT_MAX_SETTLEMENTS + 1 }, (_, i) => ({
          row: i === 0 ? r1 : makeRow(`extra-${i}`, 1_000 + i),
          witnessClass: "self",
          ...(i === 0 ? { receipt: built.effects[0]!.receipt } : {}),
        }));
        const memLedger = {
          dir,
          decisions: async () => built.decisions,
          effects: async () => tooMany,
        } as unknown as Ledger;
        await assert.rejects(
          () => explain(memLedger, "r1", PINNED_OPTS),
          /audit-too-large/,
        );
      });
    });
  });

  it("body audit.explain JSON: finding.auditContext present with last decision removed, absent for whole ledger", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0c-body-", async (work) => {
      const seedDir = join(work, "seed");
      let t = 1_000;
      const seedServices = createBodyServices({
        stateDir: seedDir,
        policyFile: defaultPolicyFile,
        recordSigner: KEY_R,
        effectSigner: KEY_X,
        now: () => (t += 10),
        nonce: (() => {
          const q = ["call-1", "call-2"];
          return () => {
            const next = q.shift();
            if (!next) throw new Error("nonce-exhausted");
            return next;
          };
        })(),
      });
      try {
        await seedServices.proxy.call(
          { name: "memory.get", arguments: { id: "k1" } },
          { brain: "brain-1", scopes: new Set(["verax:read"]) },
        );
        await seedServices.proxy.call(
          { name: "memory.get", arguments: { id: "k2" } },
          { brain: "brain-1", scopes: new Set(["verax:read"]) },
        );
        const decs = await seedServices.ledger.decisions();
        assert.equal(decs.length, 2);
        const cp = signCheckpoint(
          buildCheckpointClaims(
            0,
            decs,
            decs[0]!.claims.timestampMs,
            decs[decs.length - 1]!.claims.timestampMs + 1,
            null,
            totalsFromDecisionRecords,
            decisionRecordHash,
          ),
          KEY_W.privateKeyPem,
          KEY_W.publicKeyPem,
        );
        writeJsonl(join(seedDir, "checkpoints.jsonl"), [cp]);
      } finally {
        seedServices.ledger.close();
      }

      const wholeDir = join(work, "whole");
      mkdirSync(wholeDir, { recursive: true, mode: 0o700 });
      cpSync(seedDir, wholeDir, { recursive: true });
      const servicesWhole = createBodyServices({
        stateDir: wholeDir,
        policyFile: defaultPolicyFile,
        recordSigner: KEY_R,
        effectSigner: KEY_X,
        now: () => 5_000,
        nonce: () => "explain-whole",
      });
      try {
        const wholeRes = await servicesWhole.proxy.call(
          { name: "audit.explain", arguments: { ref: "call-1" } },
          { brain: "brain-1", scopes: new Set(["verax:read"]) },
        );
        assert.equal(wholeRes.isError, false);
        const wholeJson = JSON.parse(wholeRes.content[0]?.text ?? "{}") as {
          finding?: ExplainResult["finding"];
        };
        assert.ok(wholeJson.finding, "whole finding missing");
        assert.equal("auditContext" in wholeJson.finding, false, JSON.stringify(wholeJson.finding));
      } finally {
        servicesWhole.ledger.close();
      }

      const removedDir = join(work, "removed");
      mkdirSync(removedDir, { recursive: true, mode: 0o700 });
      cpSync(seedDir, removedDir, { recursive: true });
      const decsRemoved = readJsonl<SignedDecisionRecord>(join(removedDir, "decisions.jsonl"));
      writeJsonl(join(removedDir, "decisions.jsonl"), decsRemoved.slice(0, -1));
      const servicesRemoved = createBodyServices({
        stateDir: removedDir,
        policyFile: defaultPolicyFile,
        recordSigner: KEY_R,
        effectSigner: KEY_X,
        now: () => 5_000,
        nonce: () => "explain-removed",
      });
      try {
        const removedRes = await servicesRemoved.proxy.call(
          { name: "audit.explain", arguments: { ref: "call-1" } },
          { brain: "brain-1", scopes: new Set(["verax:read"]) },
        );
        assert.equal(removedRes.isError, false);
        const removedJson = JSON.parse(removedRes.content[0]?.text ?? "{}") as {
          finding?: ExplainResult["finding"];
        };
        assert.ok(removedJson.finding, "removed finding missing");
        assert.deepEqual(removedJson.finding.auditContext, {
          findings: [
            { code: "checkpoint-total-mismatch", id: "epoch-0" },
            { code: "checkpoint-total-mismatch", id: "epoch-0-count" },
            { code: "checkpoint-head-mismatch", id: "epoch-0-head" },
          ],
          warnings: [],
        });
        assert.ok(
          removedJson.finding.summary.endsWith("; 3 more finding(s) about the ledger"),
          removedJson.finding.summary,
        );
      } finally {
        servicesRemoved.ledger.close();
      }
    });
  });

  it("no answer reads better than on base (except item 0 id collision) and no foreign ref, nonce, or detail leaks", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    for (const scenario of LEDGER_SCENARIOS) {
      await withTempDir(`verax-p0c-inv-${scenario.name}-`, async (dir) => {
        const setup = await scenario.build(dir);
        const fl = new FileLedger(dir);
        try {
          const decisions = await fl.decisions();
          const effects = await fl.effects();
          const cpPath = join(dir, "checkpoints.jsonl");
          const checkpoints = (() => {
            try {
              return readJsonl<SignedCheckpoint>(cpPath);
            } catch {
              return [];
            }
          })();

          for (const rec of decisions) {
            if (typeof rec.claims.ref !== "string") continue;
            const ref = rec.claims.ref;
            const opts = setup.perRefOpts ? setup.perRefOpts(ref) : setup.opts;
            const actual = await explain(fl, ref, opts);
            const base = BASE_SNAPSHOTS[scenario.name]?.[ref];
            assert.ok(base, `missing base snapshot for ${scenario.name}/${ref}`);

            const effect =
              effects.find((e) => e.row.ref === ref && e.row.effectClass !== "duplicate-effect") ?? null;
            const raw = rawAuditForScenario(decisions, effects, checkpoints, rec, effect, opts);

            // 1. No answer reads better than on the base, except when the base charged an item 0 code
            //    because the record's nonce or ref equalled the finding's id.
            const readsBetter =
              (!base.balanced && actual.balanced) ||
              (base.guarantee === "conditional" && actual.guarantee === "unconditional");
            if (readsBetter) {
              assert.ok(
                base.code !== null && ITEM_0_CODES.has(base.code),
                `${scenario.name}/${ref} read better than base without an item 0 base code (base=${base.code})`,
              );
              const colliding = raw.findings.find(
                (f) => f.code === base.code && (f.id === rec.claims.nonce || f.id === rec.claims.ref),
              );
              assert.ok(
                colliding,
                `${scenario.name}/${ref} read better than base but no item 0 finding id matched nonce/ref`,
              );
              if (base.code === "extract-settlement-mismatch") {
                // Item 3 judged the extract against the explained effect's ledger row.
                assert.ok(raw.presentedExtract, `${scenario.name}/${ref}: expected presented extract`);
                const rows = (raw.presentedExtract as { body?: { effects?: EffectRow[] } }).body?.effects;
                assert.ok(Array.isArray(rows) && effect !== null);
                assert.ok(
                  rows.some((r) => DECISION_PROFILE.rowKey(r) === DECISION_PROFILE.rowKey(effect.row)),
                  `${scenario.name}/${ref}: extract must match explained ledger row for item 3 to clear it`,
                );
              } else {
                const listed = actual.finding.auditContext?.findings ?? [];
                assert.ok(
                  listed.some((f) => f.code === colliding.code && f.id === colliding.id),
                  `${scenario.name}/${ref}: checkpoint finding ${colliding.code}/${colliding.id} must be listed in auditContext`,
                );
              }
            }

            // 2. No answer contains a ref, nonce, or detail of another record that the base did not contain.
            const actualJson = JSON.stringify(actual);
            const baseForeign = new Set(base.presentForeignTokens);
            for (const tok of foreignTokensFor(decisions, rec, raw.findings)) {
              if (actualJson.includes(tok)) {
                assert.ok(
                  baseForeign.has(tok),
                  `${scenario.name}/${ref} leaked foreign token ${JSON.stringify(tok)} not present on base`,
                );
              }
            }
          }
        } finally {
          fl.close();
        }
      });
    }
  });
});

describe("P0d: explain holds the ledger's own effect rows to the signed decision", () => {
  const KEY_OTHER = seededEd25519(0x55);
  const VERIFY_PINNED = {
    publicKeyPem: KEY_R.publicKeyPem,
    effectPublicKeyPem: KEY_X.publicKeyPem,
    checkpointPublicKeyPem: KEY_W.publicKeyPem,
  };
  const MULTIPLICITY_OR_BINDING_RE =
    /(has more than one effect row|effect hash does not match its decision|effect-class-mismatch|thrown effect does not match an allowed decision|halted effect does not match an allowed decision|effect with no decision)/;

  function assertFail(
    res: ExplainResult,
    expected: { code: string; detail: string; count: number; summarySuffix?: string; issuerMatches?: boolean | null },
    label: string,
  ): void {
    assert.equal(res.balanced, false, `${label}: balanced`);
    assert.equal(res.finding.code, expected.code, `${label}: code`);
    assert.equal(res.finding.detail, expected.detail, `${label}: detail`);
    const wantedSummary = `audit: ${expected.count} finding(s) → FAIL${expected.summarySuffix ?? ""}`;
    assert.equal(res.finding.summary, wantedSummary, `${label}: summary`);
    if (expected.issuerMatches !== undefined) {
      assert.equal(res.trustRoot.issuerMatches, expected.issuerMatches, `${label}: issuerMatches`);
    }
  }

  async function assertVerifyParity(dir: string, ref: string, label: string, extraOpts?: { thirdPartyPublicKeyPems?: string[] }): Promise<void> {
    const v = await verifyLedger(dir, { ...VERIFY_PINNED, ...extraOpts });
    assert.equal(v.ok, false, `${label}: verifyLedger should fail`);
    const hit = v.problems.some((p) => p.includes(ref) && MULTIPLICITY_OR_BINDING_RE.test(p));
    assert.ok(hit, `${label}: verifyLedger missing multiplicity/binding problem for ${ref}; got: ${v.problems.join("; ")}`);
  }

  it("measured table: changed effectHash, effectClass and timestampMs for call and result records", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    for (const field of ["effectHash", "effectClass", "timestampMs"] as const) {
      await withTempDir(`verax-p0d-table-${field}-`, async (dir) => {
        await writeEx2Ledger(dir);
        const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        const ownReceipt = structuredClone(effects[0]!.receipt!);
        const otherReceipt = structuredClone(effects[1]!.receipt!);
        const emptyInWindow = signExtract([], 0, 5_000);
        const emptyOutWindow = signExtract([], 500_000, 500_001);
        if (field === "effectHash") effects[0]!.row.effectHash = "0".repeat(64);
        else if (field === "effectClass") effects[0]!.row.effectClass = "other.tool";
        else effects[0]!.row.timestampMs = effects[0]!.row.timestampMs + 5;
        writeJsonl(join(dir, "effects.jsonl"), effects);

        if (field === "effectHash" || field === "effectClass") {
          await assertVerifyParity(dir, "c1", `table/${field}`);
        }

        const fl = new FileLedger(dir);
        try {
          const run = (ref: "c1" | "s1", extract: unknown, passKey = true) =>
            explain(
              fl,
              ref,
              passKey ? { ...PINNED_OPTS, extract: extract as SignedEffectExtract } : PINNED_OPTS,
            );

          const p0cDetail = "presented extract row for c1 does not match the ledger row";
          const resultDetail = "result record does not bind to the named call the way verifyLedger requires";
          const malformedDetail = "the audit input or its configuration could not be read; no report could be computed";
          const newCode = field === "timestampMs" ? "extract-settlement-mismatch" : "effect-mismatch";
          const newDetail =
            field === "timestampMs"
              ? "stored receipt for c1 does not contain the ledger row"
              : "the ledger's effect row for c1 does not match its signed decision";

          // Preserved failures: undefined, null, own extract
          for (const [label, extract, passKey] of [
            ["undefined", undefined, false],
            ["null", null, true],
            ["own-extract", ownReceipt, true],
          ] as const) {
            const c1 = await run("c1", extract, passKey);
            const s1 = await run("s1", extract, passKey);
            assertFail(c1, { code: "extract-settlement-mismatch", detail: p0cDetail, count: 1, issuerMatches: true }, `${field}/${label}/c1`);
            if (field === "effectClass") {
              assertFail(s1, { code: "result-record-mismatch", detail: resultDetail, count: 2, issuerMatches: true }, `${field}/${label}/s1`);
            } else {
              assertFail(s1, { code: "extract-settlement-mismatch", detail: p0cDetail, count: 1, issuerMatches: true }, `${field}/${label}/s1`);
            }
          }

          // Turned from balanced (or warning boundary-deferred) to not balanced:
          // another effect's extract, empty [0, 5000), empty [500000, 500001)
          for (const [label, extract] of [
            ["other-extract", otherReceipt],
            ["empty-in-window", emptyInWindow],
            ["empty-out-window", emptyOutWindow],
          ] as const) {
            const c1 = await run("c1", extract);
            const s1 = await run("s1", extract);
            assertFail(c1, { code: newCode, detail: newDetail, count: 1, issuerMatches: true }, `${field}/${label}/c1`);
            assert.equal(c1.finding.auditContext, undefined, `${field}/${label}/c1: no P0d finding in auditContext`);
            if (field === "effectClass") {
              assertFail(s1, { code: "result-record-mismatch", detail: resultDetail, count: 1, issuerMatches: true }, `${field}/${label}/s1`);
            } else {
              assertFail(s1, { code: newCode, detail: newDetail, count: 1, issuerMatches: true }, `${field}/${label}/s1`);
              assert.equal(s1.finding.auditContext, undefined, `${field}/${label}/s1: no P0d finding in auditContext`);
            }
          }

          // Falsy extracts: "", 0, false
          for (const [label, extract] of [
            ["empty-string", ""],
            ["zero", 0],
            ["false", false],
          ] as const) {
            const c1 = await run("c1", extract);
            const s1 = await run("s1", extract);
            assertFail(c1, { code: "presented-object-malformed", detail: malformedDetail, count: 1, issuerMatches: null }, `${field}/${label}/c1`);
            if (field === "effectClass") {
              assertFail(s1, { code: "result-record-mismatch", detail: resultDetail, count: 2, issuerMatches: null }, `${field}/${label}/s1`);
              assert.deepEqual(s1.finding.auditContext?.findings, [{ code: "presented-object-malformed", id: "input" }]);
            } else {
              assertFail(s1, { code: "presented-object-malformed", detail: malformedDetail, count: 1, issuerMatches: null }, `${field}/${label}/s1`);
            }
          }
        } finally {
          fl.close();
        }
      });
    }
  });

  it("second row before and behind the genuine one (equal and different, with and without extract)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    for (const pos of ["behind", "before"] as const) {
      for (const kind of ["equal", "different"] as const) {
        await withTempDir(`verax-p0d-second-${pos}-${kind}-`, async (dir) => {
          await writeEx2Ledger(dir);
          const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
          const c1 = effects[0]!;
          const c2 = effects[1]!;
          const dup: LedgerEffect =
            kind === "equal"
              ? structuredClone(c1)
              : { ...structuredClone(c1), row: { ...c1.row, effectHash: "0".repeat(64) } };
          writeJsonl(join(dir, "effects.jsonl"), pos === "behind" ? [c1, dup, c2] : [dup, c1, c2]);

          await assertVerifyParity(dir, "c1", `second-${pos}-${kind}`);

          const fl = new FileLedger(dir);
          try {
            const p1Detail = "the ledger holds more than one effect row for c1";
            const p0cDetail = "presented extract row for c1 does not match the ledger row";
            for (const ref of ["c1", "s1"] as const) {
              const noExt = await explain(fl, ref, PINNED_OPTS);
              if (pos === "before" && kind === "different") {
                // Already failed on base because effect[0] contradicts its stored receipt.
                assertFail(noExt, { code: "extract-settlement-mismatch", detail: p0cDetail, count: 1 }, `${pos}/${kind}/noExt/${ref}`);
              } else {
                assertFail(noExt, { code: "effect-mismatch", detail: p1Detail, count: 1 }, `${pos}/${kind}/noExt/${ref}`);
              }
              const withOther = await explain(fl, ref, { ...PINNED_OPTS, extract: c2.receipt! });
              assertFail(withOther, { code: "effect-mismatch", detail: p1Detail, count: 1 }, `${pos}/${kind}/otherExt/${ref}`);
            }
          } finally {
            fl.close();
          }
        });
      }
    }
  });

  it("two allows of one ref (cross hash/class), deny with effectClass, third-party :threw/:halted, bad stored receipts, and pinned issuer rogue", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const otherRow = makeRow("other", 500_000);
    const otherExtract = signExtract([otherRow], 500_000, 500_001);
    const p2Detail = "the ledger's effect row for r1 does not match its signed decision";
    const p3Detail = "stored receipt for r1 does not contain the ledger row";

    // Two allows of one ref: hash of first + class of second -> problem 2
    await withTempDir("verax-p0d-two-allows-cross-", async (dir) => {
      const h1 = sha256Canonical({ eff: "allow-1" });
      const h2 = sha256Canonical({ eff: "allow-2" });
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000, effectHash: h1, effectClass: "tool.a" },
          { ref: "r1", nonce: "n2", decision: "allow", ts: 1_100, effectHash: h2, effectClass: "tool.b" },
          { ref: "other", nonce: "n3", decision: "allow", ts: 500_000 },
        ],
        [makeRow("r1", 1_000, { effectHash: h1, effectClass: "tool.b" }), otherRow],
        { storeReceipts: false, checkpointEndMs: 600_000 },
      );
      await assertVerifyParity(dir, "r1", "two-allows-cross");
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: otherExtract });
        assertFail(res, { code: "effect-mismatch", detail: p2Detail, count: 1 }, "two-allows-cross");
      } finally {
        fl.close();
      }
    });

    // Signed deny with non-empty effectClass, effectHash: null: ordinary row and non-third-party :threw row -> problem 2
    for (const [label, cls] of [
      ["deny-ordinary", TOOL],
      ["deny-threw", `${TOOL}:threw`],
    ] as const) {
      await withTempDir(`verax-p0d-${label}-`, async (dir) => {
        writeCustomLedger(
          dir,
          [
            { ref: "r1", nonce: "n1", decision: "deny", ts: 1_000, effectHash: null, effectClass: TOOL },
            { ref: "other", nonce: "n2", decision: "allow", ts: 500_000 },
          ],
          [makeRow("r1", 1_000, { effectClass: cls }), otherRow],
          { storeReceipts: false, checkpointEndMs: 600_000 },
        );
        await assertVerifyParity(dir, "r1", label);
        const fl = new FileLedger(dir);
        try {
          const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: otherExtract });
          assertFail(res, { code: "effect-mismatch", detail: p2Detail, count: 1 }, label);
        } finally {
          fl.close();
        }
      });
    }

    // third-party row with allowed class + :threw and + :halted (latter with allow's hash) -> problem 2 + third-party conditional suffix
    for (const [label, suffix, customHash] of [
      ["tp-threw", ":threw", sha256Canonical({ threw: "r1" })],
      ["tp-halted", ":halted", undefined],
    ] as const) {
      await withTempDir(`verax-p0d-${label}-`, async (dir) => {
        const row = makeRow("r1", 1_000, {
          effectClass: `${TOOL}${suffix}`,
          ...(customHash ? { effectHash: customHash } : {}),
        });
        writeCustomLedger(
          dir,
          [
            { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
            { ref: "other", nonce: "n2", decision: "allow", ts: 500_000 },
          ],
          [row, otherRow],
          { storeReceipts: false, witnessClass: "third-party", checkpointEndMs: 600_000 },
        );
        await assertVerifyParity(dir, "r1", label, { thirdPartyPublicKeyPems: [KEY_TP.publicKeyPem] });
        const fl = new FileLedger(dir);
        try {
          const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: otherExtract });
          assertFail(
            res,
            {
              code: "effect-mismatch",
              detail: p2Detail,
              count: 1,
              summarySuffix: " (conditional: third-party witness unpinned; extract unpinned)",
            },
            label,
          );
        } finally {
          fl.close();
        }
      });
    }

    // Valid caller extract while stored receipt belongs to another effect or is empty -> problem 3
    for (const kind of ["other", "empty"] as const) {
      await withTempDir(`verax-p0d-stored-${kind}-`, async (dir) => {
        const r1 = makeRow("r1", 1_000);
        writeCustomLedger(
          dir,
          [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
          [r1],
          { storeReceipts: false },
        );
        const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
        effects[0]!.receipt = kind === "other" ? otherExtract : signExtract([], 500_000, 500_001);
        writeJsonl(join(dir, "effects.jsonl"), effects);
        const fl = new FileLedger(dir);
        try {
          const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: signExtract([r1], 0, 5_000) });
          assertFail(res, { code: "extract-settlement-mismatch", detail: p3Detail, count: 1 }, `stored-${kind}`);
        } finally {
          fl.close();
        }
      });
    }

    // Issuer pinned: changed row + appended record under another key agreeing with it -> existing issuer rejection preserved
    await withTempDir("verax-p0d-pinned-rogue-", async (dir) => {
      const r1Changed = makeRow("r1", 1_000, { effectHash: "0".repeat(64) });
      const built = writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "other", nonce: "n2", decision: "allow", ts: 500_000 },
        ],
        [r1Changed, otherRow],
        { storeReceipts: false, checkpointEndMs: 600_000 },
      );
      const prev = built.decisions.at(-1)!;
      const rogue = signDecisionRecord(
        {
          decider: "verax-proxy",
          subject: TOOL,
          requestHash: sha256Canonical({ req: "rogue" }),
          policyHash: sha256Canonical({ policy: true }),
          decision: "allow",
          reasonCode: "allow",
          effectClass: TOOL,
          effectHash: r1Changed.effectHash,
          inputsHash: null,
          prevRecordHash: decisionRecordHash(prev),
          timestampMs: 500_100,
          ref: "r1",
          nonce: "n-rogue",
        } as never,
        KEY_OTHER.privateKeyPem,
        KEY_OTHER.publicKeyPem,
      );
      writeJsonl(join(dir, "decisions.jsonl"), [...built.decisions, rogue]);
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: otherExtract });
        assertFail(
          res,
          {
            code: "issuer-key-mismatch",
            detail: "decision record nonce=n-rogue is signed by a key other than the pinned decider key, so it is not coverage for r1",
            count: 3,
            issuerMatches: false,
          },
          "pinned-rogue",
        );
      } finally {
        fl.close();
      }
    });
  });

  /** SHA-256 of the whole answer of the revision before this check, for answers that must not change. */
  const BASE_ANSWERS: Record<string, string> = {
    "valid-full other b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1": "312ea59230d67c3756d386b542f1f14c82944d33bec72a508f7c9e298f26dffd",
    "valid-full other 1316a41a-3a6f-4a77-9ea2-605a70977eb9": "9a2d0893ef93cc16b87d4e582917481c4582f83407ce36033b6d181a4e9ddc2e",
    "valid-full other e643e682-ee6c-4b0c-b054-0630e0f6c704": "920a799a353340b7c6ceffe24bd59d8f824184afa91c5214a1bfca0674850fb7",
    "valid-full other 099612c7-83e3-45a2-a201-efe48f44f3d5": "5b670b9e4f3be1b6775c9a5949ef06f769acb16f1d5a7a7c009bb408be78c005",
    "valid-full other b96d69ca-1e59-462c-a226-7ff526a8ffca": "948877400a5ef8d33e25e5907b9d77901a7754a5788bcf21ab6a0da21b4c5227",
    "valid-full other ba3015ab-fabe-463b-8b09-dad2de80036c": "c4b6801dac6e03d4d2280891d8ae183cfa1fb500593d8edc4d5230944843579d",
    "valid-full other 8012d938-68e1-4164-9753-cc182efdb21a": "8e49d68d2ac5abcdbc1ba80ff2d89125a2f1424e6f6eb7f3fc7ee6326f78c72b",
    "valid-full other 2caf3c34-6939-4b92-89c4-89f7a2b6f8bd": "ccef00753f32460fa0d03179064df28534a777188adff8857c9e2a502589b49c",
    "second row of the receipt none": "c765c6c3be0ab7191e492635a901d63a012e891555c766ff4daa9516480af722",
    "second row of the receipt other": "9ff14f9f83003f9b7d68f56375fabd79b185f9a6199640b029280a642a4ccc4f",
    "bound :halted own": "886dd71e3c1b2e5ea7e7f574a8689ef3407e3c70eefdd77760210329748d48b8",
    "bound :halted other": "d70b9abd13549bd451b0805c1c309c309ffda61a134c788f516c6a91fdc86e88",
    "second allow binds": "903388d56f88a0dd5e0881a899ffa3cd8cceb3a500a23152f97a9d4eea6b94b3",
    "refused duplicate c1 none": "71dcd6f00912fbea0f354e1fe5079d0d4dc1f55a1a459f5352cd879614b46150",
    "refused duplicate c1 other": "0f8eb279aaec7c7ca09f3447560840991d07f0420c69d348ef962418e27a3ae1",
    "refused duplicate s1 none": "0c03efa870b2ceeaa0e13e37db7e9c845e5b7de28474490b687eeb6fc0b106bb",
    "refused duplicate s1 other": "ac64dcd4f55895a5214fa0250ae2d7859a7231fcdc900c4c4e663770fde7a84c",
    "deny without a row": "eca9cbc5fcab1480288a7ab3d83b6bf9808fadece158c3cfa8d0d3bf2d5c799e",
    "bound :threw other": "257b308250712f34c0935d217cae11843ef7f1e323e98f5c638dc4995d89877b",
    "bound :threw own": "ad76b6c51d72ca40a546ea7c261a3f574831a439744ee7989f196a88e33c1ff4",
  };

  function sameAsBase(label: string, res: ExplainResult): void {
    assert.ok(BASE_ANSWERS[label], `no base answer for ${label}`);
    assert.equal(sha256Text(JSON.stringify(res)), BASE_ANSWERS[label], `${label}: ${JSON.stringify(res)}`);
  }

  it("balanced before and after: valid-full (nothing, other extract, own extract), multi-row stored receipt, bound :halted, third-party, second allow binds, refused duplicate, deny without row, bound :threw", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;

    // 1. All eight records of test-vectors/v1/valid-full
    await withTempDir("verax-p0d-valid-full-", async (dir) => {
      copyValidFull(dir);
      const fl = new FileLedger(dir);
      try {
        const decisions = await fl.decisions();
        const effects = await fl.effects();
        assert.equal(decisions.length, 8);
        const receiptEffects = effects.filter((e) => e.receipt);
        assert.equal(receiptEffects.length, 5);
        for (const rec of decisions) {
          const ref = rec.claims.ref!;
          const noExt = await explain(fl, ref, VALID_FULL_OPTS);
          assert.equal(noExt.balanced, true, `valid-full none ${ref}`);
          const base = BASE_SNAPSHOTS["valid-full-whole"]?.[ref];
          assert.ok(base, `missing base snapshot for ${ref}`);
          assert.equal(sha256Text(JSON.stringify(noExt)), base.sha256, `valid-full none sha256 ${ref}`);

          const other = receiptEffects.find((e) => e.row.ref !== ref)!;
          const withOther = await explain(fl, ref, { ...VALID_FULL_OPTS, extract: other.receipt! });
          assert.equal(withOther.balanced, true, `valid-full other ${ref}`);
          assert.equal(withOther.finding.code, null, `valid-full other code ${ref}`);
          sameAsBase(`valid-full other ${ref}`, withOther);

          const own = receiptEffects.find((e) => e.row.ref === ref);
          if (own) {
            const withOwn = await explain(fl, ref, { ...VALID_FULL_OPTS, extract: own.receipt! });
            assert.equal(withOwn.balanced, true, `valid-full own ${ref}`);
            assert.equal(withOwn.finding.code, null, `valid-full own code ${ref}`);
            assert.deepEqual(withOwn, noExt, `valid-full own equals none for ${ref}`);
          }
        }
      } finally {
        fl.close();
      }
    });

    const otherRow = makeRow("other", 500_000);
    const otherExtract = signExtract([otherRow], 500_000, 500_001);

    // 2. Stored receipt whose matching row is not its first
    await withTempDir("verax-p0d-nonfirst-receipt-", async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "other", nonce: "n2", decision: "allow", ts: 500_000 },
        ],
        [r1, otherRow],
        { storeReceipts: false, checkpointEndMs: 600_000 },
      );
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      effects[0]!.receipt = signExtract([otherRow, r1], 0, 600_000);
      writeJsonl(join(dir, "effects.jsonl"), effects);
      const fl = new FileLedger(dir);
      try {
        const noExt = await explain(fl, "r1", PINNED_OPTS);
        assert.equal(noExt.balanced, true);
        assert.equal(noExt.finding.code, null);
        sameAsBase("second row of the receipt none", noExt);
        const withOther = await explain(fl, "r1", { ...PINNED_OPTS, extract: otherExtract });
        assert.equal(withOther.balanced, true);
        assert.equal(withOther.finding.code, null);
        sameAsBase("second row of the receipt other", withOther);
      } finally {
        fl.close();
      }
    });

    // 3. Bound :halted row (own receipt and another effect's extract)
    await withTempDir("verax-p0d-bound-halted-", async (dir) => {
      const r1Halted = makeRow("r1", 1_000, { effectClass: `${TOOL}:halted` });
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "other", nonce: "n2", decision: "allow", ts: 500_000 },
        ],
        [r1Halted, otherRow],
        { storeReceipts: true, checkpointEndMs: 600_000 },
      );
      const fl = new FileLedger(dir);
      try {
        for (const [label, opts] of [
          ["own", PINNED_OPTS],
          ["other", { ...PINNED_OPTS, extract: otherExtract }],
        ] as const) {
          const res = await explain(fl, "r1", opts);
          assert.equal(res.balanced, true, `bound :halted ${label}`);
          assert.equal(res.finding.code, null, `bound :halted code ${label}`);
          sameAsBase(`bound :halted ${label}`, res);
        }
      } finally {
        fl.close();
      }
    });

    // 4. third-party receipt pinned and unpinned
    await withTempDir("verax-p0d-tp-sound-", async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(
        dir,
        [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }],
        [r1],
        { storeReceipts: true, witnessClass: "third-party", receiptSigner: KEY_TP },
      );
      const fl = new FileLedger(dir);
      try {
        const pinnedRes = await explain(fl, "r1", {
          ...PINNED_OPTS,
          thirdPartyTrust: { publicKeyPem: KEY_TP.publicKeyPem, party: "vendor", independent: true },
        });
        assert.equal(pinnedRes.balanced, true);
        assert.equal(pinnedRes.finding.code, null);
        assert.equal(sha256Text(JSON.stringify(pinnedRes)), BASE_SNAPSHOTS["third-party-receipt-pinned"]!.r1!.sha256);

        const unpinnedRes = await explain(fl, "r1", PINNED_OPTS);
        assert.equal(unpinnedRes.balanced, true);
        assert.equal(unpinnedRes.finding.code, null);
        assert.equal(sha256Text(JSON.stringify(unpinnedRes)), BASE_SNAPSHOTS["third-party-receipt-unpinned"]!.r1!.sha256);
      } finally {
        fl.close();
      }
    });

    // 5. Two allows of one ref where only the second one binds (another effect's extract)
    await withTempDir("verax-p0d-two-allows-second-", async (dir) => {
      const h1 = sha256Canonical({ eff: "allow-1" });
      const h2 = sha256Canonical({ eff: "allow-2" });
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000, effectHash: h1, effectClass: "tool.a" },
          { ref: "r1", nonce: "n2", decision: "allow", ts: 1_100, effectHash: h2, effectClass: "tool.b" },
          { ref: "other", nonce: "n3", decision: "allow", ts: 500_000 },
        ],
        [makeRow("r1", 1_000, { effectHash: h2, effectClass: "tool.b" }), otherRow],
        { storeReceipts: false, checkpointEndMs: 600_000 },
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "r1", { ...PINNED_OPTS, extract: otherExtract });
        assert.equal(res.balanced, true);
        assert.equal(res.finding.code, null);
        sameAsBase("second allow binds", res);
      } finally {
        fl.close();
      }
    });

    // 6. Refused duplicate's row written by the real ledger, for the call and its result record
    await withTempDir("verax-p0d-refused-dup-", async (dir) => {
      await writeEx2Ledger(dir);
      const fl = new FileLedger(dir);
      try {
        const effects = await fl.effects();
        const c1 = effects.find((e) => e.row.ref === "c1")!;
        const c2 = effects.find((e) => e.row.ref === "c2")!;
        await assert.rejects(fl.appendEffect(c1.row, "self", "0".repeat(64)), /duplicate-effect:c1/);
        for (const ref of ["c1", "s1"] as const) {
          for (const [label, opts] of [
            ["none", PINNED_OPTS],
            ["other", { ...PINNED_OPTS, extract: c2.receipt! }],
          ] as const) {
            const res = await explain(fl, ref, opts);
            assert.equal(res.balanced, true, `refused-dup ${ref} ${label}`);
            assert.equal(res.finding.code, null, `refused-dup code ${ref} ${label}`);
            sameAsBase(`refused duplicate ${ref} ${label}`, res);
          }
        }
      } finally {
        fl.close();
      }
    });

    // 7. Deny with no row
    await withTempDir("verax-p0d-deny-no-row-", async (dir) => {
      writeCustomLedger(
        dir,
        [{ ref: "d1", nonce: "n1", decision: "deny", ts: 1_000, effectHash: null, effectClass: TOOL }],
        [],
        { storeReceipts: false },
      );
      const fl = new FileLedger(dir);
      try {
        const res = await explain(fl, "d1", PINNED_OPTS);
        assert.equal(res.balanced, true);
        assert.equal(res.finding.code, null);
        sameAsBase("deny without a row", res);
      } finally {
        fl.close();
      }
    });

    // 8. Bound :threw row: balanced with another effect's extract, unchanged and not balanced with its own receipt
    await withTempDir("verax-p0d-bound-threw-", async (dir) => {
      const threwHash = sha256Canonical({ threw: "r1" });
      const r1Threw = makeRow("r1", 1_000, { effectHash: threwHash, effectClass: `${TOOL}:threw` });
      writeCustomLedger(
        dir,
        [
          { ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 },
          { ref: "other", nonce: "n2", decision: "allow", ts: 500_000 },
        ],
        [r1Threw, otherRow],
        { storeReceipts: true, checkpointEndMs: 600_000 },
      );
      const fl = new FileLedger(dir);
      try {
        const withOther = await explain(fl, "r1", { ...PINNED_OPTS, extract: otherExtract });
        assert.equal(withOther.balanced, true);
        assert.equal(withOther.finding.code, null);
        sameAsBase("bound :threw other", withOther);

        const withOwn = await explain(fl, "r1", PINNED_OPTS);
        assert.equal(withOwn.balanced, false);
        assert.equal(withOwn.finding.code, "effect-mismatch");
        assert.ok(withOwn.finding.detail?.includes(threwHash), withOwn.finding.detail ?? "");
        assert.equal(withOwn.finding.summary, "audit: 1 finding(s) → FAIL");
        sameAsBase("bound :threw own", withOwn);
      } finally {
        fl.close();
      }
    });
  });

  it("a changed row does not bind to an allow whose signature does not verify", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const forgedHash = "ab".repeat(32);
    for (const receipts of ["kept", "removed"]) {
      for (const checkpointed of [true, false]) {
        for (const forged of ["changed claims", "changed signature"]) {
          await withTempDir("verax-p0d-forged-", async (dir) => {
            await writeEx2Ledger(dir);
            const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
            const other = structuredClone(effects[1]!.receipt!);
            effects[0]!.row.effectHash = forgedHash;
            if (receipts === "removed") delete effects[0]!.receipt;
            writeJsonl(join(dir, "effects.jsonl"), effects);
            const records = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
            const genuine = records.find((r) => r.claims.ref === "c1" && r.claims.decision === "allow")!;
            // The chain is broken behind the call already, so one more break is not named for it.
            const later = records.findIndex((r, i) => i > records.indexOf(genuine) && r.claims.ref !== "c1");
            assert.ok(later > 0);
            const copy = structuredClone(genuine);
            Object.assign(copy.claims, { nonce: "forged-nonce", effectHash: forgedHash });
            if (forged === "changed signature") copy.coseHex = `${copy.coseHex.slice(0, -8)}00000000`;
            records[later]!.claims.reasonCode = "changed";
            writeJsonl(join(dir, "decisions.jsonl"), [...records, copy]);
            if (!checkpointed) writeJsonl(join(dir, "checkpoints.jsonl"), []);
            const fl = new FileLedger(dir);
            try {
              for (const [name, opts] of [["pinned", PINNED_OPTS], ["unpinned", {}]] as const) {
                const label = `${receipts}/${checkpointed}/${forged}/${name}`;
                const res = await explain(fl, "c1", { ...opts, extract: other });
                assert.equal(res.balanced, false, label);
                if (!checkpointed) {
                  assert.equal(res.finding.code, "effect-mismatch", label);
                  assert.equal(res.finding.detail, "the ledger's effect row for c1 does not match its signed decision", label);
                }
              }
            } finally {
              fl.close();
            }
          });
        }
      }
    }
  });

  it("under a pin, a changed row does not bind to an allow another key signed, and any pinned key counts", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0d-pins-", async (dir) => {
      await writeEx2Ledger(dir);
      writeJsonl(join(dir, "checkpoints.jsonl"), []);
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      const extract = structuredClone(effects[1]!.receipt!);
      const pins = (...keys: string[]) => ({ ...PINNED_OPTS, issuerTrust: { publicKeyPem: keys }, extract });
      const read = async (opts: ExplainOpts) => {
        const fl = new FileLedger(dir);
        try {
          return await explain(fl, "c1", opts);
        } finally {
          fl.close();
        }
      };
      const both = await read(pins(KEY_OTHER.publicKeyPem, KEY_R.publicKeyPem));
      assert.equal(both.balanced, true, "the key that signed is the second pin");

      const forgedHash = "ab".repeat(32);
      effects[0]!.row.effectHash = forgedHash;
      delete effects[0]!.receipt;
      writeJsonl(join(dir, "effects.jsonl"), effects);
      const records = readJsonl<SignedDecisionRecord>(join(dir, "decisions.jsonl"));
      const genuine = records.find((r) => r.claims.ref === "c1" && r.claims.decision === "allow")!;
      const foreign = signDecisionRecord(
        { ...genuine.claims, nonce: "foreign-nonce", effectHash: forgedHash },
        KEY_OTHER.privateKeyPem,
        KEY_OTHER.publicKeyPem,
      );
      writeJsonl(join(dir, "decisions.jsonl"), [...records, foreign]);
      const res = await read(pins(KEY_R.publicKeyPem));
      assert.equal(res.balanced, false);
      // The audit names the foreign record itself, before the row is looked at.
      assert.equal(res.finding.code, "issuer-key-mismatch", JSON.stringify(res.finding));
    });
  });

  it("the ledger's own third-party receipt, handed in by the caller, keeps its pinned trust", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0d-tp-same-", async (dir) => {
      writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [makeRow("r1", 1_000)], {
        storeReceipts: true,
        witnessClass: "third-party",
        receiptSigner: KEY_TP,
      });
      const fl = new FileLedger(dir);
      try {
        const effects = await fl.effects();
        const ledger = new Proxy(fl, {
          get(target, key) {
            if (key === "effects") return async () => effects;
            const value = Reflect.get(target, key, target) as unknown;
            return typeof value === "function" ? value.bind(target) : value;
          },
        });
        const opts = { ...PINNED_OPTS, thirdPartyTrust: { publicKeyPem: KEY_TP.publicKeyPem, party: "vendor", independent: true } };
        const without = await explain(ledger, "r1", opts);
        assert.equal(without.balanced, true);
        const handed = await explain(ledger, "r1", { ...opts, extract: effects[0]!.receipt! });
        assert.deepEqual(handed.warnings, without.warnings);
        assert.equal(handed.guarantee, without.guarantee);
      } finally {
        fl.close();
      }
    });
  });

  it("real createProxy run with approval and retry of a tool named duplicate-effect", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-p0d-tool-dup-", async (dir) => {
      const dupPolicy = loadPolicy(
        JSON.stringify({
          version: 1,
          default: "deny",
          approvalTtlMs: 86_400_000,
          rules: [
            {
              id: "dup-tool",
              tool: "duplicate-effect",
              requires: ["verax:read"],
              mode: "approve",
              text: "Running duplicate-effect requires approval.",
            },
          ],
        }),
      );
      const fl = new FileLedger(dir, { recordSigner: KEY_R });
      try {
        let clock = 1_000;
        const nonces = ["d1", "used-1", "r-try-1", "r-try-2"];
        let runs = 0;
        const proxy = createProxy({
          policy: dupPolicy,
          effectSigner: KEY_X,
          ledger: fl,
          now: () => (clock += 10),
          nonce: () => nonces.shift() ?? `n-${clock}`,
          inner: async (): Promise<ToolResult> => {
            runs += 1;
            return { content: [{ type: "text", text: `ok-${runs}` }], isError: false };
          },
        });

        const deferred = await proxy.call({ name: "duplicate-effect", arguments: { kind: "ok" } }, PRINCIPAL);
        assert.equal(deferred.isError, true);
        assert.match(deferred.content[0]?.text ?? "", /deferred:approval-required:d1/);
        const deferRec = (await fl.decisions())[0]!;

        const approved = await approvePending({
          ledger: fl,
          now: () => (clock += 10),
          nonce: () => "a1",
          ref: "d1",
          approverId: "op-1",
          via: "cli",
          policyHash: deferRec.claims.policyHash,
          approvals: proxy.approvals,
          inputsLog: proxy.inputsLog,
        });
        assert.equal(approved.ok, true);

        const firstRun = await proxy.call({ name: "duplicate-effect", arguments: { kind: "ok", _ref: "d1" } }, PRINCIPAL);
        assert.equal(firstRun.isError, false);
        assert.equal(runs, 1);
        const decs = await fl.decisions();
        const cp = signCheckpoint(
          buildCheckpointClaims(0, decs, 0, 10_000, null, totalsFromDecisionRecords, decisionRecordHash),
          KEY_W.privateKeyPem,
          KEY_W.publicKeyPem,
        );
        writeJsonl(join(dir, "checkpoints.jsonl"), [cp]);

        // One row stays balanced in explain, while verifyLedger treats every duplicate-effect class row as a refusal.
        const oneRowExplain = await explain(fl, "a1", PINNED_OPTS);
        assert.equal(oneRowExplain.balanced, true);
        assert.equal(oneRowExplain.finding.code, null);
        const oneRowVerify = await verifyLedger(dir, VERIFY_PINNED);
        assert.equal(oneRowVerify.ok, false);
        assert.ok(
          oneRowVerify.problems.some((p) => p.includes("duplicate-effect hash is not the fixed refusal: ref a1")),
          oneRowVerify.problems.join("; "),
        );

        // No row of this class counts as the call's own. The chain says that the approval was taken up.
        const secondRun = await proxy.call({ name: "duplicate-effect", arguments: { kind: "ok", _ref: "d1" } }, PRINCIPAL);
        assert.match(secondRun.content[0]?.text ?? "", /^denied:outcome-unknown:/);
        assert.equal(runs, 1);

        // FileLedger keys the refusal of a second row on the class name alone, so it takes one for a1.
        await fl.appendEffect((await fl.effects())[0]!.row, "self", "0".repeat(64));
        const effectsAfter = await fl.effects();
        assert.equal(effectsAfter.filter((e) => e.row.ref === "a1").length, 2);

        const twoRowExplain = await explain(fl, "a1", PINNED_OPTS);
        assertFail(
          twoRowExplain,
          {
            code: "effect-mismatch",
            detail: "the ledger holds more than one effect row for a1",
            count: 1,
          },
          "duplicate-effect two rows",
        );
      } finally {
        fl.close();
      }
    });
  });

  it("falsy extracts on sound and changed ledgers, falsy stored receipts, and zero extra classic-key-role verifications", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const malformedDetail = "the audit input or its configuration could not be read; no report could be computed";

    // Sound ledger: "", 0, false fail with presented-object-malformed, count 1, issuerMatches null, delta 0 role verifications
    await withTempDir("verax-p0d-falsy-sound-", async (dir) => {
      await writeEx2Ledger(dir);
      const fl = new FileLedger(dir);
      try {
        for (const ref of ["c1", "s1"] as const) {
          for (const [label, extract] of [
            ["empty-string", ""],
            ["zero", 0],
            ["false", false],
          ] as const) {
            const before = classicKeyRoleVerificationCount();
            const res = await explain(fl, ref, { ...PINNED_OPTS, extract: extract as unknown as SignedEffectExtract });
            const delta = classicKeyRoleVerificationCount() - before;
            assert.equal(delta, 0, `falsy sound ${ref} ${label}: zero role verifications`);
            assertFail(
              res,
              { code: "presented-object-malformed", detail: malformedDetail, count: 1, issuerMatches: null },
              `falsy sound ${ref} ${label}`,
            );
          }
        }
      } finally {
        fl.close();
      }
    });

    // Changed ledger (effectHash): "", 0, false fail with presented-object-malformed and zero role verifications
    await withTempDir("verax-p0d-falsy-changed-", async (dir) => {
      await writeEx2Ledger(dir);
      const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
      effects[0]!.row.effectHash = "0".repeat(64);
      writeJsonl(join(dir, "effects.jsonl"), effects);
      const fl = new FileLedger(dir);
      try {
        for (const ref of ["c1", "s1"] as const) {
          for (const [label, extract] of [
            ["empty-string", ""],
            ["zero", 0],
            ["false", false],
          ] as const) {
            const before = classicKeyRoleVerificationCount();
            const res = await explain(fl, ref, { ...PINNED_OPTS, extract: extract as unknown as SignedEffectExtract });
            const delta = classicKeyRoleVerificationCount() - before;
            assert.equal(delta, 0, `falsy changed ${ref} ${label}: zero role verifications`);
            assertFail(
              res,
              { code: "presented-object-malformed", detail: malformedDetail, count: 1, issuerMatches: null },
              `falsy changed ${ref} ${label}`,
            );
          }
        }
      } finally {
        fl.close();
      }
    });

    // valid-full: falsy extracts run 0 role verifications; {} and [null] still run 9
    await withTempDir("verax-p0d-falsy-valid-full-", async (dir) => {
      copyValidFull(dir);
      const fl = new FileLedger(dir);
      try {
        const ref = (await fl.decisions())[0]!.claims.ref!;
        for (const [label, extract, expectedDelta] of [
          ["empty-string", "", 0],
          ["zero", 0, 0],
          ["false", false, 0],
          ["empty-object", {}, 9],
          ["null-row", { body: { effects: [null] } }, 9],
        ] as const) {
          const before = classicKeyRoleVerificationCount();
          const res = await explain(fl, ref, {
            ...VALID_FULL_OPTS,
            extract: extract as unknown as SignedEffectExtract,
          });
          const delta = classicKeyRoleVerificationCount() - before;
          assert.equal(delta, expectedDelta, `valid-full ${label} role verification count`);
          assertFail(
            res,
            { code: "presented-object-malformed", detail: malformedDetail, count: 1, issuerMatches: null },
            `valid-full ${label}`,
          );
        }
      } finally {
        fl.close();
      }
    });

    // Falsy stored receipt keeps today's reading: row has no receipt
    await withTempDir("verax-p0d-falsy-stored-", async (dir) => {
      const r1 = makeRow("r1", 1_000);
      writeCustomLedger(dir, [{ ref: "r1", nonce: "n1", decision: "allow", ts: 1_000 }], [r1], { storeReceipts: false });
      const fl = new FileLedger(dir);
      try {
        const baseline = await explain(fl, "r1", PINNED_OPTS);
        assert.equal(baseline.balanced, true);
        for (const falsy of ["", 0, false] as const) {
          const effects = readJsonl<LedgerEffect>(join(dir, "effects.jsonl"));
          (effects[0] as unknown as { receipt: unknown }).receipt = falsy;
          const ledgerWithFalsyReceipt = Object.assign(Object.create(fl) as FileLedger, {
            effects: async () => effects,
          });
          const res = await explain(ledgerWithFalsyReceipt, "r1", PINNED_OPTS);
          assert.equal(res.balanced, true, `falsy stored receipt ${String(falsy)}`);
          assert.equal(res.finding.code, null, `falsy stored receipt code ${String(falsy)}`);
          assert.equal(res.finding.summary, baseline.finding.summary, `falsy stored receipt summary ${String(falsy)}`);
        }
      } finally {
        fl.close();
      }
    });
  });
});
