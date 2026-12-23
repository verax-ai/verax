import { strict as assert } from "node:assert";
import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { AUDIT_MAX_CHECKPOINTS, AUDIT_MAX_RECEIPTS, AUDIT_MAX_SETTLEMENTS } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  totalsFromDecisionRecords,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { decisionRecordHash, signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import { signEffectExtract } from "@cedulon/effect-extract";

import { runExplain } from "../../body/src/explain-cli.ts";
import { createBodyServices } from "../../body/src/wiring.ts";
import * as explainModule from "../src/explain.ts";
import { FileLedger } from "../src/ledger.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import type { ExplainOpts, ExplainResult, Ledger, LedgerEffect } from "../src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce, tickingNow } from "./helpers.ts";

const { explain } = explainModule;

type ClassicKeyRoleFinding = {
  code: "classic-key-role-mismatch";
  id: string;
  detail: string;
};

type RoleCheckFn = (
  records: readonly SignedDecisionRecord[],
  checkpoints: readonly SignedCheckpoint[],
  recordKeys: readonly string[],
  checkpointKey: string | null,
) => { widen: boolean; findings: ClassicKeyRoleFinding[] };

function getRoleCheck(): RoleCheckFn {
  const fn = (explainModule as Record<string, unknown>).checkClassicKeyRoles;
  assert.equal(typeof fn, "function", "checkClassicKeyRoles must be exported from explain.ts");
  return fn as RoleCheckFn;
}

function getRoleVerificationCount(): number {
  const fn = (explainModule as Record<string, unknown>).classicKeyRoleVerificationCount;
  assert.equal(typeof fn, "function", "classicKeyRoleVerificationCount must be exported from explain.ts");
  return (fn as () => number)();
}

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..", "..", "..");
const vectorDir = join(repoRoot, "test-vectors", "v1", "valid-full");
const vectorRecordKey = readFileSync(join(vectorDir, "pins", "record-key.pem"), "utf8");
const vectorWitnessKey = readFileSync(join(vectorDir, "pins", "witness-key.pem"), "utf8");
const policyFile = join(here, "..", "policy", "default.json");
const policy = loadPolicy(readFileSync(policyFile, "utf8"));

type BaseExplainResult = Omit<ExplainResult, "trustRoot"> & {
  trustRoot: Omit<ExplainResult["trustRoot"], "checkpointSource">;
};

type BaseSnapshots = Record<string, Record<string, BaseExplainResult>>;

let cachedBaseSnapshots: BaseSnapshots | null = null;
function baseSnapshots(): BaseSnapshots {
  if (cachedBaseSnapshots === null) {
    const path = join(here, "fixtures", "explain-key-roles-base.json");
    // Parts that several results share are written once; a result names them by position.
    const file = JSON.parse(readFileSync(path, "utf8")) as {
      parts: Record<string, unknown[]>;
      results: Record<string, Record<string, Record<string, unknown>>>;
    };
    const whole = (result: Record<string, unknown>) =>
      Object.fromEntries(
        Object.entries(result).map(([key, value]) => {
          const shared = file.parts[key];
          if (!shared) return [key, value];
          assert.ok(typeof value === "number" && value in shared, `${key} ${String(value)}`);
          return [key, shared[value]];
        }),
      );
    cachedBaseSnapshots = Object.fromEntries(
      Object.entries(file.results).map(([scenario, byRef]) => [
        scenario,
        Object.fromEntries(Object.entries(byRef).map(([ref, result]) => [ref, whole(result)])),
      ]),
    ) as unknown as BaseSnapshots;
  }
  return cachedBaseSnapshots;
}

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function seededEd25519(byte: number): { privateKeyPem: string; publicKeyPem: string } {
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

const KEY_R = RECORD_SIGNER;
const KEY_R2 = seededEd25519(0x66);
const KEY_W = EFFECT_SIGNER;
const KEY_T = seededEd25519(0x33);
const KEY_W2 = seededEd25519(0x44);
const KEY_REPLACE = seededEd25519(0x55);

const BROKEN_BEGIN_PUBLIC_KEY = "-----BEGIN PUBLIC KEY-----\nnot-valid-spki!\n-----END PUBLIC KEY-----\n";
const P256_PUBLIC_KEY = generateKeyPairSync("ec", { namedCurve: "P-256" })
  .publicKey.export({ type: "spki", format: "pem" })
  .toString();

function flipLastHex(hex: string): string {
  return `${hex.slice(0, -1)}${hex.endsWith("0") ? "1" : "0"}`;
}

function withTempDir<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  return fn(dir).finally(() => rmSync(dir, { recursive: true, force: true }));
}

function copyValidFull(dir: string): void {
  cpSync(join(vectorDir, "ledger"), dir, { recursive: true });
}

type KeyPair = { privateKeyPem: string; publicKeyPem: string };

async function writeSoundLedger(
  dir: string,
  opts?: {
    recordSigner?: KeyPair;
    effectSigner?: KeyPair;
    checkpointSigner?: KeyPair | null;
    carriedCheckpointKeyPem?: string;
  },
): Promise<{ decisions: SignedDecisionRecord[]; checkpoints: SignedCheckpoint[] }> {
  const recordSigner = opts?.recordSigner ?? KEY_R;
  const effectSigner = opts?.effectSigner ?? recordSigner;
  const checkpointSigner = opts?.checkpointSigner === undefined ? KEY_W : opts.checkpointSigner;
  const ledger = new FileLedger(dir);
  try {
    const proxy = createProxy({
      policy,
      recordSigner,
      effectSigner,
      ledger,
      now: tickingNow(1_000, 10),
      nonce: queuedNonce(["r1", "r2"]),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    await proxy.call(
      { name: "memory.put", arguments: { id: "a", body: { x: 1 }, source: { k: "v" }, validUntilMs: 99_999 } },
      { brain: "b1", scopes: new Set(["verax:memory"]) },
    );
    await proxy.call(
      { name: "memory.get", arguments: { id: "a" } },
      { brain: "b1", scopes: new Set() },
    );
    const decisions = await ledger.decisions();
    const checkpoints: SignedCheckpoint[] = [];
    if (checkpointSigner !== null) {
      const claims = buildCheckpointClaims(
        0,
        decisions,
        decisions[0]!.claims.timestampMs,
        decisions[decisions.length - 1]!.claims.timestampMs + 1,
        null,
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp = signCheckpoint(claims, checkpointSigner.privateKeyPem, checkpointSigner.publicKeyPem);
      if (opts?.carriedCheckpointKeyPem !== undefined) {
        cp.publicKeyPem = opts.carriedCheckpointKeyPem;
      }
      checkpoints.push(cp);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`);
    }
    return { decisions, checkpoints };
  } finally {
    await ledger.close();
  }
}

/**
 * Compares the whole `ExplainResult` deeply against the recorded base (`9682c9b`)
 * result when no in-ledger checkpoint condition was added (`"pinned"` or `"none"`).
 * Only `trustRoot.checkpointSource` is checked separately and removed before deepEqual.
 */
function assertWholeMatchesBase(
  actual: ExplainResult,
  base: BaseExplainResult,
  expectedCheckpointSource: "pinned" | "none",
  msg?: string,
  expectedAuditContext?: ExplainResult["finding"]["auditContext"],
): void {
  assert.equal((actual.trustRoot as { checkpointSource?: string }).checkpointSource, expectedCheckpointSource, msg);
  const { checkpointSource: _removed, ...actualTrustRoot } = actual.trustRoot as ExplainResult["trustRoot"] & {
    checkpointSource?: string;
  };
  if (expectedAuditContext !== undefined) {
    assert.deepEqual(actual.finding.auditContext, expectedAuditContext, msg);
    const { auditContext: _ac, ...actualFinding } = actual.finding;
    assert.deepEqual({ ...actual, trustRoot: actualTrustRoot, finding: actualFinding }, base, msg);
    return;
  }
  assert.deepEqual({ ...actual, trustRoot: actualTrustRoot }, base, msg);
}

/**
 * Compares the whole `ExplainResult` deeply against the recorded base (`9682c9b`)
 * result when `checkpointSource` is `"in-ledger"`.
 * Asserts the real `checkpointSource`, `guarantee`, `finding.label`, and the
 * added condition in `finding.summary` separately, then deeply compares the rest
 * of the whole `ExplainResult` without projecting or overwriting fields.
 */
function assertWholeMatchesBaseInLedger(
  actual: ExplainResult,
  base: BaseExplainResult,
  msg?: string,
  expectedAuditContext?: ExplainResult["finding"]["auditContext"],
): void {
  assert.equal((actual.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", msg);
  assert.equal(actual.guarantee, "conditional", msg);
  assert.equal(actual.finding.label, "conditional", msg);
  if (actual.balanced || actual.witnessClass === "third-party") {
    assert.match(actual.finding.summary, /checkpoint key taken from the ledger/, msg);
    const strippedSummary = actual.finding.summary
      .replace("; checkpoint key taken from the ledger", "")
      .replace("checkpoint key taken from the ledger; ", "")
      .replace(" (conditional: checkpoint key taken from the ledger)", "");
    assert.equal(strippedSummary, base.finding.summary, msg);
  } else {
    assert.equal(actual.finding.summary, base.finding.summary, msg);
  }
  const { checkpointSource: _removed, ...actualTrustRoot } = actual.trustRoot as ExplainResult["trustRoot"] & {
    checkpointSource?: string;
  };
  const { guarantee: _ag, finding: actualFinding, ...actualRest } = actual;
  const { label: _al, summary: _as, ...actualFindingRest } = actualFinding;
  const { guarantee: _bg, finding: baseFinding, ...baseRest } = base;
  const { label: _bl, summary: _bs, ...baseFindingRest } = baseFinding;
  if (expectedAuditContext !== undefined) {
    assert.deepEqual(actualFindingRest.auditContext, expectedAuditContext, msg);
    const { auditContext: _ac, ...withoutAuditContext } = actualFindingRest;
    assert.deepEqual(
      { ...actualRest, trustRoot: actualTrustRoot, finding: withoutAuditContext },
      { ...baseRest, finding: baseFindingRest },
      msg,
    );
    return;
  }
  assert.deepEqual(
    { ...actualRest, trustRoot: actualTrustRoot, finding: actualFindingRest },
    { ...baseRest, finding: baseFindingRest },
    msg,
  );
}

async function explainAllRefs(
  dir: string,
  opts?: ExplainOpts & { checkpointPublicKeyPem?: string },
): Promise<Map<string, ExplainResult>> {
  const ledger = new FileLedger(dir);
  try {
    const decisions = await ledger.decisions();
    const out = new Map<string, ExplainResult>();
    for (const d of decisions) {
      const ref = d.claims.ref!;
      out.set(ref, await explain(ledger, ref, opts));
    }
    return out;
  } finally {
    await ledger.close();
  }
}

function readDecisions(dir: string): SignedDecisionRecord[] {
  return readFileSync(join(dir, "decisions.jsonl"), "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as SignedDecisionRecord);
}

function readCheckpoints(dir: string): SignedCheckpoint[] {
  return readFileSync(join(dir, "checkpoints.jsonl"), "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as SignedCheckpoint);
}

const WARN_EXTRACT_UNPINNED = {
  id: "extract",
  code: "unauthenticated-extract",
  detail:
    "no verifier-supplied effect-extract key; the signature proves internal consistency, not that the named channel produced the extract, so the completeness guarantee is conditional",
};

describe("explain classic key roles", () => {
  it("EX1a: valid-full with record key is balanced for all 8 refs (in-ledger and pinned)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-ex1a-", async (dir) => {
      copyValidFull(dir);
      const inLedger = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: vectorRecordKey } });
      assert.equal(inLedger.size, 8);
      for (const [ref, r] of inLedger) {
        assert.equal(r.balanced, true, `${ref} should be balanced in-ledger, got ${r.finding.code}: ${r.finding.summary}`);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
        assert.equal(r.trustRoot.issuerMatches, true, ref);
        assert.equal(r.guarantee, "conditional", ref);
        assert.match(r.finding.summary, /checkpoint key taken from the ledger/, `${ref}: ${r.finding.summary}`);
      }

      const pinned = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: vectorRecordKey },
        checkpointPublicKeyPem: vectorWitnessKey,
      });
      assert.equal(pinned.size, 8);
      for (const [ref, r] of pinned) {
        assert.equal(r.balanced, true, `${ref} should be balanced with pinned witness key`);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "pinned", ref);
        assert.equal(r.trustRoot.issuerMatches, true, ref);
        assert.doesNotMatch(r.finding.summary, /checkpoint key taken from the ledger/, `${ref}: ${r.finding.summary}`);
      }
    });
  });

  it("EX1b: body audit.explain on a checkpointed ledger is balanced with own-key and in-ledger conditions; CLI output matches base", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-ex1b-body-", async (dir) => {
      const services = createBodyServices({
        stateDir: dir,
        policyFile,
        recordSigner: KEY_R,
        effectSigner: KEY_R,
        now: tickingNow(1_000, 10),
        nonce: queuedNonce(["call-1", "explain-1"]),
      });
      try {
        await services.proxy.call(
          {
            name: "memory.put",
            arguments: { id: "k1", body: { ok: 1 }, source: { kind: "test" }, validUntilMs: 99_999 },
          },
          { brain: "brain-1", scopes: new Set(["verax:memory"]) },
        );
        const bodyDecs = await services.ledger.decisions();
        const cpClaims = buildCheckpointClaims(
          0,
          bodyDecs,
          bodyDecs[0]!.claims.timestampMs,
          bodyDecs[bodyDecs.length - 1]!.claims.timestampMs + 1,
          null,
          totalsFromDecisionRecords,
          decisionRecordHash,
        );
        const cp = signCheckpoint(cpClaims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
        writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`);

        const toolRes = await services.proxy.call(
          { name: "audit.explain", arguments: { ref: "call-1" } },
          { brain: "brain-1", scopes: new Set(["verax:read"]) },
        );
        assert.equal(toolRes.isError, false);
        const parsed = JSON.parse(toolRes.content[0]?.text ?? "{}") as {
          trustRoot: { source: string | null; checkpointSource?: string; issuerMatches: boolean | null };
          finding: { code: string | null; summary: string };
          guarantee: string;
        };
        assert.equal(parsed.trustRoot.source, "own-key");
        assert.equal(parsed.trustRoot.checkpointSource, "in-ledger");
        assert.equal(parsed.trustRoot.issuerMatches, true);
        assert.equal(parsed.finding.code, null);
        assert.equal(parsed.guarantee, "conditional");
        assert.ok(parsed.finding.summary.startsWith("audit: balanced (conditional:"), parsed.finding.summary);
        assert.match(parsed.finding.summary, /issuer pinned to own key/, parsed.finding.summary);
        assert.match(parsed.finding.summary, /checkpoint key taken from the ledger/, parsed.finding.summary);
        assert.match(parsed.finding.summary, /self witness/, parsed.finding.summary);
      } finally {
        await services.ledger.close();
      }
    });

    await withTempDir("verax-ex1b-cli-", async (dir) => {
      copyValidFull(dir);
      const ref = "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1";
      process.env.VERAX_RECORD_PUBKEY_PIN = vectorRecordKey;
      try {
        let out = "";
        let err = "";
        const code = await runExplain([dir, ref], { write: (s) => { out += s; } }, { write: (s) => { err += s; } });
        assert.equal(code, 0);
        assert.equal(err, "");
        assert.equal(
          out,
          `model none\nref: ${ref}\ndecision: defer\nreason: approval-required\n`,
        );
      } finally {
        delete process.env.VERAX_RECORD_PUBKEY_PIN;
      }
    });
  });

  it("roles with W pinned: four cross-role mismatches on exported check and explain (including summary count on object with both codes)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const roleCheck = getRoleCheck();

    // 1. Record signed with W carrying W (nonce === ref === "r2": has both issuer-key-mismatch and classic-key-role-mismatch)
    await withTempDir("verax-role-rw-w-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      assert.equal(decs[1]!.claims.nonce, decs[1]!.claims.ref);
      decs[1] = signDecisionRecord(decs[1]!.claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      const cps = readCheckpoints(dir);

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], KEY_W.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "r2");

      const results = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
      }
      // Cedulon's finding comes before classic-key-role-mismatch on the same object.
      // refFindings has both issuer-key-mismatch and classic-key-role-mismatch (2) + issuer part (1) = 3.
      assert.equal(results.get("r2")!.finding.code, "issuer-key-mismatch");
      assert.equal(results.get("r2")!.finding.summary, "audit: 3 finding(s) → FAIL");
      assert.equal(results.get("r1")!.finding.code, "window-coverage");
      assert.equal(results.get("r1")!.finding.summary, "audit: 2 finding(s) → FAIL");
    });

    // 2. Record signed with W carrying R
    await withTempDir("verax-role-rw-r-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const signed = signDecisionRecord(decs[1]!.claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      signed.publicKeyPem = KEY_R.publicKeyPem;
      decs[1] = signed;
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      const cps = readCheckpoints(dir);

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], KEY_W.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "r2");

      const results = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
      }
      // Local receipt-chain-break comes first on r2 (bad carried-key signature).
      assert.equal(results.get("r2")!.finding.code, "receipt-chain-break");
      assert.equal(results.get("r1")!.finding.code, "window-coverage");
    });

    // 3. Checkpoint signed with R carrying R (balanced on base, not balanced after)
    await withTempDir("verax-role-cpr-r-", async (dir) => {
      await writeSoundLedger(dir, { checkpointSigner: KEY_R });
      const decs = readDecisions(dir);
      const cps = readCheckpoints(dir);

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], KEY_W.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "epoch-0");

      const results = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
        assert.equal(r.finding.code, "classic-key-role-mismatch", ref);
        assert.equal(r.finding.summary, "audit: 1 finding(s) → FAIL", ref);
      }
    });

    // 4. Checkpoint signed with R carrying W
    await withTempDir("verax-role-cpr-w-", async (dir) => {
      await writeSoundLedger(dir, { checkpointSigner: KEY_R, carriedCheckpointKeyPem: KEY_W.publicKeyPem });
      const decs = readDecisions(dir);
      const cps = readCheckpoints(dir);

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], KEY_W.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "epoch-0");

      const results = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
        assert.equal(r.finding.code, "classic-key-role-mismatch", ref);
        assert.equal(r.finding.summary, "audit: 1 finding(s) → FAIL", ref);
      }
    });
  });

  it("roles with W taken from the ledger (earlier row carries W): same four cases", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const roleCheck = getRoleCheck();

    // 1. Record signed with W carrying W
    await withTempDir("verax-role-inledger-rw-w-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      decs[1] = signDecisionRecord(decs[1]!.claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      const cps = readCheckpoints(dir);

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], cps[0]!.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "r2");

      const results = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
      }
      assert.equal(results.get("r2")!.finding.code, "issuer-key-mismatch");
      assert.equal(results.get("r2")!.finding.summary, "audit: 3 finding(s) → FAIL");
    });

    // 2. Record signed with W carrying R
    await withTempDir("verax-role-inledger-rw-r-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const signed = signDecisionRecord(decs[1]!.claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      signed.publicKeyPem = KEY_R.publicKeyPem;
      decs[1] = signed;
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      const cps = readCheckpoints(dir);

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], cps[0]!.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "r2");

      const results = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
      }
      assert.equal(results.get("r2")!.finding.code, "receipt-chain-break");
    });

    // 3. Epoch 0 carries W; epoch 1 signed with R carrying R
    await withTempDir("verax-role-inledger-cpr-r-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const cp0 = readCheckpoints(dir)[0]!;
      const cp1Claims = buildCheckpointClaims(
        1,
        [],
        cp0.claims.endMs,
        cp0.claims.endMs + 10,
        checkpointHash(cp0),
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp1 = signCheckpoint(cp1Claims, KEY_R.privateKeyPem, KEY_R.publicKeyPem);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp0)}\n${JSON.stringify(cp1)}\n`);
      const cps = [cp0, cp1];

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], cp0.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "epoch-1");

      const results = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
      }
    });

    // 4. Epoch 0 carries W; epoch 1 signed with R carrying W
    await withTempDir("verax-role-inledger-cpr-w-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const cp0 = readCheckpoints(dir)[0]!;
      const cp1Claims = buildCheckpointClaims(
        1,
        [],
        cp0.claims.endMs,
        cp0.claims.endMs + 10,
        checkpointHash(cp0),
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp1 = signCheckpoint(cp1Claims, KEY_R.privateKeyPem, KEY_R.publicKeyPem);
      cp1.publicKeyPem = KEY_W.publicKeyPem;
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp0)}\n${JSON.stringify(cp1)}\n`);
      const cps = [cp0, cp1];

      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], cp0.publicKeyPem);
      assert.equal(check.widen, false);
      assert.equal(check.findings.length, 1);
      assert.equal(check.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(check.findings[0]!.id, "epoch-1");

      const results = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, r] of results) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
      }
    });
  });

  it("no ledger reads better by the wider set (six single-change variants, whole ExplainResult compared deeply to base)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const roleCheck = getRoleCheck();
    const snaps = baseSnapshots();

    async function assertMatchesBaseScenario(
      dir: string,
      scenario: string,
      expectedAuditContext:
        | ExplainResult["finding"]["auditContext"]
        | ((ref: string) => ExplainResult["finding"]["auditContext"]),
    ): Promise<void> {
      const expectedByRef = snaps[scenario]!;
      assert.ok(expectedByRef, `missing base snapshot ${scenario}`);
      const decs = readDecisions(dir);
      const cps = readCheckpoints(dir);
      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], KEY_W.publicKeyPem);
      assert.equal(check.widen, false);
      assert.deepEqual(check.findings, []);

      const inLedger = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      const pinned = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      assert.equal(inLedger.size, Object.keys(expectedByRef).length);
      for (const [ref, base] of Object.entries(expectedByRef)) {
        const expectedContext =
          typeof expectedAuditContext === "function" ? expectedAuditContext(ref) : expectedAuditContext;
        assertWholeMatchesBaseInLedger(
          inLedger.get(ref)!,
          base,
          `${scenario} in-ledger ${ref}`,
          expectedContext,
        );
        assertWholeMatchesBase(
          pinned.get(ref)!,
          base,
          "pinned",
          `${scenario} pinned ${ref}`,
          expectedContext,
        );
      }
    }

    const epoch0IssuerContext = {
      findings: [{ code: "issuer-key-mismatch", id: "epoch-0" }],
      warnings: [],
    };
    const epoch0And1IssuerContext = {
      findings: [
        { code: "issuer-key-mismatch", id: "epoch-0" },
        { code: "issuer-key-mismatch", id: "epoch-1" },
      ],
      warnings: [],
    };

    // 1. One signature byte of an early record flipped (still carries R)
    await withTempDir("verax-nobetter-1-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      decs[0]!.coseHex = flipLastHex(decs[0]!.coseHex);
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      await assertMatchesBaseScenario(dir, "sound_nobetter_1", epoch0IssuerContext);
    });

    // 2. A record signed by a third key that carries R
    await withTempDir("verax-nobetter-2-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const signed = signDecisionRecord(decs[1]!.claims, KEY_T.privateKeyPem, KEY_T.publicKeyPem);
      signed.publicKeyPem = KEY_R.publicKeyPem;
      decs[1] = signed;
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      await assertMatchesBaseScenario(dir, "sound_nobetter_2", epoch0IssuerContext);
    });

    // 3. A record signed by a third key that carries itself
    await withTempDir("verax-nobetter-3-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      decs[1] = signDecisionRecord(decs[1]!.claims, KEY_T.privateKeyPem, KEY_T.publicKeyPem);
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      await assertMatchesBaseScenario(dir, "sound_nobetter_3", epoch0IssuerContext);
    });

    // 4. Twelve records signed by a third key carrying itself
    await withTempDir("verax-nobetter-4-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      let prev = decisionRecordHash(decs[decs.length - 1]!);
      for (let i = 0; i < 12; i += 1) {
        const claims = {
          ...decs[1]!.claims,
          inputsHash: null,
          ref: `t-${i}`,
          nonce: `t-${i}`,
          timestampMs: 1_020 + i * 10,
          prevRecordHash: prev,
        };
        const signed = signDecisionRecord(claims, KEY_T.privateKeyPem, KEY_T.publicKeyPem);
        prev = decisionRecordHash(signed);
        decs.push(signed);
      }
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      const cpClaims = buildCheckpointClaims(
        0,
        decs,
        decs[0]!.claims.timestampMs,
        decs[decs.length - 1]!.claims.timestampMs + 1,
        null,
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp = signCheckpoint(cpClaims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`);
      await assertMatchesBaseScenario(dir, "sound_nobetter_4", (ref) =>
        ref.startsWith("t-")
          ? epoch0IssuerContext
          : {
              findings: [
                { code: "issuer-key-mismatch", id: "receipts" },
                { code: "issuer-key-mismatch", id: "epoch-0" },
              ],
              warnings: [],
            },
      );
    });

    // 5. A checkpoint with one signature byte changed
    await withTempDir("verax-nobetter-5-", async (dir) => {
      await writeSoundLedger(dir);
      const cp = readCheckpoints(dir)[0]!;
      cp.coseHex = flipLastHex(cp.coseHex);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`);
      await assertMatchesBaseScenario(dir, "sound_nobetter_5", epoch0IssuerContext);
    });

    // 6. A second checkpoint signed by a third key
    await withTempDir("verax-nobetter-6-", async (dir) => {
      await writeSoundLedger(dir);
      const cp0 = readCheckpoints(dir)[0]!;
      const cp1Claims = buildCheckpointClaims(
        1,
        [],
        cp0.claims.endMs,
        cp0.claims.endMs + 10,
        checkpointHash(cp0),
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp1 = signCheckpoint(cp1Claims, KEY_T.privateKeyPem, KEY_T.publicKeyPem);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp0)}\n${JSON.stringify(cp1)}\n`);
      await assertMatchesBaseScenario(dir, "sound_nobetter_6", epoch0And1IssuerContext);
    });
  });

  it("one key in both roles: no finding, balanced", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const roleCheck = getRoleCheck();
    await withTempDir("verax-same-key-", async (dir) => {
      await writeSoundLedger(dir, { recordSigner: KEY_R, effectSigner: KEY_R, checkpointSigner: KEY_R });
      const decs = readDecisions(dir);
      const cps = readCheckpoints(dir);
      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], KEY_R.publicKeyPem);
      assert.equal(check.widen, true);
      assert.deepEqual(check.findings, []);

      for (const opts of [
        { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem }, checkpointPublicKeyPem: KEY_R.publicKeyPem },
        { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } },
      ]) {
        const results = await explainAllRefs(dir, opts);
        for (const [ref, r] of results) {
          assert.equal(r.balanced, true, ref);
          assert.equal(r.finding.code, null, ref);
          assert.equal(r.trustRoot.issuerMatches, true, ref);
        }
      }
    });
  });

  it("two record keys where each signed some records, and a list with one readable and one unreadable record key", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const roleCheck = getRoleCheck();

    // Two record keys where r1 is signed by KEY_R and r2 is signed by KEY_R2
    await withTempDir("verax-two-rec-keys-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      decs[1] = signDecisionRecord(decs[1]!.claims, KEY_R2.privateKeyPem, KEY_R2.publicKeyPem);
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      const cpClaims = buildCheckpointClaims(
        0,
        decs,
        decs[0]!.claims.timestampMs,
        decs[decs.length - 1]!.claims.timestampMs + 1,
        null,
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp = signCheckpoint(cpClaims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`);

      const twoKeys = [KEY_R.publicKeyPem, KEY_R2.publicKeyPem];
      const check = roleCheck(decs, [cp], twoKeys, KEY_W.publicKeyPem);
      assert.equal(check.widen, true);
      assert.deepEqual(check.findings, []);

      for (const withPin of [false, true]) {
        const res = await explainAllRefs(dir, {
          issuerTrust: { publicKeyPem: twoKeys },
          ...(withPin ? { checkpointPublicKeyPem: KEY_W.publicKeyPem } : {}),
        });
        for (const [ref, r] of res) {
          assert.equal(r.balanced, true, `twoKeys withPin=${withPin} ${ref}`);
          assert.equal(r.trustRoot.issuerMatches, true, ref);
          assert.equal(r.finding.code, null, ref);
          assert.equal(
            (r.trustRoot as { checkpointSource?: string }).checkpointSource,
            withPin ? "pinned" : "in-ledger",
            ref,
          );
        }
      }

      // A checkpoint signed by the second record key KEY_R2 while W is pinned emits classic-key-role-mismatch
      const cpByR2 = signCheckpoint(cpClaims, KEY_R2.privateKeyPem, KEY_R2.publicKeyPem);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cpByR2)}\n`);
      const badCheck = roleCheck(decs, [cpByR2], twoKeys, KEY_W.publicKeyPem);
      assert.equal(badCheck.widen, false);
      assert.equal(badCheck.findings.length, 1);
      assert.equal(badCheck.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(badCheck.findings[0]!.id, "epoch-0");
      const badRes = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: twoKeys },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      for (const [ref, r] of badRes) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.finding.code, "classic-key-role-mismatch", ref);
      }
    });

    // A list with one readable and one unreadable record key
    await withTempDir("verax-mixed-rec-keys-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const cps = readCheckpoints(dir);
      for (const mixed of [
        ["not-a-key", KEY_R.publicKeyPem],
        [KEY_R.publicKeyPem, "not-a-key"],
      ]) {
        const check = roleCheck(decs, cps, mixed, KEY_W.publicKeyPem);
        assert.equal(check.widen, true);
        assert.deepEqual(check.findings, []);

        for (const withPin of [false, true]) {
          const res = await explainAllRefs(dir, {
            issuerTrust: { publicKeyPem: mixed },
            ...(withPin ? { checkpointPublicKeyPem: KEY_W.publicKeyPem } : {}),
          });
          for (const [ref, r] of res) {
            assert.equal(r.balanced, true, `${ref}`);
            assert.equal(r.trustRoot.issuerMatches, true, `${ref}`);
            assert.equal(r.finding.code, "trust-key-unreadable", `${ref}`);
            assert.match(r.finding.detail ?? "", /1 of the pinned issuer keys could not be read/, `${ref}`);
            assert.equal(
              (r.trustRoot as { checkpointSource?: string }).checkpointSource,
              withPin ? "pinned" : "in-ledger",
              `${ref}`,
            );
          }
        }
      }
    });
  });

  it("checkpoint pin mismatches, empty/spaces pin, broken BEGIN PUBLIC KEY, P-256 key, and non-string publicKeyPem on first row", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const roleCheck = getRoleCheck();
    const snaps = baseSnapshots();

    await withTempDir("verax-cp-pin-cases-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const cps = readCheckpoints(dir);

      // Different checkpoint pin -> every ref not balanced
      const wrongPin = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_T.publicKeyPem,
      });
      for (const [ref, r] of wrongPin) {
        assert.equal(r.balanced, false, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "pinned", ref);
      }

      // Empty or spaces pin -> treated as absent (in-ledger)
      for (const blank of ["", "   \t\n  "]) {
        const blankRes = await explainAllRefs(dir, {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          checkpointPublicKeyPem: blank,
        });
        for (const [ref, r] of blankRes) {
          assert.equal(r.balanced, true, ref);
          assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
          assert.match(r.finding.summary, /checkpoint key taken from the ledger/, ref);
        }
      }

      // Unusable pinned keys: broken BEGIN PUBLIC KEY and P-256 -> whole result matches base
      const baseFail = snaps.sound_baseFail!;
      for (const badKey of [BROKEN_BEGIN_PUBLIC_KEY, P256_PUBLIC_KEY]) {
        const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], badKey);
        assert.equal(check.widen, false);
        assert.deepEqual(check.findings, []);

        const res = await explainAllRefs(dir, {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          checkpointPublicKeyPem: badKey,
        });
        for (const [ref, base] of Object.entries(baseFail)) {
          assertWholeMatchesBase(res.get(ref)!, base, "pinned", `bad pinned key ${ref}`, {
            findings: [{ code: "issuer-key-mismatch", id: "epoch-0" }],
            warnings: [],
          });
        }
      }
    });

    // Unusable first carried key holding BEGIN PUBLIC KEY in-ledger (search does not go on to later row)
    for (const badKey of [BROKEN_BEGIN_PUBLIC_KEY, P256_PUBLIC_KEY]) {
      await withTempDir("verax-cp-inledger-bad-", async (dir) => {
        await writeSoundLedger(dir);
        const cp0 = readCheckpoints(dir)[0]!;
        const cp1Claims = buildCheckpointClaims(
          1,
          [],
          cp0.claims.endMs,
          cp0.claims.endMs + 10,
          checkpointHash(cp0),
          totalsFromDecisionRecords,
          decisionRecordHash,
        );
        const cp1 = signCheckpoint(cp1Claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
        const cp0Bad = { ...cp0, publicKeyPem: badKey };
        writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp0Bad)}\n${JSON.stringify(cp1)}\n`);

        const decs = readDecisions(dir);
        const cps = readCheckpoints(dir);
        const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], badKey);
        assert.equal(check.widen, false);
        assert.deepEqual(check.findings, []);

        const res = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
        for (const [ref, r] of res) {
          assert.equal(r.balanced, false, ref);
          assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
          assert.equal(r.finding.code, "window-coverage", ref);
        }
      });
    }

    // First row whose publicKeyPem is not a string and a second row that is sound: key taken from row 2
    await withTempDir("verax-cp-nonstring-pub-", async (dir) => {
      await writeSoundLedger(dir);
      const cp0 = readCheckpoints(dir)[0]!;
      const cp1Claims = buildCheckpointClaims(
        1,
        [],
        cp0.claims.endMs,
        cp0.claims.endMs + 10,
        checkpointHash(cp0),
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp1 = signCheckpoint(cp1Claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      const cp0NonString = { ...cp0, publicKeyPem: 123 };
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp0NonString)}\n${JSON.stringify(cp1)}\n`);

      const res = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, r] of res) {
        assert.equal(r.balanced, true, ref);
        assert.equal(r.trustRoot.issuerMatches, true, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
        assert.match(r.finding.summary, /checkpoint key taken from the ledger/, ref);
      }

      // Same shape, but row 0 was signed by R: row 2 still supplies W, so row 0 is classic-key-role-mismatch
      const cp0ByR = {
        ...signCheckpoint(cp0.claims, KEY_R.privateKeyPem, KEY_R.publicKeyPem),
        publicKeyPem: 123,
      };
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp0ByR)}\n${JSON.stringify(cp1)}\n`);
      const badCheck = roleCheck(
        readDecisions(dir),
        readCheckpoints(dir),
        [KEY_R.publicKeyPem],
        cp1.publicKeyPem,
      );
      assert.equal(badCheck.widen, false);
      assert.equal(badCheck.findings.length, 1);
      assert.equal(badCheck.findings[0]!.code, "classic-key-role-mismatch");
      assert.equal(badCheck.findings[0]!.id, "epoch-0");
      const badRes = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, r] of badRes) {
        assert.equal(r.balanced, false, ref);
        assert.equal(r.trustRoot.issuerMatches, false, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
      }
      // Cedulon's issuer-key-mismatch on epoch-1 comes before classic-key-role-mismatch on epoch-0.
      assert.equal(badRes.get("r2")!.finding.code, "issuer-key-mismatch");
    });
  });

  it("two checkpoints with different keys and no pin: widen false, whole result matches base except source/condition/guarantee", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const roleCheck = getRoleCheck();
    const snaps = baseSnapshots();
    await withTempDir("verax-twocp-diff-", async (dir) => {
      await writeSoundLedger(dir);
      const cp0 = readCheckpoints(dir)[0]!;
      const cp1Claims = buildCheckpointClaims(
        1,
        [],
        cp0.claims.endMs,
        cp0.claims.endMs + 10,
        checkpointHash(cp0),
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const cp1 = signCheckpoint(cp1Claims, KEY_W2.privateKeyPem, KEY_W2.publicKeyPem);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp0)}\n${JSON.stringify(cp1)}\n`);

      const decs = readDecisions(dir);
      const cps = readCheckpoints(dir);
      const check = roleCheck(decs, cps, [KEY_R.publicKeyPem], cp0.publicKeyPem);
      assert.equal(check.widen, false);
      assert.deepEqual(check.findings, []);

      const res = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, base] of Object.entries(snaps.sound_twoCpDiff!)) {
        assertWholeMatchesBaseInLedger(res.get(ref)!, base, `twoCpDiff ${ref}`, {
          findings: [
            { code: "issuer-key-mismatch", id: "epoch-0" },
            { code: "issuer-key-mismatch", id: "epoch-1" },
          ],
          warnings: [],
        });
      }
    });
  });

  it("replaced checkpoints.jsonl, failing in-ledger self-witness, failing in-ledger third-party witness, deleted checkpoints.jsonl, and pinned W refusal", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const snaps = baseSnapshots();
    await withTempDir("verax-replace-delete-cp-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);

      // Replace checkpoints.jsonl signed by a new key, no pin -> balanced, conditional, with the condition
      const replacedClaims = buildCheckpointClaims(
        0,
        decs,
        decs[0]!.claims.timestampMs,
        decs[decs.length - 1]!.claims.timestampMs + 1,
        null,
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const replacedCp = signCheckpoint(replacedClaims, KEY_REPLACE.privateKeyPem, KEY_REPLACE.publicKeyPem);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(replacedCp)}\n`);

      const replacedInLedger = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, r] of replacedInLedger) {
        assert.equal(r.balanced, true, ref);
        assert.equal(r.guarantee, "conditional", ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger", ref);
        assert.match(r.finding.summary, /checkpoint key taken from the ledger/, ref);
      }

      // With W pinned -> not balanced
      const replacedPinnedW = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      for (const [ref, r] of replacedPinnedW) {
        assert.equal(r.balanced, false, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "pinned", ref);
      }

      // Failing answer on an in-ledger ledger with self witness -> conditional, failing summary in today's form
      const cpBroken = { ...replacedCp, coseHex: flipLastHex(replacedCp.coseHex) };
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cpBroken)}\n`);
      const failingInLedger = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      const failR1 = failingInLedger.get("r1")!;
      assert.equal(failR1.balanced, false);
      assert.equal(failR1.witnessClass, "self");
      assert.equal(failR1.guarantee, "conditional");
      assert.equal(failR1.finding.label, "conditional");
      assert.equal((failR1.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger");
      assert.equal(failR1.finding.summary, "audit: 2 finding(s) → FAIL");

      // Delete checkpoints.jsonl -> whole result matches base
      unlinkSync(join(dir, "checkpoints.jsonl"));
      const deletedRes = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      for (const [ref, base] of Object.entries(snaps.soundNoCp_pinnedR!)) {
        assertWholeMatchesBase(deletedRes.get(ref)!, base, "none", `deleted cp ${ref}`);
      }
    });

    // Failing third-party witness on an in-ledger ledger: the condition is in the summary
    await withTempDir("verax-fail-tp-inledger-", async (dir) => {
      await writeSoundLedger(dir);
      const effects = readFileSync(join(dir, "effects.jsonl"), "utf8")
        .trim()
        .split("\n")
        .map(
          (line) =>
            JSON.parse(line) as {
              row: { ref: string; effectClass: string; effectHash: string; timestampMs: number; actor?: string };
            },
        );
      const row = effects[0]!.row;
      const tpExtract = signEffectExtract(
        {
          deciderId: "verax-proxy",
          channelId: "verax-body",
          windowStartMs: row.timestampMs,
          windowEndMs: row.timestampMs + 1,
          effects: [row],
        },
        KEY_T.privateKeyPem,
        KEY_T.publicKeyPem,
      );
      writeFileSync(
        join(dir, "effects.jsonl"),
        `${JSON.stringify({ row, witnessClass: "third-party", receipt: tpExtract })}\n`,
      );
      const cp = readCheckpoints(dir)[0]!;
      cp.coseHex = flipLastHex(cp.coseHex);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(cp)}\n`);

      const ledger = new FileLedger(dir);
      try {
        // Without thirdPartyTrust
        const unpinnedTp = await explain(ledger, "r1", { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
        assert.equal(unpinnedTp.balanced, false);
        assert.equal(unpinnedTp.witnessClass, "third-party");
        assert.equal((unpinnedTp.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger");
        assert.equal(unpinnedTp.guarantee, "conditional");
        assert.equal(unpinnedTp.finding.label, "conditional");
        assert.match(unpinnedTp.finding.summary, /^audit: \d+ finding\(s\) → FAIL \(conditional: /);
        assert.match(unpinnedTp.finding.summary, /checkpoint key taken from the ledger/);

        // With pinned independent thirdPartyTrust: in-ledger checkpoint condition still appears in failing summary
        const pinnedTp = await explain(ledger, "r1", {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          thirdPartyTrust: { publicKeyPem: KEY_T.publicKeyPem, party: "Shop", independent: true },
        });
        assert.equal(pinnedTp.balanced, false);
        assert.equal(pinnedTp.witnessClass, "third-party");
        assert.equal((pinnedTp.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger");
        assert.equal(pinnedTp.guarantee, "conditional");
        assert.equal(pinnedTp.finding.label, "conditional");
        assert.match(pinnedTp.finding.summary, /^audit: \d+ finding\(s\) → FAIL \(conditional: /);
        assert.match(pinnedTp.finding.summary, /checkpoint key taken from the ledger/);
      } finally {
        await ledger.close();
      }
    });
  });

  it("no record key set, empty list, and unreadable keys match whole base result except checkpointSource (with and without checkpoint pin)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const snaps = baseSnapshots();
    const cases: Array<{ label: string; vfKey: string; noCpKey: string; baseOpts?: ExplainOpts }> = [
      { label: "none", vfKey: "validFull_none", noCpKey: "soundNoCp_none", baseOpts: undefined },
      {
        label: "empty",
        vfKey: "validFull_empty",
        noCpKey: "soundNoCp_empty",
        baseOpts: { issuerTrust: { publicKeyPem: [] } },
      },
      {
        label: "unreadable",
        vfKey: "validFull_unreadable",
        noCpKey: "soundNoCp_unreadable",
        baseOpts: { issuerTrust: { publicKeyPem: ["not-a-key", "still-bad"] } },
      },
    ];

    // On valid-full
    await withTempDir("verax-no-rec-vf-", async (dir) => {
      copyValidFull(dir);
      for (const c of cases) {
        for (const withCpPin of [false, true]) {
          const opts: (ExplainOpts & { checkpointPublicKeyPem?: string }) | undefined = withCpPin
            ? { ...(c.baseOpts ?? {}), checkpointPublicKeyPem: vectorWitnessKey }
            : c.baseOpts;
          const res = await explainAllRefs(dir, opts);
          assert.equal(res.size, 8);
          for (const [ref, base] of Object.entries(snaps[c.vfKey]!)) {
            assertWholeMatchesBase(res.get(ref)!, base, "none", `vf ${c.label} cpPin=${withCpPin} ${ref}`);
          }
        }
      }
    });

    // On a ledger with no checkpoint
    await withTempDir("verax-no-rec-nocp-", async (dir) => {
      await writeSoundLedger(dir, { checkpointSigner: null });
      for (const c of cases) {
        for (const withCpPin of [false, true]) {
          const opts: (ExplainOpts & { checkpointPublicKeyPem?: string }) | undefined = withCpPin
            ? { ...(c.baseOpts ?? {}), checkpointPublicKeyPem: KEY_W.publicKeyPem }
            : c.baseOpts;
          const res = await explainAllRefs(dir, opts);
          for (const [ref, base] of Object.entries(snaps[c.noCpKey]!)) {
            assertWholeMatchesBase(res.get(ref)!, base, "none", `nocp ${c.label} cpPin=${withCpPin} ${ref}`);
          }
        }
      }
    });
  });

  it("no checkpoint, record key set: whole result matches base with checkpointSource none", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const snaps = baseSnapshots();
    await withTempDir("verax-nocp-rec-", async (dir) => {
      await writeSoundLedger(dir, { checkpointSigner: null });
      for (const withCpPin of [false, true]) {
        const res = await explainAllRefs(dir, {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          ...(withCpPin ? { checkpointPublicKeyPem: KEY_W.publicKeyPem } : {}),
        });
        for (const [ref, base] of Object.entries(snaps.soundNoCp_pinnedR!)) {
          assertWholeMatchesBase(res.get(ref)!, base, "none", `nocp pinnedR cpPin=${withCpPin} ${ref}`);
        }
      }
    });
  });

  it("left-out checkpoint lines stop widening without adding to unread, keep role findings, and repeated-member sound checkpoint is skipped", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    const snaps = baseSnapshots();
    const roleCheck = getRoleCheck();

    // 1. valid-full with {"coseHex":"aa"} (claims missing) after the sound checkpoint:
    //    not balanced on signed path or reportLeftOut, unreadLines stays absent, CLI exits 0.
    await withTempDir("verax-leftout-missing-claims-", async (dir) => {
      copyValidFull(dir);
      const validLine = readFileSync(join(dir, "checkpoints.jsonl"), "utf8").trim();
      writeFileSync(join(dir, "checkpoints.jsonl"), `${validLine}\n{"coseHex":"aa"}\n`);

      const epoch0IssuerContext = {
        findings: [{ code: "issuer-key-mismatch", id: "epoch-0" }],
        warnings: [],
      };
      const signed = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: vectorRecordKey } });
      assert.equal(signed.size, 8);
      for (const [ref, base] of Object.entries(snaps.validFull_missingClaimsLine!)) {
        const r = signed.get(ref)!;
        assert.equal(r.balanced, false, `signed ${ref}`);
        assert.equal(r.unreadLines, undefined, `signed unreadLines ${ref}`);
        assertWholeMatchesBaseInLedger(r, base, `missing claims signed ${ref}`, epoch0IssuerContext);
      }

      const reported = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: vectorRecordKey },
        reportLeftOut: true,
      });
      for (const [ref, base] of Object.entries(snaps.validFull_missingClaimsLine!)) {
        const r = reported.get(ref)!;
        assert.equal(r.balanced, false, `reportLeftOut ${ref}`);
        assert.equal(r.unreadLines, undefined, `reportLeftOut unreadLines ${ref}`);
        assertWholeMatchesBaseInLedger(r, base, `missing claims reportLeftOut ${ref}`, epoch0IssuerContext);
      }

      // CLI exit code stays 0 (unreadLines is unaffected)
      const ref = "b6bb4347d5872bc31a94ca42e6a3afea470ccd99bf40f52e1314c9e1d53a1e2a:write-note-1";
      process.env.VERAX_RECORD_PUBKEY_PIN = vectorRecordKey;
      try {
        let out = "";
        let err = "";
        const code = await runExplain([dir, ref], { write: (s) => { out += s; } }, { write: (s) => { err += s; } });
        assert.equal(code, 0, err);
        assert.doesNotMatch(out, /unread-lines/);
      } finally {
        delete process.env.VERAX_RECORD_PUBKEY_PIN;
      }
    });

    // 2. Non-string coseHex and truncated JSON lines also stop widening without adding to unread
    for (const badLine of ['{"claims":{"epoch":1},"coseHex":123}', "{truncated"]) {
      await withTempDir("verax-leftout-other-", async (dir) => {
        copyValidFull(dir);
        const validLine = readFileSync(join(dir, "checkpoints.jsonl"), "utf8").trim();
        writeFileSync(join(dir, "checkpoints.jsonl"), `${validLine}\n${badLine}\n`);
        for (const reportLeftOut of [false, true]) {
          const ledger = new FileLedger(dir);
          try {
            const ref = (await ledger.decisions())[0]!.claims.ref!;
            const r = await explain(ledger, ref, {
              issuerTrust: { publicKeyPem: vectorRecordKey },
              checkpointPublicKeyPem: vectorWitnessKey,
              ...(reportLeftOut ? { reportLeftOut: true } : {}),
            });
            assert.equal(r.balanced, false, `${badLine} reportLeftOut=${reportLeftOut}`);
            assert.equal(r.unreadLines, undefined, `${badLine} reportLeftOut=${reportLeftOut}`);
          } finally {
            await ledger.close();
          }
        }
      });
    }

    // 3. Repeated-member line that is a sound checkpoint in every other respect carrying KEY_T:
    //    without reportLeftOut -> throws; with reportLeftOut -> skipped (unreadLines: 1), stops widening (balanced: false),
    //    and the read checkpoint's key (not KEY_T) is used for role checks.
    await withTempDir("verax-report-left-out-vf-", async (dir) => {
      copyValidFull(dir);
      const decs = readDecisions(dir);
      const validLine = readFileSync(join(dir, "checkpoints.jsonl"), "utf8").trim();
      const soundOtherClaims = buildCheckpointClaims(
        0,
        decs,
        decs[0]!.claims.timestampMs,
        decs[decs.length - 1]!.claims.timestampMs + 1,
        null,
        totalsFromDecisionRecords,
        decisionRecordHash,
      );
      const soundOtherCp = signCheckpoint(soundOtherClaims, KEY_T.privateKeyPem, KEY_T.publicKeyPem);
      const dupSoundLine = `{"publicKeyPem":${JSON.stringify(KEY_T.publicKeyPem)},${JSON.stringify(soundOtherCp).slice(1)}`;
      writeFileSync(join(dir, "checkpoints.jsonl"), `${dupSoundLine}\n${validLine}\n`);

      const ledger = new FileLedger(dir);
      try {
        const ref = decs[0]!.claims.ref!;
        await assert.rejects(
          () => explain(ledger, ref, { issuerTrust: { publicKeyPem: vectorRecordKey } }),
          /checkpoint-line-repeated-member:checkpoints\.jsonl:1/,
        );

        const res = await explain(ledger, ref, {
          issuerTrust: { publicKeyPem: vectorRecordKey },
          reportLeftOut: true,
        });
        assert.equal(res.unreadLines, 1);
        assert.equal(res.balanced, false);
        assert.equal((res.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger");
      } finally {
        await ledger.close();
      }
    });

    // 4. Accepting the repeated-member line would change the chosen key; skipping it uses row 2's key (W)
    //    and keeps role findings on the read records/checkpoints.
    await withTempDir("verax-report-left-out-roles-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      // Record r2 signed by W so it triggers classic-key-role-mismatch ONLY when chosen key is W (not KEY_T)
      decs[1] = signDecisionRecord(decs[1]!.claims, KEY_W.privateKeyPem, KEY_W.publicKeyPem);
      writeFileSync(join(dir, "decisions.jsonl"), `${decs.map((d) => JSON.stringify(d)).join("\n")}\n`);
      const validCp = readCheckpoints(dir)[0]!;
      const soundOtherCp = signCheckpoint(validCp.claims, KEY_T.privateKeyPem, KEY_T.publicKeyPem);
      const dupSoundLine = `{"publicKeyPem":${JSON.stringify(KEY_T.publicKeyPem)},${JSON.stringify(soundOtherCp).slice(1)}`;
      writeFileSync(join(dir, "checkpoints.jsonl"), `${dupSoundLine}\n${JSON.stringify(validCp)}\n`);

      const res = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        reportLeftOut: true,
      });
      const r2 = res.get("r2")!;
      assert.equal(r2.unreadLines, 1);
      assert.equal(r2.balanced, false);
      assert.equal(r2.trustRoot.issuerMatches, false);
      assert.equal((r2.trustRoot as { checkpointSource?: string }).checkpointSource, "in-ledger");
      assert.equal(r2.finding.code, "issuer-key-mismatch");
      // 3 confirms classic-key-role-mismatch ran under W (row 2), not KEY_T (the skipped row 1)
      assert.equal(r2.finding.summary, "audit: 3 finding(s) → FAIL");
    });

    // 5. Left-out line {"coseHex":"aa"} beside a read checkpoint signed by R (with W pinned):
    //    role findings on the read checkpoint are NOT lost.
    await withTempDir("verax-leftout-keeps-role-finding-", async (dir) => {
      await writeSoundLedger(dir, { checkpointSigner: KEY_R });
      const cpLine = readFileSync(join(dir, "checkpoints.jsonl"), "utf8").trim();
      writeFileSync(join(dir, "checkpoints.jsonl"), `${cpLine}\n{"coseHex":"aa"}\n`);

      for (const reportLeftOut of [false, true]) {
        const res = await explainAllRefs(dir, {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          checkpointPublicKeyPem: KEY_W.publicKeyPem,
          ...(reportLeftOut ? { reportLeftOut: true } : {}),
        });
        for (const [ref, r] of res) {
          assert.equal(r.balanced, false, `reportLeftOut=${reportLeftOut} ${ref}`);
          assert.equal(r.trustRoot.issuerMatches, false, `reportLeftOut=${reportLeftOut} ${ref}`);
          assert.equal(r.finding.code, "classic-key-role-mismatch", `reportLeftOut=${reportLeftOut} ${ref}`);
          assert.equal(r.unreadLines, undefined, `reportLeftOut=${reportLeftOut} ${ref}`);
        }
      }
    });

    // 6. claims missing (direct checkClassicKeyRoles call) and epoch as a string (in checkpoints.jsonl)
    await withTempDir("verax-missing-claims-epoch-string-", async (dir) => {
      await writeSoundLedger(dir);
      const decs = readDecisions(dir);
      const cp0 = readCheckpoints(dir)[0]!;

      const missingClaimsCheck = roleCheck(
        decs,
        [{ coseHex: "aa" } as unknown as SignedCheckpoint],
        [KEY_R.publicKeyPem],
        KEY_W.publicKeyPem,
      );
      assert.equal(missingClaimsCheck.widen, false);
      assert.deepEqual(missingClaimsCheck.findings, []);

      const epochStringCp = { ...cp0, claims: { ...cp0.claims, epoch: "0" } };
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(epochStringCp)}\n`);
      const epochStringCheck = roleCheck(
        decs,
        [epochStringCp as unknown as SignedCheckpoint],
        [KEY_R.publicKeyPem],
        KEY_W.publicKeyPem,
      );
      assert.equal(epochStringCheck.widen, false);
      assert.deepEqual(epochStringCheck.findings, []);

      const inLedger = await explainAllRefs(dir, { issuerTrust: { publicKeyPem: KEY_R.publicKeyPem } });
      const pinned = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
        checkpointPublicKeyPem: KEY_W.publicKeyPem,
      });
      const epochStringAuditContext = {
        findings: [{ code: "issuer-key-mismatch", id: "epoch-0" }],
        warnings: [],
      };
      for (const [ref, base] of Object.entries(snaps.sound_epochString!)) {
        assertWholeMatchesBaseInLedger(
          inLedger.get(ref)!,
          base,
          `epoch string in-ledger ${ref}`,
          epochStringAuditContext,
        );
        assertWholeMatchesBase(pinned.get(ref)!, base, "pinned", `epoch string pinned ${ref}`, epochStringAuditContext);
      }
    });
  });

  it("bounds before signatures: 4096/4097 records, 4096/4097 ledger rows and extract rows, 256/257 checkpoints", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    assert.equal(AUDIT_MAX_RECEIPTS, 4096);
    assert.equal(AUDIT_MAX_SETTLEMENTS, 4096);
    assert.equal(AUDIT_MAX_CHECKPOINTS, 256);

    function wrapLedger(
      base: FileLedger,
      dir: string,
      override: { decisions?: SignedDecisionRecord[]; effects?: LedgerEffect[] },
    ): Ledger {
      return new Proxy(base, {
        get(target, prop) {
          if (prop === "dir") return dir;
          if (prop === "decisions" && override.decisions) return async () => override.decisions!;
          if (prop === "effects" && override.effects) return async () => override.effects!;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });
    }

    await withTempDir("verax-bounds-", async (dir) => {
      await writeSoundLedger(dir);
      const baseLedger = new FileLedger(dir);
      try {
        const baseDecs = await baseLedger.decisions();
        const baseEffects = await baseLedger.effects();
        const cpLine = readFileSync(join(dir, "checkpoints.jsonl"), "utf8").trim();
        const opts: ExplainOpts = {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          checkpointPublicKeyPem: KEY_W.publicKeyPem,
        };

        // 1. Records: 4096 runs role check; 4097 throws audit-too-large with 0 role-check verifications
        const decsAtLimit = [baseDecs[0]!, ...Array.from({ length: AUDIT_MAX_RECEIPTS - 1 }, () => baseDecs[1]!)];
        const beforeRecLimit = getRoleVerificationCount();
        await explain(wrapLedger(baseLedger, dir, { decisions: decsAtLimit }), "r1", opts);
        assert.ok(
          getRoleVerificationCount() - beforeRecLimit >= AUDIT_MAX_RECEIPTS + 1,
          "role check should run at 4096 records",
        );

        const decsOverLimit = [baseDecs[0]!, ...Array.from({ length: AUDIT_MAX_RECEIPTS }, () => baseDecs[1]!)];
        const beforeRecOver = getRoleVerificationCount();
        await assert.rejects(
          () => explain(wrapLedger(baseLedger, dir, { decisions: decsOverLimit }), "r1", opts),
          /audit-too-large: receipts 4097 > 4096/,
        );
        assert.equal(
          getRoleVerificationCount() - beforeRecOver,
          0,
          "role check must make 0 verifications above 4096 records",
        );

        // 2. Ledger effect rows: 4096 runs role check; 4097 throws audit-too-large with 0 role-check verifications
        const effAtLimit = Array.from({ length: AUDIT_MAX_SETTLEMENTS }, () => baseEffects[0]!);
        const beforeEffLimit = getRoleVerificationCount();
        await explain(wrapLedger(baseLedger, dir, { effects: effAtLimit }), "r1", opts);
        assert.ok(
          getRoleVerificationCount() - beforeEffLimit >= baseDecs.length + 1,
          "role check should run at 4096 effect rows",
        );

        const effOverLimit = Array.from({ length: AUDIT_MAX_SETTLEMENTS + 1 }, () => baseEffects[0]!);
        const beforeEffOver = getRoleVerificationCount();
        await assert.rejects(
          () => explain(wrapLedger(baseLedger, dir, { effects: effOverLimit }), "r1", opts),
          /audit-too-large: settlements 4097 > 4096/,
        );
        assert.equal(
          getRoleVerificationCount() - beforeEffOver,
          0,
          "role check must make 0 verifications above 4096 effect rows",
        );

        // 3. Presented extract rows: 4096 runs role check; 4097 throws audit-too-large with 0 role-check verifications
        const baseRow = baseEffects[0]!.row;
        const extractAtLimit = signEffectExtract(
          {
            deciderId: "verax-proxy",
            channelId: "verax-body",
            windowStartMs: baseRow.timestampMs,
            windowEndMs: baseRow.timestampMs + 1,
            effects: Array.from({ length: AUDIT_MAX_SETTLEMENTS }, () => baseRow),
          },
          KEY_T.privateKeyPem,
          KEY_T.publicKeyPem,
        );
        const beforeExtLimit = getRoleVerificationCount();
        await explain(baseLedger, "r1", { ...opts, extract: extractAtLimit });
        assert.ok(
          getRoleVerificationCount() - beforeExtLimit >= baseDecs.length + 1,
          "role check should run at 4096 extract rows",
        );

        const extractOverLimit = signEffectExtract(
          {
            deciderId: "verax-proxy",
            channelId: "verax-body",
            windowStartMs: baseRow.timestampMs,
            windowEndMs: baseRow.timestampMs + 1,
            effects: Array.from({ length: AUDIT_MAX_SETTLEMENTS + 1 }, () => baseRow),
          },
          KEY_T.privateKeyPem,
          KEY_T.publicKeyPem,
        );
        const beforeExtOver = getRoleVerificationCount();
        await assert.rejects(
          () => explain(baseLedger, "r1", { ...opts, extract: extractOverLimit }),
          /audit-too-large: settlements 4097 > 4096/,
        );
        assert.equal(
          getRoleVerificationCount() - beforeExtOver,
          0,
          "role check must make 0 verifications above 4096 extract rows",
        );

        // Also via stored third-party receipt with thirdPartyTrust (third-party verify runs earlier; role check still 0)
        const tpOverEffect: LedgerEffect = {
          row: baseRow,
          witnessClass: "third-party",
          receipt: extractOverLimit,
        };
        const beforeTpOver = getRoleVerificationCount();
        await assert.rejects(
          () =>
            explain(wrapLedger(baseLedger, dir, { effects: [tpOverEffect] }), "r1", {
              ...opts,
              thirdPartyTrust: { publicKeyPem: KEY_T.publicKeyPem, party: "Shop", independent: true },
            }),
          /audit-too-large: settlements 4097 > 4096/,
        );
        assert.equal(
          getRoleVerificationCount() - beforeTpOver,
          0,
          "role check must make 0 verifications above 4096 stored third-party extract rows",
        );

        // Rows that are not an array are no row list, whatever length they claim: an answer, with no role check
        const extractRowsNotArray = {
          ...extractAtLimit,
          body: { ...extractAtLimit.body, effects: { length: AUDIT_MAX_SETTLEMENTS + 1 } },
        } as unknown as typeof extractAtLimit;
        const storedRowsNotArray: LedgerEffect = {
          row: baseRow,
          witnessClass: "third-party",
          receipt: extractRowsNotArray,
        };
        for (const reportLeftOut of [false, true]) {
          for (const [name, run] of [
            ["presented", () => explain(baseLedger, "r1", { ...opts, reportLeftOut, extract: extractRowsNotArray })],
            [
              "stored",
              () => explain(wrapLedger(baseLedger, dir, { effects: [storedRowsNotArray] }), "r1", { ...opts, reportLeftOut }),
            ],
          ] as const) {
            const before = getRoleVerificationCount();
            const res = await run();
            assert.equal(res.balanced, false, `${name} ${reportLeftOut}`);
            assert.equal(res.finding.code, "presented-object-malformed", `${name} ${reportLeftOut}`);
            assert.equal(
              getRoleVerificationCount() - before,
              0,
              `${name} ${reportLeftOut}: role check must make 0 verifications when the rows are no array`,
            );
          }
        }

        // 4. Checkpoints: 256 runs role check; 257 throws audit-too-large with 0 role-check verifications
        writeFileSync(
          join(dir, "checkpoints.jsonl"),
          `${Array.from({ length: AUDIT_MAX_CHECKPOINTS }, () => cpLine).join("\n")}\n`,
        );
        const beforeCpLimit = getRoleVerificationCount();
        await explain(baseLedger, "r1", opts);
        assert.ok(
          getRoleVerificationCount() - beforeCpLimit >= baseDecs.length + AUDIT_MAX_CHECKPOINTS,
          "role check should run at 256 checkpoints",
        );

        writeFileSync(
          join(dir, "checkpoints.jsonl"),
          `${Array.from({ length: AUDIT_MAX_CHECKPOINTS + 1 }, () => cpLine).join("\n")}\n`,
        );
        const beforeCpOver = getRoleVerificationCount();
        await assert.rejects(
          () => explain(baseLedger, "r1", opts),
          /audit-too-large: checkpoints 257 > 256/,
        );
        assert.equal(
          getRoleVerificationCount() - beforeCpOver,
          0,
          "role check must make 0 verifications above 256 checkpoints",
        );
      } finally {
        await baseLedger.close();
      }
    });
  });

  it("effect or extract signed by W does not become trusted (extract warnings and third-party conditions match base)", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-w-not-extract-trust-", async (dir) => {
      await writeSoundLedger(dir);
      const effects = readFileSync(join(dir, "effects.jsonl"), "utf8")
        .trim()
        .split("\n")
        .map(
          (line) =>
            JSON.parse(line) as {
              row: { ref: string; effectClass: string; effectHash: string; timestampMs: number; actor?: string };
            },
        );
      const row = effects[0]!.row;
      const wExtract = signEffectExtract(
        {
          deciderId: "verax-proxy",
          channelId: "verax-body",
          windowStartMs: row.timestampMs,
          windowEndMs: row.timestampMs + 1,
          effects: [row],
        },
        KEY_W.privateKeyPem,
        KEY_W.publicKeyPem,
      );
      writeFileSync(
        join(dir, "effects.jsonl"),
        `${JSON.stringify({ row, witnessClass: "third-party", receipt: wExtract })}\n`,
      );

      const ledger = new FileLedger(dir);
      try {
        // Without thirdPartyTrust: extract still unpinned, third-party witness unpinned
        const noTrust = await explain(ledger, "r1", {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          checkpointPublicKeyPem: KEY_W.publicKeyPem,
        });
        assert.equal(noTrust.balanced, true);
        assert.deepEqual(noTrust.warnings, [WARN_EXTRACT_UNPINNED]);
        assert.equal(noTrust.finding.summary, "audit: balanced (conditional: third-party witness unpinned; extract unpinned)");

        // With thirdPartyTrust set to another key: still unpinned
        const wrongTrust = await explain(ledger, "r1", {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          checkpointPublicKeyPem: KEY_W.publicKeyPem,
          thirdPartyTrust: { publicKeyPem: KEY_T.publicKeyPem, party: "Shop", independent: true },
        });
        assert.equal(wrongTrust.balanced, true);
        assert.deepEqual(wrongTrust.warnings, [WARN_EXTRACT_UNPINNED]);
        assert.equal(
          wrongTrust.finding.summary,
          "audit: balanced (conditional: third-party witness unpinned; extract unpinned)",
        );

        // With thirdPartyTrust set to W: sameParty uses record keys only, not W
        const wTrust = await explain(ledger, "r1", {
          issuerTrust: { publicKeyPem: KEY_R.publicKeyPem },
          checkpointPublicKeyPem: KEY_W.publicKeyPem,
          thirdPartyTrust: { publicKeyPem: KEY_W.publicKeyPem, party: "Shop", independent: true },
        });
        assert.equal(wTrust.balanced, true);
        assert.equal(wTrust.finding.summary, "audit: balanced (conditional: audit window unstated; audit scope unstated)");
        assert.doesNotMatch(wTrust.finding.summary, /same-party witness/);
      } finally {
        await ledger.close();
      }
    });

    // Same-org extract signed by W (valid-full) still stays unpinned even when W is pinned for checkpoints.
    await withTempDir("verax-w-not-sameorg-trust-", async (dir) => {
      copyValidFull(dir);
      const ledger = new FileLedger(dir);
      try {
        const res = await explain(ledger, "1316a41a-3a6f-4a77-9ea2-605a70977eb9", {
          issuerTrust: { publicKeyPem: vectorRecordKey },
          checkpointPublicKeyPem: vectorWitnessKey,
        });
        assert.equal(res.balanced, true);
        assert.deepEqual(res.warnings, [WARN_EXTRACT_UNPINNED]);
        assert.equal(res.finding.summary, "audit: balanced (conditional: same-party witness; extract unpinned)");
      } finally {
        await ledger.close();
      }
    });
  });

  it("record key written as PEM with CRLF line breaks: no mismatch", async () => {
    delete process.env.VERAX_RECORD_PUBKEY_PIN;
    await withTempDir("verax-crlf-pem-", async (dir) => {
      copyValidFull(dir);
      const crlfRecordKey = vectorRecordKey.replace(/\r?\n/g, "\r\n");
      const crlfWitnessKey = vectorWitnessKey.replace(/\r?\n/g, "\r\n");
      const res = await explainAllRefs(dir, {
        issuerTrust: { publicKeyPem: crlfRecordKey },
        checkpointPublicKeyPem: crlfWitnessKey,
      });
      assert.equal(res.size, 8);
      for (const [ref, r] of res) {
        assert.equal(r.balanced, true, ref);
        assert.equal(r.trustRoot.issuerMatches, true, ref);
        assert.equal((r.trustRoot as { checkpointSource?: string }).checkpointSource, "pinned", ref);
      }
    });
  });
});
