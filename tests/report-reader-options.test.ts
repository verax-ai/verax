import { strict as assert } from "node:assert";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { buildCheckpointClaims, checkpointHash, signCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";
import type { EffectRow } from "@cedulon/effect-extract";
import { createProxy, FileLedger, loadPolicy } from "@verax-ai/proxy";

import { loadOrCreateSigners } from "../packages/body/src/keys.ts";
import { persistPolicySnapshot } from "../packages/body/src/policy-store.ts";
import {
  EX_USAGE,
  readDecisionRecords,
  runReport,
  type PeriodReport,
} from "../packages/body/src/report-cli.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { signEffectAttestation } from "../packages/proxy/src/ledger.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const fixture = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints");
const denyLedger = join(root, "test-vectors", "v1", "valid-deny-only", "ledger");
const denyRecordKey = join(root, "test-vectors", "v1", "valid-deny-only", "pins", "record-key.pem");
const denyCheckpointKey = join(root, "test-vectors", "v1", "valid-deny-only", "pins", "witness-key.pem");
const fullVector = join(root, "test-vectors", "v1", "valid-full");
const fullLedger = join(fullVector, "ledger");
const fullRecordKey = join(fullVector, "pins", "record-key.pem");
const fullWitnessKey = join(fullVector, "pins", "witness-key.pem");
const fullCredentials = join(fullVector, "pins", "operator-credentials.json");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

const OPTIONS_SENTENCE =
  "The verdict rests on these options, which the reader stated. A digest names a key; it is not the key. Verifying again needs the same key files.";
const NOTE =
  "Versions before 0.14.0 wrote epoch 0 on every checkpoint, so an older ledger can fail in this way. The same problems can also mean that checkpoints were replaced or removed. Compare your own upgrade records and the checkpoints you kept first. Only if they confirm that history, state the time the older witness stopped with --legacy-epochs-until <endMs>. That is your statement, not proof.";

const POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "memory-get-allow",
      tool: "memory.get",
      requires: ["verax:memory"],
      mode: "allow",
      text: "Reads are allowed.",
    },
  ],
};

type Keys = { privateKeyPem: string; publicKeyPem: string };

function capture(): { out: (s: string) => void; text: () => string } {
  const parts: string[] = [];
  return { out: (s) => parts.push(s), text: () => parts.join("\n") };
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function spkiSha256(pem: string): string {
  return createHash("sha256").update(createPublicKey(pem).export({ type: "spki", format: "der" })).digest("hex");
}

function ed25519(): Keys {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function pemFile(pem: string, dir = mkdtempSync(join(tmpdir(), "report-opt-key-"))): string {
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "key.pem");
  writeFileSync(path, pem);
  return path;
}

function jsonl(path: string): Record<string, unknown>[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function writeJsonl(path: string, rows: readonly unknown[]): void {
  writeFileSync(path, rows.map((row) => `${JSON.stringify(row)}\n`).join(""));
}

async function reportJson(
  dir: string,
  from: string,
  to: string,
  extra: readonly string[] = [],
  opts?: { writeTempPath?: string; throwDuringBuild?: boolean },
): Promise<{ code: number; report: PeriodReport; text: string }> {
  const c = capture();
  const code = await runReport([dir, "--from", from, "--to", to, "--json", ...extra], c.out, opts);
  return { code, report: JSON.parse(c.text()) as PeriodReport, text: c.text() };
}

async function reportRaw(
  args: readonly string[],
  opts?: { writeTempPath?: string; throwDuringBuild?: boolean },
): Promise<{ code: number; text: string }> {
  const c = capture();
  const code = await runReport(args, c.out, opts);
  return { code, text: c.text() };
}

async function verifyRaw(args: readonly string[]): Promise<{ code: number; text: string }> {
  const c = capture();
  const code = await runVerify(args, c.out);
  return { code, text: c.text() };
}

function normalizeVerifyJson(json: string): string {
  const directory = (JSON.parse(json) as { directory: string }).directory;
  const escaped = JSON.stringify(directory).slice(1, -1);
  // The base counted the tail from the newest checkpoint's own window, and had no `covers`.
  assert.match(json, /"tail: 0 record\(s\) after the newest checkpoint are not covered",\n\s+"checkpoint": \{\n\s+"covers": 2,\n/);
  const asAtTheBase = json.replace('"tail: 0 record(s)', '"tail: 1 record(s)').replace(/\n\s+"covers": 2,/, "");
  return asAtTheBase.split(escaped).join("<DIR>");
}

function fixtureCounts(): {
  recordCount: number;
  deny: number;
  checkpointCount: number;
} {
  const records = readDecisionRecords(fixture);
  const fromMs = Date.UTC(2023, 10, 14);
  const toExclusive = Date.UTC(2023, 10, 15);
  const inWindow = records.filter((row) => {
    const ts = row.claims.timestampMs;
    return typeof ts === "number" && ts >= fromMs && ts < toExclusive;
  });
  const deny = inWindow.filter((row) => row.claims.decision === "deny").length;
  const checkpoints = jsonl(join(fixture, "checkpoints.jsonl")).filter((row) => {
    const claims = row.claims as { startMs?: number; endMs?: number };
    const start = claims.startMs;
    const end = claims.endMs;
    if (typeof start !== "number" || typeof end !== "number" || !(start < end)) return false;
    return start < toExclusive && fromMs < end;
  });
  return { recordCount: inWindow.length, deny, checkpointCount: checkpoints.length };
}

const shared = ed25519();
const extract = ed25519();
const stranger = ed25519();
const fullRecords = jsonl(join(fullLedger, "decisions.jsonl")) as unknown as SignedDecisionRecord[];
const fullRefs = jsonl(join(fullLedger, "effects.jsonl")).map((e) => (e.row as { ref: string }).ref);
const lastMs = Math.max(...fullRecords.map((r) => r.claims.timestampMs));
const ACROSS = [shared, shared, shared, extract, extract];

function acrossLedger(extra: readonly unknown[] = []): string {
  const dir = join(mkdtempSync(join(tmpdir(), "report-across-")), "ledger");
  cpSync(fullLedger, dir, { recursive: true });
  cpSync(fullCredentials, join(dir, "operator-credentials.json"));
  const effects = jsonl(join(dir, "effects.jsonl"));
  assert.equal(effects.length, ACROSS.length);
  const signed = effects.map((e, i) => ({
    row: e.row,
    witnessClass: "same-org",
    ...(typeof e.resultHash === "string" ? { resultHash: e.resultHash } : {}),
    ...signEffectAttestation(e.row as EffectRow, "same-org", e.resultHash as string | undefined, ACROSS[i]!),
  }));
  writeJsonl(join(dir, "effects.jsonl"), [...signed, ...extra]);
  writeFileSync(join(dir, "checkpoints.jsonl"), "");
  return dir;
}

function selfRow(ref: string, keys: Keys) {
  const row: EffectRow = {
    ref,
    effectHash: sha256Canonical({ refused: "duplicate-effect", ref }),
    effectClass: "duplicate-effect",
    timestampMs: lastMs,
  };
  return { row, witnessClass: "self" as const, ...signEffectAttestation(row, "self", undefined, keys) };
}

async function selfLedger(): Promise<{ dir: string; recordKey: string; effectKey: string }> {
  const dir = mkdtempSync(join(tmpdir(), "report-self-"));
  const signers = loadOrCreateSigners(dir);
  const policy = loadPolicy(POLICY);
  persistPolicySnapshot(dir, policy.hash, POLICY);
  const ledger = new FileLedger(dir, { recordSigner: signers.recordSigner });
  const proxy = createProxy({
    policy,
    effectSigner: signers.effectSigner,
    ledger,
    now: () => Date.UTC(2026, 9, 2, 12),
    nonce: () => "self-1",
    inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
  });
  await proxy.call(
    { name: "memory.get", arguments: { id: "one" } },
    { brain: "brain-1", scopes: new Set(["verax:memory"]) },
  );
  ledger.close();
  return {
    dir,
    recordKey: join(dir, "keys", "record.public.pem"),
    effectKey: join(dir, "keys", "effect.public.pem"),
  };
}

function writerBody(dir: string) {
  const body = ed25519();
  let clock = 0;
  let n = 0;
  const services = createBodyServices({
    stateDir: dir,
    policyFile,
    recordSigner: body,
    effectSigner: body,
    now: () => (clock += 1000),
    nonce: () => `ep-${(n += 1)}`,
  });
  const put = (scopes: Set<string>) =>
    services.proxy.call(
      {
        name: "memory.put",
        arguments: {
          id: `note-${n}`,
          body: { t: 1 },
          source: { uri: "file://t", retrievedAtMs: 1 },
          validUntilMs: 9_999,
        },
      },
      { brain: "brain-1", scopes },
    );
  return {
    body,
    services,
    async closePiece(): Promise<void> {
      assert.equal((await put(new Set())).isError, true);
    },
  };
}

function signEpochRows(
  dir: string,
  decisions: readonly SignedDecisionRecord[],
  epochs: readonly number[],
  witness: Keys,
): void {
  const rows: unknown[] = [];
  let prev: string | null = null;
  epochs.forEach((epoch, i) => {
    const d = decisions[i]!;
    const startMs = d.claims.timestampMs;
    const claims = buildCheckpointClaims(
      epoch,
      [d],
      startMs,
      startMs + 1,
      prev,
      totalsFromDecisionRecords,
      (row) => decisionRecordHash(row),
    );
    const signed = signCheckpoint(claims, witness.privateKeyPem, witness.publicKeyPem);
    rows.push(signed);
    prev = checkpointHash(signed);
  });
  writeFileSync(join(dir, "checkpoints.jsonl"), rows.map((row) => `${JSON.stringify(row)}\n`).join(""), "utf8");
}

async function epochLedger(epochs: readonly number[]): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), "report-epoch-"));
  const writer = writerBody(dir);
  let decisions: SignedDecisionRecord[];
  try {
    for (let i = 0; i < epochs.length; i += 1) await writer.closePiece();
    decisions = await writer.services.ledger.decisions();
  } finally {
    writer.services.ledger.close();
  }
  signEpochRows(dir, decisions, epochs, ed25519());
  return dir;
}

function conditionCount(verdict: string): number {
  const more = /conditional: .+ and (\d+) more/.exec(verdict);
  if (more) return Number(more[1]) + 1;
  return /conditional: /.test(verdict) ? 1 : 0;
}

function outPath(): string {
  return join(mkdtempSync(join(tmpdir(), "report-opt-out-")), "period.html");
}

describe("verax report reader options", () => {
  it("1. unchanged JSON bytes without the five options", async () => {
    const deny = await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--json"]);
    assert.equal(deny.code, 0, deny.text);
    assert.equal(sha256Hex(deny.text), "3aed43e8f4990c82fb9ffd0f16bf69becb80e05d682b402cd63ab1caaad2a06b");
    assert.equal(deny.text.includes("\n"), false);

    const legacy = await reportRaw([fixture, "--from", "2023-11-14", "--to", "2023-11-14", "--json"]);
    assert.equal(legacy.code, 1, legacy.text);
    assert.equal(sha256Hex(legacy.text), "7502bb5509fdfdf22d0e3de4a821367fae4eb7d8051918be7daea8f24bbfeb1b");

    const full = await reportRaw([fullLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--json"]);
    assert.equal(full.code, 1, full.text);
    assert.equal(sha256Hex(full.text), "03ade330b7958572303c6621ca4694ab73e63e815405144f1af05e160eb9a9f0");
    assert.equal("options" in (JSON.parse(deny.text) as { verification: object }).verification, false);
  });

  it("2. E1: the bound records legacyEpochsApplied and restores counts", async () => {
    const expected = fixtureCounts();
    assert.equal(expected.recordCount, 2);
    assert.equal(expected.deny, 2);
    assert.equal(expected.checkpointCount, 2);

    const ok = await reportJson(fixture, "2023-11-14", "2023-11-14", ["--legacy-epochs-until", "1700000060001"]);
    assert.equal(ok.code, 0, ok.text);
    assert.equal(ok.report.recordCount, expected.recordCount);
    assert.deepEqual(ok.report.decisions.total, { allow: 0, deny: expected.deny, defer: 0 });
    assert.equal(ok.report.checkpoints.count, expected.checkpointCount);
    assert.equal(ok.report.verification.options?.legacyEpochsUntilMs, 1700000060001);
    assert.equal(ok.report.verification.options?.legacyEpochsApplied, true);
    assert.match(ok.report.verification.verdict, /legacy-checkpoint-epochs/);

    const short = await reportJson(fixture, "2023-11-14", "2023-11-14", ["--legacy-epochs-until", "1700000060000"]);
    assert.equal(short.code, 1, short.text);
    assert.equal(short.report.recordCount, null);
    assert.equal(short.report.decisions.total, null);
    assert.equal(short.report.verification.options?.legacyEpochsUntilMs, 1700000060000);
    assert.equal(short.report.verification.options?.legacyEpochsApplied, false);
  });

  it("3. a bound on a ledger that does not need it is recorded and not applied", async () => {
    const run = await reportJson(denyLedger, "2026-10-02", "2026-10-02", ["--legacy-epochs-until", "0"]);
    assert.equal(run.code, 0, run.text);
    assert.equal(run.report.verification.options?.legacyEpochsUntilMs, 0);
    assert.equal(run.report.verification.options?.legacyEpochsApplied, false);
    assert.equal(run.report.recordCount, 1);
  });

  it("4. E2: both witness keys verify; order and repeats keep the same JSON", async () => {
    const dir = acrossLedger();
    const oldKey = pemFile(shared.publicKeyPem);
    const newKey = pemFile(extract.publicKeyPem);
    for (const extra of [[], ["--witness-key", oldKey], ["--witness-key", newKey]] as string[][]) {
      const run = await reportJson(dir, "2026-10-02", "2026-10-02", extra);
      assert.equal(run.code, 1, run.text);
      assert.ok(run.report.verification.problems.includes("effect attestation does not cover the row"), run.text);
      assert.equal(
        run.report.verification.problems.some((p) => p.startsWith("approval signatures")),
        false,
        run.text,
      );
    }

    const both = await reportJson(dir, "2026-10-02", "2026-10-02", ["--witness-key", oldKey, "--witness-key", newKey]);
    assert.equal(both.code, 0, both.text);
    const reversed = await reportJson(dir, "2026-10-02", "2026-10-02", ["--witness-key", newKey, "--witness-key", oldKey]);
    const twice = await reportJson(dir, "2026-10-02", "2026-10-02", [
      "--witness-key",
      oldKey,
      "--witness-key",
      newKey,
      "--witness-key",
      oldKey,
    ]);
    assert.equal(reversed.text, both.text);
    assert.equal(twice.text, both.text);
    const hashes = both.report.verification.options?.witnessKeySha256 ?? [];
    assert.deepEqual(hashes, [...hashes].sort());
    assert.equal(new Set(hashes).size, hashes.length);

    const withCheckpoint = await reportJson(dir, "2026-10-02", "2026-10-02", [
      "--witness-key",
      oldKey,
      "--witness-key",
      newKey,
      "--checkpoint-key",
      oldKey,
    ]);
    assert.equal(withCheckpoint.code, 0, withCheckpoint.text);
    assert.equal(conditionCount(withCheckpoint.report.verification.verdict), conditionCount(both.report.verification.verdict) + 1);
  });

  it("5. mixed history needs --effect-key once --witness-key is pinned", async () => {
    const dir = acrossLedger([selfRow(fullRefs[1]!, stranger)]);
    const oldKey = pemFile(shared.publicKeyPem);
    const newKey = pemFile(extract.publicKeyPem);
    const effectKey = pemFile(stranger.publicKeyPem);
    const other = pemFile(ed25519().publicKeyPem);

    const missing = await reportJson(dir, "2026-10-02", "2026-10-02", ["--witness-key", oldKey, "--witness-key", newKey]);
    assert.equal(missing.code, 1, missing.text);
    assert.deepEqual(missing.report.verification.problems, ["self rows need --effect-key when --witness-key is pinned"]);

    const paired = await reportJson(dir, "2026-10-02", "2026-10-02", [
      "--witness-key",
      oldKey,
      "--witness-key",
      newKey,
      "--effect-key",
      effectKey,
    ]);
    assert.equal(paired.code, 0, paired.text);

    const wrong = await reportJson(dir, "2026-10-02", "2026-10-02", [
      "--witness-key",
      oldKey,
      "--witness-key",
      newKey,
      "--effect-key",
      other,
    ]);
    assert.equal(wrong.code, 1, wrong.text);
  });

  it("6. refused values exit 64 and write nothing; accepted encodings keep the digest", async () => {
    const denyKeyPem = readFileSync(denyRecordKey, "utf8");
    const plain = pemFile(denyKeyPem);
    const baseline = await reportJson(denyLedger, "2026-10-02", "2026-10-02", ["--key", plain]);
    assert.equal(baseline.code, 0, baseline.text);
    const digest = baseline.report.verification.options?.recordKeySha256;
    assert.equal(digest, spkiSha256(denyKeyPem));

    const refuse = async (args: string[], leak: string[]) => {
      const target = outPath();
      const run = await reportRaw([...args, "--out", target]);
      assert.equal(run.code, EX_USAGE, run.text);
      assert.equal(existsSync(target), false, run.text);
      for (const bit of leak) {
        assert.equal(run.text.includes(bit), false, `${bit} leaked in ${run.text}`);
      }
    };

    for (const raw of ["-1", "1.5", "", "12abc", "9007199254740992"]) {
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--legacy-epochs-until", raw], [raw].filter(Boolean));
    }
    await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--legacy-epochs-until"], []);

    const missing = join(mkdtempSync(join(tmpdir(), "report-missing-key-")), "no-such.pem");
    const empty = pemFile("");
    const notPem = pemFile("this is not a pem\n");
    const damaged = pemFile("-----BEGIN PUBLIC KEY-----\n@@@@\n-----END PUBLIC KEY-----\n");
    const two = pemFile(`${denyKeyPem}${denyKeyPem}`);
    const der = (pem: string) => createPublicKey(pem).export({ type: "spki", format: "der" });
    const twoInOne = pemFile(
      `-----BEGIN PUBLIC KEY-----\n${Buffer.concat([der(denyKeyPem), der(ed25519().publicKeyPem)]).toString("base64")}\n-----END PUBLIC KEY-----\n`,
    );
    const priv = pemFile(ed25519().privateKeyPem);
    const p256 = pemFile(generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "pem" }).toString());

    for (const flag of ["--key", "--effect-key", "--witness-key", "--checkpoint-key"] as const) {
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, missing], [missing, "no-such.pem"]);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, empty], [empty]);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, notPem], ["this is not a pem"]);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, damaged], ["@@@@"]);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, two], [denyKeyPem.trim()]);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, twoInOne], [readFileSync(twoInOne, "utf8").trim()]);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, priv], ["PRIVATE KEY"]);
      const privRun = await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, priv]);
      assert.equal(privRun.code, EX_USAGE, privRun.text);
      assert.match(privRun.text, /private key/);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag, p256], [readFileSync(p256, "utf8").trim()]);
      await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", `${flag}=${plain}`], [plain, "key.pem"]);
    }

    await refuse(
      [denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--legacy-epochs-until", "0", "--legacy-epochs-until", "1"],
      [],
    );
    await refuse([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--key", plain, "--key", plain], [plain]);
    await refuse(
      [denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--effect-key", plain, "--effect-key", plain],
      [plain],
    );
    await refuse(
      [denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--checkpoint-key", plain, "--checkpoint-key", plain],
      [plain],
    );

    for (const flag of [
      "--operator-credentials",
      "--anchor-key",
      "--require-anchored",
      "--anchor-grace-ms",
      "--require-signed-starts",
      "--require-unconditional",
      "--third-party-key",
      "--independence",
      "--decider",
      "--channel",
      "--window",
    ]) {
      const run = await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", flag]);
      assert.equal(run.code, EX_USAGE, run.text);
      assert.match(run.text, new RegExp(`unknown option ${flag}`));
    }

    const bom = pemFile(`\uFEFF${denyKeyPem}`);
    const crlf = pemFile(denyKeyPem.replaceAll("\n", "\r\n"));
    const comment = pemFile(`# reader comment\n${denyKeyPem}`);
    const spaces = pemFile(`  ${denyKeyPem.trimEnd()}\t `);
    const commentThenSpaces = pemFile(`# reader comment\n\n \t${denyKeyPem} \n\t\n`);
    for (const file of [bom, crlf, comment, spaces, commentThenSpaces]) {
      const run = await reportJson(denyLedger, "2026-10-02", "2026-10-02", ["--key", file]);
      assert.equal(run.code, 0, run.text);
      assert.equal(run.report.verification.options?.recordKeySha256, digest);
      assert.equal(run.text, baseline.text);
    }
  });

  it("7. a wrong well-formed key is a verification failure with the digest recorded", async () => {
    const wrong = pemFile(ed25519().publicKeyPem);
    const denyWrong = await reportJson(denyLedger, "2026-10-02", "2026-10-02", ["--key", wrong]);
    assert.equal(denyWrong.code, 1, denyWrong.text);
    assert.equal(denyWrong.report.verification.options?.recordKeySha256, spkiSha256(readFileSync(wrong, "utf8")));

    const ckptWrong = await reportJson(denyLedger, "2026-10-02", "2026-10-02", ["--checkpoint-key", wrong]);
    assert.equal(ckptWrong.code, 1, ckptWrong.text);
    assert.equal(ckptWrong.report.verification.options?.checkpointKeySha256, spkiSha256(readFileSync(wrong, "utf8")));

    const fullDir = join(mkdtempSync(join(tmpdir(), "report-full-")), "ledger");
    cpSync(fullLedger, fullDir, { recursive: true });
    cpSync(fullCredentials, join(fullDir, "operator-credentials.json"));
    const rightWitness = await reportJson(fullDir, "2026-10-02", "2026-10-02", ["--witness-key", fullWitnessKey]);
    assert.equal(rightWitness.code, 0, rightWitness.text);
    const witnessWrong = await reportJson(fullDir, "2026-10-02", "2026-10-02", ["--witness-key", wrong]);
    assert.equal(witnessWrong.code, 1, witnessWrong.text);
    assert.deepEqual(witnessWrong.report.verification.options?.witnessKeySha256, [spkiSha256(readFileSync(wrong, "utf8"))]);

    const self = await selfLedger();
    const rightEffect = await reportJson(self.dir, "2026-10-02", "2026-10-02", ["--effect-key", self.effectKey]);
    assert.equal(rightEffect.code, 0, rightEffect.text);
    const effectWrong = await reportJson(self.dir, "2026-10-02", "2026-10-02", ["--effect-key", wrong]);
    assert.equal(effectWrong.code, 1, effectWrong.text);
    assert.equal(effectWrong.report.verification.options?.effectKeySha256, spkiSha256(readFileSync(wrong, "utf8")));
  });

  it("8. a recognisable key directory name is absent from JSON, HTML and text", async () => {
    const named = mkdtempSync(join(tmpdir(), "recognisable-key-dir-ZX9-"));
    const key = pemFile(readFileSync(denyRecordKey, "utf8"), named);
    const json = await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--json", "--key", key]);
    const text = await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--key", key]);
    const htmlFile = outPath();
    const htmlRun = await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--out", htmlFile, "--key", key]);
    const html = readFileSync(htmlFile, "utf8");
    assert.equal(json.code, 0, json.text);
    assert.equal(text.code, 0, text.text);
    assert.equal(htmlRun.code, 0, htmlRun.text);
    for (const body of [json.text, text.text, html]) {
      assert.equal(body.includes("recognisable-key-dir-ZX9"), false);
      assert.equal(body.includes(named), false);
    }
  });

  it("9. HTML and text carry the options and the sentence; HTML digest matches JSON", async () => {
    const extra = ["--legacy-epochs-until", "0", "--key", denyRecordKey];
    const json = await reportJson(denyLedger, "2026-10-02", "2026-10-02", extra);
    const text = await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", ...extra]);
    const htmlFile = outPath();
    await reportRaw([denyLedger, "--from", "2026-10-02", "--to", "2026-10-02", "--out", htmlFile, ...extra]);
    const html = readFileSync(htmlFile, "utf8");
    const digest = sha256Hex(json.text);
    assert.equal(json.code, 0, json.text);
    assert.ok(text.text.includes(OPTIONS_SENTENCE), text.text);
    assert.ok(html.includes(OPTIONS_SENTENCE), html);
    assert.ok(text.text.includes("legacyEpochsUntilMs"), text.text);
    assert.ok(text.text.includes("legacyEpochsApplied"), text.text);
    assert.ok(text.text.includes(json.report.verification.options!.recordKeySha256!), text.text);
    assert.ok(html.includes(json.report.verification.options!.recordKeySha256!), html);
    assert.ok(html.includes(digest), html);
    assert.match(json.report.whatThisReportDoesNotShow, /Apart from the options named under verification/);
  });

  it("11. the fallback report carries the options", async () => {
    const run = await reportJson(denyLedger, "2026-10-02", "2026-10-02", ["--legacy-epochs-until", "0"], {
      throwDuringBuild: true,
    });
    assert.equal(run.code, 1, run.text);
    assert.equal(run.report.verification.options?.legacyEpochsUntilMs, 0);
    assert.equal(run.report.verification.options?.legacyEpochsApplied, false);
    const unverified = await reportJson(fixture, "2023-11-14", "2023-11-14", ["--legacy-epochs-until", "0"]);
    assert.equal(unverified.code, 1, unverified.text);
    assert.equal(unverified.report.verification.problems.includes("ledger-unreadable"), false);
  });

  it("12. --key reaches completeVerify so starts.startKey is pinned", async () => {
    const { verifyLedgerForReport } = await import("../packages/body/src/report-cli.ts");
    const completed = await verifyLedgerForReport(denyLedger, {
      publicKeyPem: readFileSync(denyRecordKey, "utf8"),
    });
    assert.equal(completed.starts.startKey, "pinned");
    const unpinned = await verifyLedgerForReport(denyLedger, {});
    assert.equal(unpinned.starts.startKey, "in-ledger");
  });
});

describe("verax verify legacy epoch note", () => {
  it("10. the note is shown only for the narrow text case; the fixture's JSON bytes stay as at the base", async () => {
    const plain = await verifyRaw([fixture]);
    assert.equal(plain.code, 1, plain.text);
    assert.ok(plain.text.includes(NOTE), plain.text);
    assert.equal(plain.text.split("\n").at(-1), "NOT VERIFIED");
    // Each of the two counted one record, and the second covers both.
    assert.match(plain.text, /^checkpoint {4}newest covers 2 record\(s\), head /m);

    const json = await verifyRaw([fixture, "--json"]);
    assert.equal(json.code, 1, json.text);
    assert.equal(json.text.includes(NOTE), false);
    assert.equal(sha256Hex(normalizeVerifyJson(json.text)), "25e2dcc1d2fa9bf290eeb939a177a56d4590e03b7b5f9d9ab89206af128dcb78");

    const boundText = await verifyRaw([fixture, "--legacy-epochs-until", "1700000060001"]);
    assert.equal(boundText.code, 0, boundText.text);
    assert.equal(boundText.text.includes(NOTE), false);
    for (const more of [["--legacy-epochs-until", "1700000060000"], ["--require-unconditional"]]) {
      const without = await verifyRaw([fixture, ...more]);
      assert.equal(without.code, 1, without.text);
      assert.match(without.text, /checkpoint-epoch-equivocation: epoch 0/);
      assert.equal(without.text.includes(NOTE), false, `${more.join(" ")}: ${without.text}`);
    }
    const boundJson = await verifyRaw([fixture, "--legacy-epochs-until", "1700000060001", "--json"]);
    assert.equal(boundJson.code, 0, boundJson.text);
    assert.equal(
      sha256Hex(normalizeVerifyJson(boundJson.text)),
      "0a5c1d1e35a3fa050f328cb35f6f725f96b2d9c1ebab26b32abcd3d7f3652d0c",
    );

    const damaged = join(mkdtempSync(join(tmpdir(), "report-damaged-starts-")), "ledger");
    cpSync(fixture, damaged, { recursive: true });
    writeFileSync(join(damaged, "starts.jsonl"), "not-json\n", "utf8");
    const damagedText = await verifyRaw([damaged]);
    assert.equal(damagedText.code, 1, damagedText.text);
    assert.equal(damagedText.text.includes(NOTE), false);
    assert.equal(damagedText.text.split("\n").at(-1), "NOT VERIFIED");
    const damagedJson = await verifyRaw([damaged, "--json"]);
    assert.equal(damagedJson.code, 1, damagedJson.text);
    assert.deepEqual((JSON.parse(damagedJson.text) as { problems: string[] }).problems, [
      "checkpoint-epoch-gap: checkpoint 1",
      "checkpoint-epoch-equivocation: epoch 0",
      "starts.jsonl line 1 is not a start row",
    ]);

    for (const epochs of [
      [0, 2],
      [1, 2],
      [0, 1, 0],
      [0, 0, 1, 0],
    ] as const) {
      const dir = await epochLedger(epochs);
      const text = await verifyRaw([dir]);
      const asJson = await verifyRaw([dir, "--json"]);
      assert.equal(text.code, 1, text.text);
      assert.equal(asJson.code, 1, asJson.text);
      assert.equal(text.text.includes(NOTE), false, `${epochs.join(",")}: ${text.text}`);
      assert.equal(text.text.split("\n").at(-1), "NOT VERIFIED");
      assert.equal(asJson.text.includes(NOTE), false);
    }
  });
});
