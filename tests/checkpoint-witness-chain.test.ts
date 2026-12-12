/**
 * Checkpoint chain cases, one test each. The fixtures are built with the
 * ledger helpers the verifier already uses; the witness cases go through
 * `verax witness` the way the cadence tests do.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  totalsFromDecisionRecords,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { decisionRecordHash, signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import { anchorEntryHash, FileLedger, sha256Canonical } from "@verax-ai/proxy";

import { runReport } from "../packages/body/src/report-cli.ts";
import { runVerify, verdictLine } from "../packages/body/src/verify-cli.ts";
import { requestWitnessCheckpoint } from "../packages/body/src/witness.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import {
  CborTag,
  rootFromInclusion,
  sign1Structure,
  verifyReceipt,
} from "../packages/proxy/src/transparency-receipt.ts";
import { refusedAsElevated, skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");

const WITNESS = (() => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
})();

const RECORD = (() => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
})();

const ZERO = { allow: "0", deny: "0", defer: "0" };
const pin = { checkpointPublicKeyPem: WITNESS.publicKeyPem, publicKeyPem: RECORD.publicKeyPem };

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function records(dir: string): SignedDecisionRecord[] {
  return readFileSync(join(dir, "decisions.jsonl"), "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as SignedDecisionRecord);
}

async function appendDeny(dir: string, ledger: FileLedger, ref: string, ts: number): Promise<SignedDecisionRecord> {
  const inputs = { principal: { brain: "brain-1", scopes: ["verax:read"] }, inputs: [], ref };
  appendFileSync(join(dir, "inputs.jsonl"), `${JSON.stringify({ ref, inputs })}\n`);
  await ledger.appendDecisionChained((prev) =>
    signDecisionRecord(
      {
        decider: "verax-proxy",
        subject: "memory.get",
        requestHash: sha256Canonical({ name: "memory.get", ref }),
        policyHash: sha256Canonical({ policy: 1 }),
        inputsHash: sha256Canonical(inputs),
        decision: "deny",
        reasonCode: "no-rule",
        ref,
        effectHash: null,
        effectClass: "memory.get",
        timestampMs: ts,
        nonce: ref,
        prevRecordHash: prev,
      },
      RECORD.privateKeyPem,
      RECORD.publicKeyPem,
    ),
  );
  return records(dir).at(-1)!;
}

function signWindow(
  epoch: number,
  rows: readonly SignedDecisionRecord[],
  startMs: number,
  endMs: number,
  prev: string | null,
  keys: { privateKeyPem: string; publicKeyPem: string } = WITNESS,
): SignedCheckpoint {
  return signCheckpoint(
    buildCheckpointClaims(epoch, [...rows], startMs, endMs, prev, totalsFromDecisionRecords, decisionRecordHash),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function writeCheckpoints(dir: string, rows: readonly SignedCheckpoint[]): void {
  writeFileSync(join(dir, "checkpoints.jsonl"), rows.map((row) => `${JSON.stringify(row)}\n`).join(""), "utf8");
}

async function withLedger(fn: (dir: string, ledger: FileLedger) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "verax-cp-chain-"));
  const ledger = new FileLedger(dir);
  try {
    await fn(dir, ledger);
  } finally {
    try {
      ledger.close();
    } catch {
      // already closed
    }
    rmSync(dir, { recursive: true, force: true });
  }
}

function cbor(value: unknown): Buffer {
  const head = (major: number, n: number): Buffer => {
    if (n < 24) return Buffer.of((major << 5) | n);
    if (n < 0x100) return Buffer.of((major << 5) | 24, n);
    if (n < 0x10000) return Buffer.of((major << 5) | 25, (n >> 8) & 0xff, n & 0xff);
    const wide = Buffer.alloc(5);
    wide[0] = (major << 5) | 26;
    wide.writeUInt32BE(n, 1);
    return wide;
  };
  if (value === null) return Buffer.of(0xf6);
  if (typeof value === "number") return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === "string") return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (value instanceof Uint8Array) return Buffer.concat([head(2, value.length), Buffer.from(value)]);
  if (value instanceof CborTag) return Buffer.concat([head(6, value.tag), cbor(value.value)]);
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map((item) => cbor(item))]);
  if (value instanceof Map) {
    const parts: Buffer[] = [head(5, value.size)];
    for (const [key, item] of value) parts.push(cbor(key), cbor(item));
    return Buffer.concat(parts);
  }
  throw new Error("cbor-test-encoder");
}

/** A one-leaf RFC 9162 receipt for `entryHash`. vds 1 sits in the protected header. */
function mintReceipt(entryHash: string, privateKey: KeyObject, publicKeyPem: string): string {
  const entry = Buffer.from(entryHash, "hex");
  const root = rootFromInclusion(entry, 0, 1, []);
  const protectedBytes = cbor(new Map<unknown, unknown>([[1, -8], [395, 1]]));
  const proof = cbor([1, 0, []]);
  const unprotected = new Map<unknown, unknown>([[396, new Map<unknown, unknown>([[-1, [proof]]])]]);
  const signature = sign(null, sign1Structure(protectedBytes, root), privateKey);
  const receipt = cbor(new CborTag(18, [protectedBytes, unprotected, null, new Uint8Array(signature)]));
  const check = verifyReceipt(receipt, entry, publicKeyPem);
  if (!check.ok) throw new Error(`minted receipt did not verify: ${check.stage} ${check.reason}`);
  return receipt.toString("base64");
}

function anchorRow(hash: string, receiptB64: string): string {
  const entryHash = anchorEntryHash(hash, "register");
  return JSON.stringify({
    v: 1,
    checkpointHash: hash,
    service: "https://anchor.example",
    route: "register",
    entryHash,
    leafIndex: 0,
    treeSize: 1,
    receiptB64,
    atMs: 1,
  });
}

function spawnWitness(dir: string, env: Record<string, string> = {}): ChildProcess {
  return spawn(process.execPath, ["--experimental-strip-types", cli, "witness", dir], {
    stdio: ["ignore", "ignore", "pipe"],
    windowsHide: true,
    env: { ...process.env, ...env },
  });
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolve();
    }, 5_000);
    child.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function waitFor(check: () => boolean, child?: { exitCode: number | null }, ms = 20_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (check()) return;
    if (child && child.exitCode !== null) throw new Error(`witness-exited:${child.exitCode}`);
    await sleep(50);
  }
  throw new Error("wait-timeout");
}

function writeWitnessKeys(dir: string, keys: { privateKeyPem: string; publicKeyPem: string }): void {
  const folder = join(dir, "keys");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  writeFileSync(join(folder, "witness.private.pem"), keys.privateKeyPem, "utf8");
  writeFileSync(join(folder, "witness.public.pem"), keys.publicKeyPem, "utf8");
}

/** A decision line the witness will count. It is not a ledger the verifier accepts. */
function witnessDecision(ref: string, timestampMs: number): string {
  return JSON.stringify({
    claims: {
      decider: "verax-proxy",
      subject: "memory.get",
      decision: "deny",
      ref,
      timestampMs,
      prevRecordHash: null,
    },
    publicKeyPem: WITNESS.publicKeyPem,
    encoding: "cose",
    coseHex: "ab".repeat(32),
  });
}

function statusRows(dir: string): { result?: string; reason?: string; detail?: string }[] {
  const path = join(dir, "witness-status.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as { result?: string; reason?: string; detail?: string });
}

describe("checkpoint witness chain", () => {
  it("1. two windows, a gap, an overlap and a late record", async () => {
    await withLedger(async (dir, ledger) => {
      const first = await appendDeny(dir, ledger, "two-a", 10);
      const second = await appendDeny(dir, ledger, "two-b", 30);
      const epoch0 = signWindow(0, [first], 0, 20, null);
      const epoch1 = signWindow(1, [second], 20, 40, checkpointHash(epoch0));
      writeCheckpoints(dir, [epoch0, epoch1]);
      const two = await verifyLedger(dir, pin);
      assert.equal(two.ok, true, JSON.stringify(two.problems));
      assert.equal(two.tail.openTail, 0, JSON.stringify(two.tail));
      assert.equal(two.tail.gaps, 0);
      assert.equal(two.tail.overlaps, 0);
      assert.equal(two.tail.late, 0);
      assert.equal(two.tail.line, "tail: 0 record(s) after the newest checkpoint are not covered");
      const shown = {
        ...two,
        trust: { source: "pinned" as const, publicKeyPem: RECORD.publicKeyPem, note: "pinned" },
        effectTrust: { source: "none" as const, publicKeyPem: null, note: "no effects" },
        witnessTrust: { source: "none" as const, publicKeyPem: null, note: "no same-org effects" },
        checkpointTrust: { source: "pinned" as const, publicKeyPem: WITNESS.publicKeyPem, note: "pinned" },
        anchors: { line: "anchors: none", receipts: 0, verified: 0, checked: true },
      };
      const verdict = verdictLine(shown, { trustSource: "pinned" } as never, { trustSource: "pinned" } as never);
      assert.equal(verdict, "VERIFIED (rollback not checked: no anchored checkpoint)");
      const text: string[] = [];
      writeFileSync(join(dir, "record.pem"), RECORD.publicKeyPem, "utf8");
      writeFileSync(join(dir, "witness.pem"), WITNESS.publicKeyPem, "utf8");
      assert.equal(
        await runVerify([dir, "--key", join(dir, "record.pem"), "--checkpoint-key", join(dir, "witness.pem")], (line) => text.push(line)),
        0,
        text.join("\n"),
      );
      assert.match(text.join("\n"), /tail: 0 record\(s\) after the newest checkpoint are not covered/);
      const json: string[] = [];
      assert.equal(
        await runVerify(
          [dir, "--json", "--key", join(dir, "record.pem"), "--checkpoint-key", join(dir, "witness.pem")],
          (line) => json.push(line),
        ),
        0,
        json.join("\n"),
      );
      const parsed = JSON.parse(json.join("\n")) as { tail: { openTail: number; line: string } };
      assert.equal(parsed.tail.openTail, 0);
      assert.equal(parsed.tail.line, two.tail.line);
    });

    await withLedger(async (dir, ledger) => {
      const early = await appendDeny(dir, ledger, "gap-a", 10);
      await appendDeny(dir, ledger, "gap-hole", 18);
      const late = await appendDeny(dir, ledger, "gap-c", 30);
      const epoch0 = signWindow(0, [early], 0, 15, null);
      const epoch1 = signWindow(1, [late], 25, 40, checkpointHash(epoch0));
      writeCheckpoints(dir, [epoch0, epoch1]);
      const gap = await verifyLedger(dir, pin);
      assert.equal(gap.ok, false, JSON.stringify(gap.problems));
      assert.equal(gap.tail.openTail, 0, JSON.stringify(gap.tail));
      assert.equal(gap.tail.gaps, 1, JSON.stringify(gap.tail));
      assert.ok(gap.problems.some((p) => p.startsWith("checkpoint coverage gap:")), JSON.stringify(gap.problems));
      assert.ok(gap.problems.some((p) => p.startsWith("checkpoint windows gap")), JSON.stringify(gap.problems));
      const reportOut: string[] = [];
      await runReport([dir, "--from", "1970-01-01", "--to", "1970-01-02", "--json"], (line) => reportOut.push(line));
      const report = JSON.parse(reportOut.join("\n")) as { verification: { ok: boolean; problems: string[] } };
      assert.equal(report.verification.ok, false);
      assert.ok(report.verification.problems.includes("checkpoint coverage gap"), JSON.stringify(report.verification));
    });

    await withLedger(async (dir, ledger) => {
      const shared = await appendDeny(dir, ledger, "over-a", 22);
      const onlySecond = await appendDeny(dir, ledger, "over-b", 30);
      const epoch0 = signWindow(0, [shared], 0, 25, null);
      const epoch1 = signWindow(1, [shared, onlySecond], 20, 40, checkpointHash(epoch0));
      writeCheckpoints(dir, [epoch0, epoch1]);
      const overlap = await verifyLedger(dir, pin);
      assert.equal(overlap.ok, false, JSON.stringify(overlap.problems));
      assert.equal(overlap.tail.overlaps, 1, JSON.stringify(overlap.tail));
      assert.ok(overlap.problems.some((p) => p.startsWith("checkpoint coverage overlap:")), JSON.stringify(overlap.problems));
      assert.ok(overlap.problems.some((p) => p.startsWith("checkpoint windows overlap")), JSON.stringify(overlap.problems));
    });

    await withLedger(async (dir, ledger) => {
      const head = await appendDeny(dir, ledger, "late-a", 10);
      const signed = signWindow(0, [head], 0, 20, null);
      writeCheckpoints(dir, [signed]);
      await appendDeny(dir, ledger, "late-b", 12);
      const late = await verifyLedger(dir, pin);
      assert.equal(late.ok, false, JSON.stringify(late.problems));
      assert.equal(late.tail.late, 1, JSON.stringify(late.tail));
      assert.equal(late.tail.openTail, 0, JSON.stringify(late.tail));
      assert.ok(late.problems.some((p) => p.startsWith("checkpoint late record:")), JSON.stringify(late.problems));
    });
  });

  it("2. a window is every verified record in its time, and an empty window has no head", async () => {
    await withLedger(async (dir, ledger) => {
      const head = await appendDeny(dir, ledger, "mem-a", 10);
      const claims = buildCheckpointClaims(0, [head], 0, 20, null, totalsFromDecisionRecords, decisionRecordHash);
      writeCheckpoints(dir, [signCheckpoint(claims, WITNESS.privateKeyPem, WITNESS.publicKeyPem)]);
      await appendDeny(dir, ledger, "mem-b", 12);
      const result = await verifyLedger(dir, pin);
      assert.equal(result.ok, false, JSON.stringify(result.problems));
      assert.ok(
        result.problems.some((p) => p.startsWith("checkpoint covers 1 record(s) in its window; the ledger holds 2")),
        JSON.stringify(result.problems),
      );
      const emptyClaims = buildCheckpointClaims(0, [], 10, 20, null, totalsFromDecisionRecords, decisionRecordHash);
      assert.equal(emptyClaims.receiptCount, 0);
      assert.equal(emptyClaims.chainHeadHash, null);
      writeCheckpoints(dir, [signCheckpoint(emptyClaims, WITNESS.privateKeyPem, WITNESS.publicKeyPem)]);
      const empty = await verifyLedger(dir, pin);
      assert.equal(empty.ok, false, JSON.stringify(empty.problems));
      assert.ok(empty.tail.late !== undefined && empty.tail.late > 0, JSON.stringify(empty.tail));
    });
  });

  it("3. a skipped epoch, a missing head and wrong totals are each reported", async () => {
    await withLedger(async (dir, ledger) => {
      const first = await appendDeny(dir, ledger, "skip-a", 10);
      const second = await appendDeny(dir, ledger, "skip-b", 30);
      const epoch0 = signWindow(0, [first], 0, 20, null);
      const skipped = signWindow(2, [second], 20, 40, checkpointHash(epoch0));
      writeCheckpoints(dir, [epoch0, skipped]);
      const skip = await verifyLedger(dir, pin);
      assert.equal(skip.ok, false, JSON.stringify(skip.problems));
      assert.ok(skip.problems.some((p) => p.startsWith("checkpoint epoch skips")), JSON.stringify(skip.problems));
    });

    await withLedger(async (dir, ledger) => {
      await appendDeny(dir, ledger, "head-a", 10);
      writeCheckpoints(dir, [
        signCheckpoint(
          {
            epoch: 0,
            startMs: 0,
            endMs: 20,
            receiptCount: 1,
            chainHeadHash: null,
            totals: { ...ZERO, deny: "1" },
            prevCheckpointHash: null,
          },
          WITNESS.privateKeyPem,
          WITNESS.publicKeyPem,
        ),
      ]);
      const missing = await verifyLedger(dir, pin);
      assert.equal(missing.ok, false, JSON.stringify(missing.problems));
      assert.ok(
        missing.problems.some((p) => p.startsWith("checkpoint covers 1 record(s) in its window")),
        JSON.stringify(missing.problems),
      );
    });

    await withLedger(async (dir, ledger) => {
      const head = await appendDeny(dir, ledger, "tot-a", 10);
      const claims = buildCheckpointClaims(0, [head], 0, 20, null, totalsFromDecisionRecords, decisionRecordHash);
      writeCheckpoints(dir, [signCheckpoint(claims, WITNESS.privateKeyPem, WITNESS.publicKeyPem)]);
      await appendDeny(dir, ledger, "tot-b", 12);
      const totals = await verifyLedger(dir, pin);
      assert.equal(totals.ok, false, JSON.stringify(totals.problems));
      assert.ok(
        totals.problems.some((p) => p.startsWith("checkpoint totals do not match the records in its window")),
        JSON.stringify(totals.problems),
      );
    });
  });

  it("4. the newest anchored checkpoint is the highest epoch, not the largest count", async () => {
    await withLedger(async (dir, ledger) => {
      const a = await appendDeny(dir, ledger, "ep-a", 10);
      const b = await appendDeny(dir, ledger, "ep-b", 11);
      const c = await appendDeny(dir, ledger, "ep-c", 30);
      const epoch0 = signWindow(0, [a, b], 0, 20, null);
      const epoch1 = signWindow(1, [c], 20, 40, checkpointHash(epoch0));
      writeCheckpoints(dir, [epoch0, epoch1]);
      const firstHash = checkpointHash(epoch0);
      const secondHash = checkpointHash(epoch1);
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
      const rows = [firstHash, secondHash].map((hash) =>
        anchorRow(hash, mintReceipt(anchorEntryHash(hash, "register"), privateKey, publicKeyPem)),
      );
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${rows.join("\n")}\n`, "utf8");
      const result = await verifyLedger(dir, { ...pin, anchorPublicKeyPem: publicKeyPem });
      assert.equal(result.ok, true, JSON.stringify(result.problems));
      assert.match(result.anchors.line, /the newest anchored checkpoint covers 1 record/);
      assert.doesNotMatch(result.anchors.line, /covers 2 record/);
    });
  });

  it("5. a forged line, a rolled-back line and a future end are refused", { timeout: 60_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    const other = generateKeyPairSync("ed25519");
    const otherKeys = {
      privateKeyPem: other.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      publicKeyPem: other.publicKey.export({ type: "spki", format: "pem" }).toString(),
    };

    const forgedDir = mkdtempSync(join(tmpdir(), "verax-cp-chain-forged-"));
    const childForOne = async (dir: string, before: string, detail: string): Promise<void> => {
      const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: "60000" });
      let stderr = "";
      child.stderr?.on("data", (buf: Buffer) => {
        stderr += String(buf);
      });
      try {
        try {
          await waitFor(() => existsSync(join(dir, "witness.listen.json")), child);
        } catch (err) {
          if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
          throw err;
        }
        const answered = await requestWitnessCheckpoint(dir, { startMs: 1, endMs: Date.now() });
        assert.equal(answered, null, `${detail}: the witness signed on top of a head it did not verify`);
        assert.equal(readFileSync(join(dir, "checkpoints.jsonl"), "utf8"), before, detail);
        const refused = statusRows(dir).filter((row) => row.result === "checkpoint-refused");
        assert.ok(refused.length > 0, `${detail} status ${JSON.stringify(statusRows(dir))} ${stderr}`);
        assert.ok(
          refused.some((row) => row.reason === "checkpoint-unreadable" && row.detail === detail),
          JSON.stringify(refused),
        );
      } finally {
        await stopChild(child);
        rmSync(dir, { recursive: true, force: true });
      }
    };

    writeWitnessKeys(forgedDir, WITNESS);
    writeFileSync(join(forgedDir, "decisions.jsonl"), `${witnessDecision("forged-d", 50_000)}\n`, "utf8");
    const forged = signWindow(0, [], 1_000, 2_000, null, otherKeys);
    const forgedText = `${JSON.stringify(forged)}\n`;
    writeFileSync(join(forgedDir, "checkpoints.jsonl"), forgedText, "utf8");
    writeFileSync(
      join(forgedDir, "witness-status.jsonl"),
      `${JSON.stringify({ atMs: 1, result: "checkpoint", checkpointHash: checkpointHash(forged) })}\n`,
      "utf8",
    );
    await childForOne(forgedDir, forgedText, "unverified");

    const rolledDir = mkdtempSync(join(tmpdir(), "verax-cp-chain-roll-"));
    writeWitnessKeys(rolledDir, WITNESS);
    writeFileSync(
      join(rolledDir, "decisions.jsonl"),
      `${witnessDecision("roll-a", 2_000)}\n${witnessDecision("roll-b", 8_000)}\n`,
      "utf8",
    );
    const kept = signWindow(0, [], 1_000, 3_000, null);
    // The second window is what the status file remembers. The file is then cut back to the first.
    const dropped = signCheckpoint(
      {
        epoch: 1,
        startMs: 3_000,
        endMs: 9_000,
        receiptCount: 1,
        chainHeadHash: decisionRecordHash(JSON.parse(witnessDecision("roll-b", 8_000)) as SignedDecisionRecord),
        totals: { ...ZERO, deny: "1" },
        prevCheckpointHash: checkpointHash(kept),
      },
      WITNESS.privateKeyPem,
      WITNESS.publicKeyPem,
    );
    writeFileSync(
      join(rolledDir, "witness-status.jsonl"),
      `${JSON.stringify({ atMs: 1, result: "checkpoint", checkpointHash: checkpointHash(dropped) })}\n`,
      "utf8",
    );
    const rolledText = `${JSON.stringify(kept)}\n`;
    writeFileSync(join(rolledDir, "checkpoints.jsonl"), rolledText, "utf8");
    await childForOne(rolledDir, rolledText, "rollback");

    const futureDir = mkdtempSync(join(tmpdir(), "verax-cp-chain-future-"));
    writeWitnessKeys(futureDir, WITNESS);
    const now = Date.now();
    const futureDecision = witnessDecision("future-d", now - 30_000);
    writeFileSync(join(futureDir, "decisions.jsonl"), `${futureDecision}\n`, "utf8");
    const future = signCheckpoint(
      {
        epoch: 0,
        startMs: now - 60_000,
        endMs: now + 120_000,
        receiptCount: 1,
        chainHeadHash: decisionRecordHash(JSON.parse(futureDecision) as SignedDecisionRecord),
        totals: { ...ZERO, deny: "1" },
        prevCheckpointHash: null,
      },
      WITNESS.privateKeyPem,
      WITNESS.publicKeyPem,
    );
    const futureText = `${JSON.stringify(future)}\n`;
    writeFileSync(join(futureDir, "checkpoints.jsonl"), futureText, "utf8");
    writeFileSync(
      join(futureDir, "witness-status.jsonl"),
      `${JSON.stringify({ atMs: 1, result: "checkpoint", checkpointHash: checkpointHash(future) })}\n`,
      "utf8",
    );
    await childForOne(futureDir, futureText, "future-end");
  });

  it("6. a second witness on the same directory is witness-locked", { timeout: 60_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-chain-lock-"));
    const first = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: "60000" });
    let firstErr = "";
    first.stderr?.on("data", (buf: Buffer) => {
      firstErr += String(buf);
    });
    let second: ChildProcess | null = null;
    try {
      try {
        await waitFor(() => existsSync(join(dir, "witness.listen.json")), first);
      } catch (err) {
        if (first.exitCode !== null && refusedAsElevated(first.exitCode, firstErr)) return;
        throw err;
      }
      assert.equal(first.exitCode, null, `the first witness left before the second started: ${firstErr}`);
      const started = Date.now();
      second = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: "60000" });
      let secondErr = "";
      second.stderr?.on("data", (buf: Buffer) => {
        secondErr += String(buf);
      });
      const code = await new Promise<number | null>((resolve) => {
        const timer = setTimeout(() => resolve(null), 25_000);
        second?.once("close", (c) => {
          clearTimeout(timer);
          resolve(c);
        });
      });
      if (code !== null && refusedAsElevated(code, secondErr)) return;
      assert.equal(code, 1, secondErr);
      assert.match(secondErr, /witness-locked/);
      assert.equal(first.exitCode, null, `the first witness left: ${firstErr}`);
      assert.ok(Date.now() - started < 30_000);
    } finally {
      if (second) await stopChild(second);
      await stopChild(first);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("7. the interval refuses both sides of 2147483647, and the README matches the attempt", { timeout: 120_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    const refuse = async (raw: string): Promise<void> => {
      const dir = mkdtempSync(join(tmpdir(), "verax-cp-chain-interval-"));
      const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: raw });
      let stderr = "";
      child.stderr?.on("data", (buf: Buffer) => {
        stderr += String(buf);
      });
      const code = await new Promise<number | null>((resolve) => {
        const timer = setTimeout(() => resolve(null), 25_000);
        child.once("close", (c) => {
          clearTimeout(timer);
          resolve(c);
        });
      });
      try {
        if (code !== null && refusedAsElevated(code, stderr)) return;
        assert.equal(code, 64, `${raw} stderr=${stderr}`);
        assert.match(stderr, /checkpoint-interval-invalid/);
        assert.equal(existsSync(join(dir, "witness.listen.json")), false);
      } finally {
        await stopChild(child);
        rmSync(dir, { recursive: true, force: true });
      }
    };
    const accept = async (raw: string): Promise<void> => {
      const dir = mkdtempSync(join(tmpdir(), "verax-cp-chain-interval-"));
      const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: raw });
      let stderr = "";
      child.stderr?.on("data", (buf: Buffer) => {
        stderr += String(buf);
      });
      try {
        try {
          await waitFor(() => existsSync(join(dir, "witness.listen.json")), child, 15_000);
        } catch (err) {
          if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
          throw err;
        }
        assert.equal(child.exitCode, null, `${raw} exited: ${stderr}`);
      } finally {
        await stopChild(child);
        rmSync(dir, { recursive: true, force: true });
      }
    };
    await refuse("999");
    await accept("1000");
    await accept("2147483647");
    await refuse("2147483648");
    const readme = readFileSync(join(root, "README.md"), "utf8");
    assert.match(readme, /attempts a checkpoint when it starts/);
    assert.match(readme, /An attempt writes nothing when no new decision is in the window/);
    assert.match(readme, /Decisions from the last two seconds wait for the next attempt/);
    assert.match(readme, /Epochs count from 0/);
    assert.match(readme, /Windows do not overlap for one witness on one state directory/);
  });

  it("8. a checkpoint with no receipt is anchored on the next tick without a new decision", { timeout: 40_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    let calls = 0;
    const server: Server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        calls += 1;
        if (calls === 1) {
          res.writeHead(500).end();
          return;
        }
        const body = Buffer.concat(chunks).toString("utf8");
        const { capsule_id } = JSON.parse(body) as { capsule_id: string };
        const entry = createHash("sha256").update(Buffer.from(capsule_id, "hex")).digest("hex");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ receipt_b64: "AAAA", entry_hash: entry, leaf_index: 0, tree_size: 1 }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("bind");
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-chain-anchor-"));
    const child = spawnWitness(dir, {
      VERAX_CHECKPOINT_INTERVAL_MS: "1000",
      VERAX_ANCHOR_SERVICE: `http://127.0.0.1:${addr.port}`,
    });
    let stderr = "";
    child.stderr?.on("data", (buf: Buffer) => {
      stderr += String(buf);
    });
    try {
      try {
        await waitFor(() => existsSync(join(dir, "witness.listen.json")), child);
      } catch (err) {
        if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
        throw err;
      }
      writeFileSync(join(dir, "decisions.jsonl"), `${witnessDecision("anchor-d", Date.now() - 30_000)}\n`, "utf8");
      const signed = await requestWitnessCheckpoint(dir, { startMs: 1, endMs: Date.now() });
      assert.ok(signed, `checkpoint was not written: ${stderr}`);
      await waitFor(() => statusRows(dir).some((row) => row.result === "anchor-failed"));
      assert.equal(existsSync(join(dir, "checkpoint-anchors.jsonl")), false);
      const checkpointText = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
      assert.equal(checkpointText.trim().split("\n").length, 1);
      await waitFor(() => existsSync(join(dir, "checkpoint-anchors.jsonl")), child, 8_000);
      assert.equal(readFileSync(join(dir, "checkpoints.jsonl"), "utf8"), checkpointText);
      const receipt = readFileSync(join(dir, "checkpoint-anchors.jsonl"), "utf8").trim().split("\n");
      assert.equal(receipt.length, 1);
      assert.equal(calls >= 2, true, `anchor attempts ${calls}`);
    } finally {
      await stopChild(child);
      server.closeAllConnections();
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
