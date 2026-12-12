/**
 * A signed transition that misses its prefix, a new epoch 0 beside leftover
 * anchor evidence, a decision that sits after the signed head, and explain
 * reading the post-upgrade stream.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

import { anchorEntryHash } from "../packages/proxy/src/anchors.ts";
import { signCheckpointTransition, type CheckpointTransitionClaims } from "../packages/proxy/src/checkpoint-transition.ts";
import { explain } from "../packages/proxy/src/explain.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { verifyLedger } from "../packages/proxy/src/verify-ledger.ts";
import { refusedAsElevated, skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const fixture = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints");
const witnessPrivate = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints.witness.TEST-KEY-NOT-A-SECRET.pem");
const recordPrivate = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints.record.TEST-KEY-NOT-A-SECRET.pem");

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

const pin = { checkpointPublicKeyPem: WITNESS.publicKeyPem, publicKeyPem: RECORD.publicKeyPem };
const MISMATCH = "checkpoint transition does not match the checkpoint file";
const BAD_SIGNATURE = "checkpoint transition does not verify";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function linesOf(path: string): string[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
}

function rowsOf<T>(path: string): T[] {
  return linesOf(path).map((line) => JSON.parse(line) as T);
}

function cleanup(dir: string | null): void {
  if (!dir) return;
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    // A temp directory the runner could not remove is not the assertion.
  }
}

async function withLedger(fn: (dir: string, ledger: FileLedger) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "verax-cp-transition-"));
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

async function appendDeny(
  dir: string,
  ledger: FileLedger,
  ref: string,
  timestampMs: number,
  keys: { privateKeyPem: string; publicKeyPem: string } = RECORD,
): Promise<SignedDecisionRecord> {
  const inputs = { principal: { brain: "brain-1", scopes: ["verax:read"] }, inputs: [], ref };
  appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref, inputs })}\n`);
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
        timestampMs,
        nonce: ref,
        prevRecordHash: prev,
      },
      keys.privateKeyPem,
      keys.publicKeyPem,
    ),
  );
  const decisions = await ledger.decisions();
  const found = decisions.find((row) => row.claims.ref === ref);
  if (!found) throw new Error(`missing-decision:${ref}`);
  return found;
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

function writeTransition(
  dir: string,
  claims: CheckpointTransitionClaims,
  keys: { privateKeyPem: string; publicKeyPem: string } = WITNESS,
): void {
  const signed = signCheckpointTransition(claims, keys.privateKeyPem, keys.publicKeyPem);
  writeFileSync(join(dir, "checkpoint-transition.json"), `${JSON.stringify(signed)}\n`, "utf8");
}

function copyFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-cp-transition-fix-"));
  cpSync(fixture, dir, { recursive: true });
  mkdirSync(join(dir, "keys"), { recursive: true });
  cpSync(witnessPrivate, join(dir, "keys", "witness.private.pem"));
  return dir;
}

function fixtureKeys(dir: string): { privateKeyPem: string; publicKeyPem: string } {
  return {
    privateKeyPem: readFileSync(join(dir, "keys", "witness.private.pem"), "utf8"),
    publicKeyPem: readFileSync(join(dir, "keys", "witness.public.pem"), "utf8"),
  };
}

function fixturePin(dir: string): { checkpointPublicKeyPem: string; publicKeyPem: string } {
  return {
    checkpointPublicKeyPem: readFileSync(join(dir, "keys", "witness.public.pem"), "utf8"),
    publicKeyPem: readFileSync(join(dir, "record.public.pem"), "utf8"),
  };
}

function spawnWitness(dir: string): ChildProcess {
  return spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", cli, "witness", dir], {
    stdio: ["ignore", "ignore", "pipe"],
    windowsHide: true,
    env: { ...process.env, VERAX_CHECKPOINT_INTERVAL_MS: "120000" },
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

async function waitFor(check: () => boolean, child: ChildProcess | undefined, ms: number): Promise<void> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (check()) return;
    if (child && child.exitCode !== null) throw new Error(`witness-exited:${child.exitCode}`);
    await sleep(50);
  }
  throw new Error("wait-timeout");
}

function writeWitnessKeys(dir: string): void {
  const folder = join(dir, "keys");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  writeFileSync(join(folder, "witness.private.pem"), WITNESS.privateKeyPem, "utf8");
  writeFileSync(join(folder, "witness.public.pem"), WITNESS.publicKeyPem, "utf8");
}

function oneDecision(dir: string, ref: string): void {
  const inputs = { principal: { brain: "brain-1", scopes: ["verax:read"] }, inputs: [], ref };
  const record = signDecisionRecord(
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
      timestampMs: Date.now() - 30_000,
      nonce: ref,
      prevRecordHash: null,
    },
    RECORD.privateKeyPem,
    RECORD.publicKeyPem,
  );
  writeFileSync(join(dir, "decisions.jsonl"), `${JSON.stringify(record)}\n`, "utf8");
  writeFileSync(join(dir, "inputs.jsonl"), `${JSON.stringify({ ref, inputs })}\n`, "utf8");
}

function anchorRow(hash: string): string {
  return JSON.stringify({
    v: 1,
    checkpointHash: hash,
    service: "anchor.example",
    route: "register",
    entryHash: anchorEntryHash(hash, "register"),
    leafIndex: 0,
    treeSize: 1,
    receiptB64: "YQ==",
    atMs: 1,
  });
}

function statusRows(dir: string): { result?: string; reason?: string; detail?: string; checkpointHash?: string }[] {
  return rowsOf(join(dir, "witness-status.jsonl"));
}

describe("checkpoint transition", () => {
  it("a signed transition whose prefix does not match fails when the new stream is empty", async () => {
    await withLedger(async (dir, ledger) => {
      const first = await appendDeny(dir, ledger, "prefix-a", 10_000);
      await appendDeny(dir, ledger, "prefix-b", 20_000);
      const checkpoint = signWindow(0, [first], 0, 15_000, null);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(checkpoint)}\n`, "utf8");
      writeTransition(dir, {
        v: 1,
        kind: "checkpoint-transition",
        legacyCheckpointHash: "ab".repeat(32),
        legacyDecisionHash: decisionRecordHash(first),
        legacyEndMs: 15_000,
        legacyCount: 1,
      });
      const hashed = await verifyLedger(dir, pin);
      assert.equal(hashed.ok, false, JSON.stringify(hashed.problems));
      assert.ok(hashed.problems.includes(MISMATCH), JSON.stringify(hashed.problems));
    });

    await withLedger(async (dir, ledger) => {
      const first = await appendDeny(dir, ledger, "count-a", 10_000);
      await appendDeny(dir, ledger, "count-b", 20_000);
      const checkpoint = signWindow(0, [first], 0, 15_000, null);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(checkpoint)}\n`, "utf8");
      writeTransition(dir, {
        v: 1,
        kind: "checkpoint-transition",
        legacyCheckpointHash: checkpointHash(checkpoint),
        legacyDecisionHash: decisionRecordHash(first),
        legacyEndMs: 15_000,
        legacyCount: 2,
      });
      const counted = await verifyLedger(dir, pin);
      assert.equal(counted.ok, false, JSON.stringify(counted.problems));
      assert.ok(counted.problems.includes(MISMATCH), JSON.stringify(counted.problems));
    });
  });

  it("a transition signature that does not verify is rejected, including an empty new stream", async () => {
    await withLedger(async (dir, ledger) => {
      const first = await appendDeny(dir, ledger, "sig-a", 10_000);
      await appendDeny(dir, ledger, "sig-b", 20_000);
      const checkpoint = signWindow(0, [first], 0, 15_000, null);
      writeFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(checkpoint)}\n`, "utf8");
      const signed = signCheckpointTransition(
        {
          v: 1,
          kind: "checkpoint-transition",
          legacyCheckpointHash: checkpointHash(checkpoint),
          legacyDecisionHash: decisionRecordHash(first),
          legacyEndMs: 15_000,
          legacyCount: 1,
        },
        WITNESS.privateKeyPem,
        WITNESS.publicKeyPem,
      );
      const hex = signed.coseHex;
      signed.coseHex = `${hex[0] === "a" ? "b" : "a"}${hex.slice(1)}`;
      writeFileSync(join(dir, "checkpoint-transition.json"), `${JSON.stringify(signed)}\n`, "utf8");
      const broken = await verifyLedger(dir, pin);
      assert.equal(broken.ok, false, JSON.stringify(broken.problems));
      assert.ok(broken.problems.includes(BAD_SIGNATURE), JSON.stringify(broken.problems));
    });
  });

  it("a decision after the signed head in the same window stays on the v0.13 count", async () => {
    const dir = copyFixture();
    const ledger = new FileLedger(dir);
    try {
      const keys = {
        privateKeyPem: readFileSync(recordPrivate, "utf8"),
        publicKeyPem: readFileSync(join(dir, "record.public.pem"), "utf8"),
      };
      // The second v0.13 window is one millisecond wide and already names its head.
      // This record is appended after that head and carries the same timestamp.
      await appendDeny(dir, ledger, "same-window", 1_700_000_060_000, keys);
      const result = await verifyLedger(dir, fixturePin(dir));
      assert.equal(result.ok, true, JSON.stringify(result.problems));
      assert.equal(result.legacyCheckpoints?.count, 2);
      assert.ok(
        !result.problems.some((problem) => problem.includes("the ledger holds")),
        JSON.stringify(result.problems),
      );
    } finally {
      try {
        ledger.close();
      } catch {
        // already closed
      }
      cleanup(dir);
    }
  });

  it("a decision appended after the transition with an earlier timestamp is gap, late or openTail", async () => {
    const dir = copyFixture();
    const ledger = new FileLedger(dir);
    try {
      const keys = fixtureKeys(dir);
      const recordKeys = {
        privateKeyPem: readFileSync(recordPrivate, "utf8"),
        publicKeyPem: readFileSync(join(dir, "record.public.pem"), "utf8"),
      };
      const legacy = rowsOf<SignedCheckpoint>(join(dir, "checkpoints.jsonl"));
      const last = legacy[legacy.length - 1]!;
      const legacyEnd = last.claims.endMs as number;
      writeTransition(
        dir,
        {
          v: 1,
          kind: "checkpoint-transition",
          legacyCheckpointHash: checkpointHash(last),
          legacyDecisionHash: typeof last.claims.chainHeadHash === "string" ? last.claims.chainHeadHash : null,
          legacyEndMs: legacyEnd,
          legacyCount: legacy.length,
        },
        keys,
      );
      const covered = await appendDeny(dir, ledger, "after-end", legacyEnd + 5_000, recordKeys);
      const next = signWindow(0, [covered], legacyEnd, legacyEnd + 5_001, null, keys);
      writeFileSync(join(dir, "checkpoints-next.jsonl"), `${JSON.stringify(next)}\n`, "utf8");
      await appendDeny(dir, ledger, "earlier-than-end", 1_700_000_060_000, recordKeys);
      const result = await verifyLedger(dir, fixturePin(dir));
      const visible = (result.tail.gaps ?? 0) + (result.tail.late ?? 0) + (result.tail.openTail ?? 0);
      assert.ok(visible >= 1, JSON.stringify({ tail: result.tail, problems: result.problems }));
      assert.equal(result.ok, false, JSON.stringify(result.problems));
      assert.ok(
        result.problems.some((problem) => /coverage gap|late record|openTail/.test(problem)),
        JSON.stringify(result.problems),
      );
    } finally {
      try {
        ledger.close();
      } catch {
        // already closed
      }
      cleanup(dir);
    }
  });

  it("explain counts a decision the post-upgrade stream covers", async () => {
    const dir = copyFixture();
    const ledger = new FileLedger(dir);
    try {
      const keys = fixtureKeys(dir);
      const recordKeys = {
        privateKeyPem: readFileSync(recordPrivate, "utf8"),
        publicKeyPem: readFileSync(join(dir, "record.public.pem"), "utf8"),
      };
      const legacy = rowsOf<SignedCheckpoint>(join(dir, "checkpoints.jsonl"));
      const last = legacy[legacy.length - 1]!;
      const legacyEnd = last.claims.endMs as number;
      writeTransition(
        dir,
        {
          v: 1,
          kind: "checkpoint-transition",
          legacyCheckpointHash: checkpointHash(last),
          legacyDecisionHash: typeof last.claims.chainHeadHash === "string" ? last.claims.chainHeadHash : null,
          legacyEndMs: legacyEnd,
          legacyCount: legacy.length,
        },
        keys,
      );
      const covered = await appendDeny(dir, ledger, "explained-next", legacyEnd + 5_000, recordKeys);
      const next = signWindow(0, [covered], legacyEnd, legacyEnd + 5_001, null, keys);
      writeFileSync(join(dir, "checkpoints-next.jsonl"), `${JSON.stringify(next)}\n`, "utf8");
      const verified = await verifyLedger(dir, fixturePin(dir));
      assert.equal(verified.ok, true, JSON.stringify(verified.problems));
      const told = await explain(ledger, "explained-next");
      const text = `${told.finding.code ?? ""} ${told.finding.detail ?? ""}`;
      assert.notEqual(told.finding.code, "window-coverage", text);
      assert.doesNotMatch(text, /in no checkpoint window/);
    } finally {
      try {
        ledger.close();
      } catch {
        // already closed
      }
      cleanup(dir);
    }
  });

  it("anchor evidence refuses a new epoch-0 chain and names the reason", { timeout: 180_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    const hash = "cd".repeat(32);

    const fresh = mkdtempSync(join(tmpdir(), "verax-cp-transition-fresh-"));
    writeWitnessKeys(fresh);
    oneDecision(fresh, "fresh-decision");
    const freshChild = spawnWitness(fresh);
    let freshErr = "";
    freshChild.stderr?.on("data", (buf: Buffer) => {
      freshErr += String(buf);
    });
    try {
      try {
        await waitFor(() => linesOf(join(fresh, "checkpoints.jsonl")).length >= 1, freshChild, 25_000);
      } catch (err) {
        if (freshChild.exitCode !== null && refusedAsElevated(freshChild.exitCode, freshErr)) return;
        throw err;
      }
      const started = rowsOf<SignedCheckpoint>(join(fresh, "checkpoints.jsonl"));
      assert.equal(started[0]?.claims.epoch, 0);
    } finally {
      await stopChild(freshChild);
      cleanup(fresh);
    }

    const anchoredStatus = mkdtempSync(join(tmpdir(), "verax-cp-transition-status-"));
    writeWitnessKeys(anchoredStatus);
    oneDecision(anchoredStatus, "status-decision");
    writeFileSync(
      join(anchoredStatus, "witness-status.jsonl"),
      `${JSON.stringify({ atMs: 1, result: "anchored", service: "anchor.example", checkpointHash: hash, receipt: "unchecked" })}\n`,
      "utf8",
    );
    const statusChild = spawnWitness(anchoredStatus);
    let statusErr = "";
    statusChild.stderr?.on("data", (buf: Buffer) => {
      statusErr += String(buf);
    });
    try {
      try {
        await waitFor(() => {
          return (
            existsSync(join(anchoredStatus, "checkpoints.jsonl")) ||
            statusRows(anchoredStatus).some((row) => row.detail === "prior-checkpoint")
          );
        }, statusChild, 25_000);
      } catch (err) {
        if (statusChild.exitCode !== null && refusedAsElevated(statusChild.exitCode, statusErr)) return;
        throw err;
      }
      assert.equal(existsSync(join(anchoredStatus, "checkpoints.jsonl")), false, statusErr);
      assert.ok(
        statusRows(anchoredStatus).some((row) => row.reason === "checkpoint-unreadable" && row.detail === "prior-checkpoint"),
        JSON.stringify(statusRows(anchoredStatus)),
      );
    } finally {
      await stopChild(statusChild);
      cleanup(anchoredStatus);
    }

    const anchoredFile = mkdtempSync(join(tmpdir(), "verax-cp-transition-file-"));
    writeWitnessKeys(anchoredFile);
    oneDecision(anchoredFile, "file-decision");
    writeFileSync(join(anchoredFile, "checkpoint-anchors.jsonl"), `${anchorRow(hash)}\n`, "utf8");
    const verifiedMissing = await verifyLedger(anchoredFile, { ...pin, anchorPublicKeyPem: WITNESS.publicKeyPem });
    assert.ok(
      verifiedMissing.problems.some((problem) => problem.startsWith("anchor names a checkpoint the ledger does not hold")),
      JSON.stringify(verifiedMissing.problems),
    );
    const fileChild = spawnWitness(anchoredFile);
    let fileErr = "";
    fileChild.stderr?.on("data", (buf: Buffer) => {
      fileErr += String(buf);
    });
    try {
      try {
        await waitFor(() => {
          return (
            existsSync(join(anchoredFile, "checkpoints.jsonl")) ||
            statusRows(anchoredFile).some((row) => row.detail === "prior-checkpoint")
          );
        }, fileChild, 25_000);
      } catch (err) {
        if (fileChild.exitCode !== null && refusedAsElevated(fileChild.exitCode, fileErr)) return;
        throw err;
      }
      assert.equal(existsSync(join(anchoredFile, "checkpoints.jsonl")), false, fileErr);
      assert.ok(
        statusRows(anchoredFile).some((row) => row.detail === "prior-checkpoint"),
        JSON.stringify(statusRows(anchoredFile)),
      );
    } finally {
      await stopChild(fileChild);
      cleanup(anchoredFile);
    }

    const nextLeft = mkdtempSync(join(tmpdir(), "verax-cp-transition-next-"));
    writeWitnessKeys(nextLeft);
    oneDecision(nextLeft, "next-decision");
    writeFileSync(
      join(nextLeft, "checkpoints-next.jsonl"),
      `${JSON.stringify({ claims: { epoch: 0, startMs: 1, endMs: 2 }, coseHex: "aa", publicKeyPem: "x" })}\n`,
      "utf8",
    );
    const nextChild = spawnWitness(nextLeft);
    let nextErr = "";
    nextChild.stderr?.on("data", (buf: Buffer) => {
      nextErr += String(buf);
    });
    try {
      try {
        await waitFor(() => {
          return (
            existsSync(join(nextLeft, "checkpoints.jsonl")) ||
            statusRows(nextLeft).some((row) => row.detail === "prior-checkpoint")
          );
        }, nextChild, 25_000);
      } catch (err) {
        if (nextChild.exitCode !== null && refusedAsElevated(nextChild.exitCode, nextErr)) return;
        throw err;
      }
      assert.equal(existsSync(join(nextLeft, "checkpoints.jsonl")), false, nextErr);
      assert.ok(
        statusRows(nextLeft).some((row) => row.detail === "prior-checkpoint"),
        JSON.stringify(statusRows(nextLeft)),
      );
    } finally {
      await stopChild(nextChild);
      cleanup(nextLeft);
    }
  });
});
