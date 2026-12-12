/**
 * Anchor evidence stops a restart on the new stream as well as the old one,
 * a decision appended after the transition is counted before the first new
 * checkpoint, and a read error is a named refusal.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  checkpointHash,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";

import { anchorEntryHash } from "../packages/proxy/src/anchors.ts";
import { signCheckpointTransition, type CheckpointTransitionClaims } from "../packages/proxy/src/checkpoint-transition.ts";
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

const NEW_HASH = "ab".repeat(32);
const READ_ERROR = "checkpoint file could not be read";
const ANCHOR_PARSE = "anchor line 1 is not JSON";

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

async function appendDeny(
  dir: string,
  ledger: FileLedger,
  ref: string,
  timestampMs: number,
  keys: { privateKeyPem: string; publicKeyPem: string },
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

function writeTransition(
  dir: string,
  claims: CheckpointTransitionClaims,
  keys: { privateKeyPem: string; publicKeyPem: string },
): void {
  const signed = signCheckpointTransition(claims, keys.privateKeyPem, keys.publicKeyPem);
  writeFileSync(join(dir, "checkpoint-transition.json"), `${JSON.stringify(signed)}\n`, "utf8");
}

function copyFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-cp-restart-fix-"));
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

function statusRows(dir: string): { result?: string; reason?: string; detail?: string }[] {
  return rowsOf(join(dir, "witness-status.jsonl"));
}

function hasDetail(dir: string, detail: string): boolean {
  return statusRows(dir).some((row) => row.reason === "checkpoint-unreadable" && row.detail === detail);
}

async function prepareUpgrade(ref: string): Promise<{ dir: string; legacyHash: string }> {
  const dir = copyFixture();
  try {
    const keys = fixtureKeys(dir);
    const legacy = rowsOf<SignedCheckpoint>(join(dir, "checkpoints.jsonl"));
    const last = legacy[legacy.length - 1]!;
    const legacyEnd = last.claims.endMs as number;
    const legacyHash = checkpointHash(last);
    writeTransition(
      dir,
      {
        v: 1,
        kind: "checkpoint-transition",
        legacyCheckpointHash: legacyHash,
        legacyDecisionHash: typeof last.claims.chainHeadHash === "string" ? last.claims.chainHeadHash : null,
        legacyEndMs: legacyEnd,
        legacyCount: legacy.length,
      },
      keys,
    );
    const ledger = new FileLedger(dir);
    try {
      const recordKeys = {
        privateKeyPem: readFileSync(recordPrivate, "utf8"),
        publicKeyPem: readFileSync(join(dir, "record.public.pem"), "utf8"),
      };
      await appendDeny(dir, ledger, ref, Date.now() - 30_000, recordKeys);
    } finally {
      ledger.close();
    }
    return { dir, legacyHash };
  } catch (err) {
    cleanup(dir);
    throw err;
  }
}

/**
 * Start the witness and wait until it has either written `file` or named
 * `detail`. Returns false when the process is the elevated refusal.
 */
async function untilWroteOrRefused(
  t: { skip: (message?: string) => void },
  dir: string,
  file: string,
  detail: string,
): Promise<{ err: string } | null> {
  if (skipIfElevated(t)) return null;
  const child = spawnWitness(dir);
  let err = "";
  child.stderr?.on("data", (buf: Buffer) => {
    err += String(buf);
  });
  try {
    try {
      await waitFor(() => linesOf(file).length >= 1 || hasDetail(dir, detail), child, 45_000);
    } catch (error) {
      if (child.exitCode !== null && refusedAsElevated(child.exitCode, err)) return null;
      throw error;
    }
    return { err };
  } finally {
    await stopChild(child);
  }
}

describe("checkpoint restart evidence", { concurrency: 1 }, () => {
  it("a decision appended after the transition with an earlier timestamp is counted before the first new checkpoint", async () => {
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
      assert.equal(existsSync(join(dir, "checkpoints-next.jsonl")), false);
      await appendDeny(dir, ledger, "earlier-before-next", 1_700_000_060_000, recordKeys);
      const result = await verifyLedger(dir, fixturePin(dir));
      const visible = (result.tail.gaps ?? 0) + (result.tail.late ?? 0) + (result.tail.openTail ?? 0);
      assert.ok(visible >= 1, JSON.stringify({ ok: result.ok, tail: result.tail, problems: result.problems }));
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

  it("anchor evidence refuses a restart when the new stream file is missing", { timeout: 180_000 }, async (t) => {
    const prepared = await prepareUpgrade("missing-next");
    const dir = prepared.dir;
    const nextPath = join(dir, "checkpoints-next.jsonl");
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${anchorRow(NEW_HASH)}\n`, "utf8");
    try {
      const watched = await untilWroteOrRefused(t, dir, nextPath, "prior-checkpoint");
      if (!watched) return;
      assert.equal(existsSync(nextPath), false, watched.err);
      assert.ok(hasDetail(dir, "prior-checkpoint"), JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });

  it("anchor evidence refuses a restart when the new stream file is empty", { timeout: 180_000 }, async (t) => {
    const prepared = await prepareUpgrade("empty-next");
    const dir = prepared.dir;
    const nextPath = join(dir, "checkpoints-next.jsonl");
    writeFileSync(nextPath, "", "utf8");
    appendFileSync(
      join(dir, "witness-status.jsonl"),
      `${JSON.stringify({ atMs: 2, result: "anchored", service: "anchor.example", checkpointHash: NEW_HASH, receipt: "unchecked" })}\n`,
    );
    try {
      const watched = await untilWroteOrRefused(t, dir, nextPath, "prior-checkpoint");
      if (!watched) return;
      assert.equal(linesOf(nextPath).length, 0, watched.err);
      assert.ok(hasDetail(dir, "prior-checkpoint"), JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });

  it("a legacy anchor does not block the first checkpoint of the new stream", { timeout: 180_000 }, async (t) => {
    const prepared = await prepareUpgrade("legacy-anchor");
    const dir = prepared.dir;
    const nextPath = join(dir, "checkpoints-next.jsonl");
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${anchorRow(prepared.legacyHash)}\n`, "utf8");
    appendFileSync(
      join(dir, "witness-status.jsonl"),
      `${JSON.stringify({ atMs: 2, result: "anchored", service: "anchor.example", checkpointHash: prepared.legacyHash, receipt: "unchecked" })}\n`,
    );
    try {
      const watched = await untilWroteOrRefused(t, dir, nextPath, "prior-checkpoint");
      if (!watched) return;
      const rows = rowsOf<SignedCheckpoint>(nextPath);
      assert.equal(rows.length >= 1, true, JSON.stringify(statusRows(dir)));
      assert.equal(rows[0]?.claims.epoch, 0);
      assert.equal(hasDetail(dir, "prior-checkpoint"), false, JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });

  it("a read error of the new stream is a named refusal", { timeout: 180_000 }, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-restart-read-"));
    writeWitnessKeys(dir);
    oneDecision(dir, "read-error-decision");
    mkdirSync(join(dir, "checkpoints-next.jsonl"));
    const checkpointPath = join(dir, "checkpoints.jsonl");
    try {
      const watched = await untilWroteOrRefused(t, dir, checkpointPath, READ_ERROR);
      if (!watched) return;
      assert.equal(existsSync(checkpointPath), false, watched.err);
      assert.ok(hasDetail(dir, READ_ERROR), JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });

  it("an anchor line that does not parse is a named refusal", { timeout: 180_000 }, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-restart-anchor-"));
    writeWitnessKeys(dir);
    oneDecision(dir, "anchor-parse-decision");
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), "not-json\n", "utf8");
    const checkpointPath = join(dir, "checkpoints.jsonl");
    try {
      const watched = await untilWroteOrRefused(t, dir, checkpointPath, ANCHOR_PARSE);
      if (!watched) return;
      assert.equal(existsSync(checkpointPath), false, watched.err);
      assert.ok(hasDetail(dir, ANCHOR_PARSE), JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });
});
