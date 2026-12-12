/**
 * An anchor is exempt only inside the signed legacy prefix, and a row past
 * that prefix is a named refusal. A status file that cannot be read, or that
 * holds a line that is not a status row, is a named refusal, and a status
 * row always starts on a line of its own.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import fsModule from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { describe, it, mock } from "node:test";
import { fileURLToPath } from "node:url";

import { checkpointHash, signCheckpoint, type SignedCheckpoint } from "@cedulon/checkpoint";
import { signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";

import { anchorEntryHash } from "../packages/proxy/src/anchors.ts";
import { signCheckpointTransition, type CheckpointTransitionClaims } from "../packages/proxy/src/checkpoint-transition.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { FileLedger } from "../packages/proxy/src/ledger.ts";
import { runDoctor } from "../packages/body/src/doctor.ts";
import { statusRowTextForTest } from "../packages/body/src/witness.ts";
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

const STATUS_UNREADABLE = "status file could not be read";
const STATUS_MALFORMED = "status line 1 is not JSON";
const PAST_TRANSITION = "checkpoint file has 1 row(s) past the signed transition";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function linesOf(path: string): string[] {
  if (!existsSync(path)) return [];
  try {
    return readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
  } catch {
    return [];
  }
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

function fixturePin(dir: string): { checkpointPublicKeyPem: string; publicKeyPem: string } {
  return {
    checkpointPublicKeyPem: readFileSync(join(dir, "keys", "witness.public.pem"), "utf8"),
    publicKeyPem: readFileSync(join(dir, "record.public.pem"), "utf8"),
  };
}

function copyFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-cp-status-fix-"));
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

function statusText(dir: string): string {
  const path = join(dir, "witness-status.jsonl");
  if (!existsSync(path)) return "";
  try {
    return readFileSync(path, "utf8");
  } catch {
    return "";
  }
}

function statusRows(dir: string): { result?: string; reason?: string; detail?: string }[] {
  const rows: { result?: string; reason?: string; detail?: string }[] = [];
  for (const line of statusText(dir).split("\n")) {
    if (line === "") continue;
    try {
      rows.push(JSON.parse(line) as { result?: string; reason?: string; detail?: string });
    } catch {
      // The malformed line under test is not a status row.
    }
  }
  return rows;
}

function hasDetail(dir: string, detail: string): boolean {
  return statusRows(dir).some((row) => row.reason === "checkpoint-unreadable" && row.detail === detail);
}

/** The head lines choose which hash is current. The restart below has none of them. */
function dropHeadLines(dir: string): void {
  const path = join(dir, "witness-status.jsonl");
  const kept = linesOf(path).filter((line) => {
    const row = JSON.parse(line) as { result?: string };
    return row.result !== "checkpoint" && row.result !== "checkpoint-transition";
  });
  writeFileSync(path, kept.length === 0 ? "" : `${kept.join("\n")}\n`, "utf8");
}

/**
 * Signed prefix is the fixture's two lines. One more checkpoint row is appended
 * after that count, so its hash is past `legacyCount`.
 */
async function preparePastPrefix(
  ref: string,
  withLater = true,
): Promise<{ dir: string; laterHash: string; prefixHash: string }> {
  const dir = copyFixture();
  try {
    const keys = fixtureKeys(dir);
    const legacy = rowsOf<SignedCheckpoint>(join(dir, "checkpoints.jsonl"));
    const last = legacy[legacy.length - 1]!;
    const legacyEnd = last.claims.endMs as number;
    const prefixHash = checkpointHash(last);
    writeTransition(
      dir,
      {
        v: 1,
        kind: "checkpoint-transition",
        legacyCheckpointHash: prefixHash,
        legacyDecisionHash: typeof last.claims.chainHeadHash === "string" ? last.claims.chainHeadHash : null,
        legacyEndMs: legacyEnd,
        legacyCount: legacy.length,
      },
      keys,
    );
    const later: SignedCheckpoint = {
      ...last,
      coseHex: last.coseHex.slice(0, -1) + (last.coseHex.endsWith("0") ? "1" : "0"),
    };
    const laterHash = checkpointHash(later);
    assert.notEqual(laterHash, prefixHash);
    if (withLater) {
      appendFileSync(join(dir, "checkpoints.jsonl"), `${JSON.stringify(later)}\n`);
      assert.equal(linesOf(join(dir, "checkpoints.jsonl")).length, legacy.length + 1);
    }
    dropHeadLines(dir);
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
    return { dir, laterHash, prefixHash };
  } catch (err) {
    cleanup(dir);
    throw err;
  }
}

/**
 * Start the witness and wait until it has either written `file` or named
 * `detail` in the status file or on stderr. Returns false when the process
 * is the elevated refusal.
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
      await waitFor(
        () => linesOf(file).length >= 1 || hasDetail(dir, detail) || err.includes(detail),
        child,
        45_000,
      );
    } catch (error) {
      if (child.exitCode !== null && refusedAsElevated(child.exitCode, err)) return null;
      throw error;
    }
    return { err };
  } finally {
    await stopChild(child);
  }
}

describe("witness status file and rows past the transition", { concurrency: 1 }, () => {
  it("a row past the signed prefix refuses a restart by name when the new stream is missing", { timeout: 180_000 }, async (t) => {
    const prepared = await preparePastPrefix("past-missing");
    const dir = prepared.dir;
    const nextPath = join(dir, "checkpoints-next.jsonl");
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${anchorRow(prepared.laterHash)}\n`, "utf8");
    try {
      const watched = await untilWroteOrRefused(t, dir, nextPath, PAST_TRANSITION);
      if (!watched) return;
      assert.equal(existsSync(nextPath), false, watched.err);
      assert.ok(hasDetail(dir, PAST_TRANSITION), JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });

  it("a row past the signed prefix refuses a restart by name when the new stream is empty", { timeout: 180_000 }, async (t) => {
    const prepared = await preparePastPrefix("past-empty");
    const dir = prepared.dir;
    const nextPath = join(dir, "checkpoints-next.jsonl");
    writeFileSync(nextPath, "", "utf8");
    appendFileSync(
      join(dir, "witness-status.jsonl"),
      `${JSON.stringify({ atMs: 2, result: "anchored", service: "anchor.example", checkpointHash: prepared.laterHash, receipt: "unchecked" })}\n`,
    );
    try {
      const watched = await untilWroteOrRefused(t, dir, nextPath, PAST_TRANSITION);
      if (!watched) return;
      assert.equal(linesOf(nextPath).length, 0, watched.err);
      assert.ok(hasDetail(dir, PAST_TRANSITION), JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });

  it("an anchor past the signed prefix refuses a restart when no row is past it", { timeout: 180_000 }, async (t) => {
    const prepared = await preparePastPrefix("past-anchor-only", false);
    const dir = prepared.dir;
    const nextPath = join(dir, "checkpoints-next.jsonl");
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${anchorRow(prepared.laterHash)}\n`, "utf8");
    try {
      const watched = await untilWroteOrRefused(t, dir, nextPath, "prior-checkpoint");
      if (!watched) return;
      assert.equal(existsSync(nextPath), false, watched.err);
      assert.ok(hasDetail(dir, "prior-checkpoint"), JSON.stringify(statusRows(dir)));
    } finally {
      cleanup(dir);
    }
  });

  it("an anchor of the signed prefix still allows the first new checkpoint", { timeout: 180_000 }, async (t) => {
    const prepared = await preparePastPrefix("prefix-anchor", false);
    const dir = prepared.dir;
    const nextPath = join(dir, "checkpoints-next.jsonl");
    writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${anchorRow(prepared.prefixHash)}\n`, "utf8");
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

  it("an unreadable status file is a named refusal and does not start a chain", { timeout: 180_000 }, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-status-status-"));
    writeWitnessKeys(dir);
    oneDecision(dir, "status-unreadable");
    mkdirSync(join(dir, "witness-status.jsonl"));
    const checkpointPath = join(dir, "checkpoints.jsonl");
    try {
      const watched = await untilWroteOrRefused(t, dir, checkpointPath, STATUS_UNREADABLE);
      if (!watched) return;
      assert.equal(existsSync(checkpointPath), false, watched.err);
      assert.match(watched.err, /checkpoint-unreadable:status file could not be read/);
    } finally {
      cleanup(dir);
    }
  });

  it("a malformed status file is a named refusal and does not start a chain", { timeout: 180_000 }, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-status-malformed-"));
    writeWitnessKeys(dir);
    oneDecision(dir, "status-malformed");
    writeFileSync(join(dir, "witness-status.jsonl"), "not-json\n", "utf8");
    const checkpointPath = join(dir, "checkpoints.jsonl");
    try {
      const watched = await untilWroteOrRefused(t, dir, checkpointPath, STATUS_MALFORMED);
      if (!watched) return;
      assert.equal(existsSync(checkpointPath), false, watched.err);
      assert.ok(hasDetail(dir, STATUS_MALFORMED), statusText(dir));
    } finally {
      cleanup(dir);
    }
  });

  it("a valid row continued in place after the transition is refused by name, and the ledger still verifies", { timeout: 240_000 }, async (t) => {
    const dir = copyFixture();
    const legacyPath = join(dir, "checkpoints.jsonl");
    const nextPath = join(dir, "checkpoints-next.jsonl");
    const recordKeys = {
      privateKeyPem: readFileSync(recordPrivate, "utf8"),
      publicKeyPem: readFileSync(join(dir, "record.public.pem"), "utf8"),
    };
    try {
      const ledger = new FileLedger(dir);
      try {
        await appendDeny(dir, ledger, "after-legacy", Date.now() - 30_000, recordKeys);
      } finally {
        ledger.close();
      }
      // The upgraded witness signs the transition and the first row of the new stream.
      const first = await untilWroteOrRefused(t, dir, nextPath, "no refusal is expected here");
      if (!first) return;
      const made = linesOf(nextPath);
      assert.equal(made.length, 1, statusText(dir));
      // A downgrade continues the old file in place: the same window, chained to
      // the old head and signed with the same witness key, after the signed
      // prefix, and no new stream or status line for it.
      const legacy = rowsOf<SignedCheckpoint>(legacyPath);
      const madeRow = JSON.parse(made[0]!) as SignedCheckpoint;
      const continued = signCheckpoint(
        { ...madeRow.claims, prevCheckpointHash: checkpointHash(legacy[legacy.length - 1]!) },
        fixtureKeys(dir).privateKeyPem,
        fixtureKeys(dir).publicKeyPem,
      );
      appendFileSync(legacyPath, `${JSON.stringify(continued)}\n`);
      rmSync(nextPath);
      dropHeadLines(dir);
      const before = await verifyLedger(dir, fixturePin(dir));
      assert.equal(before.ok, true, JSON.stringify(before.problems));
      const watched = await untilWroteOrRefused(t, dir, nextPath, PAST_TRANSITION);
      if (!watched) return;
      assert.equal(existsSync(nextPath), false, watched.err);
      assert.ok(hasDetail(dir, PAST_TRANSITION), JSON.stringify(statusRows(dir)));
      const after = await verifyLedger(dir, fixturePin(dir));
      assert.equal(after.ok, true, JSON.stringify(after.problems));
    } finally {
      cleanup(dir);
    }
  });

  it("a complete status row that lost its newline is not joined to the next row", { timeout: 240_000 }, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-status-lf-"));
    writeWitnessKeys(dir);
    const checkpointPath = join(dir, "checkpoints.jsonl");
    const statusPath = join(dir, "witness-status.jsonl");
    try {
      const ledger = new FileLedger(dir);
      try {
        await appendDeny(dir, ledger, "lf-1", Date.now() - 60_000, RECORD);
      } finally {
        ledger.close();
      }
      const first = await untilWroteOrRefused(t, dir, checkpointPath, "no refusal is expected here");
      if (!first) return;
      const text = readFileSync(statusPath, "utf8");
      assert.equal(text.endsWith("\n"), true);
      writeFileSync(statusPath, text.slice(0, -1), "utf8");
      const second = new FileLedger(dir);
      try {
        await appendDeny(dir, second, "lf-2", Date.now() - 500, RECORD);
      } finally {
        second.close();
      }
      await sleep(3_000);
      if (skipIfElevated(t)) return;
      // Wait for the status row of the second checkpoint, not only its line in the file.
      const headRecorded = (): boolean => {
        const rows = rowsOf<SignedCheckpoint>(checkpointPath);
        if (rows.length < 2) return false;
        const hash = checkpointHash(rows[1]!);
        return statusRows(dir).some(
          (row) => (row as { result?: string; checkpointHash?: string }).result === "checkpoint" &&
            (row as { checkpointHash?: string }).checkpointHash === hash,
        );
      };
      const child = spawnWitness(dir);
      try {
        await waitFor(headRecorded, child, 45_000);
      } finally {
        await stopChild(child);
      }
      const rows = rowsOf<SignedCheckpoint>(checkpointPath);
      assert.equal(rows[1]?.claims.epoch, 1);
      for (const line of readFileSync(statusPath, "utf8").split("\n")) {
        if (line === "") continue;
        const parsed = JSON.parse(line) as unknown;
        assert.equal(typeof parsed === "object" && parsed !== null && !Array.isArray(parsed), true, line);
      }
      assert.equal(
        runDoctor({ VERAX_STATE_DIR: dir }, []).find((check) => check.id === "witness-checkpoint"),
        undefined,
      );
      // A restart reads the same head: no refusal, no new checkpoint.
      const refusalsBefore = statusRows(dir).filter((row) => row.result === "checkpoint-refused").length;
      const again = spawnWitness(dir);
      let err = "";
      again.stderr?.on("data", (buf: Buffer) => {
        err += String(buf);
      });
      try {
        await waitFor(() => err.includes("witness-pid:"), again, 45_000);
      } finally {
        await stopChild(again);
      }
      assert.equal(statusRows(dir).filter((row) => row.result === "checkpoint-refused").length, refusalsBefore, statusText(dir));
      assert.equal(linesOf(checkpointPath).length, 2);
    } finally {
      cleanup(dir);
    }
  });
});

describe("a status row starts on a line of its own", () => {
  it("adds a newline when the last byte is not one, or cannot be read", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-status-row-"));
    const path = join(dir, "witness-status.jsonl");
    const row = { b: 2 };
    try {
      assert.equal(statusRowTextForTest(dir, row), '{"b":2}\n', "no file");
      writeFileSync(path, "", "utf8");
      assert.equal(statusRowTextForTest(dir, row), '{"b":2}\n', "empty file");
      writeFileSync(path, '{"a":1}\n', "utf8");
      assert.equal(statusRowTextForTest(dir, row), '{"b":2}\n', "ends with a newline");
      writeFileSync(path, '{"a":1}', "utf8");
      assert.equal(statusRowTextForTest(dir, row), '\n{"b":2}\n', "cut short");
      writeFileSync(path, '{"a":1}\n', "utf8");
      for (const name of ["readSync", "fstatSync"] as const) {
        const failing = mock.method(fsModule, name, () => {
          throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
        });
        syncBuiltinESMExports();
        try {
          assert.equal(statusRowTextForTest(dir, row), '\n{"b":2}\n', `${name} failed`);
        } finally {
          failing.mock.restore();
          syncBuiltinESMExports();
        }
      }
      assert.equal(statusRowTextForTest(dir, row), '{"b":2}\n', "restored");
    } finally {
      cleanup(dir);
    }
  });
});

describe("doctor names a stopped checkpoint", () => {
  function doctorRow(dir: string): { level: string; detail: string } | undefined {
    return runDoctor({ VERAX_STATE_DIR: dir }, []).find((check) => check.id === "witness-checkpoint");
  }

  function withStatus(text: string | null, body: (dir: string) => void): void {
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-status-doctor-"));
    try {
      if (text === null) mkdirSync(join(dir, "witness-status.jsonl"));
      else writeFileSync(join(dir, "witness-status.jsonl"), text, "utf8");
      body(dir);
    } finally {
      cleanup(dir);
    }
  }

  it("names a status line that is not a status row", () => {
    const signed = JSON.stringify({ atMs: 1, result: "checkpoint", checkpointHash: "a".repeat(64) });
    withStatus(`${signed}\n{"atMs":2,"res\n`, (dir) => {
      const row = doctorRow(dir);
      assert.equal(row?.level, "fail");
      assert.match(row?.detail ?? "", /line 2 is not a status row/);
    });
    withStatus("[1]\n", (dir) => assert.match(doctorRow(dir)?.detail ?? "", /line 1 is not a status row/));
  });

  it("names a status file that cannot be read", () => {
    withStatus(null, (dir) => assert.match(doctorRow(dir)?.detail ?? "", /cannot be read/));
  });

  it("names the last refusal and says nothing once a checkpoint follows it", () => {
    const refused = JSON.stringify({
      atMs: 1,
      result: "checkpoint-refused",
      reason: "checkpoint-unreadable",
      detail: "prior-checkpoint",
    });
    const signed = JSON.stringify({ atMs: 2, result: "checkpoint", checkpointHash: "b".repeat(64) });
    const anchored = JSON.stringify({ atMs: 3, result: "anchored", checkpointHash: "b".repeat(64) });
    withStatus(`${signed}\n${refused}\n${anchored}\n`, (dir) => {
      const row = doctorRow(dir);
      assert.equal(row?.level, "fail");
      assert.equal(row?.detail, "the witness refused its last checkpoint: prior-checkpoint");
    });
    withStatus(`${refused}\n${signed}\n`, (dir) => assert.equal(doctorRow(dir), undefined));
    withStatus("", (dir) => assert.equal(doctorRow(dir), undefined));
  });

  it("does not print a refusal detail that carries terminal control text", () => {
    const refused = JSON.stringify({
      atMs: 1,
      result: "checkpoint-refused",
      reason: "checkpoint-unreadable",
      detail: "\u001b]0;owned\u0007",
    });
    withStatus(`${refused}\n`, (dir) => {
      const detail = doctorRow(dir)?.detail ?? "";
      assert.equal(detail, "the witness refused its last checkpoint: reason not printable");
      assert.equal(detail.includes("\u001b"), false);
    });
  });
});
