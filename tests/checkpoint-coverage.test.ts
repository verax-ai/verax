import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { audit, DECISION_PROFILE } from "@cedulon/audit";
import { checkpointHash, type SignedCheckpoint } from "@cedulon/checkpoint";
import type { SignedDecisionRecord } from "@cedulon/core";
import { FileLedger, listPieceFiles, verifyLedger } from "@verax-ai/proxy";

import { createBodyServices } from "../packages/body/src/wiring.ts";
import { readWitnessListen, requestWitnessCheckpoint, type CheckpointWindow } from "../packages/body/src/witness.ts";
import { loadCheckpoints } from "../packages/proxy/src/checkpoints.ts";
import { refusedAsElevated, skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");
const GRACE_MS = 2_000;

function testKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** A decision is inside a window only once its timestamp is older than the grace. */
async function waitPastGrace(timestampMs: number): Promise<void> {
  const delay = timestampMs + GRACE_MS + 250 - Date.now();
  if (delay > 0) await sleep(delay);
}

async function waitFile(path: string, child?: { exitCode: number | null }, ms = 30_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (existsSync(path)) return;
    if (child && child.exitCode !== null) throw new Error(`witness-exited:${child.exitCode}`);
    await sleep(50);
  }
  throw new Error(`listen-timeout:${path}`);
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

function decision(ref: string, timestampMs: number, prev: string | null): SignedDecisionRecord {
  return {
    claims: {
      decider: "verax-proxy",
      subject: "memory.get",
      requestHash: "11".repeat(32),
      policyHash: "22".repeat(32),
      inputsHash: "33".repeat(32),
      decision: "allow",
      reasonCode: "allow",
      ref,
      effectHash: "44".repeat(32),
      effectClass: "memory.get",
      timestampMs,
      nonce: ref,
      prevRecordHash: prev,
    },
    publicKeyPem: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n",
    encoding: "cose",
    coseHex: randomBytes(32).toString("hex"),
  };
}

function checkpointRows(dir: string): SignedCheckpoint[] {
  const path = join(dir, "checkpoints.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as SignedCheckpoint);
}

function covers(cp: SignedCheckpoint, timestampMs: number): boolean {
  return timestampMs >= cp.claims.startMs && timestampMs < cp.claims.endMs;
}

/**
 * The body gives a checkpoint request 800 ms. Two fsyncs queued behind a
 * busy disk can outlast that, and the body then reports failure while the
 * witness is still writing the one row. This waits long enough to see that row.
 */
async function postCheckpoint(dir: string, window: CheckpointWindow): Promise<SignedCheckpoint | null> {
  const listen = readWitnessListen(dir);
  if (!listen) return null;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 20_000);
  try {
    const res = await fetch(`http://127.0.0.1:${listen.port}/checkpoint`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: listen.token, ...window }),
      signal: ac.signal,
    });
    if (!res.ok) return null;
    const body = (await res.json()) as SignedCheckpoint;
    if (typeof body.coseHex !== "string" || !body.claims) return null;
    return body;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function withWitness(
  t: { skip: (message?: string) => void },
  prefix: string,
  env: Record<string, string>,
  fn: (dir: string) => Promise<void>,
): Promise<void> {
  if (skipIfElevated(t)) return;
  const dir = mkdtempSync(join(tmpdir(), prefix));
  const child = spawnWitness(dir, env);
  let stderr = "";
  child.stderr?.on("data", (buf: Buffer) => {
    stderr += String(buf);
  });
  try {
    try {
      await waitFile(join(dir, "witness.listen.json"), child);
    } catch (err) {
      if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
      throw err;
    }
    await fn(dir);
  } finally {
    await stopChild(child);
  }
}

describe("checkpoint coverage", () => {
  it("a low-volume body gets a checkpoint without a piece close", { timeout: 60_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-low-"));
    const body = testKeys();
    const stamp = Date.now();
    const nonces = ["low-1", "low-2", "low-3"];
    let nonceAt = 0;
    const services = createBodyServices({
      stateDir: dir,
      policyFile,
      recordSigner: body,
      effectSigner: body,
      now: () => stamp,
      nonce: () => {
        const next = nonces[nonceAt];
        if (next === undefined) throw new Error("nonce-exhausted");
        nonceAt += 1;
        return next;
      },
    });
    try {
      for (let i = 0; i < 3; i += 1) {
        const allowed = await services.proxy.call(
          {
            name: "memory.put",
            arguments: {
              id: `note-${i}`,
              body: { t: i },
              source: { uri: "file://t", retrievedAtMs: stamp },
              validUntilMs: stamp + 60_000,
            },
          },
          { brain: "brain-1", scopes: new Set(["verax:memory"]) },
        );
        assert.equal(allowed.isError, false, `decision ${i}`);
      }
      const written = await services.ledger.decisions();
      assert.equal(written.length, 3);
      services.ledger.close();

      const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: "1000" });
      let stderr = "";
      child.stderr?.on("data", (buf: Buffer) => {
        stderr += String(buf);
      });
      try {
        try {
          await waitFile(join(dir, "witness.listen.json"), child);
        } catch (err) {
          if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
          throw err;
        }
        const deadline = Date.now() + 15_000;
        let rows = checkpointRows(dir);
        while (Date.now() < deadline && !rows.some((cp) => written.every((d) => covers(cp, d.claims.timestampMs)))) {
          await sleep(100);
          rows = checkpointRows(dir);
        }
        const covering = rows.find((cp) => written.every((d) => covers(cp, d.claims.timestampMs)));
        assert.ok(covering, `no checkpoint covered 3 decisions; rows=${rows.length}`);
        assert.equal(covering.claims.receiptCount, 3);
        const verified = await verifyLedger(dir);
        assert.doesNotMatch(verified.tail.line, /no checkpoint/);
        assert.equal(verified.tail.line, "tail: 0 record(s) after the newest checkpoint are not covered");
      } finally {
        await stopChild(child);
      }
    } finally {
      // close() is idempotent only while the lock is held; a second close throws.
      try {
        services.ledger.close();
      } catch {
        // already closed before the witness started
      }
    }
  });

  it("epochs count up and the second checkpoint chains to the first", { timeout: 60_000 }, async (t) => {
    await withWitness(t, "verax-cp-epoch-", { VERAX_CHECKPOINT_INTERVAL_MS: "60000" }, async (dir) => {
      const ledger = new FileLedger(dir);
      try {
        const ts0 = Date.now() - 30_000;
        await ledger.appendDecisionChained((prev) => decision("e0", ts0, prev));
        const first = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: ts0 + 1 });
        assert.ok(first, "first checkpoint");
        const ts1 = Date.now();
        await ledger.appendDecisionChained((prev) => decision("e1", ts1, prev));
        await waitPastGrace(ts1);
        const second = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: Date.now() });
        assert.ok(second, "second checkpoint");
        assert.equal(first.claims.epoch, 0);
        assert.equal(second.claims.epoch, 1);
        assert.equal(first.claims.prevCheckpointHash, null);
        assert.equal(second.claims.prevCheckpointHash, checkpointHash(first));
      } finally {
        ledger.close();
      }
    });
  });

  it("windows tile time: no decision is in two checkpoints, and each one up to the last end is in one", { timeout: 90_000 }, async (t) => {
    await withWitness(t, "verax-cp-tile-", { VERAX_CHECKPOINT_INTERVAL_MS: "60000" }, async (dir) => {
      const ledger = new FileLedger(dir);
      try {
        const stamps: number[] = [];
        const signed: SignedCheckpoint[] = [];
        const firstStamp = Date.now() - 30_000;
        stamps.push(firstStamp);
        await ledger.appendDecisionChained((prev) => decision("t0", firstStamp, prev));
        const first = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: firstStamp + 1 });
        assert.ok(first);
        signed.push(first);
        for (let i = 1; i < 3; i += 1) {
          const ts = Date.now();
          stamps.push(ts);
          await ledger.appendDecisionChained((prev) => decision(`t${i}`, ts, prev));
          await waitPastGrace(ts);
          // startMs is deliberately not the previous end. The witness must ignore it.
          const next = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: Date.now() });
          assert.ok(next, `checkpoint ${i}`);
          signed.push(next);
        }
        assert.equal(checkpointRows(dir).length, 3);
        assert.equal(signed[1]!.claims.startMs, signed[0]!.claims.endMs);
        assert.equal(signed[2]!.claims.startMs, signed[1]!.claims.endMs);
        const lastEnd = signed[2]!.claims.endMs;
        for (let i = 0; i < stamps.length; i += 1) {
          const ts = stamps[i]!;
          assert.ok(ts < lastEnd, `decision ${i} is past the last end`);
          const hits = signed.filter((cp) => covers(cp, ts));
          assert.equal(hits.length, 1, `decision ${i} is in ${hits.length} windows`);
        }
      } finally {
        ledger.close();
      }
    });
  });

  it("a witness that was down for a piece close catches up when it starts", { timeout: 60_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-catch-"));
    const ts = Date.now() - 30_000;
    let asked = false;
    const ledger = new FileLedger(dir, {
      pieceMaxRows: 1,
      onPieceClose: async (window) => {
        asked = true;
        const signed = await requestWitnessCheckpoint(dir, {
          startMs: window.startMs,
          endMs: window.endMs,
        });
        assert.equal(signed, null);
      },
    });
    try {
      await ledger.appendDecisionChained((prev) => decision("closed-piece", ts, prev));
      assert.equal(asked, true);
    } finally {
      ledger.close();
    }
    assert.equal(existsSync(join(dir, "checkpoints.jsonl")), false);
    const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: "60000" });
    let stderr = "";
    child.stderr?.on("data", (buf: Buffer) => {
      stderr += String(buf);
    });
    try {
      try {
        await waitFile(join(dir, "witness.listen.json"), child);
      } catch (err) {
        if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
        throw err;
      }
      const rows = checkpointRows(dir);
      assert.equal(rows.length, 1, "catch-up did not write a checkpoint before the interval");
      assert.equal(rows[0]!.claims.epoch, 0);
      assert.ok(covers(rows[0]!, ts));
      assert.equal(rows[0]!.claims.receiptCount, 1);
    } finally {
      await stopChild(child);
    }
  });

  it("two checkpoint requests that end at the same time write one row", { timeout: 60_000 }, async (t) => {
    await withWitness(t, "verax-cp-idem-", { VERAX_CHECKPOINT_INTERVAL_MS: "60000" }, async (dir) => {
      const ledger = new FileLedger(dir);
      try {
        const ts = Date.now() - 30_000;
        await ledger.appendDecisionChained((prev) => decision("once", ts, prev));
        const endMs = ts + 1;
        const [a, b] = await Promise.all([
          postCheckpoint(dir, { epoch: 0, startMs: 0, endMs }),
          postCheckpoint(dir, { epoch: 7, startMs: 0, endMs }),
        ]);
        assert.ok(a, "first request");
        assert.ok(b, "second request");
        assert.equal(checkpointHash(a), checkpointHash(b));
        assert.equal(checkpointRows(dir).length, 1);
      } finally {
        ledger.close();
      }
    });
  });

  it("a torn decision line is left out and picked up once the line is complete", { timeout: 60_000 }, async (t) => {
    await withWitness(t, "verax-cp-torn-", { VERAX_CHECKPOINT_INTERVAL_MS: "60000" }, async (dir) => {
      const ledger = new FileLedger(dir);
      try {
        const ts0 = Date.now() - 30_000;
        await ledger.appendDecisionChained((prev) => decision("whole", ts0, prev));
        const first = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: ts0 + 1 });
        assert.ok(first);
        const ts1 = Date.now();
        await ledger.appendDecisionChained((prev) => decision("torn", ts1, prev));
        const piece = listPieceFiles(dir).find((row) => row.closed === false);
        assert.ok(piece);
        const original = readFileSync(piece.decisions, "utf8");
        assert.ok(original.endsWith("\n"));
        const torn = original.slice(0, -12);
        assert.equal(torn.endsWith("\n"), false);
        writeFileSync(piece.decisions, torn);
        const during = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: Date.now() });
        assert.ok(during, "a torn line failed the checkpoint");
        assert.equal(checkpointRows(dir).length, 1);
        assert.equal(during.claims.receiptCount, 1);
        assert.equal(covers(during, ts1), false);
        writeFileSync(piece.decisions, original);
        await waitPastGrace(ts1);
        const after = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: Date.now() });
        assert.ok(after, "checkpoint after the line was completed");
        const rows = checkpointRows(dir);
        const hits = rows.filter((cp) => covers(cp, ts1));
        assert.equal(hits.length, 1);
        assert.equal(hits[0]!.claims.receiptCount, 1);
        const again = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: after.claims.endMs });
        assert.ok(again);
        assert.equal(checkpointRows(dir).length, rows.length);
        assert.equal(checkpointRows(dir).filter((cp) => covers(cp, ts1)).length, 1);
      } finally {
        ledger.close();
      }
    });
  });

  for (const bad of ["abc", "10"]) {
    it(`VERAX_CHECKPOINT_INTERVAL_MS=${bad} refuses to start`, { timeout: 40_000 }, async (t) => {
      if (skipIfElevated(t)) return;
      const dir = mkdtempSync(join(tmpdir(), "verax-cp-interval-"));
      const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: bad });
      let stderr = "";
      child.stderr?.on("data", (buf: Buffer) => {
        stderr += String(buf);
      });
      const listen = join(dir, "witness.listen.json");
      // close, not exit: stderr is finished only once the pipe closes.
      const code = await new Promise<number | null>((resolve) => {
        const timer = setTimeout(() => resolve(null), 25_000);
        child.once("close", (c) => {
          clearTimeout(timer);
          resolve(c);
        });
      });
      try {
        if (code !== null && refusedAsElevated(code, stderr)) return;
        assert.match(stderr, /checkpoint-interval-invalid/);
        assert.equal(code, 64, stderr);
        assert.equal(existsSync(listen), false);
      } finally {
        await stopChild(child);
      }
    });
  }

  it("the Cedulon audit reports no equivocation for successive checkpoints", { timeout: 60_000 }, async (t) => {
    await withWitness(t, "verax-cp-audit-", { VERAX_CHECKPOINT_INTERVAL_MS: "60000" }, async (dir) => {
      const ledger = new FileLedger(dir);
      try {
        const ts0 = Date.now() - 30_000;
        await ledger.appendDecisionChained((prev) => decision("a0", ts0, prev));
        const first = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: ts0 + 1 });
        assert.ok(first);
        const ts1 = Date.now();
        await ledger.appendDecisionChained((prev) => decision("a1", ts1, prev));
        await waitPastGrace(ts1);
        const second = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1, endMs: Date.now() });
        assert.ok(second);
        const decisions = await ledger.decisions();
        const effects = await ledger.effects();
        const report = audit({
          receipts: decisions,
          checkpoints: loadCheckpoints(dir),
          settlements: effects.map((e) => e.row),
          profile: DECISION_PROFILE,
        });
        const equiv = [...report.findings, ...report.warnings].filter((f) => f.code === "equivocation");
        assert.deepEqual(
          equiv,
          [],
          equiv.map((f) => f.detail).join("; "),
        );
      } finally {
        ledger.close();
      }
    });
  });
});
