/**
 * Released v0.13.1 checkpoints are epoch 0 on every piece close. The fixture
 * `tests/fixtures/v0.13.1-two-checkpoints` was produced by that release's
 * body and witness. The verdict string below is what that build printed for
 * this directory.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { appendFileSync, cpSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
import { decisionRecordHash, signDecisionRecord } from "@cedulon/core";
import { anchorEntryHash, FileLedger, sha256Canonical } from "@verax-ai/proxy";

import { runReport } from "../packages/body/src/report-cli.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";
import { readWitnessListen } from "../packages/body/src/witness.ts";
import { firstStage } from "../test-vectors/tools/stages.ts";
import { runVectors, spawnVerify } from "../test-vectors/tools/run.ts";
import { refusedAsElevated, skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const fixture = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints");
const witnessPrivate = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints.witness.TEST-KEY-NOT-A-SECRET.pem");
const recordPrivate = join(root, "tests", "fixtures", "v0.13.1-two-checkpoints.record.TEST-KEY-NOT-A-SECRET.pem");

/** What `verax verify` of v0.13.1 printed for this fixture. */
const V0131_VERDICT = "VERIFIED (tail not covered: 1 record(s) after the newest checkpoint)";
const LEGACY_LINE = "legacy checkpoints: 2, checked with the v0.13 rules";

const RECORD = (() => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
})();

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function linesOf(path: string): string[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
}

function rowsOf<T>(path: string): T[] {
  return linesOf(path).map((line) => JSON.parse(line) as T);
}

function pinArgs(dir: string): string[] {
  return [
    dir,
    "--key",
    join(dir, "record.public.pem"),
    "--checkpoint-key",
    join(dir, "keys", "witness.public.pem"),
    "--witness-key",
    join(dir, "keys", "witness.public.pem"),
  ];
}

async function verifyText(dir: string): Promise<{ code: number; text: string }> {
  const out: string[] = [];
  const code = await runVerify(pinArgs(dir), (s) => out.push(s));
  return { code, text: out.join("\n") };
}

async function verifyJson(dir: string): Promise<{ code: number; body: Record<string, unknown> }> {
  const out: string[] = [];
  const code = await runVerify([...pinArgs(dir), "--json"], (s) => out.push(s));
  return { code, body: JSON.parse(out.join("\n")) as Record<string, unknown> };
}

function spawnWitness(dir: string, env: Record<string, string> = {}): ChildProcess {
  return spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", cli, "witness", dir], {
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

async function waitFor(check: () => boolean, child: ChildProcess | undefined, ms: number): Promise<void> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (check()) return;
    if (child && child.exitCode !== null) throw new Error(`witness-exited:${child.exitCode}`);
    await sleep(50);
  }
  throw new Error("wait-timeout");
}

function copyFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-cp-v0131-"));
  cpSync(fixture, dir, { recursive: true });
  mkdirSync(join(dir, "keys"), { recursive: true });
  cpSync(witnessPrivate, join(dir, "keys", "witness.private.pem"));
  return dir;
}

async function postCheckpoint(dir: string): Promise<void> {
  const listen = readWitnessListen(dir);
  if (!listen) throw new Error("no-listen");
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), 20_000);
  try {
    await fetch(`http://127.0.0.1:${listen.port}/checkpoint`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: listen.token, epoch: 0, startMs: 0, endMs: Date.now() }),
      signal: ac.signal,
    });
  } catch {
    // The row can land after the HTTP wait. Callers poll the file.
  } finally {
    clearTimeout(timer);
  }
}

async function appendFixtureDecision(dir: string, ref: string, timestampMs: number): Promise<void> {
  const ledger = new FileLedger(dir);
  try {
    const inputs = { principal: { brain: "brain-1", scopes: ["verax:read"] }, inputs: [], ref };
    appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref, inputs })}\n`);
    const recordPub = readFileSync(join(dir, "record.public.pem"), "utf8");
    const recordPriv = readFileSync(recordPrivate, "utf8");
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
        recordPriv,
        recordPub,
      ),
    );
  } finally {
    ledger.close();
  }
}

/**
 * Copy the fixture, start this tree's witness, and wait until it has signed
 * the transition and one checkpoint in the new stream.
 */
async function upgradedCopy(t: { skip: (message?: string) => void }): Promise<string | null> {
  if (skipIfElevated(t)) return null;
  const dir = copyFixture();
  const before = sha256File(join(dir, "checkpoints.jsonl"));
  const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: "120000" });
  let stderr = "";
  child.stderr?.on("data", (buf: Buffer) => {
    stderr += String(buf);
  });
  try {
    try {
      await waitFor(() => existsSync(join(dir, "witness.listen.json")), child, 20_000);
    } catch (err) {
      if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) {
        rmSync(dir, { recursive: true, force: true });
        return null;
      }
      throw err;
    }
    await waitFor(() => existsSync(join(dir, "checkpoint-transition.json")), child, 15_000);
    assert.equal(sha256File(join(dir, "checkpoints.jsonl")), before, "legacy checkpoint bytes changed");
    const stamp = Date.now() - 5_000;
    await appendFixtureDecision(dir, "after-upgrade", stamp);
    await postCheckpoint(dir);
    await waitFor(() => linesOf(join(dir, "checkpoints-next.jsonl")).length >= 1, child, 15_000);
    const next = rowsOf<SignedCheckpoint>(join(dir, "checkpoints-next.jsonl"));
    const legacy = rowsOf<SignedCheckpoint>(join(dir, "checkpoints.jsonl"));
    assert.equal(next[0]!.claims.epoch, 0);
    assert.equal(next[0]!.claims.startMs, legacy[legacy.length - 1]!.claims.endMs);
    assert.equal(next[0]!.claims.prevCheckpointHash, null);
    return dir;
  } catch (err) {
    await stopChild(child);
    rmSync(dir, { recursive: true, force: true });
    throw err;
  } finally {
    await stopChild(child);
  }
}

function witnessKeys(dir: string): { privateKeyPem: string; publicKeyPem: string } {
  return {
    privateKeyPem: readFileSync(join(dir, "keys", "witness.private.pem"), "utf8"),
    publicKeyPem: readFileSync(join(dir, "keys", "witness.public.pem"), "utf8"),
  };
}

function signEmpty(
  epoch: number,
  startMs: number,
  endMs: number,
  prev: string | null,
  keys: { privateKeyPem: string; publicKeyPem: string },
): SignedCheckpoint {
  return signCheckpoint(
    buildCheckpointClaims(epoch, [], startMs, endMs, prev, totalsFromDecisionRecords, decisionRecordHash),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function cleanup(dir: string | null): void {
  if (!dir) return;
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    // A temp directory the runner could not remove is not the assertion.
  }
}

describe("checkpoints written by v0.13.1", () => {
  it("a v0.13.1 directory gets that verifier's verdict and names the legacy part", async () => {
    const text = await verifyText(fixture);
    assert.equal(text.code, 0, text.text);
    assert.equal(text.text.trim().split("\n").at(-1), V0131_VERDICT);
    assert.match(text.text, new RegExp(LEGACY_LINE.replace(/[.]/g, "\\.")));
    assert.doesNotMatch(text.text, /epoch skips|windows gap/);

    const json = await verifyJson(fixture);
    assert.equal(json.code, 0, JSON.stringify(json.body.problems));
    assert.equal(json.body.ok, true);
    assert.equal(firstStage((json.body.problems as string[]) ?? []), null);
    const legacy = json.body.legacyCheckpoints as { count: number; line: string };
    assert.equal(legacy.count, 2);
    assert.equal(legacy.line, LEGACY_LINE);

    const report: string[] = [];
    const reportCode = await runReport(
      [fixture, "--from", "2023-11-01", "--to", "2023-11-30"],
      (s) => report.push(s),
    );
    assert.equal(reportCode, 0, report.join("\n"));
    assert.match(report.join("\n"), new RegExp(LEGACY_LINE.replace(/[.]/g, "\\.")));
    const reportJson: string[] = [];
    await runReport([fixture, "--from", "2023-11-01", "--to", "2023-11-30", "--json"], (s) => reportJson.push(s));
    const parsed = JSON.parse(reportJson.join("\n")) as { legacyCheckpoints?: string };
    assert.equal(parsed.legacyCheckpoints, LEGACY_LINE);
  });

  it("an upgraded witness starts a new stream, and a skipped epoch there still fails", { timeout: 60_000 }, async (t) => {
    const dir = await upgradedCopy(t);
    if (!dir) return;
    try {
      const text = await verifyText(dir);
      assert.equal(text.code, 0, text.text);
      assert.match(text.text, new RegExp(LEGACY_LINE.replace(/[.]/g, "\\.")));
      const json = await verifyJson(dir);
      assert.equal(json.code, 0, JSON.stringify(json.body.problems));
      const legacy = json.body.legacyCheckpoints as { count: number; line: string };
      assert.equal(legacy.count, 2);
      assert.equal(legacy.line, LEGACY_LINE);
      const report: string[] = [];
      const reportCode = await runReport(
        [dir, "--from", "2020-01-01", "--to", "2026-12-31"],
        (s) => report.push(s),
      );
      assert.equal(reportCode, 0, report.join("\n"));
      assert.match(report.join("\n"), new RegExp(LEGACY_LINE.replace(/[.]/g, "\\.")));

      const nextPath = join(dir, "checkpoints-next.jsonl");
      const first = rowsOf<SignedCheckpoint>(nextPath)[0]!;
      const bad = signEmpty(2, first.claims.endMs, first.claims.endMs + 1_000, checkpointHash(first), witnessKeys(dir));
      appendFileSync(nextPath, `${JSON.stringify(bad)}\n`);
      const broken = await verifyText(dir);
      assert.equal(broken.code, 1, broken.text);
      assert.match(broken.text, /checkpoint epoch skips at checkpoint 1: epoch 2, expected 1/);
    } finally {
      cleanup(dir);
    }
  });

  it("a legacy line edited or signed by another key is refused, naming that line", { timeout: 60_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    const edited = copyFixture();
    const resigned = copyFixture();
    const children: ChildProcess[] = [];
    try {
      const path = join(edited, "checkpoints.jsonl");
      const rows = rowsOf<SignedCheckpoint>(path);
      const hex = rows[1]!.coseHex;
      rows[1]!.coseHex = `${hex[0] === "a" ? "b" : "a"}${hex.slice(1)}`;
      writeFileSync(path, `${rows.map((row) => JSON.stringify(row)).join("\n")}\n`);

      const other = generateKeyPairSync("ed25519");
      const otherKeys = {
        privateKeyPem: other.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        publicKeyPem: other.publicKey.export({ type: "spki", format: "pem" }).toString(),
      };
      const original = rowsOf<SignedCheckpoint>(join(resigned, "checkpoints.jsonl"));
      original[1] = signCheckpoint(original[1]!.claims, otherKeys.privateKeyPem, otherKeys.publicKeyPem);
      writeFileSync(
        join(resigned, "checkpoints.jsonl"),
        `${original.map((row) => JSON.stringify(row)).join("\n")}\n`,
      );

      for (const dir of [edited, resigned]) {
        const text = await verifyText(dir);
        assert.equal(text.code, 1, text.text);
        assert.match(text.text, /checkpoint signature does not verify: checkpoint 1/);
        const child = spawnWitness(dir, { VERAX_CHECKPOINT_INTERVAL_MS: "120000" });
        children.push(child);
        let stderr = "";
        child.stderr?.on("data", (buf: Buffer) => {
          stderr += String(buf);
        });
        try {
          await waitFor(() => existsSync(join(dir, "witness.listen.json")), child, 20_000);
        } catch (err) {
          if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
          throw err;
        }
        await postCheckpoint(dir);
        await waitFor(() => {
          const status = linesOf(join(dir, "witness-status.jsonl")).join("\n");
          return status.includes("legacy-line 1");
        }, child, 10_000);
        assert.match(linesOf(join(dir, "witness-status.jsonl")).join("\n"), /legacy-line 1/);
        assert.equal(existsSync(join(dir, "checkpoint-transition.json")), false);
      }
    } finally {
      await Promise.all(children.map((child) => stopChild(child)));
      cleanup(edited);
      cleanup(resigned);
    }
  });

  it("a line after the transition is not read as legacy", { timeout: 90_000 }, async (t) => {
    const dir = await upgradedCopy(t);
    if (!dir) return;
    const gapCopy = mkdtempSync(join(tmpdir(), "verax-cp-v0131-gap-"));
    const fileCopy = mkdtempSync(join(tmpdir(), "verax-cp-v0131-file-"));
    try {
      cpSync(dir, gapCopy, { recursive: true });
      cpSync(dir, fileCopy, { recursive: true });
      const keys = witnessKeys(dir);

      const nextPath = join(gapCopy, "checkpoints-next.jsonl");
      const first = rowsOf<SignedCheckpoint>(nextPath)[0]!;
      const imitating = signEmpty(
        0,
        first.claims.endMs + 5_000,
        first.claims.endMs + 6_000,
        checkpointHash(first),
        keys,
      );
      appendFileSync(nextPath, `${JSON.stringify(imitating)}\n`);
      const gap = await verifyText(gapCopy);
      assert.equal(gap.code, 1, gap.text);
      assert.match(gap.text, /checkpoint epoch skips at checkpoint 1: epoch 0, expected 1/);
      assert.match(gap.text, /checkpoint windows gap at checkpoint 1/);

      const legacyPath = join(fileCopy, "checkpoints.jsonl");
      const legacy = rowsOf<SignedCheckpoint>(legacyPath);
      const last = legacy[legacy.length - 1]!;
      const extra = signEmpty(0, last.claims.endMs + 10_000, last.claims.endMs + 11_000, checkpointHash(last), keys);
      appendFileSync(legacyPath, `${JSON.stringify(extra)}\n`);
      const appended = await verifyText(fileCopy);
      assert.equal(appended.code, 1, appended.text);
      assert.match(appended.text, /checkpoint windows gap at checkpoint 2/);
      assert.doesNotMatch(appended.text, /checkpoint epoch skips at checkpoint 2/);
    } finally {
      cleanup(dir);
      cleanup(gapCopy);
      cleanup(fileCopy);
    }
  });

  it("an anchor retry of an older checkpoint does not stop the next checkpoint", { timeout: 60_000 }, async (t) => {
    if (skipIfElevated(t)) return;
    let first: string | null = null;
    let otherAccepted = false;
    const server: Server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        let id = "";
        try {
          id = (JSON.parse(body) as { capsule_id?: string }).capsule_id ?? "";
        } catch {
          res.writeHead(400).end();
          return;
        }
        if (first === null) first = id;
        if (id === first && !otherAccepted) {
          res.writeHead(500).end();
          return;
        }
        if (id !== first) otherAccepted = true;
        const entry = anchorEntryHash(id, "register");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ receipt_b64: "YQ==", entry_hash: entry, leaf_index: 0, tree_size: 1 }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("no-port");
    const dir = mkdtempSync(join(tmpdir(), "verax-cp-v0131-anchor-"));
    const child = spawnWitness(dir, {
      VERAX_ANCHOR_SERVICE: `http://127.0.0.1:${address.port}`,
      VERAX_CHECKPOINT_INTERVAL_MS: "1000",
    });
    let stderr = "";
    child.stderr?.on("data", (buf: Buffer) => {
      stderr += String(buf);
    });
    const statusPath = join(dir, "witness-status.jsonl");
    const checkpointPath = join(dir, "checkpoints.jsonl");
    let ledger: FileLedger | null = null;
    try {
      try {
        await waitFor(() => existsSync(join(dir, "witness.listen.json")), child, 20_000);
      } catch (err) {
        if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return;
        throw err;
      }
      ledger = new FileLedger(dir);
      try {
        const stamp = Date.now() - 8_000;
        const inputs = { principal: { brain: "brain-1", scopes: ["verax:read"] }, inputs: [], ref: "anchor-a" };
        appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref: "anchor-a", inputs })}\n`);
        await ledger.appendDecisionChained((prev) =>
          signDecisionRecord(
            {
              decider: "verax-proxy",
              subject: "memory.get",
              requestHash: sha256Canonical({ name: "memory.get", ref: "anchor-a" }),
              policyHash: sha256Canonical({ policy: 1 }),
              inputsHash: sha256Canonical(inputs),
              decision: "deny",
              reasonCode: "no-rule",
              ref: "anchor-a",
              effectHash: null,
              effectClass: "memory.get",
              timestampMs: stamp,
              nonce: "anchor-a",
              prevRecordHash: prev,
            },
            RECORD.privateKeyPem,
            RECORD.publicKeyPem,
          ),
        );
        await postCheckpoint(dir);
        await waitFor(() => linesOf(checkpointPath).length >= 1, child, 15_000);
        await waitFor(() => linesOf(statusPath).join("\n").includes("anchor-failed"), child, 15_000);

        const secondAt = Date.now();
        const inputsB = { principal: { brain: "brain-1", scopes: ["verax:read"] }, inputs: [], ref: "anchor-b" };
        appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref: "anchor-b", inputs: inputsB })}\n`);
        await ledger.appendDecisionChained((prev) =>
          signDecisionRecord(
            {
              decider: "verax-proxy",
              subject: "memory.get",
              requestHash: sha256Canonical({ name: "memory.get", ref: "anchor-b" }),
              policyHash: sha256Canonical({ policy: 1 }),
              inputsHash: sha256Canonical(inputsB),
              decision: "deny",
              reasonCode: "no-rule",
              ref: "anchor-b",
              effectHash: null,
              effectClass: "memory.get",
              timestampMs: secondAt,
              nonce: "anchor-b",
              prevRecordHash: prev,
            },
            RECORD.privateKeyPem,
            RECORD.publicKeyPem,
          ),
        );
        const readyAt = secondAt + 2_000 + 300;
        if (readyAt > Date.now()) await sleep(readyAt - Date.now());
        await postCheckpoint(dir);

        const olderAnchoredLast = (): boolean => {
          const cps = rowsOf<SignedCheckpoint>(checkpointPath);
          if (cps.length < 2) return false;
          const head = checkpointHash(cps[cps.length - 1]!);
          const status = rowsOf<{ result?: string; checkpointHash?: string }>(statusPath);
          const last = [...status].reverse().find((row) => typeof row.checkpointHash === "string" && row.checkpointHash !== "");
          return last?.result === "anchored" && last.checkpointHash !== head;
        };
        await waitFor(olderAnchoredLast, child, 20_000);
        const before = linesOf(checkpointPath).length;
        const thirdAt = Date.now();
        const inputsC = { principal: { brain: "brain-1", scopes: ["verax:read"] }, inputs: [], ref: "anchor-c" };
        appendFileSync(ledger.inputsPaths().active, `${JSON.stringify({ ref: "anchor-c", inputs: inputsC })}\n`);
        await ledger.appendDecisionChained((prev) =>
          signDecisionRecord(
            {
              decider: "verax-proxy",
              subject: "memory.get",
              requestHash: sha256Canonical({ name: "memory.get", ref: "anchor-c" }),
              policyHash: sha256Canonical({ policy: 1 }),
              inputsHash: sha256Canonical(inputsC),
              decision: "deny",
              reasonCode: "no-rule",
              ref: "anchor-c",
              effectHash: null,
              effectClass: "memory.get",
              timestampMs: thirdAt,
              nonce: "anchor-c",
              prevRecordHash: prev,
            },
            RECORD.privateKeyPem,
            RECORD.publicKeyPem,
          ),
        );
        const thirdReady = thirdAt + 2_000 + 300;
        if (thirdReady > Date.now()) await sleep(thirdReady - Date.now());
        await postCheckpoint(dir);
        await waitFor(() => linesOf(checkpointPath).length > before, child, 15_000);
        assert.ok(linesOf(checkpointPath).length > before, linesOf(statusPath).join("\n"));
      } finally {
        ledger?.close();
      }
    } finally {
      await stopChild(child);
      await new Promise<void>((resolve) => server.close(() => resolve()));
      cleanup(dir);
    }
  });

  it("a runner whose binary cannot start reports the spawn error", async () => {
    // A missing script still starts node. A path CreateProcess will not start
    // leaves spawnSync's error set and stdout/stderr empty, which is the case
    // that used to throw inside the runner.
    const missing = `C:\\${"no-such-verax-".repeat(4000)}`;
    let thrown: unknown = null;
    let outcomes: Awaited<ReturnType<typeof runVectors>> | null = null;
    try {
      outcomes = await runVectors(spawnVerify(missing));
    } catch (err) {
      thrown = err;
    }
    assert.equal(thrown, null, thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : String(thrown));
    assert.ok(outcomes && outcomes.length > 0);
    for (const outcome of outcomes!) {
      const text = outcome.problems.join("\n");
      assert.match(text, /ENAMETOOLONG/);
      assert.doesNotMatch(text, /TypeError/);
    }
  });
});
