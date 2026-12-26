import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  totalsFromDecisionRecords,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";
import { verifyLedger, type VerifyOptions, type VerifyResult } from "@verax-ai/proxy";
import { runVerify } from "../packages/body/src/verify-cli.ts";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { loadOrCreateWitnessKeys, readWitnessListen, requestWitnessCheckpoint } from "../packages/body/src/witness.ts";
import { stagesOf } from "../test-vectors/tools/stages.ts";
import { refusedAsElevated, skipIfElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");
const policyFile = join(root, "packages", "proxy", "policy", "default.json");

type Keys = { privateKeyPem: string; publicKeyPem: string };

function testKeys(): Keys {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

/**
 * A process start, not a deadline: a busy CPU took over 5 s to strip types (see checkpoint-window).
 * Waits for this child's own listen file: on Windows a witness stopped with SIGTERM can leave its
 * listen file behind, so the file existing is not enough; its pid must be this child's.
 */
async function waitFile(path: string, child: ChildProcess, ms = 30_000): Promise<void> {
  const deadline = Date.now() + ms;
  const dir = dirname(path);
  while (Date.now() < deadline) {
    if (existsSync(path) && readWitnessListen(dir)?.pid === child.pid) return;
    if (child.exitCode !== null) throw new Error(`witness-exited:${child.exitCode}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`listen-timeout:${path}`);
}

/** A real witness process on `dir`, or null when it refuses to run elevated. */
async function startWitness(dir: string): Promise<ChildProcess | null> {
  const child = spawn(process.execPath, ["--experimental-strip-types", cli, "witness", dir], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  let stderr = "";
  child.stderr?.on("data", (buf: Buffer) => {
    stderr += String(buf);
  });
  try {
    await waitFile(join(dir, "witness.listen.json"), child);
  } catch (err) {
    if (child.exitCode !== null && refusedAsElevated(child.exitCode, stderr)) return null;
    await stopWitness(child);
    throw err;
  }
  return child;
}

async function stopWitness(child: ChildProcess | null): Promise<void> {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await new Promise((resolve) => child.once("close", resolve));
}

/**
 * The body's own writer path. With `rotate`, every decision fills a piece, so
 * every decision closes one and the body asks the witness for that piece's
 * checkpoint. `closePiece` is refused (no scope), so a ledger of those holds
 * denies only and nothing else in it raises a condition.
 */
function writerBody(dir: string, rotate = true) {
  const body = testKeys();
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
  if (rotate) services.ledger.pieceMaxRows = 1;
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
    async allow(): Promise<void> {
      assert.equal((await put(new Set(["verax:memory"]))).isError, false);
    },
  };
}

function readCheckpoints(dir: string): SignedCheckpoint[] {
  const path = join(dir, "checkpoints.jsonl");
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as SignedCheckpoint);
}

function assertLinked(rows: readonly SignedCheckpoint[]): void {
  rows.forEach((row, i) => {
    assert.equal(row.claims.prevCheckpointHash, i === 0 ? null : checkpointHash(rows[i - 1]!), `link at ${i}`);
  });
}

/**
 * One checkpoint per decision, with the epochs given, chained by
 * `prevCheckpointHash` and signed with the test witness key: rows a writer
 * before epoch counting (or a forging one) would have signed.
 */
function signEpochRows(
  dir: string,
  decisions: readonly SignedDecisionRecord[],
  epochs: readonly number[],
  witness: Keys,
): SignedCheckpoint[] {
  assert.ok(decisions.length >= epochs.length, "one decision per checkpoint");
  const rows: SignedCheckpoint[] = [];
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
  return rows;
}

const gap = (n: number) => `checkpoint-epoch-gap: checkpoint ${n}`;
const equivocation = (e: number) => `checkpoint-epoch-equivocation: epoch ${e}`;
const epochLines = (result: VerifyResult) => result.problems.filter((p) => p.startsWith("checkpoint-epoch-"));

describe("checkpoint epochs: the witness counts them", () => {
  it("three piece closes give epochs 0, 1, 2 and a linked chain", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-three-"));
    const witness = await startWitness(dir);
    if (!witness) return;
    const writer = writerBody(dir);
    try {
      await writer.closePiece();
      await writer.closePiece();
      await writer.closePiece();
    } finally {
      writer.services.ledger.close();
      await stopWitness(witness);
    }
    const rows = readCheckpoints(dir);
    assert.deepEqual(
      rows.map((row) => row.claims.epoch),
      [0, 1, 2],
    );
    assertLinked(rows);
    const result = await verifyLedger(dir, {
      publicKeyPem: writer.body.publicKeyPem,
      checkpointPublicKeyPem: loadOrCreateWitnessKeys(dir).publicKeyPem,
    });
    assert.deepEqual(epochLines(result), []);
    assert.deepEqual(result.conditions, []);
  });

  it("ignores the epoch a caller sends and accepts a request without one", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-caller-"));
    const witness = await startWitness(dir);
    if (!witness) return;
    try {
      const sent = await requestWitnessCheckpoint(dir, { epoch: 7, startMs: 1000, endMs: 2000 });
      assert.ok(sent, "witness did not sign");
      assert.equal(sent.claims.epoch, 0);
      const listen = readWitnessListen(dir);
      assert.ok(listen);
      const post = async (body: Record<string, unknown>) => {
        const res = await fetch(`http://127.0.0.1:${listen.port}/checkpoint`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ token: listen.token, ...body }),
        });
        return { status: res.status, body: (await res.json()) as SignedCheckpoint };
      };
      const without = await post({ startMs: 2000, endMs: 3000 });
      assert.equal(without.status, 200);
      assert.equal(without.body.claims.epoch, 1);
      const notANumber = await post({ epoch: "nine", startMs: 3000, endMs: 4000 });
      assert.equal(notANumber.status, 200);
      assert.equal(notANumber.body.claims.epoch, 2);
    } finally {
      await stopWitness(witness);
    }
    const rows = readCheckpoints(dir);
    assert.deepEqual(
      rows.map((row) => row.claims.epoch),
      [0, 1, 2],
    );
    assertLinked(rows);
  });

  it("after a legacy file of three epoch-0 rows the next row is epoch 1, and the old rows stay as signed", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-legacy-"));
    const keys = loadOrCreateWitnessKeys(dir);
    const writer = writerBody(dir);
    let legacy: SignedCheckpoint[];
    let before: string;
    let witness: ChildProcess | null = null;
    try {
      // Witness down: the three pieces close without a checkpoint.
      await writer.closePiece();
      await writer.closePiece();
      await writer.closePiece();
      assert.equal(existsSync(join(dir, "checkpoints.jsonl")), false);
      legacy = signEpochRows(dir, await writer.services.ledger.decisions(), [0, 0, 0], keys);
      before = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
      witness = await startWitness(dir);
      if (!witness) return;
      await writer.closePiece();
    } finally {
      writer.services.ledger.close();
      await stopWitness(witness);
    }
    const after = readFileSync(join(dir, "checkpoints.jsonl"), "utf8");
    assert.equal(after.startsWith(before), true, "the legacy rows were rewritten");
    const rows = readCheckpoints(dir);
    assert.deepEqual(
      rows.map((row) => row.claims.epoch),
      [0, 0, 0, 1],
    );
    assertLinked(rows);
    const pins = { publicKeyPem: writer.body.publicKeyPem, checkpointPublicKeyPem: keys.publicKeyPem };
    const vouched = await verifyLedger(dir, { ...pins, legacyEpochsUntilMs: legacy[2]!.claims.endMs });
    assert.deepEqual(epochLines(vouched), []);
    assert.deepEqual(
      vouched.conditions.map((c) => c.code),
      ["legacy-checkpoint-epochs"],
    );
    const unvouched = await verifyLedger(dir, pins);
    assert.deepEqual(epochLines(unvouched), [gap(1), gap(2), equivocation(0)]);
  });

  it("refuses to count on from a last row whose epoch is not a safe non-negative integer", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-unreadable-"));
    const keys = loadOrCreateWitnessKeys(dir);
    const none: SignedDecisionRecord[] = [];
    const claims = buildCheckpointClaims(0, none, 1000, 2000, null, totalsFromDecisionRecords, (row) =>
      decisionRecordHash(row),
    );
    const good = signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem);
    const witness = await startWitness(dir);
    if (!witness) return;
    try {
      for (const epoch of [-1, 1.5, "1", null, 2 ** 53]) {
        const text = `${JSON.stringify(good)}\n${JSON.stringify({ ...good, claims: { ...good.claims, epoch } })}\n`;
        writeFileSync(join(dir, "checkpoints.jsonl"), text, "utf8");
        const signed = await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 2000, endMs: 3000 });
        assert.equal(signed, null, `epoch ${String(epoch)} was counted on`);
        assert.equal(readFileSync(join(dir, "checkpoints.jsonl"), "utf8"), text);
      }
    } finally {
      await stopWitness(witness);
    }
    const status = readFileSync(join(dir, "witness-status.jsonl"), "utf8");
    assert.equal(status.split("\n").filter((line) => line.includes('"reason":"checkpoint-unreadable"')).length, 5);
  });

  it("begins no second chain where the file of the first one is gone, unless what tells of that one is gone too", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-gone-"));
    const witness = await startWitness(dir);
    if (!witness) return;
    const aside = join(dir, "aside");
    mkdirSync(aside);
    const [checkpoints, note] = ["checkpoints.jsonl", "witness-status.jsonl"] as const;
    const move = (name: string, from: string, to: string): void => renameSync(join(from, name), join(to, name));
    const next = async () => (await requestWitnessCheckpoint(dir, { epoch: 0, startMs: 1000, endMs: 2000 }))?.claims;
    try {
      const first = await next();
      assert.deepEqual([first?.epoch, first?.prevCheckpointHash], [0, null]);
      move(checkpoints, dir, aside);
      assert.equal(await next(), undefined);
      assert.equal(existsSync(join(dir, checkpoints)), false);
      assert.match(readFileSync(join(dir, note), "utf8"), /"reason":"checkpoint-unreadable"/);
      // With the file back the chain goes on.
      move(checkpoints, aside, dir);
      const second = await next();
      assert.deepEqual([second?.epoch, second?.prevCheckpointHash], [1, checkpointHash(readCheckpoints(dir)[0]!)]);
      for (const name of [checkpoints, note]) move(name, dir, aside);
      const other = await next();
      assert.deepEqual([other?.epoch, other?.prevCheckpointHash], [0, null]);
    } finally {
      await stopWitness(witness);
    }
  });

  it("names the file and the reason when it signs no checkpoint", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-why-"));
    const witness = await startWitness(dir);
    if (!witness) return;
    let said = "";
    witness.stderr?.on("data", (buf: Buffer) => {
      said += String(buf);
    });
    const [checkpoints, note] = [join(dir, "checkpoints.jsonl"), join(dir, "witness-status.jsonl")];
    const listen = readWitnessListen(dir)!;
    const ask = async (): Promise<unknown[]> => {
      const res = await fetch(`http://127.0.0.1:${listen.port}/checkpoint`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: listen.token, startMs: 1000, endMs: 2000 }),
      });
      return [res.status, await res.json()];
    };
    const refused = (file: string, why: string) => [409, { error: "checkpoint-unreadable", file, why }];
    try {
      // A directory in the place of a file fails the read on every system, and for root too.
      mkdirSync(note);
      assert.deepEqual(await ask(), refused("witness-status.jsonl", "EISDIR"));
      rmdirSync(note);
      mkdirSync(checkpoints);
      assert.deepEqual(await ask(), refused("checkpoints.jsonl", "EISDIR"));
      rmdirSync(checkpoints);
      assert.equal((await ask())[0], 200);
      writeFileSync(checkpoints, "");
      assert.deepEqual(await ask(), refused("checkpoints.jsonl", "gone"));
      writeFileSync(checkpoints, "{\n");
      assert.deepEqual(await ask(), refused("checkpoints.jsonl", "last-row"));
    } finally {
      await stopWitness(witness);
    }
    const rows = readFileSync(note, "utf8").split("\n").filter((line) => line.includes("checkpoint-refused"));
    assert.deepEqual(
      rows.map((line) => JSON.parse(line) as Record<string, unknown>).map(({ reason, file, why }) => [reason, file, why]),
      ["EISDIR", "gone", "last-row"].map((why) => ["checkpoint-unreadable", "checkpoints.jsonl", why]),
    );
    // The first refusal could not be noted in the file it was about.
    assert.match(said, /no checkpoint was signed: witness-status\.jsonl: EISDIR/);
  });

  it("a witness down at one piece close and up at the next leaves no epoch gap and the base's tail", async (t: TestContext) => {
    if (skipIfElevated(t)) return;
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-down-"));
    const writer = writerBody(dir, false);
    let witness: ChildProcess | null = null;
    try {
      witness = await startWitness(dir);
      if (!witness) return;
      // An allow first, so the first piece holds an effects file when it closes.
      await writer.allow();
      writer.services.ledger.pieceMaxRows = 1;
      await writer.closePiece();
      await stopWitness(witness);
      witness = null;
      await writer.closePiece();
      witness = await startWitness(dir);
      if (!witness) return;
      await writer.closePiece();
    } finally {
      writer.services.ledger.close();
      await stopWitness(witness);
    }
    const result = await verifyLedger(dir, {
      publicKeyPem: writer.body.publicKeyPem,
      checkpointPublicKeyPem: loadOrCreateWitnessKeys(dir).publicKeyPem,
    });
    // The piece left without a checkpoint is not named on its own: the tail is
    // computed from the newest checkpoint's own count, as before epochs were read.
    // The values are what the base gives for this ledger (its epochs there were 0, 0).
    assert.deepEqual(
      {
        ok: result.ok,
        problems: result.problems,
        tail: result.tail.line,
        conditions: result.conditions.map((c) => c.code),
      },
      {
        ok: true,
        problems: [],
        tail: "tail: 3 record(s) after the newest checkpoint are not covered",
        // The witness signs effect rows under its extract key, not the
        // checkpoint key, so extract-root-shares-decider-key is gone.
        conditions: [
          "extract-root-same-operator",
          "unauthenticated-extract",
          "single-row-extracts-only",
          "unstated-audit-scope",
          "unstated-audit-window",
        ],
      },
    );
    const rows = readCheckpoints(dir);
    assert.deepEqual(
      rows.map((row) => row.claims.epoch),
      [0, 1],
    );
    assertLinked(rows);
  });
});

describe("checkpoint epochs: verify reads them", () => {
  async function epochLedger(epochs: readonly number[]) {
    const dir = mkdtempSync(join(tmpdir(), "verax-epoch-verify-"));
    const writer = writerBody(dir, false);
    let decisions: SignedDecisionRecord[];
    try {
      for (let i = 0; i < epochs.length; i += 1) await writer.closePiece();
      decisions = await writer.services.ledger.decisions();
    } finally {
      writer.services.ledger.close();
    }
    const witness = testKeys();
    const rows = signEpochRows(dir, decisions, epochs, witness);
    const verify = (opts: VerifyOptions = {}) =>
      verifyLedger(dir, {
        publicKeyPem: writer.body.publicKeyPem,
        checkpointPublicKeyPem: witness.publicKeyPem,
        ...opts,
      });
    return { dir, rows, verify, body: writer.body, witness };
  }

  it("0, 1, 2 is unconditional with no problem, with or without the flag; 0, 2 beside it is a gap at checkpoint 1", async () => {
    const { rows, verify } = await epochLedger([0, 1, 2]);
    for (const opts of [{}, { legacyEpochsUntilMs: rows[2]!.claims.endMs }]) {
      const result = await verify(opts);
      assert.deepEqual(result.problems, []);
      assert.equal(result.ok, true);
      assert.equal(result.guarantee, "unconditional");
      assert.deepEqual(result.conditions, []);
    }
    assert.deepEqual((await (await epochLedger([0, 2])).verify()).problems, [gap(1)]);
  });

  it("one checkpoint at epoch 0 has no condition and no problem, with or without the flag; two linked zeros beside it are not that", async () => {
    const { rows, verify } = await epochLedger([0]);
    for (const opts of [{}, { legacyEpochsUntilMs: rows[0]!.claims.endMs }]) {
      const result = await verify(opts);
      assert.deepEqual(result.problems, []);
      assert.deepEqual(result.conditions, []);
    }
    const two = await epochLedger([0, 0]);
    assert.deepEqual((await two.verify()).problems, [gap(1), equivocation(0)]);
    const vouched = await two.verify({ legacyEpochsUntilMs: two.rows[1]!.claims.endMs });
    assert.deepEqual(vouched.problems, []);
    assert.match(vouched.conditions.map((c) => c.detail).join(), /^2 checkpoints /);
  });

  it("0, 0, 0 linked is two gaps and equivocation at epoch 0 without the flag; with the flag at the last zero's endMs it is one condition", async () => {
    const { rows, verify } = await epochLedger([0, 0, 0]);
    const plain = await verify();
    assert.deepEqual(plain.problems, [gap(1), gap(2), equivocation(0)]);
    assert.equal(plain.ok, false);
    assert.deepEqual(plain.conditions, []);
    const bound = rows[2]!.claims.endMs;
    const vouched = await verify({ legacyEpochsUntilMs: bound });
    assert.deepEqual(vouched.problems, []);
    assert.equal(vouched.ok, true);
    assert.equal(vouched.guarantee, "conditional");
    assert.deepEqual(
      vouched.conditions.map((c) => c.code),
      ["legacy-checkpoint-epochs"],
    );
    const detail = vouched.conditions[0]!.detail;
    assert.match(detail, /^3 checkpoints /);
    assert.equal(detail.includes(String(bound)), true, detail);
  });

  it("a bound one millisecond before the last zero's endMs does not accept the run", async () => {
    const { rows, verify } = await epochLedger([0, 0, 0]);
    const result = await verify({ legacyEpochsUntilMs: rows[2]!.claims.endMs - 1 });
    assert.deepEqual(result.problems, [gap(1), gap(2), equivocation(0)]);
    assert.deepEqual(result.conditions, []);
  });

  it("--require-unconditional turns the legacy condition into a problem", async () => {
    const { rows, verify } = await epochLedger([0, 0, 0]);
    const result = await verify({ legacyEpochsUntilMs: rows[2]!.claims.endMs, requireUnconditional: true });
    assert.deepEqual(result.problems, ["guarantee-conditional: legacy-checkpoint-epochs"]);
    assert.equal(result.ok, false);
  });

  it("1, 2 is a gap at checkpoint 0; 0, 1 beside it is clean", async () => {
    assert.deepEqual((await (await epochLedger([1, 2])).verify()).problems, [gap(0)]);
    assert.deepEqual((await (await epochLedger([0, 1])).verify()).problems, []);
  });

  it("0, 0, 1, 2 with the flag is one condition and no problem; without it, a gap and equivocation", async () => {
    const { rows, verify } = await epochLedger([0, 0, 1, 2]);
    const vouched = await verify({ legacyEpochsUntilMs: rows[1]!.claims.endMs });
    assert.deepEqual(vouched.problems, []);
    assert.deepEqual(
      vouched.conditions.map((c) => c.code),
      ["legacy-checkpoint-epochs"],
    );
    assert.match(vouched.conditions[0]!.detail, /^2 checkpoints /);
    assert.deepEqual((await verify()).problems, [gap(1), equivocation(0)]);
  });

  it("0, 0, 1, 0 with the flag is a gap at checkpoint 3 and equivocation at epoch 0", async () => {
    const { rows, verify } = await epochLedger([0, 0, 1, 0]);
    const result = await verify({ legacyEpochsUntilMs: rows[1]!.claims.endMs });
    assert.deepEqual(result.problems, [gap(3), equivocation(0)]);
    assert.equal(result.ok, false);
  });

  it("0, 1, 1 with different hashes is a gap at checkpoint 2 and equivocation at epoch 1", async () => {
    const { rows, verify } = await epochLedger([0, 1, 1]);
    assert.notEqual(checkpointHash(rows[1]!), checkpointHash(rows[2]!));
    assert.deepEqual((await verify()).problems, [gap(2), equivocation(1)]);
  });

  it("0, 1, 0 is a gap at checkpoint 2 and equivocation at epoch 0", async () => {
    assert.deepEqual((await (await epochLedger([0, 1, 0])).verify()).problems, [gap(2), equivocation(0)]);
  });

  it("the CLI takes --legacy-epochs-until and refuses a malformed bound", async () => {
    const { dir, rows, body, witness } = await epochLedger([0, 0, 0]);
    const keyFile = join(dir, "record-key.pem");
    const witnessFile = join(dir, "witness-key.pem");
    writeFileSync(keyFile, body.publicKeyPem);
    writeFileSync(witnessFile, witness.publicKeyPem);
    const pins = ["--key", keyFile, "--checkpoint-key", witnessFile];
    const run = async (args: string[]) => {
      const out: string[] = [];
      const status = await runVerify(args, (line) => out.push(line));
      return { status, out: out.join("\n") };
    };
    const accepted = await run([dir, ...pins, "--legacy-epochs-until", String(rows[2]!.claims.endMs), "--json"]);
    assert.equal(accepted.status, 0, accepted.out);
    const report = JSON.parse(accepted.out) as VerifyResult;
    assert.deepEqual(
      report.conditions.map((c) => c.code),
      ["legacy-checkpoint-epochs"],
    );
    const without = await run([dir, ...pins, "--json"]);
    assert.equal(without.status, 1);
    assert.deepEqual((JSON.parse(without.out) as VerifyResult).problems, [gap(1), gap(2), equivocation(0)]);
    for (const raw of ["-1", "1.5", "", "12abc", "9007199254740992"]) {
      const refused = await run([dir, ...pins, "--legacy-epochs-until", raw]);
      assert.equal(refused.status, 1, raw);
      assert.equal(
        refused.out,
        "verify: --legacy-epochs-until needs <endMs>, a whole number of milliseconds",
        `for ${JSON.stringify(raw)}`,
      );
    }
    const missing = await run([dir, ...pins, "--legacy-epochs-until"]);
    assert.equal(missing.status, 1);
    assert.equal(missing.out, "verify: --legacy-epochs-until needs <endMs>, a whole number of milliseconds");
  });

  it("names both new problems at the checkpoint-signature stage", () => {
    assert.deepEqual(stagesOf(gap(1)), ["checkpoint-signature"]);
    assert.deepEqual(stagesOf(equivocation(0)), ["checkpoint-signature"]);
  });
});
