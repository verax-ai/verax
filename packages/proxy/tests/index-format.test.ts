import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import { signDecisionRecord } from "@cedulon/core";
import type { SignedDecisionRecord } from "@cedulon/core";

import { runVerify } from "../../body/src/verify-cli.ts";
import { approvePending } from "../src/approvals.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { decisionIndexCount, listPieceFiles, readLedgerIndex, readLedgerManifest } from "../src/ledger-manifest.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import type { ToolResult } from "../src/types.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, queuedNonce } from "./helpers.ts";

/**
 * 0.12.0 kept an index whose decision count matched. That index can say
 * hasEffect false for an allow whose effect sits in a later piece, and it
 * carries no effect line. Opening it must append the missing effect lines.
 * It must not rewrite index.jsonl: a line that names a record the ledger
 * no longer holds is evidence, and a rebuild would delete it.
 *
 * The repair reads each closed piece's effects file. The second open of a
 * ledger whose stamp matches the index reads none of those files.
 */

const STAMP = "index-format.json";
const HOLD = "hold-cross";
const ALLOW = "allow-cross";
const GHOST = "removed-tail";

const MEMORY_POLICY = {
  version: 1,
  default: "deny",
  approvalTtlMs: 86_400_000,
  rules: [
    {
      id: "memory-put-approve",
      tool: "memory.put",
      requires: ["verax:memory"],
      mode: "approve",
      text: "Writes need operator approval.",
    },
  ],
} as const;

const owner = { brain: "owner", scopes: new Set(["verax:memory"]) };

function textOf(result: ToolResult): string {
  const part = result.content[0];
  return part?.type === "text" ? part.text : "";
}

function memoryCall(ref: string) {
  return { name: "memory.put", arguments: { id: "n1", body: "hello", _ref: ref } };
}

function samePath(a: string, b: string): boolean {
  return resolve(a).toLowerCase() === resolve(b).toLowerCase();
}

function signedDeny(prev: string | null, i: number): SignedDecisionRecord {
  return signDecisionRecord(
    {
      decider: "verax-proxy",
      subject: "memory.get",
      requestHash: "00".repeat(32),
      policyHash: "00".repeat(32),
      inputsHash: null,
      decision: "deny",
      reasonCode: "scope-missing",
      ref: `rotate-${i}`,
      effectHash: null,
      effectClass: "memory.get",
      timestampMs: 1_700_000_000_010 + i,
      nonce: `rotate-n-${i}`,
      prevRecordHash: prev,
    },
    RECORD_SIGNER.privateKeyPem,
    RECORD_SIGNER.publicKeyPem,
  );
}

function pieceWith(dir: string, kind: "decisions" | "effects", needle: string) {
  for (const piece of listPieceFiles(dir)) {
    const path = kind === "decisions" ? piece.decisions : piece.effects;
    if (!existsSync(path)) continue;
    if (readFileSync(path, "utf8").includes(needle)) return piece;
  }
  return null;
}

type Built = {
  dir: string;
  call: ReturnType<typeof memoryCall>;
  policy: ReturnType<typeof loadPolicy>;
  ran: { n: number };
  inner: () => Promise<ToolResult>;
  pieceMaxRows: number;
};

/**
 * The cross-piece allow from approval-release.test.ts. With pieceMaxRows 1
 * the rotator closes the effect's piece. A larger cap leaves that piece active.
 * The rotator is a signed deny with no inputs hash, so verify is not failed
 * by a filler allow that has no effect row and no inputs row.
 */
async function buildAllow(pieceMaxRows: number, closeEffectPiece: boolean): Promise<Built> {
  const dir = mkdtempSync(join(tmpdir(), "verax-idx-fmt-"));
  const ran = { n: 0 };
  const inner = async (): Promise<ToolResult> => {
    ran.n += 1;
    return { content: [{ type: "text", text: "ok" }], isError: false };
  };
  const policy = loadPolicy(MEMORY_POLICY);
  const ledger = new FileLedger(dir, { pieceMaxRows });
  const proxy = createProxy({
    policy,
    recordSigner: RECORD_SIGNER,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: () => 1_700_000_000_000,
    nonce: queuedNonce(["spare-a", "spare-b"]),
    inner,
  });
  const call = memoryCall(HOLD);
  try {
    const held = await proxy.call(call, owner);
    assert.match(textOf(held), /deferred:approval-required:hold-cross/);
    const approved = await approvePending({
      ledger,
      recordSigner: RECORD_SIGNER,
      now: () => 1_700_000_000_000,
      nonce: queuedNonce([ALLOW]),
      ref: HOLD,
      approverId: "op",
      via: "cli",
      policyHash: policy.hash,
      approvals: proxy.approvals,
      inputsLog: proxy.inputsLog,
    });
    assert.equal(approved.ok, true, JSON.stringify(approved));
    const first = await proxy.call(call, owner);
    assert.equal(textOf(first), "ok");
    assert.equal(ran.n, 1);
    if (closeEffectPiece) {
      await ledger.appendDecisionChained((prev) => signedDeny(prev, 1));
    }
    const allowPiece = pieceWith(dir, "decisions", ALLOW);
    const effectPiece = pieceWith(dir, "effects", ALLOW);
    assert.ok(allowPiece && effectPiece, "allow or effect piece missing");
    if (closeEffectPiece) {
      assert.notEqual(allowPiece!.id, effectPiece!.id, "effect stayed in the allow's piece");
      assert.equal(effectPiece!.closed, true, "effect piece was not closed");
    } else {
      assert.equal(effectPiece!.closed, false, "effect piece was already closed");
    }
    assert.equal(ledger.hasPrimaryEffect(ALLOW), true);
  } finally {
    ledger.close();
  }
  // Rotation records the first piece's effects path before that file exists.
  // The writer leaves an empty effects file for a piece that has no rows;
  // verify calls a missing one `missing piece` and then both runs fail.
  for (const piece of listPieceFiles(dir)) {
    for (const path of [piece.decisions, piece.effects]) {
      if (!existsSync(path)) writeFileSync(path, "", "utf8");
    }
  }
  return { dir, call, policy, ran, inner, pieceMaxRows };
}

/** Allow is the last decision of its piece; its effect is in a later closed piece; the index says it has none. */
async function closedStaleCrossPiece(): Promise<Built> {
  const built = await buildAllow(1, true);
  rewriteIndexHasNoEffect(built.dir, ALLOW, true);
  assertCountKeepsIndex(built.dir);
  return built;
}

/**
 * The allow's row says it has no effect, and there is no effect line for it.
 * The decision count still matches, which is why 0.13.0 kept this index.
 */
function rewriteIndexHasNoEffect(dir: string, ref: string, removeStamp: boolean): void {
  const path = join(dir, "index.jsonl");
  const lines = readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
  const edited = lines
    .map((line) => JSON.parse(line) as { ref?: string; kind?: string; hasEffect?: boolean })
    .filter((row) => !(row.ref === ref && row.kind === "effect"))
    .map((row) => {
      if (row.ref === ref) row.hasEffect = false;
      return JSON.stringify(row);
    });
  writeFileSync(path, edited.map((line) => `${line}\n`).join(""), "utf8");
  if (!removeStamp) return;
  const stamp = join(dir, STAMP);
  if (existsSync(stamp)) rmSync(stamp, { recursive: true, force: true });
}

function assertCountKeepsIndex(dir: string): void {
  const lines = readLedgerIndex(dir);
  const manifest = readLedgerManifest(dir);
  assert.ok(manifest, "manifest missing");
  const closedN = manifest!.pieces.filter((p) => p.closed).reduce((s, p) => s + p.n, 0);
  const active = [...manifest!.pieces].reverse().find((p) => !p.closed);
  const need = closedN + (active?.n ?? 0);
  const got = decisionIndexCount(lines);
  assert.ok(got >= need, `setup index is short (${got} < ${need}), so the count rule would rebuild it`);
  const allow = lines.filter((line) => line.ref === ALLOW && line.kind === "allow");
  assert.equal(allow.length, 1);
  assert.equal(allow[0]!.hasEffect, false);
  assert.equal(
    lines.some((line) => line.ref === ALLOW && line.kind === "effect"),
    false,
  );
}

function closedEffectPaths(dir: string): string[] {
  return listPieceFiles(dir).filter((piece) => piece.closed).map((piece) => piece.effects);
}

function openCountingClosedEffects(dir: string, pieceMaxRows: number): { ledger: FileLedger; reads: number } {
  const closed = closedEffectPaths(dir);
  const orig = ledgerFs.readFileSync.bind(ledgerFs);
  let reads = 0;
  ledgerFs.readFileSync = ((path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
    const name = String(path);
    if (closed.some((effectPath) => samePath(effectPath, name))) reads += 1;
    return orig(path, ...(rest as []));
  }) as typeof ledgerFs.readFileSync;
  try {
    const ledger = new FileLedger(dir, { pieceMaxRows });
    return { ledger, reads };
  } finally {
    ledgerFs.readFileSync = orig;
  }
}

async function retry(built: Built, ledger: FileLedger): Promise<string> {
  const proxy = createProxy({
    policy: built.policy,
    recordSigner: RECORD_SIGNER,
    effectSigner: EFFECT_SIGNER,
    ledger,
    now: () => 1_700_000_000_000,
    nonce: queuedNonce(["spare-c"]),
    inner: built.inner,
  });
  const result = await proxy.call(built.call, owner);
  return textOf(result);
}

async function expectReplay(built: Built): Promise<void> {
  const again = new FileLedger(built.dir, { pieceMaxRows: built.pieceMaxRows });
  try {
    const text = await retry(built, again);
    assert.equal(built.ran.n, 1, "retry ran the tool a second time");
    assert.match(text, /^allowed:allow-cross/);
  } finally {
    again.close();
  }
}

async function verifySnapshot(dir: string): Promise<{ code: number; verdict: string; text: string }> {
  let text = "";
  const code = await runVerify([dir], (s) => {
    text = s;
  });
  const verdict = text.trim().split("\n").at(-1) ?? "";
  return { code, verdict, text };
}

function indexBytes(dir: string): Buffer {
  return readFileSync(join(dir, "index.jsonl"));
}

function assertPrefix(before: Buffer, after: Buffer): void {
  assert.ok(after.length > before.length, "repair appended nothing");
  assert.ok(after.subarray(0, before.length).equals(before), "old index is not a prefix of the repaired file");
}

function assertStampBound(dir: string): void {
  const stamp = JSON.parse(readFileSync(join(dir, STAMP), "utf8")) as {
    format?: unknown;
    bytes?: unknown;
    sha256?: unknown;
  };
  assert.equal(stamp.format, 2);
  const index = join(dir, "index.jsonl");
  const buf = existsSync(index) ? readFileSync(index) : Buffer.alloc(0);
  assert.equal(typeof stamp.bytes, "number");
  assert.equal(stamp.bytes, buf.length);
  const n = stamp.bytes as number;
  const hash = createHash("sha256").update(buf.subarray(0, n)).digest("hex");
  assert.equal(stamp.sha256, hash);
}

/** A stamp that describes the index file as it stands, the way an open would have left it. */
function writeBoundStamp(dir: string): void {
  const buf = indexBytes(dir);
  const body = {
    format: 2,
    bytes: buf.length,
    sha256: createHash("sha256").update(buf).digest("hex"),
  };
  writeFileSync(join(dir, STAMP), `${JSON.stringify(body)}\n`, "utf8");
}

function captureStderr(fn: () => void): string {
  let text = "";
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    text += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stderr.write;
  try {
    fn();
  } finally {
    process.stderr.write = orig;
  }
  return text;
}

function writeStampText(dir: string, text: string): void {
  writeFileSync(join(dir, STAMP), text, "utf8");
}

describe("index format: append-only repair", { concurrency: 1 }, () => {
  it("repairs a 0.12.0 index by appending, and the retry replays", async () => {
    const built = await closedStaleCrossPiece();
    const before = indexBytes(built.dir);
    const again = new FileLedger(built.dir, { pieceMaxRows: 1 });
    try {
      const text = await retry(built, again);
      assert.equal(built.ran.n, 1, "retry ran the tool a second time");
      assert.match(text, /^allowed:allow-cross/);
      assertPrefix(before, indexBytes(built.dir));
      assert.equal(
        readLedgerIndex(built.dir).some((line) => line.ref === ALLOW && line.kind === "effect"),
        true,
        "repair did not append an effect line",
      );
    } finally {
      again.close();
    }
  });

  it("keeps an index line for a record the ledger does not hold", async () => {
    const built = await closedStaleCrossPiece();
    const ghost = {
      ref: GHOST,
      tenantRef: "",
      piece: "legacy",
      ts: 1,
      kind: "deny",
      requestHash: "",
      resolves: null,
      hasEffect: false,
      reasonCode: "deny",
      subject: "memory.put",
      policyHash: "",
    };
    appendFileSync(join(built.dir, "index.jsonl"), `${JSON.stringify(ghost)}\n`, "utf8");
    const before = await verifySnapshot(built.dir);
    assert.equal(before.code, 1, before.verdict);
    assert.match(before.text, /index names \d+ record\(s\) the ledger no longer holds/);
    const bytes = indexBytes(built.dir);
    const opened = new FileLedger(built.dir, { pieceMaxRows: 1 });
    opened.close();
    const after = await verifySnapshot(built.dir);
    assert.equal(after.code, 1, after.verdict);
    assert.match(after.text, /index names \d+ record\(s\) the ledger no longer holds/);
    const next = indexBytes(built.dir);
    assert.ok(next.includes(GHOST), "the extra index line was deleted");
    assert.ok(next.subarray(0, bytes.length).equals(bytes), "old index is not a prefix of the repaired file");
  });

  it("scans closed effects once, and the second open reads none", async () => {
    const built = await closedStaleCrossPiece();
    const first = openCountingClosedEffects(built.dir, 1);
    first.ledger.close();
    assert.ok(first.reads > 0, `first open did not scan closed effects (reads ${first.reads})`);
    const second = openCountingClosedEffects(built.dir, 1);
    try {
      assert.equal(second.reads, 0, `second open scanned closed effects (reads ${second.reads})`);
    } finally {
      second.ledger.close();
    }
  });

  it("repairs a rewrite that leaves the old stamp in place", async () => {
    const built = await closedStaleCrossPiece();
    const first = new FileLedger(built.dir, { pieceMaxRows: 1 });
    first.close();
    const stamp = readFileSync(join(built.dir, STAMP));
    rewriteIndexHasNoEffect(built.dir, ALLOW, false);
    assert.ok(readFileSync(join(built.dir, STAMP)).equals(stamp), "rewrite removed the stamp");
    await expectReplay(built);
  });

  it("repairs a format 1 stamp and binds format 2 to the index", async () => {
    const built = await closedStaleCrossPiece();
    writeStampText(built.dir, `${JSON.stringify({ format: 1 })}\n`);
    await expectReplay(built);
    assertStampBound(built.dir);
  });

  it("repairs a format 3 stamp and binds format 2 to the index", async () => {
    const built = await closedStaleCrossPiece();
    writeStampText(
      built.dir,
      `${JSON.stringify({ format: 3, bytes: 1, sha256: "ab".repeat(32) })}\n`,
    );
    await expectReplay(built);
    assertStampBound(built.dir);
  });

  it("repairs a stamp that is not JSON and binds format 2 to the index", async () => {
    const built = await closedStaleCrossPiece();
    writeStampText(built.dir, "{");
    await expectReplay(built);
    assertStampBound(built.dir);
  });

  it("repairs a format 2 stamp that has no sha256 and binds the index", async () => {
    const built = await closedStaleCrossPiece();
    writeStampText(built.dir, `${JSON.stringify({ format: 2, bytes: 0 })}\n`);
    await expectReplay(built);
    assertStampBound(built.dir);
  });

  it("repairs when the stamp path is a directory, warns, and does not throw", async () => {
    const built = await closedStaleCrossPiece();
    const stampPath = join(built.dir, STAMP);
    mkdirSync(stampPath);
    let again: FileLedger | undefined;
    const stderr = captureStderr(() => {
      assert.doesNotThrow(() => {
        again = new FileLedger(built.dir, { pieceMaxRows: 1 });
      });
    });
    assert.ok(again, "open did not return a ledger");
    try {
      assert.match(stderr, /verax-ledger: index stamp not written /, `stderr=${JSON.stringify(stderr)}`);
      assert.ok(stderr.includes(stampPath), `stderr=${JSON.stringify(stderr)}`);
      assert.match(stderr, /: [A-Za-z0-9]+\n/, `stderr=${JSON.stringify(stderr)}`);
      const text = await retry(built, again!);
      assert.equal(built.ran.n, 1, "retry ran the tool a second time");
      assert.match(text, /^allowed:allow-cross/);
    } finally {
      again!.close();
    }
  });

  it("appends the active piece's missing effect line and replays after that piece closes", async () => {
    const built = await buildAllow(4, false);
    rewriteIndexHasNoEffect(built.dir, ALLOW, true);
    writeBoundStamp(built.dir);
    assert.equal(pieceWith(built.dir, "effects", ALLOW)!.closed, false);
    const opened = new FileLedger(built.dir, { pieceMaxRows: 4 });
    try {
      assert.equal(
        readLedgerIndex(built.dir).some((line) => line.ref === ALLOW && line.kind === "effect"),
        true,
        "reopen did not append the effect line",
      );
      const have = readFileSync(pieceWith(built.dir, "decisions", ALLOW)!.decisions, "utf8")
        .split("\n")
        .filter((line) => line !== "").length;
      const need = 4 - have;
      assert.ok(need > 0, `piece already full (${have})`);
      for (let i = 0; i < need; i += 1) {
        await opened.appendDecisionChained((prev) => signedDeny(prev, 10 + i));
      }
      assert.equal(pieceWith(built.dir, "effects", ALLOW)!.closed, true, "effect piece did not close");
    } finally {
      opened.close();
    }
    await expectReplay(built);
  });

  it("does not stamp or throw when a closed effects file cannot be read", async () => {
    const built = await closedStaleCrossPiece();
    const closed = closedEffectPaths(built.dir);
    assert.ok(closed.length > 0, "no closed effects file");
    const before = indexBytes(built.dir);
    const orig = ledgerFs.readFileSync.bind(ledgerFs);
    ledgerFs.readFileSync = ((path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
      const name = String(path);
      if (closed.some((effectPath) => samePath(effectPath, name))) {
        const err = new Error("simulated") as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
      return orig(path, ...(rest as []));
    }) as typeof ledgerFs.readFileSync;
    let stderr = "";
    try {
      stderr = captureStderr(() => {
        assert.doesNotThrow(() => {
          const ledger = new FileLedger(built.dir, { pieceMaxRows: 1 });
          ledger.close();
        });
      });
    } finally {
      ledgerFs.readFileSync = orig;
    }
    assert.equal(existsSync(join(built.dir, STAMP)), false, "stamp was written after an unreadable effects file");
    assert.match(stderr, /verax-ledger: index repair unreadable /, `stderr=${JSON.stringify(stderr)}`);
    assert.ok(stderr.includes("EIO"), `stderr=${JSON.stringify(stderr)}`);
    assert.ok(
      closed.some((effectPath) => stderr.includes(effectPath)),
      `stderr=${JSON.stringify(stderr)}`,
    );
    assert.ok(indexBytes(built.dir).subarray(0, before.length).equals(before), "repair rewrote the index");
  });

  it("gives verax verify exit 0 and the same verdict line", async () => {
    const built = await closedStaleCrossPiece();
    const before = await verifySnapshot(built.dir);
    assert.equal(before.code, 0, before.text);
    const opened = new FileLedger(built.dir, { pieceMaxRows: 1 });
    opened.close();
    const after = await verifySnapshot(built.dir);
    assert.equal(after.code, 0, after.text);
    assert.equal(after.verdict, before.verdict);
  });

  it("writes a bound stamp on a fresh ledger, and the second open reads no closed effects", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-idx-fresh-"));
    const first = new FileLedger(dir);
    first.close();
    assertStampBound(dir);
    const second = openCountingClosedEffects(dir, 50_000);
    try {
      assert.equal(second.reads, 0, `second open scanned closed effects (reads ${second.reads})`);
    } finally {
      second.ledger.close();
    }
  });

  it("touches the held lock between closed pieces", async () => {
    const built = await closedStaleCrossPiece();
    const closed = closedEffectPaths(built.dir);
    assert.ok(closed.length >= 2, `need two closed pieces, have ${closed.length}`);
    const lockPath = join(built.dir, "ledger.lock");
    const orig = ledgerFs.readFileSync.bind(ledgerFs);
    const nap = new Int32Array(new SharedArrayBuffer(4));
    let first: number | null = null;
    let second: number | null = null;
    let seen = 0;
    ledgerFs.readFileSync = ((path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
      const name = String(path);
      if (closed.some((effectPath) => samePath(effectPath, name))) {
        seen += 1;
        if (seen === 1) {
          first = statSync(lockPath).mtimeMs;
          Atomics.wait(nap, 0, 0, 100);
        } else if (seen === 2 && second === null) {
          second = statSync(lockPath).mtimeMs;
        }
      }
      return orig(path, ...(rest as []));
    }) as typeof ledgerFs.readFileSync;
    try {
      const ledger = new FileLedger(built.dir, { pieceMaxRows: 1, lockBeatMs: 60_000 });
      ledger.close();
    } finally {
      ledgerFs.readFileSync = orig;
    }
    assert.ok(first !== null && second !== null, `closed effects reads ${seen}`);
    assert.ok(second > first, `lock mtime did not move between pieces (${first} -> ${second})`);
  });
});
