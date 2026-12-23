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
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";

import { runVerify } from "../../body/src/verify-cli.ts";
import { approvePending } from "../src/approvals.ts";
import { FileLedger, ledgerFs } from "../src/ledger.ts";
import { decisionIndexCount, listPieceFiles, readLedgerIndex, readLedgerManifest } from "../src/ledger-manifest.ts";
import { loadPolicy } from "../src/policy.ts";
import { createProxy } from "../src/proxy.ts";
import type { ToolResult } from "../src/types.ts";
import { verifyLedger } from "../src/verify-ledger.ts";
import type { DecisionClaims } from "../src/signing-profile.ts";
import { EFFECT_SIGNER, RECORD_SIGNER, appendTestRecord, queuedNonce } from "./helpers.ts";

/**
 * 0.12.0 kept an index whose decision count matched. That index can say
 * hasEffect false for an allow whose effect sits in a later piece, and it
 * carries no effect line. Opening it must append the missing effect lines.
 * It must not rewrite index.jsonl: a line that names a record the ledger
 * no longer holds is evidence, and a rebuild would delete it.
 *
 * The repair reads closed pieces' effects files. A stamp whose prefix matches
 * names the newest closed piece it checked, and the next open reads only
 * closed pieces after that one. When the stamp names the newest, it reads none.
 *
 * A crash can leave bytes after the last newline of index.jsonl. On the next
 * open those bytes are cut when they are not a JSON object, and a JSON object
 * that only lost its newline is kept. The cut happens before the file is read.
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

function signedDeny(i: number): DecisionClaims {
  return {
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
  };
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
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows });
  const proxy = createProxy({
    policy,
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
      await appendTestRecord(ledger, signedDeny(1));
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
  const counted = openCountingPaths(dir, pieceMaxRows, closed);
  let reads = 0;
  for (const n of counted.reads.values()) reads += n;
  return { ledger: counted.ledger, reads };
}

/** Counts `readFileSync` calls on these paths during the open. The map keys are the paths passed in. */
function openCountingPaths(
  dir: string,
  pieceMaxRows: number,
  paths: readonly string[],
): { ledger: FileLedger; reads: Map<string, number> } {
  const orig = ledgerFs.readFileSync.bind(ledgerFs);
  const reads = new Map<string, number>();
  ledgerFs.readFileSync = ((path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
    const name = String(path);
    for (const effectPath of paths) {
      if (!samePath(effectPath, name)) continue;
      reads.set(effectPath, (reads.get(effectPath) ?? 0) + 1);
    }
    return orig(path, ...(rest as []));
  }) as typeof ledgerFs.readFileSync;
  try {
    const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows });
    return { ledger, reads };
  } finally {
    ledgerFs.readFileSync = orig;
  }
}

async function retry(built: Built, ledger: FileLedger): Promise<string> {
  const proxy = createProxy({
    policy: built.policy,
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
  const again = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: built.pieceMaxRows });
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
  writePrefixStamp(dir, 2);
}

/**
 * Format, byte length and hash describe `index.jsonl` as it stands.
 * `piece` is omitted unless the caller passes one, including null.
 */
function writePrefixStamp(dir: string, format: number, piece?: string | null): void {
  const buf = indexBytes(dir);
  const body: { format: number; bytes: number; sha256: string; piece?: string | null } = {
    format,
    bytes: buf.length,
    sha256: createHash("sha256").update(buf).digest("hex"),
  };
  if (piece !== undefined) body.piece = piece;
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

const TORN_FRAGMENT = '{"ref":"r3","tenantRef":"","pie';

const READ_POLICY = {
  version: 1,
  default: "deny",
  rules: [{ id: "get", tool: "memory.get", requires: ["verax:read"], text: "read" }],
} as const;

function clockFrom(start: number): () => number {
  let n = start;
  return () => {
    const v = n;
    n += 10;
    return v;
  };
}

/** One open, the calls, then close. A get must run. A put is refused and still recorded. */
async function runCalls(
  dir: string,
  calls: readonly { tool: "memory.get" | "memory.put"; ref: string }[],
  now: () => number,
): Promise<void> {
  const ledger = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
  try {
    const proxy = createProxy({
      policy: loadPolicy(READ_POLICY),
      effectSigner: EFFECT_SIGNER,
      ledger,
      now,
      nonce: queuedNonce(calls.map((call) => call.ref)),
      inner: async () => ({ content: [{ type: "text", text: "ok" }], isError: false }),
    });
    const caller = { brain: "owner", scopes: new Set(["verax:read"]) };
    for (const call of calls) {
      const result = await proxy.call({ name: call.tool, arguments: { id: call.ref, _ref: call.ref } }, caller);
      if (call.tool === "memory.get") assert.equal(textOf(result), "ok", call.ref);
    }
  } finally {
    ledger.close();
  }
}

function indexFile(dir: string): string {
  return join(dir, "index.jsonl");
}

function assertJsonLines(dir: string): void {
  const lines = readFileSync(indexFile(dir), "utf8").split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i] === "") continue;
    try {
      JSON.parse(lines[i]!);
    } catch {
      assert.fail(`index line ${i + 1} is not JSON`);
    }
  }
}

/** The piece no longer holds this effect, so an open cannot write its index line again. */
function removeEffectRow(dir: string, ref: string): void {
  const path = join(dir, "effects.jsonl");
  const lines = readFileSync(path, "utf8").split("\n").filter((line) => line !== "");
  const kept = lines.filter((line) => (JSON.parse(line) as { row?: { ref?: string } }).row?.ref !== ref);
  assert.equal(kept.length, lines.length - 1, `one effect row for ${ref}`);
  writeFileSync(path, kept.map((line) => `${line}\n`).join(""), "utf8");
}

describe("index format: append-only repair", { concurrency: 1 }, () => {
  it("repairs a 0.12.0 index by appending, and the retry replays", async () => {
    const built = await closedStaleCrossPiece();
    const before = indexBytes(built.dir);
    const again = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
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
    const opened = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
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
    const first = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    first.close();
    const stamp = readFileSync(join(built.dir, STAMP));
    rewriteIndexHasNoEffect(built.dir, ALLOW, false);
    assert.ok(readFileSync(join(built.dir, STAMP)).equals(stamp), "rewrite removed the stamp");
    await expectReplay(built);
  });

  it("repairs a format 1 stamp whose prefix matches the index", async () => {
    const built = await closedStaleCrossPiece();
    writePrefixStamp(built.dir, 1);
    await expectReplay(built);
    assertStampBound(built.dir);
  });

  it("repairs a format 3 stamp whose prefix matches the index", async () => {
    const built = await closedStaleCrossPiece();
    writePrefixStamp(built.dir, 3);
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
        again = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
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
    const opened = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 4 });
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
        await appendTestRecord(opened, signedDeny(10 + i));
      }
      assert.equal(pieceWith(built.dir, "effects", ALLOW)!.closed, true, "effect piece did not close");
    } finally {
      opened.close();
    }
    await expectReplay(built);
  });

  it("throws when a closed effects file cannot be read, and releases the lock", async () => {
    const built = await closedStaleCrossPiece();
    const closed = closedEffectPaths(built.dir);
    assert.ok(closed.length > 0, "no closed effects file");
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
        assert.throws(
          () => {
            const ledger = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
            ledger.close();
          },
          (err: unknown) => {
            assert.ok(err instanceof Error);
            assert.match(err.message, /^ledger-effects-unreadable:/);
            return true;
          },
        );
      });
    } finally {
      ledgerFs.readFileSync = orig;
    }
    assert.equal(existsSync(join(built.dir, STAMP)), false, "stamp was written after an unreadable effects file");
    assert.equal(stderr.includes("index repair unreadable"), false, `stderr=${JSON.stringify(stderr)}`);
    const again = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    again.close();
  });

  it("throws when a closed piece with effects is missing its file", async () => {
    const built = await closedStaleCrossPiece();
    const missing = listPieceFiles(built.dir).find((piece) => piece.closed && piece.effectN > 0);
    assert.ok(missing, "no closed piece with effects");
    unlinkSync(missing!.effects);
    assert.throws(
      () => {
        const ledger = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
        ledger.close();
      },
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message, `ledger-effects-unreadable:${missing!.id}`);
        return true;
      },
    );
  });

  it("opens when a closed piece has no effects and no file", async () => {
    const built = await buildAllow(1, true);
    const quiet = listPieceFiles(built.dir).filter((piece) => piece.closed && piece.effectN === 0);
    assert.ok(quiet.length > 0, "no closed piece with effectN 0");
    for (const piece of quiet) {
      if (existsSync(piece.effects)) unlinkSync(piece.effects);
    }
    const ledger = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    ledger.close();
  });

  it("repairs an effect closed after the stamp's piece and does not read earlier pieces", async () => {
    const built = await closedStaleCrossPiece();
    const pieces = listPieceFiles(built.dir);
    const effectIdx = pieces.findIndex((piece) => piece.closed && piece.effectN > 0);
    assert.ok(effectIdx > 0, "effect piece is not after another closed piece");
    const named = pieces[effectIdx - 1]!;
    assert.equal(named.closed, true, "piece named by the stamp is not closed");
    writePrefixStamp(built.dir, 2, named.id);
    const earlier = pieces.filter((piece, i) => piece.closed && i <= effectIdx - 1).map((piece) => piece.effects);
    const later = pieces.filter((piece, i) => piece.closed && i > effectIdx - 1).map((piece) => piece.effects);
    assert.ok(later.length > 0, "no closed piece after the stamp");
    const scan = openCountingPaths(built.dir, 1, [...earlier, ...later]);
    try {
      for (const path of earlier) {
        assert.equal(scan.reads.get(path) ?? 0, 0, `read a piece up to the stamp: ${path}`);
      }
      for (const path of later) {
        assert.ok((scan.reads.get(path) ?? 0) > 0, `did not read a closed piece after the stamp: ${path}`);
      }
      assert.equal(
        readLedgerIndex(built.dir).some((line) => line.ref === ALLOW && line.kind === "effect"),
        true,
        "repair did not append an effect line",
      );
      const text = await retry(built, scan.ledger);
      assert.equal(built.ran.n, 1, "retry ran the tool a second time");
      assert.match(text, /^allowed:allow-cross/);
    } finally {
      scan.ledger.close();
    }
  });

  it("gives verax verify exit 0 and the same verdict line", async () => {
    const built = await closedStaleCrossPiece();
    const before = await verifySnapshot(built.dir);
    assert.equal(before.code, 0, before.text);
    const opened = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    opened.close();
    const after = await verifySnapshot(built.dir);
    assert.equal(after.code, 0, after.text);
    assert.equal(after.verdict, before.verdict);
  });

  it("scans only the pieces closed since the last open, then none", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-idx-fresh-"));
    const opened = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    opened.close();
    const grew = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    await appendTestRecord(grew, signedDeny(1));
    grew.close();
    const caughtUp = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    caughtUp.close();
    const grewAgain = new FileLedger(dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    await appendTestRecord(grewAgain, signedDeny(2));
    grewAgain.close();
    const closed = listPieceFiles(dir).filter((piece) => piece.closed);
    assert.equal(closed.length, 2, `closed pieces: ${closed.map((piece) => piece.id).join(",")}`);
    const earlier = closed[0]!.effects;
    const later = closed[1]!.effects;
    const first = openCountingPaths(dir, 1, [earlier, later]);
    try {
      assert.equal(first.reads.get(earlier) ?? 0, 0, `read the piece the stamp already named: ${earlier}`);
      assert.ok((first.reads.get(later) ?? 0) > 0, `did not read the piece closed since the stamp: ${later}`);
    } finally {
      first.ledger.close();
    }
    const second = openCountingClosedEffects(dir, 1);
    try {
      assert.equal(second.reads, 0, `next open scanned closed effects (reads ${second.reads})`);
    } finally {
      second.ledger.close();
    }
  });

  it("repairs a stamp that is null, an array, a number, or a string", async () => {
    for (const text of ["null", "[]", "7", '"x"']) {
      const built = await closedStaleCrossPiece();
      writeStampText(built.dir, text);
      await expectReplay(built);
      assertStampBound(built.dir);
    }
  });

  it("drops a torn index fragment on open and repairs the effect line", async () => {
    const built = await closedStaleCrossPiece();
    const torn = '{"torn"';
    const index = join(built.dir, "index.jsonl");
    const before = readFileSync(index);
    appendFileSync(index, torn, "utf8");
    const repaired = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    repaired.close();
    const kept = readFileSync(index);
    assert.ok(kept.subarray(0, before.length).equals(before), "bytes before the fragment were not kept");
    assert.equal(kept.includes(torn), false, "torn fragment was kept");
    const second = openCountingClosedEffects(built.dir, 1);
    try {
      assert.equal(second.reads, 0, `reopen read closed effects (reads ${second.reads})`);
      assert.equal(second.ledger.hasPrimaryEffect(ALLOW), true);
      assertStampBound(built.dir);
      const lines = readFileSync(index, "utf8").split("\n");
      const effect = lines.find((line) => {
        try {
          const row = JSON.parse(line) as { ref?: string; kind?: string };
          return row.ref === ALLOW && row.kind === "effect";
        } catch {
          return false;
        }
      });
      assert.ok(effect, "repaired effect line does not parse on its own");
    } finally {
      second.ledger.close();
    }
    const runtime = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    try {
      await appendTestRecord(runtime, signedDeny(77));
      const text = readFileSync(index, "utf8");
      assert.equal(text.includes(torn), false, "torn fragment came back");
      const lines = text.split("\n");
      const effect = lines.find((line) => {
        try {
          const row = JSON.parse(line) as { ref?: string; kind?: string };
          return row.ref === ALLOW && row.kind === "effect";
        } catch {
          return false;
        }
      });
      const deny = lines.find((line) => {
        try {
          const row = JSON.parse(line) as { ref?: string };
          return row.ref === "rotate-77";
        } catch {
          return false;
        }
      });
      assert.ok(effect, "repaired effect line does not parse on its own");
      assert.ok(deny, "runtime append did not write its own line");
    } finally {
      runtime.close();
    }
  });

  it("cuts a torn index fragment on open so the next call still verifies", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-idx-torn-"));
    const now = clockFrom(1_700_000_000_000);
    await runCalls(
      dir,
      [
        { tool: "memory.get", ref: "r1" },
        { tool: "memory.get", ref: "r2" },
      ],
      now,
    );
    const clean = await verifyLedger(dir);
    assert.equal(clean.ok, true, JSON.stringify(clean.problems));
    appendFileSync(indexFile(dir), TORN_FRAGMENT, "utf8");
    await runCalls(dir, [{ tool: "memory.get", ref: "r3" }], now);
    const verified = await verifyLedger(dir);
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
    assert.equal(
      verified.problems.some((problem) => problem.includes("not JSON")),
      false,
      JSON.stringify(verified.problems),
    );
    assertJsonLines(dir);
    assert.equal(readFileSync(indexFile(dir), "utf8").includes(TORN_FRAGMENT), false, "torn fragment was kept");
  });

  it("keeps a complete effect line that is only missing its newline", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-idx-nl-"));
    await runCalls(dir, [{ tool: "memory.get", ref: "eff" }], clockFrom(1_700_000_000_000));
    // The piece no longer holds the effect, so the open cannot write this line again.
    // hasPrimaryEffect is then true only because the index line itself was kept.
    removeEffectRow(dir, "eff");
    const index = indexFile(dir);
    const original = readFileSync(index);
    assert.equal(original[original.length - 1], 0x0a, "index does not end with a newline");
    const lastNl = original.lastIndexOf(0x0a, original.length - 2);
    const last = original.subarray(lastNl + 1, original.length - 1).toString("utf8");
    const row = JSON.parse(last) as { ref?: string; kind?: string };
    assert.equal(row.kind, "effect");
    assert.equal(row.ref, "eff");
    writeFileSync(index, original.subarray(0, original.length - 1));
    const opened = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    try {
      assert.equal(opened.hasPrimaryEffect("eff"), true, "hasPrimaryEffect did not come from the index line");
      const after = readFileSync(index);
      assert.equal(after[after.length - 1], 0x0a, "the newline was not put back");
      assert.ok(after.equals(original), "the effect line was not kept");
    } finally {
      opened.close();
    }
  });

  it("truncates an unparseable index with no newline and rebuilds it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-idx-garbage-"));
    await runCalls(
      dir,
      [
        { tool: "memory.get", ref: "g1" },
        { tool: "memory.get", ref: "g2" },
      ],
      clockFrom(1_700_000_000_000),
    );
    const before = await verifyLedger(dir);
    assert.equal(before.ok, true, JSON.stringify(before.problems));
    const garbage = Buffer.from("not json at all");
    assert.equal(garbage.includes(0x0a), false, "the fixture has a newline");
    writeFileSync(indexFile(dir), garbage);
    const opened = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    opened.close();
    const rebuilt = readFileSync(indexFile(dir));
    assert.equal(rebuilt.includes(garbage), false, "unparseable bytes were kept");
    assertJsonLines(dir);
    const lines = readLedgerIndex(dir);
    assert.equal(decisionIndexCount(lines), 2);
    assert.equal(
      lines.some((line) => line.ref === "g1" && line.kind === "allow"),
      true,
    );
    assert.equal(
      lines.some((line) => line.ref === "g2" && line.kind === "allow"),
      true,
    );
    const verified = await verifyLedger(dir);
    assert.equal(verified.ok, true, JSON.stringify(verified.problems));
  });

  it("drops only the torn fragment and keeps the bytes before it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-idx-prefix-"));
    const now = clockFrom(1_700_000_000_000);
    await runCalls(
      dir,
      [
        { tool: "memory.get", ref: "r1" },
        { tool: "memory.get", ref: "r2" },
        { tool: "memory.put", ref: "nope" },
      ],
      now,
    );
    const index = indexFile(dir);
    const good = readFileSync(index);
    const lastNl = good.lastIndexOf(0x0a, good.length - 2);
    const last = JSON.parse(good.subarray(lastNl + 1, good.length - 1).toString("utf8")) as { kind?: string; ref?: string };
    assert.equal(last.kind, "deny", "the line before the fragment is not a decision");
    assert.equal(last.ref, "nope");
    appendFileSync(index, TORN_FRAGMENT, "utf8");
    const opened = new FileLedger(dir, { recordSigner: RECORD_SIGNER });
    opened.close();
    const after = readFileSync(index);
    assert.ok(after.subarray(0, good.length).equals(good), "bytes before the torn fragment are not a prefix");
    assert.equal(after.includes(TORN_FRAGMENT), false, "torn fragment was kept");
  });

  it("names the closed piece on a repaired effect line", async () => {
    const built = await closedStaleCrossPiece();
    const effect = pieceWith(built.dir, "effects", ALLOW);
    assert.ok(effect, "effect piece missing");
    assert.equal(effect!.closed, true, "effect piece was not closed");
    const opened = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1 });
    opened.close();
    const line = readLedgerIndex(built.dir).find((row) => row.ref === ALLOW && row.kind === "effect");
    assert.ok(line, "repair did not append an effect line");
    assert.equal(line!.piece, effect!.id);
    const active = listPieceFiles(built.dir).find((piece) => !piece.closed);
    assert.ok(active, "no active piece");
    assert.notEqual(effect!.id, active!.id, "effect piece is the active piece");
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
      const ledger = new FileLedger(built.dir, { recordSigner: RECORD_SIGNER, pieceMaxRows: 1, lockBeatMs: 60_000 });
      ledger.close();
    } finally {
      ledgerFs.readFileSync = orig;
    }
    assert.ok(first !== null && second !== null, `closed effects reads ${seen}`);
    assert.ok(second > first, `lock mtime did not move between pieces (${first} -> ${second})`);
  });
});
