import { strict as assert } from "node:assert";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
 * 0.1.2 through 0.13.0 kept an index whose decision count matched the pieces.
 * An index one of those versions rebuilt can say hasEffect false for an allow
 * whose effect sits in a later closed piece. These tests open that index.
 *
 * rebuildIndex is the only open path that reads inputs.jsonl (one read per
 * piece, including a missing file). A count of those reads is the rebuild
 * counter: the second open of a stamped ledger reads none.
 */

const STAMP = "index-format.json";
const HOLD = "hold-cross";
const ALLOW = "allow-cross";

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

function filler(i: number, prev: string | null): SignedDecisionRecord {
  return {
    claims: {
      decider: "verax-proxy",
      subject: "memory.get",
      requestHash: "00".repeat(32),
      policyHash: "00".repeat(32),
      inputsHash: "00".repeat(32),
      decision: "allow",
      reasonCode: "allow",
      ref: `filler-${i}`,
      effectClass: "memory.get",
      effectHash: "11".repeat(32),
      timestampMs: 1_700_000_000_000 + i,
      nonce: `filler-n-${i}`,
      prevRecordHash: prev,
    },
    publicKeyPem: RECORD_SIGNER.publicKeyPem,
    encoding: "cose",
    coseHex: "ab".repeat(64),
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
};

/** The cross-piece allow from approval-release.test.ts, closed, then left as 0.12.0 would have indexed it. */
async function closedStaleCrossPiece(): Promise<Built> {
  const dir = mkdtempSync(join(tmpdir(), "verax-idx-fmt-"));
  const ran = { n: 0 };
  const inner = async (): Promise<ToolResult> => {
    ran.n += 1;
    return { content: [{ type: "text", text: "ok" }], isError: false };
  };
  const policy = loadPolicy(MEMORY_POLICY);
  const ledger = new FileLedger(dir, { pieceMaxRows: 1 });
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
    await ledger.appendDecisionChained((prev) =>
      signDecisionRecord(
        {
          decider: "verax-proxy",
          subject: filler(1, prev).claims.subject,
          requestHash: "00".repeat(32),
          policyHash: "00".repeat(32),
          inputsHash: "00".repeat(32),
          decision: "allow",
          reasonCode: "allow",
          ref: "filler-1",
          effectHash: "11".repeat(32),
          effectClass: "memory.get",
          timestampMs: 1_700_000_000_001,
          nonce: "filler-n-1",
          prevRecordHash: prev,
        },
        RECORD_SIGNER.privateKeyPem,
        RECORD_SIGNER.publicKeyPem,
      ),
    );
    const allowPiece = pieceWith(dir, "decisions", ALLOW);
    const effectPiece = pieceWith(dir, "effects", ALLOW);
    assert.ok(allowPiece && effectPiece, "allow or effect piece missing");
    assert.notEqual(allowPiece!.id, effectPiece!.id, "effect stayed in the allow's piece");
    assert.equal(effectPiece!.closed, true, "effect piece was not closed");
    assert.equal(ledger.hasPrimaryEffect(ALLOW), true);
  } finally {
    ledger.close();
  }
  leaveIndexAs012(dir, ALLOW);
  assertCountKeepsIndex(dir);
  return { dir, call, policy, ran, inner };
}

/**
 * The allow's row says it has no effect, and there is no effect line for it.
 * The decision count still matches, which is why 0.13.0 kept this index.
 * The stamp, if a previous open wrote one, is removed so the next open is the first.
 */
function leaveIndexAs012(dir: string, ref: string): void {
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

function openCountingInputs(dir: string): { ledger: FileLedger; inputsReads: number } {
  const orig = ledgerFs.readFileSync.bind(ledgerFs);
  let inputsReads = 0;
  ledgerFs.readFileSync = ((path: Parameters<typeof orig>[0], ...rest: unknown[]) => {
    const name = String(path).replaceAll("\\", "/");
    if (name.endsWith("inputs.jsonl")) inputsReads += 1;
    return orig(path, ...(rest as []));
  }) as typeof ledgerFs.readFileSync;
  try {
    const ledger = new FileLedger(dir, { pieceMaxRows: 1 });
    return { ledger, inputsReads };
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

async function verifySnapshot(dir: string): Promise<{ code: number; verdict: string; text: string }> {
  let text = "";
  const code = await runVerify([dir], (s) => {
    text = s;
  });
  const verdict = text.trim().split("\n").at(-1) ?? "";
  return { code, verdict, text };
}

describe("index format: one rebuild of an older index", { concurrency: 1 }, () => {
  it("repairs a 0.12.0 index so the retry replays and the tool stays at one run", async () => {
    const built = await closedStaleCrossPiece();
    const again = new FileLedger(built.dir, { pieceMaxRows: 1 });
    try {
      const text = await retry(built, again);
      assert.equal(built.ran.n, 1, "retry ran the tool a second time");
      assert.match(text, /^allowed:allow-cross/);
    } finally {
      again.close();
    }
  });

  it("rebuilds that index once, and the second open reads no inputs file", async () => {
    const built = await closedStaleCrossPiece();
    const first = openCountingInputs(built.dir);
    first.ledger.close();
    assert.ok(
      first.inputsReads > 0,
      `first open did not rebuild (inputs.jsonl reads ${first.inputsReads})`,
    );
    const second = openCountingInputs(built.dir);
    try {
      assert.equal(second.inputsReads, 0, `second open rebuilt (inputs.jsonl reads ${second.inputsReads})`);
    } finally {
      second.ledger.close();
    }
  });

  it("writes the stamp on a fresh ledger, and the second open does not rebuild", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-idx-fresh-"));
    const first = new FileLedger(dir);
    first.close();
    const stampPath = join(dir, STAMP);
    assert.equal(existsSync(stampPath), true, "fresh ledger did not write index-format.json");
    const stamp = JSON.parse(readFileSync(stampPath, "utf8")) as { format?: unknown };
    assert.equal(stamp.format, 2);
    const second = openCountingInputs(dir);
    try {
      assert.equal(second.inputsReads, 0, `second open rebuilt (inputs.jsonl reads ${second.inputsReads})`);
    } finally {
      second.ledger.close();
    }
  });

  it("still replays when the stamp cannot be written", async () => {
    const built = await closedStaleCrossPiece();
    mkdirSync(join(built.dir, STAMP));
    let again: FileLedger | undefined;
    assert.doesNotThrow(() => {
      again = new FileLedger(built.dir, { pieceMaxRows: 1 });
    });
    assert.ok(again, "open did not return a ledger");
    try {
      const text = await retry(built, again!);
      assert.equal(built.ran.n, 1, "retry ran the tool a second time");
      assert.match(text, /^allowed:allow-cross/);
    } finally {
      again!.close();
    }
  });

  it("gives verax verify the same verdict before and after the one-time rebuild", async () => {
    const built = await closedStaleCrossPiece();
    const before = await verifySnapshot(built.dir);
    const opened = new FileLedger(built.dir, { pieceMaxRows: 1 });
    opened.close();
    const after = await verifySnapshot(built.dir);
    assert.equal(after.code, before.code, `${before.verdict} -> ${after.verdict}`);
    assert.equal(after.verdict, before.verdict);
    assert.equal(after.text, before.text);
    const stampPath = join(built.dir, STAMP);
    assert.equal(existsSync(stampPath), true, "rebuild did not run, so verify was not compared across a new index");
    const lines = readLedgerIndex(built.dir);
    const allow = lines.find((line) => line.ref === ALLOW && line.kind === "allow");
    assert.equal(allow?.hasEffect, true, "rebuilt index still says the allow has no effect");
  });
});
