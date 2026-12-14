import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { FileLedger, verifyLedger, type VerifyResult } from "@verax-ai/proxy";
import { createBodyServices } from "../packages/body/src/wiring.ts";
import { problemClass } from "../packages/body/src/report-cli.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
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
 * The body's own writer. `pieceMaxRows` / `pieceMaxBytes` are set after open,
 * the same way a test forces a rotation. A call with no scope is refused and
 * writes no effect row.
 */
function writerBody(dir: string, limits: { pieceMaxRows?: number; pieceMaxBytes?: number } = {}) {
  const body = testKeys();
  let clock = 0;
  let n = 0;
  const services = createBodyServices({
    stateDir: dir,
    policyFile,
    recordSigner: body,
    effectSigner: body,
    now: () => (clock += 1000),
    nonce: () => `ref-${(n += 1)}`,
  });
  if (limits.pieceMaxRows !== undefined) services.ledger.pieceMaxRows = limits.pieceMaxRows;
  if (limits.pieceMaxBytes !== undefined) services.ledger.pieceMaxBytes = limits.pieceMaxBytes;
  const call = (scopes: Set<string>) =>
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
    async refuse(): Promise<void> {
      assert.equal((await call(new Set())).isError, true);
    },
    async allow(): Promise<void> {
      assert.equal((await call(new Set(["verax:memory"]))).isError, false);
    },
  };
}

async function verifyClosed(dir: string, publicKeyPem: string): Promise<VerifyResult> {
  return verifyLedger(dir, { publicKeyPem });
}

function assertNoMissingPiece(result: VerifyResult): void {
  const missing = result.problems.filter((problem) => problem.startsWith("missing piece"));
  assert.deepEqual(missing, [], result.problems.join("\n"));
}

describe("deny-only first piece names an empty effects file", () => {
  async function threeRefuses(limits: { pieceMaxRows?: number; pieceMaxBytes?: number }): Promise<void> {
    const dir = mkdtempSync(join(tmpdir(), "verax-legacy-effects-"));
    const writer = writerBody(dir, limits);
    try {
      await writer.refuse();
      await writer.refuse();
      await writer.refuse();
    } finally {
      writer.services.ledger.close();
    }
    const effects = join(dir, "effects.jsonl");
    assert.equal(existsSync(effects), true);
    assert.equal(readFileSync(effects, "utf8"), "");
    const result = await verifyClosed(dir, writer.body.publicKeyPem);
    assert.equal(result.ok, true, result.problems.join("\n"));
    assertNoMissingPiece(result);
  }

  it("three refuses with pieceMaxRows 1 leave an empty root effects.jsonl and verify", async () => {
    await threeRefuses({ pieceMaxRows: 1 });
  });

  it("three refuses with pieceMaxRows 2 leave an empty root effects.jsonl and verify", async () => {
    await threeRefuses({ pieceMaxRows: 2 });
  });

  it("three refuses that rotate on the byte limit leave an empty root effects.jsonl and verify", async () => {
    await threeRefuses({ pieceMaxBytes: 1 });
  });

  it("three refuses under the row limit do not create effects.jsonl and still verify", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-legacy-norotate-"));
    const writer = writerBody(dir, { pieceMaxRows: 4 });
    try {
      await writer.refuse();
      await writer.refuse();
      await writer.refuse();
    } finally {
      writer.services.ledger.close();
    }
    assert.equal(existsSync(join(dir, "effects.jsonl")), false);
    assert.equal(existsSync(join(dir, "ledger-manifest.json")), false);
    const result = await verifyClosed(dir, writer.body.publicKeyPem);
    assert.equal(result.ok, true, result.problems.join("\n"));
    assertNoMissingPiece(result);
  });

  it("reopening a ledger does not recreate a deleted active effects.jsonl", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-legacy-reopen-"));
    const writer = writerBody(dir, { pieceMaxRows: 1 });
    try {
      await writer.refuse();
    } finally {
      writer.services.ledger.close();
    }
    const manifest = JSON.parse(readFileSync(join(dir, "ledger-manifest.json"), "utf8")) as {
      pieces: { closed: boolean; effects: string }[];
    };
    const active = manifest.pieces.find((piece) => piece.closed === false);
    assert.ok(active, "manifest has an open piece");
    const activeEffects = join(dir, active.effects);
    assert.equal(existsSync(activeEffects), true);
    unlinkSync(activeEffects);
    const reopened = new FileLedger(dir);
    try {
      assert.equal(existsSync(activeEffects), false);
    } finally {
      reopened.close();
    }
    const result = await verifyClosed(dir, writer.body.publicKeyPem);
    assert.equal(result.ok, false);
    assert.ok(result.problems.includes(`missing piece: ${active.effects}`), result.problems.join("\n"));
  });

  it("an allow before any rotation writes its effect row to the root file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-legacy-allow-"));
    const writer = writerBody(dir);
    try {
      await writer.allow();
    } finally {
      writer.services.ledger.close();
    }
    const text = readFileSync(join(dir, "effects.jsonl"), "utf8");
    assert.match(text, /memory\.put/);
    assert.equal(existsSync(join(dir, "ledger-manifest.json")), false);
  });
});

/**
 * Lines in the shape the verifier emits. `unknown-effect-field-` keeps the
 * member name out of the class label; the other prefixes still need a
 * space, a colon, or the end of the string.
 */
const REPORT_LINES: readonly (readonly [string, string])[] = [
  ["effect-class-mismatch: allow-1", "effect-class-mismatch"],
  ["json-duplicate-key: decisions.jsonl line 2", "json-duplicate-key"],
  ["effect-outside-window: ref n1", "effect-outside-window"],
  ["unknown-effect-field-note: ref n1", "unknown-effect-field-"],
  ["unknown-effect-field-extra: ref n1", "unknown-effect-field-"],
  ["extract-scope-mismatch: line 4", "extract-scope-mismatch"],
  ["checkpoint-epoch-gap: checkpoint 2", "checkpoint-epoch-gap"],
  ["checkpoint-epoch-equivocation: epoch 0", "checkpoint-epoch-equivocation"],
  ["independence-statement-unreadable: statement.json", "independence-statement-unreadable"],
  ["independence-statement-key-not-third-party: ab", "independence-statement-key-not-third-party"],
  ["checkpoint epochs could not be checked: not a number", "checkpoint epochs could not be checked"],
  ["guarantee-conditional: single-row-extracts-only", "guarantee-conditional"],
];

describe("verax report classes for the prefixes parts 1 to 3 added", () => {
  it("classifies each new problem line under its own class", () => {
    for (const [line, cls] of REPORT_LINES) {
      assert.equal(problemClass(line), cls, line);
    }
    const labels = new Set(REPORT_LINES.map(([, cls]) => cls));
    assert.equal(labels.size, 11);
    assert.equal(problemClass("unknown-effect-field-note: ref n1").includes("note"), false);
    assert.equal(problemClass("effect-class-mismatchEXTRA"), "unclassified");
    assert.equal(problemClass("json-duplicate-keyextra"), "unclassified");
    assert.equal(problemClass("guarantee-conditionalEXTRA"), "unclassified");
    assert.equal(problemClass("unknown-effect-field"), "unclassified");
  });
});
