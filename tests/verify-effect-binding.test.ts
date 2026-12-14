/**
 * Decision profile -04 §6.1 binds a normal row by hash, then by class.
 * MUST-DP-6 reads each record, row, receipt and checkpoint line for a repeated
 * member before parsing, and names an unknown member or a row outside the
 * extract's own window. MUST-DP-7 checks the extract against the decider,
 * channel and window the reader stated. Row order is not a requirement.
 */
import { strict as assert } from "node:assert";
import { generateKeyPairSync } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { canonical } from "@cedulon/core";
import { coseToHex, signCoseSign1 } from "@cedulon/cose";
import { signEffectExtract, type EffectExtractClaims, type EffectRow } from "@cedulon/effect-extract";
import { verifyLedger, type VerifyOptions, type VerifyResult } from "../packages/proxy/src/verify-ledger.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const goldenSrc = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden");
const fullSrc = join(root, "test-vectors", "v1", "valid-full", "ledger");
const denySrc = join(root, "test-vectors", "v1", "valid-deny-only", "ledger");

type Keys = { privateKeyPem: string; publicKeyPem: string };

function ed25519(): Keys {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function copyOf(dir: string): string {
  const to = join(mkdtempSync(join(tmpdir(), "verify-binding-")), "ledger");
  cpSync(dir, to, { recursive: true });
  return to;
}

function readLines(path: string): string[] {
  const text = readFileSync(path, "utf8");
  return text.split("\n");
}

function writeLines(path: string, lines: string[]): void {
  writeFileSync(path, lines.join("\n"));
}

type EffectLine = {
  row: EffectRow;
  witnessClass: "self" | "same-org" | "third-party";
  resultHash?: string;
  receipt?: { body: EffectExtractClaims };
  attestation?: { coseHex: string };
};

function effectsOf(dir: string): EffectLine[] {
  return readLines(join(dir, "effects.jsonl"))
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as EffectLine);
}

function writeEffects(dir: string, rows: unknown[]): void {
  writeFileSync(join(dir, "effects.jsonl"), `${rows.map((row) => JSON.stringify(row)).join("\n")}\n`);
}

/** The same value twice, so a parser that keeps the last value still sees the original line. */
function repeatMember(line: string, member: string): string {
  const needle = `"${member}":`;
  const at = line.indexOf(needle);
  if (at < 0) throw new Error(`no member ${member}`);
  return `${line.slice(0, at)}${needle}null,${line.slice(at)}`;
}

function cleanRow(row: EffectRow, patch: Partial<EffectRow> = {}): EffectRow {
  const next = { ...row, ...patch };
  return {
    ref: next.ref,
    effectHash: next.effectHash,
    effectClass: next.effectClass,
    timestampMs: next.timestampMs,
    ...(next.actor !== undefined ? { actor: next.actor } : {}),
  };
}

function resign(
  effect: EffectLine,
  keys: Keys,
  rowPatch: Partial<EffectRow> = {},
  bodyPatch: Partial<EffectExtractClaims> = {},
): EffectLine {
  const row = cleanRow(effect.row, rowPatch);
  const body: EffectExtractClaims = {
    deciderId: "verax-proxy",
    channelId: "verax-body",
    windowStartMs: row.timestampMs,
    windowEndMs: row.timestampMs + 1,
    effects: [row],
    ...bodyPatch,
  };
  const receipt = signEffectExtract(body, keys.privateKeyPem, keys.publicKeyPem);
  if (effect.witnessClass === "third-party") {
    return { row, witnessClass: "third-party", resultHash: effect.resultHash, receipt };
  }
  const payload = Buffer.from(
    canonical({
      ref: row.ref,
      effectHash: row.effectHash,
      witnessClass: effect.witnessClass,
      resultHash: effect.resultHash ?? null,
    }),
    "utf8",
  );
  return {
    row,
    witnessClass: effect.witnessClass,
    resultHash: effect.resultHash,
    receipt,
    attestation: { coseHex: coseToHex(signCoseSign1(payload, keys.privateKeyPem, "application/json")) },
  };
}

function coveringWindow(rows: readonly EffectLine[]): { startMs: number; endMs: number } {
  let startMs = Infinity;
  let endMs = -Infinity;
  for (const row of rows) {
    const body = row.receipt?.body;
    if (!body) continue;
    if (body.windowStartMs < startMs) startMs = body.windowStartMs;
    if (body.windowEndMs > endMs) endMs = body.windowEndMs;
  }
  return { startMs, endMs };
}

const stated = (rows: readonly EffectLine[], deciderId = "verax-proxy", channelId = "verax-body"): VerifyOptions => ({
  deciderId,
  channelId,
  auditWindow: coveringWindow(rows),
});

function codes(r: VerifyResult): string[] {
  return r.conditions.map((c) => c.code);
}

async function cli(args: string[]): Promise<{ code: number; text: string }> {
  const lines: string[] = [];
  const code = await runVerify(args, (s) => lines.push(s));
  return { code, text: lines.join("\n") };
}

describe("effect class of a normal row", () => {
  const keys = ed25519();

  it("a row re-signed with the same hash and a different class is effect-class-mismatch, and is not bound", async () => {
    const dir = copyOf(fullSrc);
    const rows = effectsOf(dir);
    assert.equal(rows.length, 5);
    const changed = rows.map((row, i) => resign(row, keys, i === 0 ? { effectClass: "other.tool" } : {}));
    writeEffects(dir, changed);
    const r = await verifyLedger(dir, { witnessPublicKeyPem: keys.publicKeyPem });
    assert.equal(r.ok, false);
    assert.deepEqual(
      r.problems.filter((p) => p.startsWith("effect-class-mismatch:") || p.startsWith("effect hash")),
      [`effect-class-mismatch: ${rows[0]!.row.ref}`],
    );
    assert.equal(r.effectsBound, 4);
    assert.equal(r.effects, 5);
  });

  it("the same row re-signed with its own class stays bound", async () => {
    const dir = copyOf(fullSrc);
    const rows = effectsOf(dir);
    writeEffects(dir, rows.map((row) => resign(row, keys)));
    const r = await verifyLedger(dir, { witnessPublicKeyPem: keys.publicKeyPem });
    assert.equal(r.ok, true, r.problems.join("\n"));
    assert.equal(r.effectsBound, 5);
    assert.equal(r.problems.some((p) => p.startsWith("effect-class-mismatch:")), false);
  });

  it("a row that differs in hash and class is named for the hash, which is compared first", async () => {
    const dir = copyOf(goldenSrc);
    const rows = effectsOf(dir);
    const keysG = ed25519();
    writeEffects(
      dir,
      rows.map((row, i) =>
        resign(row, keysG, i === 0 ? { effectClass: "other.tool", effectHash: "ab".repeat(32) } : {}),
      ),
    );
    const r = await verifyLedger(dir, { effectPublicKeyPem: keysG.publicKeyPem });
    assert.deepEqual(r.problems, ["effect hash does not match its decision: ref n1"]);
    assert.equal(r.effectsBound, 3);
  });

  it("a third-party row is held to the same class comparison", async () => {
    const dir = copyOf(goldenSrc);
    const rows = effectsOf(dir).filter((row) => !row.row.effectClass.endsWith(":threw"));
    const party = ed25519();
    const asParty = (row: EffectLine, patch?: Partial<EffectRow>) =>
      resign({ ...row, witnessClass: "third-party" }, party, patch);
    const accepted = copyOf(goldenSrc);
    writeEffects(accepted, rows.map((row) => asParty(row)));
    const ok = await verifyLedger(accepted, { thirdPartyPublicKeyPems: [party.publicKeyPem] });
    assert.equal(ok.ok, true, ok.problems.join("\n"));
    assert.equal(ok.effectsBound, 3);

    writeEffects(dir, rows.map((row, i) => asParty(row, i === 0 ? { effectClass: "other.tool" } : {})));
    const r = await verifyLedger(dir, { thirdPartyPublicKeyPems: [party.publicKeyPem] });
    assert.equal(r.ok, false);
    assert.ok(r.problems.includes("effect-class-mismatch: n1"), r.problems.join("\n"));
    assert.equal(r.effectsBound, 2);
  });
});

describe("repeated member names", () => {
  it("an effect line with deciderId twice is json-duplicate-key and is not verified", async () => {
    const dir = copyOf(goldenSrc);
    const path = join(dir, "effects.jsonl");
    const lines = readLines(path);
    const at = lines.findIndex((line) => line.includes('"deciderId"'));
    lines[at] = repeatMember(lines[at]!, "deciderId");
    writeLines(path, lines);
    const r = await verifyLedger(dir);
    assert.equal(r.ok, false);
    assert.ok(r.problems.includes(`json-duplicate-key: ${path} line ${at + 1}`), r.problems.join("\n"));
    assert.equal(r.effectsBound, 3);
  });

  it("the same effect line without the repeated member verifies", async () => {
    const r = await verifyLedger(goldenSrc);
    assert.equal(r.ok, true, r.problems.join("\n"));
    assert.equal(r.problems.some((p) => p.startsWith("json-duplicate-key:")), false);
    assert.equal(r.effectsBound, 4);
  });

  it("a decision line, an inputs line and a checkpoint line with a repeated member are refused the same way", async () => {
    const decisionDir = copyOf(goldenSrc);
    const decisions = join(decisionDir, "decisions.jsonl");
    const decisionLines = readLines(decisions);
    const decisionAt = decisionLines.findIndex((line) => line.includes('"publicKeyPem"'));
    decisionLines[decisionAt] = repeatMember(decisionLines[decisionAt]!, "publicKeyPem");
    writeLines(decisions, decisionLines);
    const decision = await verifyLedger(decisionDir);
    assert.ok(
      decision.problems.includes(`json-duplicate-key: ${decisions} line ${decisionAt + 1}`),
      decision.problems.join("\n"),
    );

    const inputsDir = copyOf(goldenSrc);
    const inputs = join(inputsDir, "inputs.jsonl");
    const inputLines = readLines(inputs);
    const inputAt = inputLines.findIndex((line) => line.includes('"ref"'));
    inputLines[inputAt] = repeatMember(inputLines[inputAt]!, "ref");
    writeLines(inputs, inputLines);
    const input = await verifyLedger(inputsDir);
    assert.ok(input.problems.includes(`json-duplicate-key: ${inputs} line ${inputAt + 1}`), input.problems.join("\n"));

    const checkpointDir = copyOf(fullSrc);
    const checkpoints = join(checkpointDir, "checkpoints.jsonl");
    const checkpointLines = readLines(checkpoints);
    const checkpointAt = checkpointLines.findIndex((line) => line.includes('"publicKeyPem"'));
    checkpointLines[checkpointAt] = repeatMember(checkpointLines[checkpointAt]!, "publicKeyPem");
    writeLines(checkpoints, checkpointLines);
    const checkpoint = await verifyLedger(checkpointDir);
    assert.ok(
      checkpoint.problems.includes(`json-duplicate-key: ${checkpoints} line ${checkpointAt + 1}`),
      checkpoint.problems.join("\n"),
    );

    const plain = await verifyLedger(fullSrc);
    assert.equal(plain.ok, true, plain.problems.join("\n"));
    assert.equal(plain.problems.some((p) => p.startsWith("json-duplicate-key:")), false);
  });
});

describe("unknown members and a row outside the extract window", () => {
  it("an unknown member on the extract body is unknown-effect-field-<name>", async () => {
    const dir = copyOf(goldenSrc);
    const rows = effectsOf(dir);
    (rows[0]!.receipt!.body as EffectExtractClaims & { note?: string }).note = "x";
    writeEffects(dir, rows);
    const r = await verifyLedger(dir);
    assert.equal(r.ok, false);
    assert.ok(r.problems.includes("unknown-effect-field-note: ref n1"), r.problems.join("\n"));
    assert.equal(r.effectsBound, 3);
  });

  it("an unknown member on a row is unknown-effect-field-<name>", async () => {
    const dir = copyOf(goldenSrc);
    const rows = effectsOf(dir);
    (rows[0]!.receipt!.body.effects[0] as EffectRow & { extra?: string }).extra = "x";
    writeEffects(dir, rows);
    const r = await verifyLedger(dir);
    assert.equal(r.ok, false);
    assert.ok(r.problems.includes("unknown-effect-field-extra: ref n1"), r.problems.join("\n"));
  });

  it("a row whose timestamp falls outside the extract window is effect-outside-window", async () => {
    const dir = copyOf(goldenSrc);
    const rows = effectsOf(dir);
    const body = rows[0]!.receipt!.body;
    body.effects[0]!.timestampMs = body.windowEndMs;
    writeEffects(dir, rows);
    const r = await verifyLedger(dir);
    assert.equal(r.ok, false);
    assert.ok(r.problems.includes("effect-outside-window: ref n1"), r.problems.join("\n"));
    assert.equal(r.problems.some((p) => p.startsWith("effect attestation does not cover")), false);
  });

  it("the same extracts, with the members the profile names and the row inside the window, verify", async () => {
    const r = await verifyLedger(goldenSrc);
    assert.equal(r.ok, true, r.problems.join("\n"));
    assert.equal(r.effectsBound, 4);
    assert.equal(
      r.problems.some((p) => p.startsWith("unknown-effect-field-") || p.startsWith("effect-outside-window")),
      false,
    );
  });

  it("a third-party receipt with an unknown member is named the same way", async () => {
    const dir = copyOf(goldenSrc);
    const party = ed25519();
    const rows = effectsOf(dir)
      .filter((row) => !row.row.effectClass.endsWith(":threw"))
      .map((row) => resign({ ...row, witnessClass: "third-party" }, party));
    (rows[0]!.receipt!.body as EffectExtractClaims & { note?: string }).note = "x";
    writeEffects(dir, rows);
    const r = await verifyLedger(dir, { thirdPartyPublicKeyPems: [party.publicKeyPem] });
    assert.ok(r.problems.includes("unknown-effect-field-note: ref n1"), r.problems.join("\n"));
    assert.equal(r.effectsBound, 2);
  });
});

describe("row order", () => {
  it("reversing effect rows still verifies: a row is matched to its decision by reference", async () => {
    for (const src of [goldenSrc, fullSrc]) {
      const before = await verifyLedger(src);
      const dir = copyOf(src);
      const path = join(dir, "effects.jsonl");
      const lines = readLines(path).filter((line) => line !== "");
      writeLines(path, [...lines].reverse().concat(""));
      const after = await verifyLedger(dir);
      assert.equal(after.ok, before.ok, after.problems.join("\n"));
      assert.deepEqual(after.problems, before.problems);
      assert.equal(after.effectsBound, before.effectsBound);
      assert.equal(before.ok, true);
    }
  });
});

describe("extract scope", () => {
  const keys = ed25519();

  function resigned(deciderId = "verax-proxy", channelId = "verax-body"): { dir: string; rows: EffectLine[] } {
    const dir = copyOf(goldenSrc);
    const rows = effectsOf(dir).map((row) => resign(row, keys, {}, { deciderId, channelId }));
    writeEffects(dir, rows);
    return { dir, rows };
  }

  it("an extract re-signed for another decider and channel is extract-scope-mismatch and is not reconciled", async () => {
    const { dir, rows } = resigned("another-decider", "another-channel");
    const r = await verifyLedger(dir, {
      effectPublicKeyPem: keys.publicKeyPem,
      ...stated(rows, "verax-proxy", "verax-body"),
    });
    assert.equal(r.ok, false);
    assert.equal(r.effectsBound, 0);
    assert.deepEqual(
      r.problems.filter((p) => p.startsWith("extract-scope-mismatch:")),
      rows.map((_, i) => `extract-scope-mismatch: line ${i + 1}`),
    );
  });

  it("the same extracts, with the decider, channel and a window they lie inside, are bound", async () => {
    const { dir, rows } = resigned();
    const window = coveringWindow(rows);
    const r = await verifyLedger(dir, { effectPublicKeyPem: keys.publicKeyPem, ...stated(rows) });
    assert.equal(r.ok, true, r.problems.join("\n"));
    assert.equal(r.effectsBound, 4);
    assert.equal(r.problems.some((p) => p.startsWith("extract-scope-mismatch:")), false);
    assert.equal(codes(r).includes("unstated-audit-scope"), false);
    assert.equal(codes(r).includes("unstated-audit-window"), false);
    assert.ok(codes(r).includes("single-row-extracts-only"));
    assert.ok(window.endMs - window.startMs > rows.length);
  });

  it("a per-row window outside the stated window is extract-scope-mismatch; one that lies inside is in scope", async () => {
    const { dir, rows } = resigned();
    const outside = await verifyLedger(dir, {
      effectPublicKeyPem: keys.publicKeyPem,
      deciderId: "verax-proxy",
      channelId: "verax-body",
      auditWindow: { startMs: rows[0]!.row.timestampMs, endMs: rows[0]!.row.timestampMs + 1 },
    });
    assert.equal(outside.effectsBound, 1);
    assert.ok(outside.problems.includes("extract-scope-mismatch: line 2"), outside.problems.join("\n"));
    const inside = await verifyLedger(dir, { effectPublicKeyPem: keys.publicKeyPem, ...stated(rows) });
    assert.equal(inside.ok, true, inside.problems.join("\n"));
    assert.equal(inside.effectsBound, 4);
  });

  it("valid-full's five 1 ms rows lie inside a window 126 ms wide, and the period stays single-row-extracts-only", async () => {
    const dir = copyOf(fullSrc);
    const rows = effectsOf(dir);
    const window = coveringWindow(rows);
    assert.equal(window.endMs - window.startMs, 126);
    assert.equal(rows.length, 5);
    const r = await verifyLedger(dir, {
      ...stated(rows),
      publicKeyPem: readFileSync(join(root, "test-vectors", "v1", "valid-full", "pins", "record-key.pem"), "utf8"),
      witnessPublicKeyPem: readFileSync(join(root, "test-vectors", "v1", "valid-full", "pins", "witness-key.pem"), "utf8"),
      checkpointPublicKeyPem: readFileSync(join(root, "test-vectors", "v1", "valid-full", "pins", "witness-key.pem"), "utf8"),
    });
    assert.equal(r.ok, true, r.problems.join("\n"));
    assert.equal(r.effectsBound, 5);
    assert.ok(codes(r).includes("single-row-extracts-only"));
    assert.equal(codes(r).includes("unstated-audit-window"), false);
  });

  it("the record's decider is not the extract's deciderId: --decider compares the extract", async () => {
    const dir = copyOf(fullSrc);
    const pins = join(root, "test-vectors", "v1", "valid-full", "pins");
    const opts = {
      publicKeyPem: readFileSync(join(pins, "record-key.pem"), "utf8"),
      witnessPublicKeyPem: readFileSync(join(pins, "witness-key.pem"), "utf8"),
      checkpointPublicKeyPem: readFileSync(join(pins, "witness-key.pem"), "utf8"),
    };
    const rows = effectsOf(dir);
    const asOperator = await verifyLedger(dir, { ...opts, ...stated(rows, "verax-operator", "verax-body") });
    assert.equal(asOperator.ok, false);
    assert.ok(asOperator.problems.some((p) => p.startsWith("extract-scope-mismatch:")), asOperator.problems.join("\n"));
    const asExtract = await verifyLedger(dir, { ...opts, ...stated(rows, "verax-proxy", "verax-body") });
    assert.equal(asExtract.ok, true, asExtract.problems.join("\n"));
    assert.equal(asExtract.effectsBound, 5);
  });

  it("when the decider, channel or window was not stated, the guarantee is conditional and the rows still bind", async () => {
    const { dir } = resigned();
    const r = await verifyLedger(dir, { effectPublicKeyPem: keys.publicKeyPem });
    assert.equal(r.ok, true, r.problems.join("\n"));
    assert.equal(r.effectsBound, 4);
    assert.equal(r.guarantee, "conditional");
    const scope = r.conditions.find((c) => c.code === "unstated-audit-scope");
    const window = r.conditions.find((c) => c.code === "unstated-audit-window");
    assert.equal(scope?.detail, "the Decider and the channel were not stated");
    assert.equal(window?.detail, "the audit window was not stated");

    const channelOnly = await verifyLedger(dir, { effectPublicKeyPem: keys.publicKeyPem, channelId: "verax-body" });
    assert.equal(channelOnly.ok, true, channelOnly.problems.join("\n"));
    assert.equal(
      channelOnly.conditions.find((c) => c.code === "unstated-audit-scope")?.detail,
      "the Decider was not stated",
    );
    assert.ok(codes(channelOnly).includes("unstated-audit-window"));
  });

  it("a third-party receipt is checked against the same stated scope", async () => {
    const party = ed25519();
    const dir = copyOf(goldenSrc);
    const rows = effectsOf(dir)
      .filter((row) => !row.row.effectClass.endsWith(":threw"))
      .map((row, i) =>
        resign({ ...row, witnessClass: "third-party" }, party, {}, i === 0 ? { deciderId: "another-decider" } : {}),
      );
    writeEffects(dir, rows);
    const opts: VerifyOptions = {
      thirdPartyPublicKeyPems: [party.publicKeyPem],
      ...stated(rows, "verax-proxy", "verax-body"),
    };
    const r = await verifyLedger(dir, opts);
    assert.equal(r.ok, false);
    assert.ok(r.problems.includes("extract-scope-mismatch: line 1"), r.problems.join("\n"));
    assert.equal(r.effectsBound, 2);
    const acceptedDir = copyOf(goldenSrc);
    const matched = effectsOf(goldenSrc)
      .filter((row) => !row.row.effectClass.endsWith(":threw"))
      .map((row) => resign({ ...row, witnessClass: "third-party" }, party));
    writeEffects(acceptedDir, matched);
    const ok = await verifyLedger(acceptedDir, {
      thirdPartyPublicKeyPems: [party.publicKeyPem],
      ...stated(matched),
    });
    assert.equal(ok.ok, true, ok.problems.join("\n"));
    assert.equal(ok.effectsBound, 3);
  });

  it("a ledger with no attested allow stays unconditional, stated or not", async () => {
    const plain = await verifyLedger(denySrc);
    assert.equal(plain.guarantee, "unconditional");
    assert.deepEqual(plain.conditions, []);
    assert.equal(plain.ok, true, plain.problems.join("\n"));
    const withScope = await verifyLedger(denySrc, {
      deciderId: "another-decider",
      channelId: "another-channel",
      auditWindow: { startMs: 0, endMs: 1 },
    });
    assert.equal(withScope.guarantee, "unconditional");
    assert.deepEqual(withScope.conditions, []);
    assert.deepEqual(withScope.problems, plain.problems);
    assert.equal(withScope.ok, true);
  });

  it("verify takes --decider, --channel and --window, and refuses a window that does not end after it starts", async () => {
    const dir = copyOf(goldenSrc);
    const accepted = await cli([dir, "--decider", "verax-proxy", "--channel", "verax-body", "--window", "20/101"]);
    assert.equal(accepted.code, 0, accepted.text);
    assert.doesNotMatch(accepted.text, /unstated-audit-scope/);
    assert.doesNotMatch(accepted.text, /unstated-audit-window/);
    assert.match(accepted.text, /single-row-extracts-only/);
    assert.equal(accepted.text.split("\n").at(-1)?.startsWith("VERIFIED"), true);
    const narrow = await cli([dir, "--decider", "verax-proxy", "--channel", "verax-body", "--window", "20/21"]);
    assert.equal(narrow.code, 1, narrow.text);
    assert.match(narrow.text, /extract-scope-mismatch: line 2/);

    const missing = await cli([dir, "--decider"]);
    assert.equal(missing.code, 1);
    assert.equal(missing.text, "verify: --decider needs the decider id");
    const bad = await cli([dir, "--window", "20"]);
    assert.equal(bad.code, 1);
    assert.equal(bad.text, "verify: --window needs <startMs>/<endMs>, and the end must be after the start");
    const backwards = await cli([dir, "--window", "20/20"]);
    assert.equal(backwards.code, 1);
    assert.equal(backwards.text, "verify: --window needs <startMs>/<endMs>, and the end must be after the start");
  });
});
