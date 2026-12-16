/**
 * Decision profile -04, MUST-DP-9 (A.2): the witness signs effect extracts
 * under a key of its own. A ledger written across that change holds same-org
 * rows under the old shared key, which also signed its checkpoints, then rows
 * under the extract key. These tests build that ledger from the v1
 * `valid-full` vector: its records and record key stay, its five same-org
 * rows are signed again under keys this test holds, and one checkpoint over
 * every record is signed under the old key.
 */
import { strict as assert } from "node:assert";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { buildCheckpointClaims, signCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";
import type { EffectRow } from "@cedulon/effect-extract";
import { runVerify } from "../packages/body/src/verify-cli.ts";
import { sha256Canonical } from "../packages/proxy/src/hash.ts";
import { signEffectAttestation } from "../packages/proxy/src/ledger.ts";
import { verifyLedger, type VerifyOptions, type VerifyResult } from "../packages/proxy/src/verify-ledger.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const vector = join(root, "test-vectors", "v1", "valid-full");
const recordKeyPem = readFileSync(join(vector, "pins", "record-key.pem"), "utf8");

type Keys = { privateKeyPem: string; publicKeyPem: string };

function ed25519(): Keys {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function spki(pem: string): string {
  return createHash("sha256").update(createPublicKey(pem).export({ type: "spki", format: "der" })).digest("hex");
}

function jsonl(path: string): Record<string, unknown>[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function writeJsonl(path: string, rows: readonly unknown[]): void {
  writeFileSync(path, rows.map((row) => `${JSON.stringify(row)}\n`).join(""));
}

/** The old witness's one key: it signed checkpoints and effect rows. */
const shared = ed25519();
/** The witness's extract key after the change. */
const extract = ed25519();
/** A witness key that signed no checkpoint. */
const stranger = ed25519();

const refs = jsonl(join(vector, "ledger", "effects.jsonl")).map((e) => (e.row as { ref: string }).ref);
const records = jsonl(join(vector, "ledger", "decisions.jsonl")) as unknown as SignedDecisionRecord[];
const lastMs = Math.max(...records.map((r) => r.claims.timestampMs));

/** A `duplicate-effect` row for `ref`, as the writer shapes it, signed under `keys`. */
function duplicateRow(ref: string, keys: Keys, witnessClass: "same-org" | "self" = "same-org") {
  const row: EffectRow = {
    ref,
    effectHash: sha256Canonical({ refused: "duplicate-effect", ref }),
    effectClass: "duplicate-effect",
    timestampMs: lastMs,
  };
  return { row, witnessClass, ...signEffectAttestation(row, witnessClass, undefined, keys) };
}

/**
 * `valid-full` with same-org row i signed under `signers[i]`, `extra` rows
 * appended, and one checkpoint over every record under `checkpoint` (or no
 * checkpoint file).
 */
function ledger(signers: readonly Keys[], checkpoint: Keys | null, extra: readonly unknown[] = []): string {
  const dir = join(mkdtempSync(join(tmpdir(), "verify-witness-keys-")), "ledger");
  cpSync(join(vector, "ledger"), dir, { recursive: true });
  const effects = jsonl(join(dir, "effects.jsonl"));
  assert.equal(effects.length, signers.length);
  const signed = effects.map((e, i) => ({
    row: e.row,
    witnessClass: "same-org",
    ...(typeof e.resultHash === "string" ? { resultHash: e.resultHash } : {}),
    ...signEffectAttestation(e.row as EffectRow, "same-org", e.resultHash as string | undefined, signers[i]!),
  }));
  writeJsonl(join(dir, "effects.jsonl"), [...signed, ...extra]);
  rmSync(join(dir, "checkpoints.jsonl"), { force: true });
  if (checkpoint) {
    const times = records.map((r) => r.claims.timestampMs);
    const claims = buildCheckpointClaims(
      0,
      records,
      Math.min(...times),
      Math.max(...times) + 1,
      null,
      totalsFromDecisionRecords,
      (r) => decisionRecordHash(r),
    );
    writeJsonl(join(dir, "checkpoints.jsonl"), [signCheckpoint(claims, checkpoint.privateKeyPem, checkpoint.publicKeyPem)]);
  }
  return dir;
}

/** Three rows under the old shared key, then two under the extract key. */
const ACROSS = [shared, shared, shared, extract, extract];

function verify(dir: string, opts: VerifyOptions = {}): Promise<VerifyResult> {
  return verifyLedger(dir, { publicKeyPem: recordKeyPem, ...opts });
}

function codes(r: VerifyResult): string[] {
  return r.conditions.map((c) => c.code);
}

function notCovered(ref: string): string {
  return `effect attestation does not cover the row: ref ${ref}`;
}

function pemFile(pem: string): string {
  const path = join(mkdtempSync(join(tmpdir(), "verify-witness-pin-")), "key.pem");
  writeFileSync(path, pem);
  return path;
}

/** The vector's record key and operator credentials, as its runner pins them. */
const pins = [
  "--key",
  join(vector, "pins", "record-key.pem"),
  "--operator-credentials",
  join(vector, "pins", "operator-credentials.json"),
];

async function cli(args: string[]): Promise<{ code: number; text: string }> {
  const lines: string[] = [];
  const code = await runVerify(args, (s) => lines.push(s));
  return { code, text: lines.join("\n") };
}

describe("witness keys: a ledger across the change to a separate extract key", () => {
  it("T-A3: a v1 copy, its receipt key the checkpoint key, carries extract-root-shares-decider-key", async () => {
    const pin = readFileSync(join(vector, "pins", "witness-key.pem"), "utf8");
    const r = await verify(join(vector, "ledger"), { witnessPublicKeyPem: pin, checkpointPublicKeyPem: pin });
    assert.equal(r.ok, true, r.problems.join("; "));
    assert.ok(codes(r).includes("extract-root-shares-decider-key"));
    assert.ok(codes(r).includes("extract-root-same-operator"));
    assert.equal(r.witnessTrust.keys, undefined, "one key keeps the one-key shape");
  });

  it("T-A8: only the new key pinned, the old rows fail; both pinned, every row verifies under one of them", async () => {
    const dir = ledger(ACROSS, shared);
    const onlyNew = await verify(dir, { witnessPublicKeyPem: extract.publicKeyPem });
    assert.equal(onlyNew.ok, false);
    assert.deepEqual(
      onlyNew.problems.filter((p) => p.startsWith("effect attestation")),
      refs.slice(0, 3).map(notCovered),
    );
    const both = await verify(dir, { witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem] });
    assert.equal(both.ok, true, both.problems.join("; "));
    assert.equal(both.effectsBound, 5);
    // Each row is named under the key that verified it, not the first pin.
    assert.deepEqual(
      both.extractRoots.map((root) => [root.spkiSha256, root.rows, root.sharesDeciderKey, root.source]),
      [
        [spki(shared.publicKeyPem), 3, "checkpoint", "pinned"],
        [spki(extract.publicKeyPem), 2, null, "pinned"],
      ],
    );
    const shares = both.conditions.filter((c) => c.code === "extract-root-shares-decider-key");
    assert.equal(shares.length, 1);
    assert.match(shares[0]!.detail, new RegExp(spki(shared.publicKeyPem)));
    assert.equal(both.conditions.filter((c) => c.code === "extract-root-same-operator").length, 2);
    assert.equal(both.witnessTrust.source, "pinned");
    // Pins are trimmed, as a single pin is.
    assert.equal(both.witnessTrust.publicKeyPem, shared.publicKeyPem.trim());
    assert.deepEqual(both.witnessTrust.keys, [
      { publicKeyPem: shared.publicKeyPem.trim(), rows: 3, refs: refs.slice(0, 3) },
      { publicKeyPem: extract.publicKeyPem.trim(), rows: 2, refs: refs.slice(3) },
    ]);
  });

  it("two pins that leave rows unverified: the witness line counts the rows that verified, it does not say each did", async () => {
    const dir = ledger(ACROSS, shared);
    const r = await verify(dir, { witnessPublicKeyPem: [extract.publicKeyPem, stranger.publicKeyPem] });
    assert.equal(r.ok, false);
    assert.doesNotMatch(r.witnessTrust.note, /each same-org row verified/);
    assert.match(r.witnessTrust.note, /; 2 of 5 same-org row\(s\) verified under one of them$/);
    const all = await verify(dir, { witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem] });
    assert.match(all.witnessTrust.note, /; each same-org row verified under one of them$/);
  });

  it("T-A8: the repeatable --witness-key verifies the ledger and the line names two keys you supplied", async () => {
    const dir = ledger(ACROSS, shared);
    const args = [dir, ...pins, "--witness-key", pemFile(shared.publicKeyPem)];
    const one = await cli(args);
    assert.equal(one.code, 1, one.text);
    const two = await cli([...args, "--witness-key", pemFile(extract.publicKeyPem)]);
    assert.equal(two.code, 0, two.text);
    assert.match(two.text, /\nsame-org with 2 keys you supplied\n {14}verified against 2 keys the reader supplied/);
    const json = await cli([...args, "--witness-key", pemFile(extract.publicKeyPem), "--json"]);
    const parsed = JSON.parse(json.text) as VerifyResult;
    assert.deepEqual(parsed.witnessTrust.keys?.map((k) => k.rows), [3, 2]);
  });

  it("T-A8: with no checkpoint row and both pins it verifies; the shared-key condition needs --checkpoint-key", async () => {
    const dir = ledger(ACROSS, null);
    const pins = { witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem] };
    const unpinned = await verify(dir, pins);
    assert.equal(unpinned.ok, true, unpinned.problems.join("; "));
    assert.equal(codes(unpinned).includes("extract-root-shares-decider-key"), false);
    const withCheckpointKey = await verify(dir, { ...pins, checkpointPublicKeyPem: shared.publicKeyPem });
    assert.equal(withCheckpointKey.ok, true, withCheckpointKey.problems.join("; "));
    assert.deepEqual(
      withCheckpointKey.extractRoots.map((root) => root.sharesDeciderKey),
      ["checkpoint", null],
    );
  });

  it("duplicate-effect rows verify under either pinned key and are named under the key that verified them", async () => {
    const dir = ledger(ACROSS, shared, [duplicateRow(refs[0]!, shared), duplicateRow(refs[4]!, extract)]);
    const both = await verify(dir, { witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem] });
    assert.equal(both.ok, true, both.problems.join("; "));
    assert.equal(both.effectsBound, 7);
    assert.deepEqual(both.extractRoots.map((root) => root.rows), [4, 3]);
    assert.deepEqual(both.witnessTrust.keys?.map((k) => k.refs), [
      [...refs.slice(0, 3), refs[0]],
      [...refs.slice(3), refs[4]],
    ]);
    const onlyNew = await verify(dir, { witnessPublicKeyPem: extract.publicKeyPem });
    assert.deepEqual(
      onlyNew.problems.filter((p) => p.startsWith("effect attestation")),
      [...refs.slice(0, 3), refs[0]!].map(notCovered),
    );
  });

  it("a third-party key equal to either pinned witness key is refused, even one no row carries", async () => {
    const dir = ledger([shared, shared, shared, shared, shared], shared);
    for (const key of [shared, extract]) {
      const r = await verify(dir, {
        witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem],
        thirdPartyPublicKeyPems: [key.publicKeyPem],
      });
      assert.ok(r.problems.includes("third-party key equals witness key; not accepted for third-party rows"), r.problems.join("; "));
    }
  });

  it("each pinned witness key is held to Ed25519", async () => {
    const dir = ledger(ACROSS, shared);
    const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "pem" }).toString();
    const r = await verify(dir, { witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem, p256] });
    assert.equal(r.ok, false);
    assert.ok(r.problems.includes("public key is not ed25519"), r.problems.join("; "));
  });

  it("the effect-key / witness-key pairing rule counts a list of witness pins as pinned", async () => {
    const dir = ledger(ACROSS, shared, [duplicateRow(refs[1]!, stranger, "self")]);
    const r = await verify(dir, { witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem] });
    assert.ok(r.problems.includes("self rows need --effect-key when --witness-key is pinned"), r.problems.join("; "));
    const paired = await verify(dir, {
      witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem],
      effectPublicKeyPem: stranger.publicKeyPem,
    });
    assert.equal(paired.ok, true, paired.problems.join("; "));
  });
});

describe("witness keys: an unpinned reading takes at most two keys from the rows", () => {
  it("one switch from the key of a verified checkpoint to a key no role holds: two keys, and the line says so", async () => {
    const dir = ledger(ACROSS, shared);
    const r = await verify(dir);
    assert.equal(r.ok, true, r.problems.join("; "));
    assert.equal(r.witnessTrust.source, "in-ledger");
    assert.equal(r.witnessTrust.publicKeyPem, shared.publicKeyPem);
    assert.match(
      r.witnessTrust.note,
      /^two keys taken from the rows, switching at row 4; the first is the checkpoint key; agreement is not trust\./,
    );
    assert.deepEqual(r.witnessTrust.keys?.map((k) => [k.publicKeyPem, k.rows]), [
      [shared.publicKeyPem, 3],
      [extract.publicKeyPem, 2],
    ]);
    assert.deepEqual(
      r.extractRoots.map((root) => [root.source, root.rows, root.sharesDeciderKey]),
      [
        ["in-ledger", 3, "checkpoint"],
        ["in-ledger", 2, null],
      ],
    );
    assert.ok(codes(r).includes("unauthenticated-extract"));
    const human = await cli([dir, ...pins]);
    assert.equal(human.code, 0, human.text);
    assert.match(human.text, /\nsame-org with 2 keys carried in these files\n {14}two keys taken from the rows/);
    assert.match(human.text.split("\n").at(-1) ?? "", /^VERIFIED \(internal consistency only; conditional: /);
  });

  it("keys interleaved (old, new, old) are refused: one key is taken and the row under the other fails", async () => {
    const dir = ledger([shared, shared, extract, shared, shared], shared);
    const r = await verify(dir);
    assert.equal(r.ok, false);
    assert.deepEqual(r.problems.filter((p) => p.startsWith("effect attestation")), [notCovered(refs[2]!)]);
    assert.match(r.witnessTrust.note, /switch between the two keys more than once/);
    assert.equal(r.witnessTrust.keys, undefined);
  });

  it("a first key that is not the checkpoint key is refused", async () => {
    const dir = ledger([stranger, stranger, stranger, extract, extract], shared);
    const r = await verify(dir);
    assert.equal(r.ok, false);
    assert.deepEqual(r.problems.filter((p) => p.startsWith("effect attestation")), refs.slice(3).map(notCovered));
    assert.match(r.witnessTrust.note, /the first key is not the key of a checkpoint that verified/);
  });

  it("a second key that is also another role's key is refused", async () => {
    const dir = ledger(ACROSS, shared, [duplicateRow(refs[1]!, extract, "self")]);
    const r = await verify(dir);
    assert.equal(r.ok, false);
    assert.deepEqual(r.problems.filter((p) => p.startsWith("effect attestation")), refs.slice(3).map(notCovered));
    assert.match(r.witnessTrust.note, /the second key is also the effect key/);
  });

  it("with no checkpoint that verified two keys are not taken, and the line says to pin both", async () => {
    for (const checkpoint of [null, stranger]) {
      const dir = ledger(ACROSS, checkpoint);
      // A checkpoint under `stranger` does not verify under the pinned shared key.
      const r = await verify(dir, checkpoint ? { checkpointPublicKeyPem: shared.publicKeyPem } : {});
      assert.equal(r.ok, false);
      assert.deepEqual(r.problems.filter((p) => p.startsWith("effect attestation")), refs.slice(3).map(notCovered));
      assert.match(r.witnessTrust.note, /no checkpoint verified/);
      assert.match(r.witnessTrust.note, /pin both keys with --witness-key/);
      assert.equal(r.witnessTrust.keys, undefined);
    }
  });

  it("an empty ledger with two witness pins says no witness key was used", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verify-witness-empty-"));
    const r = await verify(dir, { witnessPublicKeyPem: [shared.publicKeyPem, extract.publicKeyPem] });
    assert.equal(r.ok, false);
    assert.deepEqual(r.witnessTrust, {
      source: "none",
      publicKeyPem: null,
      note: "no same-org effects, so no witness key was used",
    });
  });
});
