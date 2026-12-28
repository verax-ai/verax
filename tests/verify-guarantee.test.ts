/**
 * Decision profile -04 MUST-DP-9 and MUST-DP-12 at verify's boundary: which
 * key answered for each effect row, what the guarantee then rests on, and
 * where completeness could come from. A condition never changes `ok`,
 * `problems` or the exit code; `--require-unconditional` is the one way it
 * fails a run.
 */
import { strict as assert } from "node:assert";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { buildCheckpointClaims, signCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, type SignedDecisionRecord } from "@cedulon/core";
import { signEffectExtract } from "@cedulon/effect-extract";
import { verifyLedger, type VerifyResult } from "@verax-ai/proxy";
import { runReport } from "../packages/body/src/report-cli.ts";
import { runVerify } from "../packages/body/src/verify-cli.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const golden = join(root, "packages", "proxy", "tests", "fixtures", "ledger-golden");
const vectors = join(root, "test-vectors", "v1");
const A_CODES = [
  "extract-root-is-decider",
  "extract-root-same-operator",
  "extract-root-shares-decider-key",
  "extract-independence-unstated",
  "unauthenticated-extract",
];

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

function scratch(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function copyOf(dir: string): string {
  const to = join(scratch("verify-guarantee-"), "ledger");
  cpSync(dir, to, { recursive: true });
  return to;
}

function jsonl(path: string): Record<string, unknown>[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

const thirdParty = ed25519();
const goldenRecordKey = (jsonl(join(golden, "decisions.jsonl"))[0] as { publicKeyPem: string }).publicKeyPem;

/**
 * The golden ledger with each primary row answered by a downstream signer
 * instead of the body: a one-row extract under `thirdParty`, no body
 * attestation. The `:threw` row is dropped, since a thrown call is the
 * body's own observation.
 */
function thirdPartyLedger(): string {
  const dir = copyOf(golden);
  const rows = jsonl(join(dir, "effects.jsonl"))
    .filter((e) => !String((e.row as { effectClass: string }).effectClass).endsWith(":threw"))
    .map((e) => ({
      row: e.row,
      witnessClass: "third-party",
      resultHash: e.resultHash,
      receipt: signEffectExtract(
        (e.receipt as { body: Parameters<typeof signEffectExtract>[0] }).body,
        thirdParty.privateKeyPem,
        thirdParty.publicKeyPem,
      ),
    }));
  writeFileSync(join(dir, "effects.jsonl"), `${rows.map((row) => JSON.stringify(row)).join("\n")}\n`);
  return dir;
}

/** One checkpoint over every record, signed under `keys`. */
function addCheckpoint(dir: string, keys: Keys): void {
  const records = jsonl(join(dir, "decisions.jsonl")) as unknown as SignedDecisionRecord[];
  const times = records.map((row) => row.claims.timestampMs);
  const claims = buildCheckpointClaims(
    0,
    records,
    Math.min(...times),
    Math.max(...times) + 1,
    null,
    totalsFromDecisionRecords,
    (row) => decisionRecordHash(row),
  );
  writeFileSync(
    join(dir, "checkpoints.jsonl"),
    `${JSON.stringify(signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem))}\n`,
  );
}

function statement(publicKeyPem: string, party: unknown = "Shop operator", independent: unknown = true) {
  return { source: "statement.json", text: JSON.stringify({ publicKeyPem, party, independent }) };
}

const pinnedThirdParty = { publicKeyPem: goldenRecordKey, thirdPartyPublicKeyPems: [thirdParty.publicKeyPem] };

function codes(r: VerifyResult): string[] {
  return (r.conditions ?? []).map((c) => c.code);
}

async function cli(args: string[]): Promise<{ code: number; text: string }> {
  const lines: string[] = [];
  const code = await runVerify(args, (s) => lines.push(s));
  return { code, text: lines.join("\n") };
}

async function cliJson(args: string[]): Promise<{ code: number; json: VerifyResult }> {
  const ran = await cli([...args, "--json"]);
  return { code: ran.code, json: JSON.parse(ran.text) as VerifyResult };
}

/** run.ts's pins for one vector. */
function vectorArgs(id: string): string[] {
  const pins = join(vectors, id, "pins");
  return [
    join(vectors, id, "ledger"),
    "--key",
    join(pins, "record-key.pem"),
    "--witness-key",
    join(pins, "witness-key.pem"),
    "--checkpoint-key",
    join(pins, "witness-key.pem"),
    "--operator-credentials",
    join(pins, "operator-credentials.json"),
    ...(id === "valid-anchored" ? ["--anchor-key", join(pins, "anchor-key.pem")] : []),
  ];
}

describe("MUST-DP-9: the extract root and the guarantee", () => {
  it("T-A1: a same-org ledger with every key pinned is VERIFIED (conditional: ...), and ok and the exit code stay", async () => {
    const human = await cli(vectorArgs("valid-anchored"));
    assert.equal(human.code, 0, human.text);
    assert.equal(
      human.text.split("\n").at(-1),
      "VERIFIED (rollback not checked: the anchor service was not asked for a newer checkpoint; conditional: extract-root-same-operator and 4 more)",
    );
    assert.match(
      human.text,
      /\nguarantee {5}conditional: extract-root-same-operator, extract-root-shares-decider-key, single-row-extracts-only, unstated-audit-scope, unstated-audit-window\n\nVERIFIED/,
    );
    assert.match(human.text, /\nextract roots same-org: 5 row\(s\), 0 window\(s\), key pinned, shares the checkpoint key\n/);
    const { code, json } = await cliJson(vectorArgs("valid-anchored"));
    assert.equal(code, 0);
    assert.equal(json.ok, true);
    assert.deepEqual(json.problems, []);
    assert.equal(json.guarantee, "conditional");
    assert.deepEqual(codes(json), [
      "extract-root-same-operator",
      "extract-root-shares-decider-key",
      "single-row-extracts-only",
      "unstated-audit-scope",
      "unstated-audit-window",
    ]);
    const witness = readFileSync(join(vectors, "valid-anchored", "pins", "witness-key.pem"), "utf8");
    assert.deepEqual(json.extractRoots, [
      {
        witnessClass: "same-org",
        source: "pinned",
        spkiSha256: spki(witness),
        rows: 5,
        windows: 0,
        sharesDeciderKey: "checkpoint",
        party: null,
        independent: null,
      },
    ]);
  });

  it("T-A1: a third-party-only ledger, its key pinned and stated independent, raises no extract-root condition", async () => {
    const r = await verifyLedger(thirdPartyLedger(), {
      ...pinnedThirdParty,
      independenceStatements: [statement(thirdParty.publicKeyPem)],
    });
    assert.equal(r.ok, true, r.problems.join("\n"));
    assert.equal(r.effectsBound, 3);
    assert.deepEqual(codes(r).filter((code) => A_CODES.includes(code)), []);
    assert.deepEqual(codes(r), ["single-row-extracts-only", "unstated-audit-scope", "unstated-audit-window"]);
    assert.deepEqual(r.extractRoots, [
      {
        witnessClass: "third-party",
        source: "pinned",
        spkiSha256: spki(thirdParty.publicKeyPem),
        rows: 3,
        windows: 0,
        sharesDeciderKey: null,
        party: "Shop operator",
        independent: true,
      },
    ]);
  });

  it("T-A2: the all-self golden ledger carries extract-root-is-decider; its ok, problems and exit code are unchanged", async () => {
    const { code, json } = await cliJson([golden]);
    assert.equal(code, 0);
    assert.equal(json.ok, true);
    assert.deepEqual(json.problems, []);
    assert.equal(json.guarantee, "conditional");
    assert.deepEqual(codes(json), [
      "extract-root-is-decider",
      "unauthenticated-extract",
      "single-row-extracts-only",
      "unstated-audit-scope",
      "unstated-audit-window",
    ]);
    assert.equal(json.extractRoots.length, 1);
    assert.equal(json.extractRoots[0]!.witnessClass, "self");
    assert.equal(json.extractRoots[0]!.source, "in-ledger");
    assert.equal(json.extractRoots[0]!.rows, 4);
    assert.equal(json.extractRoots[0]!.sharesDeciderKey, null);
  });

  it("T-A4: a pinned third-party key with no statement is extract-independence-unstated; with one it is not", async () => {
    const dir = thirdPartyLedger();
    const without = await verifyLedger(dir, pinnedThirdParty);
    assert.equal(without.ok, true, without.problems.join("\n"));
    assert.deepEqual(codes(without), [
      "extract-independence-unstated",
      "single-row-extracts-only",
      "unstated-audit-scope",
      "unstated-audit-window",
    ]);
    assert.match(without.conditions[0]!.detail, new RegExp(`${spki(thirdParty.publicKeyPem)}.*no independence statement`));
    assert.equal(without.extractRoots[0]!.independent, null);
    const stated = await verifyLedger(dir, {
      ...pinnedThirdParty,
      independenceStatements: [statement(thirdParty.publicKeyPem)],
    });
    assert.deepEqual(codes(stated), ["single-row-extracts-only", "unstated-audit-scope", "unstated-audit-window"]);
    assert.deepEqual(stated.problems, without.problems);
  });

  it("a statement that does not say independent, names no party, or disagrees with another leaves the condition and is not a refusal", async () => {
    const dir = thirdPartyLedger();
    const cases = {
      "independent: false": [statement(thirdParty.publicKeyPem, "Shop operator", false)],
      "empty party": [statement(thirdParty.publicKeyPem, "  ")],
      "two that disagree": [statement(thirdParty.publicKeyPem), statement(thirdParty.publicKeyPem, "Another party")],
    };
    for (const [name, independenceStatements] of Object.entries(cases)) {
      const r = await verifyLedger(dir, { ...pinnedThirdParty, independenceStatements });
      assert.equal(r.ok, true, `${name}: ${r.problems.join("\n")}`);
      assert.deepEqual(r.problems, [], name);
      assert.deepEqual(
        codes(r),
        ["extract-independence-unstated", "single-row-extracts-only", "unstated-audit-scope", "unstated-audit-window"],
        name,
      );
    }
    const agreeing = await verifyLedger(dir, {
      ...pinnedThirdParty,
      independenceStatements: [statement(thirdParty.publicKeyPem), statement(thirdParty.publicKeyPem)],
    });
    assert.deepEqual(codes(agreeing), ["single-row-extracts-only", "unstated-audit-scope", "unstated-audit-window"]);
  });

  it("T-A5: a third-party key equal to the checkpoint key, pinned or carried by checkpoint rows, is refused", async () => {
    const checkpoint = ed25519();
    const refusal = "third-party key equals checkpoint key; not accepted for third-party rows";
    const pinnedArm = await verifyLedger(thirdPartyLedger(), {
      publicKeyPem: goldenRecordKey,
      checkpointPublicKeyPem: thirdParty.publicKeyPem,
      thirdPartyPublicKeyPems: [thirdParty.publicKeyPem],
    });
    assert.ok(pinnedArm.problems.includes(refusal), pinnedArm.problems.join("\n"));
    assert.equal(pinnedArm.effectsBound, 0);
    assert.equal(pinnedArm.ok, false);

    const carried = thirdPartyLedger();
    addCheckpoint(carried, checkpoint);
    const carriedArm = await verifyLedger(carried, {
      publicKeyPem: goldenRecordKey,
      thirdPartyPublicKeyPems: [checkpoint.publicKeyPem],
    });
    assert.ok(carriedArm.problems.includes(refusal), carriedArm.problems.join("\n"));
    assert.equal(carriedArm.ok, false);

    const accepted = await verifyLedger(carried, {
      ...pinnedThirdParty,
      checkpointPublicKeyPem: checkpoint.publicKeyPem,
    });
    assert.equal(accepted.ok, true, accepted.problems.join("\n"));
    assert.equal(accepted.effectsBound, 3);
    assert.equal(accepted.problems.includes(refusal), false);
  });

  it("T-A6: a statement for a key that is not an accepted third-party pin is refused; a pinned one is accepted", async () => {
    const dir = thirdPartyLedger();
    const witness = ed25519();
    const opts = { ...pinnedThirdParty, witnessPublicKeyPem: witness.publicKeyPem };
    for (const key of [witness.publicKeyPem, goldenRecordKey]) {
      const r = await verifyLedger(dir, { ...opts, independenceStatements: [statement(key)] });
      assert.deepEqual(r.problems, [`independence-statement-key-not-third-party: ${spki(key)}`]);
      assert.equal(r.ok, false);
    }
    // Pinned as a third-party key but equal to the record key: refused as a pin, so not one either.
    const asRecord = await verifyLedger(dir, {
      ...opts,
      thirdPartyPublicKeyPems: [thirdParty.publicKeyPem, goldenRecordKey],
      independenceStatements: [statement(goldenRecordKey)],
    });
    assert.ok(asRecord.problems.includes(`independence-statement-key-not-third-party: ${spki(goldenRecordKey)}`));
    const accepted = await verifyLedger(dir, { ...opts, independenceStatements: [statement(thirdParty.publicKeyPem)] });
    assert.equal(accepted.ok, true, accepted.problems.join("\n"));
    assert.deepEqual(accepted.problems, []);
  });

  it("T-A6: a statement that is not JSON, has a member of the wrong type, names no parsable key or cannot be read is unreadable", async () => {
    const dir = thirdPartyLedger();
    const unreadable = [
      { source: "not-json.json", text: "{ not json" },
      { source: "array.json", text: "[]" },
      { ...statement(thirdParty.publicKeyPem, "Shop operator", "yes"), source: "independent-string.json" },
      { ...statement(thirdParty.publicKeyPem, null), source: "party-null.json" },
      { ...statement("not a key"), source: "bad-key.json" },
      { source: "missing.json", text: null },
    ];
    for (const input of unreadable) {
      const r = await verifyLedger(dir, { ...pinnedThirdParty, independenceStatements: [input] });
      assert.deepEqual(r.problems, [`independence-statement-unreadable: ${input.source}`], input.source);
      assert.equal(r.ok, false, input.source);
      assert.ok(codes(r).includes("extract-independence-unstated"), input.source);
    }

    const pins = scratch("verify-guarantee-pins-");
    writeFileSync(join(pins, "record.pem"), goldenRecordKey);
    writeFileSync(join(pins, "third-party.pem"), thirdParty.publicKeyPem);
    writeFileSync(join(pins, "statement.json"), statement(thirdParty.publicKeyPem).text);
    const base = [dir, "--key", join(pins, "record.pem"), "--third-party-key", join(pins, "third-party.pem")];
    const stated = await cliJson([...base, "--independence", join(pins, "statement.json")]);
    assert.equal(stated.code, 0, JSON.stringify(stated.json.problems));
    assert.deepEqual(codes(stated.json), ["single-row-extracts-only", "unstated-audit-scope", "unstated-audit-window"]);
    const absent = join(pins, "absent.json");
    const missing = await cliJson([...base, "--independence", absent]);
    assert.equal(missing.code, 1);
    assert.deepEqual(missing.json.problems, [`independence-statement-unreadable: ${absent}`]);
    const noPath = await cli([...base, "--independence"]);
    assert.equal(noPath.code, 1);
    assert.equal(noPath.text, "verify: --independence needs a file path");
  });

  it("T-A9: verax report carries the condition in its verdict; a ledger with none keeps internal consistency only", async () => {
    const from = ["--from", "2020-01-01", "--to", "2035-12-31", "--json"];
    let text = "";
    await runReport([golden, ...from], (s) => {
      text += s;
    });
    const conditional = JSON.parse(text) as { verification: { ok: boolean; verdict: string } };
    assert.equal(conditional.verification.ok, true);
    assert.equal(
      conditional.verification.verdict,
      "VERIFIED (internal consistency only; conditional: extract-root-is-decider and 4 more)",
    );

    const denyOnly = join(vectors, "valid-deny-only", "ledger");
    text = "";
    await runReport([denyOnly, ...from], (s) => {
      text += s;
    });
    const plain = JSON.parse(text) as { verification: { ok: boolean; verdict: string } };
    assert.equal(plain.verification.ok, true);
    assert.equal(plain.verification.verdict, "VERIFIED (internal consistency only)");
    const r = await verifyLedger(denyOnly);
    assert.equal(r.guarantee, "unconditional");
    assert.deepEqual(r.conditions, []);
  });

  it("--require-unconditional fails a conditional ledger and nothing else; without it a condition changes nothing", async () => {
    const off = await cliJson([golden]);
    const on = await cliJson([golden, "--require-unconditional"]);
    assert.equal(off.code, 0);
    assert.equal(off.json.ok, true);
    assert.deepEqual(off.json.problems, []);
    assert.equal(on.code, 1);
    assert.equal(on.json.ok, false);
    assert.deepEqual(on.json.problems, [
      "guarantee-conditional: extract-root-is-decider, unauthenticated-extract, single-row-extracts-only, unstated-audit-scope, unstated-audit-window",
    ]);
    assert.deepEqual(on.json.conditions, off.json.conditions);
    const human = await cli([golden, "--require-unconditional"]);
    assert.equal(human.text.split("\n").at(-1), "NOT VERIFIED");

    const denyOnly = join(vectors, "valid-deny-only", "ledger");
    const plainOff = await cliJson([denyOnly]);
    const plainOn = await cliJson([denyOnly, "--require-unconditional"]);
    assert.equal(plainOff.json.guarantee, "unconditional");
    assert.equal(plainOn.code, 0);
    assert.equal(plainOn.json.ok, true);
    assert.deepEqual(plainOn.json.problems, plainOff.json.problems);
    assert.equal((await cli([denyOnly, "--require-unconditional"])).text.split("\n").at(-1), "VERIFIED (internal consistency only)");
  });
});

describe("MUST-DP-12: the completeness statement", () => {
  it("T-B1: no window extracts and an attested allow: single-row-extracts-only, and the line says so", async () => {
    const { json } = await cliJson([golden]);
    assert.deepEqual(json.completeness, {
      source: "single-row-only",
      windows: 0,
      coveredStartMs: null,
      coveredEndMs: null,
      rules: ["verax-newest-record"],
    });
    assert.ok(codes(json).includes("single-row-extracts-only"));
    const human = await cli([golden]);
    assert.match(
      human.text,
      /\neffect completeness: single-row extracts only; nothing signed states which allows should have a row\n/,
    );
  });

  it("T-B1: no attested allow: no-allows and no condition", async () => {
    const denyOnly = join(vectors, "valid-deny-only", "ledger");
    const { json } = await cliJson([denyOnly]);
    assert.equal(json.completeness.source, "no-allows");
    assert.deepEqual(json.completeness.rules, []);
    assert.equal(codes(json).includes("single-row-extracts-only"), false);
    const human = await cli([denyOnly]);
    assert.match(human.text, /\neffect completeness: no attested allow, so no effect row is expected\n/);
    assert.match(human.text, /\nextract roots none\n/);
    assert.match(human.text, /\nguarantee {5}unconditional\n/);
  });

  it("the index line is printed as a cross-check against the unsigned index; the JSON string keeps its value", async () => {
    const full = await cli(vectorArgs("valid-full"));
    assert.match(
      full.text,
      /\nindex cross-check: each effect index\.jsonl marks was compared with the bound effect rows; the index is unsigned\n/,
    );
    assert.doesNotMatch(full.text, /^effect completeness checked$/m);
    const fullJson = await cliJson(vectorArgs("valid-full"));
    assert.equal(fullJson.json.effectCompleteness, "effect completeness checked");
    const noIndex = await cli([golden]);
    assert.match(noIndex.text, /\nindex cross-check: not done; no readable index\.jsonl\n/);
    assert.equal((await cliJson([golden])).json.effectCompleteness, "effect completeness was not checked");
  });

  it("T-B10: an index that marks an effect with no bound row keeps its sentence", async () => {
    const dir = copyOf(join(vectors, "valid-full", "ledger"));
    const indexFile = join(dir, "index.jsonl");
    const lines = readFileSync(indexFile, "utf8").split("\n");
    const first = JSON.parse(lines[0]!) as { ref: string; hasEffect: boolean };
    const args = vectorArgs("valid-full");
    args[0] = dir;
    const matching = await cliJson(args);
    assert.equal(matching.json.problems.some((p) => p.startsWith("index says ref")), false);
    lines[0] = JSON.stringify({ ...first, hasEffect: true });
    writeFileSync(indexFile, lines.join("\n"));
    const edited = await cliJson(args);
    assert.ok(
      edited.json.problems.includes(`index says ref ${first.ref} has an effect but no bound effect row`),
      edited.json.problems.join("\n"),
    );
    assert.equal(edited.code, 1);
  });
});
