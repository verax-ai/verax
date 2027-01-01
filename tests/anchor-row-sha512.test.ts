import { strict as assert } from "node:assert";
import { createHash, sign, verify } from "node:crypto";
import { copyFileSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { cborMap, encodeCbor, fixtureEd25519Pems, type CborVal } from "@cedulon/cose";
import {
  ALG_EDDSA,
  HASH_SHA256,
  HASH_SHA512,
  anchorEntryHash,
  anchorEntryHashSha512,
  checkpointStatement,
  checkpointStatementSha512,
  readAnchors,
  readIssuerChain,
  verifyLedger,
  type AnchorRow,
  type Sha512AnchorRow,
  type Sha512DigestAnchorRow,
  type Sha512StatementAnchorRow,
} from "@verax-ai/proxy";

import { pendingAnchors } from "../packages/body/src/anchor-cli.ts";
import { collectCryptoInventory } from "../packages/body/src/crypto-inventory.ts";
import { runReport } from "../packages/body/src/report-cli.ts";
import { readAnchorEntries } from "../packages/proxy/src/anchors.ts";
import {
  didX509Issuer,
  ledgerSubject,
  readCheckpointStatement,
  readCheckpointStatementSha512,
} from "../packages/proxy/src/signed-statement.ts";
import {
  CborTag,
  VDS_RFC9162_SHA512,
  decodeCborItem,
  decodeSign1,
  sign1Structure,
} from "../packages/proxy/src/transparency-receipt.ts";
import { classifySignedBytes } from "./signing-observe-classify.ts";
import { keepSigningObserveEnv } from "./signing-observe-env.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ledgerFixture = join(root, "test-vectors", "v1", "valid-full", "ledger");
const pinsFixture = join(root, "test-vectors", "v1", "valid-full", "pins");
const anchorFixture = join(root, "tests", "fixtures", "anchor-capsule");
const serviceKey = readFileSync(join(anchorFixture, "service-key.pem"), "utf8");
const chainPem = readFileSync(join(root, "tests", "fixtures", "scitt-issuer", "chain.pem"), "utf8");
const chain = readIssuerChain(chainPem);
const keys = fixtureEd25519Pems();

// valid-full's only checkpoint window ends here (matches tests/auto-anchor.test.ts).
const FIXTURE_END_MS = 1790974492255;

const FIXED_64 = "0123456789abcdef".repeat(4);
const FIXED_128 = "0123456789abcdef".repeat(8);
const OTHER_128 = "fedcba9876543210".repeat(8);
const B64_A = Buffer.from("alpha").toString("base64");
const B64_B = Buffer.from("beta").toString("base64");
const B64_C = Buffer.from("gamma").toString("base64");

// Measured on unmodified base a32538f.
const BASE_ANCHOR_ENTRY_HASH_64 = "4884fdaafea47c29fea7159d0daddd9c085d6200e1359e85bb81736af6b7c837";
const BASE_CLASSIC_STATEMENT_HEX =
  "d28459039ba501270fa20178576469643a783530393a303a7368613235363a43394f546b663262434c7a5070647779344e615a6941495843494c2d444275682d2d4a506c4175694170513a3a7375626a6563743a434e3a76657261782d7769746e65737302784d76657261782d6c65646765723a303665336664386664613239626236306162353935353764653631656462306165636462323331313334626533306537356234353566386531623739326661391821825901603082015c3082010ea003020102021473dc03037cf1c93fbd1f576652041eac30abebce300506032b65703020311e301c06035504030c1556657261782054657374205769746e6573732043413020170d3236313130363134303335315a180f32313236313031333134303335315a30183116301406035504030c0d76657261782d7769746e657373302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511aa360305e300c0603551d130101ff04023000300e0603551d0f0101ff040403020780301d0603551d0e041604145b27aa5589179770e47575b162a1ded97b8bfc6d301f0603551d2304183016801469527c9e39d93c5a3b2b5ff12944593c45e76e74300506032b657003410090693648c8f32827b03c5b93c93019d7c410b999aacf868f22d97bf01003175e766b24726291e2e7e0db1a457f82c54e0c899030fdd0df8e17635a010088d10159016b3082016730820119a00302010202140f29267b7fa99306513c8aef0f333a0442be4bfd300506032b65703020311e301c06035504030c1556657261782054657374205769746e6573732043413020170d3236313130363134303335315a180f32313236313031333134303335315a3020311e301c06035504030c1556657261782054657374205769746e657373204341302a300506032b6570032100a82234e906d1c75c91fa4bea60f82c7820d8d5c474b8de8db9ad9cf19c60a118a3633061301d0603551d0e0416041469527c9e39d93c5a3b2b5ff12944593c45e76e74301f0603551d2304183016801469527c9e39d93c5a3b2b5ff12944593c45e76e74300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020204300506032b657003410019c7a9314ab440765b6eabb5dbad6da6cbba002e4eebf4961de897bc010f88370ea6f4e1086fe27ef04a7e42597d656fb73b1fe779493898bba16bbe6f02960b1901022f190103706170706c69636174696f6e2f636f7365a058200123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef58403dea7d90efd02f6e86e23aa5e0f3316110ab4ca5ceb58a1534ef1110d730d7c12a3d940858034c2cadb6f234505e36ebd9f80de3b72ab0919a97e3a84ce4e60c";

const BASE_UNCLASSIFIED_COSE = {
  recordType: null,
  how: "unclassified",
  reason: "cose-payload:none",
} as const;

const BASE_STATEMENT_CLASSIFIED = {
  recordType: "scitt-signed-statement",
  how: "bytes",
  reason: null,
} as const;

function pinned() {
  return {
    publicKeyPem: readFileSync(join(pinsFixture, "record-key.pem"), "utf8"),
    witnessPublicKeyPem: readFileSync(join(pinsFixture, "witness-key.pem"), "utf8"),
    checkpointPublicKeyPem: readFileSync(join(pinsFixture, "witness-key.pem"), "utf8"),
  };
}

function copyLedger(withAnchors: boolean): string {
  const dir = mkdtempSync(join(tmpdir(), "verax-p3b1-"));
  for (const name of readdirSync(ledgerFixture)) copyFileSync(join(ledgerFixture, name), join(dir, name));
  if (withAnchors) copyFileSync(join(anchorFixture, "checkpoint-anchors.jsonl"), join(dir, "checkpoint-anchors.jsonl"));
  return dir;
}

function withAnchorFile(content: string): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "verax-p3b1-row-"));
  writeFileSync(join(dir, "checkpoint-anchors.jsonl"), content, "utf8");
  return {
    dir,
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

function validRegisterRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 3,
    checkpointHash: FIXED_128,
    service: "https://sha512-register.invalid",
    route: "register",
    entryHash: OTHER_128,
    leafIndex: 0,
    treeSize: 1,
    receiptB64: B64_A,
    pqReceiptB64: B64_B,
    atMs: 1700000000000,
    ...overrides,
  };
}

function validEntriesRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 3,
    checkpointHash: FIXED_128,
    service: "https://sha512-entries.invalid",
    route: "entries",
    entryId: "2.17",
    statementB64: B64_C,
    receiptB64: B64_A,
    atMs: 1700000000001,
    ...overrides,
  };
}

function rowJsonWithExtraMember(base: Record<string, unknown>, key: string, rawValueJson: string): string {
  const text = JSON.stringify(base);
  return `${text.slice(0, -1)},${JSON.stringify(key)}:${rawValueJson}}`;
}

function cleanEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.toUpperCase().startsWith("VERAX_") && value !== undefined) env[key] = value;
  }
  return keepSigningObserveEnv(env);
}

type CustomStatementOpts = {
  alg?: CborVal;
  hashAlg?: CborVal;
  includeHashAlg?: boolean;
  cwtClaims?: CborVal;
  includeCwt?: boolean;
  x5chain?: CborVal;
  includeX5chain?: boolean;
  includePreimageType?: boolean;
  payload?: Uint8Array;
  corruptSignature?: boolean;
  privateKeyPem?: string;
};

function buildCustomStatement(opts: CustomStatementOpts = {}): Uint8Array {
  const entries: Array<[CborVal, CborVal]> = [];
  entries.push([1, opts.alg !== undefined ? opts.alg : ALG_EDDSA]);
  if (opts.includeCwt !== false) {
    entries.push([
      15,
      opts.cwtClaims !== undefined
        ? opts.cwtClaims
        : cborMap([
            [1, didX509Issuer(chain)],
            [2, ledgerSubject(keys.publicKeyPem)],
          ]),
    ]);
  }
  if (opts.includeX5chain !== false) {
    entries.push([33, opts.x5chain !== undefined ? opts.x5chain : chain.map((der) => new Uint8Array(der))]);
  }
  if (opts.includeHashAlg !== false) {
    entries.push([258, opts.hashAlg !== undefined ? opts.hashAlg : HASH_SHA512]);
  }
  if (opts.includePreimageType !== false) {
    entries.push([259, "application/cose"]);
  }
  const protectedBytes = encodeCbor(cborMap(entries));
  const payload = opts.payload ?? new Uint8Array(Buffer.from(FIXED_128, "hex"));
  const sigBuf = Buffer.from(sign(null, sign1Structure(protectedBytes, payload), opts.privateKeyPem ?? keys.privateKeyPem));
  if (opts.corruptSignature) sigBuf[0] = sigBuf[0]! ^ 0xff;
  return new Uint8Array(Buffer.concat([Buffer.of(0xd2), encodeCbor([protectedBytes, cborMap([]), payload, new Uint8Array(sigBuf)])]));
}

// Compile-time public-surface check (type-checked by `npx tsc --noEmit`):
// AnchorRow stays a classic two-member union, and the three SHA-512 row types are exported.
function describeClassicAnchorRow(row: AnchorRow): string {
  if (row.v === 1) return row.entryHash;
  if (row.v === 2) return row.entryId;
  const rest: never = row;
  return rest;
}

function describeSha512AnchorRow(row: Sha512AnchorRow): string {
  if (row.route === "register") {
    const reg: Sha512DigestAnchorRow = row;
    return reg.pqReceiptB64;
  }
  if (row.route === "entries") {
    const ent: Sha512StatementAnchorRow = row;
    return ent.statementB64;
  }
  const rest: never = row;
  return rest;
}

const BAD_IDENTITIES: ReadonlyArray<readonly [string, unknown]> = [
  ["64 hex", FIXED_64],
  ["127 hex", FIXED_128.slice(0, 127)],
  ["129 hex", `${FIXED_128}a`],
  ["uppercase of the same octets", FIXED_128.toUpperCase()],
  ["array wrapping identity", [FIXED_128]],
  ["undefined", undefined],
  ["boxed String", new String(FIXED_128)],
  ["null", null],
  ["non-hex 128 chars", `${FIXED_128.slice(0, 127)}g`],
];

describe("SHA-512 anchor entry hash", () => {
  it("hashes the 64 decoded octets with SHA-512 as 128 lowercase hex", () => {
    const expected = createHash("sha512").update(Buffer.from(FIXED_128, "hex")).digest("hex");
    assert.equal(anchorEntryHashSha512(FIXED_128), expected);
    assert.equal(expected.length, 128);
  });

  it("refuses any input that is not a primitive 128-lowercase-hex string", () => {
    for (const [label, bad] of BAD_IDENTITIES) {
      assert.throws(() => anchorEntryHashSha512(bad as string), /^Error: anchor-checkpoint-hash$/, label);
    }
  });

  it("pins classic anchorEntryHash on 64 hex and its refusal of 128 hex", () => {
    assert.equal(anchorEntryHash(FIXED_64, "register"), BASE_ANCHOR_ENTRY_HASH_64);
    assert.throws(() => anchorEntryHash(FIXED_128, "register"), /^Error: anchor-checkpoint-hash$/);
  });
});

describe("v: 3 anchor rows", () => {
  it("accepts both register and entries v: 3 rows without recomputing entryHash or validating receipt contents", () => {
    const reg = validRegisterRow();
    // entryHash is deliberately NOT SHA-512 of checkpointHash.
    assert.notEqual(reg.entryHash, createHash("sha512").update(Buffer.from(FIXED_128, "hex")).digest("hex"));
    const ent = validEntriesRow();
    const { dir, cleanup } = withAnchorFile(`${JSON.stringify(reg)}\n${JSON.stringify(ent)}\n`);
    try {
      const read = readAnchorEntries(dir, { checkLines: true });
      assert.equal(read.present, true);
      assert.deepEqual(read.entries, [
        { kind: "sha512", row: reg as Sha512DigestAnchorRow, line: 1 },
        { kind: "sha512", row: ent as Sha512StatementAnchorRow, line: 2 },
      ]);
      assert.equal(describeSha512AnchorRow(read.entries[0]!.kind === "sha512" ? read.entries[0]!.row : (reg as Sha512DigestAnchorRow)), B64_B);
      assert.equal(describeSha512AnchorRow(read.entries[1]!.kind === "sha512" ? read.entries[1]!.row : (ent as Sha512StatementAnchorRow)), B64_C);
    } finally {
      cleanup();
    }
  });

  it("takes the smallest and the largest values the rules allow", () => {
    const max = Number.MAX_SAFE_INTEGER;
    const rows = [
      validRegisterRow({ atMs: 0 }),
      validRegisterRow({ atMs: max }),
      validRegisterRow({ leafIndex: 0, treeSize: 1 }),
      validRegisterRow({ leafIndex: max - 1, treeSize: max }),
      validEntriesRow({ atMs: 0 }),
    ];
    const { dir, cleanup } = withAnchorFile(rows.map((row) => `${JSON.stringify(row)}\n`).join(""));
    try {
      assert.deepEqual(
        readAnchorEntries(dir, { checkLines: true }).entries,
        rows.map((row, i) => ({ kind: "sha512", row, line: i + 1 })),
      );
    } finally {
      cleanup();
    }
  });

  it("refuses every single rule violation, missing member, and extra member on register rows", () => {
    const badLines: Array<[string, string]> = [];
    const base = validRegisterRow();

    for (const key of Object.keys(base)) {
      const copy = { ...base };
      delete copy[key];
      badLines.push([`register missing ${key}`, JSON.stringify(copy)]);
    }

    badLines.push(["register extra other", rowJsonWithExtraMember(base, "other", "1")]);
    badLines.push(["register extra __proto__", rowJsonWithExtraMember(base, "__proto__", "{}")]);
    badLines.push(["register extra constructor", rowJsonWithExtraMember(base, "constructor", "{}")]);
    badLines.push(["register extra entryId", rowJsonWithExtraMember(base, "entryId", JSON.stringify("1.2"))]);
    badLines.push(["register extra statementB64", rowJsonWithExtraMember(base, "statementB64", JSON.stringify(B64_C))]);

    const mutations: Array<[string, Record<string, unknown>]> = [
      ["v=1", { v: 1 }],
      ["v=2", { v: 2 }],
      ["v=4", { v: 4 }],
      ["v='3'", { v: "3" }],
      ["route='other'", { route: "other" }],
      ["checkpointHash 64 hex", { checkpointHash: FIXED_64 }],
      ["checkpointHash 127 hex", { checkpointHash: FIXED_128.slice(0, 127) }],
      ["checkpointHash 129 hex", { checkpointHash: `${FIXED_128}0` }],
      ["checkpointHash uppercase", { checkpointHash: FIXED_128.toUpperCase() }],
      ["checkpointHash array", { checkpointHash: [FIXED_128] }],
      ["checkpointHash non-hex", { checkpointHash: `${FIXED_128.slice(0, 127)}z` }],
      ["entryHash 64 hex", { entryHash: FIXED_64 }],
      ["entryHash 127 hex", { entryHash: OTHER_128.slice(0, 127) }],
      ["entryHash 129 hex", { entryHash: `${OTHER_128}0` }],
      ["entryHash uppercase", { entryHash: OTHER_128.toUpperCase() }],
      ["entryHash array", { entryHash: [OTHER_128] }],
      ["service empty", { service: "" }],
      ["service non-string", { service: 42 }],
      ["leafIndex negative", { leafIndex: -1 }],
      ["leafIndex === treeSize (1,1)", { leafIndex: 1, treeSize: 1 }],
      ["leafIndex === treeSize (0,0)", { leafIndex: 0, treeSize: 0 }],
      ["leafIndex > treeSize", { leafIndex: 2, treeSize: 1 }],
      ["leafIndex float", { leafIndex: 0.5, treeSize: 2 }],
      ["leafIndex string", { leafIndex: "0", treeSize: 1 }],
      ["treeSize float", { leafIndex: 0, treeSize: 1.5 }],
      ["treeSize string", { leafIndex: 0, treeSize: "1" }],
      ["treeSize unsafe integer", { leafIndex: 0, treeSize: Number.MAX_SAFE_INTEGER + 1 }],
      ["atMs negative", { atMs: -1 }],
      ["atMs float", { atMs: 1.5 }],
      ["atMs unsafe integer", { atMs: Number.MAX_SAFE_INTEGER + 1 }],
      ["atMs string", { atMs: "100" }],
      ["receiptB64 empty", { receiptB64: "" }],
      ["receiptB64 missing padding", { receiptB64: "YWxwaGE" }],
      ["receiptB64 extra padding", { receiptB64: "YWxwaGE==" }],
      ["receiptB64 whitespace", { receiptB64: `${B64_A} ` }],
      ["receiptB64 non-canonical trailing bits", { receiptB64: "YWxwaGF=" }],
      ["receiptB64 base64url char", { receiptB64: "YWxwaG-=" }],
      ["receiptB64 garbage", { receiptB64: "!!!" }],
      ["receiptB64 array", { receiptB64: [B64_A] }],
      ["receiptB64 number", { receiptB64: 1234 }],
      ["pqReceiptB64 array", { pqReceiptB64: [B64_B] }],
      ["pqReceiptB64 number", { pqReceiptB64: 1234 }],
      ["pqReceiptB64 empty", { pqReceiptB64: "" }],
      ["pqReceiptB64 missing padding", { pqReceiptB64: "YmV0YQ" }],
      ["pqReceiptB64 non-canonical trailing bits", { pqReceiptB64: "YWxwaGF=" }],
    ];
    for (const [label, patch] of mutations) {
      badLines.push([`register ${label}`, JSON.stringify(validRegisterRow(patch))]);
    }

    for (const [label, line] of badLines) {
      const { dir, cleanup } = withAnchorFile(`${line}\n`);
      try {
        const read = readAnchorEntries(dir, { checkLines: true });
        assert.deepEqual(
          read.entries,
          [{ kind: "problem", problem: "anchor line 1 is not an anchor row", line: 1 }],
          label,
        );
      } finally {
        cleanup();
      }
    }
  });

  it("refuses every single rule violation, missing member, and extra member on entries rows", () => {
    const badLines: Array<[string, string]> = [];
    const base = validEntriesRow();

    for (const key of Object.keys(base)) {
      const copy = { ...base };
      delete copy[key];
      badLines.push([`entries missing ${key}`, JSON.stringify(copy)]);
    }

    badLines.push(["entries extra other", rowJsonWithExtraMember(base, "other", "1")]);
    badLines.push(["entries extra __proto__", rowJsonWithExtraMember(base, "__proto__", "{}")]);
    badLines.push(["entries extra constructor", rowJsonWithExtraMember(base, "constructor", "{}")]);
    badLines.push(["entries extra entryHash", rowJsonWithExtraMember(base, "entryHash", JSON.stringify(OTHER_128))]);
    badLines.push(["entries extra leafIndex", rowJsonWithExtraMember(base, "leafIndex", "0")]);
    badLines.push(["entries extra treeSize", rowJsonWithExtraMember(base, "treeSize", "1")]);
    badLines.push(["entries extra pqReceiptB64", rowJsonWithExtraMember(base, "pqReceiptB64", JSON.stringify(B64_B))]);

    const mutations: Array<[string, Record<string, unknown>]> = [
      ["checkpointHash 64 hex", { checkpointHash: FIXED_64 }],
      ["checkpointHash uppercase", { checkpointHash: FIXED_128.toUpperCase() }],
      ["checkpointHash array", { checkpointHash: [FIXED_128] }],
      ["service empty", { service: "" }],
      ["entryId empty", { entryId: "" }],
      ["entryId no dot", { entryId: "12" }],
      ["entryId negative", { entryId: "-1.2" }],
      ["entryId too many digits", { entryId: `${"1".repeat(21)}.1` }],
      ["entryId non-string", { entryId: 1.2 }],
      ["statementB64 empty", { statementB64: "" }],
      ["statementB64 missing padding", { statementB64: "Z2FtbWE" }],
      ["statementB64 array", { statementB64: [B64_C] }],
      ["receiptB64 array", { receiptB64: [B64_A] }],
      ["statementB64 non-canonical trailing bits", { statementB64: "YWxwaGF=" }],
      ["receiptB64 empty", { receiptB64: "" }],
      ["receiptB64 missing padding", { receiptB64: "YWxwaGE" }],
      ["atMs negative", { atMs: -1 }],
      ["atMs float", { atMs: 0.25 }],
      ["atMs unsafe integer", { atMs: Number.MAX_SAFE_INTEGER + 1 }],
    ];
    for (const [label, patch] of mutations) {
      badLines.push([`entries ${label}`, JSON.stringify(validEntriesRow(patch))]);
    }

    for (const [label, line] of badLines) {
      const { dir, cleanup } = withAnchorFile(`${line}\n`);
      try {
        const read = readAnchorEntries(dir, { checkLines: true });
        assert.deepEqual(
          read.entries,
          [{ kind: "problem", problem: "anchor line 1 is not an anchor row", line: 1 }],
          label,
        );
      } finally {
        cleanup();
      }
    }
  });

  it("pins classic v: 1 and v: 2 rows ignoring additional members", () => {
    const v1 = {
      v: 1,
      checkpointHash: FIXED_64,
      service: "https://v1.example",
      route: "register",
      entryHash: "a".repeat(64),
      leafIndex: 0,
      treeSize: 1,
      receiptB64: B64_A,
      atMs: 100,
      extraField: "ignored",
    };
    const v2 = {
      v: 2,
      checkpointHash: FIXED_64,
      service: "https://v2.example",
      route: "entries",
      entryId: "1.2",
      statementB64: B64_C,
      receiptB64: B64_A,
      atMs: 101,
      extraField: "ignored",
    };
    const { dir, cleanup } = withAnchorFile(`${JSON.stringify(v1)}\n${JSON.stringify(v2)}\n`);
    try {
      const classic = readAnchors(dir, { checkLines: true });
      assert.deepEqual(classic, { present: true, rows: [v1, v2], problems: [] });
      assert.equal(describeClassicAnchorRow(classic.rows[0]!), "a".repeat(64));
      assert.equal(describeClassicAnchorRow(classic.rows[1]!), "1.2");
    } finally {
      cleanup();
    }
  });
});

describe("anchor reading, verify policy, report, and pendingAnchors", () => {
  it("pins readAnchors on files with v: 3 rows to the exact base object", () => {
    for (const row of [validRegisterRow(), validEntriesRow()]) {
      const { dir, cleanup } = withAnchorFile(`${JSON.stringify(row)}\n`);
      try {
        assert.deepEqual(readAnchors(dir, { checkLines: true }), {
          present: true,
          rows: [],
          problems: ["anchor line 1 is not an anchor row"],
        });
        assert.deepEqual(readAnchors(dir), {
          present: true,
          rows: [],
          problems: ["anchor line 1 is not an anchor row"],
        });
      } finally {
        cleanup();
      }
    }
  });

  it("reports exact five problems in file order with physical line numbers on the mixed anchor file", async () => {
    const dir = copyLedger(false);
    try {
      const v1 = JSON.stringify({
        v: 1,
        checkpointHash: FIXED_64,
        service: "https://v1.example",
        route: "register",
        entryHash: "a".repeat(64),
        leafIndex: 0,
        treeSize: 1,
        receiptB64: B64_A,
        atMs: 100,
      });
      const v3Reg = JSON.stringify(validRegisterRow());
      const v3Dup = rowJsonWithExtraMember(validRegisterRow(), "service", JSON.stringify("https://dup.invalid"));
      const v3MissingObj = validRegisterRow();
      delete v3MissingObj.pqReceiptB64;
      const v3Missing = JSON.stringify(v3MissingObj);
      const v3Ent = JSON.stringify(validEntriesRow());
      const v2 = JSON.stringify({
        v: 2,
        checkpointHash: FIXED_64,
        service: "https://v2.example",
        route: "entries",
        entryId: "1.2",
        statementB64: B64_C,
        receiptB64: B64_A,
        atMs: 101,
      });

      const anchorsFile = join(dir, "checkpoint-anchors.jsonl");
      writeFileSync(
        anchorsFile,
        [
          v1, // line 1
          "{not json", // line 2
          "", // line 3 (blank)
          v3Reg, // line 4
          v3Dup, // line 5 (repeated member)
          v3Missing, // line 6 (missing pqReceiptB64)
          v3Ent, // line 7
          v2, // line 8
        ].join("\n") + "\n",
        "utf8",
      );

      const result = await verifyLedger(dir, pinned());
      assert.equal(result.ok, false);
      assert.deepEqual(result.problems, [
        "anchor line 2 is not JSON",
        "anchor-regime-mismatch: anchor line 4",
        `json-duplicate-key: ${anchorsFile} line 5`,
        "anchor line 6 is not an anchor row",
        "anchor-regime-mismatch: anchor line 7",
      ]);
      assert.equal(result.anchors.receipts, 2);
      assert.equal(result.anchors.verified, 0);
      assert.equal(result.anchors.checked, false);
      assert.equal(
        result.anchors.line,
        "anchors: 2 receipt(s) from https://v1.example, https://v2.example, not checked: pin the service key with --anchor-key",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names every bad line of a file with very many", async () => {
    // More problems than one call takes as arguments.
    const many = 200_000;
    const dir = copyLedger(false);
    try {
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), "{\n".repeat(many));
      const { problems } = await verifyLedger(dir, pinned());
      assert.equal(problems.length, many);
      assert.equal(problems.at(-1), `anchor line ${many} is not JSON`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("pins verify on a directory with no records and a v: 3 row to the exact base answer", async () => {
    const { dir, cleanup } = withAnchorFile(`${JSON.stringify(validRegisterRow())}\n`);
    try {
      const result = await verifyLedger(dir);
      assert.equal(result.ok, false);
      assert.deepEqual(result.anchors, {
        line: "anchors: none (no checkpoint is registered with a transparency service)",
        receipts: 0,
        verified: 0,
        checked: false,
      });
      assert.deepEqual(result.problems, ["no decisions found: this directory holds no ledger to verify"]);
    } finally {
      cleanup();
    }
  });

  it("adds only anchor-regime-mismatch on valid-full + verified v: 1 anchor, with and without service key", async () => {
    const uniqueRegService = "https://v3-only-register-service.invalid";
    const uniqueEntService = "https://v3-only-entries-service.invalid";

    for (const [label, v3Row, uniqueService] of [
      ["register", validRegisterRow({ service: uniqueRegService }), uniqueRegService],
      ["entries", validEntriesRow({ service: uniqueEntService }), uniqueEntService],
    ] as const) {
      const dir = copyLedger(true);
      try {
        const existing = readFileSync(join(dir, "checkpoint-anchors.jsonl"), "utf8");
        writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${existing}${JSON.stringify(v3Row)}\n`, "utf8");

        const withKey = await verifyLedger(dir, { ...pinned(), anchorPublicKeyPem: serviceKey });
        assert.equal(withKey.ok, false, label);
        assert.deepEqual(withKey.problems, ["anchor-regime-mismatch: anchor line 2"], label);
        assert.deepEqual(
          withKey.anchors,
          {
            line: "anchors: 1 receipt(s) from http://127.0.0.1:8765 verify under the key you supplied; the furthest anchored checkpoint covers 8 record(s)",
            receipts: 1,
            verified: 1,
            checked: true,
          },
          label,
        );
        assert.equal(withKey.anchors.line.includes(uniqueService), false, label);

        const withoutKey = await verifyLedger(dir, pinned());
        assert.equal(withoutKey.ok, false, label);
        assert.deepEqual(withoutKey.problems, ["anchor-regime-mismatch: anchor line 2"], label);
        assert.deepEqual(
          withoutKey.anchors,
          {
            line: "anchors: 1 receipt(s) from http://127.0.0.1:8765, not checked: pin the service key with --anchor-key",
            receipts: 1,
            verified: 0,
            checked: false,
          },
          label,
        );
        assert.equal(withoutKey.anchors.line.includes(uniqueService), false, label);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("does not satisfy requireAnchored and refuses a v: 3 row hashing the classic checkpoint's own octets", async () => {
    const dir = copyLedger(false);
    try {
      const checkpointLine = JSON.parse(readFileSync(join(dir, "checkpoints.jsonl"), "utf8").trim()) as {
        coseHex: string;
      };
      const classicHash256 = createHash("sha256").update(Buffer.from(checkpointLine.coseHex, "hex")).digest("hex");
      const classicHash512 = createHash("sha512").update(Buffer.from(checkpointLine.coseHex, "hex")).digest("hex");
      const v3ForClassicOctets = validRegisterRow({
        checkpointHash: classicHash512,
        entryHash: createHash("sha512").update(Buffer.from(classicHash512, "hex")).digest("hex"),
      });
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify(v3ForClassicOctets)}\n`, "utf8");

      const result = await verifyLedger(dir, {
        ...pinned(),
        anchorPublicKeyPem: serviceKey,
        requireAnchored: true,
        anchorGraceMs: 0,
        nowMs: FIXTURE_END_MS + 1000,
      });
      assert.equal(result.ok, false);
      assert.equal(result.anchors.receipts, 0);
      assert.equal(result.anchors.verified, 0);
      assert.deepEqual(result.problems, [
        "anchor-regime-mismatch: anchor line 1",
        `checkpoint-not-anchored ${classicHash256.slice(0, 12)}`,
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("classifies anchor-regime-mismatch in verax report and not unclassified", async () => {
    const dir = copyLedger(true);
    try {
      const existing = readFileSync(join(dir, "checkpoint-anchors.jsonl"), "utf8");
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${existing}${JSON.stringify(validRegisterRow())}\n`, "utf8");
      const out: string[] = [];
      const code = await runReport([dir, "--from", "2026-10-01", "--to", "2026-10-02", "--json"], (line) => out.push(line));
      assert.equal(code, 1, out.join("\n"));
      const report = JSON.parse(out.join("\n")) as {
        verification: { ok: boolean; problems: string[] };
      };
      assert.equal(report.verification.ok, false);
      assert.equal(report.verification.problems.includes("anchor-regime-mismatch"), true, JSON.stringify(report.verification));
      assert.equal(report.verification.problems.includes("unclassified"), false, JSON.stringify(report.verification));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("pins pendingAnchors on a directory with a v: 3 row to today's problem", () => {
    const dir = copyLedger(false);
    try {
      // The checkpoint is waiting until the row is there.
      const before = pendingAnchors(dir, "http://127.0.0.1:8765");
      assert.equal(before.pending.length, 1);
      assert.deepEqual(before.problems, []);
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify(validRegisterRow())}\n`, "utf8");
      const refused = { pending: [], problems: ["anchor line 1 is not an anchor row"] };
      assert.deepEqual(pendingAnchors(dir, "http://127.0.0.1:8765"), refused);
      assert.deepEqual(pendingAnchors(dir, "http://127.0.0.1:8765", { checkLines: true }), refused);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("package public surface", () => {
  it("exports the new public functions and HASH_SHA512 and keeps internal readers out", async () => {
    const pkg = (await import("@verax-ai/proxy")) as Record<string, unknown>;
    assert.equal(typeof pkg.anchorEntryHashSha512, "function");
    assert.equal(typeof pkg.checkpointStatementSha512, "function");
    assert.equal(pkg.HASH_SHA512, -44);
    assert.equal(HASH_SHA512, -44);
    assert.equal("readAnchorEntries" in pkg, false);
    assert.equal("readCheckpointStatementSha512" in pkg, false);
    assert.equal("readCheckpointStatement" in pkg, false);
  });
});

describe("SHA-512 signed statement", () => {
  it("writes a tagged COSE_Sign1 with exact protected headers, 64-octet payload, and verifiable Ed25519 signature", () => {
    const bytes = checkpointStatementSha512(FIXED_128, chain, keys);
    const outer = decodeCborItem(bytes);
    assert.ok(outer instanceof CborTag && outer.tag === 18);

    const sign1 = decodeSign1(bytes);
    assert.equal(sign1.unprotected.size, 0);
    assert.deepEqual([...sign1.protectedHeader.keys()].sort((a, b) => Number(a) - Number(b)), [1, 15, 33, 258, 259]);
    assert.equal(sign1.protectedHeader.get(1), ALG_EDDSA);
    assert.equal(sign1.protectedHeader.get(258), -44);
    assert.equal(sign1.protectedHeader.get(259), "application/cose");

    const cwt = sign1.protectedHeader.get(15) as Map<unknown, unknown>;
    assert.ok(cwt instanceof Map);
    assert.equal(cwt.get(1), didX509Issuer(chain));
    assert.equal(cwt.get(2), ledgerSubject(keys.publicKeyPem));

    const x5chain = sign1.protectedHeader.get(33) as Uint8Array[];
    assert.equal(Array.isArray(x5chain) && x5chain.length, 2);
    assert.deepEqual(Buffer.from(x5chain[0]!), Buffer.from(chain[0]!));
    assert.deepEqual(Buffer.from(x5chain[1]!), Buffer.from(chain[1]!));

    assert.ok(sign1.payload instanceof Uint8Array);
    assert.equal(sign1.payload.length, 64);
    assert.deepEqual(Buffer.from(sign1.payload), Buffer.from(FIXED_128, "hex"));

    assert.equal(verify(null, sign1Structure(sign1.protectedBytes, sign1.payload), keys.publicKeyPem, sign1.signature), true);

    assert.deepEqual(readCheckpointStatementSha512(bytes, FIXED_128, keys.publicKeyPem), {
      ok: true,
      issuer: didX509Issuer(chain),
      subject: ledgerSubject(keys.publicKeyPem),
    });
  });

  it("refuses non-128-hex identities in the writer and after claims in the reader", () => {
    const validStmt = checkpointStatementSha512(FIXED_128, chain, keys);
    for (const [label, bad] of BAD_IDENTITIES) {
      assert.throws(() => checkpointStatementSha512(bad as string, chain, keys), /^Error: statement-checkpoint-hash$/, label);
      assert.deepEqual(
        readCheckpointStatementSha512(validStmt, bad as string, keys.publicKeyPem),
        { ok: false, reason: "the statement names another checkpoint" },
        label,
      );
    }

    const badIdentity = "not-128-hex";
    assert.deepEqual(readCheckpointStatementSha512(new Uint8Array([1, 2, 3]), badIdentity, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a COSE_Sign1",
    });
    assert.deepEqual(readCheckpointStatementSha512(buildCustomStatement({ alg: -7 }), badIdentity, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not EdDSA",
    });
    assert.deepEqual(readCheckpointStatementSha512(buildCustomStatement({ hashAlg: HASH_SHA256 }), badIdentity, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a SHA-512 hash envelope",
    });
    assert.deepEqual(readCheckpointStatementSha512(buildCustomStatement({ includeCwt: false }), badIdentity, keys.publicKeyPem), {
      ok: false,
      reason: "the statement names no did:x509 issuer and subject",
    });
  });

  it("reaches each of the eight refusal reasons individually and in priority order for neighbouring pairs", () => {
    // 1. Not a COSE_Sign1
    assert.deepEqual(readCheckpointStatementSha512(new Uint8Array([1, 2, 3]), FIXED_128, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a COSE_Sign1",
    });
    // 2. Not EdDSA
    assert.deepEqual(readCheckpointStatementSha512(buildCustomStatement({ alg: -7 }), FIXED_128, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not EdDSA",
    });
    // 3. Not SHA-512 hash envelope
    assert.deepEqual(readCheckpointStatementSha512(buildCustomStatement({ hashAlg: HASH_SHA256 }), FIXED_128, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a SHA-512 hash envelope",
    });
    // 4. No did:x509 issuer and subject
    assert.deepEqual(readCheckpointStatementSha512(buildCustomStatement({ includeCwt: false }), FIXED_128, keys.publicKeyPem), {
      ok: false,
      reason: "the statement names no did:x509 issuer and subject",
    });
    // 5. Another checkpoint
    assert.deepEqual(
      readCheckpointStatementSha512(
        buildCustomStatement({ payload: new Uint8Array(Buffer.from(OTHER_128, "hex")) }),
        FIXED_128,
        keys.publicKeyPem,
      ),
      { ok: false, reason: "the statement names another checkpoint" },
    );
    // 6. Signature does not verify
    assert.deepEqual(
      readCheckpointStatementSha512(buildCustomStatement({ corruptSignature: true }), FIXED_128, keys.publicKeyPem),
      { ok: false, reason: "the statement does not verify under the checkpoint key" },
    );
    // 7. x5chain leaf holds another key (CA cert from chain[1] is a valid X.509 cert holding a different key)
    assert.deepEqual(
      readCheckpointStatementSha512(buildCustomStatement({ x5chain: [new Uint8Array(chain[1]!)] }), FIXED_128, keys.publicKeyPem),
      { ok: false, reason: "the statement's x5chain leaf holds another key" },
    );
    // 8. x5chain leaf is not a certificate
    assert.deepEqual(
      readCheckpointStatementSha512(
        buildCustomStatement({ x5chain: [new Uint8Array([0x30, 0x00, 0x01, 0x02])] }),
        FIXED_128,
        keys.publicKeyPem,
      ),
      { ok: false, reason: "the statement's x5chain leaf is not a certificate" },
    );

    // Neighbouring pairs: earlier reason wins.
    // (2 + 3)
    assert.deepEqual(
      readCheckpointStatementSha512(buildCustomStatement({ alg: -7, hashAlg: HASH_SHA256 }), FIXED_128, keys.publicKeyPem),
      { ok: false, reason: "the statement is not EdDSA" },
    );
    // (3 + 4)
    assert.deepEqual(
      readCheckpointStatementSha512(buildCustomStatement({ hashAlg: HASH_SHA256, includeCwt: false }), FIXED_128, keys.publicKeyPem),
      { ok: false, reason: "the statement is not a SHA-512 hash envelope" },
    );
    // (4 + 5)
    assert.deepEqual(
      readCheckpointStatementSha512(
        buildCustomStatement({ includeCwt: false, payload: new Uint8Array(Buffer.from(OTHER_128, "hex")) }),
        FIXED_128,
        keys.publicKeyPem,
      ),
      { ok: false, reason: "the statement names no did:x509 issuer and subject" },
    );
    // (5 + 6)
    assert.deepEqual(
      readCheckpointStatementSha512(
        buildCustomStatement({ payload: new Uint8Array(Buffer.from(OTHER_128, "hex")), corruptSignature: true }),
        FIXED_128,
        keys.publicKeyPem,
      ),
      { ok: false, reason: "the statement names another checkpoint" },
    );
    // (6 + 7)
    assert.deepEqual(
      readCheckpointStatementSha512(
        buildCustomStatement({ corruptSignature: true, x5chain: [new Uint8Array(chain[1]!)] }),
        FIXED_128,
        keys.publicKeyPem,
      ),
      { ok: false, reason: "the statement does not verify under the checkpoint key" },
    );
    // (6 + 8)
    assert.deepEqual(
      readCheckpointStatementSha512(
        buildCustomStatement({ corruptSignature: true, x5chain: [new Uint8Array([0x30, 0x00, 0x01, 0x02])] }),
        FIXED_128,
        keys.publicKeyPem,
      ),
      { ok: false, reason: "the statement does not verify under the checkpoint key" },
    );
  });

  it("refuses cross-hash statements and wrong-width payloads signed after payload change", () => {
    const classicStmt = checkpointStatement(FIXED_64, chain, keys);
    const sha512Stmt = checkpointStatementSha512(FIXED_128, chain, keys);

    // Real -16 statement in SHA-512 reader, and -16 with 64-octet payload in SHA-512 reader.
    assert.deepEqual(readCheckpointStatementSha512(classicStmt, FIXED_128, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a SHA-512 hash envelope",
    });
    const minus16With64 = buildCustomStatement({
      hashAlg: HASH_SHA256,
      payload: new Uint8Array(Buffer.from(FIXED_128, "hex")),
    });
    assert.deepEqual(readCheckpointStatementSha512(minus16With64, FIXED_128, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a SHA-512 hash envelope",
    });

    // Real -44 statement in classic reader, and -44 with 32-octet payload in classic reader.
    assert.deepEqual(readCheckpointStatement(sha512Stmt, FIXED_64, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a SHA-256 hash envelope",
    });
    const minus44With32 = buildCustomStatement({
      hashAlg: HASH_SHA512,
      payload: new Uint8Array(Buffer.from(FIXED_128.slice(0, 64), "hex")),
    });
    assert.deepEqual(readCheckpointStatement(minus44With32, FIXED_64, keys.publicKeyPem), {
      ok: false,
      reason: "the statement is not a SHA-256 hash envelope",
    });

    // Wrong width with the reader's own hash number: -44 with first 32 octets of identity, -16 with 64 octets.
    assert.deepEqual(readCheckpointStatementSha512(minus44With32, FIXED_128, keys.publicKeyPem), {
      ok: false,
      reason: "the statement names another checkpoint",
    });
    assert.deepEqual(readCheckpointStatement(minus16With64, FIXED_64, keys.publicKeyPem), {
      ok: false,
      reason: "the statement names another checkpoint",
    });
  });

  it("pins classic checkpointStatement octets byte-for-byte to the base literal", () => {
    const classic = checkpointStatement(FIXED_64, chain, keys);
    assert.equal(Buffer.from(classic).toString("hex"), BASE_CLASSIC_STATEMENT_HEX);
  });

  it("keeps the classic writer and reader taking a String object, and the SHA-512 ones refusing it", () => {
    const boxed = new String(FIXED_64) as unknown as string;
    const classic = checkpointStatement(boxed, chain, keys);
    assert.equal(Buffer.from(classic).toString("hex"), BASE_CLASSIC_STATEMENT_HEX);
    assert.equal(readCheckpointStatement(classic, boxed, keys.publicKeyPem).ok, true);
    const identity = "ab".repeat(64);
    const boxedIdentity = new String(identity) as unknown as string;
    assert.throws(() => checkpointStatementSha512(boxedIdentity, chain, keys), { message: "statement-checkpoint-hash" });
    assert.deepEqual(readCheckpointStatementSha512(checkpointStatementSha512(identity, chain, keys), boxedIdentity, keys.publicKeyPem), {
      ok: false,
      reason: "the statement names another checkpoint",
    });
  });
});

describe("crypto inventory row for SHA-512 signed statement", () => {
  it("reports signed-statement-sha512-hash with all seven values matching a written statement", () => {
    const report = collectCryptoInventory({ env: cleanEnv(), stateDir: null, cwd: process.cwd() });
    const row = report.rows.find((item) => item.id === "signed-statement-sha512-hash");
    assert.ok(row, "signed-statement-sha512-hash row missing");

    const statement = checkpointStatementSha512(FIXED_128, chain, keys);
    const decoded = decodeSign1(statement);
    const label258 = decoded.protectedHeader.get(258);

    assert.deepEqual(row.identifier, { namespace: "COSE", value: -44 });
    assert.equal(row.identifier?.value, label258);
    assert.equal(row.algorithm, "SHA-512");
    assert.equal(row.class, "hash");
    assert.equal(row.status, "supported");
    assert.equal(row.scope, "code-profile");
    assert.equal(row.source, "code-constant");
    assert.equal(row.reason, null);
  });
});

describe("signing-observation classifier for SHA-512 signed statements", () => {
  const ctx = { site: null, callers: [] };
  const cwtClaims = cborMap([
    [1, didX509Issuer(chain)],
    [2, ledgerSubject(keys.publicKeyPem)],
  ]);
  const x5chainVal = chain.map((der) => new Uint8Array(der));
  const payload32 = new Uint8Array(Buffer.from(FIXED_64, "hex"));
  const payload64 = new Uint8Array(Buffer.from(FIXED_128, "hex"));
  const sig1 = (entries: Array<[CborVal, CborVal]>, payload: Uint8Array): Buffer =>
    Buffer.from(sign1Structure(encodeCbor(cborMap(entries)), payload));

  it("classifies 64-octet payload with label 258 = -44 as scitt-signed-statement", () => {
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [15, cwtClaims], [258, -44], [259, "application/cose"]], payload64), ctx),
      BASE_STATEMENT_CLASSIFIED,
    );
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [258, -44]], payload64), ctx),
      BASE_STATEMENT_CLASSIFIED,
    );
  });

  it("keeps base classification for 64-octet payloads with label 258 = -16 or without label 258 (CWT or x5chain)", () => {
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [15, cwtClaims], [258, -16], [259, "application/cose"]], payload64), ctx),
      BASE_UNCLASSIFIED_COSE,
    );
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [15, cwtClaims], [259, "application/cose"]], payload64), ctx),
      BASE_UNCLASSIFIED_COSE,
    );
    // Repeat both negative 64-octet cases with x5chain present and CWT claims absent.
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [33, x5chainVal], [258, -16], [259, "application/cose"]], payload64), ctx),
      BASE_UNCLASSIFIED_COSE,
    );
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [33, x5chainVal], [259, "application/cose"]], payload64), ctx),
      BASE_UNCLASSIFIED_COSE,
    );
  });

  it("keeps VDS and known content types ahead of label 258 = -44", () => {
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [258, -44], [395, 1]], payload64), ctx),
      { recordType: "anchor-receipt", how: "bytes", reason: null },
    );
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [258, -44], [395, VDS_RFC9162_SHA512]], payload64), ctx),
      { recordType: "anchor-receipt-sha512", how: "bytes", reason: null },
    );
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [3, "application/cedulon-checkpoint+cbor"], [258, -44]], payload64), ctx),
      { recordType: "witness-checkpoint", how: "bytes", reason: null },
    );
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [3, "application/cedulon-decision-record+cbor"], [258, -44]], payload64), ctx),
      { recordType: null, how: "unclassified", reason: "decision-payload-not-map" },
    );
    const outcome64 = Buffer.from('{"ref":"r","effectHash":"a","witnessClass":"self","pad":"12345"}', "utf8");
    assert.equal(outcome64.length, 64);
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [3, "application/json"], [258, -44]], new Uint8Array(outcome64)), ctx),
      { recordType: "outcome-attestation", how: "bytes", reason: null },
    );
  });

  it("pins today's 32-octet scitt-signed-statement classification", () => {
    assert.deepEqual(
      classifySignedBytes(
        sig1([[1, -8], [15, cwtClaims], [33, x5chainVal], [258, -16], [259, "application/cose"]], payload32),
        ctx,
      ),
      BASE_STATEMENT_CLASSIFIED,
    );
    assert.deepEqual(
      classifySignedBytes(sig1([[1, -8], [15, cwtClaims], [258, -16]], payload32), ctx),
      BASE_STATEMENT_CLASSIFIED,
    );
  });
});
