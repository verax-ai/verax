import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { ALGORITHM_TABLE, type AlgorithmFact } from "../packages/body/src/crypto-algorithms.ts";
import { renderCryptoCbom } from "../packages/body/src/crypto-cbom.ts";
import { collectCryptoInventory, type CryptoInventoryReport, type CryptoInventoryRow } from "../packages/body/src/crypto-inventory.ts";
import { SECRET_VALUE_RE } from "../packages/body/src/secret-pattern.ts";
import { defaultElevated } from "../packages/body/src/install.ts";
import { keepSigningObserveEnv } from "./signing-observe-env.ts";

// An elevated test process (the Windows CI runner) runs the built CLI elevated, and an elevated
// run refuses code the user can change (R14-9). That refusal is what such a run checks; the
// non-elevated runners check the document.
const ELEVATED = defaultElevated();
function refusedAsElevated(status: number | null, stderr: string): boolean {
  if (!ELEVATED) return false;
  assert.equal(status, 78, stderr);
  assert.match(stderr, /the verax code at .+ can be changed by/);
  return true;
}

const require = createRequire(import.meta.url);
type Validator = ((data: unknown) => boolean) & { errors?: unknown };
type AjvInstance = { addSchema(schema: object): void; compile(schema: object): Validator };
const Ajv = require("ajv") as new (options: object) => AjvInstance;
const addFormats = require("ajv-formats") as (ajv: AjvInstance) => void;

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const schemaDir = join(root, "tests", "fixtures", "cyclonedx-1.6");
const distCli = join(root, "packages", "body", "dist", "cli.js");
const HOST = "sentinel-host-pqv0.invalid";
const TOKEN = "sk-sentinel-anchor-pqv0";
const PRIVATE = "sentinel-private-pqv0";

type AlgorithmProperties = {
  primitive?: string;
  parameterSetIdentifier?: string;
  cryptoFunctions?: string[];
  classicalSecurityLevel?: number;
  nistQuantumSecurityLevel?: number;
  curve?: string;
};

type Bom = {
  $schema: string;
  bomFormat: string;
  specVersion: string;
  version: number;
  metadata: { timestamp: string; properties: { name: string; value: string }[] };
  components: {
    type: string;
    name: string;
    "bom-ref": string;
    cryptoProperties: { assetType: string; oid?: string; algorithmProperties?: AlgorithmProperties };
    properties: { name: string; value: string }[];
  }[];
  dependencies?: { ref: string; dependsOn?: string[] }[];
};

const PROPERTY_KEYS = ["primitive", "parameterSetIdentifier", "curve", "cryptoFunctions", "classicalSecurityLevel", "nistQuantumSecurityLevel"];

/** Primary-source values. Every expected field is a literal in this map. */
const PINNED: Record<string, { oid?: string; classical?: number; quantum?: number; curve?: string; primitive: string; parameterSetIdentifier?: string; cryptoFunctions: readonly string[] }> = {
  "ML-DSA-87": { oid: "2.16.840.1.101.3.4.3.19", quantum: 5, primitive: "signature", parameterSetIdentifier: "ML-DSA-87", cryptoFunctions: ["keygen", "sign", "verify"] },
  Ed25519: { oid: "1.3.101.112", classical: 128, quantum: 0, primitive: "signature", cryptoFunctions: ["keygen", "sign", "verify"] },
  Ed448: { oid: "1.3.101.113", quantum: 0, primitive: "signature", cryptoFunctions: [] },
  EdDSA: { quantum: 0, primitive: "signature", cryptoFunctions: ["sign", "verify"] },
  ES256: { oid: "1.2.840.10045.4.3.2", classical: 128, quantum: 0, primitive: "signature", cryptoFunctions: ["keygen", "sign", "verify"] },
  ES384: { oid: "1.2.840.10045.4.3.3", classical: 192, quantum: 0, primitive: "signature", cryptoFunctions: ["verify"] },
  RS256: { oid: "1.2.840.113549.1.1.11", quantum: 0, primitive: "signature", cryptoFunctions: ["verify"] },
  "SHA-256": { oid: "2.16.840.1.101.3.4.2.1", primitive: "hash", parameterSetIdentifier: "256", cryptoFunctions: ["digest"] },
  "SHA-512": { oid: "2.16.840.1.101.3.4.2.3", primitive: "hash", parameterSetIdentifier: "512", cryptoFunctions: ["digest"] },
  "HMAC-SHA256": { oid: "1.2.840.113549.2.9", classical: 256, primitive: "mac", cryptoFunctions: ["tag"] },
  ec: { primitive: "unknown", cryptoFunctions: [] },
  rsa: { primitive: "unknown", cryptoFunctions: [] },
  "ECDSA-P256": { oid: "1.2.840.10045.2.1", classical: 128, quantum: 0, curve: "P-256", primitive: "signature", parameterSetIdentifier: "P-256", cryptoFunctions: ["verify"] },
  "P-256": { oid: "1.2.840.10045.2.1", classical: 128, quantum: 0, curve: "P-256", primitive: "unknown", parameterSetIdentifier: "P-256", cryptoFunctions: [] },
  "ECDSA-P384": { oid: "1.2.840.10045.2.1", classical: 192, quantum: 0, curve: "P-384", primitive: "signature", parameterSetIdentifier: "P-384", cryptoFunctions: ["verify"] },
  "P-384": { oid: "1.2.840.10045.2.1", classical: 192, quantum: 0, curve: "P-384", primitive: "unknown", parameterSetIdentifier: "P-384", cryptoFunctions: [] },
  "ECDSA-P521": { oid: "1.2.840.10045.2.1", classical: 256, quantum: 0, curve: "P-521", primitive: "signature", parameterSetIdentifier: "P-521", cryptoFunctions: ["verify"] },
  "P-521": { oid: "1.2.840.10045.2.1", classical: 256, quantum: 0, curve: "P-521", primitive: "unknown", parameterSetIdentifier: "P-521", cryptoFunctions: [] },
  "RSA-2048": { oid: "1.2.840.113549.1.1.1", classical: 112, quantum: 0, primitive: "unknown", parameterSetIdentifier: "2048", cryptoFunctions: [] },
  "RSA-3072": { oid: "1.2.840.113549.1.1.1", classical: 128, quantum: 0, primitive: "unknown", parameterSetIdentifier: "3072", cryptoFunctions: [] },
  "RSA-7680": { oid: "1.2.840.113549.1.1.1", classical: 192, quantum: 0, primitive: "unknown", parameterSetIdentifier: "7680", cryptoFunctions: [] },
  "RSA-15360": { oid: "1.2.840.113549.1.1.1", classical: 256, quantum: 0, primitive: "unknown", parameterSetIdentifier: "15360", cryptoFunctions: [] },
  "RSASSA-PSS": { oid: "1.2.840.113549.1.1.10", quantum: 0, primitive: "signature", cryptoFunctions: ["verify"] },
  X25519: { oid: "1.3.101.110", curve: "curve25519", primitive: "key-agree", cryptoFunctions: ["keygen"] },
  "ML-KEM-768": { oid: "2.16.840.1.101.3.4.4.2", quantum: 3, primitive: "kem", parameterSetIdentifier: "ML-KEM-768", cryptoFunctions: ["keygen", "decapsulate"] },
  X25519MLKEM768: { primitive: "key-agree", cryptoFunctions: ["keygen", "decapsulate"] },
};

function readSchema(name: string): object {
  return JSON.parse(readFileSync(join(schemaDir, name), "utf8")) as object;
}

function cycloneValidator(): Validator {
  const ajv = new Ajv({ strict: false, allErrors: true, validateSchema: false, logger: false });
  addFormats(ajv);
  ajv.addSchema(readSchema("spdx.schema.json"));
  ajv.addSchema(readSchema("jsf-0.82.schema.json"));
  return ajv.compile(readSchema("bom-1.6.schema.json"));
}

const validate = cycloneValidator();

function eligible(row: CryptoInventoryRow): boolean {
  if (row.operation === "version") return false;
  if (row.algorithm === null) return false;
  return row.status === "measured" || row.status === "configured" || row.status === "supported";
}

function bomOf(text: string): Bom {
  return JSON.parse(text) as Bom;
}

function levelAgrees(className: string | null, level: number | undefined, label: string): void {
  if (className === "post-quantum") assert.ok(level !== undefined && level >= 1, label);
  if (level !== undefined && level >= 1) assert.equal(className, "post-quantum", label);
}

function assertQuantumAgrees(report: CryptoInventoryReport): void {
  for (const [name, fact] of Object.entries(ALGORITHM_TABLE)) {
    levelAgrees(fact.class, fact.nistQuantumSecurityLevel, name);
    if (fact.primitive === "signature") assert.equal(typeof fact.nistQuantumSecurityLevel, "number", name);
  }
  for (const row of report.rows) {
    const fact = row.algorithm === null ? undefined : ALGORITHM_TABLE[row.algorithm];
    levelAgrees(row.class, fact?.nistQuantumSecurityLevel, row.id);
  }
}

function assertComponentFacts(report: CryptoInventoryReport, bom: Bom): void {
  assertQuantumAgrees(report);
  for (const component of bom.components) {
    const fact: AlgorithmFact | undefined = ALGORITHM_TABLE[component.name];
    const pinned = PINNED[component.name];
    assert.ok(fact, component.name);
    assert.ok(pinned, component.name);
    const props = component.cryptoProperties.algorithmProperties;
    assert.ok(props, component.name);
    assert.equal(props.primitive, pinned.primitive, component.name);
    assert.equal(fact.primitive, pinned.primitive, component.name);
    assert.deepEqual(props.cryptoFunctions, [...pinned.cryptoFunctions], component.name);
    assert.deepEqual([...fact.cryptoFunctions], [...pinned.cryptoFunctions], component.name);
    assert.equal(props.parameterSetIdentifier, pinned.parameterSetIdentifier, component.name);
    assert.equal(fact.parameterSetIdentifier, pinned.parameterSetIdentifier, component.name);
    assert.equal(props.curve, pinned.curve, component.name);
    assert.equal(fact.curve, pinned.curve, component.name);
    assert.equal(props.classicalSecurityLevel, pinned.classical, component.name);
    assert.equal(fact.classicalSecurityLevel, pinned.classical, component.name);
    assert.equal(props.nistQuantumSecurityLevel, pinned.quantum, component.name);
    assert.equal(fact.nistQuantumSecurityLevel, pinned.quantum, component.name);
    assert.equal(component.cryptoProperties.oid, pinned.oid, component.name);
    assert.equal(fact.oid, pinned.oid, component.name);
    if (props.primitive === "signature") assert.equal(typeof props.nistQuantumSecurityLevel, "number", component.name);
    for (const key of Object.keys(props)) assert.ok(PROPERTY_KEYS.includes(key), `${component.name} ${key}`);
    levelAgrees(fact.class, props.nistQuantumSecurityLevel, component.name);
    const mark = component["bom-ref"].indexOf("#");
    if (mark === -1) {
      const id = component.properties.find((property) => property.name === "verax:crypto:row-id")?.value;
      const row = report.rows.find((item) => item.id === id);
      assert.ok(row, component.name);
      assert.equal(row.class, fact.class, row.id);
    } else {
      const parentId = component["bom-ref"].slice("verax:crypto:".length, mark);
      const parent = report.rows.find((item) => item.id === parentId);
      assert.ok(parent, component.name);
      assert.equal(parent.algorithm, "X25519MLKEM768");
      assert.equal(component.name, component["bom-ref"].slice(mark + 1));
      assert.ok(component.name === "ML-KEM-768" || component.name === "X25519");
    }
  }
}

function assertClassesFromTable(report: CryptoInventoryReport): void {
  for (const row of report.rows) {
    if (row.algorithm === null) continue;
    const fact = ALGORITHM_TABLE[row.algorithm];
    assert.ok(fact, `${row.id} ${row.algorithm}`);
    assert.equal(row.class, fact.class, row.id);
  }
}

function cleanEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.toUpperCase().startsWith("VERAX_") && value !== undefined) env[key] = value;
  }
  return keepSigningObserveEnv(env);
}

function assertParity(report: CryptoInventoryReport, bom: Bom): void {
  const rowProps = bom.metadata.properties.filter((property) => property.name.startsWith("verax:crypto:row:"));
  assert.deepEqual(
    rowProps.map((property) => property.name),
    report.rows.map((row) => `verax:crypto:row:${row.id}`),
  );
  assert.equal(new Set(rowProps.map((property) => property.name)).size, rowProps.length);
  for (let i = 0; i < report.rows.length; i += 1) {
    assert.deepEqual(JSON.parse(rowProps[i]!.value), report.rows[i]);
  }
  const expected = report.rows.filter(eligible);
  const rowComponents = bom.components.filter((component) => !component["bom-ref"].includes("#"));
  const extras = bom.components.filter((component) => component["bom-ref"].includes("#"));
  assert.deepEqual(
    rowComponents.map((component) => component["bom-ref"]),
    expected.map((row) => `verax:crypto:${row.id}`),
  );
  const expectedExtras: string[] = [];
  for (const row of expected) {
    if (row.algorithm !== "X25519MLKEM768") continue;
    expectedExtras.push(`verax:crypto:${row.id}#ML-KEM-768`, `verax:crypto:${row.id}#X25519`);
  }
  assert.deepEqual(
    extras.map((component) => component["bom-ref"]),
    expectedExtras,
  );
  assert.deepEqual(
    bom.dependencies ?? [],
    expected
      .filter((row) => row.algorithm === "X25519MLKEM768")
      .map((row) => ({
        ref: `verax:crypto:${row.id}`,
        dependsOn: [`verax:crypto:${row.id}#ML-KEM-768`, `verax:crypto:${row.id}#X25519`],
      })),
  );
  assert.equal(new Set(bom.components.map((component) => component["bom-ref"])).size, bom.components.length);
  for (const component of rowComponents) {
    const id = component.properties.find((property) => property.name === "verax:crypto:row-id")?.value;
    const scope = component.properties.find((property) => property.name === "verax:crypto:scope")?.value;
    const row = report.rows.find((item) => item.id === id);
    assert.ok(row);
    assert.equal(component.type, "cryptographic-asset");
    assert.equal(component.cryptoProperties.assetType, "algorithm");
    assert.equal(component.name, row.algorithm);
    assert.equal(component["bom-ref"], `verax:crypto:${row.id}`);
    assert.equal(scope, row.scope);
    assert.equal(eligible(row), true);
  }
  for (const row of report.rows) {
    const ref = `verax:crypto:${row.id}`;
    assert.equal(bom.components.some((component) => component["bom-ref"] === ref), eligible(row), row.id);
  }
}

describe("cyclonedx cbom", () => {
  it("keeps the vendored schemas and their digests", () => {
    const readme = readFileSync(join(schemaDir, "README.md"), "utf8");
    for (const [name, digest] of [
      ["bom-1.6.schema.json", "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93"],
      ["spdx.schema.json", "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e"],
      ["jsf-0.82.schema.json", "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae"],
    ] as const) {
      const bytes = readFileSync(join(schemaDir, name));
      assert.equal(createHash("sha256").update(bytes).digest("hex"), digest);
      assert.equal(readme.includes(digest), true);
      assert.equal(bytes.includes(0), false);
    }
    assert.equal(readme.includes("55343ba19dee1785acf1ce9191540d5fd7b590db"), true);
    assert.equal(readme.includes("Apache-2.0"), true);
  });

  it("cites Shor and NIST IR 8105 for a quantum level of zero", () => {
    const source = readFileSync(join(root, "packages", "body", "src", "crypto-algorithms.ts"), "utf8");
    assert.equal(source.includes("10.1137/S0097539795293172"), true);
    assert.equal(source.includes("NIST.IR.8105"), true);
  });

  it("matches every row, keeps version rows as metadata, and validates offline", () => {
    const fixed: CryptoInventoryReport = {
      schemaVersion: 1,
      observedAt: "2026-12-04T00:00:00.000Z",
      observer: { process: "verax crypto", node: "24.22.1", openssl: "3.5.9", bodyVersion: "0.11.0" },
      signingCoverage: [],
      rows: [
        {
          id: "runtime-node",
          component: "node",
          role: "runtime",
          operation: "version",
          algorithm: "SHA-256",
          identifier: null,
          class: "not-applicable",
          status: "measured",
          source: "runtime-probe",
          scope: "cli-runtime",
          reason: null,
        },
        {
          id: "merkle-hash",
          component: "receipt-proof",
          role: "inclusion",
          operation: "hash",
          algorithm: "SHA-256",
          identifier: null,
          class: "hash",
          status: "supported",
          source: "code-constant",
          scope: "code-profile",
          reason: null,
        },
        {
          id: "decision-cose-alg.stored",
          component: "stored-header",
          role: "decision-record",
          operation: "sample",
          algorithm: "Ed25519",
          identifier: { namespace: "COSE", value: -19 },
          class: "classical",
          status: "measured",
          source: "ledger-header",
          scope: "stored-header",
          reason: "unverified-header",
        },
        {
          id: "anchor-receipt-alg",
          component: "stored-header",
          role: "anchor-receipt",
          operation: "sample",
          algorithm: "ES256",
          identifier: { namespace: "COSE", value: -7 },
          class: "classical",
          status: "not-measured",
          source: "ledger-header",
          scope: "stored-header",
          reason: "sample-absent",
        },
        {
          id: "effect-key",
          component: "state-key",
          role: "effect",
          operation: "public-metadata",
          algorithm: null,
          identifier: null,
          class: null,
          status: "error",
          source: "key-file",
          scope: "state-metadata",
          reason: "public-key-not-spki",
        },
      ],
    };
    const text = renderCryptoCbom(fixed);
    assert.ok(text?.endsWith("\n"));
    const bom = bomOf(text!);
    assert.equal(bom.$schema, "https://cyclonedx.org/schema/bom-1.6.schema.json");
    assert.equal(bom.bomFormat, "CycloneDX");
    assert.equal(bom.specVersion, "1.6");
    assert.equal(bom.version, 1);
    assert.equal(bom.metadata.properties.find((property) => property.name === "verax:crypto:schemaVersion")?.value, "1");
    assert.deepEqual(JSON.parse(bom.metadata.properties.find((property) => property.name === "verax:crypto:observer")!.value), fixed.observer);
    assert.equal(bom.metadata.properties.length, fixed.rows.length + 2);
    assertParity(fixed, bom);
    assertComponentFacts(fixed, bom);
    assert.deepEqual(
      bom.components.map((component) => component["bom-ref"]),
      ["verax:crypto:merkle-hash", "verax:crypto:decision-cose-alg.stored"],
    );
    const originalFetch = globalThis.fetch;
    let fetches = 0;
    globalThis.fetch = (() => {
      fetches += 1;
      throw new Error("network");
    }) as typeof fetch;
    try {
      assert.equal(validate(bom), true, JSON.stringify(validate.errors));
    } finally {
      globalThis.fetch = originalFetch;
    }
    assert.equal(fetches, 0);
    const otherVersion = structuredClone(bom);
    otherVersion.specVersion = "9.9";
    assert.equal(validate(otherVersion), true, JSON.stringify(validate.errors));
    assert.equal(bom.specVersion, "1.6");
    const broken = structuredClone(bom);
    delete (broken.components[0] as { name?: string }).name;
    assert.equal(validate(broken), false);
    const wrongType = structuredClone(bom);
    wrongType.components[0]!.type = "not-a-component";
    assert.equal(validate(wrongType), false);
  });

  it("validates a built CLI document and leaves secrets out of it", () => {
    const env: NodeJS.ProcessEnv = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (!key.toUpperCase().startsWith("VERAX_") && value !== undefined) env[key] = value;
    }
    keepSigningObserveEnv(env);
    env.VERAX_ANCHOR_TOKEN = TOKEN;
    env.VERAX_ANCHOR_SERVICE = `https://${HOST}/anchor`;
    const dir = mkdtempSync(join(tmpdir(), "verax-cbom-"));
    try {
      writeFileSync(join(dir, "secret.pem"), `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----\n`);
      const ran = spawnSync(process.execPath, [distCli, "crypto", "--format", "cbom"], {
        cwd: dir,
        env,
        encoding: "utf8",
      });
      if (refusedAsElevated(ran.status, ran.stderr ?? "")) return;
      assert.equal(ran.status, 0, ran.stderr ?? "");
      assert.equal(ran.stderr, "");
      assert.ok(ran.stdout?.endsWith("\n"));
      const bom = bomOf(ran.stdout!);
      assert.equal(bom.specVersion, "1.6");
      assert.equal(validate(bom), true, JSON.stringify(validate.errors));
      const rendered = `${ran.stdout}${ran.stderr}`;
      for (const sentinel of [HOST, TOKEN, PRIVATE, "-----BEGIN"]) {
        assert.equal(rendered.includes(sentinel), false, sentinel);
      }
      assert.equal(SECRET_VALUE_RE.test(rendered), false);
      const report = collectCryptoInventory({ env, stateDir: null, cwd: dir });
      const fromCollector = renderCryptoCbom(report);
      assert.ok(fromCollector);
      assertParity(report, bomOf(fromCollector));
      assertClassesFromTable(report);
      assertComponentFacts(report, bomOf(fromCollector));
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:runtime-node"), false);
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:runtime-openssl"), false);
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:merkle-hash"), true);
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:merkle-sha512-hash"), true);
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:merkle-tree-sha512-hash"), true);
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:receipt-sha512-accept.-8"), true);
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:receipt-sha512-accept.-50"), true);
      assert.equal(bom.components.some((component) => component["bom-ref"] === "verax:crypto:signed-statement-sha512-hash"), true);
      for (const component of bom.components) {
        const props = component.cryptoProperties.algorithmProperties;
        assert.equal(typeof props?.primitive, "string", component.name);
        if (props?.primitive === "signature") assert.equal(typeof props.nistQuantumSecurityLevel, "number", component.name);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gives every named row the table class, including an ec key and an rsa key", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-cbom-keys-"));
    try {
      mkdirSync(join(dir, "keys"));
      const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "pem" });
      const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" });
      writeFileSync(join(dir, "keys", "record.public.pem"), ec);
      writeFileSync(join(dir, "keys", "effect.public.pem"), rsa);
      const report = collectCryptoInventory({ env: cleanEnv(), stateDir: dir, cwd: dir });
      assert.equal(report.rows.find((row) => row.id === "record-key")?.algorithm, "ec");
      assert.equal(report.rows.find((row) => row.id === "effect-key")?.algorithm, "rsa");
      assertClassesFromTable(report);
      const text = renderCryptoCbom(report);
      assert.ok(text);
      const bom = bomOf(text);
      assertComponentFacts(report, bom);
      assert.equal(validate(bom), true, JSON.stringify(validate.errors));
      const names = new Set(bom.components.map((component) => component.name));
      for (const name of ["ec", "rsa", "Ed25519", "EdDSA", "ES256", "ES384", "RS256", "SHA-256", "SHA-512", "HMAC-SHA256", "ML-DSA-87"]) {
        assert.equal(names.has(name), true, name);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("renders every table entry, and a signature component without a category fails the check", () => {
    const rows: CryptoInventoryRow[] = Object.entries(ALGORITHM_TABLE).map(([name, fact], index) => ({
      id: `table-${index}`,
      component: "algorithm-table",
      role: "fact",
      operation: "sign",
      algorithm: name,
      identifier: null,
      class: fact.class,
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      reason: null,
    }));
    const report: CryptoInventoryReport = {
      schemaVersion: 1,
      observedAt: "2026-12-04T00:00:00.000Z",
      observer: { process: "verax crypto", node: "24.22.1", openssl: "3.5.9", bodyVersion: "0.11.0" },
      signingCoverage: [],
      rows,
    };
    const text = renderCryptoCbom(report);
    assert.ok(text);
    const bom = bomOf(text);
    const hybrids = rows.filter((row) => row.algorithm === "X25519MLKEM768").length;
    assert.equal(bom.components.length, Object.keys(ALGORITHM_TABLE).length + hybrids * 2);
    assertComponentFacts(report, bom);
    assert.equal(validate(bom), true, JSON.stringify(validate.errors));
    const stripped = structuredClone(bom);
    const signature = stripped.components.find((component) => component.cryptoProperties.algorithmProperties?.primitive === "signature");
    assert.ok(signature);
    delete signature.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel;
    let missing = false;
    try {
      assertComponentFacts(report, stripped);
    } catch {
      missing = true;
    }
    assert.equal(missing, true);
    const noPrimitive = structuredClone(bom);
    delete noPrimitive.components[0]?.cryptoProperties.algorithmProperties?.primitive;
    missing = false;
    try {
      assertComponentFacts(report, noPrimitive);
    } catch {
      missing = true;
    }
    assert.equal(missing, true);
  });

  it("states X25519MLKEM768 as ML-KEM-768 and X25519, with category 3 only on ML-KEM-768", () => {
    const row: CryptoInventoryRow = {
      id: "outbound-tls.anchor.anchor-1",
      component: "tls",
      role: "anchor",
      operation: "connect",
      algorithm: "X25519MLKEM768",
      identifier: null,
      class: "hybrid",
      status: "measured",
      source: "tls-handshake",
      scope: "direct-tls",
      reason: null,
    };
    const report: CryptoInventoryReport = {
      schemaVersion: 1,
      observedAt: "2026-12-04T00:00:00.000Z",
      observer: { process: "verax crypto", node: "24.22.1", openssl: "3.5.9", bodyVersion: "0.11.0" },
      signingCoverage: [],
      rows: [row],
    };
    const text = renderCryptoCbom(report);
    assert.ok(text);
    const bom = bomOf(text);
    assert.equal(validate(bom), true, JSON.stringify(validate.errors));
    const hybrid = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1");
    const mlkem = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1#ML-KEM-768");
    const x25519 = bom.components.find((component) => component["bom-ref"] === "verax:crypto:outbound-tls.anchor.anchor-1#X25519");
    assert.deepEqual(hybrid, {
      type: "cryptographic-asset",
      name: "X25519MLKEM768",
      "bom-ref": "verax:crypto:outbound-tls.anchor.anchor-1",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "key-agree",
          cryptoFunctions: ["keygen", "decapsulate"],
        },
      },
      properties: [
        { name: "verax:crypto:row-id", value: "outbound-tls.anchor.anchor-1" },
        { name: "verax:crypto:scope", value: "direct-tls" },
      ],
    });
    assert.deepEqual(mlkem, {
      type: "cryptographic-asset",
      name: "ML-KEM-768",
      "bom-ref": "verax:crypto:outbound-tls.anchor.anchor-1#ML-KEM-768",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "kem",
          parameterSetIdentifier: "ML-KEM-768",
          cryptoFunctions: ["keygen", "decapsulate"],
          nistQuantumSecurityLevel: 3,
        },
        oid: "2.16.840.1.101.3.4.4.2",
      },
      properties: [
        { name: "verax:crypto:row-id", value: "outbound-tls.anchor.anchor-1" },
        { name: "verax:crypto:scope", value: "direct-tls" },
      ],
    });
    assert.deepEqual(x25519, {
      type: "cryptographic-asset",
      name: "X25519",
      "bom-ref": "verax:crypto:outbound-tls.anchor.anchor-1#X25519",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "key-agree",
          cryptoFunctions: ["keygen"],
          curve: "curve25519",
        },
        oid: "1.3.101.110",
      },
      properties: [
        { name: "verax:crypto:row-id", value: "outbound-tls.anchor.anchor-1" },
        { name: "verax:crypto:scope", value: "direct-tls" },
      ],
    });
    assert.deepEqual(bom.dependencies, [
      {
        ref: "verax:crypto:outbound-tls.anchor.anchor-1",
        dependsOn: [
          "verax:crypto:outbound-tls.anchor.anchor-1#ML-KEM-768",
          "verax:crypto:outbound-tls.anchor.anchor-1#X25519",
        ],
      },
    ]);
  });
});
