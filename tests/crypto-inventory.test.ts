import { strict as assert } from "node:assert";
import { createHook } from "node:async_hooks";
import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { buildCheckpointClaims, signCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, signDecisionRecord, type DecisionRecordClaims } from "@cedulon/core";
import { coseFromHex, decodeCbor, decodeCoseSign1, fixtureEd25519Pems, isCborMap, mapGet } from "@cedulon/cose";
import { verifyEffectExtract, type EffectRow } from "@cedulon/effect-extract";
import { operatorRemovalMark, signEffectAttestation } from "@verax-ai/proxy";

import { leafHash, MerkleLog, MERKLE_HASH } from "../packages/anchor-service/src/merkle.ts";
import { issueReceipt } from "../packages/anchor-service/src/receipt.ts";
import { renderCryptoCbom } from "../packages/body/src/crypto-cbom.ts";
import {
  collectCryptoInventory,
  presentCryptoReport,
  renderCryptoJson,
  renderCryptoText,
  CRYPTO_JSON_LIMIT,
  CRYPTO_PEM_LIMIT,
  type CryptoInventoryReport,
  type CryptoInventoryRow,
} from "../packages/body/src/crypto-inventory.ts";
import { CRYPTO_DECISION_PIECE_LIMIT, CRYPTO_MANIFEST_LIMIT_BYTES, CRYPTO_SAMPLE_TAIL_BYTES } from "../packages/body/src/crypto-samples.ts";
import { ML_DSA_MESSAGE_UTF8, ML_DSA_SIGNATURE_BASE64, ML_DSA_SPKI_DER_BASE64 } from "../packages/body/src/crypto-ml-dsa-vector.ts";
import { SECRET_VALUE_RE } from "../packages/body/src/secret-pattern.ts";
import { storedCoseKeyAlgorithm } from "../packages/body/src/webauthn-verify.ts";
import { legacyPieceRow, newPieceRow, writeLedgerManifest } from "../packages/proxy/src/ledger-manifest.ts";
import { ALG_EDDSA, HASH_SHA256, checkpointStatement, readIssuerChain } from "../packages/proxy/src/signed-statement.ts";
import { RECEIPT_ACCEPTANCE, RECEIPT_PROOF_HASH, decodeSign1, rootFromInclusion } from "../packages/proxy/src/transparency-receipt.ts";

const HOST = "sentinel-host-pqv0.invalid";
const PATH = "sentinel-path-pqv0";
const QUERY = "sentinelquery=pqv0";
const USER = "sentinel-user-pqv0";
const PASS = "sentinel-pass-pqv0";
const HEADER = "sentinel-header-pqv0";
const BEARER = "Bearer sentinel-bearer-pqv0";
const COMMAND = "sentinel-command-pqv0";
const CREDENTIAL = "sentinel-credential-pqv0";
const PRIVATE = "sentinel-private-pqv0";
const JWK_D = "sentinel-jwk-d-pqv0";
const JWK_X = "sentinel-jwk-x-pqv0";
const ANCHOR_TOKEN = "sk-sentinel-anchor-pqv0";
const ARG = "sentinel-arg-pqv0";
const JWK_KID = "sentinel-jwk-kid-pqv0";
const SENTINELS = [HOST, PATH, QUERY, USER, PASS, HEADER, BEARER, COMMAND, ARG, CREDENTIAL, PRIVATE, JWK_D, JWK_X, JWK_KID, ANCHOR_TOKEN];

/** Ids that exist with no optional input. Pinned here, not read from the collector. */
const STATIC_IDS = [
  "agent-token-accept.ES256",
  "agent-token-accept.EdDSA",
  "agent-token-accept.RS256",
  "anchor-receipt-alg",
  "approval-challenge-hash",
  "checkpoint-cose-alg",
  "checkpoint-cose-alg.stored",
  "control-challenge-hash",
  "decision-cose-alg",
  "decision-cose-alg.stored",
  "demo-issuer",
  "effect-attestation-cose-alg",
  "effect-extract-alg",
  "effect-key",
  "evidence-bind-hash",
  "inbound-tls",
  "incident-sig",
  "init-local-issuer",
  "install-manifest-hash",
  "jwks-source",
  "ledger-verify-accept",
  "memory-head-sig",
  "merkle-hash",
  "model-incident-sig",
  "model-pin-hash",
  "operator-door-mac.enroll",
  "operator-door-mac.signin",
  "outbound-tls.alarm.alarm-1",
  "outbound-tls.anchor.anchor-1",
  "outbound-tls.jwks.jwks-1",
  "passkey-enrolled",
  "passkey-offer.-257",
  "passkey-offer.-7",
  "passkey-offer.-8",
  "pq-sign-probe",
  "pq-verify-probe",
  "receipt-accept.-19",
  "receipt-accept.-35",
  "receipt-accept.-7",
  "receipt-accept.-8",
  "record-key",
  "runtime-node",
  "runtime-openssl",
  "signed-statement-alg",
  "signed-statement-hash",
  "start-row-sig",
  "third-party-accept",
  "witness-key",
] as const;

const CODE_PROFILE = [
  "agent-token-accept.ES256",
  "agent-token-accept.EdDSA",
  "agent-token-accept.RS256",
  "approval-challenge-hash",
  "control-challenge-hash",
  "demo-issuer",
  "evidence-bind-hash",
  "incident-sig",
  "init-local-issuer",
  "install-manifest-hash",
  "ledger-verify-accept",
  "memory-head-sig",
  "merkle-hash",
  "model-incident-sig",
  "model-pin-hash",
  "operator-door-mac.enroll",
  "operator-door-mac.signin",
  "passkey-offer.-257",
  "passkey-offer.-7",
  "passkey-offer.-8",
  "receipt-accept.-19",
  "receipt-accept.-35",
  "receipt-accept.-7",
  "receipt-accept.-8",
  "signed-statement-alg",
  "signed-statement-hash",
  "start-row-sig",
  "third-party-accept",
] as const;

function cleanEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.toUpperCase().startsWith("VERAX_") && value !== undefined) env[key] = value;
  }
  return { ...env, ...extra };
}

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "verax-crypto-"));
}

function ed25519Pem(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function p256Pem(): string {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return publicKey.export({ type: "spki", format: "pem" }).toString();
}

function byId(report: CryptoInventoryReport, id: string): CryptoInventoryRow {
  const found = report.rows.find((row) => row.id === id);
  assert.ok(found, id);
  return found;
}

function collect(env: NodeJS.ProcessEnv, stateDir: string | null, probes?: { sign?: "ok" | "unsupported" | "error"; verify?: "ok" | "unsupported" | "error" }): CryptoInventoryReport {
  return collectCryptoInventory({ env: cleanEnv(env), stateDir, cwd: stateDir ?? process.cwd(), probes });
}

function assertNoSentinels(text: string): void {
  for (const sentinel of SENTINELS) assert.equal(text.includes(sentinel), false, sentinel);
  assert.equal(text.includes("-----BEGIN"), false);
  assert.equal(text.includes("\u001b"), false);
  assert.equal(SECRET_VALUE_RE.test(text), false);
}

function treeHash(dir: string): string {
  const hash = createHash("sha256");
  const walk = (current: string, prefix: string) => {
    for (const name of readdirSync(current).sort()) {
      const path = join(current, name);
      const rel = prefix === "" ? name : `${prefix}/${name}`;
      const st = statSync(path);
      if (st.isDirectory()) {
        hash.update(`d ${rel}\n`);
        walk(path, rel);
      } else {
        hash.update(`f ${rel} ${st.size}\n`);
        hash.update(readFileSync(path));
      }
    }
  };
  walk(dir, "");
  return hash.digest("hex");
}

function activityDuring(fn: () => void): { tcp: number; child: number; fetch: number } {
  let tcp = 0;
  let child = 0;
  let fetches = 0;
  const original = globalThis.fetch;
  globalThis.fetch = (async () => {
    fetches += 1;
    throw new Error("network");
  }) as typeof fetch;
  const hook = createHook({
    init(_asyncId, type) {
      if (type === "TCPWRAP" || type === "TLSWRAP") tcp += 1;
      if (type === "PROCESSWRAP") child += 1;
    },
  });
  hook.enable();
  try {
    fn();
  } finally {
    hook.disable();
    globalThis.fetch = original;
  }
  return { tcp, child, fetch: fetches };
}

function coseAlg(coseHex: string): number {
  const decoded = decodeCoseSign1(coseFromHex(coseHex));
  const header = decodeCbor(decoded.protectedHeader);
  assert.ok(isCborMap(header));
  const alg = mapGet(header, 1);
  assert.equal(typeof alg, "number");
  return alg as number;
}

function ec2Parts(): { x: Buffer; y: Buffer } {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  return { x: Buffer.from(jwk.x, "base64url"), y: Buffer.from(jwk.y, "base64url") };
}

/** Stored COSE key with labels out of deterministic order, same shape as the legacy fixture. */
function legacyEs256(x: Buffer, y: Buffer): string {
  const order = [3, 1, -2, -1, -3];
  const item: Record<number, Buffer> = {
    1: Buffer.from([0x01, 0x02]),
    3: Buffer.from([0x03, 0x26]),
    [-1]: Buffer.from([0x20, 0x01]),
    [-2]: Buffer.concat([Buffer.from([0x21, 0x58, 0x20]), x]),
    [-3]: Buffer.concat([Buffer.from([0x22, 0x58, 0x20]), y]),
  };
  return Buffer.concat([Buffer.from([0xa0 + order.length]), ...order.map((label) => item[label]!)]).toString("base64url");
}

function cborHead(major: number, n: number): Buffer {
  if (n < 24) return Buffer.of((major << 5) | n);
  if (n < 0x100) return Buffer.of((major << 5) | 24, n);
  if (n < 0x10000) return Buffer.of((major << 5) | 25, n >> 8, n & 0xff);
  const bytes = Buffer.alloc(5);
  bytes[0] = (major << 5) | 26;
  bytes.writeUInt32BE(n, 1);
  return bytes;
}

function cborInt(value: number): Buffer {
  return value < 0 ? cborHead(1, -1 - value) : cborHead(0, value);
}

function cborBstr(payload: Buffer): Buffer {
  return Buffer.concat([cborHead(2, payload.length), payload]);
}

/** A COSE_Sign1 whose protected header names `alg` and whose signature is not checked. */
function coseSign1(alg: number, detached: boolean): Buffer {
  const header = Buffer.concat([Buffer.of(0xa1, 0x01), cborInt(alg)]);
  const payload = detached ? Buffer.of(0xf6) : cborBstr(Buffer.from("p"));
  return Buffer.concat([Buffer.of(0x84), cborBstr(header), Buffer.of(0xa0), payload, cborBstr(Buffer.from("s"))]);
}

function coseHexWithAlg(alg: number): string {
  return coseSign1(alg, false).toString("hex");
}

function receiptB64WithAlg(alg: number): string {
  return Buffer.concat([Buffer.of(0xd2), coseSign1(alg, true)]).toString("base64");
}

function parseTextRow(line: string): { id: string; algorithm: string | null; identifier: string } {
  const fields = new Map<string, string>();
  for (const part of line.split(" ")) {
    const eq = part.indexOf("=");
    fields.set(part.slice(0, eq), part.slice(eq + 1));
  }
  const algorithm = fields.get("algorithm");
  assert.ok(algorithm !== undefined);
  return {
    id: fields.get("id") ?? "",
    algorithm: algorithm === "-" ? null : algorithm,
    identifier: fields.get("identifier") ?? "",
  };
}

describe("crypto inventory", () => {
  it("pins the static rows, code profiles, and both renderings of one report", () => {
    const report = collect({}, null);
    assert.deepEqual(report.rows.map((row) => row.id), [...STATIC_IDS].sort());
    assert.equal(new Set(report.rows.map((row) => row.id)).size, report.rows.length);
    assert.equal(report.schemaVersion, 1);
    assert.match(report.observedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    assert.equal(report.observer.process, "verax crypto");
    assert.equal(report.observer.node, process.versions.node);
    assert.equal(report.observer.openssl, process.versions.openssl);
    assert.equal(report.observer.bodyVersion, "0.11.0");
    for (const id of CODE_PROFILE) {
      const row = byId(report, id);
      assert.equal(row.status, "supported", id);
      assert.equal(row.scope, "code-profile", id);
      assert.equal(row.source, "code-constant", id);
    }
    assert.equal(byId(report, "record-key").status, "not-configured");
    assert.equal(byId(report, "effect-key").status, "not-configured");
    assert.equal(byId(report, "witness-key").status, "not-configured");
    assert.equal(byId(report, "passkey-enrolled").status, "not-configured");
    assert.equal(byId(report, "jwks-source").status, "not-configured");
    assert.equal(byId(report, "anchor-receipt-alg").status, "not-configured");
    assert.equal(byId(report, "anchor-receipt-alg").reason, null);
    assert.equal(byId(report, "decision-cose-alg.stored").status, "not-configured");
    assert.equal(byId(report, "checkpoint-cose-alg.stored").status, "not-configured");
    assert.equal(byId(report, "inbound-tls").reason, "external-termination-unobserved");
    assert.equal(byId(report, "outbound-tls.anchor.anchor-1").status, "not-configured");
    assert.equal(byId(report, "outbound-tls.alarm.alarm-1").status, "not-configured");
    assert.equal(byId(report, "outbound-tls.jwks.jwks-1").status, "not-configured");
    assert.equal(report.rows.some((row) => row.id.startsWith("downstream-")), false);
    const text = renderCryptoText(report);
    const json = renderCryptoJson(report);
    const cbom = renderCryptoCbom(report);
    assert.ok(text && json && cbom);
    assert.ok(text.endsWith("\n") && json.endsWith("\n") && cbom.endsWith("\n"));
    const parsed = JSON.parse(json) as CryptoInventoryReport;
    const lines = text.trimEnd().split("\n").slice(1).map(parseTextRow);
    assert.equal(lines.length, parsed.rows.length);
    for (let i = 0; i < parsed.rows.length; i += 1) {
      const row = parsed.rows[i]!;
      const line = lines[i]!;
      const identifier = row.identifier === null ? "-" : `${row.identifier.namespace}:${row.identifier.value}`;
      assert.equal(line.id, row.id);
      assert.equal(line.algorithm, row.algorithm);
      assert.equal(line.identifier, identifier);
    }
    const bom = JSON.parse(cbom) as { metadata: { properties: { name: string; value: string }[] } };
    const storedRows = bom.metadata.properties.filter((property) => property.name.startsWith("verax:crypto:row:"));
    assert.equal(storedRows.length, parsed.rows.length);
    for (let i = 0; i < parsed.rows.length; i += 1) {
      const stored = JSON.parse(storedRows[i]!.value) as CryptoInventoryRow;
      assert.equal(stored.id, parsed.rows[i]!.id);
      assert.equal(stored.algorithm, parsed.rows[i]!.algorithm);
      assert.deepEqual(stored.identifier, parsed.rows[i]!.identifier);
    }
    assertNoSentinels(text);
    assertNoSentinels(json);
    assertNoSentinels(cbom);
  });

  it("renders one fixed report through text and JSON, including a null algorithm", () => {
    const fixed: CryptoInventoryReport = {
      schemaVersion: 1,
      observedAt: "2026-12-04T00:00:00.000Z",
      observer: { process: "verax crypto", node: "24.22.1", openssl: "3.5.9", bodyVersion: "0.11.0" },
      rows: [
        {
          id: "decision-cose-alg",
          component: "synthetic-sign",
          role: "decision-record",
          operation: "sign",
          algorithm: "Ed25519",
          identifier: { namespace: "COSE", value: -19 },
          class: "classical",
          status: "measured",
          source: "in-memory-sign",
          scope: "synthetic",
          reason: null,
        },
        {
          id: "effect-extract-alg",
          component: "synthetic-sign",
          role: "effect-extract",
          operation: "sign",
          algorithm: null,
          identifier: null,
          class: null,
          status: "error",
          source: "in-memory-sign",
          scope: "synthetic",
          reason: "effect-extract-invalid",
        },
        {
          id: "runtime-node",
          component: "node",
          role: "runtime",
          operation: "version",
          algorithm: null,
          identifier: null,
          class: "not-applicable",
          status: "measured",
          source: "runtime-probe",
          scope: "cli-runtime",
          reason: null,
          details: { version: "24.22.1" },
        },
      ],
    };
    const text = renderCryptoText(fixed);
    const json = renderCryptoJson(fixed);
    const cbom = renderCryptoCbom(fixed);
    assert.ok(text && json && cbom);
    const rows = JSON.parse(json).rows as CryptoInventoryRow[];
    const lines = text.trimEnd().split("\n").slice(1).map(parseTextRow);
    assert.deepEqual(lines.map((line) => [line.id, line.algorithm, line.identifier]), [
      ["decision-cose-alg", "Ed25519", "COSE:-19"],
      ["effect-extract-alg", null, "-"],
      ["runtime-node", null, "-"],
    ]);
    assert.equal(rows[1]!.algorithm, null);
    assert.equal(rows[2]!.details?.version, "24.22.1");
    const bom = JSON.parse(cbom) as { metadata: { properties: { name: string; value: string }[] } };
    const storedRows = bom.metadata.properties
      .filter((property) => property.name.startsWith("verax:crypto:row:"))
      .map((property) => JSON.parse(property.value) as CryptoInventoryRow);
    assert.deepEqual(
      storedRows.map((row) => [row.id, row.algorithm, row.identifier === null ? "-" : `${row.identifier.namespace}:${row.identifier.value}`]),
      [
        ["decision-cose-alg", "Ed25519", "COSE:-19"],
        ["effect-extract-alg", null, "-"],
        ["runtime-node", null, "-"],
      ],
    );
    const leaked = structuredClone(fixed);
    leaked.rows[0]!.algorithm = "sk-leak";
    assert.equal(renderCryptoText(leaked), null);
    assert.equal(renderCryptoJson(leaked), null);
    assert.equal(renderCryptoCbom(leaked), null);
    assert.deepEqual(presentCryptoReport(leaked, "text"), { ok: false });
    assert.deepEqual(presentCryptoReport(leaked, "cbom"), { ok: false });
    const duplicate = structuredClone(fixed);
    duplicate.rows.push({ ...duplicate.rows[0]! });
    assert.equal(renderCryptoText(duplicate), null);
    assert.equal(renderCryptoCbom(duplicate), null);
  });

  it("measures ML-DSA on a runtime that has it, and keeps an injected failure on one row", () => {
    const report = collect({}, null);
    const major = Number(process.versions.node.split(".")[0]);
    const sign = byId(report, "pq-sign-probe");
    const check = byId(report, "pq-verify-probe");
    if (major >= 24) {
      assert.equal(sign.status, "measured");
      assert.equal(sign.algorithm, "ML-DSA-87");
      assert.equal(sign.class, "post-quantum");
      assert.equal(sign.identifier, null);
      assert.equal(sign.scope, "cli-runtime");
      assert.equal(check.status, "measured");
      assert.equal(check.algorithm, "ML-DSA-87");
      const publicKey = createPublicKey({ key: Buffer.from(ML_DSA_SPKI_DER_BASE64, "base64"), format: "der", type: "spki" });
      const message = Buffer.from(ML_DSA_MESSAGE_UTF8);
      const signature = Buffer.from(ML_DSA_SIGNATURE_BASE64, "base64");
      assert.equal(verify(null, message, publicKey, signature), true);
      const flipped = Buffer.from(message);
      flipped[0] = flipped[0]! ^ 0xff;
      assert.equal(verify(null, flipped, publicKey, signature), false);
    } else {
      // Node 22 does not accept generateKeyPairSync("ml-dsa-87"). A build whose
      // OpenSSL can still verify a fixed ML-DSA public key reports that row as measured.
      assert.equal(sign.status, "not-measured");
      assert.equal(sign.reason, "pq-unsupported-runtime");
      assert.equal(sign.algorithm, null);
      assert.equal(sign.class, null);
      let vector = false;
      try {
        const publicKey = createPublicKey({ key: Buffer.from(ML_DSA_SPKI_DER_BASE64, "base64"), format: "der", type: "spki" });
        const message = Buffer.from(ML_DSA_MESSAGE_UTF8);
        const signature = Buffer.from(ML_DSA_SIGNATURE_BASE64, "base64");
        const flipped = Buffer.from(message);
        flipped[0] = flipped[0]! ^ 0xff;
        vector = verify(null, message, publicKey, signature) === true && verify(null, flipped, publicKey, signature) === false;
      } catch {
        vector = false;
      }
      if (vector) {
        assert.equal(check.status, "measured");
        assert.equal(check.algorithm, "ML-DSA-87");
        assert.equal(check.class, "post-quantum");
        assert.equal(check.identifier, null);
      } else {
        assert.equal(check.status, "not-measured");
        assert.equal(check.reason, "pq-unsupported-runtime");
        assert.equal(check.algorithm, null);
        assert.equal(check.class, null);
      }
    }
    const signBroken = collect({}, null, { sign: "error" });
    assert.equal(byId(signBroken, "pq-sign-probe").status, "error");
    assert.equal(byId(signBroken, "pq-sign-probe").reason, "pq-probe-failed");
    assert.equal(byId(signBroken, "pq-verify-probe").status, check.status);
    const verifyBroken = collect({}, null, { verify: "unsupported" });
    assert.equal(byId(verifyBroken, "pq-verify-probe").status, "not-measured");
    assert.equal(byId(verifyBroken, "pq-verify-probe").reason, "pq-unsupported-runtime");
    assert.equal(byId(verifyBroken, "pq-sign-probe").status, sign.status);
  });

  it("reads COSE algs from the producers and keeps the raw extract separate", () => {
    const report = collect({}, null);
    const keys = ed25519Pem();
    const hash = createHash("sha256").update("verax-crypto-inventory-synthetic").digest("hex");
    const claims: DecisionRecordClaims = {
      decider: "verax-proxy",
      subject: "crypto.inventory",
      requestHash: hash,
      policyHash: hash,
      inputsHash: null,
      decision: "deny",
      reasonCode: "inventory",
      ref: null,
      effectHash: null,
      timestampMs: 0,
      nonce: "crypto-inventory",
      prevRecordHash: null,
      effectClass: null,
    };
    const decision = signDecisionRecord(claims, keys.privateKeyPem, keys.publicKeyPem);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(0, [decision], 0, 1, null, totalsFromDecisionRecords, decisionRecordHash),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const effect: EffectRow = { ref: "crypto-inventory", effectHash: hash, effectClass: "inventory", timestampMs: 0 };
    const signed = signEffectAttestation(effect, "same-org", undefined, keys);
    assert.ok(signed.receipt && signed.attestation);
    assert.equal(coseAlg(decision.coseHex), -19);
    assert.equal(coseAlg(checkpoint.coseHex), -19);
    assert.equal(coseAlg(signed.attestation!.coseHex), -19);
    assert.equal(byId(report, "decision-cose-alg").identifier?.value, coseAlg(decision.coseHex));
    assert.equal(byId(report, "checkpoint-cose-alg").identifier?.value, coseAlg(checkpoint.coseHex));
    assert.equal(byId(report, "effect-attestation-cose-alg").identifier?.value, coseAlg(signed.attestation!.coseHex));
    for (const id of ["decision-cose-alg", "effect-attestation-cose-alg", "checkpoint-cose-alg"]) {
      const row = byId(report, id);
      assert.equal(row.status, "measured");
      assert.equal(row.scope, "synthetic");
      assert.equal(row.source, "in-memory-sign");
      assert.equal(row.algorithm, "Ed25519");
    }
    assert.equal(verifyEffectExtract(signed.receipt!, keys.publicKeyPem), true);
    assert.ok(signed.receipt!.body && typeof signed.receipt!.signature === "string" && signed.receipt!.publicKeyPem);
    const extract = byId(report, "effect-extract-alg");
    assert.equal(extract.algorithm, "Ed25519");
    assert.equal(extract.identifier, null);
    assert.equal(extract.status, "measured");
    assert.equal(JSON.stringify(report).includes(signed.receipt!.signature), false);
  });

  it("follows the signed-statement fixture and the receipt table", () => {
    const report = collect({}, null);
    const root = fileURLToPath(new URL(".", import.meta.url));
    const chainPem = readFileSync(join(root, "fixtures", "scitt-issuer", "chain.pem"), "utf8");
    const statement = checkpointStatement(createHash("sha256").update("a checkpoint").digest("hex"), readIssuerChain(chainPem), fixtureEd25519Pems());
    const decoded = decodeSign1(statement);
    assert.equal(decoded.protectedHeader.get(1), ALG_EDDSA);
    assert.equal(decoded.protectedHeader.get(258), HASH_SHA256);
    assert.equal(ALG_EDDSA, -8);
    assert.equal(HASH_SHA256, -16);
    assert.equal(byId(report, "signed-statement-alg").identifier?.value, -8);
    assert.equal(byId(report, "signed-statement-alg").status, "supported");
    assert.equal(byId(report, "signed-statement-hash").identifier?.value, -16);
    assert.equal(byId(report, "signed-statement-hash").algorithm, "SHA-256");
    assert.equal(byId(report, "signed-statement-hash").class, "hash");
    assert.deepEqual(RECEIPT_ACCEPTANCE.map((rule) => rule.alg), [-8, -19, -7, -35]);
    for (const alg of [-8, -19, -7, -35]) {
      const row = byId(report, `receipt-accept.${alg}`);
      assert.equal(row.status, "supported");
      assert.equal(row.identifier?.value, alg);
      assert.notEqual(row.status, "measured");
    }
    assert.equal(byId(report, "ledger-verify-accept").algorithm, "Ed25519");
    assert.equal(byId(report, "third-party-accept").algorithm, "Ed25519");
  });

  it("describes hash and MAC facts without hashing installed files", () => {
    const report = collect({}, null);
    for (const id of ["approval-challenge-hash", "control-challenge-hash", "evidence-bind-hash", "merkle-hash", "model-pin-hash", "install-manifest-hash"]) {
      const row = byId(report, id);
      assert.equal(row.algorithm, "SHA-256");
      assert.equal(row.class, "hash");
      assert.equal(row.status, "supported");
    }
    const entry = Buffer.from("crypto-inventory-merkle");
    assert.equal(RECEIPT_PROOF_HASH, "sha256");
    assert.equal(MERKLE_HASH, "sha256");
    assert.equal(leafHash(entry).toString("hex"), rootFromInclusion(entry, 0, 1, []).toString("hex"));
    assert.equal(byId(report, "operator-door-mac.signin").algorithm, "HMAC-SHA256");
    assert.equal(byId(report, "operator-door-mac.signin").class, "symmetric-256");
    assert.equal(byId(report, "operator-door-mac.signin").details?.keyBytes, 32);
    assert.equal(byId(report, "operator-door-mac.enroll").algorithm, "HMAC-SHA256");
    assert.equal(byId(report, "operator-door-mac.enroll").details?.keyBytes, 32);
    assert.notEqual(byId(report, "operator-door-mac.signin").role, byId(report, "operator-door-mac.enroll").role);
    for (const id of ["memory-head-sig", "incident-sig", "model-incident-sig", "start-row-sig"]) {
      const row = byId(report, id);
      assert.equal(row.algorithm, "Ed25519");
      assert.equal(row.identifier, null);
      assert.equal(row.status, "supported");
    }
    assert.equal(byId(report, "init-local-issuer").identifier?.value, "ES256");
    assert.equal(byId(report, "demo-issuer").identifier?.value, "ES256");
    assert.equal(byId(report, "init-local-issuer").status, "supported");
    assert.equal(byId(report, "demo-issuer").status, "supported");
  });

  it("reports public key metadata, a curve mismatch, and a private file as unusable", () => {
    const dir = tempDir();
    try {
      const keys = join(dir, "keys");
      mkdirSync(keys);
      writeFileSync(join(keys, "record.public.pem"), p256Pem());
      writeFileSync(join(keys, "effect.public.pem"), `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----\n`);
      const before = treeHash(dir);
      const report = collect({}, dir);
      assert.equal(treeHash(dir), before);
      const record = byId(report, "record-key");
      assert.equal(record.status, "measured");
      assert.equal(record.algorithm, "ec");
      assert.equal(record.details?.namedCurve, "prime256v1");
      assert.equal(record.reason, "key-algorithm-mismatch");
      assert.equal(byId(report, "effect-key").status, "error");
      assert.equal(byId(report, "effect-key").reason, "public-key-not-spki");
      assert.equal(byId(report, "witness-key").status, "not-measured");
      assert.equal(byId(report, "witness-key").reason, "public-key-missing");
      assertNoSentinels(JSON.stringify(report));
      writeFileSync(join(keys, "record.public.pem"), Buffer.alloc(CRYPTO_PEM_LIMIT + 1, 0x41));
      assert.equal(byId(collect({}, dir), "record-key").reason, "public-key-limit");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("uses the witness writer path and the keys-dir path for different questions", () => {
    const dir = tempDir();
    try {
      const record = ed25519Pem();
      const effect = ed25519Pem();
      const overrideWitness = ed25519Pem();
      const fresh = ed25519Pem();
      const override = join(dir, "override-keys");
      mkdirSync(join(dir, "keys"), { recursive: true });
      mkdirSync(override);
      writeFileSync(join(dir, "keys", "witness.public.pem"), p256Pem());
      writeFileSync(join(override, "record.public.pem"), record.publicKeyPem);
      writeFileSync(join(override, "effect.public.pem"), effect.publicKeyPem);
      writeFileSync(join(override, "witness.public.pem"), overrideWitness.publicKeyPem);
      const colliding = join(dir, "down-collide.json");
      writeFileSync(colliding, JSON.stringify({ prefix: "alpha", url: `https://${HOST}/${PATH}`, effectKeyPem: overrideWitness.publicKeyPem }));
      const collided = collect({ VERAX_KEYS_DIR: override, VERAX_DOWNSTREAM: colliding }, dir);
      assert.equal(byId(collided, "witness-key").algorithm, "ec");
      assert.equal(byId(collided, "witness-key").reason, "key-algorithm-mismatch");
      assert.equal(byId(collided, "record-key").algorithm, "Ed25519");
      assert.equal(byId(collided, "downstream-config").status, "error");
      assert.equal(collided.rows.some((row) => row.id.startsWith("downstream-pin.")), false);
      assertNoSentinels(JSON.stringify(collided));
      const independent = join(dir, "down-ok.json");
      writeFileSync(independent, JSON.stringify({ prefix: "alpha", url: `https://${HOST}/${PATH}?${QUERY}`, effectKeyPem: fresh.publicKeyPem }));
      rmSync(join(override, "witness.public.pem"));
      const clean = collect({ VERAX_KEYS_DIR: override, VERAX_DOWNSTREAM: independent }, dir);
      const pin = byId(clean, "downstream-pin.downstream-1");
      assert.equal(pin.status, "configured");
      assert.equal(pin.algorithm, "Ed25519");
      assert.equal(pin.reason, null);
      assert.equal(byId(clean, "outbound-tls.downstream.downstream-1").reason, "tls-not-probed");
      assert.equal(byId(clean, "witness-key").algorithm, "ec");
      assertNoSentinels(JSON.stringify(clean));
      assert.equal(JSON.stringify(clean).includes(fresh.publicKeyPem), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps an unchecked pin when the independence inputs are incomplete", () => {
    const dir = tempDir();
    try {
      const pin = ed25519Pem();
      const file = join(dir, "down.json");
      writeFileSync(file, JSON.stringify([
        { prefix: "alpha", command: COMMAND, args: [ARG], trust: "same-user" },
        { prefix: "beta", url: `http://${HOST}/${PATH}`, headers: { Authorization: BEARER, "X-Test": HEADER }, effectKeyPem: pin.publicKeyPem },
      ]));
      const before = treeHash(dir);
      const report = collect({ VERAX_DOWNSTREAM: file, VERAX_ANCHOR_TOKEN: ANCHOR_TOKEN }, null);
      assert.equal(treeHash(dir), before);
      assert.equal(byId(report, "downstream-pin.downstream-1").status, "not-configured");
      assert.equal(byId(report, "outbound-tls.downstream.downstream-1").reason, "stdio");
      const pinned = byId(report, "downstream-pin.downstream-2");
      assert.equal(pinned.status, "configured");
      assert.equal(pinned.reason, "key-independence-unchecked");
      assert.equal(pinned.algorithm, "Ed25519");
      assert.equal(byId(report, "outbound-tls.downstream.downstream-2").reason, "plaintext-http");
      assert.equal(report.rows.some((row) => row.id === "downstream-pin.downstream-3"), false);
      const empty = collect({ VERAX_DOWNSTREAM: join(dir, "empty.json") }, null);
      writeFileSync(join(dir, "empty.json"), "[]");
      const none = collect({ VERAX_DOWNSTREAM: join(dir, "empty.json") }, null);
      assert.equal(none.rows.some((row) => row.id.startsWith("downstream-")), false);
      writeFileSync(join(dir, "bad.json"), `{"prefix":"${HOST}"`);
      const bad = collect({ VERAX_DOWNSTREAM: join(dir, "bad.json") }, null);
      assert.equal(byId(bad, "downstream-config").reason, "downstream-config");
      assert.equal(bad.rows.some((row) => row.id.startsWith("downstream-pin.")), false);
      writeFileSync(join(dir, "huge.json"), Buffer.alloc(CRYPTO_JSON_LIMIT + 1, 0x7b));
      assert.equal(byId(collect({ VERAX_DOWNSTREAM: join(dir, "huge.json") }, null), "downstream-config").status, "error");
      assertNoSentinels(JSON.stringify(report) + JSON.stringify(bad) + JSON.stringify(empty));
      void empty;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("selects JWKS metadata without private fields, and does not fall back", () => {
    const dir = tempDir();
    try {
      const file = join(dir, "jwks.json");
      const fileBody = { keys: [{ kty: "EC", crv: "P-256", alg: "ES256", d: JWK_D, x: JWK_X, kid: JWK_KID }] };
      const pinBody = { keys: [{ kty: "RSA", alg: "RS256", n: JWK_X, e: "AQAB", d: JWK_D }] };
      writeFileSync(file, JSON.stringify(fileBody));
      const fromFile = collect({ VERAX_JWKS_FILE: file, VERAX_JWKS_PIN: JSON.stringify(pinBody) }, null);
      assert.equal(byId(fromFile, "jwks-source").status, "configured");
      assert.equal(byId(fromFile, "jwks-key.1").algorithm, "ES256");
      assert.equal(byId(fromFile, "jwks-key.1").details?.namedCurve, "P-256");
      assert.equal(byId(fromFile, "jwks-key.1").identifier?.namespace, "JOSE");
      assert.equal(fromFile.rows.some((row) => row.id === "jwks-key.2"), false);
      assert.equal(byId(fromFile, "outbound-tls.jwks.jwks-1").status, "not-configured");
      const pinOnly = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", d: JWK_D }] }), VERAX_JWKS_URL: `https://${HOST}/jwks` }, null);
      assert.equal(byId(pinOnly, "jwks-key.1").algorithm, "EdDSA");
      assert.equal(byId(pinOnly, "jwks-key.1").details?.namedCurve, "Ed25519");
      assert.equal(byId(pinOnly, "outbound-tls.jwks.jwks-1").status, "not-configured");
      const invalidPin = collect({ VERAX_JWKS_PIN: "{", VERAX_JWKS_FILE: file }, null);
      assert.equal(byId(invalidPin, "jwks-source").reason, "jwks-pin-invalid");
      assert.equal(invalidPin.rows.some((row) => row.id.startsWith("jwks-key.")), false);
      const both = collect({ VERAX_JWKS_FILE: file, VERAX_JWKS_URL: `https://${HOST}/jwks`, VERAX_JWKS_PIN: JSON.stringify(pinBody) }, null);
      assert.equal(byId(both, "jwks-source").reason, "jwks-file-and-url");
      assert.equal(both.rows.some((row) => row.id.startsWith("jwks-key.")), false);
      const remote = collect({ VERAX_JWKS_URL: `https://${USER}:${PASS}@${HOST}/${PATH}?${QUERY}` }, null);
      assert.equal(byId(remote, "jwks-source").status, "not-measured");
      assert.equal(byId(remote, "jwks-source").reason, "remote-jwks-unmeasured");
      assert.equal(byId(remote, "outbound-tls.jwks.jwks-1").reason, "tls-not-probed");
      const http = collect({ VERAX_JWKS_URL: `http://${HOST}/${PATH}` }, null);
      assert.equal(byId(http, "outbound-tls.jwks.jwks-1").reason, "plaintext-http");
      const unexpected = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "oct", alg: "HS256", crv: "secret" }] }) }, null);
      assert.equal(byId(unexpected, "jwks-key.1").algorithm, null);
      assert.equal(byId(unexpected, "jwks-key.1").reason, "jwks-alg-unexpected");
      writeFileSync(file, Buffer.alloc(CRYPTO_JSON_LIMIT + 1, 0x7b));
      assert.equal(byId(collect({ VERAX_JWKS_FILE: file }, null), "jwks-source").reason, "jwks-file-limit");
      const shown = JSON.stringify(fromFile) + JSON.stringify(pinOnly) + JSON.stringify(remote) + JSON.stringify(unexpected);
      assertNoSentinels(shown);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts stored passkeys, including a legacy key, and does not complete a bad file", () => {
    const dir = tempDir();
    try {
      const { x, y } = ec2Parts();
      const publicKey = legacyEs256(x, y);
      assert.equal(storedCoseKeyAlgorithm(publicKey), -7);
      assert.equal(byId(collect({}, dir), "passkey-enrolled").reason, "credentials-absent");
      const cred = join(dir, "operator-credentials.json");
      writeFileSync(cred, JSON.stringify({ credentials: [] }));
      assert.equal(byId(collect({}, dir), "passkey-enrolled").details?.count, 0);
      writeFileSync(cred, JSON.stringify({
        credentials: [
          { id: CREDENTIAL, publicKey, counter: 1, sub: "operator-1" },
          { id: `${CREDENTIAL}-removed`, publicKey, counter: 2, sub: "operator-1" },
        ],
      }));
      mkdirSync(join(dir, "operator-removed"));
      writeFileSync(join(dir, "operator-removed", operatorRemovalMark(`${CREDENTIAL}-removed`)), "");
      const counted = collect({}, dir);
      assert.equal(byId(counted, "passkey-enrolled").status, "measured");
      assert.equal(byId(counted, "passkey-enrolled").details?.count, 1);
      assert.equal(byId(counted, "passkey-enrolled.-7").details?.count, 1);
      assert.equal(byId(counted, "passkey-offer.-7").status, "supported");
      assertNoSentinels(JSON.stringify(counted));
      writeFileSync(cred, JSON.stringify({ credentials: [{ id: CREDENTIAL, publicKey: "not-a-key", counter: 0, sub: "operator-1" }] }));
      const invalid = collect({}, dir);
      assert.equal(byId(invalid, "passkey-enrolled").reason, "credential-entry-invalid");
      assert.equal(byId(invalid, "passkey-enrolled").details, undefined);
      assert.equal(invalid.rows.some((row) => row.id.startsWith("passkey-enrolled.")), false);
      writeFileSync(cred, "{");
      assert.equal(byId(collect({}, dir), "passkey-enrolled").reason, "credentials-malformed");
      rmSync(cred);
      mkdirSync(cred);
      assert.equal(byId(collect({}, dir), "passkey-enrolled").reason, "credentials-not-file");
      rmSync(cred, { recursive: true });
      writeFileSync(cred, JSON.stringify({ credentials: [{ id: CREDENTIAL, publicKey, counter: 1, sub: "operator-1" }] }));
      rmSync(join(dir, "operator-removed"), { recursive: true });
      writeFileSync(join(dir, "operator-removed"), "not-a-directory");
      const blocked = collect({}, dir);
      assert.equal(byId(blocked, "passkey-enrolled").reason, "removal-unreadable");
      assert.equal(blocked.rows.some((row) => row.id.startsWith("passkey-enrolled.")), false);
      assertNoSentinels(JSON.stringify(invalid) + JSON.stringify(blocked));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("classifies anchor and alarm URLs without opening them", () => {
    const https = collect({
      VERAX_ANCHOR_SERVICE: `https://${HOST}/${PATH}`,
      VERAX_ALARM_WEBHOOK_URL: `https://${USER}:${PASS}@${HOST}/hook`,
      VERAX_ANCHOR_TOKEN: ANCHOR_TOKEN,
      VERAX_TLS_TERMINATED: "1",
    }, null);
    assert.equal(byId(https, "outbound-tls.anchor.anchor-1").reason, "tls-not-probed");
    assert.equal(byId(https, "outbound-tls.alarm.alarm-1").reason, "tls-not-probed");
    assert.equal(byId(https, "inbound-tls").reason, "external-termination-unobserved");
    const http = collect({ VERAX_ANCHOR_SERVICE: "http://127.0.0.1:9/anchor", VERAX_ALARM_WEBHOOK_URL: "http://localhost/hook" }, null);
    assert.equal(byId(http, "outbound-tls.anchor.anchor-1").reason, "plaintext-http");
    assert.equal(byId(http, "outbound-tls.alarm.alarm-1").reason, "plaintext-http");
    const rejected = collect({
      VERAX_ANCHOR_SERVICE: `https://${USER}:${PASS}@${HOST}/${PATH}?${QUERY}`,
      VERAX_ALARM_WEBHOOK_URL: `http://${HOST}/hook`,
    }, null);
    assert.equal(byId(rejected, "outbound-tls.anchor.anchor-1").reason, "url-rejected");
    assert.equal(byId(rejected, "outbound-tls.alarm.alarm-1").reason, "url-rejected");
    assertNoSentinels(JSON.stringify(https) + JSON.stringify(http) + JSON.stringify(rejected));
    const dir = tempDir();
    try {
      writeFileSync(join(dir, "untouched.txt"), "left-alone");
      const before = treeHash(dir);
      const seen = activityDuring(() => {
        collect({ VERAX_ANCHOR_SERVICE: `https://${HOST}/${PATH}`, VERAX_JWKS_URL: `https://${HOST}/jwks` }, null);
      });
      assert.equal(seen.tcp, 0);
      assert.equal(seen.child, 0);
      assert.equal(seen.fetch, 0);
      assert.equal(treeHash(dir), before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("leaves stored headers not-measured when the state directory has none", () => {
    const dir = tempDir();
    try {
      const report = collect({}, dir);
      for (const id of ["anchor-receipt-alg", "decision-cose-alg.stored", "checkpoint-cose-alg.stored"]) {
        const row = byId(report, id);
        assert.equal(row.status, "not-measured", id);
        assert.equal(row.reason, "sample-absent", id);
        assert.equal(row.scope, "stored-header", id);
        assert.equal(row.algorithm, null, id);
      }
      assert.equal(byId(report, "decision-cose-alg").identifier?.value, -19);
      assert.equal(byId(report, "decision-cose-alg").scope, "synthetic");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("samples the newest stored headers and keeps a different id from the synthetic profile", () => {
    const dir = tempDir();
    try {
      const legacy = `{"coseHex":"${coseHexWithAlg(-19)}","publicKeyPem":"-----BEGIN PUBLIC KEY-----\\nMCow\\n-----END PUBLIC KEY-----","host":"${HOST}"}\n`;
      const newest = `{"coseHex":"${coseHexWithAlg(-7)}"}\n{"coseHex":"${coseHexWithAlg(-8)}","host":"${HOST}"`;
      writeFileSync(join(dir, "decisions.jsonl"), legacy);
      mkdirSync(join(dir, "pieces", "2026-12-a"), { recursive: true });
      writeFileSync(join(dir, "pieces", "2026-12-a", "decisions.jsonl"), newest);
      writeLedgerManifest(dir, { version: 1, pieces: [legacyPieceRow(), newPieceRow("2026-12-a")], countedAtMs: [] });
      const prefix = Buffer.alloc(CRYPTO_SAMPLE_TAIL_BYTES, 0x78);
      writeFileSync(
        join(dir, "checkpoints.jsonl"),
        Buffer.concat([prefix, Buffer.from(`\n{"coseHex":"${coseHexWithAlg(-8)}","service":"https://${HOST}/checkpoint"}\n`)]),
      );
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify({ receiptB64: receiptB64WithAlg(-35), service: `https://${HOST}/anchor` })}\n`);
      const before = treeHash(dir);
      let report: CryptoInventoryReport | undefined;
      const seen = activityDuring(() => {
        report = collect({}, dir);
      });
      assert.ok(report);
      assert.equal(treeHash(dir), before);
      assert.equal(seen.tcp, 0);
      assert.equal(seen.child, 0);
      const decision = byId(report, "decision-cose-alg.stored");
      assert.equal(decision.status, "measured");
      assert.equal(decision.scope, "stored-header");
      assert.equal(decision.source, "ledger-header");
      assert.equal(decision.identifier?.value, -7);
      assert.equal(decision.algorithm, "ES256");
      assert.equal(decision.reason, "unverified-header");
      assert.equal(byId(report, "decision-cose-alg").identifier?.value, -19);
      assert.equal(byId(report, "decision-cose-alg").algorithm, "Ed25519");
      const checkpoint = byId(report, "checkpoint-cose-alg.stored");
      assert.equal(checkpoint.identifier?.value, -8);
      assert.equal(checkpoint.algorithm, "EdDSA");
      assert.equal(checkpoint.reason, "unverified-header");
      assert.equal(byId(report, "checkpoint-cose-alg").identifier?.value, -19);
      const receipt = byId(report, "anchor-receipt-alg");
      assert.equal(receipt.identifier?.value, -35);
      assert.equal(receipt.algorithm, "ES384");
      assert.equal(receipt.class, "classical");
      assert.equal(receipt.reason, "unverified-header");
      assert.notEqual(receipt.identifier?.value, byId(report, "receipt-accept.-8").identifier?.value);
      assertNoSentinels(JSON.stringify(report));
      assert.equal(renderCryptoText(report)?.includes("-----BEGIN"), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads a legacy decision file when the directory has no manifest", () => {
    const dir = tempDir();
    try {
      writeFileSync(join(dir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}"}\n{"coseHex":"${coseHexWithAlg(-7)}","host":"${HOST}"`);
      const row = byId(collect({}, dir), "decision-cose-alg.stored");
      assert.equal(row.identifier?.value, -19);
      assert.equal(row.reason, "unverified-header");
      assertNoSentinels(JSON.stringify(collect({}, dir)));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("records an unknown numeric id without naming an algorithm", () => {
    const dir = tempDir();
    try {
      writeFileSync(join(dir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-999)}"}\n`);
      const row = byId(collect({}, dir), "decision-cose-alg.stored");
      assert.equal(row.status, "measured");
      assert.equal(row.identifier?.namespace, "COSE");
      assert.equal(row.identifier?.value, -999);
      assert.equal(row.algorithm, null);
      assert.equal(row.class, null);
      assert.equal(row.reason, "cose-alg-unrecognized");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names a partial append and treats a malformed selected line as an error", () => {
    const fragmentDir = tempDir();
    const malformedDir = tempDir();
    try {
      writeFileSync(join(fragmentDir, "checkpoints.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}","host":"${HOST}"`);
      const fragment = byId(collect({}, fragmentDir), "checkpoint-cose-alg.stored");
      assert.equal(fragment.status, "not-measured");
      assert.equal(fragment.reason, "append-fragment");
      assert.equal(fragment.algorithm, null);
      writeFileSync(join(malformedDir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}"}\n{"host":"${HOST}","coseHex":1}\n`);
      const malformed = byId(collect({}, malformedDir), "decision-cose-alg.stored");
      assert.equal(malformed.status, "error");
      assert.equal(malformed.reason, "sample-malformed");
      assert.equal(malformed.algorithm, null);
      assertNoSentinels(JSON.stringify(collect({}, fragmentDir)) + JSON.stringify(collect({}, malformedDir)));
    } finally {
      rmSync(fragmentDir, { recursive: true, force: true });
      rmSync(malformedDir, { recursive: true, force: true });
    }
  });

  it("stops at the read budget and does not fall back past it", () => {
    const tailDir = tempDir();
    const pieceDir = tempDir();
    const manifestDir = tempDir();
    try {
      writeFileSync(join(tailDir, "decisions.jsonl"), Buffer.alloc(CRYPTO_SAMPLE_TAIL_BYTES + 32, 0x78));
      assert.equal(byId(collect({}, tailDir), "decision-cose-alg.stored").reason, "sample-limit");
      const pieces = [legacyPieceRow()];
      for (let i = 0; i < CRYPTO_DECISION_PIECE_LIMIT; i += 1) pieces.push(newPieceRow(`2026-12-${String.fromCharCode(97 + i)}`));
      writeLedgerManifest(pieceDir, { version: 1, pieces, countedAtMs: [] });
      writeFileSync(join(pieceDir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-7)}","host":"${HOST}"}\n`);
      const capped = byId(collect({}, pieceDir), "decision-cose-alg.stored");
      assert.equal(capped.reason, "sample-limit");
      assert.equal(capped.algorithm, null);
      const over = Buffer.alloc(CRYPTO_MANIFEST_LIMIT_BYTES + 1, 0x61);
      over.write(HOST);
      writeFileSync(join(manifestDir, "ledger-manifest.json"), over);
      writeFileSync(join(manifestDir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-7)}"}\n`);
      const limited = byId(collect({}, manifestDir), "decision-cose-alg.stored");
      assert.equal(limited.reason, "sample-limit");
      assert.equal(limited.algorithm, null);
      assertNoSentinels(JSON.stringify(collect({}, pieceDir)) + JSON.stringify(collect({}, manifestDir)));
    } finally {
      rmSync(tailDir, { recursive: true, force: true });
      rmSync(pieceDir, { recursive: true, force: true });
      rmSync(manifestDir, { recursive: true, force: true });
    }
  });

  it("refuses a manifest that leaves the state directory and a non-regular evidence file", () => {
    const confined = tempDir();
    const irregular = tempDir();
    const linked = tempDir();
    try {
      writeLedgerManifest(confined, {
        version: 1,
        pieces: [{ ...legacyPieceRow(), decisions: `../${PATH}/decisions.jsonl` }],
        countedAtMs: [],
      });
      const refused = byId(collect({}, confined), "decision-cose-alg.stored");
      assert.equal(refused.status, "error");
      assert.equal(refused.reason, "evidence-refused");
      mkdirSync(join(irregular, "decisions.jsonl"));
      writeFileSync(join(irregular, "decisions.jsonl", "note"), HOST);
      mkdirSync(join(irregular, "checkpoints.jsonl"));
      const directory = collect({}, irregular);
      assert.equal(byId(directory, "decision-cose-alg.stored").reason, "evidence-not-regular");
      assert.equal(byId(directory, "checkpoint-cose-alg.stored").reason, "evidence-not-regular");
      const targetDir = join(linked, "target-dir");
      mkdirSync(targetDir);
      writeFileSync(join(targetDir, "row.jsonl"), `{"receiptB64":"${receiptB64WithAlg(-7)}","host":"${HOST}"}\n`);
      if (process.platform === "win32") symlinkSync(targetDir, join(linked, "checkpoint-anchors.jsonl"), "junction");
      else symlinkSync(join(targetDir, "row.jsonl"), join(linked, "checkpoint-anchors.jsonl"));
      const link = byId(collect({}, linked), "anchor-receipt-alg");
      assert.equal(link.status, "error");
      assert.equal(link.reason, "evidence-not-regular");
      assert.equal(link.algorithm, null);
      assertNoSentinels(JSON.stringify(collect({}, confined)) + JSON.stringify(directory) + JSON.stringify(collect({}, linked)));
    } finally {
      rmSync(confined, { recursive: true, force: true });
      rmSync(irregular, { recursive: true, force: true });
      rmSync(linked, { recursive: true, force: true });
    }
  });

  it("checks the repository receipt issuer at COSE -8 and can store another accepted id", () => {
    const fixturePath = join(fileURLToPath(new URL(".", import.meta.url)), "fixtures", "anchor-capsule", "checkpoint-anchors.jsonl");
    const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as { receiptB64: string };
    assert.equal(decodeSign1(Buffer.from(fixture.receiptB64, "base64")).protectedHeader.get(1), -8);
    const { privateKey } = generateKeyPairSync("ed25519");
    const log = new MerkleLog();
    const index = log.append({ entry: Buffer.alloc(32, 9), ownerId: "crypto-inventory", atMs: 0 });
    const issued = issueReceipt(log, index, privateKey.export({ type: "pkcs8", format: "pem" }).toString());
    assert.equal(decodeSign1(issued.receipt).protectedHeader.get(1), -8);
    const copied = tempDir();
    const other = tempDir();
    try {
      writeFileSync(join(copied, "checkpoint-anchors.jsonl"), readFileSync(fixturePath));
      const fromFixture = byId(collect({}, copied), "anchor-receipt-alg");
      assert.equal(fromFixture.identifier?.value, -8);
      assert.equal(fromFixture.algorithm, "EdDSA");
      assert.equal(fromFixture.reason, "unverified-header");
      assert.equal(JSON.stringify(collect({}, copied)).includes("127.0.0.1"), false);
      assert.equal(JSON.stringify(collect({}, copied)).includes(fixture.receiptB64.slice(0, 24)), false);
      writeFileSync(join(other, "checkpoint-anchors.jsonl"), `${JSON.stringify({ receiptB64: receiptB64WithAlg(-19) })}\n`);
      const stored = byId(collect({}, other), "anchor-receipt-alg");
      assert.equal(stored.identifier?.value, -19);
      assert.equal(stored.algorithm, "Ed25519");
      assert.notEqual(stored.identifier?.value, -8);
    } finally {
      rmSync(copied, { recursive: true, force: true });
      rmSync(other, { recursive: true, force: true });
    }
  });
});
