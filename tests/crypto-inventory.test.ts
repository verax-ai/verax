import { strict as assert } from "node:assert";
import { createHook } from "node:async_hooks";
import childProcess from "node:child_process";
import nodeCrypto from "node:crypto";
import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import fs, { chmodSync, lstatSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, join, resolve, sep } from "node:path";
import { describe, it, mock } from "node:test";
import { fileURLToPath } from "node:url";

import { buildCheckpointClaims, signCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, signDecisionRecord, type DecisionRecordClaims } from "@cedulon/core";
import { coseFromHex, decodeCbor, decodeCoseSign1, fixtureEd25519Pems, isCborMap, mapGet } from "@cedulon/cose";
import * as effectExtract from "@cedulon/effect-extract";
import type { EffectRow } from "@cedulon/effect-extract";
import { operatorRemovalMark, signEffectAttestation } from "@verax-ai/proxy";
import { keepSigningObserveEnv } from "./signing-observe-env.ts";

import { leafHash, leafHashSha512, MerkleLog, MERKLE_HASH, MERKLE_HASH_SHA512 } from "../packages/anchor-service/src/merkle.ts";
import { issueReceipt } from "../packages/anchor-service/src/receipt.ts";
import { renderCryptoCbom } from "../packages/body/src/crypto-cbom.ts";
import {
  collectCryptoInventory,
  cryptoEffectCheck,
  presentCryptoReport,
  renderCryptoJson,
  renderCryptoText,
  CRYPTO_JSON_LIMIT,
  CRYPTO_PEM_LIMIT,
  type CryptoInventoryReport,
  type CryptoInventoryRow,
} from "../packages/body/src/crypto-inventory.ts";
import { CRYPTO_DECISION_PIECE_LIMIT, CRYPTO_MANIFEST_LIMIT_BYTES, CRYPTO_SAMPLE_TAIL_BYTES } from "../packages/body/src/crypto-samples.ts";
import { cryptoFileRead } from "../packages/body/src/crypto-state-file.ts";
import { ML_DSA_MESSAGE_UTF8, ML_DSA_SIGNATURE_BASE64, ML_DSA_SPKI_DER_BASE64 } from "../packages/body/src/crypto-ml-dsa-vector.ts";
import { SECRET_VALUE_RE } from "../packages/body/src/secret-pattern.ts";
import { storedCoseKeyAlgorithm } from "../packages/body/src/webauthn-verify.ts";
import { ledgerFileRead, legacyPieceRow, listPieceFiles, newPieceRow, writeLedgerManifest } from "../packages/proxy/src/ledger-manifest.ts";
import { ALG_EDDSA, HASH_SHA256, HASH_SHA512, checkpointStatement, checkpointStatementSha512, readIssuerChain } from "../packages/proxy/src/signed-statement.ts";
import {
  RECEIPT_ACCEPTANCE,
  RECEIPT_PROOF_HASH,
  RECEIPT_SHA512_PAIR_ACCEPTANCE,
  RECEIPT_SHA512_PROOF_HASH,
  decodeSign1,
  rootFromInclusion,
} from "../packages/proxy/src/transparency-receipt.ts";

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
  "merkle-sha512-hash",
  "merkle-tree-sha512-hash",
  "model-incident-sig",
  "model-pin-hash",
  "operator-door-mac.enroll",
  "operator-door-mac.signin",
  "outbound-tls.alarm.alarm-1",
  "outbound-tls.anchor.anchor-1",
  "outbound-tls.jwks.jwks-1",
  "panel-identity-sig",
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
  "receipt-sha512-accept.-50",
  "receipt-sha512-accept.-8",
  "record-key",
  "runtime-node",
  "runtime-openssl",
  "signed-statement-alg",
  "signed-statement-hash",
  "signed-statement-sha512-hash",
  "start-row-sig",
  "third-party-accept",
  "witness-extract-key",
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
  "merkle-sha512-hash",
  "merkle-tree-sha512-hash",
  "model-incident-sig",
  "model-pin-hash",
  "operator-door-mac.enroll",
  "operator-door-mac.signin",
  "panel-identity-sig",
  "passkey-offer.-257",
  "passkey-offer.-7",
  "passkey-offer.-8",
  "receipt-accept.-19",
  "receipt-accept.-35",
  "receipt-accept.-7",
  "receipt-accept.-8",
  "receipt-sha512-accept.-50",
  "receipt-sha512-accept.-8",
  "signed-statement-alg",
  "signed-statement-hash",
  "signed-statement-sha512-hash",
  "start-row-sig",
  "third-party-accept",
] as const;

function cleanEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.toUpperCase().startsWith("VERAX_") && value !== undefined) env[key] = value;
  }
  return keepSigningObserveEnv({ ...env, ...extra });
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

function verifyMlDsaFixedSelfTestVector(
  publicKey: ReturnType<typeof createPublicKey>,
  message: Buffer,
  signature: Buffer,
  flipped: Buffer,
): boolean {
  return verify(null, message, publicKey, signature) === true && verify(null, flipped, publicKey, signature) === false;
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

const CHILD_EXPORTS = ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"] as const;

/** Public child_process entry points. `execFileSync` calls a module-local `spawnSync`, not the export. */
function hookChildExports(count: () => void): () => void {
  const restores: Array<() => void> = [];
  for (const name of CHILD_EXPORTS) {
    const original = childProcess[name];
    const wrapped = mock.method(childProcess, name, ((...args: unknown[]) => {
      count();
      return (original as (...values: unknown[]) => unknown)(...args);
    }) as typeof original);
    restores.push(() => wrapped.mock.restore());
  }
  syncBuiltinESMExports();
  return () => {
    for (const restore of restores) restore();
    syncBuiltinESMExports();
  };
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
      if (type === "TCPWRAP" || type === "TLSWRAP" || type === "TCPSERVERWRAP") tcp += 1;
      if (type === "PROCESSWRAP") child += 1;
    },
  });
  const unhook = hookChildExports(() => {
    child += 1;
  });
  hook.enable();
  try {
    fn();
  } finally {
    unhook();
    hook.disable();
    globalThis.fetch = original;
  }
  return { tcp, child, fetch: fetches };
}

function pathsOpenedDuring(fn: () => void): string[] {
  const opened: string[] = [];
  const note = (path: unknown) => {
    if (typeof path !== "string") return;
    try {
      opened.push(realpathSync(path));
    } catch {
      opened.push(path);
    }
  };
  const originalOpen = cryptoFileRead.openSync;
  cryptoFileRead.openSync = ((path: string, flags: Parameters<typeof originalOpen>[1]) => {
    note(path);
    return originalOpen(path, flags);
  }) as typeof cryptoFileRead.openSync;
  const openSync = fs.openSync;
  const readFile = fs.readFileSync;
  const openMock = mock.method(fs, "openSync", ((path: fs.PathLike, ...args: unknown[]) => {
    note(path);
    return (openSync as (...values: unknown[]) => number)(path, ...args);
  }) as typeof fs.openSync);
  const readMock = mock.method(fs, "readFileSync", ((path: fs.PathLike, ...args: unknown[]) => {
    note(path);
    return (readFile as (...values: unknown[]) => unknown)(path, ...args);
  }) as typeof fs.readFileSync);
  syncBuiltinESMExports();
  try {
    fn();
    return opened;
  } finally {
    cryptoFileRead.openSync = originalOpen;
    openMock.mock.restore();
    readMock.mock.restore();
    syncBuiltinESMExports();
  }
}

function manifestBytesRead(fn: () => void): number {
  let bytes = 0;
  const readSync = fs.readSync;
  const readFile = fs.readFileSync;
  const readMock = mock.method(fs, "readSync", ((fd: number, buffer: NodeJS.ArrayBufferView, offset: number, length: number, position: number | null) => {
    const n = readSync(fd, buffer, offset, length, position);
    bytes += n;
    return n;
  }) as typeof fs.readSync);
  const fileMock = mock.method(fs, "readFileSync", ((path: fs.PathLike, ...args: unknown[]) => {
    const result = (readFile as (...values: unknown[]) => unknown)(path, ...args);
    const name = typeof path === "string" ? path : "";
    if (name.endsWith("ledger-manifest.json")) bytes += Buffer.isBuffer(result) ? result.length : Buffer.byteLength(String(result));
    return result;
  }) as typeof fs.readFileSync);
  syncBuiltinESMExports();
  try {
    fn();
    return bytes;
  } finally {
    readMock.mock.restore();
    fileMock.mock.restore();
    syncBuiltinESMExports();
  }
}

function seamBytesRead(fileSuffix: string, fn: () => void): number {
  let bytes = 0;
  const original = cryptoFileRead.readSync;
  cryptoFileRead.readSync = ((fd, buffer, offset, length, position) => {
    const n = original(fd, buffer, offset, length, position ?? null);
    bytes += n;
    return n;
  }) as typeof cryptoFileRead.readSync;
  const readFile = fs.readFileSync;
  const fileMock = mock.method(fs, "readFileSync", ((path: fs.PathLike, ...args: unknown[]) => {
    const result = (readFile as (...values: unknown[]) => unknown)(path, ...args);
    const name = typeof path === "string" ? path : "";
    if (fileSuffix !== "" && name.endsWith(fileSuffix)) bytes += Buffer.isBuffer(result) ? result.length : Buffer.byteLength(String(result));
    return result;
  }) as typeof fs.readFileSync);
  syncBuiltinESMExports();
  try {
    fn();
    return bytes;
  } finally {
    cryptoFileRead.readSync = original;
    fileMock.mock.restore();
    syncBuiltinESMExports();
  }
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

const ML_DSA_SKIP = (() => {
  try {
    (generateKeyPairSync as (type: string) => unknown)("ml-dsa-87");
    return false;
  } catch {
    return "ml-dsa-87 key generation is unavailable; Node added it in 24.6";
  }
})();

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
    assert.equal(report.observer.bodyVersion, "0.14.1");
    for (const id of CODE_PROFILE) {
      const row = byId(report, id);
      assert.equal(row.status, "supported", id);
      assert.equal(row.scope, "code-profile", id);
      assert.equal(row.source, "code-constant", id);
    }
    assert.equal(byId(report, "record-key").status, "not-configured");
    assert.equal(byId(report, "effect-key").status, "not-configured");
    assert.equal(byId(report, "witness-key").status, "not-configured");
    assert.equal(byId(report, "witness-extract-key").status, "not-configured");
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
    const textLines = text.trimEnd().split("\n");
    const coverageAt = textLines.indexOf("signing-coverage");
    assert.ok(coverageAt > 0);
    const lines = textLines.slice(1, coverageAt).map(parseTextRow);
    assert.equal(lines.length, parsed.rows.length);
    assert.ok(parsed.signingCoverage.length > 0);
    assert.equal(textLines.length, coverageAt + 1 + parsed.signingCoverage.length);
    assert.ok(parsed.signingCoverage.some((row) => row.recordType === "tool-decision"));
    assert.ok(parsed.signingCoverage.some((row) => row.recordType === "result-decision"));
    assert.ok(parsed.signingCoverage.some((row) => row.recordType === "pq-mldsa-self-test" && row.status === "PQ-only probe"));
    const coverageLines = textLines.slice(coverageAt + 1);
    assert.deepEqual(
      coverageLines,
      parsed.signingCoverage.map((row) => {
        const sites = row.sites.map((site) => `${site.path}:${site.line}:${site.column}:${site.function}`).join(",");
        const verifier =
          row.verifiers.length === 0
            ? `N/A:${row.verifierReason}`
            : row.verifiers.map((item) => `${item.module}:${item.function}`).join(",");
        return [
          `recordType=${row.recordType}`,
          `algorithm=${row.algorithm}`,
          `status="${row.status}"`,
          `reason=${row.reason ?? "-"}`,
          `policy=${row.policy}`,
          `verifier=${verifier}`,
          `sites=${sites}`,
        ].join(" ");
      }),
    );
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
      signingCoverage: [],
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
    const textLines = text.trimEnd().split("\n");
    const coverageAt = textLines.indexOf("signing-coverage");
    assert.ok(coverageAt > 0);
    const lines = textLines.slice(1, coverageAt).map(parseTextRow);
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
        vector = verifyMlDsaFixedSelfTestVector(publicKey, message, signature, flipped);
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
    assert.equal(effectExtract.verifyEffectExtract(signed.receipt!, keys.publicKeyPem), true);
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
    const statementSha512 = checkpointStatementSha512(
      createHash("sha512").update("a checkpoint").digest("hex"),
      readIssuerChain(chainPem),
      fixtureEd25519Pems(),
    );
    const decodedSha512 = decodeSign1(statementSha512);
    assert.equal(decodedSha512.protectedHeader.get(1), ALG_EDDSA);
    assert.equal(decodedSha512.protectedHeader.get(258), HASH_SHA512);
    assert.equal(HASH_SHA512, -44);
    assert.equal(byId(report, "signed-statement-sha512-hash").identifier?.value, -44);
    assert.equal(byId(report, "signed-statement-sha512-hash").algorithm, "SHA-512");
    assert.equal(byId(report, "signed-statement-sha512-hash").class, "hash");
    assert.deepEqual(RECEIPT_ACCEPTANCE.map((rule) => rule.alg), [-8, -19, -7, -35]);
    for (const alg of [-8, -19, -7, -35]) {
      const row = byId(report, `receipt-accept.${alg}`);
      assert.equal(row.status, "supported");
      assert.equal(row.identifier?.value, alg);
      assert.notEqual(row.status, "measured");
    }
    assert.deepEqual(RECEIPT_SHA512_PAIR_ACCEPTANCE.map((rule) => rule.alg), [-8, -50]);
    for (const [alg, name, cls] of [
      [-8, "EdDSA", "classical"],
      [-50, "ML-DSA-87", "post-quantum"],
    ] as const) {
      const row = byId(report, `receipt-sha512-accept.${alg}`);
      assert.equal(row.status, "supported");
      assert.equal(row.identifier?.namespace, "COSE");
      assert.equal(row.identifier?.value, alg);
      assert.equal(row.algorithm, name);
      assert.equal(row.class, cls);
      assert.equal(row.reason, null);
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
    const sha512Row = byId(report, "merkle-sha512-hash");
    assert.equal(sha512Row.algorithm, "SHA-512");
    assert.equal(sha512Row.class, "hash");
    assert.equal(sha512Row.status, "supported");
    assert.equal(sha512Row.reason, null);
    assert.equal(RECEIPT_SHA512_PROOF_HASH, "sha512");
    assert.equal(MERKLE_HASH_SHA512, "sha512");
    const treeRow = byId(report, "merkle-tree-sha512-hash");
    assert.equal(treeRow.algorithm, "SHA-512");
    assert.equal(treeRow.component, "anchor-log-sha512");
    assert.equal(treeRow.role, "tree");
    assert.equal(treeRow.scope, "code-profile");
    assert.equal(treeRow.status, "supported");
    assert.equal(treeRow.reason, null);
    assert.equal(new MerkleLog("sha512").hash, RECEIPT_SHA512_PROOF_HASH);
    assert.equal(leafHashSha512(entry).length, 64);
    assert.equal(byId(report, "operator-door-mac.signin").algorithm, "HMAC-SHA256");
    assert.equal(byId(report, "operator-door-mac.signin").class, "symmetric-256");
    assert.equal(byId(report, "operator-door-mac.signin").details?.keyBytes, 32);
    assert.equal(byId(report, "operator-door-mac.enroll").algorithm, "HMAC-SHA256");
    assert.equal(byId(report, "operator-door-mac.enroll").details?.keyBytes, 32);
    const door = readFileSync(join(fileURLToPath(new URL(".", import.meta.url)), "..", "packages", "body", "src", "operator-door.ts"), "utf8");
    const calls = [...door.matchAll(/createHmac\(\s*([^,)]+)/g)].map((match) => match[1]!.trim());
    assert.ok(calls.length >= 2);
    for (const call of calls) assert.equal(call, "OPERATOR_DOOR_MAC_HASH");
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

  it("reads the witness extract key row from the witness writer path and the downstream check from the keys-dir path", () => {
    const dir = tempDir();
    try {
      const record = ed25519Pem();
      const effect = ed25519Pem();
      const extract = ed25519Pem();
      const override = join(dir, "override-keys");
      mkdirSync(join(dir, "keys"), { recursive: true });
      mkdirSync(override);
      writeFileSync(join(dir, "keys", "witness-extract.public.pem"), extract.publicKeyPem);
      writeFileSync(join(override, "record.public.pem"), record.publicKeyPem);
      writeFileSync(join(override, "effect.public.pem"), effect.publicKeyPem);
      writeFileSync(join(override, "witness-extract.public.pem"), extract.publicKeyPem);
      const down = join(dir, "down.json");
      writeFileSync(down, JSON.stringify({ prefix: "alpha", url: `https://${HOST}/${PATH}`, effectKeyPem: extract.publicKeyPem }));
      const collided = collect({ VERAX_KEYS_DIR: override, VERAX_DOWNSTREAM: down }, dir);
      assert.equal(byId(collided, "witness-extract-key").algorithm, "Ed25519");
      assert.equal(byId(collided, "witness-extract-key").role, "witness-extract");
      assert.equal(byId(collided, "witness-key").reason, "public-key-missing");
      assert.equal(byId(collided, "downstream-config").status, "error");
      assert.equal(collided.rows.some((row) => row.id.startsWith("downstream-pin.")), false);
      rmSync(join(override, "witness-extract.public.pem"));
      const clean = collect({ VERAX_KEYS_DIR: override, VERAX_DOWNSTREAM: down }, dir);
      assert.equal(byId(clean, "downstream-pin.downstream-1").status, "configured");
      assert.equal(byId(clean, "witness-extract-key").algorithm, "Ed25519");
      assertNoSentinels(JSON.stringify(clean));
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
      writeFileSync(join(dir, "operator-removed"), "not-a-directory");
      assert.equal(byId(collect({}, dir), "passkey-enrolled").reason, "removal-unreadable");
      rmSync(join(dir, "operator-removed"));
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

  it("does not report zero passkeys when operator-removed cannot be listed", (t) => {
    const dir = tempDir();
    const removed = join(dir, "operator-removed");
    mkdirSync(removed);
    writeFileSync(join(dir, "operator-credentials.json"), JSON.stringify({ credentials: [] }));
    const user = process.env.USERNAME ?? "";
    try {
      if (process.platform === "win32") {
        assert.notEqual(user, "");
        assert.equal(childProcess.spawnSync("icacls", [removed, "/inheritance:r"], { encoding: "utf8" }).status, 0);
        assert.equal(childProcess.spawnSync("icacls", [removed, "/deny", `${user}:(RD)`], { encoding: "utf8" }).status, 0);
      } else {
        chmodSync(removed, 0);
      }
      let blocked = false;
      try {
        readdirSync(removed);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        blocked = code === "EPERM" || code === "EACCES";
      }
      if (!blocked) {
        t.skip("this account can still list operator-removed");
        return;
      }
      const listed = lstatSync(removed);
      assert.equal(listed.isDirectory(), true);
      assert.equal(listed.isSymbolicLink(), false);
      const row = byId(collect({}, dir), "passkey-enrolled");
      assert.equal(row.status, "error");
      assert.equal(row.reason, "removal-unreadable");
      assert.equal(row.details?.count, undefined);
    } finally {
      if (process.platform === "win32") {
        childProcess.spawnSync("icacls", [removed, "/remove:d", user], { encoding: "utf8" });
        childProcess.spawnSync("icacls", [removed, "/reset"], { encoding: "utf8" });
        childProcess.spawnSync("icacls", [removed, "/grant", `${user}:(OI)(CI)F`], { encoding: "utf8" });
      } else {
        chmodSync(removed, 0o700);
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a credentials link as reparse-point", () => {
    const dir = tempDir();
    const outside = tempDir();
    try {
      writeFileSync(join(outside, "secret.json"), JSON.stringify({ credentials: [{ id: CREDENTIAL }] }));
      if (process.platform === "win32") symlinkSync(outside, join(dir, "operator-credentials.json"), "junction");
      else symlinkSync(outside, join(dir, "operator-credentials.json"), "dir");
      const outsideFile = realpathSync(join(outside, "secret.json"));
      let report: CryptoInventoryReport | undefined;
      const opened = pathsOpenedDuring(() => {
        report = collect({}, dir);
      });
      assert.ok(report);
      const row = byId(report, "passkey-enrolled");
      assert.equal(row.status, "error");
      assert.equal(row.reason, "reparse-point");
      assert.equal(row.details, undefined);
      assert.equal(report.rows.some((item) => item.id.startsWith("passkey-enrolled.")), false);
      assert.equal(opened.includes(outsideFile), false);
      assert.equal(JSON.stringify(report).includes(CREDENTIAL), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("refuses an operator-removed link as reparse-point", () => {
    const dir = tempDir();
    const outside = tempDir();
    try {
      writeFileSync(join(dir, "operator-credentials.json"), JSON.stringify({ credentials: [] }));
      writeFileSync(join(outside, "mark"), CREDENTIAL);
      if (process.platform === "win32") symlinkSync(outside, join(dir, "operator-removed"), "junction");
      else symlinkSync(outside, join(dir, "operator-removed"), "dir");
      const outsideMark = realpathSync(join(outside, "mark"));
      let report: CryptoInventoryReport | undefined;
      const opened = pathsOpenedDuring(() => {
        report = collect({}, dir);
      });
      assert.ok(report);
      const row = byId(report, "passkey-enrolled");
      assert.equal(row.status, "error");
      assert.equal(row.reason, "reparse-point");
      assert.equal(row.details, undefined);
      assert.equal(report.rows.some((item) => item.id.startsWith("passkey-enrolled.")), false);
      assert.equal(opened.includes(outsideMark), false);
      assert.equal(JSON.stringify(report).includes(CREDENTIAL), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("refuses a listed reparse point on operator-removed as reparse-point", { skip: process.platform === "win32" ? false : "reparse points are a Windows directory-listing distinction" }, () => {
    const dir = tempDir();
    mkdirSync(join(dir, "operator-removed"));
    writeFileSync(join(dir, "operator-credentials.json"), JSON.stringify({ credentials: [] }));
    const originalRead = cryptoFileRead.readdirSync;
    cryptoFileRead.readdirSync = ((path: string) => {
      const entries = originalRead(path, { withFileTypes: true });
      return entries.map((entry) => {
        if (entry.name !== "operator-removed") return entry;
        return new Proxy(entry, {
          get(target, prop) {
            if (prop === "isSymbolicLink") return () => true;
            const value = Reflect.get(target, prop, target);
            return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
          },
        });
      });
    }) as unknown as typeof cryptoFileRead.readdirSync;
    try {
      const listed = lstatSync(join(dir, "operator-removed"));
      assert.equal(listed.isDirectory(), true);
      assert.equal(listed.isSymbolicLink(), false);
      const row = byId(collect({}, dir), "passkey-enrolled");
      assert.equal(row.status, "error");
      assert.equal(row.reason, "reparse-point");
      assert.equal(row.details, undefined);
    } finally {
      cryptoFileRead.readdirSync = originalRead;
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
      const decision = byId(report, "decision-cose-alg.stored");
      assert.equal(decision.status, "not-measured");
      assert.equal(decision.reason, "manifest-missing");
      assert.equal(decision.scope, "stored-header");
      assert.equal(decision.algorithm, null);
      for (const id of ["anchor-receipt-alg", "checkpoint-cose-alg.stored"]) {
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
      assert.equal(decision.reason, "append-fragment");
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

  it("reports a missing manifest and does not lstat it again", () => {
    const dir = tempDir();
    try {
      writeFileSync(join(dir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}"}\n{"coseHex":"${coseHexWithAlg(-7)}","host":"${HOST}"`);
      const original = ledgerFileRead.lstatSync;
      let calls = 0;
      ledgerFileRead.lstatSync = ((path: string, options?: { bigint?: boolean }) => {
        calls += 1;
        return options?.bigint === true ? original(path, { bigint: true }) : original(path);
      }) as typeof ledgerFileRead.lstatSync;
      try {
        const row = byId(collect({}, dir), "decision-cose-alg.stored");
        assert.equal(calls, 0);
        assert.equal(row.status, "not-measured");
        assert.equal(row.reason, "manifest-missing");
        assert.equal(row.algorithm, null);
        assert.equal(row.identifier, null);
        assertNoSentinels(JSON.stringify(collect({}, dir)));
      } finally {
        ledgerFileRead.lstatSync = original;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("records an unknown numeric id without naming an algorithm", () => {
    const dir = tempDir();
    try {
      writeFileSync(join(dir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-999)}"}\n`);
      writeLedgerManifest(dir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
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
    const older = tempDir();
    try {
      writeFileSync(join(fragmentDir, "checkpoints.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}","host":"${HOST}"`);
      const fragment = byId(collect({}, fragmentDir), "checkpoint-cose-alg.stored");
      assert.equal(fragment.status, "not-measured");
      assert.equal(fragment.reason, "append-fragment");
      assert.equal(fragment.algorithm, null);
      writeFileSync(join(malformedDir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}"}\n{"host":"${HOST}","coseHex":1}\n`);
      writeLedgerManifest(malformedDir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
      const malformed = byId(collect({}, malformedDir), "decision-cose-alg.stored");
      assert.equal(malformed.status, "error");
      assert.equal(malformed.reason, "sample-malformed");
      assert.equal(malformed.algorithm, null);
      assertNoSentinels(JSON.stringify(collect({}, fragmentDir)) + JSON.stringify(collect({}, malformedDir)));
      writeFileSync(join(older, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}"}\n`);
      mkdirSync(join(older, "pieces", "2026-12-a"), { recursive: true });
      writeFileSync(join(older, "pieces", "2026-12-a", "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-7)}"`);
      writeLedgerManifest(older, { version: 1, pieces: [legacyPieceRow(), newPieceRow("2026-12-a")], countedAtMs: [] });
      const newest = byId(collect({}, older), "decision-cose-alg.stored");
      assert.equal(newest.status, "not-measured");
      assert.equal(newest.reason, "append-fragment");
      assert.equal(newest.algorithm, null);
    } finally {
      rmSync(fragmentDir, { recursive: true, force: true });
      rmSync(malformedDir, { recursive: true, force: true });
      rmSync(older, { recursive: true, force: true });
    }
  });

  it("stops at the read budget and does not fall back past it", () => {
    const tailDir = tempDir();
    const pieceDir = tempDir();
    const manifestDir = tempDir();
    try {
      writeFileSync(join(tailDir, "decisions.jsonl"), Buffer.alloc(CRYPTO_SAMPLE_TAIL_BYTES + 32, 0x78));
      writeLedgerManifest(tailDir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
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
      writeLedgerManifest(irregular, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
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
      assert.equal(link.reason, "reparse-point");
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

  it("does not read a state key through a directory link", () => {
    const dir = tempDir();
    const outside = tempDir();
    const sentinel = "pq-link-sentinel";
    try {
      writeFileSync(join(outside, "record.public.pem"), `-----BEGIN PRIVATE KEY-----\n${sentinel}\n-----END PRIVATE KEY-----\n`);
      writeFileSync(join(outside, "effect.public.pem"), `-----BEGIN PRIVATE KEY-----\n${sentinel}\n-----END PRIVATE KEY-----\n`);
      if (process.platform === "win32") symlinkSync(outside, join(dir, "keys"), "junction");
      else symlinkSync(outside, join(dir, "keys"), "dir");
      const outsideRecord = realpathSync(join(outside, "record.public.pem"));
      const outsideEffect = realpathSync(join(outside, "effect.public.pem"));
      let report: CryptoInventoryReport | undefined;
      const opened = pathsOpenedDuring(() => {
        report = collect({}, dir);
      });
      assert.ok(report);
      assert.equal(byId(report, "record-key").status, "error");
      assert.equal(byId(report, "record-key").reason, "reparse-point");
      assert.equal(byId(report, "effect-key").reason, "reparse-point");
      assert.equal(JSON.stringify(report).includes(sentinel), false);
      assert.equal(opened.includes(outsideRecord), false);
      assert.equal(opened.includes(outsideEffect), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("does not sample a decision through an intermediate directory link", () => {
    const dir = tempDir();
    const outside = tempDir();
    try {
      mkdirSync(join(dir, "pieces"));
      const current = join(outside, "current");
      mkdirSync(current);
      writeFileSync(join(current, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}","host":"${HOST}"}\n`);
      if (process.platform === "win32") symlinkSync(current, join(dir, "pieces", "current"), "junction");
      else symlinkSync(current, join(dir, "pieces", "current"), "dir");
      writeLedgerManifest(dir, { version: 1, pieces: [newPieceRow("current")], countedAtMs: [] });
      const outsidePiece = realpathSync(join(current, "decisions.jsonl"));
      let row: CryptoInventoryRow | undefined;
      const opened = pathsOpenedDuring(() => {
        row = byId(collect({}, dir), "decision-cose-alg.stored");
      });
      assert.ok(row);
      assert.equal(row.status, "error");
      assert.equal(row.reason, "reparse-point");
      assert.equal(row.algorithm, null);
      assert.equal(opened.includes(outsidePiece), false);
      assertNoSentinels(JSON.stringify(collect({}, dir)));
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("applies the manifest limit to the bytes that are read", () => {
    const dir = tempDir();
    const outside = tempDir();
    try {
      writeFileSync(join(dir, "ledger-manifest.json"), Buffer.alloc(80, 0x61));
      const bytes = manifestBytesRead(() => {
        assert.throws(() => listPieceFiles(dir, 40), (err: unknown) => err instanceof Error && err.message === "ledger-manifest-limit");
      });
      assert.ok(bytes > 0 && bytes <= 41, `manifest bytes=${bytes}`);
      writeFileSync(join(outside, "note"), HOST);
      rmSync(join(dir, "ledger-manifest.json"));
      if (process.platform === "win32") symlinkSync(outside, join(dir, "ledger-manifest.json"), "junction");
      else symlinkSync(outside, join(dir, "ledger-manifest.json"), "dir");
      assert.throws(() => listPieceFiles(dir, 1024), (err: unknown) => err instanceof Error && err.message === "ledger-manifest-refused");
      const row = byId(collect({}, dir), "decision-cose-alg.stored");
      assert.equal(row.reason, "reparse-point");
      assertNoSentinels(JSON.stringify(collect({}, dir)));
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("rejects a stored receipt that is not canonical base64", () => {
    const dir = tempDir();
    try {
      const canonical = receiptB64WithAlg(-35);
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify({ receiptB64: `${canonical}A` })}\n`);
      assert.equal(byId(collect({}, dir), "anchor-receipt-alg").reason, "sample-malformed");
      const unpadded = canonical.replace(/=+$/, "");
      if (unpadded !== canonical) {
        writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify({ receiptB64: unpadded })}\n`);
        assert.equal(byId(collect({}, dir), "anchor-receipt-alg").reason, "sample-malformed");
      }
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
      const pad = canonical.endsWith("==") ? 2 : canonical.endsWith("=") ? 1 : 0;
      assert.notEqual(pad, 0);
      const at = canonical.length - 1 - pad;
      const index = alphabet.indexOf(canonical[at] ?? "");
      assert.ok(index >= 0);
      const flipped = `${canonical.slice(0, at)}${alphabet[index ^ 1]}${canonical.slice(at + 1)}`;
      assert.equal(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(flipped), true);
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify({ receiptB64: flipped })}\n`);
      assert.equal(byId(collect({}, dir), "anchor-receipt-alg").reason, "sample-malformed");
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify({ receiptB64: canonical })}\n`);
      const ok = byId(collect({}, dir), "anchor-receipt-alg");
      assert.equal(ok.status, "measured");
      assert.equal(ok.identifier?.value, -35);
      assert.equal(ok.reason, "unverified-header");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("omits the classical level a stored header does not fix", () => {
    const dir = tempDir();
    try {
      writeFileSync(join(dir, "checkpoint-anchors.jsonl"), `${JSON.stringify({ receiptB64: receiptB64WithAlg(-35) })}\n`);
      writeFileSync(join(dir, "decisions.jsonl"), `{"coseHex":"${coseHexWithAlg(-7)}"}\n`);
      writeLedgerManifest(dir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
      writeFileSync(join(dir, "checkpoints.jsonl"), `{"coseHex":"${coseHexWithAlg(-19)}"}\n`);
      const report = collect({}, dir);
      const text = renderCryptoCbom(report);
      assert.ok(text);
      const bom = JSON.parse(text) as {
        components: {
          name: string;
          "bom-ref": string;
          cryptoProperties: { oid?: string; algorithmProperties?: { classicalSecurityLevel?: number; nistQuantumSecurityLevel?: number; curve?: string } };
        }[];
      };
      const stored = bom.components.find((component) => component["bom-ref"] === "verax:crypto:anchor-receipt-alg");
      assert.equal(stored?.name, "ES384");
      assert.equal(stored?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, 0);
      assert.equal(stored?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, undefined);
      assert.equal(stored?.cryptoProperties.algorithmProperties?.curve, undefined);
      assert.equal(stored?.cryptoProperties.oid, "1.2.840.10045.4.3.3");
      const es256 = bom.components.find((component) => component["bom-ref"] === "verax:crypto:decision-cose-alg.stored");
      assert.equal(es256?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, undefined);
      assert.equal(es256?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, 0);
      const kept = bom.components.find((component) => component["bom-ref"] === "verax:crypto:checkpoint-cose-alg.stored");
      assert.equal(kept?.name, "Ed25519");
      assert.equal(kept?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, 128);
      const profile = bom.components.find((component) => component["bom-ref"] === "verax:crypto:receipt-accept.-35");
      assert.equal(profile?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, 192);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("maps Ed448 and a JWKS crv of Ed448 onto the table", () => {
    const dir = tempDir();
    try {
      mkdirSync(join(dir, "keys"));
      const generate = generateKeyPairSync as unknown as (type: "ed448") => { publicKey: { export(options: { type: "spki"; format: "pem" }): string } };
      writeFileSync(join(dir, "keys", "record.public.pem"), generate("ed448").publicKey.export({ type: "spki", format: "pem" }));
      const report = collect({}, dir);
      assert.equal(byId(report, "record-key").algorithm, "Ed448");
      assert.equal(byId(report, "record-key").class, "classical");
      const text = renderCryptoCbom(report);
      assert.ok(text);
      const bom = JSON.parse(text) as { components: { name: string; cryptoProperties: { oid?: string; algorithmProperties?: { classicalSecurityLevel?: number; nistQuantumSecurityLevel?: number } } }[] };
      const asset = bom.components.find((component) => component.name === "Ed448");
      assert.equal(asset?.cryptoProperties.oid, "1.3.101.113");
      assert.equal(asset?.cryptoProperties.algorithmProperties?.nistQuantumSecurityLevel, 0);
      assert.equal(asset?.cryptoProperties.algorithmProperties?.classicalSecurityLevel, undefined);
      const jwks = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed448", alg: "EdDSA" }] }) }, null);
      const key = byId(jwks, "jwks-key.1");
      assert.equal(key.algorithm, "Ed448");
      assert.equal(key.reason, null);
      assert.equal(key.details?.kty, "OKP");
      assert.equal(key.details?.namedCurve, "Ed448");
      assert.equal(key.identifier?.value, "EdDSA");
      const bare = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed448" }] }) }, null);
      const bareKey = byId(bare, "jwks-key.1");
      assert.equal(bareKey.algorithm, "Ed448");
      assert.equal(bareKey.identifier, null);
      assert.equal(bareKey.reason, null);
      const named = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed448", alg: "Ed448" }] }) }, null);
      const namedKey = byId(named, "jwks-key.1");
      assert.equal(namedKey.algorithm, "Ed448");
      assert.equal(namedKey.reason, null);
      assert.equal(namedKey.identifier?.namespace, "JOSE");
      assert.equal(namedKey.identifier?.value, "Ed448");
      const clash = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", alg: "Ed448" }] }) }, null);
      const clashKey = byId(clash, "jwks-key.1");
      assert.equal(clashKey.algorithm, null);
      assert.equal(clashKey.reason, "jwks-alg-unexpected");
      assert.equal(clashKey.identifier, null);
      const rsa = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "RSA", alg: "Ed448" }] }) }, null);
      const rsaKey = byId(rsa, "jwks-key.1");
      assert.equal(rsaKey.algorithm, null);
      assert.equal(rsaKey.reason, "jwks-alg-unexpected");
      assert.equal(rsaKey.identifier, null);
      const missing = collect({ VERAX_JWKS_PIN: JSON.stringify({ keys: [{ kty: "OKP", alg: "Ed448" }] }) }, null);
      const missingKey = byId(missing, "jwks-key.1");
      assert.equal(missingKey.algorithm, null);
      assert.equal(missingKey.reason, "jwks-alg-unexpected");
      assert.equal(missingKey.identifier, null);
      const inventory = readFileSync(join(fileURLToPath(new URL(".", import.meta.url)), "..", "packages", "body", "src", "crypto-inventory.ts"), "utf8");
      assert.equal(inventory.includes("RFC 8037 section 3.1"), true);
      assert.equal(inventory.includes("RFC 9864 section 4.1.1"), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("checks an Ed448 JWKS combination before any other reason", () => {
    const pin = JSON.stringify({
      keys: [
        { kty: "oct", crv: "X25519", alg: "Ed448" },
        { kty: "OKP", crv: "X25519", alg: "Ed448" },
      ],
    });
    const report = collect({ VERAX_JWKS_PIN: pin }, null);
    for (const id of ["jwks-key.1", "jwks-key.2"]) {
      const key = byId(report, id);
      assert.equal(key.algorithm, null, id);
      assert.equal(key.identifier, null, id);
      assert.equal(key.reason, "jwks-alg-unexpected", id);
    }
    const text = renderCryptoCbom(report);
    assert.ok(text);
    const bom = JSON.parse(text) as { components: { name?: string }[] };
    assert.equal(bom.components.some((component) => component.name === "Ed448"), false);
  });

  it("names an ML-DSA-87 public key from the lowercase type Node reports", { skip: ML_DSA_SKIP }, () => {
    const dir = tempDir();
    try {
      mkdirSync(join(dir, "keys"));
      const generate = generateKeyPairSync as unknown as (type: "ml-dsa-87") => { publicKey: { export(options: { type: "spki"; format: "pem" }): string } };
      writeFileSync(join(dir, "keys", "record.public.pem"), generate("ml-dsa-87").publicKey.export({ type: "spki", format: "pem" }));
      const row = byId(collect({}, dir), "record-key");
      assert.equal(row.algorithm, "ML-DSA-87");
      assert.equal(row.class, "post-quantum");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps a measured ML-DSA signature when verify is unsupported", { skip: ML_DSA_SKIP }, () => {
    const mocked = mock.method(nodeCrypto, "verify", (() => {
      const err = new Error("unsupported");
      (err as { code?: string }).code = "ERR_CRYPTO_UNSUPPORTED_OPERATION";
      throw err;
    }) as typeof nodeCrypto.verify);
    syncBuiltinESMExports();
    try {
      const report = collect({}, null);
      assert.equal(byId(report, "pq-sign-probe").status, "measured");
      assert.equal(byId(report, "pq-sign-probe").algorithm, "ML-DSA-87");
      assert.equal(byId(report, "pq-verify-probe").status, "not-measured");
      assert.equal(byId(report, "pq-verify-probe").reason, "pq-unsupported-runtime");
    } finally {
      mocked.mock.restore();
      syncBuiltinESMExports();
    }
  });

  it("fails ML-DSA verify when a changed message is accepted", { skip: ML_DSA_SKIP }, () => {
    const flipped = Buffer.from(ML_DSA_MESSAGE_UTF8);
    flipped[0] = flipped[0]! ^ 0xff;
    let sawFlipped = false;
    const original = nodeCrypto.verify;
    const mocked = mock.method(nodeCrypto, "verify", ((...args: unknown[]) => {
      const data = args[1];
      if (Buffer.isBuffer(data) && data.equals(flipped)) {
        sawFlipped = true;
        return true;
      }
      return (original as (...values: unknown[]) => boolean)(...args);
    }) as typeof nodeCrypto.verify);
    syncBuiltinESMExports();
    try {
      const report = collect({}, null);
      assert.equal(sawFlipped, true);
      assert.equal(byId(report, "pq-verify-probe").status, "error");
      assert.equal(byId(report, "pq-verify-probe").reason, "pq-probe-failed");
      assert.equal(byId(report, "pq-sign-probe").status, "measured");
    } finally {
      mocked.mock.restore();
      syncBuiltinESMExports();
    }
  });

  it("reports an invalid effect extract without dropping the decision row", () => {
    let calls = 0;
    const original = cryptoEffectCheck.verify;
    cryptoEffectCheck.verify = () => {
      calls += 1;
      return false;
    };
    try {
      const report = collect({}, null);
      assert.ok(calls > 0);
      assert.equal(byId(report, "effect-extract-alg").status, "error");
      assert.equal(byId(report, "effect-extract-alg").reason, "effect-extract-invalid");
      assert.equal(byId(report, "decision-cose-alg").status, "measured");
    } finally {
      cryptoEffectCheck.verify = original;
    }
  });

  it("does not call a downstream pin configured when effect.public.pem is missing", () => {
    const dir = tempDir();
    try {
      mkdirSync(join(dir, "keys"));
      const record = ed25519Pem();
      const other = ed25519Pem();
      writeFileSync(join(dir, "keys", "record.public.pem"), record.publicKeyPem);
      const collide = join(dir, "collide.json");
      writeFileSync(collide, JSON.stringify({ prefix: "alpha", url: `https://${HOST}/a`, effectKeyPem: record.publicKeyPem }));
      const collided = collect({ VERAX_DOWNSTREAM: collide }, dir);
      assert.equal(byId(collided, "downstream-config").status, "error");
      assert.equal(collided.rows.some((row) => row.id.startsWith("downstream-pin.")), false);
      const independent = join(dir, "ok.json");
      writeFileSync(independent, JSON.stringify({ prefix: "alpha", url: `https://${HOST}/a`, effectKeyPem: other.publicKeyPem }));
      const pin = byId(collect({ VERAX_DOWNSTREAM: independent }, dir), "downstream-pin.downstream-1");
      assert.equal(pin.status, "not-configured");
      assert.equal(pin.reason, "public-key-missing");
      assertNoSentinels(JSON.stringify(collided) + JSON.stringify(collect({ VERAX_DOWNSTREAM: independent }, dir)));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bounds a padded effect pin and a padded JWKS pin by the bytes stored", () => {
    const dir = tempDir();
    try {
      const pin = ed25519Pem();
      const file = join(dir, "down.json");
      writeFileSync(file, JSON.stringify({ prefix: "alpha", url: `https://${HOST}/a`, effectKeyPem: `${pin.publicKeyPem}${" ".repeat(CRYPTO_PEM_LIMIT)}` }));
      const effect = byId(collect({ VERAX_DOWNSTREAM: file }, null), "downstream-pin.downstream-1");
      assert.equal(effect.status, "error");
      assert.equal(effect.reason, "public-key-limit");
      const body = JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA" }] });
      const jwks = collect({ VERAX_JWKS_PIN: `${" ".repeat(CRYPTO_JSON_LIMIT)}${body}` }, null);
      assert.equal(byId(jwks, "jwks-source").reason, "jwks-pin-limit");
      assert.equal(jwks.rows.some((row) => row.id.startsWith("jwks-key.")), false);
      assertNoSentinels(JSON.stringify(jwks));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("freezes the receipt rules handed to the inventory", () => {
    assert.equal(Object.isFrozen(RECEIPT_ACCEPTANCE), true);
    assert.deepEqual(
      RECEIPT_ACCEPTANCE.map((rule) => rule.alg),
      [-8, -19, -7, -35],
    );
    for (const rule of RECEIPT_ACCEPTANCE) {
      assert.equal(Object.isFrozen(rule), true, String(rule.alg));
      assert.throws(() => {
        (rule as { alg: number }).alg = 0;
      });
    }
    assert.throws(() => {
      (RECEIPT_ACCEPTANCE as unknown as { alg: number }[]).splice(0, 1);
    });
    const es384 = RECEIPT_ACCEPTANCE.find((rule) => rule.alg === -35);
    assert.ok(es384);
    assert.equal(Object.isFrozen(es384), true);
    assert.equal(Object.isFrozen(RECEIPT_SHA512_PAIR_ACCEPTANCE), true);
    assert.deepEqual(
      RECEIPT_SHA512_PAIR_ACCEPTANCE.map((rule) => rule.alg),
      [-8, -50],
    );
    for (const rule of RECEIPT_SHA512_PAIR_ACCEPTANCE) {
      assert.equal(Object.isFrozen(rule), true, String(rule.alg));
      assert.throws(() => {
        (rule as { alg: number }).alg = 0;
      });
    }
    assert.throws(() => {
      (RECEIPT_SHA512_PAIR_ACCEPTANCE as unknown as { alg: number }[]).splice(0, 1);
    });
  });

  it("counts execFileSync and execSync as child processes", () => {
    const seen = activityDuring(() => {
      childProcess.execFileSync(process.execPath, ["-p", "1"], { encoding: "utf8", windowsHide: true });
      childProcess.execSync(`"${process.execPath}" -p 1`, { encoding: "utf8", windowsHide: true });
      childProcess.spawnSync(process.execPath, ["-p", "1"], { encoding: "utf8", windowsHide: true });
    });
    assert.ok(seen.child >= 3, `child=${seen.child}`);
  });

  it("reads a key through a junction that is the state directory or above it", () => {
    const real = tempDir();
    const parent = tempDir();
    try {
      mkdirSync(join(real, "state", "keys"), { recursive: true });
      writeFileSync(join(real, "state", "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
      const alias = join(parent, "alias");
      const selected = join(parent, "state");
      if (process.platform === "win32") {
        symlinkSync(real, alias, "junction");
        symlinkSync(join(real, "state"), selected, "junction");
      } else {
        symlinkSync(real, alias, "dir");
        symlinkSync(join(real, "state"), selected, "dir");
      }
      assert.equal(byId(collect({}, join(alias, "state")), "record-key").algorithm, "Ed25519");
      assert.equal(byId(collect({}, selected), "record-key").algorithm, "Ed25519");
    } finally {
      rmSync(real, { recursive: true, force: true });
      rmSync(parent, { recursive: true, force: true });
    }
  });

  it("refuses a confined file whose opened identity is not the checked identity", () => {
    const dir = tempDir();
    const original = cryptoFileRead.fstatSync;
    cryptoFileRead.fstatSync = ((fd: number) => {
      const stat = original(fd);
      const dev = stat.dev;
      const ino = stat.ino;
      return new Proxy(stat, {
        get(target, prop) {
          if (prop === "dev") return typeof dev === "bigint" ? dev + 1n : dev + 1;
          if (prop === "ino") return typeof ino === "bigint" ? ino + 1n : ino + 1;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      });
    }) as typeof cryptoFileRead.fstatSync;
    try {
      mkdirSync(join(dir, "keys"));
      writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
      const row = byId(collect({}, dir), "record-key");
      assert.equal(row.status, "error");
      assert.equal(row.reason, "evidence-not-regular");
    } finally {
      cryptoFileRead.fstatSync = original;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stops an operator-named file at the bytes it reads", () => {
    const dir = tempDir();
    const outside = tempDir();
    try {
      const jwks = join(dir, "jwks.json");
      writeFileSync(jwks, Buffer.alloc(CRYPTO_JSON_LIMIT + 50, 0x61));
      const jwksBytes = seamBytesRead("jwks.json", () => {
        assert.equal(byId(collect({ VERAX_JWKS_FILE: jwks }, null), "jwks-source").reason, "jwks-file-limit");
      });
      assert.ok(jwksBytes > 0 && jwksBytes <= CRYPTO_JSON_LIMIT + 1, `jwks bytes=${jwksBytes}`);
      const down = join(dir, "down.json");
      writeFileSync(down, Buffer.alloc(CRYPTO_JSON_LIMIT + 50, 0x7b));
      const downBytes = seamBytesRead("down.json", () => {
        assert.equal(byId(collect({ VERAX_DOWNSTREAM: down }, null), "downstream-config").reason, "downstream-config");
      });
      assert.ok(downBytes > 0 && downBytes <= CRYPTO_JSON_LIMIT + 1, `downstream bytes=${downBytes}`);
      writeFileSync(join(outside, "record.public.pem"), ed25519Pem().publicKeyPem);
      const state = tempDir();
      try {
        assert.equal(byId(collect({ VERAX_KEYS_DIR: outside }, state), "record-key").algorithm, "Ed25519");
        writeFileSync(join(outside, "record.public.pem"), Buffer.alloc(CRYPTO_PEM_LIMIT + 20, 0x41));
        const pemBytes = seamBytesRead("record.public.pem", () => {
          assert.equal(byId(collect({ VERAX_KEYS_DIR: outside }, state), "record-key").reason, "public-key-limit");
        });
        assert.ok(pemBytes > 0 && pemBytes <= CRYPTO_PEM_LIMIT + 1, `pem bytes=${pemBytes}`);
      } finally {
        rmSync(state, { recursive: true, force: true });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("resolves the state directory once for a report", () => {
    const dir = tempDir();
    const other = tempDir();
    const original = cryptoFileRead.realpathSync;
    let calls = 0;
    cryptoFileRead.realpathSync = ((path: string) => {
      calls += 1;
      return calls === 1 ? original(path) : other;
    }) as typeof cryptoFileRead.realpathSync;
    try {
      mkdirSync(join(dir, "keys"));
      writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
      const row = byId(collect({}, dir), "record-key");
      assert.equal(row.algorithm, "Ed25519");
      assert.equal(calls, 1);
    } finally {
      cryptoFileRead.realpathSync = original;
      rmSync(dir, { recursive: true, force: true });
      rmSync(other, { recursive: true, force: true });
    }
  });

  it("refuses a confined file whose device or inode is zero", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "keys"));
    writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
    const originals = {
      lstat: cryptoFileRead.lstatSync,
      stat: cryptoFileRead.statSync,
      fstat: cryptoFileRead.fstatSync,
    };
    const identified = <T extends object>(stat: T, dev: number, ino: number): T =>
      new Proxy(stat, {
        get(target, prop) {
          if (prop === "dev") return dev;
          if (prop === "ino") return ino;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      });
    const restore = () => {
      cryptoFileRead.lstatSync = originals.lstat;
      cryptoFileRead.statSync = originals.stat;
      cryptoFileRead.fstatSync = originals.fstat;
    };
    const stubRecord = (listedDev: number, listedIno: number, followedDev: number, followedIno: number) => {
      cryptoFileRead.lstatSync = ((path: string) => {
        const stat = originals.lstat(path);
        return String(path).endsWith("record.public.pem") ? identified(stat, listedDev, listedIno) : stat;
      }) as typeof cryptoFileRead.lstatSync;
      cryptoFileRead.statSync = ((path: string) => {
        const stat = originals.stat(path);
        return String(path).endsWith("record.public.pem") ? identified(stat, followedDev, followedIno) : stat;
      }) as typeof cryptoFileRead.statSync;
      cryptoFileRead.fstatSync = ((fd: number) => identified(originals.fstat(fd), listedDev, listedIno)) as typeof cryptoFileRead.fstatSync;
    };
    try {
      stubRecord(7, 0, 9, 0);
      assert.equal(byId(collect({}, dir), "record-key").reason, "evidence-not-regular");
      restore();
      stubRecord(0, 5, 0, 5);
      assert.equal(byId(collect({}, dir), "record-key").reason, "evidence-not-regular");
    } finally {
      restore();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses every confined reparse point, including a cloud placeholder", { skip: process.platform === "win32" ? false : "reparse points are a Windows directory-listing distinction" }, () => {
    const root = join(fileURLToPath(new URL(".", import.meta.url)), "..", "packages", "body", "src");
    const source = readFileSync(join(root, "crypto-state-file.ts"), "utf8");
    assert.equal(source.includes("fsutil"), false);
    assert.equal(source.includes("reparseTag"), false);
    assert.equal(source.includes("execFileSync"), false);
    assert.equal(source.includes("synced-cloud-folder"), false);
    assert.equal(readFileSync(join(root, "crypto-inventory.ts"), "utf8").includes("synced-cloud-folder"), false);
    assert.equal(readFileSync(join(root, "crypto-samples.ts"), "utf8").includes("synced-cloud-folder"), false);
    const dir = tempDir();
    mkdirSync(join(dir, "keys"));
    writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
    const originalRead = cryptoFileRead.readdirSync;
    const mark = (name: string) => {
      cryptoFileRead.readdirSync = ((path: string) => {
        const entries = originalRead(path, { withFileTypes: true });
        return entries.map((entry) => {
          if (entry.name !== name) return entry;
          return new Proxy(entry, {
            get(target, prop) {
              if (prop === "isSymbolicLink") return () => true;
              const value = Reflect.get(target, prop, target);
              return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
            },
          });
        });
      }) as unknown as typeof cryptoFileRead.readdirSync;
    };
    try {
      mark("record.public.pem");
      const seen = activityDuring(() => {
        const row = byId(collect({}, dir), "record-key");
        assert.equal(row.algorithm, null);
        assert.equal(row.reason, "reparse-point");
      });
      assert.equal(seen.child, 0);
      mark("keys");
      assert.equal(byId(collect({}, dir), "record-key").reason, "reparse-point");
      mark(basename(realpathSync(dir)));
      assert.equal(byId(collect({}, dir), "record-key").reason, "reparse-point");
    } finally {
      cryptoFileRead.readdirSync = originalRead;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a reparse point when another case is listed as a plain file", { skip: process.platform === "win32" ? false : "case-insensitive name matching is the Windows reparse check" }, () => {
    const dir = tempDir();
    mkdirSync(join(dir, "keys"));
    writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
    const originalRead = cryptoFileRead.readdirSync;
    cryptoFileRead.readdirSync = ((path: string) => {
      const entries = originalRead(path, { withFileTypes: true });
      if (!String(path).endsWith(`${sep}keys`) && !String(path).endsWith("/keys")) return entries;
      const plain = entries.find((entry) => entry.name === "record.public.pem");
      if (!plain) return entries;
      const otherCase = new Proxy(plain, {
        get(target, prop) {
          if (prop === "name") return "Record.public.pem";
          if (prop === "isSymbolicLink") return () => false;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      });
      return [
        otherCase,
        ...entries.map((entry) => {
          if (entry.name !== "record.public.pem") return entry;
          return new Proxy(entry, {
            get(target, prop) {
              if (prop === "isSymbolicLink") return () => true;
              const value = Reflect.get(target, prop, target);
              return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
            },
          });
        }),
      ];
    }) as unknown as typeof cryptoFileRead.readdirSync;
    try {
      assert.equal(byId(collect({}, dir), "record-key").reason, "reparse-point");
    } finally {
      cryptoFileRead.readdirSync = originalRead;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads a confined file whose directory entry differs only in case", { skip: process.platform === "win32" ? false : "case-insensitive path comparison is the Windows reparse check" }, () => {
    const dir = tempDir();
    mkdirSync(join(dir, "keys"));
    writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
    const swapCase = (name: string) => [...name].map((ch) => (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase())).join("");
    const originalRead = cryptoFileRead.readdirSync;
    cryptoFileRead.readdirSync = ((path: string) => {
      const entries = originalRead(path, { withFileTypes: true });
      return entries.map((entry) => new Proxy(entry, {
        get(target, prop) {
          if (prop === "name") return swapCase(target.name);
          if (prop === "isSymbolicLink") return () => false;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      }));
    }) as unknown as typeof cryptoFileRead.readdirSync;
    try {
      const row = byId(collect({}, dir), "record-key");
      assert.equal(row.algorithm, "Ed25519");
      assert.equal(row.reason, null);
    } finally {
      cryptoFileRead.readdirSync = originalRead;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not refuse an ordinary directory", { skip: process.platform === "win32" ? false : "the reparse listing is a Windows directory-entry check" }, () => {
    const dir = tempDir();
    mkdirSync(join(dir, "keys"));
    writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
    const originalRead = cryptoFileRead.readdirSync;
    cryptoFileRead.readdirSync = ((path: string) => {
      const entries = originalRead(path, { withFileTypes: true });
      return entries.map((entry) => new Proxy(entry, {
        get(target, prop) {
          if (prop === "isSymbolicLink") return () => false;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      }));
    }) as unknown as typeof cryptoFileRead.readdirSync;
    try {
      const row = byId(collect({}, dir), "record-key");
      assert.equal(row.algorithm, "Ed25519");
      assert.notEqual(row.reason, "reparse-point");
      assert.equal(row.reason, null);
    } finally {
      cryptoFileRead.readdirSync = originalRead;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("follows a JWKS symlink to the regular file it names", () => {
    const dir = tempDir();
    const secret = join(dir, "jwks.json");
    const link = join(dir, "link.json");
    writeFileSync(secret, JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519" }] }));
    writeFileSync(link, "{\"keys\":[]}");
    const originalLstat = cryptoFileRead.lstatSync;
    const originalRealpath = cryptoFileRead.realpathSync;
    cryptoFileRead.lstatSync = ((path: string, options?: { bigint?: boolean }) => {
      const stat = options?.bigint === true ? originalLstat(path, { bigint: true }) : originalLstat(path);
      if (resolve(path) !== resolve(link)) return stat;
      return new Proxy(stat, {
        get(target, prop) {
          if (prop === "isSymbolicLink") return () => true;
          if (prop === "isFile") return () => false;
          if (prop === "isDirectory") return () => false;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      });
    }) as typeof cryptoFileRead.lstatSync;
    cryptoFileRead.realpathSync = ((path: string) => (resolve(path) === resolve(link) ? secret : originalRealpath(path))) as typeof cryptoFileRead.realpathSync;
    try {
      const report = collect({ VERAX_JWKS_FILE: link }, null);
      assert.equal(byId(report, "jwks-source").status, "configured");
      assert.equal(byId(report, "jwks-key.1").details?.namedCurve, "Ed25519");
    } finally {
      cryptoFileRead.lstatSync = originalLstat;
      cryptoFileRead.realpathSync = originalRealpath;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads a JWKS file through a final symlink to a regular file", (t) => {
    const dir = tempDir();
    const secret = join(dir, "jwks.json");
    const link = join(dir, "link.json");
    writeFileSync(secret, JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519" }] }));
    try {
      symlinkSync(secret, link, "file");
    } catch {
      rmSync(dir, { recursive: true, force: true });
      t.skip("this process cannot create a file link");
      return;
    }
    try {
      const report = collect({ VERAX_JWKS_FILE: link }, null);
      assert.equal(byId(report, "jwks-source").status, "configured");
      assert.equal(byId(report, "jwks-key.1").details?.namedCurve, "Ed25519");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a manifest whose opened handle is not the checked file", () => {
    const dir = tempDir();
    try {
      writeLedgerManifest(dir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
      const original = ledgerFileRead.fstatSync;
      ledgerFileRead.fstatSync = ((fd: number) => {
        const stat = original(fd);
        const dev = stat.dev;
        return new Proxy(stat, {
          get(target, prop) {
            if (prop === "dev") return typeof dev === "bigint" ? dev + 1n : dev + 1;
            const value = Reflect.get(target, prop, target);
            return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
          },
        });
      }) as typeof ledgerFileRead.fstatSync;
      try {
        assert.throws(
          () => listPieceFiles(dir, 1024),
          (err: unknown) => err instanceof Error && err.message === "ledger-manifest-refused",
        );
      } finally {
        ledgerFileRead.fstatSync = original;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a confined file when only the bigint identity differs", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "keys"));
    writeFileSync(join(dir, "keys", "record.public.pem"), ed25519Pem().publicKeyPem);
    const low = 2n ** 53n;
    const high = 2n ** 53n + 1n;
    assert.equal(Number(low), Number(high));
    const originals = {
      lstat: cryptoFileRead.lstatSync,
      stat: cryptoFileRead.statSync,
      fstat: cryptoFileRead.fstatSync,
    };
    const shaped = (stat: object, dev: number | bigint, ino: number | bigint) =>
      new Proxy(stat, {
        get(target, prop) {
          if (prop === "dev") return dev;
          if (prop === "ino") return ino;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      });
    cryptoFileRead.lstatSync = ((path: string, options?: { bigint?: boolean }) => {
      const bigint = options?.bigint === true;
      return shaped(originals.lstat(path), bigint ? 11n : 11, bigint ? low : Number(low));
    }) as typeof cryptoFileRead.lstatSync;
    cryptoFileRead.statSync = ((path: string, options?: { bigint?: boolean }) => {
      const bigint = options?.bigint === true;
      return shaped(originals.stat(path), bigint ? 11n : 11, bigint ? low : Number(low));
    }) as typeof cryptoFileRead.statSync;
    cryptoFileRead.fstatSync = ((fd: number, options?: { bigint?: boolean }) => {
      const bigint = options?.bigint === true;
      return shaped(originals.fstat(fd), bigint ? 11n : 11, bigint ? high : Number(high));
    }) as typeof cryptoFileRead.fstatSync;
    try {
      const row = byId(collect({}, dir), "record-key");
      assert.equal(row.status, "error");
      assert.equal(row.reason, "evidence-not-regular");
      assert.equal(row.algorithm, null);
    } finally {
      cryptoFileRead.lstatSync = originals.lstat;
      cryptoFileRead.statSync = originals.stat;
      cryptoFileRead.fstatSync = originals.fstat;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("opens the manifest with the confinement identity and does not lstat it again", () => {
    const dir = tempDir();
    try {
      writeLedgerManifest(dir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
      const file = join(dir, "ledger-manifest.json");
      const stat = statSync(file, { bigint: true });
      const identity = { dev: stat.dev, ino: stat.ino };
      const original = ledgerFileRead.lstatSync;
      let calls = 0;
      ledgerFileRead.lstatSync = ((path: string) => {
        calls += 1;
        if (String(path).endsWith("ledger-manifest.json")) throw new Error("second-lstat");
        return original(path);
      }) as typeof ledgerFileRead.lstatSync;
      try {
        const pieces = listPieceFiles(dir, 1024, identity);
        assert.equal(calls, 0);
        assert.equal(pieces[0]?.decisions, resolve(dir, "decisions.jsonl"));
        const samples = readFileSync(join(fileURLToPath(new URL(".", import.meta.url)), "..", "packages", "body", "src", "crypto-samples.ts"), "utf8");
        assert.equal(samples.includes("found.identity"), true);
      } finally {
        ledgerFileRead.lstatSync = original;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a manifest whose bigint identity differs from the rounded number", () => {
    const dir = tempDir();
    try {
      writeLedgerManifest(dir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
      const low = 2n ** 53n;
      const high = 2n ** 53n + 1n;
      assert.equal(Number(low), Number(high));
      const originals = {
        lstat: ledgerFileRead.lstatSync,
        stat: ledgerFileRead.statSync,
        fstat: ledgerFileRead.fstatSync,
      };
      const shaped = (stat: object, dev: number | bigint, ino: number | bigint) =>
        new Proxy(stat, {
          get(target, prop) {
            if (prop === "dev") return dev;
            if (prop === "ino") return ino;
            const value = Reflect.get(target, prop, target);
            return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
          },
        });
      ledgerFileRead.lstatSync = ((path: string, options?: { bigint?: boolean }) => {
        const bigint = options?.bigint === true;
        return shaped(originals.lstat(path), bigint ? 11n : 11, bigint ? low : Number(low));
      }) as typeof ledgerFileRead.lstatSync;
      ledgerFileRead.statSync = ((path: string, options?: { bigint?: boolean }) => {
        const bigint = options?.bigint === true;
        return shaped(originals.stat(path), bigint ? 11n : 11, bigint ? low : Number(low));
      }) as typeof ledgerFileRead.statSync;
      ledgerFileRead.fstatSync = ((fd: number, options?: { bigint?: boolean }) => {
        const bigint = options?.bigint === true;
        return shaped(originals.fstat(fd), bigint ? 11n : 11, bigint ? high : Number(high));
      }) as typeof ledgerFileRead.fstatSync;
      try {
        assert.throws(
          () => listPieceFiles(dir, 1024),
          (err: unknown) => err instanceof Error && err.message === "ledger-manifest-refused",
        );
      } finally {
        ledgerFileRead.lstatSync = originals.lstat;
        ledgerFileRead.statSync = originals.stat;
        ledgerFileRead.fstatSync = originals.fstat;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads an operator-named file whose directory entry is a reparse point", { skip: process.platform === "win32" ? false : "the state-directory reparse rule is Windows-only" }, () => {
    const dir = tempDir();
    const jwks = join(dir, "jwks.json");
    writeFileSync(jwks, JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519" }] }));
    const originalRead = cryptoFileRead.readdirSync;
    cryptoFileRead.readdirSync = ((path: string) => {
      const entries = originalRead(path, { withFileTypes: true });
      return entries.map((entry) => {
        if (entry.name !== "jwks.json") return entry;
        return new Proxy(entry, {
          get(target, prop) {
            if (prop === "isSymbolicLink") return () => true;
            const value = Reflect.get(target, prop, target);
            return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
          },
        });
      });
    }) as unknown as typeof cryptoFileRead.readdirSync;
    const exec = mock.method(childProcess, "execFileSync", () => {
      throw new Error("tag-query");
    });
    syncBuiltinESMExports();
    try {
      const report = collect({ VERAX_JWKS_FILE: jwks }, null);
      assert.equal(byId(report, "jwks-source").status, "configured");
      assert.equal(byId(report, "jwks-key.1").details?.namedCurve, "Ed25519");
    } finally {
      cryptoFileRead.readdirSync = originalRead;
      exec.mock.restore();
      syncBuiltinESMExports();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a manifest whose device or inode is zero", () => {
    const dir = tempDir();
    try {
      writeLedgerManifest(dir, { version: 1, pieces: [legacyPieceRow()], countedAtMs: [] });
      const original = ledgerFileRead.lstatSync;
      ledgerFileRead.lstatSync = ((path: string) => {
        const stat = original(path);
        if (!String(path).endsWith("ledger-manifest.json")) return stat;
        return new Proxy(stat, {
          get(target, prop) {
            if (prop === "ino") return 0;
            const value = Reflect.get(target, prop, target);
            return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
          },
        });
      }) as typeof ledgerFileRead.lstatSync;
      try {
        assert.throws(
          () => listPieceFiles(dir, 1024),
          (err: unknown) => err instanceof Error && err.message === "ledger-manifest-refused",
        );
      } finally {
        ledgerFileRead.lstatSync = original;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
