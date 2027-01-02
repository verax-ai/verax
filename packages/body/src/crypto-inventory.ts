/**
 * Offline cryptographic inventory. One report per call: runtime versions,
 * code profiles read from the functions that use them, metadata from paths
 * the caller named, and at most one stored header each for a decision, a
 * checkpoint, and an anchor receipt. No private keys, no network, and no
 * readiness verdict. A symlink, a junction, or another reparse point on a
 * confined path is refused as `reparse-point`. An ordinary directory is not
 * refused, and the tag is not read.
 * An HTTPS target's host and port are
 * returned beside the report for an optional probe; they are not report fields.
 */
import * as nodeCrypto from "node:crypto";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import { join, resolve } from "node:path";

import { buildCheckpointClaims, signCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, signDecisionRecord, type DecisionRecordClaims } from "@cedulon/core";
import { coseFromHex, decodeCbor, decodeCoseSign1, isCborMap, mapGet } from "@cedulon/cose";
import * as effectExtract from "@cedulon/effect-extract";
import type { EffectRow } from "@cedulon/effect-extract";
import {
  ALG_EDDSA,
  CANONICAL_HASH,
  HASH_SHA256,
  HASH_SHA512,
  RECEIPT_ACCEPTANCE,
  RECEIPT_PROOF_HASH,
  RECEIPT_SHA512_PAIR_ACCEPTANCE,
  RECEIPT_SHA512_PROOF_HASH,
  ledgerVerifyAcceptsKeyType,
  signEffectAttestation,
  thirdPartyAcceptsKeyType,
} from "@verax-ai/proxy";

import { signingCoverageMatrix, type SigningCoverageRow } from "./signing-coverage.ts";
import { serviceUrl } from "./anchor-cli.ts";
import { APPROVAL_CHALLENGE_HASH } from "./approval-signature.ts";
import { AGENT_TOKEN_ALGS } from "./auth.ts";
import { bodyVersion } from "./body-version.ts";
import { isAllowedAlarmWebhookUrl, parseJwksPin } from "./config.ts";
import { CONTROL_CHALLENGE_HASH } from "./control-signature.ts";
import { classForAlgorithm, type AlgorithmClass } from "./crypto-algorithms.ts";
import { renderCryptoCbom } from "./crypto-cbom.ts";
import { ML_DSA_MESSAGE_UTF8, ML_DSA_SIGNATURE_BASE64, ML_DSA_SPKI_DER_BASE64 } from "./crypto-ml-dsa-vector.ts";
import { collectStoredHeaderRows } from "./crypto-samples.ts";
import { confineToState, readCappedFile, readStateFile, withStateRoot } from "./crypto-state-file.ts";
import { DEMO_JOSE_ALG } from "./demo.ts";
import { parseDownstreamDocument, type DownstreamSpec } from "./downstream.ts";
import { START_ROW_SIGN_ALG } from "./heartbeat.ts";
import { INCIDENT_SIGN_ALG } from "./incidents.ts";
import { INIT_LOCAL_JOSE_ALG } from "./init-local.ts";
import { INSTALL_MANIFEST_HASH } from "./install.ts";
import { RECORD_KEY_TYPE, resolveKeysDir } from "./keys.ts";
import { MEMORY_HEAD_SIGN_ALG } from "./memory-store.ts";
import { MODEL_INCIDENT_SIGN_ALG } from "./model-incident.ts";
import { WEIGHTS_FILE_HASH } from "./model-pin.ts";
import { credentialsPath, readRemoved, removedPath } from "./operator-credentials.ts";
import { OPERATOR_DOOR_MAC_HASH, OPERATOR_DOOR_MAC_KEY_BYTES } from "./operator-door.ts";
import { SECRET_VALUE_RE } from "./secret-pattern.ts";
import { COSE_ALGORITHMS, storedCoseKeyAlgorithm } from "./webauthn-verify.ts";

export const CRYPTO_JSON_LIMIT = 4 * 1024 * 1024;
export const CRYPTO_PEM_LIMIT = 64 * 1024;

const TOKEN = /^[A-Za-z0-9._:+/-]+$/;
const REASON_TOKEN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ID_TOKEN = /^[A-Za-z0-9]+(?:[.-][A-Za-z0-9-]+)*$/;

const COSE_NAME: Record<number, string> = {
  [-7]: "ES256",
  [-8]: "EdDSA",
  [-19]: "Ed25519",
  [-35]: "ES384",
  [-50]: "ML-DSA-87",
  [-257]: "RS256",
};
/** RFC 9864 §4.1.1 registers `Ed448` as the fully-specified JOSE `alg`. `EdDSA` stays the polymorphic name. */
const JOSE_ALGS = new Set<string>(["ES256", "EdDSA", "RS256", "Ed448"]);
const JOSE_KTY = new Set<string>(["EC", "OKP", "RSA"]);
const JOSE_CRV = new Set<string>(["P-256", "Ed25519", "Ed448"]);
const KEY_TYPES = ["ed25519", "ec", "rsa", "dsa"] as const;

export type CryptoClass = AlgorithmClass;
export type CryptoStatus =
  | "measured"
  | "configured"
  | "supported"
  | "not-configured"
  | "not-measured"
  | "not-applicable"
  | "error";
export type CryptoSource =
  | "code-constant"
  | "key-file"
  | "in-memory-sign"
  | "credential-file"
  | "runtime-probe"
  | "config"
  | "ledger-header"
  | "tls-handshake";
export type CryptoScope =
  | "cli-runtime"
  | "code-profile"
  | "synthetic"
  | "state-metadata"
  | "configuration"
  | "stored-header"
  | "direct-tls";
export type CryptoIdentifier = { namespace: "COSE" | "JOSE"; value: number | string };
export type CryptoDetails = {
  namedCurve?: string;
  kty?: "EC" | "OKP" | "RSA";
  count?: number;
  protocolVersion?: string;
  keyBytes?: number;
  version?: string;
  cipher?: string;
};
export type CryptoInventoryRow = {
  id: string;
  component: string;
  role: string;
  operation: string;
  algorithm: string | null;
  identifier: CryptoIdentifier | null;
  class: CryptoClass | null;
  status: CryptoStatus;
  source: CryptoSource;
  scope: CryptoScope;
  reason: string | null;
  details?: CryptoDetails;
};
export type CryptoObserver = { process: "verax crypto"; node: string; openssl: string; bodyVersion: string };
export type CryptoInventoryReport = {
  schemaVersion: 1;
  observedAt: string;
  observer: CryptoObserver;
  rows: CryptoInventoryRow[];
  signingCoverage: SigningCoverageRow[];
};
export type { SigningCoverageRow };
export type CryptoOutputFormat = "text" | "json" | "cbom";
export type ProbeOutcome = "ok" | "unsupported" | "error";
export type CryptoProbes = { sign?: ProbeOutcome; verify?: ProbeOutcome };
export type CollectCryptoOptions = {
  env: NodeJS.ProcessEnv;
  stateDir: string | null;
  cwd: string;
  probes?: CryptoProbes;
  now?: Date;
};

type PublicRead =
  | { kind: "missing" }
  | { kind: "bad"; reason: string }
  | { kind: "spki"; pem: string; type: string; curve?: string };

type RowSeed = {
  id: string;
  component: string;
  role: string;
  operation: string;
  algorithm?: string | null;
  identifier?: CryptoIdentifier | null;
  class?: CryptoClass | null;
  status: CryptoStatus;
  source: CryptoSource;
  scope: CryptoScope;
  reason?: string | null;
  details?: CryptoDetails;
};

function row(seed: RowSeed): CryptoInventoryRow {
  const built: CryptoInventoryRow = {
    id: seed.id,
    component: seed.component,
    role: seed.role,
    operation: seed.operation,
    algorithm: seed.algorithm ?? null,
    identifier: seed.identifier ?? null,
    class: seed.class ?? null,
    status: seed.status,
    source: seed.source,
    scope: seed.scope,
    reason: seed.reason ?? null,
  };
  const details = cleanDetails(seed.details);
  if (details) built.details = details;
  return built;
}

function cleanDetails(details: CryptoDetails | undefined): CryptoDetails | undefined {
  if (!details) return undefined;
  const out: CryptoDetails = {};
  if (details.count !== undefined && Number.isInteger(details.count) && details.count >= 0) out.count = details.count;
  if (details.keyBytes !== undefined && Number.isInteger(details.keyBytes) && details.keyBytes >= 0) out.keyBytes = details.keyBytes;
  if (details.namedCurve !== undefined && TOKEN.test(details.namedCurve)) out.namedCurve = details.namedCurve;
  if (details.kty === "EC" || details.kty === "OKP" || details.kty === "RSA") out.kty = details.kty;
  if (details.protocolVersion !== undefined && TOKEN.test(details.protocolVersion)) out.protocolVersion = details.protocolVersion;
  if (details.version !== undefined && TOKEN.test(details.version)) out.version = details.version;
  if (details.cipher !== undefined && TOKEN.test(details.cipher)) out.cipher = details.cipher;
  return Object.keys(out).length === 0 ? undefined : out;
}

function spkiBlock(text: string): string | null {
  if (text.includes("PRIVATE KEY")) return null;
  const match = text.match(/-----BEGIN PUBLIC KEY-----[\t\r\n A-Za-z0-9+/=]+-----END PUBLIC KEY-----/);
  return match ? match[0] : null;
}

function describePublicKey(pem: string): { type: string; curve?: string } | null {
  try {
    const key = createPublicKey(pem);
    const type = key.asymmetricKeyType;
    if (!type) return null;
    const curve = key.asymmetricKeyDetails?.namedCurve;
    return { type, curve: typeof curve === "string" ? curve : undefined };
  } catch {
    return null;
  }
}

function publicFromRead(read: ReturnType<typeof readStateFile>): PublicRead {
  if (!read.ok) {
    if (read.reason === "missing") return { kind: "missing" };
    if (read.reason === "limit") return { kind: "bad", reason: "public-key-limit" };
    if (read.reason === "not-file") return { kind: "bad", reason: "public-key-not-file" };
    if (read.reason === "link") return { kind: "bad", reason: "evidence-not-regular" };
    if (read.reason === "reparse-point") return { kind: "bad", reason: "reparse-point" };
    if (read.reason === "outside") return { kind: "bad", reason: "evidence-refused" };
    return { kind: "bad", reason: "public-key-unreadable" };
  }
  const pem = spkiBlock(read.text);
  if (!pem) return { kind: "bad", reason: "public-key-not-spki" };
  const described = describePublicKey(pem);
  if (!described) return { kind: "bad", reason: "public-key-malformed" };
  return { kind: "spki", pem, type: described.type, curve: described.curve };
}

function readPublic(stateDir: string, file: string): PublicRead {
  return publicFromRead(readStateFile(stateDir, file, CRYPTO_PEM_LIMIT));
}

/** An operator-named key file. Ancestors are not confined. The read is bounded. */
function readOperatorPublic(file: string): PublicRead {
  return publicFromRead(readCappedFile(file, CRYPTO_PEM_LIMIT));
}

function readKeysPublic(stateDir: string, cwd: string, env: NodeJS.ProcessEnv, name: string): PublicRead {
  const explicit = env.VERAX_KEYS_DIR?.trim() ?? "";
  const file = join(resolve(cwd, resolveKeysDir(stateDir, explicit === "" ? undefined : explicit)), name);
  return explicit === "" ? readPublic(stateDir, file) : readOperatorPublic(file);
}

function coseIdentifier(alg: number): CryptoIdentifier {
  return { namespace: "COSE", value: alg };
}

/** Name a COSE algorithm id. An unknown integer stays an identifier with no class. */
export function describeCoseAlgorithm(alg: number | null): {
  algorithm: string | null;
  identifier: CryptoIdentifier | null;
  class: CryptoClass | null;
  reason: string | null;
} {
  if (alg === null || !Number.isInteger(alg)) {
    return { algorithm: null, identifier: null, class: null, reason: "cose-header-unreadable" };
  }
  const identifier: CryptoIdentifier = { namespace: "COSE", value: alg };
  const algorithm = COSE_NAME[alg] ?? null;
  if (!algorithm) return { algorithm: null, identifier, class: null, reason: "cose-alg-unrecognized" };
  return { algorithm, identifier, class: classForAlgorithm(algorithm), reason: null };
}

function joseIdentifier(alg: string): CryptoIdentifier {
  return { namespace: "JOSE", value: alg };
}

function coseAlg(coseHex: string): number | null {
  try {
    const decoded = decodeCoseSign1(coseFromHex(coseHex));
    const header = decodeCbor(decoded.protectedHeader);
    if (!isCborMap(header)) return null;
    const alg = mapGet(header, 1);
    return typeof alg === "number" && Number.isInteger(alg) ? alg : null;
  } catch {
    return null;
  }
}

function namedCose(alg: number | null): { algorithm: string | null; class: CryptoClass | null; reason: string | null } {
  const described = describeCoseAlgorithm(alg);
  return { algorithm: described.algorithm, class: described.class, reason: described.reason };
}

/** The effect-extract check the synthetic row calls. Tests replace `verify`. */
export const cryptoEffectCheck = {
  verify: effectExtract.verifyEffectExtract,
};

function isUnsupportedProbe(err: unknown): boolean {
  const code = (err as { code?: string }).code;
  const message = err instanceof Error ? err.message : "";
  if (code === "ERR_OSSL_EVP_UNSUPPORTED" || code === "ERR_CRYPTO_UNSUPPORTED_OPERATION") return true;
  return code === "ERR_INVALID_ARG_VALUE" && /key|type|ml-dsa|unsupported/i.test(message);
}

function probeSign(): ProbeOutcome {
  try {
    const generate = nodeCrypto.generateKeyPairSync as unknown as (type: "ml-dsa-87") => { publicKey: KeyObject; privateKey: KeyObject };
    const pair = generate("ml-dsa-87");
    const message = Buffer.from(ML_DSA_MESSAGE_UTF8);
    const signature = nodeCrypto.sign(null, message, pair.privateKey);
    return signature.length > 0 ? "ok" : "error";
  } catch (err) {
    return isUnsupportedProbe(err) ? "unsupported" : "error";
  }
}

function probeVerify(): ProbeOutcome {
  try {
    const publicKey = nodeCrypto.createPublicKey({
      key: Buffer.from(ML_DSA_SPKI_DER_BASE64, "base64"),
      format: "der",
      type: "spki",
    });
    const message = Buffer.from(ML_DSA_MESSAGE_UTF8);
    const signature = Buffer.from(ML_DSA_SIGNATURE_BASE64, "base64");
    const positive = nodeCrypto.verify(null, message, publicKey, signature);
    const flipped = Buffer.from(message);
    flipped[0] = flipped[0]! ^ 0xff;
    const negative = nodeCrypto.verify(null, flipped, publicKey, signature);
    return positive === true && negative === false ? "ok" : "error";
  } catch (err) {
    if (isUnsupportedProbe(err)) return "unsupported";
    // OpenSSL 3.0 reports an ML-DSA SPKI as an unreadable key, with no error code.
    // That is the same gap as a refused ml-dsa-87 keygen, not a bad vector.
    const unreadable = err instanceof Error && /failed to read asymmetric key/i.test(err.message);
    if (unreadable && probeSign() === "unsupported") return "unsupported";
    return "error";
  }
}

function pqRow(id: string, operation: "sign" | "verify", outcome: ProbeOutcome): CryptoInventoryRow {
  const measured = outcome === "ok";
  const algorithm = measured ? "ML-DSA-87" : null;
  return row({
    id,
    component: "ml-dsa",
    role: operation === "sign" ? "ephemeral-sign" : "fixed-vector-verify",
    operation,
    algorithm,
    class: classForAlgorithm(algorithm),
    status: measured ? "measured" : outcome === "unsupported" ? "not-measured" : "error",
    source: "runtime-probe",
    scope: "cli-runtime",
    reason: measured ? null : outcome === "unsupported" ? "pq-unsupported-runtime" : "pq-probe-failed",
  });
}

function versionRow(id: string, component: string, version: string | undefined): CryptoInventoryRow {
  const safe = version !== undefined && TOKEN.test(version);
  return row({
    id,
    component,
    role: "runtime",
    operation: "version",
    class: "not-applicable",
    status: safe ? "measured" : "not-measured",
    source: "runtime-probe",
    scope: "cli-runtime",
    reason: safe ? null : "version-unreadable",
    details: safe ? { version } : undefined,
  });
}

function hashRow(id: string, component: string, role: string, hash: string): CryptoInventoryRow {
  const algorithm = hash === "sha256" ? "SHA-256" : hash === "sha512" ? "SHA-512" : null;
  return row({
    id,
    component,
    role,
    operation: "hash",
    algorithm,
    class: classForAlgorithm(algorithm),
    status: "supported",
    source: "code-constant",
    scope: "code-profile",
    reason: algorithm === null ? "hash-unrecognized" : null,
  });
}

function profileRow(seed: RowSeed & { recognized: boolean; unrecognized: string }): CryptoInventoryRow {
  return row({
    ...seed,
    algorithm: seed.recognized ? seed.algorithm : null,
    identifier: seed.recognized ? seed.identifier : null,
    class: seed.recognized ? seed.class : null,
    reason: seed.recognized ? null : seed.unrecognized,
    details: seed.recognized ? seed.details : undefined,
  });
}

function acceptedKeyAlgorithm(accepts: (type: string | null | undefined) => boolean): { algorithm: string | null; recognized: boolean } {
  const accepted = KEY_TYPES.filter((type) => accepts(type));
  return accepted.length === 1 && accepted[0] === "ed25519"
    ? { algorithm: "Ed25519", recognized: true }
    : { algorithm: null, recognized: false };
}

function keyRow(id: string, role: string, found: PublicRead | "absent"): CryptoInventoryRow {
  if (found === "absent") {
    return row({
      id,
      component: "state-key",
      role,
      operation: "public-metadata",
      status: "not-configured",
      source: "key-file",
      scope: "state-metadata",
    });
  }
  if (found.kind === "missing") {
    return row({
      id,
      component: "state-key",
      role,
      operation: "public-metadata",
      status: "not-measured",
      source: "key-file",
      scope: "state-metadata",
      reason: "public-key-missing",
    });
  }
  if (found.kind === "bad") {
    return row({
      id,
      component: "state-key",
      role,
      operation: "public-metadata",
      status: "error",
      source: "key-file",
      scope: "state-metadata",
      reason: found.reason,
    });
  }
  const named: Record<string, string> = { ed25519: "Ed25519", ed448: "Ed448", "ml-dsa-87": "ML-DSA-87" };
  const algorithm = named[found.type.toLowerCase()] ?? found.type;
  return row({
    id,
    component: "state-key",
    role,
    operation: "public-metadata",
    algorithm,
    class: classForAlgorithm(algorithm),
    status: "measured",
    source: "key-file",
    scope: "state-metadata",
    reason: algorithm === "Ed25519" ? null : "key-algorithm-mismatch",
    details: found.curve ? { namedCurve: found.curve } : undefined,
  });
}

function throwawayEd25519(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: String(publicKey.export({ type: "spki", format: "pem" })),
    privateKeyPem: String(privateKey.export({ type: "pkcs8", format: "pem" })),
  };
}

function syntheticHash(): string {
  return createHash("sha256").update("verax-crypto-inventory-synthetic").digest("hex");
}

function syntheticRows(): CryptoInventoryRow[] {
  const failed = (id: string, role: string, reason: string): CryptoInventoryRow =>
    row({
      id,
      component: "synthetic-sign",
      role,
      operation: "sign",
      status: "error",
      source: "in-memory-sign",
      scope: "synthetic",
      reason,
    });
  try {
    const keys = throwawayEd25519();
    const hash = syntheticHash();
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
    const cose = (id: string, role: string, coseHex: string | undefined): CryptoInventoryRow => {
      const named = namedCose(coseHex ? coseAlg(coseHex) : null);
      return row({
        id,
        component: "synthetic-sign",
        role,
        operation: "sign",
        algorithm: named.algorithm,
        identifier: coseHex && named.reason !== "cose-header-unreadable" ? coseIdentifier(coseAlg(coseHex)!) : null,
        class: named.class,
        status: named.reason === "cose-header-unreadable" ? "error" : "measured",
        source: "in-memory-sign",
        scope: "synthetic",
        reason: named.reason,
      });
    };
    const receipt = signed.receipt;
    const extractOk =
      receipt !== undefined &&
      cryptoEffectCheck.verify(receipt, keys.publicKeyPem) &&
      typeof receipt.signature === "string" &&
      receipt.publicKeyPem === keys.publicKeyPem;
    return [
      cose("decision-cose-alg", "decision-record", decision.coseHex),
      cose("effect-attestation-cose-alg", "effect-attestation", signed.attestation?.coseHex),
      cose("checkpoint-cose-alg", "checkpoint", checkpoint.coseHex),
      row({
        id: "effect-extract-alg",
        component: "synthetic-sign",
        role: "effect-extract",
        operation: "sign",
        algorithm: extractOk ? "Ed25519" : null,
        class: extractOk ? classForAlgorithm("Ed25519") : null,
        status: extractOk ? "measured" : "error",
        source: "in-memory-sign",
        scope: "synthetic",
        reason: extractOk ? null : "effect-extract-invalid",
      }),
    ];
  } catch {
    return [
      failed("decision-cose-alg", "decision-record", "cose-header-unreadable"),
      failed("effect-attestation-cose-alg", "effect-attestation", "cose-header-unreadable"),
      failed("checkpoint-cose-alg", "checkpoint", "cose-header-unreadable"),
      failed("effect-extract-alg", "effect-extract", "effect-extract-invalid"),
    ];
  }
}

function codeRows(): CryptoInventoryRow[] {
  const statementAlg = namedCose(ALG_EDDSA);
  const statementHashRecognized = HASH_SHA256 === -16;
  const statementSha512HashRecognized = HASH_SHA512 === -44;
  const ledger = acceptedKeyAlgorithm(ledgerVerifyAcceptsKeyType);
  const third = acceptedKeyAlgorithm(thirdPartyAcceptsKeyType);
  const macOk = OPERATOR_DOOR_MAC_HASH === "sha256" && OPERATOR_DOOR_MAC_KEY_BYTES === 32;
  const raw = (id: string, role: string, alg: null, recordKey: boolean): CryptoInventoryRow =>
    profileRow({
      id,
      component: "record-signer",
      role,
      operation: "sign",
      algorithm: "Ed25519",
      class: classForAlgorithm("Ed25519"),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      recognized: alg === null && recordKey && RECORD_KEY_TYPE === "ed25519",
      unrecognized: "sign-profile-unrecognized",
    });
  const issuer = (id: string, role: string, alg: string): CryptoInventoryRow =>
    profileRow({
      id,
      component: "issuer",
      role,
      operation: "sign",
      algorithm: "ES256",
      identifier: joseIdentifier("ES256"),
      class: classForAlgorithm("ES256"),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      recognized: alg === "ES256",
      unrecognized: "issuer-unrecognized",
    });
  return [
    ...syntheticRows(),
    profileRow({
      id: "signed-statement-alg",
      component: "signed-statement",
      role: "statement",
      operation: "sign",
      algorithm: statementAlg.algorithm,
      identifier: coseIdentifier(ALG_EDDSA),
      class: statementAlg.class,
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      recognized: statementAlg.reason === null,
      unrecognized: statementAlg.reason ?? "cose-alg-unrecognized",
    }),
    row({
      id: "signed-statement-hash",
      component: "signed-statement",
      role: "payload-hash",
      operation: "hash",
      algorithm: statementHashRecognized ? "SHA-256" : null,
      identifier: coseIdentifier(HASH_SHA256),
      class: classForAlgorithm(statementHashRecognized ? "SHA-256" : null),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      reason: statementHashRecognized ? null : "hash-unrecognized",
    }),
    row({
      id: "signed-statement-sha512-hash",
      component: "signed-statement-sha512",
      role: "payload-hash",
      operation: "hash",
      algorithm: statementSha512HashRecognized ? "SHA-512" : null,
      identifier: coseIdentifier(HASH_SHA512),
      class: classForAlgorithm(statementSha512HashRecognized ? "SHA-512" : null),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      reason: statementSha512HashRecognized ? null : "hash-unrecognized",
    }),
    ...RECEIPT_ACCEPTANCE.map((rule) => {
      const named = namedCose(rule.alg);
      return row({
        id: `receipt-accept.${rule.alg}`,
        component: "transparency-receipt",
        role: "receipt",
        operation: "verify",
        algorithm: named.algorithm,
        identifier: coseIdentifier(rule.alg),
        class: named.class,
        status: "supported",
        source: "code-constant",
        scope: "code-profile",
        reason: named.reason === "cose-header-unreadable" ? "cose-alg-unrecognized" : named.reason,
      });
    }),
    ...RECEIPT_SHA512_PAIR_ACCEPTANCE.map((rule) => {
      const named = namedCose(rule.alg);
      return row({
        id: `receipt-sha512-accept.${rule.alg}`,
        component: "transparency-receipt-sha512",
        role: "receipt-pair",
        operation: "verify",
        algorithm: named.algorithm,
        identifier: coseIdentifier(rule.alg),
        class: named.class,
        status: "supported",
        source: "code-constant",
        scope: "code-profile",
        reason: named.reason === "cose-header-unreadable" ? "cose-alg-unrecognized" : named.reason,
      });
    }),
    profileRow({
      id: "ledger-verify-accept",
      component: "ledger-verify",
      role: "signature-key",
      operation: "verify",
      algorithm: ledger.algorithm,
      class: classForAlgorithm(ledger.algorithm),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      recognized: ledger.recognized,
      unrecognized: "sign-profile-unrecognized",
    }),
    profileRow({
      id: "third-party-accept",
      component: "third-party",
      role: "receipt-key",
      operation: "verify",
      algorithm: third.algorithm,
      class: classForAlgorithm(third.algorithm),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      recognized: third.recognized,
      unrecognized: "sign-profile-unrecognized",
    }),
    ...AGENT_TOKEN_ALGS.map((alg) =>
      profileRow({
        id: `agent-token-accept.${alg}`,
        component: "agent-token",
        role: "accept",
        operation: "verify",
        algorithm: alg,
        identifier: joseIdentifier(alg),
        class: classForAlgorithm(alg),
        status: "supported",
        source: "code-constant",
        scope: "code-profile",
        recognized: JOSE_ALGS.has(alg),
        unrecognized: "jose-alg-unrecognized",
      }),
    ),
    hashRow("approval-challenge-hash", "approval", "challenge", APPROVAL_CHALLENGE_HASH),
    hashRow("control-challenge-hash", "control", "challenge", CONTROL_CHALLENGE_HASH),
    hashRow("evidence-bind-hash", "evidence", "canonical-json", CANONICAL_HASH),
    hashRow("merkle-hash", "receipt-proof", "inclusion", RECEIPT_PROOF_HASH),
    hashRow("merkle-sha512-hash", "receipt-proof-sha512", "inclusion", RECEIPT_SHA512_PROOF_HASH),
    // The tree lives in the anchor service, which this package does not depend on: a proof and its tree share
    // one hash, and tests/crypto-inventory.test.ts compares this row with the service's own constant.
    hashRow("merkle-tree-sha512-hash", "anchor-log-sha512", "tree", RECEIPT_SHA512_PROOF_HASH),
    hashRow("model-pin-hash", "model-pin", "weights-file", WEIGHTS_FILE_HASH),
    hashRow("install-manifest-hash", "install", "manifest-file", INSTALL_MANIFEST_HASH),
    profileRow({
      id: "operator-door-mac.signin",
      component: "operator-door",
      role: "signin",
      operation: "mac",
      algorithm: "HMAC-SHA256",
      class: classForAlgorithm("HMAC-SHA256"),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      details: { keyBytes: OPERATOR_DOOR_MAC_KEY_BYTES },
      recognized: macOk,
      unrecognized: "mac-unrecognized",
    }),
    profileRow({
      id: "operator-door-mac.enroll",
      component: "operator-door",
      role: "enroll",
      operation: "mac",
      algorithm: "HMAC-SHA256",
      class: classForAlgorithm("HMAC-SHA256"),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      details: { keyBytes: OPERATOR_DOOR_MAC_KEY_BYTES },
      recognized: macOk,
      unrecognized: "mac-unrecognized",
    }),
    raw("memory-head-sig", "memory-head", MEMORY_HEAD_SIGN_ALG, true),
    raw("incident-sig", "incident", INCIDENT_SIGN_ALG, true),
    raw("model-incident-sig", "model-incident", MODEL_INCIDENT_SIGN_ALG, true),
    raw("start-row-sig", "start-row", START_ROW_SIGN_ALG, true),
    issuer("init-local-issuer", "init-local", INIT_LOCAL_JOSE_ALG),
    issuer("demo-issuer", "demo", DEMO_JOSE_ALG),
    profileRow({
      id: "panel-identity-sig",
      component: "panel-identity",
      role: "identity",
      operation: "sign",
      algorithm: "Ed25519",
      class: classForAlgorithm("Ed25519"),
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      recognized: true,
      unrecognized: "sign-profile-unrecognized",
    }),
  ];
}

type UrlClass = "absent" | "https" | "http" | "invalid";
type UrlView = { kind: UrlClass; host?: string; port?: number };

/** HTTPS endpoint selected for a direct probe. Not a field of the report. */
export type CryptoTlsTarget = {
  id: string;
  role: string;
  host: string;
  port: number;
};

function httpsEndpoint(url: URL): { host: string; port: number } | null {
  let host = url.hostname;
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host === "") return null;
  const port = url.port === "" ? 443 : Number(url.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

function viewOf(url: URL | null): UrlView {
  if (!url) return { kind: "invalid" };
  if (url.protocol === "http:") return { kind: "http" };
  if (url.protocol !== "https:") return { kind: "invalid" };
  const endpoint = httpsEndpoint(url);
  if (!endpoint) return { kind: "invalid" };
  return { kind: "https", host: endpoint.host, port: endpoint.port };
}

function tlsObservation(id: string, role: string, view: UrlView, stdio = false): { row: CryptoInventoryRow; target?: CryptoTlsTarget } {
  const base = { id, component: "tls", role, operation: "connect", source: "config" as const, scope: "direct-tls" as const };
  if (stdio) return { row: row({ ...base, status: "not-applicable", reason: "stdio" }) };
  if (view.kind === "absent") return { row: row({ ...base, status: "not-configured" }) };
  if (view.kind === "invalid") return { row: row({ ...base, status: "error", reason: "url-rejected" }) };
  if (view.kind === "http") return { row: row({ ...base, status: "not-applicable", reason: "plaintext-http" }) };
  const built = row({ ...base, status: "not-measured", reason: "tls-not-probed" });
  if (view.host === undefined || view.port === undefined) return { row: built };
  return { row: built, target: { id, role, host: view.host, port: view.port } };
}

function anchorView(raw: string | undefined): UrlView {
  const trimmed = raw?.trim() ?? "";
  if (trimmed === "") return { kind: "absent" };
  return viewOf(serviceUrl(trimmed));
}

function alarmView(raw: string | undefined): UrlView {
  const trimmed = raw?.trim() ?? "";
  if (trimmed === "") return { kind: "absent" };
  if (!isAllowedAlarmWebhookUrl(trimmed)) return { kind: "invalid" };
  try {
    return viewOf(new URL(trimmed));
  } catch {
    return { kind: "invalid" };
  }
}

function remoteView(raw: string): UrlView {
  try {
    return viewOf(new URL(raw));
  } catch {
    return { kind: "invalid" };
  }
}

function projectJwk(ordinal: number, key: Record<string, unknown>): CryptoInventoryRow {
  const alg = key.alg;
  const kty = key.kty;
  const crv = key.crv;
  // RFC 9864 section 4.1.1 binds JOSE alg Ed448 to the Ed448 parameter set.
  // RFC 8037 section 3.1: that key is kty OKP with crv Ed448. The combination
  // is checked before any other reason. Any other combination is not an Ed448 asset.
  const ed448Combination = kty === "OKP" && crv === "Ed448";
  let reason: string | null = null;
  if (alg === "Ed448" && !ed448Combination) reason = "jwks-alg-unexpected";
  else if (alg === undefined && kty === undefined && crv === undefined) reason = "jwks-metadata-absent";
  else if (alg !== undefined && (typeof alg !== "string" || !JOSE_ALGS.has(alg))) reason = "jwks-alg-unexpected";
  else if (kty !== undefined && (typeof kty !== "string" || !JOSE_KTY.has(kty))) reason = "jwks-kty-unexpected";
  else if (crv !== undefined && (typeof crv !== "string" || !JOSE_CRV.has(crv))) reason = "jwks-crv-unexpected";
  let algorithm = typeof alg === "string" && JOSE_ALGS.has(alg) ? alg : null;
  if (alg === "Ed448" && !ed448Combination) algorithm = null;
  if (reason === null && ed448Combination && (alg === undefined || alg === "EdDSA" || alg === "Ed448")) algorithm = "Ed448";
  const details: CryptoDetails = {};
  if (typeof crv === "string" && JOSE_CRV.has(crv)) details.namedCurve = crv;
  if (kty === "EC" || kty === "OKP" || kty === "RSA") details.kty = kty;
  const identifier =
    reason === "jwks-alg-unexpected" && alg === "Ed448"
      ? null
      : typeof alg === "string" && JOSE_ALGS.has(alg)
        ? joseIdentifier(alg)
        : null;
  return row({
    id: `jwks-key.${ordinal}`,
    component: "jwks",
    role: "declared-key",
    operation: "metadata",
    algorithm,
    identifier,
    class: classForAlgorithm(algorithm),
    status: "configured",
    source: "config",
    scope: "configuration",
    reason,
    details: Object.keys(details).length === 0 ? undefined : details,
  });
}

function jwksRows(env: NodeJS.ProcessEnv, cwd: string): { rows: CryptoInventoryRow[]; remote: UrlView } {
  const file = env.VERAX_JWKS_FILE?.trim() ?? "";
  const url = env.VERAX_JWKS_URL?.trim() ?? "";
  const pinValue = env.VERAX_JWKS_PIN ?? "";
  const pinRaw = pinValue.trim();
  const source = (status: CryptoStatus, reason: string | null): CryptoInventoryRow =>
    row({
      id: "jwks-source",
      component: "jwks",
      role: "source",
      operation: "select",
      status,
      source: "config",
      scope: "configuration",
      reason,
    });
  if (Buffer.byteLength(pinValue) > CRYPTO_JSON_LIMIT) return { rows: [source("error", "jwks-pin-limit")], remote: { kind: "absent" } };
  if (pinRaw !== "" && !parseJwksPin(pinRaw)) return { rows: [source("error", "jwks-pin-invalid")], remote: { kind: "absent" } };
  if (file !== "" && url !== "") return { rows: [source("error", "jwks-file-and-url")], remote: { kind: "absent" } };
  if (file !== "") {
    const read = readCappedFile(resolve(cwd, file), CRYPTO_JSON_LIMIT);
    if (!read.ok) {
      const reason = read.reason === "limit"
        ? "jwks-file-limit"
        : read.reason === "not-file" || read.reason === "link" || read.reason === "reparse-point"
          ? "jwks-file-not-file"
          : "jwks-file-invalid";
      return { rows: [source("error", reason)], remote: { kind: "absent" } };
    }
    const parsed = parseJwksPin(read.text);
    if (!parsed) return { rows: [source("error", "jwks-file-invalid")], remote: { kind: "absent" } };
    return {
      rows: [source("configured", null), ...parsed.keys.map((key, index) => projectJwk(index + 1, key))],
      remote: { kind: "absent" },
    };
  }
  if (pinRaw !== "") {
    const parsed = parseJwksPin(pinRaw);
    if (!parsed) return { rows: [source("error", "jwks-pin-invalid")], remote: { kind: "absent" } };
    return {
      rows: [source("configured", null), ...parsed.keys.map((key, index) => projectJwk(index + 1, key))],
      remote: { kind: "absent" },
    };
  }
  if (url !== "") return { rows: [source("not-measured", "remote-jwks-unmeasured")], remote: remoteView(url) };
  return { rows: [source("not-configured", null)], remote: { kind: "absent" } };
}

function stripOversizedEffectKeys(text: string): { text: string; oversized: Set<string> } {
  const oversized = new Set<string>();
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { text, oversized };
  }
  const list = Array.isArray(parsed) ? parsed : [parsed];
  for (const item of list) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.effectKeyPem !== "string" || Buffer.byteLength(rec.effectKeyPem) <= CRYPTO_PEM_LIMIT) continue;
    if (typeof rec.prefix === "string") oversized.add(rec.prefix);
    delete rec.effectKeyPem;
  }
  if (oversized.size === 0) return { text, oversized };
  return { text: JSON.stringify(Array.isArray(parsed) ? list : list[0]), oversized };
}

function downstreamError(): CryptoInventoryRow {
  return row({
    id: "downstream-config",
    component: "downstream",
    role: "document",
    operation: "parse",
    status: "error",
    source: "config",
    scope: "configuration",
    reason: "downstream-config",
  });
}

function downstreamRows(
  env: NodeJS.ProcessEnv,
  cwd: string,
  stateDir: string | null,
  record: PublicRead | "absent",
  effect: PublicRead | "absent",
): { rows: CryptoInventoryRow[]; targets: CryptoTlsTarget[] } {
  const raw = env.VERAX_DOWNSTREAM?.trim() ?? "";
  if (raw === "") return { rows: [], targets: [] };
  const read = readCappedFile(resolve(cwd, raw), CRYPTO_JSON_LIMIT);
  if (!read.ok) return { rows: [downstreamError()], targets: [] };
  const stripped = stripOversizedEffectKeys(read.text);
  const recordOk = record !== "absent" && record.kind === "spki";
  const effectOk = effect !== "absent" && effect.kind === "spki";
  const effectMissing = effect !== "absent" && effect.kind === "missing";
  let witnessBad = false;
  const pems: string[] = [];
  if (stateDir) {
    if (recordOk) pems.push(record.pem);
    if (effectOk) pems.push(effect.pem);
    // The checkpoint key and the extract key, from the same directory.
    for (const name of ["witness.public.pem", "witness-extract.public.pem"]) {
      const witness = readKeysPublic(stateDir, cwd, env, name);
      if (witness.kind === "spki") pems.push(witness.pem);
      else if (witness.kind === "bad") witnessBad = true;
    }
  }
  const complete = Boolean(stateDir && recordOk && effectOk && !witnessBad);
  let specs: DownstreamSpec[];
  try {
    specs = parseDownstreamDocument(stripped.text, pems);
  } catch {
    return { rows: [downstreamError()], targets: [] };
  }
  const rows: CryptoInventoryRow[] = [];
  const targets: CryptoTlsTarget[] = [];
  specs.forEach((spec, index) => {
    const alias = `downstream-${index + 1}`;
    if (stripped.oversized.has(spec.prefix)) {
      rows.push(
        row({
          id: `downstream-pin.${alias}`,
          component: "downstream",
          role: "effect-pin",
          operation: "metadata",
          status: "error",
          source: "config",
          scope: "configuration",
          reason: "public-key-limit",
        }),
      );
    } else if (spec.effectKeyPem) {
      const described = describePublicKey(spec.effectKeyPem);
      const independent = described?.type === "ed25519";
      const reason = !independent ? "public-key-malformed" : effectMissing ? "public-key-missing" : complete ? null : "key-independence-unchecked";
      const status = !independent ? "error" : effectMissing ? "not-configured" : "configured";
      rows.push(
        row({
          id: `downstream-pin.${alias}`,
          component: "downstream",
          role: "effect-pin",
          operation: "metadata",
          algorithm: independent && !effectMissing ? "Ed25519" : null,
          class: classForAlgorithm(independent && !effectMissing ? "Ed25519" : null),
          status,
          source: "config",
          scope: "configuration",
          reason,
        }),
      );
    } else {
      rows.push(
        row({
          id: `downstream-pin.${alias}`,
          component: "downstream",
          role: "effect-pin",
          operation: "metadata",
          status: "not-configured",
          source: "config",
          scope: "configuration",
        }),
      );
    }
    const observed =
      spec.command !== undefined
        ? tlsObservation(`outbound-tls.downstream.${alias}`, "downstream", { kind: "absent" }, true)
        : tlsObservation(`outbound-tls.downstream.${alias}`, "downstream", spec.url ? remoteView(spec.url) : { kind: "invalid" });
    rows.push(observed.row);
    if (observed.target) targets.push(observed.target);
  });
  return { rows, targets };
}

function confineRemoved(stateDir: string): "ok" | "missing" | "bad" | "reparse-point" {
  const confined = confineToState(stateDir, removedPath(stateDir), "directory");
  if (confined === "ok" || confined === "missing" || confined === "reparse-point") return confined;
  return "bad";
}

function passkeyRows(stateDir: string | null): CryptoInventoryRow[] {
  const offers = COSE_ALGORITHMS.map((alg) => {
    const named = namedCose(alg);
    return row({
      id: `passkey-offer.${alg}`,
      component: "passkey",
      role: "offer",
      operation: "accept",
      algorithm: named.algorithm,
      identifier: coseIdentifier(alg),
      class: named.class,
      status: "supported",
      source: "code-constant",
      scope: "code-profile",
      reason: named.reason,
    });
  });
  const summary = (status: CryptoStatus, reason: string | null, count?: number): CryptoInventoryRow =>
    row({
      id: "passkey-enrolled",
      component: "passkey",
      role: "stored-key",
      operation: "count",
      status,
      source: "credential-file",
      scope: "state-metadata",
      reason,
      details: count === undefined ? undefined : { count },
    });
  if (!stateDir) return [...offers, summary("not-configured", null)];
  const removedState = confineRemoved(stateDir);
  if (removedState === "reparse-point") return [...offers, summary("error", "reparse-point")];
  if (removedState === "bad") return [...offers, summary("error", "removal-unreadable")];
  const read = readStateFile(stateDir, credentialsPath(stateDir), CRYPTO_JSON_LIMIT);
  if (!read.ok) {
    const reason =
      read.reason === "missing"
        ? "credentials-absent"
        : read.reason === "limit"
          ? "credentials-limit"
          : read.reason === "not-file" || read.reason === "link"
            ? "credentials-not-file"
            : read.reason === "reparse-point"
              ? "reparse-point"
              : read.reason === "outside"
                ? "evidence-refused"
                : "credentials-unreadable";
    return [...offers, summary(read.reason === "missing" ? "not-configured" : "error", reason)];
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(read.text);
  } catch {
    return [...offers, summary("error", "credentials-malformed")];
  }
  const credentials = (parsed as { credentials?: unknown } | null)?.credentials;
  if (!parsed || typeof parsed !== "object" || !Array.isArray(credentials)) return [...offers, summary("error", "credentials-malformed")];
  const removed = removedState === "missing" ? { has: () => false } : readRemoved(stateDir);
  if (!removed) return [...offers, summary("error", "removal-unreadable")];
  if (credentials.length === 0) return [...offers, summary("measured", null, 0)];
  const counts = new Map<number, number>();
  for (const entry of credentials) {
    if (!entry || typeof entry !== "object") return [...offers, summary("error", "credential-entry-invalid")];
    const item = entry as { id?: unknown; publicKey?: unknown; counter?: unknown; sub?: unknown };
    if (typeof item.id !== "string" || typeof item.publicKey !== "string" || typeof item.counter !== "number" || typeof item.sub !== "string") {
      return [...offers, summary("error", "credential-entry-invalid")];
    }
    const alg = storedCoseKeyAlgorithm(item.publicKey);
    if (alg === null) return [...offers, summary("error", "credential-entry-invalid")];
    if (removed.has(item.id)) continue;
    counts.set(alg, (counts.get(alg) ?? 0) + 1);
  }
  const total = [...counts.values()].reduce((sum, count) => sum + count, 0);
  const counted = [...counts.entries()]
    .filter(([, count]) => count > 0)
    .map(([alg, count]) => {
      const named = namedCose(alg);
      return row({
        id: `passkey-enrolled.${alg}`,
        component: "passkey",
        role: "stored-key",
        operation: "count",
        algorithm: named.algorithm,
        identifier: coseIdentifier(alg),
        class: named.class,
        status: "measured",
        source: "credential-file",
        scope: "state-metadata",
        reason: named.reason,
        details: { count },
      });
    });
  return [...offers, summary("measured", null, total), ...counted];
}

function runtimeProbe(which: "sign" | "verify", probes: CryptoProbes | undefined): ProbeOutcome {
  const forced = which === "sign" ? probes?.sign : probes?.verify;
  if (forced) return forced;
  return which === "sign" ? probeSign() : probeVerify();
}

function takeTls(observed: { row: CryptoInventoryRow; target?: CryptoTlsTarget }, targets: CryptoTlsTarget[]): CryptoInventoryRow {
  if (observed.target) targets.push(observed.target);
  return observed.row;
}

/** Collect one inventory. `stateDir` null leaves state rows not-configured. */
export function collectCryptoInventory(options: CollectCryptoOptions): CryptoInventoryReport {
  return collectCryptoInventoryObservation(options).report;
}

/**
 * The report, plus the HTTPS endpoints it classified. The endpoints are not
 * on the report object, so rendering cannot print a host or a port.
 * A state directory is resolved once for every confined read in the report.
 */
export function collectCryptoInventoryObservation(options: CollectCryptoOptions): {
  report: CryptoInventoryReport;
  tlsTargets: readonly CryptoTlsTarget[];
} {
  if (options.stateDir === null) return observeCryptoInventory(options);
  return withStateRoot(options.stateDir, (root) => observeCryptoInventory({ ...options, stateDir: root }));
}

function observeCryptoInventory(options: CollectCryptoOptions): {
  report: CryptoInventoryReport;
  tlsTargets: readonly CryptoTlsTarget[];
} {
  const env = options.env;
  const stateDir = options.stateDir;
  const openssl = process.versions.openssl;
  const record = stateDir ? readKeysPublic(stateDir, options.cwd, env, "record.public.pem") : "absent";
  const effect = stateDir ? readKeysPublic(stateDir, options.cwd, env, "effect.public.pem") : "absent";
  const witness = stateDir ? readPublic(stateDir, join(stateDir, "keys", "witness.public.pem")) : "absent";
  const witnessExtract = stateDir
    ? readPublic(stateDir, join(stateDir, "keys", "witness-extract.public.pem"))
    : "absent";
  const jwks = jwksRows(env, options.cwd);
  const downstream = downstreamRows(env, options.cwd, stateDir, record, effect);
  const targets: CryptoTlsTarget[] = [...downstream.targets];
  const combined = [
    versionRow("runtime-node", "node", process.versions.node),
    versionRow("runtime-openssl", "openssl", openssl),
    pqRow("pq-sign-probe", "sign", runtimeProbe("sign", options.probes)),
    pqRow("pq-verify-probe", "verify", runtimeProbe("verify", options.probes)),
    keyRow("record-key", "record", record),
    keyRow("effect-key", "effect", effect),
    keyRow("witness-key", "witness", witness),
    keyRow("witness-extract-key", "witness-extract", witnessExtract),
    ...codeRows(),
    ...collectStoredHeaderRows(stateDir),
    ...jwks.rows,
    ...downstream.rows,
    ...passkeyRows(stateDir),
    row({
      id: "inbound-tls",
      component: "http-server",
      role: "ingress",
      operation: "tls",
      status: "not-measured",
      source: "config",
      scope: "configuration",
      reason: "external-termination-unobserved",
    }),
    takeTls(tlsObservation("outbound-tls.anchor.anchor-1", "anchor", anchorView(env.VERAX_ANCHOR_SERVICE)), targets),
    takeTls(tlsObservation("outbound-tls.alarm.alarm-1", "alarm", alarmView(env.VERAX_ALARM_WEBHOOK_URL)), targets),
    takeTls(tlsObservation("outbound-tls.jwks.jwks-1", "jwks", jwks.remote), targets),
  ];
  combined.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  targets.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return {
    report: {
      schemaVersion: 1,
      observedAt: (options.now ?? new Date()).toISOString(),
      observer: {
        process: "verax crypto",
        node: process.versions.node,
        openssl: openssl && TOKEN.test(openssl) ? openssl : "unknown",
        bodyVersion: bodyVersion(),
      },
      rows: combined,
      signingCoverage: signingCoverageMatrix(),
    },
    tlsTargets: targets,
  };
}

function hasControl(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x1b) return true;
  }
  return false;
}

function safeToken(value: string, pattern = TOKEN): boolean {
  return pattern.test(value) && !SECRET_VALUE_RE.test(value) && !hasControl(value);
}

function identifierToken(identifier: CryptoIdentifier | null): string | null {
  if (!identifier) return "-";
  if (identifier.namespace !== "COSE" && identifier.namespace !== "JOSE") return null;
  const value =
    identifier.namespace === "COSE"
      ? typeof identifier.value === "number" && Number.isInteger(identifier.value)
        ? String(identifier.value)
        : null
      : typeof identifier.value === "string" && safeToken(identifier.value)
        ? identifier.value
        : null;
  if (value === null) return null;
  const token = `${identifier.namespace}:${value}`;
  return safeToken(token) ? token : null;
}

function detailsToken(details: CryptoDetails | undefined): string | null {
  if (!details) return "-";
  const parts: string[] = [];
  const entries: Array<[string, string | number | undefined]> = [
    ["count", details.count],
    ["keyBytes", details.keyBytes],
    ["namedCurve", details.namedCurve],
    ["kty", details.kty],
    ["protocolVersion", details.protocolVersion],
    ["version", details.version],
    ["cipher", details.cipher],
  ];
  for (const [key, value] of entries) {
    if (value === undefined) continue;
    const text = String(value);
    if (!safeToken(text)) return null;
    parts.push(`${key}=${text}`);
  }
  return parts.length === 0 ? "-" : parts.join(",");
}

function rowSafe(item: CryptoInventoryRow): boolean {
  if (!safeToken(item.id, ID_TOKEN)) return false;
  if (!safeToken(item.component) || !safeToken(item.role) || !safeToken(item.operation)) return false;
  if (item.algorithm !== null && !safeToken(item.algorithm)) return false;
  if (item.reason !== null && !safeToken(item.reason, REASON_TOKEN)) return false;
  if (identifierToken(item.identifier) === null) return false;
  if (detailsToken(item.details) === null) return false;
  return true;
}

function uniqueIds(rows: readonly CryptoInventoryRow[]): boolean {
  const seen = new Set<string>();
  for (const item of rows) {
    if (seen.has(item.id)) return false;
    seen.add(item.id);
  }
  return true;
}

const COVERAGE_STATUS = new Set<string>(["classic only", "hybrid optional", "hybrid required", "PQ-only probe", "not covered"]);
const COVERAGE_PATH = /^packages\/[A-Za-z0-9._-]+\/src\/[A-Za-z0-9._/-]+\.ts$/;
const COVERAGE_NAME = /^[A-Za-z_][A-Za-z0-9_]*$|^N\/A$|^<anonymous>$/;

function coverageSiteSafe(site: { path: string; line: number; column: number; function: string }): boolean {
  return (
    COVERAGE_PATH.test(site.path) &&
    Number.isInteger(site.line) &&
    site.line >= 1 &&
    Number.isInteger(site.column) &&
    site.column >= 1 &&
    COVERAGE_NAME.test(site.function)
  );
}

function coverageRowSafe(row: SigningCoverageRow): boolean {
  if (!safeToken(row.recordType, REASON_TOKEN) || !safeToken(row.algorithm) || !safeToken(row.policy, REASON_TOKEN)) return false;
  if (!COVERAGE_STATUS.has(row.status)) return false;
  if (row.reason !== null && !safeToken(row.reason, REASON_TOKEN)) return false;
  if (row.verifierReason !== null && !safeToken(row.verifierReason, REASON_TOKEN)) return false;
  if (!Array.isArray(row.verifiers)) return false;
  if (row.verifiers.length === 0 && row.verifierReason === null) return false;
  if (row.verifiers.length > 0 && row.verifierReason !== null) return false;
  for (const verifier of row.verifiers) {
    if (!COVERAGE_PATH.test(verifier.module) || !COVERAGE_NAME.test(verifier.function)) return false;
  }
  if (row.status === "not covered" && row.reason === null) return false;
  return row.sites.length > 0 && row.sites.every(coverageSiteSafe);
}

function coverageSafe(rows: readonly SigningCoverageRow[] | undefined): boolean {
  if (!rows) return false;
  const seen = new Set<string>();
  for (const row of rows) {
    if (seen.has(row.recordType) || !coverageRowSafe(row)) return false;
    seen.add(row.recordType);
  }
  return true;
}

/** True when every field the renderers print is a fixed token and ids are unique. */
export function cryptoReportSafe(report: CryptoInventoryReport): boolean {
  if (!uniqueIds(report.rows) || !report.rows.every(rowSafe)) return false;
  if (!coverageSafe(report.signingCoverage)) return false;
  if (report.observer.process !== "verax crypto" || report.schemaVersion !== 1) return false;
  return safeToken(report.observedAt) && safeToken(report.observer.node) && safeToken(report.observer.openssl) && safeToken(report.observer.bodyVersion);
}

/** The secret backstop and a control character both refuse a finished rendering. */
export function cryptoOutputAcceptable(text: string): boolean {
  return !SECRET_VALUE_RE.test(text) && !hasControl(text.replace(/\n/g, ""));
}

/** One text line per row. Null when the report cannot be shown safely. */
export function renderCryptoText(report: CryptoInventoryReport): string | null {
  if (!cryptoReportSafe(report)) return null;
  const header = `schemaVersion=1 observedAt=${report.observedAt} process="verax crypto" node=${report.observer.node} openssl=${report.observer.openssl} bodyVersion=${report.observer.bodyVersion}`;
  const lines = report.rows.map((item) => {
    const identifier = identifierToken(item.identifier);
    const details = detailsToken(item.details);
    return [
      `id=${item.id}`,
      `scope=${item.scope}`,
      `status=${item.status}`,
      `algorithm=${item.algorithm ?? "-"}`,
      `identifier=${identifier}`,
      `class=${item.class ?? "-"}`,
      `reason=${item.reason ?? "-"}`,
      `details=${details}`,
    ].join(" ");
  });
  const coverage = report.signingCoverage.map((row) => {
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
  });
  const text = `${[header, ...lines, "signing-coverage", ...coverage].join("\n")}\n`;
  if (!cryptoOutputAcceptable(text)) return null;
  return text;
}

/** The report as JSON. Null when it cannot be shown safely. */
export function renderCryptoJson(report: CryptoInventoryReport): string | null {
  if (!cryptoReportSafe(report)) return null;
  const text = `${JSON.stringify(report)}\n`;
  if (!cryptoOutputAcceptable(text)) return null;
  return text;
}

/** Render, then refuse output the secret backstop or a control character would make unsafe. */
export function presentCryptoReport(report: CryptoInventoryReport, format: CryptoOutputFormat): { ok: true; text: string } | { ok: false } {
  const text = format === "json" ? renderCryptoJson(report) : format === "cbom" ? renderCryptoCbom(report) : renderCryptoText(report);
  if (!text || !cryptoOutputAcceptable(text)) return { ok: false };
  return { ok: true, text };
}
