/**
 * Classifies a signature from the bytes that were signed. Runtime context
 * is used only when those bytes cannot tell two record types apart.
 */
import { createHash } from "node:crypto";

import { decodeCbor } from "@cedulon/cose";

import { ML_DSA_MESSAGE_UTF8 } from "../packages/body/src/crypto-ml-dsa-vector.ts";
import { SPAN_CLASSES } from "../packages/proxy/src/data-classes.ts";
import { HASH_SHA512 } from "../packages/proxy/src/signed-statement.ts";
import { VDS_RFC9162_SHA512 } from "../packages/proxy/src/transparency-receipt.ts";
import type { ObservedSite } from "./signing-observe-site.ts";

export type ClassifyContext = {
  site: ObservedSite | null;
  callers: ObservedSite[];
};

export type ClassifyResult = {
  recordType: string | null;
  how: "bytes" | "site-context" | "unclassified";
  reason: string | null;
};

const SPAN_CLASS_SET = new Set<string>(SPAN_CLASSES);

/** Same digest `packages/body/src/crypto-inventory.ts` writes as `syntheticHash()`. */
export const INVENTORY_SYNTHETIC_HASH = createHash("sha256").update("verax-crypto-inventory-synthetic").digest("hex");

function asBytes(value: unknown): Buffer | null {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (typeof value === "string") return Buffer.from(value, "utf8");
  return null;
}

function jsonObject(bytes: Buffer): Record<string, unknown> | null {
  const text = bytes.toString("utf8");
  if (!text.startsWith("{") || !text.endsWith("}")) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function cborValue(bytes: Buffer): unknown {
  try {
    return decodeCbor(bytes);
  } catch {
    try {
      return decodeCborLenient(bytes);
    } catch {
      return null;
    }
  }
}

/** Reads the CBOR shapes the classifier needs, including maps Cedulon rejects as non-canonical. */
function decodeCborLenient(bytes: Buffer): unknown {
  const state = { bytes, offset: 0 };
  const value = readLenient(state, 0);
  if (state.offset !== bytes.length) throw new Error("cbor-trailing");
  return value;
}

function readLenient(state: { bytes: Buffer; offset: number }, depth: number): unknown {
  if (depth > 16) throw new Error("cbor-too-deep");
  const ib = state.bytes[state.offset];
  if (ib === undefined) throw new Error("cbor-eof");
  state.offset += 1;
  if (ib === 0xf4) return false;
  if (ib === 0xf5) return true;
  if (ib === 0xf6) return null;
  const major = ib >> 5;
  const ai = ib & 31;
  const n = readLenientLength(state, ai);
  if (major === 0) return n;
  if (major === 1) return -1 - n;
  if (major === 2 || major === 3) {
    if (state.offset + n > state.bytes.length) throw new Error("cbor-eof");
    const slice = state.bytes.subarray(state.offset, state.offset + n);
    state.offset += n;
    return major === 2 ? new Uint8Array(slice) : slice.toString("utf8");
  }
  if (major === 4) {
    const arr: unknown[] = [];
    for (let i = 0; i < n; i += 1) arr.push(readLenient(state, depth + 1));
    return arr;
  }
  if (major === 5) {
    const entries: Array<[unknown, unknown]> = [];
    for (let i = 0; i < n; i += 1) entries.push([readLenient(state, depth + 1), readLenient(state, depth + 1)]);
    return { $map: entries };
  }
  if (major === 6) return readLenient(state, depth + 1);
  throw new Error("cbor-unsupported");
}

function readLenientLength(state: { bytes: Buffer; offset: number }, ai: number): number {
  if (ai < 24) return ai;
  if (ai === 24) {
    const v = state.bytes[state.offset];
    if (v === undefined) throw new Error("cbor-eof");
    state.offset += 1;
    return v;
  }
  if (ai === 25) {
    if (state.offset + 2 > state.bytes.length) throw new Error("cbor-eof");
    const v = state.bytes.readUInt16BE(state.offset);
    state.offset += 2;
    return v;
  }
  if (ai === 26) {
    if (state.offset + 4 > state.bytes.length) throw new Error("cbor-eof");
    const v = state.bytes.readUInt32BE(state.offset);
    state.offset += 4;
    return v;
  }
  throw new Error("cbor-unsupported");
}

function mapGet(map: unknown, key: unknown): unknown {
  if (map instanceof Map) return map.get(key);
  if (map && typeof map === "object" && "$map" in (map as { $map?: unknown })) {
    const entries = (map as { $map: Array<[unknown, unknown]> }).$map;
    for (const [itemKey, itemValue] of entries) {
      if (itemKey === key) return itemValue;
    }
  }
  return undefined;
}

function isCborMap(value: unknown): boolean {
  return value instanceof Map || (!!value && typeof value === "object" && Array.isArray((value as { $map?: unknown }).$map));
}

function numberField(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function siteMentions(context: ClassifyContext, needle: string): boolean {
  const sites = [context.site, ...context.callers].filter((site): site is ObservedSite => !!site);
  return sites.some((site) => site.path.includes(needle) || site.function.includes(needle));
}

type ClaimRead<T> = { kind: "missing" } | { kind: "null" } | { kind: "wrong" } | { kind: "value"; value: T };

type DecisionClaims = {
  decider: string;
  subject: string;
  requestHash: string;
  policyHash: string;
  inputsHash: string | null;
  decision: string;
  reasonCode: string;
  ref: string | null;
  effectHash: string | null;
  timestampMs: number;
  nonce: string;
  prevRecordHash: string | null;
  effectClass: string | null;
};

function mapHas(map: unknown, key: unknown): boolean {
  if (map instanceof Map) return map.has(key);
  if (map && typeof map === "object" && "$map" in (map as { $map?: unknown })) {
    return (map as { $map: Array<[unknown, unknown]> }).$map.some(([itemKey]) => itemKey === key);
  }
  return false;
}

function readTextClaim(map: unknown, key: number): ClaimRead<string> {
  if (!mapHas(map, key)) return { kind: "missing" };
  const value = mapGet(map, key);
  if (value === null) return { kind: "null" };
  if (typeof value === "string") return { kind: "value", value };
  return { kind: "wrong" };
}

function readNullableTextClaim(map: unknown, key: number): ClaimRead<string | null> {
  if (!mapHas(map, key)) return { kind: "missing" };
  const value = mapGet(map, key);
  if (value === null) return { kind: "null" };
  if (typeof value === "string") return { kind: "value", value };
  return { kind: "wrong" };
}

function readNumberClaim(map: unknown, key: number): ClaimRead<number> {
  if (!mapHas(map, key)) return { kind: "missing" };
  const value = mapGet(map, key);
  if (value === null) return { kind: "null" };
  if (typeof value === "number" && Number.isFinite(value)) return { kind: "value", value };
  return { kind: "wrong" };
}

function textOrNull(read: ClaimRead<string | null>): string | null | undefined {
  if (read.kind === "null") return null;
  if (read.kind === "value") return read.value;
  return undefined;
}

function isReservedFamilyReason(reason: string): boolean {
  return reason.startsWith("result-class") || reason.startsWith("halt-history-mismatch");
}

function isExactResultReason(reason: string): boolean {
  if (reason === "result-classes" || reason === "result-class-error") return true;
  if (!reason.startsWith("result-class-block:")) return false;
  return SPAN_CLASS_SET.has(reason.slice("result-class-block:".length));
}

function nonceEqualsRef(claims: DecisionClaims): boolean {
  return claims.ref !== null && claims.nonce === claims.ref;
}

function classifyDecisionClaims(claims: DecisionClaims): ClassifyResult {
  const matches: ClassifyResult[] = [];
  if (
    claims.decider === "verax-proxy" &&
    claims.subject === "crypto.inventory" &&
    claims.effectClass === null &&
    claims.decision === "deny" &&
    claims.reasonCode === "inventory" &&
    claims.inputsHash === null &&
    claims.ref === null &&
    claims.effectHash === null &&
    claims.prevRecordHash === null &&
    claims.timestampMs === 0 &&
    claims.nonce === "crypto-inventory" &&
    claims.requestHash === INVENTORY_SYNTHETIC_HASH &&
    claims.policyHash === INVENTORY_SYNTHETIC_HASH
  ) {
    matches.push({ recordType: "inventory-synthetic-decision", how: "bytes", reason: null });
  }
  if (
    claims.decider === "verax-proxy" &&
    claims.effectClass === claims.subject &&
    nonceEqualsRef(claims) &&
    claims.inputsHash !== null &&
    isExactResultReason(claims.reasonCode) &&
    ((claims.decision === "allow" && claims.reasonCode === "result-classes" && claims.effectHash === claims.requestHash) ||
      (claims.decision === "deny" && claims.reasonCode === "result-class-error" && claims.effectHash === null) ||
      (claims.decision === "deny" &&
        claims.reasonCode.startsWith("result-class-block:") &&
        SPAN_CLASS_SET.has(claims.reasonCode.slice("result-class-block:".length)) &&
        claims.effectHash === null))
  ) {
    matches.push({ recordType: "result-decision", how: "bytes", reason: "resultOf-not-in-signed-claims" });
  }
  if (
    claims.decider === "verax-proxy" &&
    claims.subject === "verax.taint-clear" &&
    claims.effectClass === "verax.control" &&
    claims.decision === "allow" &&
    claims.reasonCode === "taint-cleared" &&
    claims.effectHash === claims.requestHash &&
    nonceEqualsRef(claims) &&
    claims.inputsHash !== null
  ) {
    matches.push({ recordType: "taint-clear-decision", how: "bytes", reason: null });
  }
  if (
    claims.decider === "verax-proxy" &&
    claims.subject === "verax.revoke" &&
    claims.effectClass === "verax.control" &&
    claims.decision === "deny" &&
    (claims.reasonCode === "token-revoked" || claims.reasonCode === "revoke-removed") &&
    claims.effectHash === null &&
    nonceEqualsRef(claims) &&
    claims.inputsHash !== null
  ) {
    matches.push({ recordType: "revoke-control", how: "bytes", reason: null });
  }
  if (
    claims.decider === "verax-proxy" &&
    claims.subject === "verax.operator" &&
    claims.effectClass === "verax.control" &&
    claims.decision === "deny" &&
    (claims.reasonCode === "passkey-removed" || claims.reasonCode === "passkey-removal-undone") &&
    claims.effectHash === null &&
    nonceEqualsRef(claims) &&
    claims.inputsHash !== null
  ) {
    matches.push({ recordType: "operator-removal-decision", how: "bytes", reason: null });
  }
  if (
    claims.decider === "verax-proxy" &&
    claims.subject === "verax.approval" &&
    claims.effectClass === "verax.control" &&
    claims.decision === "deny" &&
    claims.reasonCode === "approval-taken-up" &&
    claims.effectHash === null &&
    nonceEqualsRef(claims) &&
    claims.inputsHash !== null
  ) {
    matches.push({ recordType: "approval-taken-up", how: "bytes", reason: null });
  }
  if (
    claims.decider === "verax-proxy" &&
    claims.effectClass === "verax.control" &&
    nonceEqualsRef(claims) &&
    claims.inputsHash !== null &&
    ((claims.subject === "verax.halt" &&
      claims.decision === "allow" &&
      claims.reasonCode === "operator-halt" &&
      claims.effectHash === claims.requestHash) ||
      (claims.subject === "verax.resume" &&
        claims.decision === "allow" &&
        claims.reasonCode === "operator-resume" &&
        claims.effectHash === claims.requestHash) ||
      (claims.subject === "verax.control" &&
        claims.decision === "deny" &&
        claims.reasonCode === "halt-history-mismatch" &&
        claims.effectHash === null))
  ) {
    matches.push({ recordType: "halt-resume-control", how: "bytes", reason: null });
  }
  const reservedReason = isReservedFamilyReason(claims.reasonCode);
  if (
    !reservedReason &&
    claims.decider === "verax-proxy" &&
    claims.effectClass === claims.subject &&
    nonceEqualsRef(claims) &&
    claims.inputsHash !== null &&
    (claims.decision === "allow" || claims.decision === "deny" || claims.decision === "defer") &&
    ((claims.decision === "allow" && claims.effectHash !== null) ||
      ((claims.decision === "deny" || claims.decision === "defer") && claims.effectHash === null))
  ) {
    matches.push({ recordType: "tool-decision", how: "bytes", reason: null });
  }
  if (claims.decider === "verax-operator") {
    if (claims.decision === "allow" && claims.reasonCode === "approved-by-operator") {
      return { recordType: "approval-allow", how: "bytes", reason: null };
    }
    if (claims.decision === "deny" && claims.reasonCode === "expired") {
      return { recordType: "approval-expired-deny", how: "bytes", reason: null };
    }
    if (
      claims.decision === "deny" &&
      (claims.reasonCode.startsWith("model-weights-changed:") ||
        claims.reasonCode.startsWith("model-pin-invalid:") ||
        (claims.reasonCode === "model-unknown" &&
          claims.effectHash === null &&
          claims.effectClass === claims.subject &&
          nonceEqualsRef(claims) &&
          claims.inputsHash !== null))
    ) {
      return { recordType: "approval-model-refusal", how: "bytes", reason: null };
    }
    return { recordType: null, how: "unclassified", reason: "operator-refusal-unknown" };
  }
  if (matches.length === 1) return matches[0]!;
  if (matches.length > 1) return { recordType: null, how: "unclassified", reason: "decision-kind-ambiguous" };
  return { recordType: null, how: "unclassified", reason: "decision-kind-unknown" };
}

function decodeDecisionPayload(payload: Uint8Array): ClassifyResult {
  const decoded = cborValue(Buffer.from(payload));
  if (!isCborMap(decoded)) return { recordType: null, how: "unclassified", reason: "decision-payload-not-map" };
  const decider = readTextClaim(decoded, -70501);
  const subject = readTextClaim(decoded, -70502);
  const requestHash = readTextClaim(decoded, -70503);
  const policyHash = readTextClaim(decoded, -70504);
  const inputsHash = readNullableTextClaim(decoded, -70505);
  const decision = readTextClaim(decoded, -70506);
  const reasonCode = readTextClaim(decoded, -70507);
  const ref = readNullableTextClaim(decoded, -70508);
  const effectHash = readNullableTextClaim(decoded, -70509);
  const timestampMs = readNumberClaim(decoded, -70510);
  const nonce = readTextClaim(decoded, -70511);
  const prevRecordHash = readNullableTextClaim(decoded, -70512);
  const effectClass = readNullableTextClaim(decoded, -70513);
  if (
    decider.kind !== "value" ||
    subject.kind !== "value" ||
    requestHash.kind !== "value" ||
    policyHash.kind !== "value" ||
    decision.kind !== "value" ||
    reasonCode.kind !== "value" ||
    nonce.kind !== "value" ||
    timestampMs.kind !== "value" ||
    (inputsHash.kind !== "value" && inputsHash.kind !== "null") ||
    (ref.kind !== "value" && ref.kind !== "null") ||
    (effectHash.kind !== "value" && effectHash.kind !== "null") ||
    (prevRecordHash.kind !== "value" && prevRecordHash.kind !== "null") ||
    (effectClass.kind !== "value" && effectClass.kind !== "null")
  ) {
    return { recordType: null, how: "unclassified", reason: "decision-kind-unknown" };
  }
  return classifyDecisionClaims({
    decider: decider.value,
    subject: subject.value,
    requestHash: requestHash.value,
    policyHash: policyHash.value,
    inputsHash: textOrNull(inputsHash) ?? null,
    decision: decision.value,
    reasonCode: reasonCode.value,
    ref: textOrNull(ref) ?? null,
    effectHash: textOrNull(effectHash) ?? null,
    timestampMs: timestampMs.value,
    nonce: nonce.value,
    prevRecordHash: textOrNull(prevRecordHash) ?? null,
    effectClass: textOrNull(effectClass) ?? null,
  });
}

function classifyExtractBody(body: Record<string, unknown>, context: ClassifyContext): ClassifyResult {
  const start = numberField(body.windowStartMs);
  const end = numberField(body.windowEndMs);
  const effects = Array.isArray(body.effects) ? body.effects : null;
  if (siteMentions(context, "crypto-inventory")) {
    return { recordType: "inventory-synthetic-effect-extract", how: "site-context", reason: "inventory-self-test-writer" };
  }
  const oneEffectMs = start !== null && end !== null && effects && effects.length === 1 && end - start === 1;
  if (!oneEffectMs && effects && (effects.length !== 1 || (start !== null && end !== null && end - start !== 1))) {
    return { recordType: "window-extract", how: "bytes", reason: null };
  }
  if (oneEffectMs) {
    if (siteMentions(context, "signWindow") || context.site?.function === "signWindow") {
      return { recordType: "window-extract", how: "site-context", reason: "signWindow-writer" };
    }
    if (siteMentions(context, "signedEffectFields") || siteMentions(context, "signEffectAttestation") || context.site?.function === "signedEffectFields") {
      return { recordType: "effect-extract-receipt", how: "site-context", reason: "signedEffectFields-writer" };
    }
    return {
      recordType: null,
      how: "unclassified",
      reason: "one-effect-1ms-window-needs-writer-context",
    };
  }
  return { recordType: "effect-extract-receipt", how: "bytes", reason: null };
}

function decodeProtectedHeader(bytes: Uint8Array): {
  alg: unknown;
  contentType: unknown;
  cwt: unknown;
  payloadHashAlg: unknown;
  vds: unknown;
  x5chain: unknown;
} {
  const decoded = cborValue(Buffer.from(bytes));
  return {
    alg: mapGet(decoded, 1),
    contentType: mapGet(decoded, 3),
    cwt: mapGet(decoded, 15),
    payloadHashAlg: mapGet(decoded, 258),
    vds: mapGet(decoded, 395),
    x5chain: mapGet(decoded, 33),
  };
}

function classifyCosePayload(protectedHeader: Uint8Array, payload: Uint8Array, context: ClassifyContext): ClassifyResult {
  const header = decodeProtectedHeader(protectedHeader);
  const contentType = typeof header.contentType === "string" ? header.contentType : null;
  if (contentType === "application/cedulon-decision-record+cbor") return decodeDecisionPayload(payload);
  if (contentType === "application/cedulon-checkpoint+cbor") {
    if (siteMentions(context, "crypto-inventory")) {
      return { recordType: "inventory-synthetic-checkpoint", how: "site-context", reason: "inventory-self-test-writer" };
    }
    return { recordType: "witness-checkpoint", how: "bytes", reason: null };
  }
  if (contentType === "application/json") {
    const parsed = jsonObject(Buffer.from(payload));
    if (parsed && typeof parsed.ref === "string" && typeof parsed.effectHash === "string" && "witnessClass" in parsed) {
      if (siteMentions(context, "crypto-inventory")) {
        return { recordType: "inventory-synthetic-outcome-attestation", how: "site-context", reason: "inventory-self-test-writer" };
      }
      return { recordType: "outcome-attestation", how: "bytes", reason: null };
    }
  }
  if (header.vds === 1) return { recordType: "anchor-receipt", how: "bytes", reason: null };
  if (header.vds === VDS_RFC9162_SHA512) return { recordType: "anchor-receipt-sha512", how: "bytes", reason: null };
  if (payload.length === 32 && (header.x5chain !== undefined || header.cwt !== undefined)) {
    return { recordType: "scitt-signed-statement", how: "bytes", reason: null };
  }
  if (payload.length === 64 && header.payloadHashAlg === HASH_SHA512) {
    return { recordType: "scitt-signed-statement", how: "bytes", reason: null };
  }
  if (payload.length === 32 && header.alg === -8) {
    if (siteMentions(context, "anchor-service") || siteMentions(context, "receipt.ts") || siteMentions(context, "issueReceipt")) {
      return { recordType: "anchor-receipt", how: "bytes", reason: null };
    }
    return { recordType: null, how: "unclassified", reason: "raw-32-byte-cose-not-anchor" };
  }
  return { recordType: null, how: "unclassified", reason: `cose-payload:${contentType ?? "none"}` };
}

function classifySignature1(bytes: Buffer, context: ClassifyContext): ClassifyResult | null {
  const decoded = cborValue(bytes);
  if (!Array.isArray(decoded) || decoded.length !== 4) return null;
  if (decoded[0] !== "Signature1") return null;
  if (!(decoded[1] instanceof Uint8Array) || !(decoded[3] instanceof Uint8Array)) return null;
  return classifyCosePayload(decoded[1], decoded[3], context);
}

function classifyJwt(bytes: Buffer): ClassifyResult | null {
  const text = bytes.toString("utf8");
  const parts = text.split(".");
  if (parts.length !== 2) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(parts[0]!) || !/^[A-Za-z0-9_-]+$/.test(parts[1]!)) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
    const initLocal = payload.iss === "verax-local" && payload.sub === "local-agent";
    const demo = payload.sub === "demo-brain" && typeof payload.scope === "string" && payload.scope.includes("verax:pay");
    if (initLocal) return { recordType: "init-local-agent-jwt", how: "bytes", reason: null };
    if (demo) return { recordType: "demo-agent-jwt", how: "bytes", reason: null };
    if (payload.iss === "verax-local" || payload.sub === "local-agent" || payload.sub === "demo-brain") {
      return { recordType: null, how: "unclassified", reason: "jwt-claim-incomplete" };
    }
    return { recordType: null, how: "unclassified", reason: "jwt-issuer-unknown" };
  } catch {
    return null;
  }
}

function classifyCanonicalJson(obj: Record<string, unknown>, context: ClassifyContext): ClassifyResult {
  if (obj.purpose === "verax.incident.v1") return { recordType: "memory-integrity-incident", how: "bytes", reason: null };
  if (obj.purpose === "verax.model-incident.v1") return { recordType: "model-incident", how: "bytes", reason: null };
  if (typeof obj.stateDirHash === "string" && typeof obj.seq === "number" && "lastHash" in obj) {
    return { recordType: "memory-chain-head", how: "bytes", reason: null };
  }
  if (typeof obj.versionHash === "string" && typeof obj.putRef === "string" && typeof obj.objectPath === "string") {
    return { recordType: "memory-commit", how: "bytes", reason: null };
  }
  if (typeof obj.deciderId === "string" && typeof obj.channelId === "string" && Array.isArray(obj.effects) && "windowStartMs" in obj) {
    return classifyExtractBody(obj, context);
  }
  if (obj.action === "start" && obj.v === 2) return { recordType: "start-row", how: "bytes", reason: null };
  if (obj.type === "verax.panel-identity.v1" && typeof obj.nonce === "string" && typeof obj.origin === "string") {
    return { recordType: "panel-identity", how: "bytes", reason: null };
  }
  return { recordType: null, how: "unclassified", reason: "canonical-json-unknown" };
}

export function classifySignedBytes(input: unknown, context: ClassifyContext): ClassifyResult {
  const bytes = asBytes(input);
  if (!bytes) return { recordType: null, how: "unclassified", reason: "bytes-unreadable" };
  if (bytes.equals(Buffer.from(ML_DSA_MESSAGE_UTF8, "utf8"))) {
    return { recordType: "pq-mldsa-self-test", how: "bytes", reason: null };
  }
  const text = bytes.toString("utf8");
  if (text.startsWith("verax-start-v2\n")) return { recordType: "start-row", how: "bytes", reason: null };
  const jwt = classifyJwt(bytes);
  if (jwt) return jwt;
  const signature1 = classifySignature1(bytes, context);
  if (signature1) return signature1;
  const json = jsonObject(bytes);
  if (json) return classifyCanonicalJson(json, context);
  return { recordType: null, how: "unclassified", reason: "format-unknown" };
}

export function classifyNeedsContext(result: ClassifyResult): boolean {
  return result.how === "site-context" || result.reason === "one-effect-1ms-window-needs-writer-context" || result.reason === "resultOf-not-in-signed-claims";
}
