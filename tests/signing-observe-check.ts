import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import type { SigningCoverageRow, SigningCoverageStatus, SigningCoverageVerifier } from "../packages/body/src/signing-coverage.ts";
import { ML_DSA_MESSAGE_UTF8, ML_DSA_SIGNATURE_BASE64 } from "../packages/body/src/crypto-ml-dsa-vector.ts";
import type { Observation } from "./signing-observe-capture.ts";
import {
  HYBRID_REQUIRED_REFUSAL,
  NA_VERIFIER_REASONS,
  NOT_COVERED_REASONS,
  REVIEWED_POLICY,
  REVIEWED_VERIFIER_AMBIGUITIES,
  type ReviewedVerifierAmbiguity,
} from "./signing-observe-policy.ts";
import { elevatedRunner } from "./elevated-refusal.ts";
import {
  allowedMissingElevatedVerifiers,
  elevatedReasonRecordTypes,
} from "./signing-observe-environment.ts";
import { allowedMissingRecordTypes } from "./signing-observe-runtime.ts";
import { observedThread, observeMetaOf, type ObserveRunMeta } from "./signing-observe-io.ts";
import { isSealDecisionSite, ownerKindOf, siteCoord, siteKey, slashPath, type ObservedSite, type OwnerKind } from "./signing-observe-site.ts";
import { DECISION_WRITER_TABLE, matchesDecisionWriterRule } from "./signing-observe-writers.ts";
import { scannedSiteForOwner } from "./signing-observe-span.ts";
import { UNREACHED_DIRECT_SITES, type UnreachedSite } from "./signing-observe-unreached.ts";
import { findDirectSigningCalls, type SigningSite } from "./signing-coverage-scan.ts";

export type CoverageFailure = {
  site: string;
  missingRecordTypes: string[];
  reason?: string;
};

export type CoverageResult = {
  ok: boolean;
  failures: CoverageFailure[];
  counts: {
    product: number;
    fixture: number;
    ownerUnknown: number;
  };
};

const STATUSES = new Set(["classic only", "hybrid optional", "hybrid required", "PQ-only probe", "not covered"]);

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

function verifierKey(verifier: SigningCoverageVerifier): string {
  return `${verifier.module}:${verifier.function}`;
}

function ownerOf(observation: Observation): { owner: ObservedSite | null; kind: OwnerKind } {
  if (observation.owner !== undefined || observation.ownerKind) {
    const owner = observation.owner ?? null;
    const kind = observation.ownerKind ?? (owner ? ownerKindOf(owner.path) : "unknown");
    return { owner, kind };
  }
  const owner = observation.site;
  if (!owner) return { owner: null, kind: "unknown" };
  return { owner, kind: ownerKindOf(owner.path) };
}

function scannedFor(root: string, observation: Observation, scanned: SigningSite[]): SigningSite | null {
  const { owner, kind } = ownerOf(observation);
  if (kind !== "product" || !owner) return null;
  return scannedSiteForOwner(root, owner, scanned);
}

function isDecisionFixture(item: Observation): boolean {
  return item.kind === "sign" && isSealDecisionSite(ownerOf(item).owner) && item.decisionWriter?.kind === "fixture";
}

function isDecisionWriterUnknown(item: Observation): boolean {
  if (item.kind !== "sign") return false;
  const resolved = ownerOf(item);
  if (resolved.kind === "unknown") return false;
  if (!isSealDecisionSite(resolved.owner)) return false;
  return item.decisionWriter?.kind !== "product" && item.decisionWriter?.kind !== "fixture";
}

function isProductSign(item: Observation): boolean {
  if (item.kind !== "sign") return false;
  if (item.product === false) return false;
  const resolved = ownerOf(item);
  if (resolved.kind !== "product") return false;
  if (isSealDecisionSite(resolved.owner)) {
    return item.decisionWriter?.kind === "product";
  }
  return true;
}

function isFixtureSign(item: Observation): boolean {
  if (item.kind !== "sign") return false;
  if (isProductSign(item)) return false;
  if (isDecisionWriterUnknown(item)) return false;
  const resolved = ownerOf(item);
  return resolved.kind === "fixture" || isDecisionFixture(item);
}

function productSignsOf(_root: string, observations: readonly Observation[]): Observation[] {
  return observations.filter(isProductSign);
}

function fixtureSignsOf(observations: readonly Observation[]): Observation[] {
  return observations.filter(isFixtureSign);
}

function unknownOwnerSignsOf(observations: readonly Observation[]): Observation[] {
  return observations.filter((item) => item.kind === "sign" && ownerOf(item).kind === "unknown");
}

function productVerifiesOf(observations: readonly Observation[]): Observation[] {
  return observations.filter((item) => item.kind === "verify" && ownerOf(item).kind === "product" && item.ok === true);
}

export function statusFromAlgorithms(
  algorithms: string[],
  recordType: string,
  hybridRequired: Readonly<Record<string, unknown>> = HYBRID_REQUIRED_REFUSAL,
): SigningCoverageStatus {
  if (recordType === "pq-mldsa-self-test" || (algorithms.includes("ML-DSA-87") && algorithms.length === 1)) return "PQ-only probe";
  if (recordType === "init-local-agent-jwt" || recordType === "demo-agent-jwt") return "not covered";
  const hasEd25519 = algorithms.includes("Ed25519");
  const hasMlDsa87 = algorithms.includes("ML-DSA-87");
  if (hasEd25519 && hasMlDsa87) {
    return Object.prototype.hasOwnProperty.call(hybridRequired, recordType) ? "hybrid required" : "hybrid optional";
  }
  if (algorithms.some((item) => item.includes("ML-DSA") && item.includes("Ed25519"))) return "hybrid optional";
  return "classic only";
}

function algorithmFromObserved(algorithms: string[]): string {
  const known = unique(algorithms.filter((item) => item && item !== "")).sort();
  if (known.length === 0) return "unknown";
  if (known.length === 1) return known[0]!;
  return known.join("+");
}

function digestKey(item: Observation): string {
  return `${item.messageDigest}:${item.signatureDigest}`;
}

export type ProductSignLookup = "index" | "filter";

function indexProductSigns(productSigns: readonly Observation[]): Map<string, Observation[]> {
  const index = new Map<string, Observation[]>();
  for (const sign of productSigns) {
    const key = digestKey(sign);
    const bucket = index.get(key);
    if (bucket) bucket.push(sign);
    else index.set(key, [sign]);
  }
  return index;
}

function candidatesForVerify(
  productSigns: readonly Observation[],
  verify: Observation,
  index: Map<string, Observation[]> | null,
): Observation[] {
  const key = digestKey(verify);
  if (index) return index.get(key) ?? [];
  return productSigns.filter((item) => digestKey(item) === key);
}

function lookupIndex(
  productSigns: readonly Observation[],
  lookup: ProductSignLookup,
): Map<string, Observation[]> | null {
  return lookup === "index" ? indexProductSigns(productSigns) : null;
}

export type SettleResult = {
  recordType: string | null;
  ambiguous: boolean;
  mismatch: boolean;
  candidateTypes: string[];
  reviewed: ReviewedVerifierAmbiguity | null;
};

export function verifierOwnRecordType(verify: Observation): string | null {
  if (verify.bytesRecordType !== undefined) return verify.bytesRecordType;
  if (verify.classifyReason === "matched-signed-bytes") return null;
  return verify.recordType;
}

function reviewedAmbiguity(
  verify: Observation,
  candidateTypes: readonly string[],
  reviewed: readonly ReviewedVerifierAmbiguity[] = REVIEWED_VERIFIER_AMBIGUITIES,
): ReviewedVerifierAmbiguity | null {
  const owner = ownerOf(verify).owner;
  if (!owner) return null;
  const wanted = [...candidateTypes].sort().join("\0");
  return (
    reviewed.find(
      (entry) =>
        entry.reason.trim() !== "" &&
        entry.module === owner.path &&
        entry.function === owner.function &&
        entry.line === owner.line &&
        entry.column === owner.column &&
        [...entry.candidateTypes].sort().join("\0") === wanted,
    ) ?? null
  );
}

export function settleRecordType(
  verify: Observation,
  candidates: Observation[],
  reviewed: readonly ReviewedVerifierAmbiguity[] = REVIEWED_VERIFIER_AMBIGUITIES,
): SettleResult {
  const types = unique(candidates.map((item) => item.recordType).filter((item): item is string => !!item));
  const own = verifierOwnRecordType(verify);
  if (types.length === 1) {
    if (own && own !== types[0]) {
      return { recordType: null, ambiguous: false, mismatch: true, candidateTypes: types, reviewed: null };
    }
    return { recordType: types[0]!, ambiguous: false, mismatch: false, candidateTypes: types, reviewed: null };
  }
  if (types.length >= 2) {
    if (own && types.includes(own)) {
      return { recordType: own, ambiguous: false, mismatch: false, candidateTypes: types, reviewed: null };
    }
    const entry = reviewedAmbiguity(verify, types, reviewed);
    if (entry) {
      return { recordType: null, ambiguous: true, mismatch: false, candidateTypes: types, reviewed: entry };
    }
    return { recordType: null, ambiguous: true, mismatch: false, candidateTypes: types, reviewed: null };
  }
  return { recordType: own, ambiguous: false, mismatch: false, candidateTypes: types, reviewed: null };
}

export type VerifierAmbiguityCount = {
  total: number;
  settledByOwnType: number;
  reviewed: number;
  unresolved: number;
};

export function countVerifierAmbiguities(
  observations: readonly Observation[],
  reviewed: readonly ReviewedVerifierAmbiguity[] = REVIEWED_VERIFIER_AMBIGUITIES,
  lookup: ProductSignLookup = "index",
): VerifierAmbiguityCount {
  const productSigns = productSignsOf("", observations);
  const productVerifies = productVerifiesOf(observations);
  const index = lookupIndex(productSigns, lookup);
  const counts: VerifierAmbiguityCount = { total: 0, settledByOwnType: 0, reviewed: 0, unresolved: 0 };
  for (const verify of productVerifies) {
    const candidates = candidatesForVerify(productSigns, verify, index);
    const settled = settleRecordType(verify, candidates, reviewed);
    if (settled.candidateTypes.length < 2) continue;
    counts.total += 1;
    if (settled.recordType) counts.settledByOwnType += 1;
    else if (settled.reviewed) counts.reviewed += 1;
    else counts.unresolved += 1;
  }
  return counts;
}

export function matrixFromObservations(
  observations: readonly Observation[],
  scanned: SigningSite[],
  root = "",
  reviewed: readonly ReviewedVerifierAmbiguity[] = REVIEWED_VERIFIER_AMBIGUITIES,
  lookup: ProductSignLookup = "index",
): SigningCoverageRow[] {
  const productSigns = productSignsOf(root, observations);
  const productVerifies = productVerifiesOf(observations);
  const index = lookupIndex(productSigns, lookup);
  const types = unique(productSigns.map((item) => item.recordType).filter((item): item is string => !!item)).sort();
  const digestTypes = new Map<string, Set<string>>();
  for (const sign of productSigns) {
    if (!sign.recordType) continue;
    const key = digestKey(sign);
    const set = digestTypes.get(key) ?? new Set<string>();
    set.add(sign.recordType);
    digestTypes.set(key, set);
  }
  return types.map((recordType) => {
    const signs = productSigns.filter((item) => item.recordType === recordType);
    const sites = new Map<string, SigningCoverageRow["sites"][number]>();
    for (const sign of signs) {
      const matched = root ? scannedFor(root, sign, scanned) : null;
      const owner = ownerOf(sign).owner;
      const site = matched
        ? { path: matched.path, line: matched.line, column: matched.column, function: matched.function }
        : owner
          ? { path: owner.path, line: owner.line, column: owner.column, function: owner.function }
          : null;
      if (!site) continue;
      sites.set(siteKey(site), site);
    }
    const algorithms = unique(signs.map((item) => item.algorithm));
    const digests = new Set(signs.map(digestKey));
    const verifiers = new Map<string, SigningCoverageVerifier>();
    let ambiguity: string | null = null;
    for (const verify of productVerifies) {
      const owner = ownerOf(verify).owner;
      if (!owner) continue;
      const key = digestKey(verify);
      if (!digests.has(key)) continue;
      const candidates = candidatesForVerify(productSigns, verify, index);
      const settled = settleRecordType(verify, candidates, reviewed);
      if (settled.mismatch) {
        ambiguity = "verifier-record-type-mismatch";
        continue;
      }
      if (settled.ambiguous) {
        if (settled.reviewed) continue;
        ambiguity = "verifier-record-type-ambiguous";
        continue;
      }
      const verifiedType = settled.recordType;
      if (!verifiedType) continue;
      if (verifiedType !== recordType) continue;
      const verifier = {
        module: owner.path,
        function: owner.function,
      };
      verifiers.set(verifierKey(verifier), verifier);
    }
    const na = NA_VERIFIER_REASONS[recordType];
    const status = statusFromAlgorithms(algorithms, recordType);
    const observedVerifiers = [...verifiers.values()].sort((a, b) => verifierKey(a).localeCompare(verifierKey(b)));
    return {
      recordType,
      sites: [...sites.values()].sort((a, b) => siteKey(a).localeCompare(siteKey(b))),
      verifiers: observedVerifiers,
      verifierReason:
        ambiguity ??
        (observedVerifiers.length > 0 ? null : (na ?? "no-successful-product-verify-observed")),
      algorithm: algorithmFromObserved(algorithms),
      status,
      reason: status === "not covered" ? (NOT_COVERED_REASONS[recordType] ?? "not-covered") : null,
      policy: REVIEWED_POLICY[recordType] ?? "unknown",
    };
  });
}

function hybridRefusalPresent(root: string, recordType: string): boolean {
  const backing = HYBRID_REQUIRED_REFUSAL[recordType];
  if (!backing) return false;
  try {
    return readFileSync(join(root, backing.module), "utf8").includes(backing.needle);
  } catch {
    return false;
  }
}

function seenWhere(observation: Observation): string {
  const owner = ownerOf(observation).owner;
  if (owner) return siteKey(owner);
  if (observation.site) return siteKey(observation.site);
  return "unknown-site";
}

function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function mlDsaSelfTestDigests(): { messages: ReadonlySet<string>; signature: string } {
  const message = Buffer.from(ML_DSA_MESSAGE_UTF8);
  const flipped = Buffer.from(message);
  flipped[0] = flipped[0]! ^ 0xff;
  return {
    messages: new Set([sha256Hex(message), sha256Hex(flipped)]),
    signature: sha256Hex(Buffer.from(ML_DSA_SIGNATURE_BASE64, "base64")),
  };
}

const ML_DSA_SELF_TEST_DIGESTS = mlDsaSelfTestDigests();

function isMlDsaSelfTestUnknownAlgorithmOwner(observation: Observation): boolean {
  const owner = ownerOf(observation).owner;
  if (!owner) return false;
  const path = slashPath(owner.path);
  if (path === "packages/body/src/crypto-inventory.ts" && owner.function === "probeVerify") return true;
  return path === "tests/crypto-inventory.test.ts" && owner.function === "verifyMlDsaFixedSelfTestVector";
}

function allowsUnknownMlDsaSelfTestVerify(
  observation: Observation,
  allowedMissing: ReadonlySet<string>,
): boolean {
  if (!allowedMissing.has("pq-mldsa-self-test")) return false;
  if (observation.kind !== "verify" || observation.primitive !== "crypto.verify") return false;
  if (!ML_DSA_SELF_TEST_DIGESTS.messages.has(observation.messageDigest)) return false;
  if (observation.signatureDigest !== ML_DSA_SELF_TEST_DIGESTS.signature) return false;
  return isMlDsaSelfTestUnknownAlgorithmOwner(observation);
}

export function checkObservedCoverage(
  root: string,
  matrix: readonly SigningCoverageRow[],
  observations: readonly Observation[],
  unreached: readonly UnreachedSite[] = UNREACHED_DIRECT_SITES,
  reviewed: readonly ReviewedVerifierAmbiguity[] = REVIEWED_VERIFIER_AMBIGUITIES,
  lookup: ProductSignLookup = "index",
  runtimeVersion: string = process.versions.node,
  elevated: boolean = elevatedRunner,
  meta: ObserveRunMeta | null = observeMetaOf(observations),
): CoverageResult {
  const failures: CoverageFailure[] = [];
  const scanned = findDirectSigningCalls(root);
  const scannedIds = new Set(scanned.map(siteKey));
  const unreachedIds = new Set(unreached.map((site) => `${site.path}:${site.line}:${site.column}`));
  const allowedMissing = allowedMissingRecordTypes(runtimeVersion);
  const allowedElevatedVerifiers = allowedMissingElevatedVerifiers(elevated);
  const elevatedReasonTypes = elevatedReasonRecordTypes(elevated);

  if (meta) {
    for (const load of meta.moduleLoads) {
      if (!load.prepared) {
        failures.push({
          site: `${load.file} (${load.reason ?? "unprepared"}: ${load.actualPlaces}/${load.expectedPlaces})`,
          missingRecordTypes: [],
          reason: "proxy-module-unprepared",
        });
      }
    }
    for (const row of meta.buildOutsideSeal) {
      if (!row.declared) {
        failures.push({
          site: row.writer,
          missingRecordTypes: [],
          reason: "decision-build-outside-seal",
        });
      }
    }
  }

  const threadsWithModuleLoad = new Set((meta?.moduleLoads ?? []).map(observedThread));
  const missingLoadThreads = new Set<string>();
  for (const item of observations) {
    if (item.kind !== "sign") continue;
    const resolvedOwner = ownerOf(item);
    if (!isSealDecisionSite(resolvedOwner.owner)) {
      // An answer exists only while sealDecision runs, so its signature cannot be another place's.
      if (item.decisionWriter) {
        failures.push({
          site: seenWhere(item),
          missingRecordTypes: item.recordType ? [item.recordType] : [],
          reason: "decision-writer-owner-mismatch",
        });
      }
      continue;
    }
    const thread = observedThread(item);
    if (item.pid !== undefined && !threadsWithModuleLoad.has(thread) && !missingLoadThreads.has(thread)) {
      missingLoadThreads.add(thread);
      failures.push({
        site: `pid:${thread}:${seenWhere(item)}`,
        missingRecordTypes: [],
        reason: "proxy-module-load-missing",
      });
    }
    if (isDecisionWriterUnknown(item)) {
      failures.push({
        site: seenWhere(item),
        missingRecordTypes: item.recordType ? [item.recordType] : [],
        reason: "decision-writer-unknown",
      });
    }
  }

  const productSigns = productSignsOf(root, observations);
  const fixtureSigns = fixtureSignsOf(observations);
  const unknownSigns = unknownOwnerSignsOf(observations);

  for (const item of observations.filter((row) => row.kind === "sign" || (row.kind === "verify" && row.ok === true))) {
    if (item.distUnmapped) {
      failures.push({
        site: `${item.distUnmapped.file}:${item.distUnmapped.line}:${item.distUnmapped.column}`,
        missingRecordTypes: [],
        reason: "dist-position-unmapped",
      });
    }
  }

  for (const item of observations) {
    if (item.algorithm === "unknown" || item.algorithm === "") {
      if (allowsUnknownMlDsaSelfTestVerify(item, allowedMissing)) continue;
      failures.push({
        site: seenWhere(item),
        missingRecordTypes: item.recordType ? [item.recordType] : [],
        reason: "algorithm-unknown",
      });
    }
  }

  for (const sign of unknownSigns) {
    failures.push({
      site: seenWhere(sign),
      missingRecordTypes: [],
      reason: "signature-owner-unknown",
    });
  }

  for (const sign of productSigns) {
    const scannedSite = scannedFor(root, sign, scanned);
    if (!scannedSite) {
      failures.push({
        site: seenWhere(sign),
        missingRecordTypes: sign.recordType ? [sign.recordType] : [],
        reason: "product-signature-site-not-scanned",
      });
    }
    if (!sign.recordType) {
      failures.push({
        site: scannedSite ? siteKey(scannedSite) : seenWhere(sign),
        missingRecordTypes: [],
        reason: "unclassified-signature",
      });
    } else if (isSealDecisionSite(ownerOf(sign).owner)) {
      const dw = sign.decisionWriter;
      if (!dw || dw.kind !== "product" || !matchesDecisionWriterRule(sign.recordType, dw.writer, dw.hasResultOf)) {
        failures.push({
          site: `${seenWhere(sign)} writer=${dw?.kind === "product" ? dw.writer : "none"} resultOf=${dw?.kind === "product" ? String(dw.hasResultOf) : "none"}`,
          missingRecordTypes: [sign.recordType],
          reason: "decision-writer-mismatch",
        });
      }
    }
  }

  const productSignDigests = new Set(productSigns.map(digestKey));
  const productSignIndex = lookupIndex(productSigns, lookup);
  const usedReviewed = new Set<ReviewedVerifierAmbiguity>();
  for (const verify of productVerifiesOf(observations)) {
    if (!productSignDigests.has(digestKey(verify))) continue;
    const candidates = candidatesForVerify(productSigns, verify, productSignIndex);
    const settled = settleRecordType(verify, candidates, reviewed);
    if (settled.mismatch) {
      failures.push({
        site: `${seenWhere(verify)} own=${verifierOwnRecordType(verify) ?? "none"} candidate=${settled.candidateTypes.join(",")}`,
        missingRecordTypes: settled.candidateTypes,
        reason: "verifier-record-type-mismatch",
      });
      continue;
    }
    if (settled.ambiguous) {
      if (settled.reviewed) {
        usedReviewed.add(settled.reviewed);
        continue;
      }
      failures.push({
        site: `${seenWhere(verify)} types=${settled.candidateTypes.join(",")}`,
        missingRecordTypes: settled.candidateTypes,
        reason: "verifier-record-type-ambiguous",
      });
      continue;
    }
    if (!settled.recordType && !verifierOwnRecordType(verify)) {
      failures.push({
        site: seenWhere(verify),
        missingRecordTypes: [],
        reason: "unclassified-verification",
      });
    }
  }
  for (const entry of reviewed) {
    if (entry.reason.trim() === "") {
      failures.push({
        site: `${entry.module}:${entry.line}:${entry.column}:${entry.function}:${entry.candidateTypes.join(",")}`,
        missingRecordTypes: [...entry.candidateTypes],
        reason: "reviewed-verifier-ambiguity-empty-reason",
      });
    }
    if (!usedReviewed.has(entry)) {
      failures.push({
        site: `${entry.module}:${entry.line}:${entry.column}:${entry.function}:${entry.candidateTypes.join(",")}`,
        missingRecordTypes: [...entry.candidateTypes],
        reason: "reviewed-verifier-ambiguity-unused",
      });
    }
  }

  const observed = matrixFromObservations(observations, scanned, root, reviewed, lookup);
  const observedByType = new Map(observed.map((row) => [row.recordType, row]));
  const matrixByType = new Map(matrix.map((row) => [row.recordType, row]));

  for (const row of matrix) {
    if (!STATUSES.has(row.status)) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "unknown-status" });
    }
    if (REVIEWED_POLICY[row.recordType] !== row.policy) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "policy-mismatch" });
    }
    if (row.status === "hybrid required" && !hybridRefusalPresent(root, row.recordType)) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "hybrid-required-unbacked" });
    }
    const seen = observedByType.get(row.recordType);
    if (!seen) {
      if (!allowedMissing.has(row.recordType)) {
        failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "matrix-row-not-observed" });
      }
      continue;
    }
    if (row.algorithm !== seen.algorithm) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "algorithm-mismatch" });
    }
    if (row.status !== seen.status && !(allowedMissing.has(row.recordType) && row.status === "PQ-only probe")) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "status-mismatch" });
    }
    if (row.reason !== seen.reason) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "reason-mismatch" });
    }
    if (row.policy !== seen.policy) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "policy-mismatch" });
    }
    if ((row.verifierReason ?? null) !== (seen.verifierReason ?? null)) {
      const elevatedReasonAllowed =
        elevatedReasonTypes.has(row.recordType) &&
        seen.verifiers.length === 0 &&
        (row.verifierReason ?? null) === null &&
        (seen.verifierReason ?? null) === "no-successful-product-verify-observed";
      if (!elevatedReasonAllowed) {
        failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "verifier-reason-mismatch" });
      }
    }
    const expectedNa = NA_VERIFIER_REASONS[row.recordType];
    if (expectedNa && seen.verifiers.length > 0) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "na-verifier-reason-stale" });
    }
    const matrixSites = new Set(row.sites.map(siteKey));
    const observedSites = new Set(seen.sites.map(siteKey));
    for (const id of observedSites) {
      if (!matrixSites.has(id)) {
        failures.push({ site: id, missingRecordTypes: [row.recordType], reason: "observed-site-missing-from-matrix" });
      }
    }
    for (const id of matrixSites) {
      if (!observedSites.has(id) && !allowedMissing.has(row.recordType)) {
        failures.push({ site: id, missingRecordTypes: [row.recordType], reason: "matrix-site-not-observed" });
      }
      if (!scannedIds.has(id)) {
        failures.push({ site: id, missingRecordTypes: [row.recordType], reason: "matrix-site-not-a-signing-call" });
      }
    }
    const matrixVerifiers = new Set(row.verifiers.map(verifierKey));
    const observedVerifiers = new Set(seen.verifiers.map(verifierKey));
    if (row.verifiers.length === 0) {
      if (!row.verifierReason) {
        failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "na-verifier-without-reason" });
      }
      if (expectedNa && row.verifierReason !== expectedNa) {
        failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "na-verifier-reason-mismatch" });
      }
    }
    for (const verifier of row.verifiers) {
      if (!observedVerifiers.has(verifierKey(verifier))) {
        if (allowedElevatedVerifiers.has(`${row.recordType}:${verifierKey(verifier)}`)) continue;
        failures.push({
          site: `${row.recordType}:${verifierKey(verifier)}`,
          missingRecordTypes: [row.recordType],
          reason: "verifier-never-verified-those-bytes",
        });
      }
    }
    for (const verifier of seen.verifiers) {
      if (!matrixVerifiers.has(verifierKey(verifier))) {
        failures.push({
          site: `${row.recordType}:${verifierKey(verifier)}`,
          missingRecordTypes: [row.recordType],
          reason: "observed-verifier-missing-from-matrix",
        });
      }
    }
  }

  for (const row of observed) {
    if (!matrixByType.has(row.recordType) && !allowedMissing.has(row.recordType)) {
      failures.push({ site: row.recordType, missingRecordTypes: [row.recordType], reason: "observed-row-missing-from-matrix" });
    }
  }

  if (matrix.some((row) => row.sites.some((site) => isSealDecisionSite(site)))) {
    for (const rule of DECISION_WRITER_TABLE) {
      if (!observedByType.has(rule.recordType) && !matrixByType.has(rule.recordType) && !allowedMissing.has(rule.recordType)) {
        failures.push({
          site: rule.recordType,
          missingRecordTypes: [rule.recordType],
          reason: "decision-writer-type-not-observed",
        });
      }
    }
  }

  const observedDirect = new Set<string>();
  for (const sign of productSigns) {
    const direct = scannedFor(root, sign, scanned);
    if (direct) observedDirect.add(siteCoord(direct));
  }
  const allowedMissingSites = new Set(
    matrix.filter((row) => allowedMissing.has(row.recordType)).flatMap((row) => row.sites.map(siteCoord)),
  );
  for (const site of scanned) {
    const id = siteCoord(site);
    if (!observedDirect.has(id) && !unreachedIds.has(id) && !allowedMissingSites.has(id)) {
      failures.push({ site: siteKey(site), missingRecordTypes: [], reason: "static-site-unobserved" });
    }
  }
  for (const site of unreached) {
    const id = `${site.path}:${site.line}:${site.column}`;
    if (observedDirect.has(id)) {
      failures.push({ site: id, missingRecordTypes: [], reason: "unreached-site-was-observed" });
    }
    if (!site.reason) {
      failures.push({ site: id, missingRecordTypes: [], reason: "unreached-without-reason" });
    }
  }

  for (const sign of productSigns) {
    if (!sign.recordType) continue;
    const row = matrixByType.get(sign.recordType);
    if (!row) continue;
    const direct = scannedFor(root, sign, scanned);
    if (direct) {
      const id = siteKey(direct);
      const listed = matrix.some((item) => item.sites.some((site) => siteKey(site) === id) && item.recordType === sign.recordType);
      if (!listed && !allowedMissing.has(sign.recordType)) {
        failures.push({ site: id, missingRecordTypes: [sign.recordType], reason: "signature-record-type-differs-from-matrix" });
      }
    }
  }

  return {
    ok: failures.length === 0,
    failures,
    counts: {
      product: productSigns.length,
      fixture: fixtureSigns.length,
      ownerUnknown: unknownSigns.length,
    },
  };
}

export function checkSigningCoverage(root: string, matrix: readonly SigningCoverageRow[], observations: readonly Observation[] = []): CoverageResult {
  return checkObservedCoverage(root, matrix, observations);
}
