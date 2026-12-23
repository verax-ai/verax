import { strict as assert } from "node:assert";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { signingCoverageMatrix, type SigningCoverageRow } from "../packages/body/src/signing-coverage.ts";
import { checkObservedCoverage } from "./signing-observe-check.ts";
import type { Observation } from "./signing-observe-capture.ts";
import { allowedMissingRecordTypes } from "./signing-observe-runtime.ts";
import { isSealDecisionSite } from "./signing-observe-site.ts";
import { defaultDecisionWriterFor } from "./signing-observe-writers.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const ELEVATED_MISSING_VERIFIERS = [
  { recordType: "witness-checkpoint", module: "packages/proxy/src/verify-ledger.ts", function: "tailStatement" },
  { recordType: "witness-checkpoint", module: "packages/proxy/src/verify-ledger.ts", function: "checkpointRowVerifies" },
  { recordType: "witness-checkpoint", module: "packages/proxy/src/verify-ledger.ts", function: "checkpointEpochStatement" },
  { recordType: "witness-checkpoint", module: "packages/body/src/witness.ts", function: "checkpointMatchesListenKey" },
  { recordType: "init-local-agent-jwt", module: "packages/body/src/auth.ts", function: "<anonymous>" },
] as const;

function observation(partial: Partial<Observation> & Pick<Observation, "kind" | "recordType">): Observation {
  const site = partial.site ?? { path: "packages/proxy/src/proxy.ts", line: 382, column: 22, function: "writeRecord" };
  const owner = partial.owner !== undefined ? partial.owner : site;
  const ownerKind = partial.ownerKind ?? "product";
  const decisionWriter =
    partial.decisionWriter !== undefined
      ? partial.decisionWriter
      : partial.kind === "sign" && ownerKind === "product" && isSealDecisionSite(owner)
        ? defaultDecisionWriterFor(partial.recordType)
        : null;
  return {
    primitive: partial.kind === "verify" ? "crypto.verify" : "crypto.sign",
    algorithm: "Ed25519",
    messageDigest: "aa",
    signatureDigest: "bb",
    ok: true,
    site,
    owner,
    ownerKind,
    callers: [],
    product: true,
    bytesRecordType: partial.bytesRecordType !== undefined ? partial.bytesRecordType : partial.recordType,
    classifyHow: "bytes",
    classifyReason: null,
    distUnmapped: null,
    decisionWriter,
    node: "v24.0.0",
    ...partial,
    frames: partial.frames ?? [site],
  };
}

function observationsFromMatrix(matrix: readonly SigningCoverageRow[]): Observation[] {
  const rows: Observation[] = [];
  for (const row of matrix) {
    const algorithms = row.algorithm.split("+");
    const signPairs =
      row.sites.length >= algorithms.length
        ? row.sites.map((site, index) => ({ site, algorithm: algorithms[index % algorithms.length]! }))
        : algorithms.flatMap((algorithm) => row.sites.map((site) => ({ site, algorithm })));
    for (const { site, algorithm } of signPairs) {
      rows.push(
        observation({
          kind: "sign",
          recordType: row.recordType,
          algorithm,
          messageDigest: `msg-${row.recordType}-${algorithm}`,
          signatureDigest: `sig-${row.recordType}-${algorithm}`,
          site: { path: site.path, line: site.line, column: site.column, function: site.function },
        }),
      );
    }
    for (const verifier of row.verifiers) {
      for (const algorithm of algorithms) {
        rows.push(
          observation({
            kind: "verify",
            recordType: row.recordType,
            bytesRecordType: row.recordType,
            algorithm,
            messageDigest: `msg-${row.recordType}-${algorithm}`,
            signatureDigest: `sig-${row.recordType}-${algorithm}`,
            site: { path: verifier.module, line: 1, column: 1, function: verifier.function },
          }),
        );
      }
    }
  }
  return rows;
}

function withoutElevatedVerifiers(observations: Observation[]): Observation[] {
  return observations.filter((item) => {
    if (item.kind !== "verify" || !item.recordType || !item.owner) return true;
    return !ELEVATED_MISSING_VERIFIERS.some(
      (entry) =>
        entry.recordType === item.recordType &&
        entry.module === item.owner?.path &&
        entry.function === item.owner?.function,
    );
  });
}

function check(
  observations: Observation[],
  options: { runtime?: string; elevated?: boolean; matrix?: SigningCoverageRow[] } = {},
) {
  return checkObservedCoverage(
    root,
    options.matrix ?? signingCoverageMatrix(),
    observations,
    undefined,
    undefined,
    "index",
    options.runtime ?? "24.24.0",
    options.elevated ?? false,
  );
}

function reasonsOf(result: ReturnType<typeof checkObservedCoverage>): string[] {
  return result.failures.map((item) => `${item.reason}:${item.site}`);
}

describe("signing observe elevated runner", () => {
  it("matches a synthetic full matrix on a runner that is not elevated", () => {
    const result = check(observationsFromMatrix(signingCoverageMatrix()), { elevated: false });
    assert.equal(result.ok, true, JSON.stringify(result.failures.slice(0, 12), null, 2));
  });

  it("accepts the windows-full missing verifiers and their reasons on an elevated runner", () => {
    const observations = withoutElevatedVerifiers(observationsFromMatrix(signingCoverageMatrix()));
    const result = check(observations, { elevated: true });
    assert.equal(result.ok, true, JSON.stringify(result.failures.slice(0, 12), null, 2));
  });

  it("fails an elevated run that also misses a verifier that is not on the list", () => {
    const observations = withoutElevatedVerifiers(observationsFromMatrix(signingCoverageMatrix())).filter(
      (item) =>
        !(
          item.kind === "verify" &&
          item.recordType === "demo-agent-jwt" &&
          item.owner?.path === "packages/body/src/auth.ts" &&
          item.owner.function === "<anonymous>"
        ),
    );
    const result = check(observations, { elevated: true });
    assert.equal(result.ok, false);
    assert.ok(
      result.failures.some(
        (item) =>
          item.reason === "verifier-never-verified-those-bytes" &&
          item.site === "demo-agent-jwt:packages/body/src/auth.ts:<anonymous>",
      ),
      JSON.stringify(reasonsOf(result)),
    );
  });

  it("fails an elevated run whose verifier reason is not the allowed change from null", () => {
    const matrix = signingCoverageMatrix().map((row) =>
      row.recordType === "witness-checkpoint"
        ? { ...row, verifierReason: "exported-window-extract-not-verified-in-product" }
        : row,
    );
    const observations = withoutElevatedVerifiers(observationsFromMatrix(signingCoverageMatrix()));
    const result = check(observations, { elevated: true, matrix });
    assert.equal(result.ok, false);
    assert.ok(
      result.failures.some(
        (item) => item.reason === "verifier-reason-mismatch" && item.site === "witness-checkpoint",
      ),
      JSON.stringify(reasonsOf(result)),
    );
  });

  it("fails an elevated run that misses a signing site", () => {
    const observations = withoutElevatedVerifiers(observationsFromMatrix(signingCoverageMatrix())).filter(
      (item) =>
        !(
          item.kind === "sign" &&
          item.recordType === "witness-checkpoint" &&
          item.site?.path === "packages/body/src/witness.ts" &&
          item.site.function === "signWindowCheckpoint"
        ),
    );
    const result = check(observations, { elevated: true });
    assert.equal(result.ok, false);
    assert.ok(
      result.failures.some(
        (item) => item.reason === "matrix-site-not-observed" || item.reason === "matrix-row-not-observed",
      ),
      JSON.stringify(reasonsOf(result)),
    );
  });

  it("fails a runner that is not elevated when the listed verifiers are missing", () => {
    const observations = withoutElevatedVerifiers(observationsFromMatrix(signingCoverageMatrix()));
    const result = check(observations, { elevated: false });
    assert.equal(result.ok, false);
    const sites = result.failures
      .filter((item) => item.reason === "verifier-never-verified-those-bytes")
      .map((item) => item.site)
      .sort();
    assert.deepEqual(sites, [
      "init-local-agent-jwt:packages/body/src/auth.ts:<anonymous>",
      "witness-checkpoint:packages/body/src/witness.ts:checkpointMatchesListenKey",
      "witness-checkpoint:packages/proxy/src/verify-ledger.ts:checkpointEpochStatement",
      "witness-checkpoint:packages/proxy/src/verify-ledger.ts:checkpointRowVerifies",
      "witness-checkpoint:packages/proxy/src/verify-ledger.ts:tailStatement",
    ]);
    const reasonSites = result.failures
      .filter((item) => item.reason === "verifier-reason-mismatch")
      .map((item) => item.site)
      .sort();
    // The agent's token is also checked where a person's own setup renews it, on every runner.
    assert.deepEqual(reasonSites, ["witness-checkpoint"]);
    assert.equal(result.failures.length, 6, JSON.stringify(reasonsOf(result)));
  });

  it("on Node 22 and an elevated runner, only the named differences apply", () => {
    const missing = allowedMissingRecordTypes("22.24.0");
    assert.deepEqual([...missing].sort(), ["anchor-receipt-sha512", "pq-mldsa-self-test"]);
    assert.deepEqual([...allowedMissingRecordTypes("24.22.3")], []);
    const observations = withoutElevatedVerifiers(observationsFromMatrix(signingCoverageMatrix())).filter(
      (item) => !item.recordType || !missing.has(item.recordType),
    );
    const result = check(observations, { runtime: "22.24.0", elevated: true });
    assert.equal(result.ok, true, JSON.stringify(result.failures.slice(0, 12), null, 2));
  });
});
