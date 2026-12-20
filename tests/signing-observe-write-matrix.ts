import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { findDirectSigningCalls } from "./signing-coverage-scan.ts";
import { matrixFromObservations } from "./signing-observe-check.ts";
import { readObservations } from "./signing-observe-io.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dir = process.env.VERAX_SIGNING_OBSERVE_DIR;
if (!dir) {
  console.error("signing-observe: VERAX_SIGNING_OBSERVE_DIR is required");
  process.exit(1);
}
const observations = readObservations(dir);
if (observations.some((item) => item.algorithm === "unknown" || item.algorithm === "")) {
  console.error("signing-observe: algorithm-unknown");
  process.exit(1);
}
const rows = matrixFromObservations(observations, findDirectSigningCalls(root), root).map((row) => ({
  recordType: row.recordType,
  sites: row.sites,
  verifiers: row.verifiers,
  verifierReason: row.verifierReason,
  algorithm: row.algorithm,
  status: row.status,
  reason: row.reason,
  policy: row.policy,
}));

const body = `/**
 * Signing coverage matrix for the cryptographic inventory.
 * One row per record type Verax signs. sites[] names every observed direct
 * signing call as path:line:column plus the enclosing function. verifiers[]
 * names every product function that successfully verified that record type.
 * Line and column numbers are 1-based.
 */
export type SigningCoverageStatus = "classic only" | "hybrid optional" | "hybrid required" | "PQ-only probe" | "not covered";

export type SigningCoverageSite = {
  path: string;
  line: number;
  column: number;
  function: string;
};

export type SigningCoverageVerifier = {
  module: string;
  function: string;
};

export type SigningCoverageRow = {
  recordType: string;
  sites: SigningCoverageSite[];
  verifiers: SigningCoverageVerifier[];
  verifierReason: string | null;
  algorithm: string;
  status: SigningCoverageStatus;
  reason: string | null;
  policy: string;
};

export const SIGNING_COVERAGE: readonly SigningCoverageRow[] = ${JSON.stringify(rows, null, 2)};

export function signingCoverageMatrix(): SigningCoverageRow[] {
  return SIGNING_COVERAGE.map((row) => ({
    ...row,
    sites: row.sites.map((site) => ({ ...site })),
    verifiers: row.verifiers.map((verifier) => ({ ...verifier })),
  }));
}
`;

writeFileSync(join(root, "packages", "body", "src", "signing-coverage.ts"), body);
console.log(`wrote ${rows.length} row(s) from ${observations.length} observation(s)`);
