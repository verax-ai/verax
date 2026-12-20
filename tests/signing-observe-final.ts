import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { signingCoverageMatrix } from "../packages/body/src/signing-coverage.ts";
import { checkObservedCoverage, countVerifierAmbiguities } from "./signing-observe-check.ts";
import { readObservations } from "./signing-observe-io.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dir = process.env.VERAX_SIGNING_OBSERVE_DIR;
if (!dir) {
  console.error("signing-observe: VERAX_SIGNING_OBSERVE_DIR is required");
  process.exit(1);
}
const observations = readObservations(dir);
const result = checkObservedCoverage(root, signingCoverageMatrix(), observations);
const counts = result.counts;
const ambiguities = countVerifierAmbiguities(observations);
const ambiguityLine = `verifier-ambiguity total ${ambiguities.total}, settled-by-own-type ${ambiguities.settledByOwnType}, reviewed ${ambiguities.reviewed}, unresolved ${ambiguities.unresolved}`;
if (!result.ok) {
  console.error(
    `signing-observe: ${result.failures.length} failure(s), ${observations.length} observation(s), product ${counts.product}, fixture ${counts.fixture}, owner-unknown ${counts.ownerUnknown}, ${ambiguityLine}`,
  );
  for (const failure of result.failures.slice(0, 50)) {
    console.error(JSON.stringify({ site: failure.site, missingRecordTypes: failure.missingRecordTypes, reason: failure.reason }));
  }
  process.exit(1);
}
if (counts.ownerUnknown !== 0) {
  console.error(`signing-observe: owner-unknown ${counts.ownerUnknown}`);
  process.exit(1);
}
console.log(
  `signing-observe: ${observations.length} observation(s), product ${counts.product}, fixture ${counts.fixture}, owner-unknown ${counts.ownerUnknown}, ${ambiguityLine}, matrix matches`,
);
