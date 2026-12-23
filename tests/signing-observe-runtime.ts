/**
 * Known differences between the Node 24 reference observation and another
 * runtime. A run on that runtime may differ only in these rows, and only
 * in the way named here.
 */
export type RuntimeDifference = {
  runtime: string;
  recordType: string;
  reason: string;
};

export const RUNTIME_DIFFERENCES: readonly RuntimeDifference[] = [
  {
    runtime: "22",
    recordType: "pq-mldsa-self-test",
    reason: "node-22-stops-ml-dsa-at-key-generation",
  },
  {
    runtime: "22",
    recordType: "anchor-receipt-sha512",
    reason: "node-22-lacks-ml-dsa-87-key-type",
  },
];

export function runtimeMajor(version = process.versions.node): string {
  return version.split(".")[0] ?? version;
}

export function allowedMissingRecordTypes(version = process.versions.node): Set<string> {
  const major = runtimeMajor(version);
  return new Set(RUNTIME_DIFFERENCES.filter((item) => item.runtime === major).map((item) => item.recordType));
}
