/**
 * Known differences between a non-elevated observation and an elevated
 * runner. On an elevated runner, only these record type – module –
 * function combinations may be missing, and only for the reason named
 * here.
 */
export type EnvironmentDifference = {
  recordType: string;
  module: string;
  function: string;
  reason: string;
};

export const ENVIRONMENT_DIFFERENCES: readonly EnvironmentDifference[] = [
  {
    recordType: "witness-checkpoint",
    module: "packages/proxy/src/verify-ledger.ts",
    function: "tailStatement",
    reason: "elevated-runner-cli-refuses-this-checkout",
  },
  {
    recordType: "witness-checkpoint",
    module: "packages/proxy/src/verify-ledger.ts",
    function: "checkpointRowVerifies",
    reason: "elevated-runner-cli-refuses-this-checkout",
  },
  {
    recordType: "witness-checkpoint",
    module: "packages/proxy/src/verify-ledger.ts",
    function: "checkpointEpochStatement",
    reason: "elevated-runner-cli-refuses-this-checkout",
  },
  {
    recordType: "witness-checkpoint",
    module: "packages/body/src/witness.ts",
    function: "checkpointMatchesListenKey",
    reason: "elevated-runner-cli-refuses-this-checkout",
  },
  {
    recordType: "init-local-agent-jwt",
    module: "packages/body/src/auth.ts",
    function: "<anonymous>",
    reason: "elevated-runner-cli-refuses-this-checkout",
  },
];

export function environmentVerifierKey(recordType: string, module: string, fn: string): string {
  return `${recordType}:${module}:${fn}`;
}

export function allowedMissingElevatedVerifiers(elevated: boolean): Set<string> {
  if (!elevated) return new Set();
  return new Set(
    ENVIRONMENT_DIFFERENCES.map((item) => environmentVerifierKey(item.recordType, item.module, item.function)),
  );
}

export function elevatedReasonRecordTypes(elevated: boolean): Set<string> {
  if (!elevated) return new Set();
  return new Set(ENVIRONMENT_DIFFERENCES.map((item) => item.recordType));
}
