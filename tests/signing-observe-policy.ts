/** Reviewed policy token for each record type. */
export const REVIEWED_POLICY: Readonly<Record<string, string>> = {
  "tool-decision": "record-key-always-on",
  "result-decision": "result-classes",
  "approval-expired-deny": "operator-approval",
  "approval-model-refusal": "operator-approval",
  "approval-allow": "operator-approval",
  "approval-taken-up": "operator-approval",
  "halt-resume-control": "halt-resume-control-sync",
  "revoke-control": "revoke-jti-sync",
  "taint-clear-decision": "session-taint-clear",
  "operator-removal-decision": "operator-passkey-removal",
  "effect-extract-receipt": "effect-signer-or-witness-extract-key",
  "outcome-attestation": "effect-signer-or-witness-extract-key",
  "window-extract": "ledger-export-extract",
  "witness-checkpoint": "witness-process",
  "memory-chain-head": "memory-store-record-key",
  "memory-commit": "memory-store-record-key",
  "start-row": "signed-starts-when-record-key-present",
  "memory-integrity-incident": "memory-integrity-halt",
  "model-incident": "model-pin",
  "anchor-receipt-sha512": "anchor-service-sha512-pair",
  "scitt-signed-statement": "scrapi-issuer-chain",
  "anchor-receipt": "anchor-service-or-scrapi",
  "inventory-synthetic-decision": "inventory-self-test",
  "inventory-synthetic-checkpoint": "inventory-self-test",
  "inventory-synthetic-effect-extract": "inventory-self-test",
  "inventory-synthetic-outcome-attestation": "inventory-self-test",
  "init-local-agent-jwt": "init-local-issuer",
  "demo-agent-jwt": "demo-issuer",
  "pq-mldsa-self-test": "crypto-runtime-probe",
  "panel-identity": "panel-identity",
};

export const NA_VERIFIER_REASONS: Readonly<Record<string, string>> = {
  "inventory-synthetic-checkpoint": "inventory-reads-cose-header-algorithm-only",
  "inventory-synthetic-decision": "inventory-reads-cose-header-algorithm-only",
  "inventory-synthetic-outcome-attestation": "inventory-reads-cose-header-algorithm-only",
  "pq-mldsa-self-test": "ephemeral-probe-signature-is-not-kept",
  "window-extract": "exported-window-extract-not-verified-in-product",
};

export const NOT_COVERED_REASONS: Readonly<Record<string, string>> = {
  "init-local-agent-jwt": "development-issuer-outside-hybrid-plan",
  "demo-agent-jwt": "demo-issuer-outside-hybrid-plan",
};

/**
 * hybrid required is allowed only when this path refuses a classic-only record.
 * `hybridRefusalPresent` checks only that `needle` appears in `module`; the
 * proof that `verifySha512ReceiptPair` refuses a classic half without its
 * ML-DSA half is the test `"refuses a classic half without its ML-DSA half"`
 * in `tests/anchor-sha512.test.ts`.
 */
export const HYBRID_REQUIRED_REFUSAL: Readonly<Record<string, { module: string; function: string; needle: string }>> = {
  "anchor-receipt-sha512": {
    module: "packages/proxy/src/transparency-receipt.ts",
    function: "verifySha512ReceiptPair",
    needle: "receipt-not-bytes",
  },
};

/**
 * Reviewed cases where one verification digest belongs to two or more record
 * types and the verification's own classified type cannot settle it. The list
 * starts empty. Each entry names one verifier site, the candidate types, and
 * the reason the case is accepted. An unused entry fails the check.
 */
export type ReviewedVerifierAmbiguity = {
  module: string;
  function: string;
  line: number;
  column: number;
  candidateTypes: readonly string[];
  reason: string;
};

export const REVIEWED_VERIFIER_AMBIGUITIES: readonly ReviewedVerifierAmbiguity[] = [];
