/**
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

export const SIGNING_COVERAGE: readonly SigningCoverageRow[] = [
  {
    "recordType": "anchor-receipt",
    "sites": [
      {
        "path": "packages/anchor-service/src/receipt.ts",
        "line": 72,
        "column": 21,
        "function": "issueReceipt"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/transparency-receipt.ts",
        "function": "verifyCoseSignature"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "anchor-service-or-scrapi"
  },
  {
    "recordType": "anchor-receipt-sha512",
    "sites": [
      {
        "path": "packages/anchor-service/src/receipt.ts",
        "line": 101,
        "column": 21,
        "function": "issueReceiptPair"
      },
      {
        "path": "packages/anchor-service/src/receipt.ts",
        "line": 111,
        "column": 23,
        "function": "issueReceiptPair"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/transparency-receipt.ts",
        "function": "verifySha512ReceiptPair"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519+ML-DSA-87",
    "status": "hybrid required",
    "reason": null,
    "policy": "anchor-service-sha512-pair"
  },
  {
    "recordType": "approval-allow",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "explain"
      },
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "verifiedAllowsOf"
      },
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "verifyRecordUnderRecordKeys"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "operator-approval"
  },
  {
    "recordType": "approval-expired-deny",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "explain"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "operator-approval"
  },
  {
    "recordType": "approval-model-refusal",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "operator-approval"
  },
  {
    "recordType": "approval-taken-up",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "explain"
      },
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "verifyRecordUnderRecordKeys"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "operator-approval"
  },
  {
    "recordType": "demo-agent-jwt",
    "sites": [
      {
        "path": "packages/body/src/demo.ts",
        "line": 187,
        "column": 6,
        "function": "mintToken"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/auth.ts",
        "function": "<anonymous>"
      }
    ],
    "verifierReason": null,
    "algorithm": "ES256",
    "status": "not covered",
    "reason": "demo-issuer-outside-hybrid-plan",
    "policy": "demo-issuer"
  },
  {
    "recordType": "effect-extract-receipt",
    "sites": [
      {
        "path": "packages/proxy/src/ledger.ts",
        "line": 681,
        "column": 19,
        "function": "signedEffectFields"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/witness.ts",
        "function": "answerMatchesListenKey"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "effectSignatureCoversRow"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "effect-signer-or-witness-extract-key"
  },
  {
    "recordType": "halt-resume-control",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "verifyRecordUnderRecordKeys"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "halt-resume-control-sync"
  },
  {
    "recordType": "init-local-agent-jwt",
    "sites": [
      {
        "path": "packages/body/src/init-local.ts",
        "line": 238,
        "column": 6,
        "function": "signLocalAgentToken"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/auth.ts",
        "function": "<anonymous>"
      },
      {
        "module": "packages/body/src/local-token.ts",
        "function": "careForToken"
      }
    ],
    "verifierReason": null,
    "algorithm": "ES256",
    "status": "not covered",
    "reason": "development-issuer-outside-hybrid-plan",
    "policy": "init-local-issuer"
  },
  {
    "recordType": "inventory-synthetic-checkpoint",
    "sites": [
      {
        "path": "packages/body/src/crypto-inventory.ts",
        "line": 512,
        "column": 24,
        "function": "syntheticRows"
      }
    ],
    "verifiers": [],
    "verifierReason": "inventory-reads-cose-header-algorithm-only",
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "inventory-self-test"
  },
  {
    "recordType": "inventory-synthetic-decision",
    "sites": [
      {
        "path": "packages/body/src/crypto-inventory.ts",
        "line": 511,
        "column": 22,
        "function": "syntheticRows"
      }
    ],
    "verifiers": [],
    "verifierReason": "inventory-reads-cose-header-algorithm-only",
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "inventory-self-test"
  },
  {
    "recordType": "inventory-synthetic-effect-extract",
    "sites": [
      {
        "path": "packages/proxy/src/ledger.ts",
        "line": 681,
        "column": 19,
        "function": "signedEffectFields"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/crypto-inventory.ts",
        "function": "syntheticRows"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "inventory-self-test"
  },
  {
    "recordType": "inventory-synthetic-outcome-attestation",
    "sites": [
      {
        "path": "packages/proxy/src/ledger.ts",
        "line": 703,
        "column": 24,
        "function": "signedEffectFields"
      }
    ],
    "verifiers": [],
    "verifierReason": "inventory-reads-cose-header-algorithm-only",
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "inventory-self-test"
  },
  {
    "recordType": "memory-chain-head",
    "sites": [
      {
        "path": "packages/body/src/memory-store.ts",
        "line": 293,
        "column": 10,
        "function": "rawSign"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/memory-store.ts",
        "function": "verifyPayload"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "memory-store-record-key"
  },
  {
    "recordType": "memory-commit",
    "sites": [
      {
        "path": "packages/body/src/memory-store.ts",
        "line": 293,
        "column": 10,
        "function": "rawSign"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/memory-store.ts",
        "function": "verifyPayload"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "memory-store-record-key"
  },
  {
    "recordType": "memory-integrity-incident",
    "sites": [
      {
        "path": "packages/body/src/incidents.ts",
        "line": 147,
        "column": 15,
        "function": "signIncident"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/incidents.ts",
        "function": "isUsableStoredEnvelope"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "memory-integrity-halt"
  },
  {
    "recordType": "model-incident",
    "sites": [
      {
        "path": "packages/body/src/model-incident.ts",
        "line": 117,
        "column": 15,
        "function": "raiseModelIncident"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/model-incident.ts",
        "function": "signatureOf"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "model-pin"
  },
  {
    "recordType": "operator-removal-decision",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "operator-passkey-removal"
  },
  {
    "recordType": "outcome-attestation",
    "sites": [
      {
        "path": "packages/proxy/src/ledger.ts",
        "line": 703,
        "column": 24,
        "function": "signedEffectFields"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/witness.ts",
        "function": "answerMatchesListenKey"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "effectSignatureCoversRow"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "effect-signer-or-witness-extract-key"
  },
  {
    "recordType": "panel-identity",
    "sites": [
      {
        "path": "packages/body/src/panel-identity.ts",
        "line": 51,
        "column": 10,
        "function": "signPanelIdentity"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/panel-identity.ts",
        "function": "panelIdentityHolds"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "panel-identity"
  },
  {
    "recordType": "pq-mldsa-self-test",
    "sites": [
      {
        "path": "packages/body/src/crypto-inventory.ts",
        "line": 318,
        "column": 34,
        "function": "probeSign"
      }
    ],
    "verifiers": [],
    "verifierReason": "ephemeral-probe-signature-is-not-kept",
    "algorithm": "ML-DSA-87",
    "status": "PQ-only probe",
    "reason": null,
    "policy": "crypto-runtime-probe"
  },
  {
    "recordType": "result-decision",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "explain"
      },
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "verifyRecordUnderRecordKeys"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "result-classes"
  },
  {
    "recordType": "revoke-control",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "revoke-jti-sync"
  },
  {
    "recordType": "scitt-signed-statement",
    "sites": [
      {
        "path": "packages/proxy/src/signed-statement.ts",
        "line": 127,
        "column": 36,
        "function": "writeCheckpointStatement"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/signed-statement.ts",
        "function": "readStatement"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "scrapi-issuer-chain"
  },
  {
    "recordType": "start-row",
    "sites": [
      {
        "path": "packages/body/src/heartbeat.ts",
        "line": 125,
        "column": 17,
        "function": "recordBodyStart"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/heartbeat.ts",
        "function": "signedVerifies"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "signed-starts-when-record-key-present"
  },
  {
    "recordType": "taint-clear-decision",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "session-taint-clear"
  },
  {
    "recordType": "tool-decision",
    "sites": [
      {
        "path": "packages/proxy/src/signing-profile.ts",
        "line": 128,
        "column": 18,
        "function": "sealDecision"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/approve-cli.ts",
        "function": "<anonymous>"
      },
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "explain"
      },
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "verifiedAllowsOf"
      },
      {
        "module": "packages/proxy/src/explain.ts",
        "function": "verifyRecordUnderRecordKeys"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "verifyLedgerUnchecked"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "record-key-always-on"
  },
  {
    "recordType": "window-extract",
    "sites": [
      {
        "path": "packages/proxy/src/ledger.ts",
        "line": 2796,
        "column": 10,
        "function": "signWindow"
      }
    ],
    "verifiers": [],
    "verifierReason": "exported-window-extract-not-verified-in-product",
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "ledger-export-extract"
  },
  {
    "recordType": "witness-checkpoint",
    "sites": [
      {
        "path": "packages/body/src/witness.ts",
        "line": 630,
        "column": 33,
        "function": "signWindowCheckpoint"
      }
    ],
    "verifiers": [
      {
        "module": "packages/body/src/witness.ts",
        "function": "checkpointMatchesListenKey"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "checkpointEpochStatement"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "checkpointRowVerifies"
      },
      {
        "module": "packages/proxy/src/verify-ledger.ts",
        "function": "tailStatement"
      }
    ],
    "verifierReason": null,
    "algorithm": "Ed25519",
    "status": "classic only",
    "reason": null,
    "policy": "witness-process"
  }
];

export function signingCoverageMatrix(): SigningCoverageRow[] {
  return SIGNING_COVERAGE.map((row) => ({
    ...row,
    sites: row.sites.map((site) => ({ ...site })),
    verifiers: row.verifiers.map((verifier) => ({ ...verifier })),
  }));
}
