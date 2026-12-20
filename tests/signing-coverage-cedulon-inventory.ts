/**
 * Reviewed Cedulon signer inventory, pinned to the installed package versions.
 * A new sign/issue export, a new Signer.sign member, or a version change fails
 * the coverage test until this table is updated.
 */
export type CedulonInventoryKind = "classic-signer" | "hybrid-signer" | "pq-signer" | "not-a-signer";

export type CedulonInventoryEntry = {
  packageName: string;
  exportName: string;
  kind: CedulonInventoryKind;
  reason: string | null;
};

export const CEDULON_PINNED_VERSIONS: Readonly<Record<string, string>> = {
  "@cedulon/audit": "0.24.0",
  "@cedulon/checkpoint": "0.24.0",
  "@cedulon/core": "0.24.0",
  "@cedulon/cose": "0.24.0",
  "@cedulon/effect-extract": "0.24.0",
  "@cedulon/manifest": "0.24.0",
  "@cedulon/receipts": "0.24.0",
  "@cedulon/x402-adapter": "0.24.0",
};

export const CEDULON_SIGNER_INVENTORY: readonly CedulonInventoryEntry[] = [
  { packageName: "@cedulon/checkpoint", exportName: "signCheckpoint", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/checkpoint", exportName: "signHybridCheckpoint", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/core", exportName: "issueDecisionToken", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/core", exportName: "signDecisionRecord", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/core", exportName: "signDecisionToken", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/core", exportName: "signHybridDecisionRecord", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/cose", exportName: "PqSigner.sign", kind: "pq-signer", reason: null },
  { packageName: "@cedulon/cose", exportName: "Signer.sign", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/cose", exportName: "signCoseSign1", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/cose", exportName: "signCoseSign1WithHeader", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/cose", exportName: "signPqCoseSign1", kind: "pq-signer", reason: null },
  { packageName: "@cedulon/cose", exportName: "signPqExtractSign1", kind: "pq-signer", reason: null },
  { packageName: "@cedulon/effect-extract", exportName: "signEffectExtract", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/effect-extract", exportName: "signHybridEffectExtract", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/manifest", exportName: "signHybridManifest", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/manifest", exportName: "signManifest", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "Signer.sign", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signBlindedReceipt", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signDisclosureRecord", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signDisclosureRecordUnchecked", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signDisputeOpening", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signDisputeOpeningUnchecked", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signErasureRecord", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signErasureRecordUnchecked", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signHybridBlindedReceipt", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signHybridDisputeOpening", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signHybridHolderBlindedReceipt", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signHybridReceipt", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signHybridRecipientRetention", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signReceipt", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signReceiptCose", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signReceiptJson", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signReceiptUnchecked", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/receipts", exportName: "signRecipientRetention", kind: "classic-signer", reason: null },
  { packageName: "@cedulon/x402-adapter", exportName: "signHybridRailExtract", kind: "hybrid-signer", reason: null },
  { packageName: "@cedulon/x402-adapter", exportName: "signRailExtract", kind: "classic-signer", reason: null },
];
