export { ARGUMENTS_TOO_DEEP, CALL_UNRECORDABLE, createProxy, LedgerDenyUnrecorded, MAX_NESTING, MAX_TOOL_NAME_BYTES, NotRun, TOOL_NAME_TOO_LONG } from "./proxy.ts";
export { clearProcessHalted, isProcessHalted, isProxyHalted, makeHaltSwitch, markProcessHalted, nameHaltSwitch, persistHaltedSwitch, switchState } from "./process-halt.ts";
export { CANONICAL_HASH, effectDescriptor, sha256Canonical } from "./hash.ts";
export { CLASSIC_PROFILE, fitsProfile, policyHashUnder } from "./signing-profile.ts";
export type {
  AppendedDecision,
  DecisionBuild,
  DecisionBuildContext,
  DecisionClaims,
  DecisionEntry,
  SigningProfile,
} from "./signing-profile.ts";
export { isTakeUp } from "./take-up.ts";
export { samePublicKey, thirdPartyAcceptsKeyType, thirdPartyReceiptRejection } from "./third-party.ts";
export { loadPolicy, TERMINAL_CONTROL_CLASS, DISPLAY_ESCAPE_CLASS, terminalText, terminalLines } from "./policy.ts";
export type { PolicyParseOptions } from "./policy.ts";
export { appendLine, laterSyncName, makeDir, makeDirs, openOnlyName, syncName, writeSynced } from "./append-line.ts";
export { laterWhenLetGo, whenLetGo } from "./file-in-use.ts";
export { appendDurable, FileLedger, isUnsettled, MemoryLedger, readLedgerTail, requireSettled, settleTail, lockHolderAlive, lockState, lockBeatOf, assertLedgerOpen } from "./ledger.ts";
export { indexCoverage, listPieceFiles } from "./ledger-manifest.ts";
// One reader for ledger lines, so the body's readers leave out a line with a
// repeated member name the same way the proxy's do, and count it.
export {
  ledgerLineVerdict,
  revokedIdOf,
  readLedgerLines,
  readLines,
  repeatedMemberDocument,
  repeatedMemberLine,
  unreadLinesSegment,
} from "./ledger-lines.ts";
export type { LedgerLines, LedgerLineVerdict } from "./ledger-lines.ts";
export { readLedgerTailLines } from "./jsonl-tail.ts";
export { CheckedInputsLog } from "./inputs.ts";
export { explain } from "./explain.ts";
export { unlabelledDownstreamNames } from "./tool-labels.ts";
export { appendTaintClearLine } from "./session-taint.ts";
export {
  approvalArgsBound,
  approvalDispatchArgs,
  approvePending,
  approvalsLogFor,
  createApprovalBudgetGuard,
  enqueueApprovalCommand,
  approvalRowsOf,
  loadApprovalsFromDir,
  loadApprovalLinesFromDir,
} from "./approvals.ts";
export {
  assertApprovalBindingLines,
  loadDecisionRefsFromDir,
  loadDecisionRequestHashesFromDir,
  loadSignedForwardedHashesFromDir,
  signedHoldsFromDir,
  loadEffectsFromDir,
  loadReconcileLedgerFromDir,
  parseCardCsv,
  parseChannelJsonl,
  reconcile,
} from "./reconcile.ts";
export { tenantKey } from "./tenant.ts";
// The body writes checkpoints and signs its own effect attestations. Both were
// reached through a relative path into this package, which only exists inside
// this repository: a published body would have imported a file that is not there.
// The disk seam is public for the same reason: a caller that drives the body
// through this package must be able to inject a full disk into the very
// instance the proxy uses. The append open is public for the same reason.
// Deep imports are not in the exports map.
export { diskProbe } from "./disk.ts";
export { ledgerOpen } from "./ledger.ts";
export { checkpointsPath, readCheckpointFile } from "./checkpoints.ts";
export { signEffectAttestation } from "./ledger.ts";
export { spokenReason } from "./spoken-reason.ts";
export {
  CANARY_CHECK_BOUND_MS,
  CANARY_FILE,
  CANARY_FINDING,
  CANARY_SHAPES,
  activeCanaryValue,
  addCanary,
  CanaryStoreError,
  haltForCanary,
  listCanaries,
  loadActiveCanaries,
  matchCanary,
  readCanaryFile,
  retireCanary,
  writeCanaryFile,
} from "./canary.ts";
export type { CanaryListRow, CanaryMatch, CanaryNeedle, CanaryShape, StoredCanary } from "./canary.ts";
export { OPERATOR_REMOVED_DIR, operatorRemovalMark } from "./operator-removal-sync.ts";
export type { ApprovalRow, ApproveResult } from "./approvals.ts";
export type { CardCsvOpts, ChannelRow, ReconcileReport } from "./reconcile.ts";
export type { FileLedgerOpts, LedgerCounts, LedgerSigningOpts, LockHolder } from "./ledger.ts";
export type { ApprovalSignature, ControlSignature, OperatorRemovalInput, RevokeInput } from "./types.ts";
export type {
  EffectSigner,
  ExplainChain,
  ExplainPair,
  ExplainFinding,
  ExplainOpts,
  ExplainResult,
  ExplainTrustRoot,
  ExplainWarning,
  ExtractWindow,
  Ledger,
  LedgerEffect,
  MediaContent,
  Policy,
  PolicyDecision,
  Principal,
  ProxyDeps,
  RecordSigner,
  ResultContent,
  TextContent,
  ToolCall,
  ToolResult,
  WitnessClass,
} from "./types.ts";

export { withLedgerCut } from "./ledger-cut.ts";
export { ledgerVerifyAcceptsKeyType, readLedgerAtOneMoment, verifyLedger } from "./verify-ledger.ts";
export type {
  LedgerMoment,
  VerifyResult,
  VerifyOptions,
  VerifyTrust,
  VerifyTrustKey,
  VerifyControl,
  VerifyInputs,
  VerifyAnchors,
} from "./verify-ledger.ts";
export { anchorEntryHash, anchorEntryHashSha512, anchorsPath, appendAnchor, isEntryId, readAnchors } from "./anchors.ts";
export type {
  AnchorRoute,
  AnchorRow,
  DigestAnchorRow,
  Sha512AnchorRow,
  Sha512DigestAnchorRow,
  Sha512StatementAnchorRow,
  StatementAnchorRow,
} from "./anchors.ts";
export {
  ALG_EDDSA,
  HASH_SHA256,
  HASH_SHA512,
  checkpointStatement,
  checkpointStatementSha512,
  readIssuerChain,
} from "./signed-statement.ts";
export {
  RECEIPT_ACCEPTANCE,
  RECEIPT_PROOF_HASH,
  RECEIPT_SHA512_PAIR_ACCEPTANCE,
  RECEIPT_SHA512_PROOF_HASH,
  VDS_RFC9162_SHA512,
  decodeCborItem,
  decodeSign1,
  mlDsa87Supported,
  readCcfReceipt,
  verifyCcfReceipt,
  verifyReceipt,
  verifySha512ReceiptPair,
} from "./transparency-receipt.ts";
export type {
  CcfReceiptCheck,
  CcfReceiptRead,
  ReceiptCheck,
  ReceiptPairCheck,
  ReceiptPairHalf,
  ReceiptPairStage,
  ReceiptStage,
  Sha512ReceiptPairInput,
  Sha512ReceiptPairKeys,
} from "./transparency-receipt.ts";
