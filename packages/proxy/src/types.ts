import type { DecisionKind, SignedDecisionRecord } from "@cedulon/core";
import type { EffectRow, SignedEffectExtract } from "@cedulon/effect-extract";

/** Who asked. G2 fills `brain` from JWT `sub` and `scopes` from `scope`. */
export type Principal = {
  brain: string;
  scopes: ReadonlySet<string>;
  /** JWT `iss`. Optional so existing fixtures stay `{ brain, scopes }`. */
  iss?: string;
  /** Explicit JWT `tenant` claim, when the issuer sends one. */
  tenant?: string;
  /** Explicit JWT `org` claim, when the issuer sends one and `tenant` is absent. */
  org?: string;
};

/** Same shape as `@cedulon/mcp-guard` so a later wrap can sit on this type. */
export type ToolCall = {
  name: string;
  arguments: Record<string, unknown>;
};

export type TextContent = { type: "text"; text: string };
export type MediaContent = { type: "image" | "audio"; data: string; mimeType: string; text?: undefined };
export type ResultContent = TextContent | MediaContent;

export function isTextContent(block: ResultContent): block is TextContent {
  return block.type === "text";
}

export function isMediaContent(block: ResultContent): block is MediaContent {
  return block.type === "image" || block.type === "audio";
}

/** Same shape as `@cedulon/mcp-guard`, plus image and audio blocks as MCP tools return them. claimedHash is a side field; it does not enter the ledger or audit. */
export type ToolResult = {
  content: ResultContent[];
  isError: boolean;
  claimedHash?: string;
  /** Adapter-verified downstream extract. Side field: excluded from resultHash and the agent response. */
  effectReceipt?: SignedEffectExtract;
};

export type PolicyDecision = {
  decision: DecisionKind;
  reasonCode: string;
  rule: string | null;
};

export type PolicyEvalCtx = {
  spentTodayMinor?: (currency: string) => number;
};

export type PolicyLimits = {
  ratePerMinute?: number;
  dailyMax?: number;
  diskFreeBytes: number;
};

export type DataClassChoice = "allow" | "mask" | "local" | "block";
export type ResultClassChoice = "allow" | "mask" | "block";

/** Present on a loaded version 2 policy; version 1 leaves the gate off. */
export type DataClassConfig = {
  document: Readonly<Record<string, DataClassChoice>>;
  byTool: Readonly<Record<string, Readonly<Record<string, DataClassChoice>>>>;
  localTools: readonly string[];
  blockedFileTypes: readonly string[];
  scanCharCap?: number;
};

export type ResultClassConfig = {
  document: Readonly<Record<string, ResultClassChoice>>;
  byTool: Readonly<Record<string, Readonly<Record<string, ResultClassChoice>>>>;
};

export type AudioChoice = "allow" | "transcribe" | "withhold";
export type ImageChoice = "allow" | "withhold";

export type TranscriberConfig = {
  command: readonly string[];
  timeoutMs: number;
};

export type MediaConfig = {
  audio?: AudioChoice;
  image?: ImageChoice;
  transcriber?: TranscriberConfig;
};

export type Policy = {
  hash: string;
  approvalTtlMs: number;
  limits: PolicyLimits;
  /** Document-root posture. Absent keeps today's optional `_inputs`. */
  requireInputs?: boolean;
  evaluate(call: ToolCall, principal: Principal, ctx?: PolicyEvalCtx): PolicyDecision;
  /** Spend-rule day bucket. Absent means UTC, the same as `dayOffsetMinutes: 0`. */
  dayOffsetMinutes?: number;
  /** Statement descriptors the spend rule names for each payee, as parsed: what the hash covers. */
  descriptorsByPayee?: Readonly<Record<string, readonly string[]>>;
  rule(id: string | null): { id: string; text: string; spend?: { dailyMaxMinor?: number; dayOffsetMinutes?: number } } | null;
  dataClasses?: DataClassConfig;
  resultClasses?: ResultClassConfig;
  media?: MediaConfig;
  /** Document `scanCharCap`. Results read it even when no `dataClasses` key is set. */
  scanCharCap?: number;
};

export type WitnessClass = "self" | "same-org" | "third-party" | "regulated";

export type EffectAttestation = {
  coseHex: string;
};

export type LedgerEffect = {
  row: EffectRow;
  witnessClass: WitnessClass;
  /** Hash of the normal ToolResult (or thrown payload). Unattested on third-party rows. */
  resultHash?: string;
  /** One-row extract signed at call time. */
  receipt?: SignedEffectExtract;
  /** Signed { ref, effectHash, witnessClass, resultHash } via COSE Sign1. */
  attestation?: EffectAttestation;
};

export type RecordSigner = {
  privateKeyPem: string;
  publicKeyPem: string;
};

export type EffectSigner = {
  privateKeyPem: string;
  publicKeyPem: string;
};

export type ExtractWindow = {
  startMs: number;
  endMs: number;
};

/**
 * Third implementations (a later obsigna daemon) must be able to sit here.
 * Append is async on purpose: no synchronous-file assumption.
 */
export type Ledger = {
  appendDecision(signed: SignedDecisionRecord): Promise<void>;
  appendDecisionChained(build: (prevRecordHash: string | null) => SignedDecisionRecord): Promise<void>;
  appendEffect(row: EffectRow, witnessClass?: WitnessClass, resultHash?: string, externalReceipt?: SignedEffectExtract): Promise<void>;
  decisions(): Promise<SignedDecisionRecord[]>;
  effects(): Promise<LedgerEffect[]>;
  lastDecisionHash(): Promise<string | null>;
  exportExtract(window: ExtractWindow, signer: EffectSigner): Promise<SignedEffectExtract>;
};

export type DecisionInputRow = {
  id: string;
  versionHash: string;
  validFromMs: number;
  validUntilMs: number;
  /** Optional provenance. Same idea as memory.put `source`; additive. */
  source?: Record<string, unknown>;
};

/**
 * One halt or resume copied from `halt-history.jsonl`, or a file switch the
 * history does not explain. `line` is the 0-based index of a history line.
 * A switch with no history halt uses `line: -1`, `via: "file"`, and
 * `action: "halt"`. Deleting that switch while a halt window is still open,
 * with no history resume that closes it, uses the same line and via with
 * `action: "resume"`. On a `halt-history-mismatch` deny, `line` is the index
 * sync resumes from, not a history row.
 */
export type ControlInput = {
  action: "halt" | "resume";
  by: string;
  via: "cli" | "http" | "file" | "integrity";
  atMs: number;
  line: number;
  lineHash: string;
  /**
   * Copied as the history line carries it; `verax verify` judges it. Only an
   * HTTP halt or resume made with a passkey assertion has one.
   */
  signature?: ControlSignature;
};

/**
 * The operator's WebAuthn assertion over one halt or resume. The challenge is
 * rebuilt from `purpose` (`verax.halt` or `verax.resume`, from the record's
 * subject) and `prev`, the SHA-256 of the history line before this one
 * (`null` for the first line). A line is appended once, so a signature made
 * for one tail of the history does not fit any later one.
 */
export type ControlSignature = {
  credentialId: string;
  sub: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
  rpId: string;
  prev: string | null;
};

/**
 * One change to `revoked-jti.jsonl` copied into the ledger. `revoke` is a jti
 * that appeared in the file; `unrevoke` is one that was in the ledger's list
 * and is gone from the file, which lets that token in again.
 */
export type RevokeInput = {
  action: "revoke" | "unrevoke";
  jti: string;
  by: string;
  via: "http" | "file";
  atMs: number;
};

/**
 * One change to the `operator-removed` directory copied into the ledger.
 * `remove` is a mark that appeared there; `restore` is one that was in the
 * ledger's list and is gone from the directory, which lets that passkey in
 * again.
 */
export type OperatorRemovalInput = {
  action: "remove" | "restore";
  mark: string;
  by: string;
  via: "file";
  atMs: number;
};

/**
 * The operator's own WebAuthn assertion for one HTTP approval.
 * `authenticatorData`, `clientDataJSON` and `signature` are base64url.
 * The challenge is not stored: it is rebuilt as the hash of a canonical
 * document that names this defer record. `rpId` is the relying party id
 * checked against authenticatorData, so a later read can rebuild rpIdHash
 * without the body's configuration.
 */
export type ApprovalSignature = {
  credentialId: string;
  sub: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
  deferRecordHash: string;
  rpId: string;
};

/**
 * The model a brain's decision was made under. `digest` is the SHA-256
 * Verax last computed for the weights file (when the process started, or
 * when the file's identity, size or timestamps last changed; `verax approve`
 * computes it each time), or null when it did not hash a file. It is never a pinned
 * digest Verax did not compute. `source` is `measured` only when `digest`
 * is that hash. A hosted model, an unpinned file, and a weights file that
 * could not be hashed are
 * `declared` with `digest` null. A model carried from an earlier row when
 * the gate returns nothing is `declared` with `digest` null.
 */
export type DecisionModel = {
  id: string;
  digest: string | null;
  source: "measured" | "declared";
  /** Expected weights SHA-256 when known on a model refusal. */
  expectedDigest?: string;
};

/** What the body knows about one brain's model at the moment of a decision. */
export type ModelIdentity = DecisionModel & { refusal: string | null };

/**
 * Model fields from the signed defer row that matches the decision being
 * approved. A measured digest is pin evidence when a fresh gate cannot read
 * the roster and has neither a manifest nor a persisted pin.
 */
export type ModelPinEvidence = {
  source?: "measured" | "declared";
  digest?: string | null;
};

export type DecisionInputs = {
  principal: { brain: string; scopes: string[]; iss?: string; tenant?: string; org?: string };
  inputs: DecisionInputRow[];
  /** Present only when the roster declares a model for this brain. */
  model?: DecisionModel;
  approver?: {
    id: string;
    via: ApprovalChannel | "proxy";
    resolves: string;
    signature?: ApprovalSignature;
  };
  control?: ControlInput;
  revoke?: RevokeInput;
  operatorRemoval?: OperatorRemovalInput;
  /** Counts and the hash of what was forwarded. Never a value or a masked text. */
  dataClasses?: { masked: Record<string, number>; forwardedHash: string };
  /** Ref of the call whose result this record is about. */
  resultOf?: string;
  /** Counts and the hash of what the agent received. Never a value or transcript text. */
  resultClasses?: {
    masked: Record<string, number>;
    transcribed: number;
    withheld: Record<string, number>;
    returnedHash: string;
  };
};

/** How an operator's approval reached the ledger: a person at `verax approve`, a non-interactive `--from-script` run, or the body's `/api/approve`. */
export type ApprovalChannel = "cli" | "cli-script" | "http";

export type InputsLog = {
  append(ref: string, inputs: DecisionInputs): Promise<void>;
  get(ref: string): Promise<DecisionInputs | null>;
};

export type ResolvedInput = {
  versionHash: string;
  validFromMs: number;
  validUntilMs: number;
};

export type ProxyDeps = {
  policy: Policy;
  recordSigner: RecordSigner;
  effectSigner: EffectSigner;
  ledger: Ledger;
  now: () => number;
  nonce: () => string;
  inner: (
    call: ToolCall,
    principal: Principal,
    ref?: string,
    bound?: ReadonlyArray<{ id: string; versionHash: string }>,
  ) => Promise<ToolResult>;
  inputsLog?: InputsLog;
  resolveInput?: (id: string, principal?: Principal) => Promise<ResolvedInput | null>;
  /** True when the call names another tenant's memory id or decision ref. */
  checkTenantMismatch?: (call: ToolCall, principal: Principal) => Promise<boolean>;
  /**
   * Roster lookup for the brain on this call. Absent, decisions are written
   * exactly as before. A refusal is a signed deny; the tool does not run.
   */
  modelIdentity?: (brain: string, evidence?: ModelPinEvidence) => Promise<ModelIdentity | null>;
};

export type ExplainFinding = {
  code: string | null;
  label: "conditional" | null;
  detail: string | null;
  summary: string;
  notApplicable?: string[];
};

export type ExplainChain = {
  intact: boolean;
  breakAt: string | null;
};

export type ExplainWarning = {
  id: string;
  code: string;
  detail: string;
};

export type ExplainOpts = {
  thirdPartyTrust?: { publicKeyPem: string; party: string; independent: boolean };
  issuerTrust?: { publicKeyPem: string | readonly string[]; source?: "env" | "own-key" };
  extract?: import("@cedulon/effect-extract").SignedEffectExtract | import("@cedulon/x402-adapter").SignedRailExtract;
  inputsLog?: InputsLog;
};

export type ExplainTrustRoot = {
  pinned: boolean;
  issuerMatches: boolean | null;
  source: "env" | "own-key" | null;
};

export type ExplainPair = {
  defer: SignedDecisionRecord | null;
  resolution: SignedDecisionRecord | null;
};

export type ExplainResult = {
  record: SignedDecisionRecord;
  /** The model on the inputs row this record's `inputsHash` names, when that row matches. */
  model?: DecisionModel;
  /**
   * An inputs row for this ref carries a model, and no row matches the signed
   * `inputsHash`. The model on the unmatched row is not this record's.
   */
  modelUnverified?: boolean;
  effect: LedgerEffect | null;
  pair?: ExplainPair;
  finding: ExplainFinding;
  witnessClass: WitnessClass | null;
  balanced: boolean;
  chain: ExplainChain;
  guarantee: "unconditional" | "conditional";
  warnings: ExplainWarning[];
  trustRoot: ExplainTrustRoot;
  scope?: {
    accountId: string;
    railId: string;
    windowStartMs: number;
    windowEndMs: number;
  };
};
