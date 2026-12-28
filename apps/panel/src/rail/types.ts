export type RailDecision = {
  claims: {
    subject: string;
    decision: "allow" | "deny" | "defer";
    reasonCode: string;
    timestampMs: number;
    decider: string;
    ref: string | null;
    requestHash?: string | null;
    policyHash: string;
    effectHash: string | null;
    effectClass?: string | null;
    inputsHash?: string | null;
  };
};

export type RailInputs = {
  principal: { brain: string; scopes: string[]; iss?: string; tenant?: string; org?: string };
  inputs: { id: string; versionHash: string; validFromMs: number; validUntilMs: number }[];
  approver?: { id: string; via?: string; resolves?: string; takeUp?: "recorded" };
  /** On the record that an approval was used: the allow, and the held call it answered. */
  takeUp?: { allow: string; hold: string };
};

export type RailEffect = {
  row: {
    ref: string;
    effectClass: string;
    effectHash: string;
    timestampMs: number;
    actor?: string;
  };
  witnessClass?: string;
  receipt?: unknown;
  attestation?: unknown;
};

export type PolicyRule = {
  id: string;
  tool: string;
  text: string;
};

export type MissingRule = {
  text: null;
  missing: "historical policy unavailable";
};

export type RailRule = PolicyRule | MissingRule;

export type PolicyDocument = {
  rules?: PolicyRule[];
};

export type PolicyBundle = {
  hash: string;
  document: PolicyDocument;
};

export type RailFinding = {
  code: string | null;
  label: string | null;
  summary?: string;
};

export type RailWarning = {
  id: string;
  code: string;
  detail?: string;
};

export type PendingApproval = {
  ref: string;
  requestHash: string;
  subject: string;
  /** A rule holds every held call. Null is a rule that could not be read, not a call without one. */
  ruleText: string | null;
  inputsSummary: { count: number; ids: string[] };
  amount?: unknown;
  payee?: unknown;
  currency?: unknown;
  /** Set by the ledger API after it checks the row against the signed request. */
  bound?: boolean;
  /** Set when that check covered the agent's name. Read it through `heldRowsOf`: only the answer around the row says whose word it is. */
  principalBound?: boolean;
  args?: Record<string, unknown>;
  expiresAtMs: number;
  /** `closed` is this page's word and never the ledger's: it no longer waits, and how it ended has not been read yet. */
  status: "pending" | "approved" | "expired" | "closed";
  brain: string;
  allowRef?: string;
};

export type RailAction = {
  record: RailDecision;
  effect: RailEffect | null;
  rule: RailRule | null;
  finding: RailFinding | null;
  guarantee?: "unconditional" | "conditional";
  warnings?: RailWarning[];
  witnessClass?: string | null;
  inputs?: RailInputs | null;
  inputsBound?: boolean;
  trustRoot?: { pinned: boolean; issuerMatches: boolean | null; source: "env" | "own-key" | null };
};

/** One agent's day, as /api/agents answers it. */
export type AgentRow = {
  brain: string;
  decisions: number;
  allowed: number;
  denied: number;
  deferred: number;
  pending: number;
  lastMs: number | null;
  roster: { state: string; label: string; group: string | null } | null;
};

export type AgentsAnswer = {
  fromMs: number;
  toMs: number;
  agents: AgentRow[];
  unattributed: number;
  /** Every decision of the window, those of no known agent too. Absent from a body before 0.14.0. */
  totals?: { allowed: number; denied: number; deferred: number };
  ledgerUnreadLines?: number;
};

/** What a re-audit hands back to the screen that asked for one. */
export type RailContestResult = {
  reAuditedAt?: number;
  finding?: RailFinding;
  guarantee?: "unconditional" | "conditional";
  warnings?: RailWarning[];
  witnessClass?: string | null;
  trustRoot?: { pinned: boolean; issuerMatches: boolean | null; source: "env" | "own-key" | null };
  pair?: {
    defer: { decision: string; reasonCode: string } | null;
    resolution: { decision: string; reasonCode: string } | null;
  };
  error?: string;
};
