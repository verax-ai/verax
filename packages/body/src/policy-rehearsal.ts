import { lstatSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

import {
  ledgerLineVerdict,
  listPieceFiles,
  loadPolicy,
  sha256Canonical,
  type Policy,
  type PolicyDecision,
  type Principal,
} from "@verax-ai/proxy";

/**
 * Read a ledger and say what a different policy would have decided.
 * The state directory is only read. No tool is called.
 */

export class PolicyRehearsalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyRehearsalError";
  }
}

export const ARGUMENT_REASON = "the rule reads arguments the record does not keep";
const TEXT_REASON = "the policy reads argument text the record does not keep";
const COUNTER_REASON = "the policy's rate or daily limit depends on counters the record does not keep";
const DISK_REASON = "the policy's disk limit depends on free space the record does not keep";
const DEPTH_REASON = "the policy's data-class depth check depends on arguments the record does not keep";
const TIME_REASON = "the record's timestamp is outside -8.64e15..8.64e15";
const SNAPSHOT_REASON = "the recorded policy snapshot is missing or unreadable, so the disk limit cannot be compared";
const TENANT_GATE_REASON =
  "the tenant gate can still refuse memory.get or audit.explain with tenant-mismatch, and it reads arguments the record does not keep";

/** `Date` throws outside this. A record past it is not rehearsable. */
const TIME_LIMIT_MS = 8.64e15;

const RULES_WITHOUT_AN_ID = new Set(["no-rule", "spend-not-wired", "inputs-required"]);

const POLICY_REASONS = new Set([
  "allow",
  "no-rule",
  "scope-missing",
  "approval-required",
  "inputs-required",
  "spend-not-wired",
  "spend-args-invalid",
  "spend-currency",
  "spend-cap",
  "spend-payee",
  "spend-daily",
  "egress-host-missing",
  "egress-blocked",
  "amount-within",
  "amount-above",
  "amount-invalid",
  "amount-currency",
]);

const PROBES: Record<string, unknown>[] = [
  {},
  { amountMinor: 1, currency: "USD", payee: "payee", reference: "ref" },
  { to: "user@example.com" },
];

const HASH_RE = /^[0-9a-f]{64}$/;

export type RehearsalChange = {
  id: string;
  time: string;
  brain: string;
  tool: string;
  from: "allow" | "deny" | "held";
  rule: string | null;
  to: "allow" | "deny" | "held";
  newRule: string | null;
};

export type RehearsalSkip = {
  id: string;
  time: string | null;
  brain: string | null;
  tool: string | null;
  reason: string;
};

export type RehearsalReport = {
  unchanged: number;
  changes: Record<string, number>;
  notRehearsable: Record<string, number>;
  changed: RehearsalChange[];
  skipped: RehearsalSkip[];
  /** Ledger lines left out for a repeated member name; set only when some were. */
  unreadLines?: number;
};

export type RehearseOptions = {
  /** Keep a decision whose timestampMs is at least this instant. */
  notBeforeMs?: number;
  brain?: string;
};

type Verdict = { decision: "allow" | "deny" | "defer"; reasonCode: string; rule: string | null };

type Claims = {
  ref?: unknown;
  subject?: unknown;
  decision?: unknown;
  reasonCode?: unknown;
  timestampMs?: unknown;
  policyHash?: unknown;
  inputsHash?: unknown;
};

type Loaded = { policy: Policy; raw: unknown };

function word(decision: "allow" | "deny" | "defer"): "allow" | "deny" | "held" {
  return decision === "defer" ? "held" : decision;
}

function outsidePolicy(reason: string): string {
  if (reason === "halted") return "a halt is not a policy decision";
  if (reason === "ledger-disk-low") return "a disk refusal depends on free space the record does not keep";
  if (reason === "bearer-revoked" || reason === "bearer-expired" || reason === "revocation-unreadable") {
    return "the caller's token no longer held, which is not a policy decision";
  }
  if (reason === "rate-limited" || reason === "daily-limited") {
    return "a rate or daily refusal depends on counters the record does not keep";
  }
  if (reason === "tenant-mismatch") return "a tenant refusal depends on stored rows the record does not keep";
  if (reason === "approved-by-operator") return "an operator approval is not a policy decision";
  if (reason === "input-invalid" || reason === "input-unreadable") {
    return "the call's declared inputs were refused, and the record does not keep the declaration";
  }
  if (reason === "outcome-unknown") return "an outcome-unknown decision depends on a run mark the record does not keep";
  if (reason === "ref-reuse" || reason === "ref-invalid") {
    return "the decision depends on the ref, which a policy rehearsal does not re-check";
  }
  if (reason === "tool-name-too-long") return "the name of the tool was too long to be kept in the record";
  if (reason === "arguments-too-deep") return "the arguments were nested too deep to be covered by the record";
  if (reason === "call-unrecordable") return "the call held a value that no signed record can cover";
  if (reason === "expired") return "an expiry is the approval clock, not a policy re-evaluation of the call";
  if (reason === "spend-reauth-required") {
    return "a spend re-authorisation depends on an earlier allow, not a new policy verdict";
  }
  if (reason === "operator-halt" || reason === "operator-resume" || reason === "halt-history-mismatch") {
    return "the record is a control event, not a tool call";
  }
  if (reason === "token-revoked" || reason === "revoke-removed") {
    return "the record is a token revocation, not a tool call";
  }
  if (reason === "passkey-removed" || reason === "passkey-removal-undone") {
    return "the record is an operator-removal event, not a tool call";
  }
  if (reason.startsWith("data-class-") || reason.startsWith("file-type-")) {
    return "the record keeps class counts, not the argument text";
  }
  if (reason.startsWith("result-class")) {
    return "the record is about a tool result, and it keeps counts and a hash, not the result text";
  }
  return "the record's reason is not a policy decision, and a rehearsal does not guess what produced it";
}

function argumentTextMatters(policy: Policy, tool: string): boolean {
  const cfg = policy.dataClasses;
  if (!cfg) return false;
  const choices = { ...cfg.document, ...(cfg.byTool[tool] ?? {}) };
  for (const choice of Object.values(choices)) {
    if (choice === "mask" || choice === "block" || choice === "local") return true;
  }
  return cfg.blockedFileTypes.length > 0;
}

/**
 * evaluate() reads arguments for spend, for an egress host, and for an amount
 * condition. Two probes that would take those branches differently mean the
 * verdict depends on argument values. Those values are not on the record, so
 * the verdict is not used. An amount rule can refuse every empty probe the
 * same way, which would hide that dependence, so a tool with one is not rehearsed.
 * When every probe agrees, the verdict does not depend on them.
 */
function probed(policy: Policy, tool: string, principal: Principal): Verdict | "arguments" {
  if (policy.amountTools?.has(tool)) return "arguments";
  let first: PolicyDecision | undefined;
  for (const args of PROBES) {
    const verdict = policy.evaluate({ name: tool, arguments: args }, principal);
    if (!first) {
      first = verdict;
      continue;
    }
    if (verdict.decision !== first.decision || verdict.reasonCode !== first.reasonCode || verdict.rule !== first.rule) {
      return "arguments";
    }
  }
  if (!first || !wordOrNull(first.decision)) return "arguments";
  return { decision: first.decision, reasonCode: first.reasonCode, rule: first.rule };
}

function wordOrNull(decision: string): decision is "allow" | "deny" | "defer" {
  return decision === "allow" || decision === "deny" || decision === "defer";
}

function verdictOf(
  loaded: Loaded,
  tool: string,
  principal: Principal,
  declared: unknown[],
): { ok: true; verdict: Verdict } | { ok: false; reason: string } {
  if (loaded.policy.requireInputs === true && declared.length === 0) {
    return { ok: true, verdict: { decision: "deny", reasonCode: "inputs-required", rule: null } };
  }
  const found = probed(loaded.policy, tool, principal);
  if (found === "arguments") return { ok: false, reason: ARGUMENT_REASON };
  if (found.decision === "allow" || found.decision === "defer") {
    if (loaded.policy.limits.ratePerMinute !== undefined || loaded.policy.limits.dailyMax !== undefined) {
      return { ok: false, reason: COUNTER_REASON };
    }
    if (argumentTextMatters(loaded.policy, tool)) return { ok: false, reason: TEXT_REASON };
  }
  return { ok: true, verdict: found };
}

function oldRuleOf(snapshot: Loaded, tool: string, reasonCode: string): string | null {
  if (RULES_WITHOUT_AN_ID.has(reasonCode)) return null;
  const raw = snapshot.raw;
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rules = (raw as { rules?: unknown }).rules;
  if (!Array.isArray(rules)) return null;
  let found: string | null = null;
  for (const rule of rules) {
    if (rule === null || typeof rule !== "object" || Array.isArray(rule)) continue;
    const rec = rule as { id?: unknown; tool?: unknown };
    if (rec.tool !== tool) continue;
    if (typeof rec.id !== "string" || rec.id === "") return null;
    if (found !== null) return null;
    found = rec.id;
  }
  return found;
}

function brainOf(inputs: Record<string, unknown> | undefined): string | undefined {
  if (!inputs) return undefined;
  const principal = inputs.principal;
  if (principal === null || typeof principal !== "object" || Array.isArray(principal)) return undefined;
  const brain = (principal as { brain?: unknown }).brain;
  return typeof brain === "string" ? brain : undefined;
}

function markerReason(inputs: Record<string, unknown>): string | null {
  if (inputs.control !== undefined) return "the record is a control event, not a tool call";
  if (inputs.revoke !== undefined) return "the record is a token revocation, not a tool call";
  if (inputs.operatorRemoval !== undefined) return "the record is an operator-removal event, not a tool call";
  if (inputs.resultOf !== undefined) {
    return "the record is about a tool result, and it keeps counts and a hash, not the result text";
  }
  if (inputs.takeUp !== undefined) return "the record says that an approval was taken up, not a tool call";
  if (inputs.approver !== undefined) return "an operator approval is not a policy decision";
  return null;
}

function principalOf(inputs: Record<string, unknown>): Principal | string {
  const principal = inputs.principal;
  if (principal === null || typeof principal !== "object" || Array.isArray(principal)) {
    return "the inputs row does not keep a principal";
  }
  const rec = principal as { brain?: unknown; scopes?: unknown; iss?: unknown; tenant?: unknown; org?: unknown };
  if (typeof rec.brain !== "string") return "the inputs row does not keep a brain";
  if (!Array.isArray(rec.scopes) || rec.scopes.some((scope) => typeof scope !== "string")) {
    return "the inputs row does not keep scopes";
  }
  return {
    brain: rec.brain,
    scopes: new Set(rec.scopes),
    ...(typeof rec.iss === "string" ? { iss: rec.iss } : {}),
    ...(typeof rec.tenant === "string" ? { tenant: rec.tenant } : {}),
    ...(typeof rec.org === "string" ? { org: rec.org } : {}),
  };
}

function labelOf(stateDir: string, path: string): string {
  return relative(stateDir, path).replaceAll("\\", "/");
}

function readFile(path: string, label: string): string | null {
  let st;
  try {
    st = lstatSync(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new PolicyRehearsalError(`cannot read ${label}`);
  }
  if (st.isSymbolicLink()) throw new PolicyRehearsalError(`symbolic link: ${label}`);
  if (!st.isFile()) throw new PolicyRehearsalError(`not a file: ${label}`);
  try {
    return readFileSync(path, "utf8");
  } catch {
    throw new PolicyRehearsalError(`cannot read ${label}`);
  }
}

/**
 * The rows of one ledger file. A line with a repeated member name is left out
 * and counted; it still takes its place, so `n` (the row's place among the
 * file's non-empty lines) is what it would have been.
 */
function parseJsonl(text: string, label: string): { rows: { n: number; value: unknown }[]; unread: number } {
  const rows: { n: number; value: unknown }[] = [];
  let unread = 0;
  let n = 0;
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!.trim();
    if (line === "") continue;
    n += 1;
    if (ledgerLineVerdict(line) === "leave-out") {
      unread += 1;
      continue;
    }
    try {
      rows.push({ n, value: JSON.parse(line) as unknown });
    } catch {
      throw new PolicyRehearsalError(`${label}:${i + 1}: not JSON`);
    }
  }
  return { rows, unread };
}

type LedgerRead = {
  decisions: { label: string; line: number; claims: Claims }[];
  inputs: Map<string, Record<string, unknown>>;
  unreadLines: number;
};

function ledgerFiles(stateDir: string): { decisions: { label: string; path: string }[]; inputs: { label: string; path: string }[] } {
  const manifestPath = join(stateDir, "ledger-manifest.json");
  const manifestText = readFile(manifestPath, "ledger-manifest.json");
  if (manifestText === null) {
    return {
      decisions: [{ label: "decisions.jsonl", path: join(stateDir, "decisions.jsonl") }],
      inputs: [{ label: "inputs.jsonl", path: join(stateDir, "inputs.jsonl") }],
    };
  }
  let pieces;
  try {
    pieces = listPieceFiles(stateDir);
  } catch (err) {
    throw new PolicyRehearsalError(err instanceof Error ? err.message : "ledger manifest cannot be read");
  }
  return {
    decisions: pieces.map((piece) => ({ label: labelOf(stateDir, piece.decisions), path: piece.decisions })),
    inputs: pieces.map((piece) => ({ label: labelOf(stateDir, piece.inputs), path: piece.inputs })),
  };
}

function readLedger(stateDir: string): LedgerRead {
  let st;
  try {
    st = lstatSync(stateDir);
  } catch {
    throw new PolicyRehearsalError("cannot read state directory");
  }
  if (st.isSymbolicLink()) throw new PolicyRehearsalError("symbolic link: state directory");
  if (!st.isDirectory()) throw new PolicyRehearsalError("not a directory");
  const files = ledgerFiles(stateDir);
  const decisions: LedgerRead["decisions"] = [];
  let unreadLines = 0;
  let sawDecisionFile = false;
  for (const file of files.decisions) {
    const text = readFile(file.path, file.label);
    if (text === null) {
      if (file.label === "decisions.jsonl") throw new PolicyRehearsalError("no decisions file");
      throw new PolicyRehearsalError(`missing piece: ${file.label}`);
    }
    sawDecisionFile = true;
    const parsed = parseJsonl(text, file.label);
    unreadLines += parsed.unread;
    for (const { n, value: row } of parsed.rows) {
      if (row === null || typeof row !== "object" || Array.isArray(row)) {
        throw new PolicyRehearsalError(`${file.label}:${n}: not a decision`);
      }
      const claims = (row as { claims?: unknown }).claims;
      if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
        throw new PolicyRehearsalError(`${file.label}:${n}: not a decision`);
      }
      decisions.push({ label: file.label, line: n, claims: claims as Claims });
    }
  }
  if (!sawDecisionFile) throw new PolicyRehearsalError("no decisions file");
  const inputs = new Map<string, Record<string, unknown>>();
  for (const file of files.inputs) {
    const text = readFile(file.path, file.label);
    if (text === null) continue;
    const parsed = parseJsonl(text, file.label);
    unreadLines += parsed.unread;
    for (const { value: row } of parsed.rows) {
      if (row === null || typeof row !== "object" || Array.isArray(row)) {
        throw new PolicyRehearsalError(`${file.label}: not an inputs row`);
      }
      const rec = row as { ref?: unknown; inputs?: unknown };
      if (typeof rec.ref !== "string" || rec.inputs === null || typeof rec.inputs !== "object" || Array.isArray(rec.inputs)) {
        throw new PolicyRehearsalError(`${file.label}: not an inputs row`);
      }
      const body = rec.inputs as Record<string, unknown>;
      inputs.set(`${rec.ref}\0${sha256Canonical(body)}`, body);
    }
  }
  return { decisions, inputs, unreadLines };
}

function loadSnapshot(stateDir: string, hash: unknown): Loaded | null {
  if (typeof hash !== "string" || !HASH_RE.test(hash)) return null;
  const path = join(stateDir, "policies", `${hash}.json`);
  const text = readFile(path, `policies/${hash}.json`);
  if (text === null) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(text) as unknown;
  } catch {
    return null;
  }
  try {
    const policy = loadPolicy(raw, { unknownKeys: "ignore" });
    if (policy.hash !== hash) return null;
    return { policy, raw };
  } catch {
    return null;
  }
}

function timeOf(ts: number | null): string | null {
  if (ts === null || Math.abs(ts) > TIME_LIMIT_MS) return null;
  return new Date(ts).toISOString();
}

function sortedCounts(counts: Map<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const key of [...counts.keys()].sort()) out[key] = counts.get(key)!;
  return out;
}

export function rehearsePolicy(stateDir: string, policy: Policy, opts: RehearseOptions = {}): RehearsalReport {
  const ledger = readLedger(stateDir);
  const next: Loaded = { policy, raw: null };
  const snapshots = new Map<string, Loaded | null>();
  const changed: RehearsalChange[] = [];
  const skipped: RehearsalSkip[] = [];
  const pairs = new Map<string, number>();
  let unchanged = 0;

  const snapshotFor = (hash: unknown): Loaded | null => {
    const key = typeof hash === "string" ? hash : "";
    if (snapshots.has(key)) return snapshots.get(key) ?? null;
    const loaded = loadSnapshot(stateDir, hash);
    snapshots.set(key, loaded);
    return loaded;
  };

  for (const row of ledger.decisions) {
    const claims = row.claims;
    const ts = typeof claims.timestampMs === "number" && Number.isFinite(claims.timestampMs) ? claims.timestampMs : null;
    if (opts.notBeforeMs !== undefined && (ts === null || ts < opts.notBeforeMs)) continue;
    const id = typeof claims.ref === "string" && claims.ref !== "" ? claims.ref : `${row.label}:${row.line}`;
    const inputsHash = typeof claims.inputsHash === "string" ? claims.inputsHash : null;
    const inputs = typeof claims.ref === "string" && inputsHash ? ledger.inputs.get(`${claims.ref}\0${inputsHash}`) : undefined;
    if (opts.brain !== undefined && brainOf(inputs) !== opts.brain) continue;

    const skip = (reason: string): void => {
      skipped.push({
        id,
        time: timeOf(ts),
        brain: brainOf(inputs) ?? null,
        tool: typeof claims.subject === "string" ? claims.subject : null,
        reason,
      });
    };

    if (ts === null) {
      skip("the record has no timestamp");
      continue;
    }
    if (Math.abs(ts) > TIME_LIMIT_MS) {
      skip(TIME_REASON);
      continue;
    }
    if (typeof claims.ref !== "string" || claims.ref === "") {
      skip("the record has no ref");
      continue;
    }
    if (inputsHash === null) {
      skip("the record has no inputsHash");
      continue;
    }
    if (!inputs) {
      skip("no inputs row matches the record");
      continue;
    }
    const marked = markerReason(inputs);
    if (marked) {
      skip(marked);
      continue;
    }
    const recordedDecision = typeof claims.decision === "string" ? claims.decision : "";
    const recordedReason = typeof claims.reasonCode === "string" ? claims.reasonCode : "";
    if (!wordOrNull(recordedDecision)) {
      skip("the record's decision is not allow, deny or held");
      continue;
    }
    if (!POLICY_REASONS.has(recordedReason)) {
      skip(outsidePolicy(recordedReason));
      continue;
    }
    if (typeof claims.subject !== "string" || claims.subject === "") {
      skip("the record does not keep a tool name");
      continue;
    }
    const principal = principalOf(inputs);
    if (typeof principal === "string") {
      skip(principal);
      continue;
    }
    if (!Array.isArray(inputs.inputs)) {
      skip("the inputs row does not keep the declared inputs");
      continue;
    }
    // The policy that wrote the record is the one under rehearsal. The
    // decision stands: re-evaluating it would call a rate limit, a missing
    // argument or a depth check "not rehearsable".
    if (typeof claims.policyHash === "string" && claims.policyHash === policy.hash) {
      unchanged += 1;
      continue;
    }
    const rehearsed = verdictOf(next, claims.subject, principal, inputs.inputs);
    if (!rehearsed.ok) {
      skip(rehearsed.reason);
      continue;
    }
    const prior = snapshotFor(claims.policyHash);
    // The proxy checks free space, then argument depth, before any rule
    // (proxy.ts, the disk check and the depth check). Neither value is on
    // the record. When the check would refuse or cannot be reproduced, the
    // rehearsal does not name a rule. A missing snapshot still lets a deny
    // through: the old limit cannot be compared, and that gap is separate.
    if (prior !== null && next.policy.limits.diskFreeBytes > prior.policy.limits.diskFreeBytes) {
      skip(DISK_REASON);
      continue;
    }
    if (next.policy.dataClasses !== undefined) {
      skip(DEPTH_REASON);
      continue;
    }
    const open = rehearsed.verdict.decision === "allow" || rehearsed.verdict.decision === "defer";
    if (
      open &&
      recordedDecision === "deny" &&
      (claims.subject === "memory.get" || claims.subject === "audit.explain")
    ) {
      skip(TENANT_GATE_REASON);
      continue;
    }
    if (open && prior === null) {
      skip(SNAPSHOT_REASON);
      continue;
    }
    const oldRule = prior ? oldRuleOf(prior, claims.subject, recordedReason) : null;
    const from = word(recordedDecision);
    const to = word(rehearsed.verdict.decision);
    if (from === to) {
      unchanged += 1;
      continue;
    }
    const pair = `${from} -> ${to}`;
    pairs.set(pair, (pairs.get(pair) ?? 0) + 1);
    changed.push({
      id,
      time: timeOf(ts)!,
      brain: principal.brain,
      tool: claims.subject,
      from,
      rule: oldRule,
      to,
      newRule: rehearsed.verdict.rule,
    });
  }

  const reasons = new Map<string, number>();
  for (const row of skipped) reasons.set(row.reason, (reasons.get(row.reason) ?? 0) + 1);
  return {
    unchanged,
    changes: sortedCounts(pairs),
    notRehearsable: sortedCounts(reasons),
    changed,
    skipped,
    ...(ledger.unreadLines > 0 ? { unreadLines: ledger.unreadLines } : {}),
  };
}
