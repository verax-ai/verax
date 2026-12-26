import { CANARY_FINDING, haltForCanary, loadActiveCanaries, markCanaryHalted, matchCanary, writeCanaryIncident } from "./canary.ts";
import { isProxyHalted, persistHaltedSwitch } from "./process-halt.ts";
import { decisionRecordHash } from "@cedulon/core";
import type { DecisionKind } from "@cedulon/core";
import type { EffectRow } from "@cedulon/effect-extract";
import {
  approvalDispatchArgs,
  approvalDispatchHash,
  approvalHasAllow,
  approvePending,
  approvalsLogFor,
  createApprovalBudgetGuard,
  drainApprovalCommands,
  heldRow,
  lookupHoldResolution,
  signedApprovalDispatch,
  spentTodayMinorOf,
  withResolutionWrite,
} from "./approvals.ts";
import { SerialQueue } from "./serial-queue.ts";
import { diskProbe } from "./disk.ts";
import { markEnded, markStarted, startedWithoutEnd } from "./in-flight-log.ts";
import { effectDescriptor, sha256Canonical } from "./hash.ts";
import { inputsLogFor, inputsMatchingHash } from "./inputs.ts";
import { policyHashUnder, type DecisionClaims, type SigningProfile } from "./signing-profile.ts";
import { modelForDecision } from "./model-record.ts";
import { controlUnchanged, createControlMemory, syncHaltControl } from "./control-sync.ts";
import { createOperatorRemovalMemory, operatorRemovalUnchanged, syncOperatorRemovalControl } from "./operator-removal-sync.ts";
import { createRevokeMemory, revokeUnchanged, syncRevokeControl } from "./revoke-sync.ts";
import {
  countedWork,
  hasPrimaryEffect,
  indexedHoldAmbiguous,
  FileLedger,
  lookupDecisionByRef,
  lookupByRequest,
  lookupResolvedBy,
  noteResolution,
  noteTenantRef,
  type LedgerWriter,
  type ResolutionHit,
} from "./ledger.ts";
import { argumentDepth, gateDataClasses, MAX_ARGUMENT_DEPTH, scanCallMeta } from "./data-classes.ts";
import { gateResultClasses, gateThrownError } from "./result-classes.ts";
import { terminalText } from "./policy.ts";
import {
  applyTaintClearFile,
  createTaintMemory,
  loadTaintFromLedger,
  noteTaintReturn,
  sessionIdOf,
  taintSourceOf,
  type TaintSource,
} from "./session-taint.ts";
import { spokenReason } from "./spoken-reason.ts";
import { resolveToolLabels } from "./tool-labels.ts";
import { tenantKey } from "./tenant.ts";
import { recordTakeUp, takenUp } from "./take-up.ts";
import { isTextContent, type DecisionInputRow, type DecisionInputs, type Ledger, type ModelIdentity, type Principal, type ProxyDeps, type ResolvedInput, type TakeUpInput, type ToolCall, type ToolResult } from "./types.ts";

type SessionMark = { session: string; jti: string; readsUntrusted: true };

function scopedClaimsRef(principal: Principal, raw: string): string {
  if (principal.iss || principal.tenant || principal.org) {
    return `${tenantKey(principal)}:${raw}`;
  }
  return raw;
}

function principalInputs(principal: Principal): DecisionInputs["principal"] {
  return {
    brain: principal.brain,
    scopes: [...principal.scopes].sort(),
    ...(principal.iss ? { iss: principal.iss } : {}),
    ...(principal.tenant ? { tenant: principal.tenant } : {}),
    ...(principal.org ? { org: principal.org } : {}),
  };
}

function sameTenant(
  caller: Principal,
  recorded: { brain: string; iss?: string; tenant?: string; org?: string } | undefined,
): boolean {
  if (!recorded || recorded.brain === "") return false;
  return (
    tenantKey(caller) ===
    tenantKey({
      brain: recorded.brain,
      iss: recorded.iss,
      tenant: recorded.tenant,
      org: recorded.org,
    })
  );
}

/**
 * Thrown by a tool that had to wait for a turn of its own, was told by `refusal` that its call may
 * not run any more, and has done nothing.
 */
export class NotRun extends Error {
  readonly reasonCode: string;
  constructor(reasonCode: string) {
    super(reasonCode);
    this.name = "NotRun";
    this.reasonCode = reasonCode;
  }
}

export class LedgerDenyUnrecorded extends Error {
  readonly reasonCode: string;
  constructor(reasonCode: string, cause?: unknown) {
    super(`ledger-deny-unrecorded:${reasonCode}`);
    this.name = "LedgerDenyUnrecorded";
    this.reasonCode = reasonCode;
    if (cause !== undefined) this.cause = cause;
  }
}

export const REF_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function denied(reasonCode: string, ref: string, call?: ToolCall): ToolResult {
  const spoken = spokenReason(reasonCode);
  if (spoken !== reasonCode) {
    const payload: Record<string, unknown> = { error: spoken };
    if (call && typeof call.arguments.id === "string") {
      payload.id = call.arguments.id;
    }
    return {
      content: [{ type: "text", text: JSON.stringify(payload) }],
      isError: true,
    };
  }
  return {
    content: [{ type: "text", text: `denied:${reasonCode}:${ref}` }],
    isError: true,
  };
}

function deferred(ref: string): ToolResult {
  return {
    content: [{ type: "text", text: `deferred:approval-required:${ref}` }],
    isError: true,
  };
}

function allowedReplay(ref: string): ToolResult {
  return {
    content: [{ type: "text", text: `allowed:${ref}` }],
    isError: false,
  };
}

function threwReplay(ref: string): ToolResult {
  // The tool ran and exploded. That is not a deny — the gate allowed it.
  // `allowed:` would teach a retry library the opposite of the ledger.
  return {
    content: [{ type: "text", text: `threw:${ref}` }],
    isError: true,
  };
}

/** The tool returned. The effect row did not. That is not `:threw`. */
function effectUnrecorded(ref: string): ToolResult {
  return {
    content: [{ type: "text", text: `effect-unrecorded:${ref}` }],
    isError: true,
  };
}

function isEffectUnrecorded(result: ToolResult): boolean {
  return result.content.some((part) => isTextContent(part) && part.text.startsWith("effect-unrecorded:"));
}

async function replayAfterEffect(ledger: Ledger, ref: string): Promise<ToolResult> {
  const primary = (await ledger.effects()).find(
    (e) => e.row.ref === ref && e.row.effectClass !== "duplicate-effect",
  );
  if (primary?.row.effectClass.endsWith(":threw")) {
    return threwReplay(ref);
  }
  if (primary?.row.effectClass.endsWith(":halted")) {
    return denied("not-run-halted", ref);
  }
  return allowedReplay(ref);
}

function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== "object") return value;
  Object.freeze(value);
  if (Array.isArray(value)) {
    for (const item of value) deepFreeze(item);
  } else {
    for (const key of Object.keys(value as object)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
  }
  return value;
}

function thrownPayload(err: unknown): unknown {
  if (err instanceof Error) {
    return { name: err.name, message: err.message };
  }
  return { name: "thrown" };
}

function declaredInputs(
  args: Record<string, unknown>,
): { id: string; versionHash: string; source?: Record<string, unknown> }[] | "invalid" | null {
  if (!Object.prototype.hasOwnProperty.call(args, "_inputs")) return null;
  const raw = args._inputs;
  if (!Array.isArray(raw)) return "invalid";
  const out: { id: string; versionHash: string; source?: Record<string, unknown> }[] = [];
  for (const item of raw) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) return "invalid";
    const rec = item as Record<string, unknown>;
    if (typeof rec.id !== "string" || rec.id === "" || typeof rec.versionHash !== "string" || rec.versionHash === "") {
      return "invalid";
    }
    const row: { id: string; versionHash: string; source?: Record<string, unknown> } = {
      id: rec.id,
      versionHash: rec.versionHash,
    };
    if (rec.source !== undefined) {
      if (rec.source === null || typeof rec.source !== "object" || Array.isArray(rec.source)) {
        return "invalid";
      }
      row.source = rec.source as Record<string, unknown>;
    }
    out.push(row);
  }
  return out;
}

/**
 * A record holds the name twice, as `subject` and as `effectClass`, and its reader takes at most
 * 16,384 bytes. Without a limit here one call with a long name wrote a record nobody could read.
 */
export const MAX_TOOL_NAME_BYTES = 1024;
export const TOOL_NAME_TOO_LONG = "tool-name-too-long";

/**
 * A digest is taken by going down into a value, and so are the copy a tool gets and the checks of
 * others who read the record. Without a limit the depth at which one of them stops is the caller's
 * to choose, and between a signed allow and its effect that leaves a ledger that never verifies.
 */
export const MAX_NESTING = 256;
export const ARGUMENTS_TOO_DEEP = "arguments-too-deep";
/** Arguments or a tool name that have no canonical form: half a character, a number past the range, no object. */
export const CALL_UNRECORDABLE = "call-unrecordable";
const RESULT_UNRECORDABLE = "result-unrecordable";

/** `value` as JSON would carry it, with U+FFFD for half a character. Throws where even that has no form. */
function repaired(value: unknown): unknown {
  const whole = (text: string): string => Buffer.from(text, "utf8").toString("utf8");
  const walk = (at: unknown): unknown => {
    if (typeof at === "string") return whole(at);
    if (Array.isArray(at)) return at.map(walk);
    if (at === null || typeof at !== "object") return at;
    return Object.fromEntries(Object.entries(at).map(([key, item]) => [whole(key), walk(item)]));
  };
  return walk(JSON.parse(JSON.stringify(value)));
}

/** What a tool returned and its digest. The tool has run by now, so this gives both for every value. */
function recordableResult(profile: SigningProfile, returned: unknown, ref: string): { result: ToolResult; resultHash: string } {
  for (const form of [(value: unknown) => value, repaired]) {
    try {
      const result = form(returned) as ToolResult;
      if (Array.isArray(result?.content)) return { result, resultHash: profile.digest(result) };
    } catch {
      // The next form, and after the last one the answer below.
    }
  }
  const result: ToolResult = { content: [{ type: "text", text: `${RESULT_UNRECORDABLE}:${ref}` }], isError: true };
  return { result, resultHash: profile.digest(result) };
}

function readRef(args: Record<string, unknown>): string | "invalid" | null {
  if (!Object.prototype.hasOwnProperty.call(args, "_ref")) return null;
  const raw = args._ref;
  if (typeof raw !== "string" || !REF_RE.test(raw)) return "invalid";
  return raw;
}

/**
 * The input-validity fold a new decision uses. A cited input that is missing,
 * mismatched, outside validFromMs..validUntilMs, or that cannot be looked up is
 * a deny for that reason.
 * An approved retry calls this same function before inner; it does not grow a second copy.
 */
function applyInputValidity(
  inputReason: string | null,
  verdict: { decision: "allow" | "deny" | "defer"; reasonCode: string },
): { decision: "allow" | "deny" | "defer"; reasonCode: string } {
  if (inputReason !== null) return { decision: "deny", reasonCode: inputReason };
  return verdict;
}

function inputIdentityHash(
  rows: readonly { id: string; versionHash: string; source?: Record<string, unknown> }[],
): string {
  return sha256Canonical(
    rows.map((row) => {
      const id: { id: string; versionHash: string; source?: Record<string, unknown> } = {
        id: row.id,
        versionHash: row.versionHash,
      };
      if (row.source !== undefined) id.source = row.source;
      return id;
    }),
  );
}

function toolCallOf(call: ToolCall): ToolCall {
  const args = { ...call.arguments };
  delete args._inputs;
  delete args._ref;
  return { name: call.name, arguments: args };
}

function inputsWithoutSource(inputs: DecisionInputs): DecisionInputs {
  return {
    ...inputs,
    inputs: inputs.inputs.map((row) => ({
      id: row.id,
      versionHash: row.versionHash,
      validFromMs: row.validFromMs,
      validUntilMs: row.validUntilMs,
    })),
  };
}

export function createProxy(deps: ProxyDeps) {
  deps = {
    ...deps,
    policy: {
      ...deps.policy,
      toolLabels: deps.policy.toolLabels ?? {},
      sessionTaint: deps.policy.sessionTaint ?? "hold",
      unlabelledDownstream: deps.policy.unlabelledDownstream ?? "both",
    },
  };
  const inputsLog = deps.inputsLog ?? inputsLogFor(deps.ledger);
  const approvals = approvalsLogFor(deps.ledger);
  const admission = new SerialQueue();
  const controlQueue = new SerialQueue();
  const inFlight = new Map<string, Promise<ToolResult>>();
  /** Holds whose ledger was already searched for a signed expired the resolution map did not name. */
  const expiredSearched = new Set<string>();
  const budgetGuard = createApprovalBudgetGuard({
    policy: deps.policy,
    approvals,
    now: deps.now,
    ledger: deps.ledger,
  });
  (deps.ledger as { effectSigner?: ProxyDeps["effectSigner"] }).effectSigner = deps.effectSigner;
  const ledgerDir = (deps.ledger as unknown as { dir?: unknown }).dir;
  const stateDir = typeof ledgerDir === "string" ? ledgerDir : null;
  // Single writer: after open, the ledger lock is this process. The first
  // sync reads control records once; this snapshot is updated in place.
  const controlMemory = createControlMemory();
  const revokeMemory = createRevokeMemory();
  const operatorRemovalMemory = createOperatorRemovalMemory();
  const taintMemory = createTaintMemory();
  const signedHashByRef = new Map<string, string>();
  // Approval releases that started in this process and never recorded an
  // effect. A ledger with no directory cannot leave a start file, so the
  // next retry of that ref is refused here instead of running the tool again.
  const unrecordedRelease = new Set<string>();
  let controlSyncReported = false;
  if (stateDir === null) {
    process.stderr.write("verax-proxy: halt and disk limits are inactive without a ledger directory\n");
  }

  async function writeRecord(opts: {
    /** The call's snapshot. `requestHash` and `effectHash` were computed with it. */
    profile: SigningProfile;
    decision: DecisionKind;
    reasonCode: string;
    ref: string;
    requestHash: string;
    inputs: DecisionInputs;
    effectHash: string | null;
    subject: string;
    timestampMs: number;
    decider?: string;
    modelView?: ModelIdentity | null;
  }): Promise<ResolutionHit | null> {
    const view = opts.modelView !== undefined
      ? opts.modelView
      : opts.inputs.model === undefined
        ? await deps.modelIdentity?.(opts.inputs.principal.brain) ?? null
        : null;
    const model = modelForDecision(view);
    const inputs = model ? { ...opts.inputs, model } : opts.inputs;
    const profile = opts.profile;
    const inputsHash = profile.digest(inputs);
    const policyHash = policyHashUnder(deps.policy, profile);
    const resolves = opts.inputs.approver?.resolves;
    const writeExpired = opts.reasonCode === "expired" && typeof resolves === "string" && resolves !== "";
    const noteBound = (): void => {
      if (!opts.inputs.approver?.resolves) return;
      const kind =
        opts.reasonCode === "expired" ? "expired" : opts.decision === "allow" ? "allow" : null;
      if (kind) noteResolution(deps.ledger, opts.inputs.approver.resolves, { ref: opts.ref, kind });
    };
    const buildClaims = (): DecisionClaims => ({
      decider: opts.decider ?? "verax-proxy",
      subject: opts.subject,
      requestHash: opts.requestHash,
      policyHash,
      inputsHash,
      decision: opts.decision,
      reasonCode: opts.reasonCode,
      ref: opts.ref,
      effectHash: opts.effectHash,
      // The class of effect this decision names, in this channel's own
      // vocabulary: the call it decided about. An allow must carry one, and
      // a refusal names what it refused, so the audit can hold a decision
      // and an effect row to the same word.
      effectClass: opts.subject,
      timestampMs: opts.timestampMs,
      nonce: opts.ref,
    });
    if (writeExpired) {
      return withResolutionWrite(deps.ledger, async (writer) => {
        const hit = await lookupHoldResolution(deps.ledger, inputsLog, resolves);
        if (hit?.kind === "expired") return hit;
        const appended = await writer.appendDecisionChained(
          profile,
          { ref: opts.ref, inputs, inputsHash, inputsLog },
          buildClaims,
        );
        signedHashByRef.set(opts.ref, appended.recordHash);
        noteBound();
        return null;
      });
    }
    const appended = await deps.ledger.appendDecisionChained(
      profile,
      { ref: opts.ref, inputs, inputsHash, inputsLog },
      buildClaims,
    );
    signedHashByRef.set(opts.ref, appended.recordHash);
    noteBound();
    return null;
  }

  async function writeRecordOrUnrecorded(opts: Parameters<typeof writeRecord>[0]): Promise<ResolutionHit | null> {
    if (diskProbe.failAppend) {
      throw new LedgerDenyUnrecorded("ledger-disk-low");
    }
    try {
      return await writeRecord(opts);
    } catch (err) {
      const { code } = err as NodeJS.ErrnoException;
      if (opts.reasonCode === "ledger-disk-low" || code === "ENOSPC" || code === "EDQUOT") {
        throw new LedgerDenyUnrecorded("ledger-disk-low", err);
      }
      throw err;
    }
  }

  function rateBound(timestampMs: number, wouldCount: boolean): string | null {
    if (!wouldCount) return null;
    const limits = deps.policy.limits;
    if (limits.ratePerMinute === undefined && limits.dailyMax === undefined) return null;
    const counts = countedWork(deps.ledger, timestampMs);
    if (!counts.ok) return "rate-limited";
    if (limits.ratePerMinute !== undefined && counts.minute >= limits.ratePerMinute) return "rate-limited";
    if (limits.dailyMax !== undefined && counts.day >= limits.dailyMax) return "daily-limited";
    return null;
  }

  async function spendReauth(
    profile: SigningProfile,
    requestHash: string,
    inputs: DecisionInputs,
    timestampMs: number,
    subject: string,
  ): Promise<ToolResult> {
    const existingReauth = await lookupByRequest(deps.ledger, "spend-reauth-required", requestHash);
    if (existingReauth) return denied("spend-reauth-required", existingReauth);
    const ref = deps.nonce();
    await writeRecord({
      profile,
      decision: "deny",
      reasonCode: "spend-reauth-required",
      ref,
      requestHash,
      inputs,
      effectHash: null,
      subject,
      timestampMs,
    });
    return denied("spend-reauth-required", ref);
  }

  // The answers of calls that were allowed and did not run, for a retry that waits for one of them.
  const unrun = new WeakSet<ToolResult>();

  // The allow is already on the chain. A halt that lands now must not leave
  // that ref without a primary effect (retry would answer outcome-unknown)
  // and must not leave a start mark for a run that never started.
  async function recordHaltedAfterAllow(
    profile: SigningProfile,
    allowRef: string,
    dispatchedCall: ToolCall,
    principal: Principal,
    effectRecorded?: { ok: boolean },
    reasonCode = "halted",
  ): Promise<ToolResult> {
    const dispatchedHash = profile.digest(effectDescriptor(dispatchedCall.name, dispatchedCall.arguments));
    const row: EffectRow = {
      ref: allowRef,
      effectHash: dispatchedHash,
      effectClass: `${dispatchedCall.name}:halted`,
      timestampMs: deps.now(),
      actor: principal.brain,
    };
    try {
      await deps.ledger.appendEffect(row, "self", profile.digest({ halted: true }));
      if (effectRecorded) effectRecorded.ok = true;
    } catch {
      // Still refuse the run. A missing effect keeps the start mark, so a
      // retry cannot start the tool.
    }
    const answer = denied(reasonCode, allowRef);
    unrun.add(answer);
    return answer;
  }

  function sessionTool(name: string): boolean {
    const labels = resolveToolLabels({
      tool: name,
      policyLabels: deps.policy.toolLabels,
      documentLabels: deps.downstreamLabels,
      downstreamTools: deps.downstreamTools,
      unlabelledDownstream: deps.policy.unlabelledDownstream,
    });
    return labels.readsUntrusted || labels.egress;
  }

  let taintInflight: Promise<void> | null = null;

  async function ensureTaintLoaded(): Promise<void> {
    // Only a labelled call replays taint. A full decisions() read on every
    // memory.get would be a second read beside the control sync, which is
    // counted as one for a run of ordinary calls. The read stays outside the
    // admission queue so an unlabelled call is not held behind it.
    if (taintMemory.loaded) return;
    if (!taintInflight) {
      taintInflight = (async () => {
        try {
          await loadTaintFromLedger({ ledger: deps.ledger, inputsLog, memory: taintMemory });
          taintMemory.loaded = true;
          taintMemory.replayFailed = false;
        } catch {
          // A ledger that cannot be parsed is already fail-closed on the rate
          // and halt paths. Do not throw out of the call, and do not mark the
          // replay loaded: the next labelled call tries again.
          taintMemory.loaded = false;
          taintMemory.replayFailed = true;
        } finally {
          taintInflight = null;
        }
      })();
    }
    await taintInflight;
  }

  async function applySessionClears(): Promise<void> {
    if (stateDir === null || !taintMemory.loaded || taintMemory.replayFailed) return;
    await applyTaintClearFile({
      stateDir,
      now: deps.now,
      nonce: deps.nonce,
      policyHash: (profile: SigningProfile) => policyHashUnder(deps.policy, profile),
      inputsLog,
      ledger: deps.ledger,
      memory: taintMemory,
    });
  }

  async function noteReturnedTaint(ref: string, mark: SessionMark | null): Promise<void> {
    if (!mark) return;
    let sourceRecordId = signedHashByRef.get(ref);
    if (!sourceRecordId) {
      // An approved retry's allow was signed in approvePending, not writeRecord.
      const rec = (await deps.ledger.decisions()).find((d) => d.claims.ref === ref);
      if (!rec) return;
      sourceRecordId = decisionRecordHash(rec);
    }
    noteTaintReturn(taintMemory, mark.session, { sourceRecordId, sourceRef: ref }, mark.jti);
  }

  async function runInner(
    profile: SigningProfile,
    call: ToolCall,
    principal: Principal,
    ref: string,
    effectRecorded: { ok: boolean },
    bound: ReadonlyArray<{ id: string; versionHash: string }>,
    taintMark: SessionMark | null,
    credentialRefusal?: () => string | null,
  ): Promise<ToolResult> {
    const dispatchedName = call.name;
    const dispatchedArgs = deepFreeze(structuredClone(call.arguments));
    // The effect and result digests are the call's: the same snapshot as its allow.
    const dispatchedHash = profile.digest(effectDescriptor(dispatchedName, dispatchedArgs));
    const thrownHash = profile.digest(effectDescriptor(dispatchedName, dispatchedArgs, true));
    const frozenCall: ToolCall = Object.freeze({
      name: dispatchedName,
      arguments: dispatchedArgs,
    });
    let result: ToolResult;
    const refusal = (): string | null =>
      stateDir && isProxyHalted(stateDir) ? "halted" : (credentialRefusal?.() ?? null);
    const refused = refusal();
    if (refused !== null) {
      return recordHaltedAfterAllow(profile, ref, frozenCall, principal, effectRecorded, refused);
    }
    try {
      result = await deps.inner(frozenCall, principal, ref, bound, refusal);
    } catch (err) {
      if (err instanceof NotRun) {
        return recordHaltedAfterAllow(profile, ref, frozenCall, principal, effectRecorded, err.reasonCode);
      }
      const resultHash = profile.digest(repaired(thrownPayload(err)));
      const row = {
        ref,
        effectHash: thrownHash,
        effectClass: `${dispatchedName}:threw`,
        timestampMs: deps.now(),
        actor: principal.brain,
        ...(taintMark ? { receivingSession: { jti: taintMark.jti, sessionId: taintMark.session } } : {}),
      } as EffectRow;
      try {
        await deps.ledger.appendEffect(row, "self", resultHash);
        effectRecorded.ok = true;
      } catch (writeErr) {
        throw writeErr;
      }
      await noteReturnedTaint(ref, taintMark);
      // Without result classes the tool's own error leaves, untouched and not awaited.
      if (!deps.policy.resultClasses && !deps.policy.media) throw err;
      const gated = await gateThrownError(err, dispatchedName, ref, resultHash, principal, {
        profile,
        policy: deps.policy,
        nonce: deps.nonce,
        now: deps.now,
        writeRecord,
      });
      throw gated.error;
    }
    const row = {
      ref,
      effectHash: dispatchedHash,
      effectClass: dispatchedName,
      timestampMs: deps.now(),
      actor: principal.brain,
      ...(taintMark ? { receivingSession: { jti: taintMark.jti, sessionId: taintMark.session } } : {}),
    } as EffectRow;
    const { effectReceipt, ...returned } = result ?? {};
    const { result: normalResult, resultHash } = recordableResult(profile, returned, ref);
    const signedRow = effectReceipt?.body?.effects?.[0];
    const external = effectReceipt?.body?.effects?.length === 1 && signedRow?.ref === ref &&
      signedRow.effectHash === dispatchedHash && signedRow.effectClass === dispatchedName;
    try {
      if (external) await deps.ledger.appendEffect(signedRow!, "third-party", resultHash, effectReceipt);
      else await deps.ledger.appendEffect(row, "self", resultHash);
      effectRecorded.ok = true;
    } catch {
      // The tool already returned. A failed effect write is not a throw of the
      // tool, so this does not record `:threw`. The start mark stays (effectRecorded
      // stays false) and a restart answers outcome-unknown instead of running again.
      return effectUnrecorded(ref);
    }
    await noteReturnedTaint(ref, taintMark);
    return gateResultClasses(normalResult, dispatchedName, ref, resultHash, principal, {
      profile,
      policy: deps.policy,
      nonce: deps.nonce,
      now: deps.now,
      writeRecord,
    });
  }

  /** The cited version of an input, while it holds, or why the call cannot rest on it. */
  async function citedInput(item: { id: string; versionHash: string }, atMs: number, principal: Principal): Promise<ResolvedInput | string> {
    let got: ResolvedInput | null | undefined;
    try {
      got = await deps.resolveInput?.(item.id, principal);
    } catch (err) {
      // It may be as it was. The call is refused, and nothing is said of the input.
      process.stderr.write(`verax-proxy: a cited input could not be looked up: ${terminalText(err instanceof Error ? err.message : String(err))}\n`);
      return "input-unreadable";
    }
    if (!got || got.versionHash !== item.versionHash || got.validFromMs > atMs || got.validUntilMs < atMs) return "input-invalid";
    return got;
  }

  async function resolveInputs(
    call: ToolCall,
    principal: Principal,
    timestampMs: number,
  ): Promise<{ inputs: DecisionInputs; reasonCode: string | null }> {
    const declared = declaredInputs(call.arguments);
    if (declared === "invalid") {
      return {
        inputs: { principal: principalInputs(principal), inputs: [] },
        reasonCode: "input-invalid",
      };
    }
    if (
      deps.policy.requireInputs === true &&
      (declared === null || declared.length === 0)
    ) {
      return {
        inputs: { principal: principalInputs(principal), inputs: [] },
        reasonCode: "inputs-required",
      };
    }
    const rows: DecisionInputRow[] = [];
    if (declared) {
      for (const item of declared) {
        const got = await citedInput(item, timestampMs, principal);
        if (typeof got === "string") {
          return {
            inputs: { principal: principalInputs(principal), inputs: [] },
            reasonCode: got,
          };
        }
        const row: DecisionInputRow = {
          id: item.id,
          versionHash: item.versionHash,
          validFromMs: got.validFromMs,
          validUntilMs: got.validUntilMs,
        };
        if (item.source) row.source = item.source;
        rows.push(row);
      }
    }
    return {
      inputs: { principal: principalInputs(principal), inputs: rows },
      reasonCode: null,
    };
  }

  async function boundInputsReason(
    rows: readonly { id: string; versionHash: string; validFromMs: number; validUntilMs: number }[],
    timestampMs: number,
    principal: Principal,
  ): Promise<string | null> {
    for (const item of rows) {
      if (deps.resolveInput) {
        const got = await citedInput(item, timestampMs, principal);
        if (typeof got === "string") return got;
        continue;
      }
      if (item.validFromMs > timestampMs || item.validUntilMs < timestampMs) return "input-invalid";
    }
    return null;
  }

  async function signedRetryDeny(
    profile: SigningProfile,
    reasonCode: string,
    requestHash: string,
    inputs: DecisionInputs,
    timestampMs: number,
    subject: string,
    scopedRef: string,
  ): Promise<ToolResult> {
    const denyRef = deps.nonce();
    const bound = await writeRecord({
      profile,
      decision: "deny",
      reasonCode,
      ref: denyRef,
      requestHash,
      inputs: {
        ...inputs,
        approver: { id: "verax-proxy", via: "proxy", resolves: scopedRef },
      },
      effectHash: null,
      subject,
      timestampMs,
    });
    if (bound?.kind === "expired") return denied("expired", bound.ref);
    return denied(reasonCode, denyRef);
  }

  type AdmissionPlan =
    | { kind: "done"; result: ToolResult }
    | {
        kind: "run";
        work: Promise<ToolResult>;
        key: string;
        replayRef: string;
        effectRecorded: { ok: boolean };
      }
    | { kind: "wait"; work: Promise<ToolResult>; replayRef: string };

  /** The run with this mark is on record, or it did not start. */
  function unmark(flightKey: string): void {
    if (stateDir !== null) markEnded(stateDir, flightKey);
    else unrecordedRelease.delete(flightKey);
  }

  /** `takeUp` signs that an approval was taken up. Only the release of a held call has one. */
  async function launchInner(
    profile: SigningProfile,
    dispatchedCall: ToolCall,
    principal: Principal,
    allowRef: string,
    flightKey: string,
    bound: ReadonlyArray<{ id: string; versionHash: string }>,
    taintMark: SessionMark | null,
    credentialRefusal: (() => string | null) | undefined,
    takeUp?: () => Promise<void>,
  ): Promise<AdmissionPlan | null> {
    // Written before the tool runs, removed after the effect is recorded. A
    // mark that survives the process is what tells a restarted body that this
    // ref was already started (in-flight-log.ts). An approval release does not
    // run when that mark cannot be written. With no directory the same fact
    // is kept in this process: the ref is recorded before the tool runs and
    // dropped only once the effect row lands.
    if (stateDir !== null) {
      const wrote = markStarted(stateDir, flightKey, dispatchedCall.name);
      if (takeUp && !wrote) return null;
    } else if (takeUp) {
      unrecordedRelease.add(flightKey);
    }
    try {
      await takeUp?.();
    } catch (err) {
      // No record says that the approval was taken up, so the caller may come back for it.
      unmark(flightKey);
      throw err;
    }
    try {
      await deps.ledger.assertWritable?.();
    } catch (err) {
      // The ledger takes no more rows, so the tool does not start. If it takes one more, it says so.
      await recordHaltedAfterAllow(profile, allowRef, dispatchedCall, principal);
      unmark(flightKey);
      throw err;
    }
    const effectRecorded = { ok: false };
    const work = runInner(profile, dispatchedCall, principal, allowRef, effectRecorded, bound, taintMark, credentialRefusal);
    inFlight.set(flightKey, work);
    return { kind: "run", work, key: flightKey, replayRef: allowRef, effectRecorded };
  }

  async function retryPolicyDeny(
    profile: SigningProfile,
    dispatchedCall: ToolCall,
    principal: Principal,
    requestHash: string,
    inputs: DecisionInputs,
    timestampMs: number,
    subject: string,
    scopedRef: string,
  ): Promise<ToolResult | null> {
    let spendCtx: { spentTodayMinor: (currency: string) => number } | undefined;
    if (dispatchedCall.name === "spend") {
      const approvalRows = await approvals.listAll();
      spendCtx = {
        spentTodayMinor: (currency) =>
          spentTodayMinorOf(approvalRows, timestampMs, currency, deps.policy.approvalTtlMs, deps.policy.dayOffsetMinutes ?? 0),
      };
    }
    const verdict = deps.policy.evaluate(dispatchedCall, principal, spendCtx);
    if (verdict.decision !== "deny") return null;
    const denyRef = deps.nonce();
    const bound = await writeRecord({
      profile,
      decision: "deny",
      reasonCode: verdict.reasonCode,
      ref: denyRef,
      requestHash,
      inputs: {
        ...inputs,
        approver: { id: "verax-proxy", via: "proxy", resolves: scopedRef },
      },
      effectHash: null,
      subject,
      timestampMs,
    });
    if (bound?.kind === "expired") return denied("expired", bound.ref);
    return denied(verdict.reasonCode, denyRef);
  }

  async function syncControlRecords(): Promise<void> {
    if (stateDir === null) return;
    // A revocation list that cannot be read must not throw away the halt
    // snapshot too, or every call would read the whole ledger again. It must
    // not keep a passkey removal out of the ledger either, so removal sync
    // runs before revoke.
    let haltSynced = false;
    try {
      if (
        controlUnchanged(stateDir, controlMemory) &&
        revokeUnchanged(stateDir, revokeMemory) &&
        operatorRemovalUnchanged(stateDir, operatorRemovalMemory)
      ) return;
      const run = async (writer: LedgerWriter) => {
        // The snapshots load from one read. Halt runs, then removal, then
        // revoke. Halt writes only halt and resume records, which the
        // removal and revoke replays do not read.
        let read: Promise<Awaited<ReturnType<typeof deps.ledger.decisions>>> | null = null;
        const shared = {
          stateDir,
          now: deps.now,
          nonce: deps.nonce,
          policyHash: (profile: SigningProfile) => policyHashUnder(deps.policy, profile),
          inputsLog,
          decisions: () => (read ??= deps.ledger.decisions()),
          writer,
        };
        await syncHaltControl({ ...shared, memory: controlMemory });
        haltSynced = true;
        await syncOperatorRemovalControl({ ...shared, memory: operatorRemovalMemory });
        await syncRevokeControl({ ...shared, memory: revokeMemory });
      };
      const host = deps.ledger as { exclusive?: <T>(fn: (writer: LedgerWriter) => Promise<T>) => Promise<T> };
      if (typeof host.exclusive === "function") {
        await host.exclusive((writer) => run(writer));
      } else {
        await controlQueue.enqueue(() =>
          run({
            signingProfile: () => deps.ledger.signingProfile(),
            appendDecisionChained: (profile, entry, build) => deps.ledger.appendDecisionChained(profile, entry, build),
            appendEffect: (row, witnessClass, resultHash, externalReceipt) => deps.ledger.appendEffect(row, witnessClass, resultHash, externalReceipt),
          }),
        );
      }
      controlSyncReported = false;
    } catch (err) {
      // An unreadable ledger used to throw out of the call. Leave the snapshot
      // unloaded so the next call reads again, and keep going: the halt switch
      // and the rate limit still fail closed on their own path. One line per
      // failure streak, so the admission retry in the same call does not repeat it.
      // A finished removal sync stays valid after a later revoke failure, and
      // an unfinished one either never loaded or cleared itself, so this catch
      // leaves removal memory alone.
      if (!haltSynced) controlMemory.loaded = false;
      revokeMemory.loaded = false;
      if (controlSyncReported) return;
      controlSyncReported = true;
      const message = (err instanceof Error ? err.message : String(err)).replace(/[\r\n]+/g, " ");
      process.stderr.write(`verax-proxy: control sync failed: ${terminalText(message)}\n`);
    }
  }

  /** True when more than one decision shares this ref and they are not one principal. */
  async function sharedHoldUnproven(heldRef: string): Promise<boolean> {
    // The ref index already records each tenant alias. Reading the decision
    // log here would grow with the ledger on every release.
    const indexed = indexedHoldAmbiguous(deps.ledger, heldRef);
    if (indexed !== null) return indexed;
    const rows = (await deps.ledger.decisions()).filter((d) => d.claims.ref === heldRef);
    if (rows.length <= 1) return false;
    const keys = new Set<string>();
    for (const row of rows) {
      const hash = typeof row.claims.inputsHash === "string" ? row.claims.inputsHash : undefined;
      const inputs = hash ? await inputsMatchingHash(inputsLog, heldRef, hash) : null;
      const recorded = inputs?.principal;
      if (!recorded || recorded.brain === "") return true;
      keys.add(
        tenantKey({
          brain: recorded.brain,
          iss: recorded.iss,
          tenant: recorded.tenant,
          org: recorded.org,
        }),
      );
    }
    return keys.size !== 1;
  }

  return {
    approvals,
    inputsLog,
    syncControlRecords,
    /**
     * `credentialRefusal` names why the caller's credential no longer holds, or is null while it does.
     * It is asked when the call's turn comes: the door looked once, for a whole batch.
     */
    async call(call: ToolCall, principal: Principal, credentialRefusal?: () => string | null): Promise<ToolResult> {
      if (stateDir) {
        // Halt (file or process flag) is checked before the queue can authorize
        // a spend or any other pending tool. approvePending uses the same gate.
        if (!isProxyHalted(stateDir) && deps.ledger instanceof FileLedger) {
          await drainApprovalCommands(
            stateDir,
            async (cmd) => {
              const defer = await lookupDecisionByRef(deps.ledger, cmd.ref);
              if (!defer || defer.decision !== "defer") return { ok: false, reason: "unknown-ref" };
              return await approvePending({
                ledger: deps.ledger,
                now: deps.now,
                nonce: deps.nonce,
                ref: cmd.ref,
                approverId: cmd.approverId,
                // A command with no `via` is an old queue file; treat it as a script, not a person.
                via: cmd.via === "cli" ? "cli" : "cli-script",
                policyHash: defer.policyHash,
                approvals,
                inputsLog,
                budgetGuard,
                ...(deps.modelIdentity ? { modelIdentity: deps.modelIdentity } : {}),
                ...("id" in cmd ? { commandId: cmd.id } : {}),
              });
            },
            deps.ledger,
          );
        }
        await syncControlRecords();
      }
      const args: unknown = call.arguments;
      if (args === null || typeof args !== "object") call = { name: call.name, arguments: {} };
      const dispatched = toolCallOf(call);
      // What a refusal names. Past the limit the name itself is only in `requestHash`.
      const nameTooLong = Buffer.byteLength(call.name, "utf8") > MAX_TOOL_NAME_BYTES;
      const nameless = /\p{Surrogate}/u.test(call.name);
      const subject = nameTooLong ? TOOL_NAME_TOO_LONG : nameless ? CALL_UNRECORDABLE : call.name;
      const depthLimit = deps.policy.dataClasses !== undefined ? MAX_ARGUMENT_DEPTH : MAX_NESTING;
      const tooDeep = argumentDepth(call.arguments, depthLimit) > depthLimit;
      // The call's one snapshot, taken before its first signed digest. Every
      // record this call writes, and its effect and result rows, use it.
      const profile = deps.ledger.signingProfile();
      let requestHash: string;
      /** Why no digest covers this call, or null. The record of its refusal then holds a mark in place of the arguments. */
      let uncovered: string | null = null;
      try {
        if (tooDeep) uncovered = deps.policy.dataClasses ? "data-class-unscanned" : ARGUMENTS_TOO_DEEP;
        else if (args !== call.arguments) uncovered = CALL_UNRECORDABLE;
        // `_inputs` is not in the request's digest, and what it says of a source is in the inputs'.
        else if (Object.hasOwn(call.arguments, "_inputs")) profile.digest(call.arguments._inputs);
        requestHash = uncovered ? "" : profile.digest(dispatched);
      } catch {
        uncovered = CALL_UNRECORDABLE;
        requestHash = "";
      }
      if (uncovered) requestHash = profile.digest({ name: nameless ? subject : call.name, [tooDeep ? "tooDeep" : "unrecordable"]: true });
      const timestampMs = deps.now();
      const resolved = uncovered
        ? { inputs: { principal: principalInputs(principal), inputs: [] }, reasonCode: null }
        : await resolveInputs(call, principal, timestampMs);
      // A class in `_inputs` must not reach disk on the halt or disk-low
      // record. Scan here only to scrub; the deny reason stays 0.7.0's.
      const metaReason = deps.policy.dataClasses
        ? scanCallMeta(call, deps.policy.dataClasses)
        : null;
      const preMetaInputs = metaReason
        ? { principal: principalInputs(principal), inputs: [] }
        : deps.policy.dataClasses
          ? inputsWithoutSource(resolved.inputs)
          : resolved.inputs;
      async function denyIfHalted(): Promise<ToolResult | null> {
        return stateDir && isProxyHalted(stateDir) ? await denyUnrun("halted") : null;
      }
      async function denyUnrun(reasonCode: string): Promise<ToolResult> {
        const ref = deps.nonce();
        await writeRecordOrUnrecorded({
          profile,
          decision: "deny",
          reasonCode,
          ref,
          requestHash,
          inputs: preMetaInputs,
          effectHash: null,
          subject,
          timestampMs,
        });
        return denied(reasonCode, ref);
      }
      async function denyIfCredentialGone(): Promise<ToolResult | null> {
        const reasonCode = credentialRefusal?.() ?? null;
        return reasonCode === null ? null : await denyUnrun(reasonCode);
      }
      async function denyIfDiskLow(): Promise<ToolResult | null> {
        if (!stateDir || diskProbe.freeBytes(stateDir) >= deps.policy.limits.diskFreeBytes) return null;
        return await denyUnrun("ledger-disk-low");
      }
      async function denyIfModelChanged(inputs: DecisionInputs, checked?: ModelIdentity | null): Promise<ToolResult | null> {
        const view = checked !== undefined ? checked : await deps.modelIdentity?.(principal.brain);
        if (!view?.refusal) return null;
        const ref = deps.nonce();
        await writeRecord({
          profile,
          decision: "deny",
          reasonCode: view.refusal,
          ref,
          requestHash,
          inputs,
          effectHash: null,
          subject,
          timestampMs,
          modelView: view,
        });
        return denied(view.refusal, ref);
      }

      async function denyIfCanary(): Promise<ToolResult | null> {
        if (!stateDir) return null;
        const loaded = loadActiveCanaries(stateDir);
        if (!loaded.ok) {
          const ref = deps.nonce();
          await writeRecord({
            profile,
            decision: "deny",
            reasonCode: loaded.reason,
            ref,
            requestHash,
            inputs: { principal: resolved.inputs.principal, inputs: [] },
            effectHash: null,
            subject,
            timestampMs,
          });
          return denied(loaded.reason, ref);
        }
        if (loaded.canaries.length === 0) return null;
        const matched = matchCanary(call.arguments, loaded.canaries, call.name);
        if (matched === null) return null;
        if (matched === "too-wide") {
          const ref = deps.nonce();
          await writeRecord({
            profile,
            decision: "deny",
            reasonCode: "canary-unscanned",
            ref,
            requestHash,
            inputs: { principal: resolved.inputs.principal, inputs: [] },
            effectHash: null,
            subject,
            timestampMs,
          });
          return denied("canary-unscanned", ref);
        }
        const enforcement = deps.policy.canary === "deny" ? "deny" : "halt";
        // The switch goes on before either write. A failed finding or
        // decision record must not leave the agent running.
        if (enforcement === "halt") {
          try {
            haltForCanary(stateDir, timestampMs);
          } catch (err) {
            const message = (err instanceof Error ? err.message : String(err)).replace(/[\r\n]+/g, " ");
            process.stderr.write(`verax-proxy: canary halt: ${terminalText(message)}\n`);
            markCanaryHalted(stateDir);
            persistHaltedSwitch(stateDir);
          }
        }
        let recorded = true;
        const reportWrite = (note: string): void => {
          process.stderr.write(`verax-proxy: ${terminalText(note)}\n`);
          recorded = false;
        };
        try {
          writeCanaryIncident(stateDir, {
            id: matched.id,
            where: matched.where,
            enforcement,
            observedAt: timestampMs,
          });
        } catch (err) {
          const message = (err instanceof Error ? err.message : String(err)).replace(/[\r\n]+/g, " ");
          reportWrite(`canary finding write failed: ${message}`);
        }
        const ref = deps.nonce();
        try {
          await writeRecord({
            profile,
            decision: "deny",
            reasonCode: CANARY_FINDING,
            ref,
            requestHash,
            inputs: {
              principal: resolved.inputs.principal,
              inputs: [],
              canary: { finding: CANARY_FINDING, id: matched.id, where: matched.where },
            },
            effectHash: null,
            subject: matched.subject === call.name ? subject : matched.subject,
            timestampMs,
          });
        } catch (err) {
          const message = (err instanceof Error ? err.message : String(err)).replace(/[\r\n]+/g, " ");
          reportWrite(`canary decision record write failed: ${message}`);
        }
        // The notes name files of the operator. They stay on stderr.
        if (!recorded) throw new Error("canary-unrecorded");
        return denied(CANARY_FINDING, ref);
      }
      {
        const halted = await denyIfHalted();
        if (halted) return halted;
      }
      {
        const full = await denyIfDiskLow();
        if (full) return full;
      }
      const given = readRef(call.arguments);
      const labelled = sessionTool(dispatched.name);
      if (labelled) await ensureTaintLoaded();

      const plan = await admission.enqueue(async (): Promise<AdmissionPlan> => {
        // A halt that landed while this call waited must be on the chain before the deny.
        if (stateDir) await syncControlRecords();
        // The replay already ran outside this queue. The clear file writes, so it stays here.
        if (labelled) await applySessionClears();
        // A call that waited here behind another admission reads the halt flag again,
        // and with it whether its credential and the disk still hold.
        for (const check of [denyIfHalted, denyIfCredentialGone, denyIfDiskLow]) {
          const refused = await check();
          if (refused) return { kind: "done", result: refused };
        }
        {
          const caught = await denyIfCanary();
          if (caught) return { kind: "done", result: caught };
        }
        {
          const refused = await denyIfModelChanged(preMetaInputs);
          if (refused) return { kind: "done", result: refused };
        }
        if (uncovered) {
          const reasonCode = uncovered;
          const ref = deps.nonce();
          await writeRecord({
            profile,
            decision: "deny",
            reasonCode,
            ref,
            requestHash,
            inputs: { principal: principalInputs(principal), inputs: [] },
            effectHash: null,
            subject,
            timestampMs,
          });
          return { kind: "done", result: denied(reasonCode, ref) };
        }
        if (deps.policy.dataClasses) {
          const metaReason = scanCallMeta(call, deps.policy.dataClasses);
          if (metaReason) {
            const ref = deps.nonce();
            await writeRecord({
              profile,
              decision: "deny",
              reasonCode: metaReason,
              ref,
              requestHash,
              inputs: { principal: principalInputs(principal), inputs: [] },
              effectHash: null,
              subject,
              timestampMs,
            });
            return { kind: "done", result: denied(metaReason, ref) };
          }
        }
        if (nameTooLong) {
          const ref = deps.nonce();
          await writeRecord({
            profile,
            decision: "deny",
            reasonCode: TOOL_NAME_TOO_LONG,
            ref,
            requestHash,
            inputs: resolved.inputs,
            effectHash: null,
            subject,
            timestampMs,
          });
          return { kind: "done", result: denied(TOOL_NAME_TOO_LONG, ref) };
        }
        if (given === "invalid") {
          const ref = deps.nonce();
          await writeRecord({
            profile,
            decision: "deny",
            reasonCode: "ref-invalid",
            ref,
            requestHash,
            inputs: resolved.inputs,
            effectHash: null,
            subject,
            timestampMs,
          });
          return { kind: "done", result: denied("ref-invalid", ref) };
        }

        if (typeof given === "string") {
          // Lookup is this caller's tenant key plus the ref they were shown.
          // The approval file and the resolution index use the stored ref:
          // a client `_ref` under an issuer is already that scoped string, and
          // a minted ref is the nonce the operator was shown.
          // This proxy's inputs log, not only the one stashed on the ledger.
          // A caller who passed a separate log would otherwise miss their own
          // hold and be told ref-reuse.
          const existing = await lookupDecisionByRef(deps.ledger, given, tenantKey(principal), inputsLog);
          if (existing) {
            const heldRef = existing.ref;
            if (existing.requestHash !== requestHash) {
              const ref = deps.nonce();
              await writeRecord({
                profile,
                decision: "deny",
                reasonCode: "ref-reuse",
                ref,
                requestHash,
                inputs: resolved.inputs,
                effectHash: null,
                subject: call.name,
                timestampMs,
              });
              return { kind: "done", result: denied("ref-reuse", ref) };
            }
            if (existing.decision === "defer") {
              let snap = await approvals.get(heldRef);
              const boundHit = lookupResolvedBy(deps.ledger, heldRef);
              // The snapshot is the deadline fixed when the hold was written.
              // The signed defer does not carry a TTL. With the snapshot gone,
              // a policy hash that is not the hold's must not lend its
              // approvalTtlMs: a restart with a longer TTL would run a hold
              // whose time had passed. Same policy, same deadline as before.
              const samePolicy = deps.policy.hash === existing.policyHash;
              const allowRef =
                (approvalHasAllow(snap) ? snap!.allowRef : undefined) ??
                (boundHit?.kind === "allow" ? boundHit.ref : undefined);
              const allow = allowRef ? await lookupDecisionByRef(deps.ledger, allowRef) : null;
              const recordedAllow = Boolean(
                allow?.ref && allow.decision === "allow" && allow.reasonCode === "approved-by-operator",
              );
              if (snap?.status === "pending" && allow && recordedAllow && !approvalHasAllow(snap)) {
                // The allow is signed and its row did not follow: the disk
                // refused it, or the process stopped before it. Below, a
                // pending row is a call nobody approved. When the row cannot
                // be written now either, nothing is signed and the call fails.
                await approvals.updateStatus(heldRef, "approved", { allowRef: allow.ref, approvedAtMs: allow.timestampMs });
                snap = await approvals.get(heldRef);
              }
              const rowApproved = snap?.status === "approved" || approvalHasAllow(snap);
              const takeUpOf = (ref: string): TakeUpInput => ({ allow: ref, hold: heldRef });
              // Before the deadline, an approval or an allow still follows the
              // release rules, and a signed expired already bound to a hold
              // that was never approved is the answer. After the deadline
              // nothing runs. A recorded effect is replayed and the approvals
              // row is left as it is, so an approved spend keeps its day. An
              // allow that was taken up in time and has no effect is
              // outcome-unknown, as it was before the deadline. An allow nobody
              // took up, a still-pending hold, or a signed expired already
              // bound to this hold is denied:expired. The tool does not run. A second expired record is written only when none is
              // already bound. Only a pending row with no allow is marked
              // expired; an approved row stays approved and keeps counting.
              const protectedApproval = Boolean(snap) && (rowApproved || recordedAllow);
              const expiresAtMs = snap
                ? snap.expiresAtMs
                : existing.timestampMs + (samePolicy ? deps.policy.approvalTtlMs : 0);
              const pastTtl = (!snap && !samePolicy) || timestampMs > expiresAtMs;
              if (!pastTtl && !protectedApproval && boundHit?.kind === "expired") {
                if (snap?.status === "pending" && !approvalHasAllow(snap)) {
                  await approvals.updateStatus(heldRef, "expired");
                }
                return { kind: "done", result: denied("expired", boundHit.ref) };
              }
              const expireHeld = async (): Promise<AdmissionPlan> => {
                const expireRef = deps.nonce();
                const bound = await writeRecord({
                  profile,
                  decision: "deny",
                  reasonCode: "expired",
                  ref: expireRef,
                  requestHash,
                  inputs: {
                    ...resolved.inputs,
                    approver: { id: "verax-proxy", via: "proxy", resolves: heldRef },
                  },
                  effectHash: null,
                  subject: call.name,
                  timestampMs,
                });
                if (snap?.status === "pending" && !approvalHasAllow(snap)) {
                  await approvals.updateStatus(heldRef, "expired");
                }
                return { kind: "done", result: denied("expired", bound?.kind === "expired" ? bound.ref : expireRef) };
              };
              if (pastTtl) {
                // A recorded effect is what happened: it replays, whatever
                // expired record another writer bound to the hold. A run that
                // started in time and is still going is not expired by a retry
                // that arrives while it runs, and neither is one whose end is
                // not on record. All fall through: the release path below
                // checks the caller, the arguments, the policy and the tool,
                // then replays, hands back a wait plan so this caller waits
                // outside the admission queue, or says that the outcome is
                // unknown. Nothing past the
                // deadline reaches the launch: see the check after the
                // start-mark below.
                // The in-flight map is read before the effect: a run that ends
                // during the effect read is still seen as running, falls
                // through, and its effect is found on the release path.
                const flyingAtArrival = inFlight.has(heldRef);
                const replay = Boolean(
                  recordedAllow && allow?.ref && (await hasPrimaryEffect(deps.ledger, allow.ref)),
                );
                const flying = !replay && recordedAllow && Boolean(allow?.ref) && flyingAtArrival;
                const settle =
                  replay || flying || (recordedAllow && allow !== null && (await takenUp(deps.ledger, profile, takeUpOf(allow.ref))));
                // The resolution map names an allow when the expired decision
                // was appended without going through this proxy's writer. The
                // signed row is still binding: its inputs name this hold.
                // The shape this search exists for is the one 0.12.0 and the
                // operator's late approval leave: the row marked expired next to
                // a signed expired. Only such a row is searched, once per hold
                // once the search has finished, and the hit is noted: a retry,
                // a replay included, must not read every decision. A miss of
                // this search still does not write a second expired record
                // when one is already bound: writeRecord looks the hold up
                // again before it appends. It never runs the tool.
                let expiredRef = boundHit?.kind === "expired" ? boundHit.ref : undefined;
                if (!settle && expiredRef === undefined && snap?.status === "expired" && !expiredSearched.has(heldRef)) {
                  const prior = await deps.ledger.decisions();
                  for (let i = prior.length - 1; i >= 0; i -= 1) {
                    const signed = prior[i];
                    if (!signed || signed.claims.reasonCode !== "expired") continue;
                    const ref = signed.claims.ref;
                    const hash = signed.claims.inputsHash;
                    if (typeof ref !== "string" || typeof hash !== "string") continue;
                    const row = await inputsMatchingHash(inputsLog, ref, hash);
                    if (row?.approver?.resolves === heldRef) {
                      expiredRef = ref;
                      noteResolution(deps.ledger, heldRef, { ref, kind: "expired" });
                      break;
                    }
                  }
                  expiredSearched.add(heldRef);
                }
                if (!settle && expiredRef !== undefined) {
                  if (snap?.status === "pending" && !approvalHasAllow(snap)) {
                    await approvals.updateStatus(heldRef, "expired");
                  }
                  return { kind: "done", result: denied("expired", expiredRef) };
                }
                if (!settle) return await expireHeld();
              }
              // The running policy is not a licence for a hold made under
              // another one. A missing snapshot already expired above, because
              // the new document must not lend its TTL. With the snapshot
              // still here the approval is void: the caller makes a fresh call.
              if (deps.policy.hash !== existing.policyHash) {
                return {
                  kind: "done",
                  result: await signedRetryDeny(
                    profile,
                    "policy-changed",
                    requestHash,
                    resolved.inputs,
                    timestampMs,
                    call.name,
                    heldRef,
                  ),
                };
              }
              if (allow?.ref && allow.decision === "allow" && allow.reasonCode === "approved-by-operator") {
                // The allow has to be this hold: same arguments digest, same
                // policy hash, same tool. A mismatch does not run the tool.
                if (
                  allow.requestHash !== existing.requestHash ||
                  allow.policyHash !== existing.policyHash ||
                  allow.subject !== existing.subject
                ) {
                  return {
                    kind: "done",
                    result: await signedRetryDeny(
                      profile,
                      "hash-mismatch",
                      requestHash,
                      resolved.inputs,
                      timestampMs,
                      call.name,
                      heldRef,
                    ),
                  };
                }
                // The allow's signed inputs, the row its inputsHash names.
                // The ref's last inputs row is not that record.
                const bound =
                  typeof allow.inputsHash === "string"
                    ? await inputsMatchingHash(inputsLog, allow.ref, allow.inputsHash)
                    : null;
                if (bound?.approver?.resolves && bound.approver.resolves !== heldRef) {
                  return { kind: "done", result: deferred(given) };
                }
                // An index row written before 0.8.0 has no inputsHash. Nothing
                // names the hold's principal, so this stays null and every retry
                // is principal-mismatch. Fail closed: the ref's last inputs row
                // is not proof of who held the call.
                const heldInputs =
                  typeof existing.inputsHash === "string"
                    ? await inputsMatchingHash(inputsLog, heldRef, existing.inputsHash)
                    : null;
                // Both principals, or neither release. The allow carries the
                // principal approvePending signed; the hold is the row its own
                // inputsHash names. Two unscoped rows under different keys do
                // not prove which hold that allow resolved. Checked before a
                // replay, so the other brain does not receive the recorded effect.
                if (
                  !sameTenant(principal, heldInputs?.principal) ||
                  !sameTenant(principal, bound?.principal) ||
                  (await sharedHoldUnproven(heldRef))
                ) {
                  return {
                    kind: "done",
                    result: await signedRetryDeny(
                      profile,
                      "principal-mismatch",
                      requestHash,
                      resolved.inputs,
                      timestampMs,
                      call.name,
                      heldRef,
                    ),
                  };
                }
                if (!approvalHasAllow(snap)) {
                  await approvals.updateStatus(heldRef, "approved", {
                    allowRef: allow.ref,
                    approvedAtMs: allow.timestampMs,
                  });
                }
                if (await hasPrimaryEffect(deps.ledger, allow.ref)) {
                  return { kind: "done", result: await replayAfterEffect(deps.ledger, allow.ref) };
                }
                if (allow.subject === "spend") {
                  return {
                    kind: "done",
                    result: await spendReauth(profile, requestHash, resolved.inputs, timestampMs, call.name),
                  };
                }
                const policyDeny = await retryPolicyDeny(
                  profile,
                  dispatched,
                  principal,
                  requestHash,
                  resolved.inputs,
                  timestampMs,
                  call.name,
                  heldRef,
                );
                if (policyDeny) return { kind: "done", result: policyDeny };
                const flying = inFlight.get(heldRef);
                if (flying) return { kind: "wait", work: flying, replayRef: allow.ref };
                // One approval, one run. The effect check above can read "no
                // effect" while a run is still going; that run can land its
                // effect and leave the in-flight map before the check for a
                // run in flight. Look at the effect again here, after both: a
                // run that finished is replayed, not run a second time.
                if (await hasPrimaryEffect(deps.ledger, allow.ref)) {
                  return { kind: "done", result: await replayAfterEffect(deps.ledger, allow.ref) };
                }
                // An approved allow means "the operator said yes", not "it ran",
                // so the first retry after an approval is the first run. The
                // chain says when an approval was taken up, and a mark left on
                // disk, or the in-process record kept when there is no
                // directory, says it of one whose allow is older than those
                // records. A run that started and never finished cannot be run
                // again.
                if (
                  (stateDir !== null && startedWithoutEnd(stateDir, heldRef)) ||
                  (stateDir === null && unrecordedRelease.has(heldRef)) ||
                  (await takenUp(deps.ledger, profile, takeUpOf(allow.ref)))
                ) {
                  const unknownRef = deps.nonce();
                  await writeRecord({
                    profile,
                    decision: "deny",
                    reasonCode: "outcome-unknown",
                    ref: unknownRef,
                    requestHash,
                    inputs: {
                      ...resolved.inputs,
                      approver: { id: "verax-proxy", via: "proxy", resolves: heldRef },
                    },
                    effectHash: null,
                    subject: call.name,
                    timestampMs,
                  });
                  return { kind: "done", result: denied("outcome-unknown", unknownRef) };
                }
                // A retry that arrived after the deadline never launches the
                // tool.
                if (pastTtl) return await expireHeld();
                const declared = declaredInputs(call.arguments);
                if (declared === "invalid") {
                  return {
                    kind: "done",
                    result: await signedRetryDeny(
                      profile,
                      "input-invalid",
                      requestHash,
                      resolved.inputs,
                      timestampMs,
                      call.name,
                      heldRef,
                    ),
                  };
                }
                const boundRows = bound?.inputs ?? [];
                if (declared !== null && inputIdentityHash(declared) !== inputIdentityHash(boundRows)) {
                  return {
                    kind: "done",
                    result: await signedRetryDeny(
                      profile,
                      "inputs-changed",
                      requestHash,
                      resolved.inputs,
                      timestampMs,
                      call.name,
                      heldRef,
                    ),
                  };
                }
                const validityReason = await boundInputsReason(boundRows, timestampMs, principal);
                const gated = applyInputValidity(validityReason, {
                  decision: "allow",
                  reasonCode: "approved-by-operator",
                });
                if (gated.decision !== "allow") {
                  return {
                    kind: "done",
                    result: await signedRetryDeny(
                      profile,
                      gated.reasonCode,
                      requestHash,
                      resolved.inputs,
                      timestampMs,
                      call.name,
                      heldRef,
                    ),
                  };
                }
                if (
                  deps.checkTenantMismatch &&
                  (await deps.checkTenantMismatch(dispatched, principal))
                ) {
                  const denyRef = deps.nonce();
                  await writeRecord({
                    profile,
                    decision: "deny",
                    reasonCode: "tenant-mismatch",
                    ref: denyRef,
                    requestHash,
                    inputs: {
                      ...resolved.inputs,
                      approver: { id: "verax-proxy", via: "proxy", resolves: heldRef },
                    },
                    effectHash: null,
                    subject: call.name,
                    timestampMs,
                  });
                  return { kind: "done", result: denied("tenant-mismatch", denyRef) };
                }
                const toRun = snap
                  ? { name: dispatched.name, arguments: approvalDispatchArgs(snap) }
                  : dispatched;
                // What is sent is what the signed defer committed to, with or
                // without an approvals row: a missing row does not send the raw call.
                const signedDispatch = await signedApprovalDispatch(deps.ledger, inputsLog, heldRef, existing);
                if (
                  signedDispatch === null ||
                  profile.digest({ name: toRun.name, arguments: toRun.arguments }) !== signedDispatch.hash
                ) {
                  return {
                    kind: "done",
                    result: await signedRetryDeny(
                      profile,
                      "hash-mismatch",
                      requestHash,
                      resolved.inputs,
                      timestampMs,
                      call.name,
                      heldRef,
                    ),
                  };
                }
                if (deps.policy.dataClasses) {
                  const classGated = gateDataClasses(dispatched, deps.policy.dataClasses);
                  if (classGated.action === "deny") {
                    return {
                      kind: "done",
                      result: await signedRetryDeny(
                        profile,
                        classGated.reasonCode,
                        requestHash,
                        resolved.inputs,
                        timestampMs,
                        call.name,
                        heldRef,
                      ),
                    };
                  }
                  if (classGated.action === "forward") {
                    const snapHash = snap
                      ? approvalDispatchHash(snap, profile)
                      : profile.digest({ name: dispatched.name, arguments: dispatched.arguments });
                    if (snapHash !== classGated.dataClasses.forwardedHash) {
                      return {
                        kind: "done",
                        result: await signedRetryDeny(
                          profile,
                          "data-class-changed",
                          requestHash,
                          resolved.inputs,
                          timestampMs,
                          call.name,
                          heldRef,
                        ),
                      };
                    }
                  }
                }
                const refused = await denyIfModelChanged(preMetaInputs);
                if (refused) return { kind: "done", result: refused };
                if (stateDir && isProxyHalted(stateDir)) {
                  return {
                    kind: "done",
                    result: await recordHaltedAfterAllow(profile, allow.ref, toRun, principal),
                  };
                }
                const liveJti = typeof principal.jti === "string" && principal.jti.length > 0 ? principal.jti : undefined;
                const liveId = liveJti ? sessionIdOf(principal) : null;
                const taintMark: SessionMark | null =
                  liveId && liveJti && bound?.toolLabels?.readsUntrusted === true
                    ? { session: liveId, jti: liveJti, readsUntrusted: true }
                    : null;
                const started = await launchInner(profile, toRun, principal, allow.ref, heldRef, boundRows, taintMark, credentialRefusal, () =>
                  recordTakeUp({
                    ledger: deps.ledger,
                    inputsLog,
                    profile,
                    policyHash: policyHashUnder(deps.policy, profile),
                    ref: deps.nonce(),
                    principal: principalInputs(principal),
                    takeUp: takeUpOf(allow.ref),
                    session: taintMark?.jti,
                    timestampMs,
                  }),
                );
                if (!started) {
                  return {
                    kind: "done",
                    result: await signedRetryDeny(
                      profile,
                      "in-flight-unwritable",
                      requestHash,
                      resolved.inputs,
                      timestampMs,
                      call.name,
                      heldRef,
                    ),
                  };
                }
                return started;
              }
              if (!snap && !boundHit) {
                // The hold is signed and its row is not there: the disk
                // refused it, or the process stopped before it. Without a row
                // no operator can approve the call, so the call that asks
                // again writes it, with the deadline the hold was given. What
                // is not in the signed inputs is not made up here.
                const signed =
                  typeof existing.inputsHash === "string"
                    ? await inputsMatchingHash(inputsLog, heldRef, existing.inputsHash)
                    : null;
                const gate = gateDataClasses(dispatched, deps.policy.dataClasses);
                if (signed && gate.action !== "deny") {
                  // Under another policy the hold ran out above. This one has
                  // one rule for the tool at most: the one that held the call.
                  const { rule: ruleId } = deps.policy.evaluate(dispatched, principal);
                  const gated = gate.action === "forward" ? gate : undefined;
                  await approvals.append(
                    heldRow({
                      ref: heldRef,
                      requestHash,
                      sent: gated ? { name: dispatched.name, arguments: gated.arguments } : dispatched,
                      gated,
                      ruleId,
                      ruleText: deps.policy.rule(ruleId)?.text ?? null,
                      inputIds: signed.inputs.map((input) => input.id),
                      atMs: existing.timestampMs,
                      ttlMs: deps.policy.approvalTtlMs,
                      brain: signed.principal.brain,
                    }),
                  );
                }
              }
              return { kind: "done", result: deferred(given) };
            }
            if (existing.decision === "deny") {
              return { kind: "done", result: denied(existing.reasonCode, given, call) };
            }
            if (existing.decision === "allow" && existing.ref) {
              if (await hasPrimaryEffect(deps.ledger, existing.ref)) {
                return { kind: "done", result: await replayAfterEffect(deps.ledger, existing.ref) };
              }
              if (existing.subject === "spend") {
                return {
                  kind: "done",
                  result: await spendReauth(profile, requestHash, resolved.inputs, timestampMs, call.name),
                };
              }
              const policyDeny = await retryPolicyDeny(
                profile,
                dispatched,
                principal,
                requestHash,
                resolved.inputs,
                timestampMs,
                call.name,
                heldRef,
              );
              if (policyDeny) return { kind: "done", result: policyDeny };
              const flying = inFlight.get(heldRef);
              if (flying) return { kind: "wait", work: flying, replayRef: existing.ref };
              const denyRef = deps.nonce();
              await writeRecord({
                profile,
                decision: "deny",
                reasonCode: "outcome-unknown",
                ref: denyRef,
                requestHash,
                inputs: {
                  ...resolved.inputs,
                  approver: { id: "verax-proxy", via: "proxy", resolves: heldRef },
                },
                effectHash: null,
                subject: call.name,
                timestampMs,
              });
              return { kind: "done", result: denied("outcome-unknown", denyRef) };
            }
          }
        }

        let spendCtx: { spentTodayMinor: (currency: string) => number } | undefined;
        if (dispatched.name === "spend") {
          const approvalRows = await approvals.listAll();
          spendCtx = {
            spentTodayMinor: (currency) =>
              spentTodayMinorOf(approvalRows, timestampMs, currency, deps.policy.approvalTtlMs, deps.policy.dayOffsetMinutes ?? 0),
          };
        }
        const verdict = deps.policy.evaluate(dispatched, principal, spendCtx);
        const admitted = applyInputValidity(resolved.reasonCode, verdict);
        let reasonCode = admitted.reasonCode;
        let decision = admitted.decision;
        const bound = rateBound(timestampMs, decision === "allow" || decision === "defer");
        if (bound) {
          decision = "deny";
          reasonCode = bound;
        }
        if (
          !bound &&
          (decision === "allow" || decision === "defer") &&
          deps.checkTenantMismatch &&
          (await deps.checkTenantMismatch(dispatched, principal))
        ) {
          // Includes the deliberate audit.explain deny when an inputs line was
          // left out (docs/STATUS.md, repeated member name). This deny is signed.
          decision = "deny";
          reasonCode = "tenant-mismatch";
        }
        let forwarded = dispatched;
        let recordInputs = resolved.inputs;
        let heldGate: Parameters<typeof heldRow>[0]["gated"];
        if (decision === "allow" || decision === "defer") {
          const classGated = gateDataClasses(dispatched, deps.policy.dataClasses);
          if (classGated.action === "deny") {
            decision = "deny";
            reasonCode = classGated.reasonCode;
          } else if (classGated.action === "forward") {
            forwarded = { name: dispatched.name, arguments: classGated.arguments };
            recordInputs = { ...resolved.inputs, dataClasses: classGated.dataClasses };
            if (decision === "defer") heldGate = classGated;
          }
        }
        // Bind the final gate result to both the signed row and dispatch.
        const modelView = await deps.modelIdentity?.(principal.brain) ?? null;
        const refused = await denyIfModelChanged(preMetaInputs, modelView);
        if (refused) return { kind: "done", result: refused };
        const session = sessionIdOf(principal);
        const rawJti = session && typeof principal.jti === "string" ? principal.jti : null;
        const labels = resolveToolLabels({
          tool: dispatched.name,
          policyLabels: deps.policy.toolLabels,
          documentLabels: deps.downstreamLabels,
          downstreamTools: deps.downstreamTools,
          unlabelledDownstream: deps.policy.unlabelledDownstream,
        });
        if (session && rawJti && (labels.readsUntrusted || labels.egress)) {
          recordInputs = {
            ...recordInputs,
            session: rawJti,
            toolLabels: {
              ...(labels.readsUntrusted ? { readsUntrusted: true as const } : {}),
              ...(labels.egress ? { egress: true as const } : {}),
            },
          };
        }
        // An egress call in a tainted session is held, unless the policy says deny.
        // A call the policy already refused stays refused. A call it already holds
        // stays held, and the record still names the source.
        if (session && labels.egress && taintMemory.replayFailed && decision === "allow") {
          decision = deps.policy.sessionTaint === "deny" ? "deny" : "defer";
          reasonCode = "taint-unreadable";
        }
        let tainted: TaintSource | null = null;
        if (session && labels.egress && !taintMemory.replayFailed && (decision === "allow" || decision === "defer")) {
          tainted = taintSourceOf(taintMemory, session);
          if (tainted) {
            const rule = deps.policy.rule(verdict.rule);
            recordInputs = {
              ...recordInputs,
              sessionTaint: {
                sourceRecordId: tainted.sourceRecordId,
                sourceRef: tainted.sourceRef,
                rule: verdict.rule,
                ruleText: rule?.text ?? null,
              },
            };
            if (deps.policy.sessionTaint === "deny") {
              decision = "deny";
              reasonCode = "session-tainted";
            } else if (decision === "allow") {
              decision = "defer";
              reasonCode = "session-tainted";
            }
          }
        }
        const minted = typeof given !== "string";
        const ref = minted ? deps.nonce() : scopedClaimsRef(principal, given);
        if (!minted) {
          // The string about to be stored is already some decision's ref.
          // A client `_ref` that collides with another caller's row must not
          // replace it. Same-caller retries are handled above and do not reach here.
          const occupied = await lookupDecisionByRef(deps.ledger, ref);
          if (occupied) {
            const denyRef = deps.nonce();
            await writeRecord({
              profile,
              decision: "deny",
              reasonCode: "ref-reuse",
              ref: denyRef,
              requestHash,
              inputs: resolved.inputs,
              effectHash: null,
              subject: call.name,
              timestampMs,
            });
            noteTenantRef(deps.ledger, tenantKey(principal), denyRef);
            return { kind: "done", result: denied("ref-reuse", denyRef) };
          }
        }
        // What the brain is told: its own `_ref`, or the minted nonce, so a
        // retry carries the same key back.
        const shown = minted ? ref : given;
        const allow = decision === "allow";
        await writeRecord({
          profile,
          decision,
          reasonCode,
          ref,
          requestHash,
          inputs: recordInputs,
          effectHash: allow ? profile.digest(effectDescriptor(forwarded.name, forwarded.arguments)) : null,
          subject: call.name,
          timestampMs,
          modelView,
        });
        // Index the stored ref under this caller. A minted nonce is then
        // found by the tenant lookup above; the alias is this row, not another caller's.
        noteTenantRef(deps.ledger, tenantKey(principal), ref);
        if (decision === "defer") {
          await approvals.append(
            heldRow({
              ref,
              requestHash,
              sent: forwarded,
              gated: heldGate,
              ruleId: verdict.rule,
              ruleText: deps.policy.rule(verdict.rule)?.text ?? null,
              inputIds: resolved.inputs.inputs.map((input) => input.id),
              atMs: timestampMs,
              ttlMs: deps.policy.approvalTtlMs,
              brain: principal.brain,
            }),
          );
          return { kind: "done", result: deferred(shown) };
        }
        if (!allow) {
          return { kind: "done", result: denied(reasonCode, shown, call) };
        }
        if (stateDir && isProxyHalted(stateDir)) {
          return { kind: "done", result: await recordHaltedAfterAllow(profile, ref, forwarded, principal) };
        }
        const taintMark: SessionMark | null =
          session && rawJti && labels.readsUntrusted ? { session, jti: rawJti, readsUntrusted: true } : null;
        const started = await launchInner(profile, forwarded, principal, ref, ref, resolved.inputs.inputs, taintMark, credentialRefusal);
        if (!started) {
          return { kind: "done", result: denied("in-flight-unwritable", ref) };
        }
        return started;
      });

      if (plan.kind === "done") return plan.result;
      if (plan.kind === "wait") {
        try {
          const result = await plan.work;
          if (isEffectUnrecorded(result)) return result;
          if (unrun.has(result)) return denied("not-run-halted", plan.replayRef);
          return allowedReplay(plan.replayRef);
        } catch {
          // The first call recorded the throw on its effect row. The
          // waiter must not call the tool again, and must not say allowed.
          return threwReplay(plan.replayRef);
        }
      }
      try {
        return await plan.work;
      } finally {
        inFlight.delete(plan.key);
        // The mark stays when the effect row did not land: the tool threw and
        // `:threw` could not be written, or the tool returned and its effect
        // row could not be written. A retry then answers outcome-unknown
        // instead of running again. A returned tool is not recorded as `:threw`.
        // With no directory the in-process record is that mark: it is dropped
        // only after the effect row lands.
        if (plan.effectRecorded.ok) unmark(plan.key);
      }
    },
  };
}
