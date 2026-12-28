import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { decisionRecordHash } from "@cedulon/core";
import type { EffectRow } from "@cedulon/effect-extract";
import type { SignedDecisionRecord } from "@cedulon/core";

import { appendLine } from "./append-line.ts";
import { inputsMatchingHash, readInputsIndex } from "./inputs.ts";
import { isTakeUp } from "./take-up.ts";
import { ledgerLineVerdict } from "./ledger-lines.ts";
import type { PolicyHashOf, SigningProfile } from "./signing-profile.ts";
import { tenantKey } from "./tenant.ts";
import type { DecisionInputs, InputsLog, Ledger } from "./types.ts";

/** One token. The body refuses a call whose JWT has no `jti`. Any other `jti` stays. */
export const TAINT_CLEAR_FILE = "taint-clear.jsonl";
export const TAINT_CLEAR_SUBJECT = "verax.taint-clear";
export const TAINT_CLEAR_REASON = "taint-cleared";
const CONTROL_EFFECT = "verax.control";

export type TaintSource = {
  sourceRecordId: string;
  sourceRef: string;
};

export type TaintMemory = {
  loaded: boolean;
  /** The ledger could not be read. An egress allow is held until a later read works. */
  replayFailed: boolean;
  tainted: Map<string, TaintSource>;
  /** Session key to the raw `jti`, so a clear of that `jti` can find one session. */
  jtiBySession: Map<string, string>;
  recorded: Set<string>;
  /** Bad clear lines already named on stderr. A later sync does not repeat them. */
  clearWarned: Set<string>;
};

export function createTaintMemory(): TaintMemory {
  return {
    loaded: false,
    replayFailed: false,
    tainted: new Map(),
    jtiBySession: new Map(),
    recorded: new Set(),
    clearWarned: new Set(),
  };
}

/**
 * Session key for one token: SHA-256 of the tenant key concatenated with the
 * JWT `jti`. The body already requires a `jti` and refuses only an empty one,
 * so a long `jti` or one that contains a control character is still a session.
 * Absent or empty is not a session.
 */
export function sessionIdOf(principal: {
  brain?: string;
  iss?: string;
  tenant?: string;
  org?: string;
  jti?: string;
} | undefined): string | null {
  if (!principal) return null;
  const jti = principal.jti;
  if (typeof jti !== "string" || jti.length < 1) return null;
  const key = tenantKey({
    brain: principal.brain ?? "",
    iss: principal.iss,
    tenant: principal.tenant,
    org: principal.org,
  });
  return createHash("sha256").update(key + jti, "utf8").digest("hex");
}

/** What an operator may write as `--session`. A newline would be a second line. */
function clearSessionToken(value: unknown): string | null {
  if (typeof value !== "string" || value.length < 1 || value.length > 4096) return null;
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return null;
  }
  return value;
}

/**
 * Cedulon accepts a decision time only when it is a non-negative safe integer.
 * The effect extract's window ends one millisecond later, so that sum has to
 * be a safe integer too. `9007199254740991` is safe, and the next integer is not.
 */
function clearAtMs(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) return null;
  if (!Number.isSafeInteger(value + 1)) return null;
  return value;
}

export function taintSourceOf(memory: TaintMemory, session: string): TaintSource | null {
  return memory.tainted.get(session) ?? null;
}

/** The first return that taints a clean session is the source. A later one does not replace it. */
export function noteTaintReturn(memory: TaintMemory, session: string, source: TaintSource, jti?: string): void {
  if (memory.tainted.has(session)) return;
  memory.tainted.set(session, source);
  if (typeof jti === "string" && jti.length > 0) memory.jtiBySession.set(session, jti);
}

/**
 * `token` is either the session key or the raw `jti`. A raw `jti` shared by
 * two sessions clears neither of them.
 */
export function noteTaintClear(memory: TaintMemory, token: string): void {
  if (memory.tainted.delete(token)) {
    memory.jtiBySession.delete(token);
    return;
  }
  const hits: string[] = [];
  for (const [id, jti] of memory.jtiBySession) {
    if (jti === token && memory.tainted.has(id)) hits.push(id);
  }
  if (hits.length !== 1) return;
  const id = hits[0]!;
  memory.tainted.delete(id);
  memory.jtiBySession.delete(id);
}

type ClearLine = { session: string; by: string; via: "cli"; atMs: number };
type ParsedClearLine = ClearLine & { lineNo: number };

/**
 * The operator command appends one line. The body copies it into a signed
 * record on the next sync. A tool call does not write this file.
 */
export function appendTaintClearLine(stateDir: string, line: { session: string; by: string; atMs: number }): void {
  const session = clearSessionToken(line.session);
  if (!session) throw new Error("taint-clear-session");
  const by = typeof line.by === "string" && line.by !== "" && line.by.length <= 256 ? line.by : "unknown";
  const atMs = clearAtMs(line.atMs);
  if (atMs === null) throw new Error("taint-clear-time");
  const row: ClearLine = { session, by, via: "cli", atMs };
  appendLine(join(stateDir, TAINT_CLEAR_FILE), JSON.stringify(row));
}

function readClearLines(stateDir: string, warned: Set<string>): ParsedClearLine[] {
  let text: string;
  try {
    text = readFileSync(join(stateDir, TAINT_CLEAR_FILE), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  const out: ParsedClearLine[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    if (line === "") continue;
    if (ledgerLineVerdict(line) === "leave-out") {
      const warnKey = `${i + 1}:${line}`;
      if (!warned.has(warnKey)) {
        warned.add(warnKey);
        process.stderr.write(`verax-proxy: taint-clear skipped ${TAINT_CLEAR_FILE}:${i + 1}\n`);
      }
      continue;
    }
    try {
      const row = JSON.parse(line) as { session?: unknown; by?: unknown; atMs?: unknown };
      const atMs = clearAtMs(row.atMs);
      if (atMs === null) {
        const warnKey = `${i + 1}:${line}`;
        if (!warned.has(warnKey)) {
          warned.add(warnKey);
          process.stderr.write(`verax-proxy: taint-clear skipped ${TAINT_CLEAR_FILE}:${i + 1}\n`);
        }
        continue;
      }
      const session = clearSessionToken(row.session);
      if (!session) continue;
      const by = typeof row.by === "string" && row.by !== "" && row.by.length <= 256 ? row.by : "unknown";
      out.push({ session, by, via: "cli", atMs, lineNo: i + 1 });
    } catch {
      // A torn last line is skipped. The next append is a new line.
    }
  }
  return out;
}

function storedSession(inputs: DecisionInputs): { id: string; jti: string } | null {
  if (typeof inputs.session !== "string" || inputs.session.length < 1) return null;
  const brain = inputs.principal?.brain;
  if (typeof brain !== "string") return null;
  const id = sessionIdOf({
    brain,
    iss: inputs.principal.iss,
    tenant: inputs.principal.tenant,
    org: inputs.principal.org,
    jti: inputs.session,
  });
  if (!id) return null;
  return { id, jti: inputs.session };
}

function clearRequestHash(line: ClearLine, profile: SigningProfile): string {
  return profile.digest({ action: "taint-clear", session: line.session, by: line.by, via: line.via, atMs: line.atMs });
}

/**
 * Runs after the ledger snapshot is in hand and before it is merged.
 * The race test records a return the snapshot did not include.
 * Production leaves this null.
 */
export const taintReplayHooks: { afterRead: ((memory: TaintMemory) => void) | null } = {
  afterRead: null,
};

/**
 * Replay taint from the ledger in durable effect order. A reads-untrusted
 * allow taints only once its effect row is there, including `:threw`, and
 * not when the only effect is `:halted`. A clear effect lifts it. A
 * decision with no effect is not a completed read and is not a completed
 * clear. The source stays the first completed return until the clear.
 *
 * The session that is tainted is the one that got the result. For a call an
 * operator approved it need not be the one that asked: it is on the effect
 * row, or, when the tool server signed that row, in the record of the take-up.
 *
 * The replay is built into fresh maps and then merged. A session the
 * snapshot has keeps the ledger's source, because that is the first
 * return. A live entry the snapshot does not have stays: it is newer
 * than every clear in the snapshot. A clear is signed only after a
 * replay has succeeded, and a retry runs only while that has not
 * happened yet.
 */
export async function loadTaintFromLedger(opts: {
  ledger: Ledger;
  inputsLog: InputsLog;
  memory: TaintMemory;
}): Promise<void> {
  const decisions = await opts.ledger.decisions();
  const effects = await opts.ledger.effects();
  const index = await readInputsIndex(opts.inputsLog);
  taintReplayHooks.afterRead?.(opts.memory);
  const replay = createTaintMemory();
  const inputsOf = async (rec: (typeof decisions)[number], ref: string): Promise<DecisionInputs | null> => {
    const { inputsHash } = rec.claims;
    if (typeof inputsHash !== "string") return null;
    return index ? (index.get(`${inputsHash}:${ref}`) ?? null) : inputsMatchingHash(opts.inputsLog, ref, inputsHash);
  };
  const byRef = new Map<string, typeof decisions>();
  const takenBy = new Map<string, NonNullable<ReturnType<typeof storedSession>>>();
  for (const rec of decisions) {
    const ref = rec.claims.ref;
    if (typeof ref !== "string") continue;
    if (isTakeUp(rec.claims)) {
      const inputs = await inputsOf(rec, ref);
      const by = inputs ? storedSession(inputs) : null;
      if (by && inputs?.takeUp) takenBy.set(inputs.takeUp.allow, by);
    }
    const list = byRef.get(ref);
    if (list) list.push(rec);
    else byRef.set(ref, [rec]);
    if (rec.claims.reasonCode === TAINT_CLEAR_REASON && typeof rec.claims.requestHash === "string") {
      replay.recorded.add(rec.claims.requestHash);
    }
  }
  for (const effect of effects) {
    const effectClass = effect.row.effectClass;
    if (effectClass === "duplicate-effect" || effectClass.endsWith(":halted")) continue;
    const ref = effect.row.ref;
    if (typeof ref !== "string") continue;
    const recs = byRef.get(ref);
    if (!recs) continue;
    for (const rec of recs) {
      const inputs = await inputsOf(rec, ref);
      if (!inputs) continue;
      if (inputs.taintClear && rec.claims.reasonCode === TAINT_CLEAR_REASON && effectClass === CONTROL_EFFECT) {
        noteTaintClear(replay, inputs.taintClear.session);
        continue;
      }
      const receiving = effect.receivingSession;
      const fromEffect =
        receiving &&
        typeof receiving.jti === "string" &&
        receiving.jti !== "" &&
        typeof receiving.sessionId === "string" &&
        receiving.sessionId !== ""
          ? { id: receiving.sessionId, jti: receiving.jti }
          : null;
      const stored = fromEffect ?? takenBy.get(ref) ?? storedSession(inputs);
      const subject = rec.claims.subject;
      if (
        stored &&
        rec.claims.decision === "allow" &&
        inputs.toolLabels?.readsUntrusted === true &&
        typeof subject === "string" &&
        (effectClass === subject || effectClass === `${subject}:threw`) &&
        !replay.tainted.has(stored.id)
      ) {
        replay.tainted.set(stored.id, {
          sourceRecordId: decisionRecordHash(rec),
          sourceRef: ref,
        });
        replay.jtiBySession.set(stored.id, stored.jti);
      }
    }
  }
  for (const [session, source] of replay.tainted) {
    opts.memory.tainted.set(session, source);
    const jti = replay.jtiBySession.get(session);
    if (jti !== undefined) opts.memory.jtiBySession.set(session, jti);
  }
  for (const hash of replay.recorded) opts.memory.recorded.add(hash);
}

export async function applyTaintClearFile(opts: {
  stateDir: string;
  now: () => number;
  nonce: () => string;
  policyHash: PolicyHashOf;
  inputsLog: InputsLog;
  ledger: Ledger;
  memory: TaintMemory;
}): Promise<void> {
  // The request time stays in the signed inputs (`atMs`). The decision and
  // the effect are stamped when they are written, so a late clear cannot
  // hide an earlier row from a window read.
  for (const line of readClearLines(opts.stateDir, opts.memory.clearWarned)) {
    const writtenAt = opts.now();
    // One snapshot per clear, before its first signed digest. `recorded` holds
    // each clear's requestHash as it was signed.
    const profile = opts.ledger.signingProfile();
    const requestHash = clearRequestHash(line, profile);
    if (opts.memory.recorded.has(requestHash)) continue;
    try {
      const ref = opts.nonce();
      const inputs: DecisionInputs = {
        principal: { brain: "verax-proxy", scopes: [] },
        inputs: [],
        taintClear: { session: line.session, by: line.by, via: line.via, atMs: line.atMs },
      };
      const inputsHash = profile.digest(inputs);
      const effectHash = profile.digest({
        action: "taint-clear",
        session: line.session,
        by: line.by,
        via: line.via,
        atMs: line.atMs,
      });
      const policyHash = opts.policyHash(profile);
      await opts.ledger.appendDecisionChained(
        profile,
        { ref, inputs, inputsHash, inputsLog: opts.inputsLog },
        () => ({
          decider: "verax-proxy",
          subject: TAINT_CLEAR_SUBJECT,
          requestHash,
          policyHash,
          inputsHash,
          decision: "allow",
          reasonCode: TAINT_CLEAR_REASON,
          ref,
          effectHash,
          effectClass: CONTROL_EFFECT,
          timestampMs: writtenAt,
          nonce: ref,
        }),
      );
      // Seen before the effect row. A throw there must not sign this line again.
      opts.memory.recorded.add(requestHash);
      const row: EffectRow = {
        ref,
        effectHash,
        effectClass: CONTROL_EFFECT,
        timestampMs: writtenAt,
        actor: line.by,
      };
      await opts.ledger.appendEffect(row, "self", effectHash);
      noteTaintClear(opts.memory, line.session);
    } catch (err) {
      const message = (err instanceof Error ? err.message : "taint-clear-failed").replace(/[\r\n]+/g, " ").slice(0, 200);
      const warnKey = `apply:${line.lineNo}:${requestHash}`;
      if (!opts.memory.clearWarned.has(warnKey)) {
        opts.memory.clearWarned.add(warnKey);
        process.stderr.write(`verax-proxy: taint-clear failed ${TAINT_CLEAR_FILE}:${line.lineNo}: ${message}\n`);
      }
    }
  }
}

/** Used by explain, which already holds the inputs document. */
export function taintOnInputs(inputs: DecisionInputs | null): DecisionInputs["sessionTaint"] | undefined {
  const taint = inputs?.sessionTaint;
  if (!taint) return undefined;
  if (typeof taint.sourceRecordId !== "string" || taint.sourceRecordId === "") return undefined;
  if (typeof taint.sourceRef !== "string" || taint.sourceRef === "") return undefined;
  return taint;
}

export function isTaintClearRecord(rec: SignedDecisionRecord): boolean {
  return rec.claims.subject === TAINT_CLEAR_SUBJECT && rec.claims.reasonCode === TAINT_CLEAR_REASON;
}
