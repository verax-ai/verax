import { createHash } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { decisionRecordHash, signDecisionRecord } from "@cedulon/core";
import type { EffectRow } from "@cedulon/effect-extract";
import type { SignedDecisionRecord } from "@cedulon/core";

import { sha256Canonical } from "./hash.ts";
import { inputsMatchingHash, readInputsIndex } from "./inputs.ts";
import { tenantKey } from "./tenant.ts";
import type { DecisionInputs, InputsLog, Ledger, RecordSigner } from "./types.ts";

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
  appendFileSync(join(stateDir, TAINT_CLEAR_FILE), `${JSON.stringify(row)}\n`, { encoding: "utf8", mode: 0o600 });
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

function clearRequestHash(line: ClearLine): string {
  return sha256Canonical({ action: "taint-clear", session: line.session, by: line.by, via: line.via, atMs: line.atMs });
}

/**
 * Replay taint from the ledger. A reads-untrusted allow taints only once its
 * effect row is there (the call returned). A clear record after that lifts it.
 * The source stays the first such return until the clear.
 */
export async function loadTaintFromLedger(opts: {
  ledger: Ledger;
  inputsLog: InputsLog;
  memory: TaintMemory;
}): Promise<void> {
  const returned = new Set<string>();
  for (const effect of await opts.ledger.effects()) {
    if (effect.row.effectClass === "duplicate-effect") continue;
    if (typeof effect.row.ref === "string") returned.add(effect.row.ref);
  }
  // Decisions first, then one pass over the inputs files. Matching each record
  // on its own re-reads the whole file and holds the admission queue for the
  // square of the count.
  const decisions = await opts.ledger.decisions();
  const index = await readInputsIndex(opts.inputsLog);
  opts.memory.tainted.clear();
  opts.memory.recorded.clear();
  opts.memory.jtiBySession.clear();
  for (const rec of decisions) {
    const ref = rec.claims.ref;
    if (typeof ref !== "string" || typeof rec.claims.inputsHash !== "string") continue;
    const inputs = index
      ? (index.get(`${rec.claims.inputsHash}:${ref}`) ?? null)
      : await inputsMatchingHash(opts.inputsLog, ref, rec.claims.inputsHash);
    if (!inputs) continue;
    if (inputs.taintClear) {
      noteTaintClear(opts.memory, inputs.taintClear.session);
      if (rec.claims.reasonCode === TAINT_CLEAR_REASON && typeof rec.claims.requestHash === "string") {
        opts.memory.recorded.add(rec.claims.requestHash);
      }
    }
    const stored = storedSession(inputs);
    if (
      stored &&
      rec.claims.decision === "allow" &&
      inputs.toolLabels?.readsUntrusted === true &&
      returned.has(ref) &&
      !opts.memory.tainted.has(stored.id)
    ) {
      opts.memory.tainted.set(stored.id, {
        sourceRecordId: decisionRecordHash(rec),
        sourceRef: ref,
      });
      opts.memory.jtiBySession.set(stored.id, stored.jti);
    }
  }
}

export async function applyTaintClearFile(opts: {
  stateDir: string;
  now: () => number;
  nonce: () => string;
  policyHash: string;
  recordSigner: RecordSigner;
  inputsLog: InputsLog;
  ledger: Ledger;
  memory: TaintMemory;
}): Promise<void> {
  // The record's time is the line the operator wrote (`atMs`), so a replay
  // matches the file. `now` is the body's clock for callers that already have it.
  void opts.now;
  for (const line of readClearLines(opts.stateDir, opts.memory.clearWarned)) {
    const requestHash = clearRequestHash(line);
    if (opts.memory.recorded.has(requestHash)) continue;
    try {
      const ref = opts.nonce();
      const inputs: DecisionInputs = {
        principal: { brain: "verax-proxy", scopes: [] },
        inputs: [],
        taintClear: { session: line.session, by: line.by, via: line.via, atMs: line.atMs },
      };
      const inputsHash = sha256Canonical(inputs);
      const effectHash = sha256Canonical({
        action: "taint-clear",
        session: line.session,
        by: line.by,
        via: line.via,
        atMs: line.atMs,
      });
      await opts.inputsLog.append(ref, inputs);
      await opts.ledger.appendDecisionChained((prevRecordHash) =>
        signDecisionRecord(
          {
            decider: "verax-proxy",
            subject: TAINT_CLEAR_SUBJECT,
            requestHash,
            policyHash: opts.policyHash,
            inputsHash,
            decision: "allow",
            reasonCode: TAINT_CLEAR_REASON,
            ref,
            effectHash,
            effectClass: CONTROL_EFFECT,
            timestampMs: line.atMs,
            nonce: ref,
            prevRecordHash,
          },
          opts.recordSigner.privateKeyPem,
          opts.recordSigner.publicKeyPem,
        ),
      );
      // Seen before the effect row. A throw there must not sign this line again.
      opts.memory.recorded.add(requestHash);
      const row: EffectRow = {
        ref,
        effectHash,
        effectClass: CONTROL_EFFECT,
        timestampMs: line.atMs,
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
