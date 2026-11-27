import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { decisionRecordHash, signDecisionRecord } from "@cedulon/core";
import type { EffectRow } from "@cedulon/effect-extract";
import type { SignedDecisionRecord } from "@cedulon/core";

import { sha256Canonical } from "./hash.ts";
import { inputsMatchingHash } from "./inputs.ts";
import type { DecisionInputs, InputsLog, Ledger, RecordSigner } from "./types.ts";

/** One token. The body already refuses a call whose JWT has no `jti`. */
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
  recorded: Set<string>;
};

export function createTaintMemory(): TaintMemory {
  return { loaded: false, replayFailed: false, tainted: new Map(), recorded: new Set() };
}

/**
 * The session id Verax already requires on a token: the JWT `jti`.
 * Empty, over 256 characters, or carrying a control character is not a session.
 * A call without one is not joined to any other call.
 */
export function sessionIdOf(jti: string | undefined): string | null {
  if (typeof jti !== "string" || jti.length < 1 || jti.length > 256) return null;
  for (let i = 0; i < jti.length; i += 1) {
    const c = jti.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return null;
  }
  return jti;
}

export function taintSourceOf(memory: TaintMemory, session: string): TaintSource | null {
  return memory.tainted.get(session) ?? null;
}

/** The first return that taints a clean session is the source. A later one does not replace it. */
export function noteTaintReturn(memory: TaintMemory, session: string, source: TaintSource): void {
  if (!memory.tainted.has(session)) memory.tainted.set(session, source);
}

export function noteTaintClear(memory: TaintMemory, session: string): void {
  memory.tainted.delete(session);
}

type ClearLine = { session: string; by: string; via: "cli"; atMs: number };

/**
 * The operator command appends one line. The body copies it into a signed
 * record on the next sync. A tool call does not write this file.
 */
export function appendTaintClearLine(stateDir: string, line: { session: string; by: string; atMs: number }): void {
  const session = sessionIdOf(line.session);
  if (!session) throw new Error("taint-clear-session");
  const by = typeof line.by === "string" && line.by !== "" && line.by.length <= 256 ? line.by : "unknown";
  if (typeof line.atMs !== "number" || !Number.isFinite(line.atMs)) throw new Error("taint-clear-time");
  const row: ClearLine = { session, by, via: "cli", atMs: line.atMs };
  appendFileSync(join(stateDir, TAINT_CLEAR_FILE), `${JSON.stringify(row)}\n`, { encoding: "utf8", mode: 0o600 });
}

function readClearLines(stateDir: string): ClearLine[] {
  let text: string;
  try {
    text = readFileSync(join(stateDir, TAINT_CLEAR_FILE), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  const out: ClearLine[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    try {
      const row = JSON.parse(line) as { session?: unknown; by?: unknown; atMs?: unknown };
      const session = sessionIdOf(typeof row.session === "string" ? row.session : undefined);
      if (!session) continue;
      if (typeof row.atMs !== "number" || !Number.isFinite(row.atMs)) continue;
      const by = typeof row.by === "string" && row.by !== "" && row.by.length <= 256 ? row.by : "unknown";
      out.push({ session, by, via: "cli", atMs: row.atMs });
    } catch {
      // A torn last line is skipped. The next append is a new line.
    }
  }
  return out;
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
  opts.memory.tainted.clear();
  opts.memory.recorded.clear();
  for (const rec of await opts.ledger.decisions()) {
    const ref = rec.claims.ref;
    if (typeof ref !== "string" || typeof rec.claims.inputsHash !== "string") continue;
    const inputs = await inputsMatchingHash(opts.inputsLog, ref, rec.claims.inputsHash);
    if (!inputs) continue;
    if (inputs.taintClear) {
      opts.memory.tainted.delete(inputs.taintClear.session);
      if (rec.claims.reasonCode === TAINT_CLEAR_REASON && typeof rec.claims.requestHash === "string") {
        opts.memory.recorded.add(rec.claims.requestHash);
      }
    }
    if (
      rec.claims.decision === "allow" &&
      typeof inputs.session === "string" &&
      inputs.toolLabels?.readsUntrusted === true &&
      returned.has(ref)
    ) {
      if (!opts.memory.tainted.has(inputs.session)) {
        opts.memory.tainted.set(inputs.session, {
          sourceRecordId: decisionRecordHash(rec),
          sourceRef: ref,
        });
      }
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
  for (const line of readClearLines(opts.stateDir)) {
    const requestHash = clearRequestHash(line);
    if (opts.memory.recorded.has(requestHash)) continue;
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
    const row: EffectRow = {
      ref,
      effectHash,
      effectClass: CONTROL_EFFECT,
      timestampMs: line.atMs,
      actor: line.by,
    };
    await opts.ledger.appendEffect(row, "self", effectHash);
    opts.memory.recorded.add(requestHash);
    noteTaintClear(opts.memory, line.session);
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
