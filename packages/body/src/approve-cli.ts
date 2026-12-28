import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";

import { verifyDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import {
  approvalDispatchArgs,
  approvePending,
  approvalsLogFor,
  assertApprovalBindingLines,
  createApprovalBudgetGuard,
  enqueueApprovalCommand,
  FileLedger,
  loadApprovalsFromDir,
  loadPolicy,
  DISPLAY_ESCAPE_CLASS,
  terminalText,
  type ApprovalRow,
  type Policy,
} from "@verax-ai/proxy";
import { boundOnDisk } from "./approval-bound.ts";
import { EX_CONFIG } from "./config.ts";
import { heldSpend, type HeldSpend } from "./held-spend.ts";
import { cliCodeCheckPassedAlready, defaultElevated, directoryAccess, elevatedCommandCodeRefusal, elevatedStateDirRefusal, readWindowsMachineRoots, stateDirFor, SystemToolError, unreadableSentence, windowsProgramDataRefusal, type ToolExec, type WindowsMachineRoots } from "./install.ts";
import { assertRecordKeyTrust, loadOrCreateSigners, resolveKeysDir } from "./keys.ts";
import { modelIdentityFromState } from "./model-pin.ts";
import { actAsOwner, invokedBy } from "./state-owner.ts";

function policyFromSnapshot(stateDir: string, policyHash: string): Policy | null {
  const snap = join(stateDir, "policies", `${policyHash}.json`);
  if (!existsSync(snap)) return null;
  try {
    const loaded = loadPolicy(JSON.parse(readFileSync(snap, "utf8")) as unknown, { unknownKeys: "ignore" });
    if (loaded.hash !== policyHash) return null;
    return loaded;
  } catch {
    return null;
  }
}

function policyForApprove(stateDir: string, policyHash: string, env: NodeJS.ProcessEnv, elevated: boolean): Policy | null {
  // An elevated approve inherits the user's environment. The snapshot the body
  // wrote is the policy that held the call. The environment is not.
  // When not elevated, the environment file is that policy only when its
  // canonical hash is the defer's policyHash. Any other file falls through
  // to the snapshot.
  if (!elevated) {
    const fromEnv = env.VERAX_POLICY_FILE?.trim();
    if (fromEnv) {
      try {
        const loaded = loadPolicy(readFileSync(fromEnv, "utf8"));
        if (loaded.hash === policyHash) return loaded;
      } catch {
        // Fall through to the snapshot the body wrote for this hash.
      }
    }
  }
  return policyFromSnapshot(stateDir, policyHash);
}

export function resolveApproveRef(
  pending: { ref: string; status?: string }[],
  given: string,
):
  | { ok: true; ref: string }
  | { ok: false; reason: "unknown-ref" | "ambiguous-ref"; candidates: string[] } {
  const open = pending.filter((r) => r.status === "pending" || r.status === undefined);
  // Exact and suffix together. An issuer row is stored as `<key>:pay-1` and
  // an issuer-less row as `pay-1`. Taking the exact row first would approve
  // the issuer-less call and leave the other pending.
  const suffix = `:${given}`;
  const hits = open.filter((r) => r.ref === given || r.ref.endsWith(suffix)).map((r) => r.ref);
  const unique = [...new Set(hits)].sort();
  if (unique.length === 1) return { ok: true, ref: unique[0]! };
  if (unique.length > 1) return { ok: false, reason: "ambiguous-ref", candidates: unique };
  return { ok: false, reason: "unknown-ref", candidates: [] };
}

const NEEDS_TERMINAL =
  "verax approve needs a terminal: it shows what is waiting and asks you to type the amount back\n";

const HELD_CONTROL = new RegExp(`[${DISPLAY_ESCAPE_CLASS}]`, "gu");

/**
 * One argument per line, name and value both JSON-quoted, so neither can look like another field.
 * JSON leaves U+007F, the C1 controls, format characters, separators and the other code points
 * that draw nothing as they are, so every remaining code point of DISPLAY_ESCAPE_CLASS is
 * written as a \u escape, one per UTF-16 unit.
 */
function escapeHeld(text: string): string {
  return text.replace(HELD_CONTROL, (ch) => {
    let out = "";
    for (let i = 0; i < ch.length; i += 1) out += `\\u${ch.charCodeAt(i).toString(16).padStart(4, "0")}`;
    return out;
  });
}

function quotedField(name: string, value: unknown): string {
  const text = typeof value === "string" ? value : value === undefined || value === null ? "" : JSON.stringify(value);
  const quotedName = escapeHeld(JSON.stringify(name));
  const quoted = escapeHeld(JSON.stringify(text));
  return `${quotedName}: ${quoted}\n`;
}

function spendPrompt(row: ApprovalRow, spend: HeldSpend, amount: number): string {
  return [
    quotedField("tool", row.subject),
    quotedField("payee", spend.payee),
    quotedField("amount", String(amount)),
    quotedField("currency", spend.currency),
    quotedField("reference", spend.reference),
    quotedField("requestHash", row.requestHash.slice(0, 12)),
  ].join("");
}

function argumentPrompt(row: ApprovalRow): string {
  const lines = [quotedField("tool", row.subject)];
  const args = approvalDispatchArgs(row);
  for (const key of Object.keys(args).sort()) lines.push(quotedField(key, args[key]));
  return lines.join("");
}

const TYPE_AMOUNT = "Type the amount in minor units:\n";
const TYPE_YES = "Type yes:\n";

/**
 * What the terminal prints for a held row before it asks, or null when a
 * spend's amount cannot be read as an integer. `runApprove` shows it only for
 * a row the signed defer names.
 */
export function heldPrompt(row: ApprovalRow): string | null {
  const spend = heldSpend(row);
  if (!spend) return `${argumentPrompt(row)}${TYPE_YES}`;
  if (spend.amountMinor === null) return null;
  return `${spendPrompt(row, spend, spend.amountMinor)}${TYPE_AMOUNT}`;
}

function readTypedAmount(): Promise<string> {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.once("line", (line) => {
      rl.close();
      resolve(line);
    });
  });
}

export type ApproveIo = {
  isTTY: boolean;
  ask: (prompt: string) => Promise<string>;
};

function defaultApproveIo(): ApproveIo {
  return {
    isTTY: Boolean(process.stdin.isTTY),
    ask: () => readTypedAmount(),
  };
}

export type ApproveHooks = {
  elevated?: () => boolean;
  codeProbe?: (dir: string) => boolean;
  execPathProbe?: (file: string) => boolean;
  execArgv?: readonly string[];
  /**
   * True when the invoking user can change that state directory.
   * Absent means the real ACL or mode check. Ignored when the process is not elevated.
   */
  stateProbe?: (dir: string) => boolean;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  exec?: ToolExec;
  /** Machine ProgramData and Program Files. When omitted, approve reads HKLM. */
  windowsMachineRoots?: WindowsMachineRoots;
};

/** A line written before 0.8.0 has no inputsHash; the approval then reads it from the signed line. */
function indexNamesHold(ledger: FileLedger, ref: string, hold: SignedDecisionRecord): boolean {
  const row = ledger.lookupByRef(ref);
  return (
    row !== null &&
    row.decision === hold.claims.decision &&
    row.requestHash === hold.claims.requestHash &&
    row.subject === hold.claims.subject &&
    row.policyHash === hold.claims.policyHash &&
    row.timestampMs === hold.claims.timestampMs &&
    (row.inputsHash === undefined || row.inputsHash === hold.claims.inputsHash)
  );
}

export async function runApprove(
  argv: string[],
  writeErr: (s: string) => void = (s) => process.stderr.write(s),
  writeOut: (s: string) => void = (s) => process.stdout.write(s),
  io?: ApproveIo,
  hooks?: ApproveHooks,
): Promise<number> {
  const platform = hooks?.platform ?? process.platform;
  const env = hooks?.env ?? process.env;
  let isElevated = false;
  try {
    isElevated = hooks?.elevated ? hooks.elevated() : defaultElevated(platform);
  } catch (err) {
    if (err instanceof SystemToolError) {
      writeErr(`${err.message}\n`);
      return EX_CONFIG;
    }
    throw err;
  }
  if (isElevated && !cliCodeCheckPassedAlready()) {
    const refusal = elevatedCommandCodeRefusal(platform, env, hooks?.codeProbe, {
      execPathProbe: hooks?.execPathProbe,
      execArgv: hooks?.execArgv,
    });
    if (refusal) {
      writeErr(refusal.endsWith("\n") ? refusal : `${refusal}\n`);
      return EX_CONFIG;
    }
  }
  const terminal = io ?? defaultApproveIo();
  const rest = argv.slice(1).filter((a) => a !== "--from-script");
  const fromScript = argv.includes("--from-script");
  let stateDir = rest[0];
  let given = rest[1];
  if (rest.length === 1 && stateDir) {
    let installed: string;
    try {
      let machine = hooks?.windowsMachineRoots;
      if (platform === "win32" && !machine) machine = readWindowsMachineRoots(hooks?.exec);
      if (platform === "win32") {
        const rootRefusal = windowsProgramDataRefusal(env, hooks?.exec, machine);
        if (rootRefusal) {
          writeErr(`${rootRefusal}\n`);
          return 78;
        }
      }
      installed = stateDirFor(platform, env, undefined, machine);
    } catch (err) {
      writeErr(`${err instanceof SystemToolError ? err.message : "refusing install root"}\n`);
      return 78;
    }
    const access = directoryAccess(installed);
    if (access === "unreadable") {
      writeErr(`${unreadableSentence(installed, "approve")}\n`);
      return 77;
    }
    if (access === "ok") {
      given = stateDir;
      stateDir = installed;
    }
  }
  if (!stateDir || !given || (rest.length !== 2 && !(rest.length === 1 && stateDir && given))) {
    writeErr("verax approve <stateDir> <ref>\n");
    return 78;
  }
  if (isElevated) {
    const owned = elevatedStateDirRefusal(stateDir, platform, env, hooks?.stateProbe);
    if (owned) {
      writeErr(`${owned}\n`);
      return 78;
    }
  }
  const kept = actAsOwner(stateDir);
  if (kept) {
    writeErr(`approve-failed:${kept}\n`);
    return 1;
  }
  if (directoryAccess(stateDir) === "unreadable") {
    writeErr(`${unreadableSentence(stateDir, "approve")}\n`);
    return 77;
  }
  // A non-interactive shell can read the state directory. Without a person
  // at a terminal, or an explicit --from-script, nothing is approved.
  if (!fromScript && !terminal.isTTY) {
    writeErr(NEEDS_TERMINAL);
    return 78;
  }
  let rows: ApprovalRow[];
  try {
    rows = loadApprovalsFromDir(stateDir);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (msg.startsWith("approvals-line-repeated-member:")) {
      writeErr(`approve-failed:${msg.split("\n")[0] ?? "unknown"}\n`);
      return 1;
    }
    throw err;
  }
  const resolved = resolveApproveRef(rows, given);
  if (!resolved.ok) {
    if (resolved.reason === "ambiguous-ref") {
      writeErr(`ambiguous-ref\n${resolved.candidates.join("\n")}\n`);
      return 78;
    }
    writeErr("approve-unknown-ref\n");
    return 78;
  }
  const ref = resolved.ref;
  const via = fromScript ? "cli-script" : "cli";
  // The amount is checked before the ledger is opened. A running body holds
  // the lock, and queueing first would approve without the person ever typing it.
  if (!fromScript) {
    const waiting = rows.find((row) => row.ref === ref);
    if (!waiting) {
      writeErr("approve-unknown-ref\n");
      return 78;
    }
    // The prompt shows the row on disk; a running body approves its own copy.
    // Only a row the signed defer names is shown.
    try {
      await assertApprovalBindingLines(stateDir);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.startsWith("ledger-line-repeated-member:") || msg.startsWith("inputs-line-repeated-member:")) {
        writeErr(`approve-failed:${msg.split("\n")[0] ?? "unknown"}\n`);
        return 1;
      }
      throw err;
    }
    if (!(await boundOnDisk(stateDir))(waiting)) {
      writeErr("approve-row-unbound\n");
      return 1;
    }
    const prompt = heldPrompt(waiting);
    if (prompt === null) {
      writeErr("approve-amount-unreadable\n");
      return 1;
    }
    writeOut(prompt);
    const expected = heldSpend(waiting)?.amountMinor;
    if (typeof expected === "number") {
      const typed = (await terminal.ask(TYPE_AMOUNT)).trim();
      if (typed !== String(expected)) {
        writeErr("approve-amount-mismatch\n");
        return 1;
      }
    } else {
      const typed = (await terminal.ask(TYPE_YES)).trim();
      if (typed !== "yes") {
        writeErr("approve-confirm-mismatch\n");
        return 1;
      }
    }
  }
  // The record key is the ledger's: it is read when the ledger opens, and the
  // approval itself never holds it. It is read only after the lock is taken,
  // so a queued approval neither creates nor reads a key. A held call was
  // signed, so its key exists: one that is not found is not made here. An
  // approved spend writes its effect row too, and that row is signed as well.
  let ledger: FileLedger;
  let recordPublicKeyPem = "";
  try {
    let effectSigner: FileLedger["effectSigner"];
    ledger = new FileLedger(stateDir, {
      loadRecordSigner: () => {
        const keysDir = resolveKeysDir(stateDir, env.VERAX_KEYS_DIR);
        if (!existsSync(join(keysDir, "record.private.pem"))) {
          throw new Error(
            `record-key-missing: ${terminalText(keysDir)} holds no record key. If the body keeps its keys in another directory, set VERAX_KEYS_DIR to it.`,
          );
        }
        const signers = loadOrCreateSigners(stateDir, env.VERAX_KEYS_DIR);
        recordPublicKeyPem = assertRecordKeyTrust({
          stateDir,
          ...(env.VERAX_KEYS_DIR !== undefined ? { keysDir: env.VERAX_KEYS_DIR } : {}),
          recordSigner: signers.recordSigner,
        });
        effectSigner = signers.effectSigner;
        return signers.recordSigner;
      },
    });
    ledger.effectSigner = effectSigner;
  } catch (err) {
    const failed = (msg: string): number => {
      writeErr(`approve-failed:${msg.split("\n")[0] ?? "unknown"}\n`);
      return 1;
    };
    const msg = err instanceof Error ? err.message : "";
    if (!msg.startsWith("ledger-locked")) return failed(msg);
    try {
      enqueueApprovalCommand(stateDir, { ref, approverId: invokedBy(), atMs: Date.now(), via });
    } catch (queueErr) {
      return failed(terminalText((queueErr as Error).message));
    }
    writeOut("approve-queued\n");
    return 0;
  }
  try {
    const approvals = approvalsLogFor(ledger);
    const decisions = await ledger.decisions();
    const named = decisions.filter((d) => d.claims.ref === ref);
    const defer = named.find((d) => d.claims.decision === "defer");
    if (!defer) {
      writeErr("approve-unknown-ref\n");
      return 78;
    }
    // The approval goes by the ref's index row, which is not signed and names
    // the last line of the ref. So no line of it may be another key's, and the
    // row has to say what the signed hold says.
    if (!named.every((record) => verifyDecisionRecord(record, recordPublicKeyPem))) {
      writeErr("approve-record-key-mismatch: the record key here did not sign this hold, so nothing was approved\n");
      return 1;
    }
    if (!indexNamesHold(ledger, ref, defer)) {
      writeErr("approve-index-mismatch: index.jsonl does not say what the signed hold says, so nothing was approved\n");
      return 1;
    }
    const policy = policyForApprove(stateDir, defer.claims.policyHash, env, isElevated);
    const waitingSubject = rows.find((row) => row.ref === ref)?.subject;
    if (!policy && waitingSubject === "spend") {
      writeErr("approve-policy-missing\n");
      return 1;
    }
    const modelIdentity = modelIdentityFromState(stateDir, env);
    const result = await approvePending({
      ledger,
      now: () => Date.now(),
      nonce: () => crypto.randomUUID(),
      ref,
      approverId: invokedBy(),
      via,
      policyHash: defer.claims.policyHash,
      approvals,
      ...(modelIdentity ? { modelIdentity } : {}),
      ...(policy
        ? { budgetGuard: createApprovalBudgetGuard({ policy, approvals, now: () => Date.now(), ledger }) }
        : {}),
    });
    if (!result.ok) {
      writeErr(`approve-${result.reason}\n`);
      return result.reason === "expired" ? 2 : 1;
    }
    writeOut(`approved:${result.allowRef}\n`);
    return 0;
  } catch (err) {
    writeErr(`approve-failed:${err instanceof Error ? err.message : "unknown"}\n`);
    return 1;
  } finally {
    await ledger.close();
  }
}
