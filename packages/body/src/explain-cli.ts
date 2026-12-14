/**
 * `verax explain <stateDir> <ref>` reads a ledger without taking its lock.
 * A running body holds `ledger.lock`; this command has to work beside it.
 * The model line uses the same escapes as `verax model pin`.
 */
import { readFileSync, statSync } from "node:fs";

import type { SignedDecisionRecord } from "@cedulon/core";
import {
  CheckedInputsLog,
  explain,
  listPieceFiles,
  readLedgerLines,
  terminalText,
  type Ledger,
  type LedgerEffect,
} from "@verax-ai/proxy";
import { escapeOperatorLine } from "./downstream-pin.ts";

const USAGE = `usage: verax explain <stateDir> <ref>

  Prints the model line, the decision and the reason. The model line is the
  model identifier, the digest or none, and whether that digest was measured,
  read from the inputs row the decision signed; "model unverified" when that
  row changed after signing. When the inputs name a taint source, also prints
  the rule and the record id of the call that tainted the session.
  A ledger line with a repeated member name is left out; their number is
  printed as unread-lines and the exit code is then 1.
  When the asked ref sits on a line left out, the command names that ref
  as left out and prints the count. It does not call the ref unknown.
  Does not take the ledger lock.
`;

/**
 * The lines left out of each file for a repeated member name, by line number,
 * so a file explain reads more than once counts each line once.
 */
type LeftOut = Map<string, Set<number>>;

function readJsonl(path: string, leftOut: LeftOut): unknown[] {
  const read = readLedgerLines(path);
  if (read.unreadAt.length > 0) {
    const seen = leftOut.get(path) ?? new Set<number>();
    for (const n of read.unreadAt) seen.add(n);
    leftOut.set(path, seen);
  }
  return read.lines.map((line) => JSON.parse(line) as unknown);
}

function leftOutCount(leftOut: LeftOut): number {
  let n = 0;
  for (const lines of leftOut.values()) n += lines.size;
  return n;
}

/** The closing quote is part of the needle, so `"ref":"n"` is not `"ref":"n1"`. */
function leftOutNamesRef(leftOut: LeftOut, ref: string): boolean {
  const needle = `"ref":${JSON.stringify(ref)}`;
  for (const [path, nums] of leftOut) {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch {
      continue;
    }
    const lines = text.split("\n");
    for (const n of nums) {
      if ((lines[n - 1] ?? "").includes(needle)) return true;
    }
  }
  return false;
}

function asEffect(value: unknown): LedgerEffect | null {
  if (value === null || typeof value !== "object") return null;
  const rec = value as { row?: unknown };
  if (rec.row !== null && typeof rec.row === "object") return value as LedgerEffect;
  return null;
}

function readOnlyLedger(dir: string, leftOut: LeftOut): Ledger {
  const pieces = () => listPieceFiles(dir);
  const ledger = {
    dir,
    inputsPaths: () => {
      const files = pieces();
      const all = files.map((p) => p.inputs);
      return { active: all[all.length - 1] ?? "", all };
    },
    async decisions(): Promise<SignedDecisionRecord[]> {
      const rows: SignedDecisionRecord[] = [];
      for (const piece of pieces()) {
        for (const row of readJsonl(piece.decisions, leftOut)) {
          rows.push(row as SignedDecisionRecord);
        }
      }
      return rows;
    },
    async effects(): Promise<LedgerEffect[]> {
      const rows: LedgerEffect[] = [];
      for (const piece of pieces()) {
        for (const row of readJsonl(piece.effects, leftOut)) {
          const effect = asEffect(row);
          if (effect) rows.push(effect);
        }
      }
      return rows;
    },
    async appendDecision(): Promise<void> {
      throw new Error("explain-readonly");
    },
    async appendDecisionChained(): Promise<void> {
      throw new Error("explain-readonly");
    },
    async appendEffect(): Promise<void> {
      throw new Error("explain-readonly");
    },
    async lastDecisionHash(): Promise<string | null> {
      return null;
    },
    async exportExtract(): Promise<never> {
      throw new Error("explain-readonly");
    },
  };
  return ledger;
}

export async function runExplain(
  argv: readonly string[],
  stdout: { write(s: string): unknown },
  stderr: { write(s: string): unknown },
): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h")) {
    stdout.write(USAGE);
    return 0;
  }
  const stateDir = argv[0];
  const ref = argv[1];
  if (!stateDir || !ref || stateDir.startsWith("-") || ref.startsWith("-")) {
    stderr.write(USAGE);
    return 78;
  }
  try {
    if (!statSync(stateDir).isDirectory()) {
      stderr.write("explain-failed: not a directory\n");
      return 1;
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    stderr.write(code === "ENOENT" ? "explain-failed: no such directory\n" : "explain-failed: not a directory\n");
    return 1;
  }
  const leftOut: LeftOut = new Map();
  try {
    const inputsLog = new CheckedInputsLog(() => listPieceFiles(stateDir).map((piece) => piece.inputs));
    const result = await explain(readOnlyLedger(stateDir, leftOut), ref, { inputsLog, reportLeftOut: true });
    const unreadLines = leftOutCount(leftOut) + (result.unreadLines ?? 0);
    if (result.modelUnverified) {
      stdout.write("model unverified\n");
    } else if (result.model) {
      const digest = result.model.digest === null ? "none" : result.model.digest;
      const expected = result.model.expectedDigest === undefined ? "" : ` expected ${result.model.expectedDigest}`;
      stdout.write(`${escapeOperatorLine(`model ${result.model.id} digest ${digest} ${result.model.source}${expected}`)}\n`);
    } else {
      stdout.write("model none\n");
    }
    const claims = result.record.claims;
    stdout.write(`ref: ${terminalText(String(claims.ref ?? ref))}\n`);
    stdout.write(`decision: ${terminalText(String(claims.decision ?? ""))}\n`);
    stdout.write(`reason: ${terminalText(String(claims.reasonCode ?? ""))}\n`);
    const taint = result.sessionTaint;
    if (taint) {
      stdout.write(`rule: ${terminalText(taint.rule ?? "")}\n`);
      stdout.write(`rule text: ${terminalText(taint.ruleText ?? "")}\n`);
      stdout.write(`taint source: ${terminalText(taint.sourceRecordId)}\n`);
      stdout.write(`taint source ref: ${terminalText(taint.sourceRef)}\n`);
    }
    // What was printed came from the lines that were read; a line left out
    // keeps the explanation from passing.
    if (unreadLines > 0) {
      stdout.write(`unread-lines: ${unreadLines}\n`);
      return 1;
    }
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : "explain-failed";
    if (message.startsWith("explain-unknown-ref:")) {
      const asked = message.slice("explain-unknown-ref:".length);
      if (leftOutNamesRef(leftOut, asked)) {
        stderr.write(`explain-failed: ref ${terminalText(asked)} left out\n`);
        stderr.write(`unread-lines: ${leftOutCount(leftOut)}\n`);
        return 1;
      }
      stderr.write(`explain-failed: unknown ref\n`);
      return 1;
    }
    stderr.write(`explain-failed: ${terminalText(message.replace(/[\r\n]+/g, " ").slice(0, 300))}\n`);
    return 1;
  }
}
