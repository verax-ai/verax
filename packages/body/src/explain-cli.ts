/**
 * `verax explain <stateDir> <ref>` reads a ledger without taking its lock.
 * A running body holds `ledger.lock`; this command has to work beside it.
 * The model line uses the same escapes as `verax model pin`.
 */
import { readFileSync, statSync } from "node:fs";

import type { SignedDecisionRecord } from "@cedulon/core";
import {
  explain,
  listPieceFiles,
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
  Does not take the ledger lock.
`;

function readJsonl(path: string): unknown[] {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  const rows: unknown[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    rows.push(JSON.parse(line) as unknown);
  }
  return rows;
}

function asEffect(value: unknown): LedgerEffect | null {
  if (value === null || typeof value !== "object") return null;
  const rec = value as { row?: unknown };
  if (rec.row !== null && typeof rec.row === "object") return value as LedgerEffect;
  return null;
}

function readOnlyLedger(dir: string): Ledger {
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
        for (const row of readJsonl(piece.decisions)) {
          rows.push(row as SignedDecisionRecord);
        }
      }
      return rows;
    },
    async effects(): Promise<LedgerEffect[]> {
      const rows: LedgerEffect[] = [];
      for (const piece of pieces()) {
        for (const row of readJsonl(piece.effects)) {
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
  try {
    const result = await explain(readOnlyLedger(stateDir), ref);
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
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : "explain-failed";
    if (message.startsWith("explain-unknown-ref:")) {
      stderr.write(`explain-failed: unknown ref\n`);
      return 1;
    }
    stderr.write(`explain-failed: ${terminalText(message.replace(/[\r\n]+/g, " ").slice(0, 300))}\n`);
    return 1;
  }
}
