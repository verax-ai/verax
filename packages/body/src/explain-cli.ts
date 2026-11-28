/**
 * `verax explain <stateDir> <ref>` reads one decision without taking the
 * ledger lock. The model line uses the same escapes as `verax model pin`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { SignedDecisionRecord } from "@cedulon/core";
import { explain, listPieceFiles, terminalText, type Ledger, type LedgerEffect } from "@verax-ai/proxy";
import { escapeOperatorLine } from "./downstream-pin.ts";

function readRows<T>(path: string): T[] {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  const rows: T[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    rows.push(JSON.parse(line) as T);
  }
  return rows;
}

export async function runExplain(argv: readonly string[], write: (s: string) => void): Promise<number> {
  const stateDir = argv[0];
  const ref = argv[1];
  if (stateDir === undefined || ref === undefined || stateDir.startsWith("-") || ref.startsWith("-")) {
    write("verax explain <stateDir> <ref>\n");
    return 64;
  }
  try {
    const pieces = listPieceFiles(stateDir);
    const decisions = pieces.flatMap((piece) => readRows<SignedDecisionRecord>(piece.decisions));
    const effects = pieces.flatMap((piece) => readRows<LedgerEffect>(piece.effects));
    const inputs = pieces.map((piece) => piece.inputs);
    const ledger = {
      dir: stateDir,
      decisions: async () => decisions,
      effects: async () => effects,
      inputsPaths: () => ({
        active: inputs[inputs.length - 1] ?? join(stateDir, "inputs.jsonl"),
        all: inputs,
      }),
    } as unknown as Ledger;
    const result = await explain(ledger, ref);
    if (result.modelUnverified) {
      write("model unverified\n");
    } else if (result.model) {
      const digest = result.model.digest === null ? "none" : result.model.digest;
      const expected = result.model.expectedDigest === undefined ? "" : ` expected ${result.model.expectedDigest}`;
      write(`${escapeOperatorLine(`model ${result.model.id} digest ${digest} ${result.model.source}${expected}`)}\n`);
    } else {
      write("model none\n");
    }
    write(`${terminalText(result.finding.summary)}\n`);
    return 0;
  } catch (err) {
    const message = err instanceof Error && err.message !== "" ? err.message : "explain-failed";
    write(`${terminalText(message)}\n`);
    return 1;
  }
}
