/**
 * `verax taint clear` appends one line. It does not open the ledger and does
 * not sign anything: the body copies the line into a signed record on its
 * next sync. A tool call has no path here.
 */
import { readdirSync, statSync } from "node:fs";

import { appendTaintClearLine, terminalText } from "@verax-ai/proxy";
import { actAsOwner, invokedBy } from "./state-owner.ts";

const USAGE = `usage: verax taint clear <stateDir> --session <jti>

  Clears that token's session taint. The body signs the clear the next time
  it syncs. A tool call cannot clear a session.
`;

function option(argv: readonly string[], name: string): string | null {
  const i = argv.indexOf(name);
  if (i < 0) return null;
  const value = argv[i + 1];
  if (value === undefined || value.startsWith("-")) return null;
  return value;
}

function stateProblem(stateDir: string): string | null {
  let entries: string[];
  try {
    if (!statSync(stateDir).isDirectory()) return "not a directory";
    entries = readdirSync(stateDir);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return "no such directory";
    return "not a directory";
  }
  const names = new Set(entries);
  if (names.has("decisions.jsonl") || names.has("ledger.lock") || names.has("pieces") || names.has("halted")) {
    return null;
  }
  return "no ledger files there";
}

export function runTaint(
  argv: readonly string[],
  stdout: { write(s: string): unknown },
  stderr: { write(s: string): unknown },
): number {
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    stdout.write(USAGE);
    return argv.includes("--help") || argv.includes("-h") ? 0 : 78;
  }
  if (argv[0] !== "clear") {
    stderr.write(USAGE);
    return 64;
  }
  const session = option(argv, "--session");
  const stateDir = argv.slice(1).find((arg) => arg !== "--session" && arg !== session);
  if (!stateDir || !session || stateDir.startsWith("-")) {
    stderr.write(USAGE);
    return 78;
  }
  const problem = stateProblem(stateDir);
  if (problem) {
    stderr.write(`taint-clear-failed: ${problem}\n`);
    return 1;
  }
  const kept = actAsOwner(stateDir);
  if (kept) {
    stderr.write(`taint-clear-failed: ${kept}\n`);
    return 1;
  }
  try {
    appendTaintClearLine(stateDir, { session, by: invokedBy(), atMs: Date.now() });
  } catch (err) {
    const message = err instanceof Error ? err.message : "taint-clear-failed";
    stderr.write(`taint-clear-failed: ${terminalText(message.replace(/[\r\n]+/g, " ").slice(0, 300))}\n`);
    return 1;
  }
  stdout.write("taint-clear appended\n");
  return 0;
}
