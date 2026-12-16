import { readFileSync } from "node:fs";

import { loadPolicy, terminalText, type Policy } from "@verax-ai/proxy";

import { PolicyRehearsalError, rehearsePolicy, type RehearsalReport } from "./policy-rehearsal.ts";

const USAGE = `usage: verax policy rehearse --policy <file> [--since <duration>] [--brain <id>] [--json] <stateDir>

  --policy <file>   policy to rehearse. It is not installed and the file is not written.
  --since <duration>
                    keep decisions whose timestamp is at or after the moment
                    the command starts, minus this duration. A duration is a
                    number and a unit: ms, s, m or h. For example 30m or 2h.
  --brain <id>      keep decisions whose inputs row names that brain.
                    A decision with no matching inputs row is left out.
  --json            one JSON object on stdout. The values are the ledger's.
  <stateDir>        ledger directory. Nothing in it is written. No tool runs.

held is the ledger's defer. A decision that stays allow, deny or held is
unchanged, including when the rule id differs. When the rehearsed policy's
hash is the hash on the record, the decision is unchanged. Otherwise a
decision the rehearsal cannot reproduce is not rehearsable: it is not counted as
unchanged or as changed. That includes a rule that needs an argument, a
counter, free space or argument text the record does not keep, a
data-class policy whose depth check runs before any rule and reads
arguments the record does not keep, a higher disk limit than the recorded
policy, which the proxy checks before any rule, an
allow or a hold whose recorded policy snapshot is missing or unreadable, a
deny for memory.get or audit.explain that would become an allow or a hold,
and a timestamp outside -8.64e15..8.64e15.

Exit 0 when no rehearsed decision changes. Decisions that cannot be
rehearsed are counted on their own and do not change this exit code.
Exit 1 when some rehearsed decision changes, and when a ledger line was left
out because it repeats a member name: the count is printed as unread lines.
Exit 2 on usage or when the policy or the ledger cannot be read.

A rehearsal shows what the recorded calls would get.
It says nothing about calls that were never made.
`;

const UNITS: Record<string, number> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 };

export function parseSince(value: string): number {
  const match = /^(\d+(?:\.\d+)?)(ms|s|m|h)$/.exec(value);
  if (!match) throw new PolicyRehearsalError("duration needs ms, s, m or h");
  const ms = Number(match[1]) * UNITS[match[2]!]!;
  if (!Number.isFinite(ms) || ms < 1 || ms > Number.MAX_SAFE_INTEGER) {
    throw new PolicyRehearsalError("duration out of range");
  }
  return ms;
}

function cell(value: string): string {
  return terminalText(value);
}

export function renderRehearsal(report: RehearsalReport, json: boolean): string {
  if (json) return `${JSON.stringify(report)}\n`;
  const lines = [`unchanged\t${report.unchanged}`];
  for (const [pair, count] of Object.entries(report.changes)) lines.push(`${pair}\t${count}`);
  const skipped = report.skipped.length;
  lines.push(`not rehearsable\t${skipped}`);
  if (report.unreadLines !== undefined && report.unreadLines > 0) lines.push(`unread lines\t${report.unreadLines}`);
  for (const [reason, count] of Object.entries(report.notRehearsable)) {
    lines.push(["reason", reason, String(count)].join("\t"));
  }
  if (report.changed.length > 0) {
    lines.push("changed");
    lines.push(["id", "time", "brain", "tool", "from", "rule", "to", "rule"].join("\t"));
    for (const row of report.changed) {
      lines.push(
        [row.id, row.time, row.brain, row.tool, row.from, row.rule ?? "-", row.to, row.newRule ?? "-"].map(cell).join("\t"),
      );
    }
  }
  if (skipped > 0) {
    lines.push("not rehearsed");
    lines.push(["id", "time", "brain", "tool", "reason"].join("\t"));
    for (const row of report.skipped) {
      lines.push([row.id, row.time ?? "-", row.brain ?? "-", row.tool ?? "-", row.reason].map(cell).join("\t"));
    }
  }
  return `${lines.join("\n")}\n`;
}

type Io = { write(s: string): unknown };

function fail(stderr: Io, message: string): number {
  stderr.write(`${terminalText(message)}\n`);
  return 2;
}

function usage(stderr: Io): number {
  stderr.write(USAGE);
  return 2;
}

export function runPolicy(argv: readonly string[], stdout: Io, stderr: Io, now: () => number = Date.now): number {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    stdout.write(USAGE);
    return argv.length === 0 ? 2 : 0;
  }
  if (argv[0] !== "rehearse") return usage(stderr);
  const args = argv.slice(1);
  if (args.includes("--help") || args.includes("-h")) {
    stdout.write(USAGE);
    return 0;
  }
  const seen = new Set<string>();
  let policyPath: string | undefined;
  let since: string | undefined;
  let brain: string | undefined;
  let json = false;
  let stateDir: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--json") {
      if (seen.has(arg)) return fail(stderr, "duplicate option: --json");
      seen.add(arg);
      json = true;
      continue;
    }
    if (!arg.startsWith("-")) {
      if (stateDir !== undefined) return fail(stderr, "one state directory");
      stateDir = arg;
      continue;
    }
    if (arg !== "--policy" && arg !== "--since" && arg !== "--brain") return fail(stderr, `unknown option: ${arg}`);
    if (seen.has(arg)) return fail(stderr, `duplicate option: ${arg}`);
    seen.add(arg);
    const value = args[i + 1];
    if (value === undefined || value.startsWith("-")) return fail(stderr, `missing value for ${arg}`);
    i += 1;
    if (arg === "--policy") policyPath = value;
    if (arg === "--since") since = value;
    if (arg === "--brain") brain = value;
  }
  if (policyPath === undefined || stateDir === undefined) return usage(stderr);

  let text: string;
  try {
    text = readFileSync(policyPath, "utf8");
  } catch {
    return fail(stderr, "cannot read policy file");
  }
  let policy: Policy;
  try {
    policy = loadPolicy(text);
  } catch (err) {
    if (err instanceof SyntaxError) return fail(stderr, err.message);
    return fail(stderr, err instanceof Error && err.message !== "" ? err.message : "policy cannot be read");
  }

  try {
    let notBeforeMs: number | undefined;
    if (since !== undefined) notBeforeMs = now() - parseSince(since);
    const report = rehearsePolicy(stateDir, policy, {
      ...(notBeforeMs !== undefined ? { notBeforeMs } : {}),
      ...(brain !== undefined ? { brain } : {}),
    });
    stdout.write(renderRehearsal(report, json));
    // A ledger line left out may be a decision that would change.
    return report.changed.length > 0 || (report.unreadLines ?? 0) > 0 ? 1 : 0;
  } catch (err) {
    const message = err instanceof Error && err.message !== "" ? err.message : "rehearsal failed";
    const line = message.split(/\r?\n/, 1)[0];
    return fail(stderr, line === undefined || line === "" ? "rehearsal failed" : line);
  }
}
