import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, mkdirSync, openSync, readFileSync, readdirSync, unlinkSync } from "node:fs";
import { join } from "node:path";

import { canonical } from "@cedulon/core";
import {
  appendLine,
  clearProcessHalted,
  isProcessHalted,
  ledgerLineVerdict,
  makeHaltSwitch,
  markProcessHalted,
  persistHaltedSwitch,
  switchState,
  whenLetGo,
  type ControlSignature,
} from "@verax-ai/proxy";
import { closeIncidentsOnResume } from "./incidents.ts";
import { markHistoryUnavailable } from "./memory-store.ts";
import { actAsOwner, invokedBy } from "./state-owner.ts";

/**
 * The proxy refuses every call while `<stateDir>/halted` is a regular file, or
 * while this process has marked a halt that could not persist that file.
 * The process flag is set only when that write fails; a written file is the
 * single source of truth, so a later `verax resume` in another process can
 * lift a normal halt by removing the file. A flag-only halt (path blocked)
 * is lifted in this process by `resumeBody` — HTTP `POST /api/resume`.
 * The file is the switch and stays empty. Who flipped it and when goes to
 * `halt-history.jsonl` beside it, one line per halt or resume, so the panel
 * can say "stopped by operator-7 at 14:02" and a resume is not silent.
 *
 * The history file itself stays plain text. Each line is copied into the
 * ledger as a signed control record (subject `verax.halt` or `verax.resume`)
 * when the body opens, when `POST /api/halt` or `POST /api/resume` returns,
 * or on the next call. A CLI halt is not in the ledger until one of those,
 * and that delay is part of the record rather than something the file hides.
 * Calls refused while halted are signed deny records, and they come after
 * the halt control record in the chain.
 *
 * An HTTP halt or resume made with the operator's passkey carries that
 * assertion on its line, and the control record carries it on from there.
 * A memory integrity failure uses `via: "integrity"` and
 * `by: "verax:memory-integrity"`.
 */
export type HaltEvent = {
  action: "halt" | "resume";
  atMs: number;
  by: string;
  via: "cli" | "http" | "integrity";
  signature?: ControlSignature;
  /** Integrity halt only: the incident this switch is bound to. */
  eventId?: string;
  triggerCode?: string;
  memoryHead?: { seq: number; lastHash: string };
};

/** `switch` says why no tool runs although no switch is seen: it could not be written, or cannot be looked at. */
export type HaltState = { halted: boolean; since?: HaltEvent; switch?: "unwritten" | "unreadable" };

const SWITCH = "halted";
const HISTORY = "halt-history.jsonl";

function oneLine(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  return text.replace(/[\r\n]+/g, " ").slice(0, 300);
}

const STATE_DIR_ENTRIES = new Set([
  "decisions.jsonl",
  "effects.jsonl",
  "starts.jsonl",
  "heartbeat.json",
  "ledger.lock",
  "keys",
  "policy.json",
  "verax.env",
  SWITCH,
  HISTORY,
]);

/**
 * An operator types this path by hand, and a body only reads the switch in its
 * own state directory. Writing the switch anywhere else would answer `halted`
 * while the running body keeps allowing calls. An empty directory stays
 * allowed, since a body started on it reads the switch. A directory this
 * process may not list is left to the write that follows, which names the
 * permission error.
 */
function checkStateDir(stateDir: string): { problem: string } | { empty: boolean } {
  let entries: string[];
  try {
    entries = readdirSync(stateDir);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return { problem: "no such directory" };
    if (code === "ENOTDIR") return { problem: "not a directory" };
    return { empty: false };
  }
  if (entries.length === 0) return { empty: true };
  return entries.some((name) => STATE_DIR_ENTRIES.has(name))
    ? { empty: false }
    : { problem: "no ledger files there" };
}

/** The same check for `verax watch`, which halts on its own: the refusal to print, or null. */
export function notStateDir(stateDir: string): string | null {
  const checked = checkStateDir(stateDir);
  return "problem" in checked ? `not-a-state-dir: ${oneLine(stateDir)}: ${checked.problem}; nothing was halted` : null;
}

function appendHistory(stateDir: string, event: HaltEvent): void {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  // Neither a link nor a second name of another file: root writes here too where it may not change its account.
  const open = (path: string): number => {
    const fd = openSync(path, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
    if (process.platform === "win32" || fstatSync(fd).nlink === 1) return fd;
    closeSync(fd);
    throw new Error(`${HISTORY} has a second name`);
  };
  appendLine(join(stateDir, HISTORY), JSON.stringify(event), { sync: true, open });
}

/**
 * SHA-256 of the newest history line, as the control record names that line
 * (`lineHash`), or `null` when there is none. A signed halt or resume binds
 * this, so its assertion fits only the line it is appended after.
 */
export function historyTail(stateDir: string): string | null {
  let raw: string;
  try {
    raw = readFileSync(join(stateDir, HISTORY), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
  const lines = raw
    .split("\n")
    .map((line) => line.replace(/\r$/, ""))
    .filter((line) => line.trim() !== "");
  const last = lines[lines.length - 1];
  if (last === undefined) return null;
  return createHash("sha256").update(canonical(last), "utf8").digest("hex");
}

function haltVia(raw: unknown): HaltEvent["via"] {
  if (raw === "http" || raw === "integrity") return raw;
  return "cli";
}

function lastHalt(stateDir: string): HaltEvent | undefined {
  let raw: string;
  try {
    raw = readFileSync(join(stateDir, HISTORY), "utf8");
  } catch {
    return undefined;
  }
  const lines = raw.split("\n").filter((line) => line.trim() !== "");
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i] ?? "";
    if (ledgerLineVerdict(line) === "leave-out") continue;
    try {
      const row = JSON.parse(line) as Partial<HaltEvent>;
      if (row.action === "halt" && typeof row.atMs === "number" && typeof row.by === "string") {
        const event: HaltEvent = { action: "halt", atMs: row.atMs, by: row.by, via: haltVia(row.via) };
        if (typeof row.eventId === "string" && row.eventId !== "") event.eventId = row.eventId;
        if (typeof row.triggerCode === "string" && row.triggerCode !== "") event.triggerCode = row.triggerCode;
        const head = row.memoryHead;
        if (head && typeof head === "object" && typeof head.seq === "number" && typeof head.lastHash === "string") {
          event.memoryHead = { seq: head.seq, lastHash: head.lastHash };
        }
        return event;
      }
      if (row.action === "resume") return undefined;
    } catch {
      // A torn last line says nothing about who halted.
    }
  }
  return undefined;
}

/** The state when the switch is there. */
function haltedBy(stateDir: string): HaltState {
  const since = lastHalt(stateDir);
  return since ? { halted: true, since } : { halted: true };
}

/** Whether the switch is there, and who made it. */
export function readHalt(stateDir: string): HaltState {
  return switchState(stateDir) === "there" ? haltedBy(stateDir) : { halted: false };
}

/** What the gate does, for whoever asks whether tools run. One look at the switch, after a halt that waits to be written had its try. */
export function haltShown(stateDir: string): HaltState {
  if (isProcessHalted(stateDir)) persistHaltedSwitch(stateDir);
  const at = switchState(stateDir);
  if (at === "there") return haltedBy(stateDir);
  if (isProcessHalted(stateDir)) return { halted: true, switch: "unwritten" };
  return at === "unreadable" ? { halted: true, switch: at } : { halted: false };
}

/**
 * Halting twice is one halt: the first line keeps saying who stopped it. When this throws, the body is halted, and only
 * that line is missing or not safe on the disk.
 */
export function haltBody(
  stateDir: string,
  by: string,
  via: HaltEvent["via"],
  now = Date.now(),
  signature?: ControlSignature,
  incident?: Pick<HaltEvent, "eventId" | "triggerCode" | "memoryHead">,
): HaltState {
  let made: boolean;
  try {
    made = makeHaltSwitch(stateDir);
  } catch (err) {
    process.stderr.write(`verax: halt: ${oneLine(err)}\n`);
    markProcessHalted(stateDir);
    try {
      made = makeHaltSwitch(stateDir);
    } catch {
      markHistoryUnavailable(stateDir);
      return { halted: true, switch: "unwritten" };
    }
  }
  // The file is the single source of truth once it exists. History is a
  // separate write: an older flag-only halt must not survive a later
  // successful switch, even if the history line cannot be appended.
  clearProcessHalted(stateDir);
  if (made) {
    appendHistory(stateDir, {
      action: "halt",
      atMs: now,
      by,
      via,
      ...(signature ? { signature } : {}),
      ...(incident?.eventId ? { eventId: incident.eventId } : {}),
      ...(incident?.triggerCode ? { triggerCode: incident.triggerCode } : {}),
      ...(incident?.memoryHead ? { memoryHead: incident.memoryHead } : {}),
    });
  }
  return haltedBy(stateDir);
}

/**
 * Resuming a body that is not halted changes nothing and writes nothing.
 * Undelivered incidents are verified/re-signed and written to the outbox, or
 * marked closed-pending-delivery with an atomic write. If that mark cannot be
 * written, this throws and the body stays halted. The history line is
 * appended after the mark: if the append throws, the body stays halted
 * rather than running again with no record of who let it. Then the switch
 * is removed. A later integrity halt is a new event. Pending outbox files stay.
 * While the disk cannot say whether the switch is there, nothing is done.
 */
export function resumeBody(
  stateDir: string,
  by: string,
  via: HaltEvent["via"],
  now = Date.now(),
  signature?: ControlSignature,
  keysDir?: string | null,
): HaltState {
  const at = switchState(stateDir);
  if (at === "unreadable") return { halted: true, switch: at };
  if (at === "there" || isProcessHalted(stateDir)) {
    closeIncidentsOnResume(stateDir, at === "there" ? haltedBy(stateDir) : { halted: true }, keysDir);
    appendHistory(stateDir, { action: "resume", atMs: now, by, via, ...(signature ? { signature } : {}) });
    if (at === "there") removeSwitch(join(stateDir, SWITCH));
    clearProcessHalted(stateDir);
  }
  return { halted: false };
}

/** Without the look that `rmSync` takes first: one that fails would leave the switch, and the line that it is gone. */
function removeSwitch(path: string): void {
  whenLetGo(`remove ${path}`, () => {
    try {
      unlinkSync(path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    }
  });
}

export function runHalt(
  stateDir: string,
  writeErr: (s: string) => void = (s) => process.stderr.write(s),
): number {
  if (!stateDir) {
    writeErr("verax halt <stateDir>\n");
    return 78;
  }
  const checked = checkStateDir(stateDir);
  if ("problem" in checked) {
    writeErr(`halt-failed: not-a-state-dir: ${oneLine(stateDir)}: ${checked.problem}; nothing was halted\n`);
    return 1;
  }
  // A stop is written also when this fails: whose file it is matters less.
  const kept = actAsOwner(stateDir);
  if (kept) writeErr(`note: ${kept}; written as ${invokedBy()}\n`);
  let state: HaltState;
  try {
    state = haltBody(stateDir, invokedBy(), "cli");
  } catch (err) {
    // The switch comes first, the line in the history after it: a full disk can keep the second out.
    writeErr(`halted, but ${HISTORY} may have no line for it: ${oneLine(err)}\n`);
    return 1;
  }
  if (state.switch !== undefined) {
    writeErr("halt-failed: switch-unwritable\n");
    return 1;
  }
  writeErr("halted\n");
  if (checked.empty) writeErr("note: this directory was empty; no body has written here yet\n");
  return 0;
}

export function runResume(
  stateDir: string,
  writeErr: (s: string) => void = (s) => process.stderr.write(s),
): number {
  if (!stateDir) {
    writeErr("verax resume <stateDir>\n");
    return 78;
  }
  const checked = checkStateDir(stateDir);
  if ("problem" in checked) {
    writeErr(`resume-failed: not-a-state-dir: ${oneLine(stateDir)}: ${checked.problem}; nothing was resumed\n`);
    return 1;
  }
  const at = switchState(stateDir);
  if (at === "blocked") {
    writeErr(
      "resume-failed: switch-path-blocked; a running body may hold the halt in memory; clear the path and use POST /api/resume\n",
    );
    return 1;
  }
  const unreadable = "resume-failed: switch-unreadable; the disk cannot say whether the body is halted\n";
  if (at === "unreadable") {
    writeErr(unreadable);
    return 1;
  }
  if (at === "absent" && !isProcessHalted(stateDir)) {
    writeErr(
      "not halted: no switch in this directory\n" +
        "note: a running body that could not write its switch keeps the halt in memory; GET /api/halt on it tells, POST /api/resume lifts it\n",
    );
    return 0;
  }
  const kept = actAsOwner(stateDir);
  if (kept) {
    writeErr(`resume-failed: ${kept}\n`);
    return 1;
  }
  let state: HaltState;
  try {
    state = resumeBody(stateDir, invokedBy(), "cli", Date.now(), undefined, process.env.VERAX_KEYS_DIR);
  } catch (err) {
    writeErr(`resume-failed: ${oneLine(err)}\n`);
    return 1;
  }
  if (state.halted) {
    writeErr(unreadable);
    return 1;
  }
  writeErr("resumed\n");
  return 0;
}
