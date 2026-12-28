import { existsSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { makeDirs, syncName } from "./append-line.ts";
import { terminalText } from "./policy.ts";

/**
 * Process-wide halt gate. The on-disk switch is `<stateDir>/halted`. The
 * process flag is only for a halt whose file could not be written; once the
 * file is there it is the single source of truth and the flag is cleared.
 * The set lives on `globalThis` so source and dist copies of this module
 * share one flag.
 */
const FLAG = Symbol.for("verax.process-halt");
export const HALT_SWITCH = "halted";

type HaltBag = { dirs: Set<string> };

function bag(): HaltBag {
  const g = globalThis as typeof globalThis & { [FLAG]?: HaltBag };
  const existing = g[FLAG];
  if (existing) return existing;
  const created: HaltBag = { dirs: new Set<string>() };
  g[FLAG] = created;
  return created;
}

function keyOf(stateDir: string): string {
  return resolve(stateDir);
}

export function haltSwitchPath(stateDir: string): string {
  return join(stateDir, HALT_SWITCH);
}

/** What stands at the path of the switch: the switch, nothing, something that is no file, or what the disk cannot say. */
export type SwitchState = "there" | "absent" | "blocked" | "unreadable";

function look(stateDir: string): { at: SwitchState; fault?: string } {
  try {
    const found = statSync(haltSwitchPath(stateDir), { throwIfNoEntry: false });
    return { at: found === undefined ? "absent" : found.isFile() ? "there" : "blocked" };
  } catch (err) {
    return { at: "unreadable", fault: (err as NodeJS.ErrnoException).code ?? "UNKNOWN" };
  }
}

/** One look. Two of them can differ, so who acts on the answer and tells about it keeps the answer. */
export function switchState(stateDir: string): SwitchState {
  return look(stateDir).at;
}

/** Writes the switch. True when this call made it, false when it was there. Throws when it can be neither. */
export function makeHaltSwitch(stateDir: string): boolean {
  // Nothing else comes first where the directory is there.
  if (!existsSync(stateDir)) makeDirs(stateDir);
  try {
    writeFileSync(haltSwitchPath(stateDir), "", { encoding: "utf8", mode: 0o600, flag: "wx" });
    return true;
  } catch (err) {
    if (switchState(stateDir) === "there") return false;
    throw err;
  }
}

/**
 * The names of the switch and of its directory reach the disk. For whoever finds the switch as well: the one who made
 * it may have failed at one of these steps.
 */
export function nameHaltSwitch(stateDir: string): void {
  syncName(haltSwitchPath(stateDir));
  makeDirs(stateDir);
}

export function markProcessHalted(stateDir: string): void {
  bag().dirs.add(keyOf(stateDir));
}

export function isProcessHalted(stateDir: string): boolean {
  return bag().dirs.has(keyOf(stateDir));
}

export function clearProcessHalted(stateDir: string): void {
  bag().dirs.delete(keyOf(stateDir));
}

/** If the process flag is set and the switch path is free, write the empty file. One that a power cut leaves owns the halt; the flag is then dropped. */
export function persistHaltedSwitch(stateDir: string): boolean {
  if (!isProcessHalted(stateDir)) return switchState(stateDir) === "there";
  try {
    makeHaltSwitch(stateDir);
    // `haltBody` writes a line beside it, which does this. Here nothing follows.
    nameHaltSwitch(stateDir);
    clearProcessHalted(stateDir);
    return true;
  } catch {
    return false;
  }
}

/** The directories whose switch could not be looked at the last time, so that stderr says it once. */
const unseen = new Set<string>();

/** A switch that cannot be looked at may be there, and stops the proxy until it can. */
export function isProxyHalted(stateDir: string): boolean {
  if (isProcessHalted(stateDir) && !persistHaltedSwitch(stateDir)) return true;
  const key = keyOf(stateDir);
  const { at, fault } = look(stateDir);
  if (at !== "unreadable") {
    unseen.delete(key);
    return at === "there";
  }
  if (!unseen.has(key)) {
    process.stderr.write(`verax-proxy: ${terminalText(haltSwitchPath(stateDir))} cannot be looked at (${terminalText(fault ?? "")}): no tool runs until it can\n`);
  }
  unseen.add(key);
  return true;
}
