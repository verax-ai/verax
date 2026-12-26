import { existsSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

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

/** Throws when the disk cannot say whether the switch is there. */
function switchIsThere(stateDir: string): boolean {
  return statSync(haltSwitchPath(stateDir), { throwIfNoEntry: false })?.isFile() ?? false;
}

/** The switch is seen to be there. */
export function isHaltedSwitchFile(stateDir: string): boolean {
  try {
    return switchIsThere(stateDir);
  } catch {
    return false;
  }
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

/** If the process flag is set and the switch path is free, write the empty file. A written file owns the halt; the flag is then dropped. */
export function persistHaltedSwitch(stateDir: string): boolean {
  if (isHaltedSwitchFile(stateDir)) {
    clearProcessHalted(stateDir);
    return true;
  }
  if (!isProcessHalted(stateDir)) return false;
  const path = haltSwitchPath(stateDir);
  try {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    if (existsSync(path)) return false;
    writeFileSync(path, "", { encoding: "utf8", mode: 0o600, flag: "wx" });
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
  persistHaltedSwitch(stateDir);
  if (isProcessHalted(stateDir)) return true;
  const key = keyOf(stateDir);
  try {
    const there = switchIsThere(stateDir);
    unseen.delete(key);
    return there;
  } catch (err) {
    if (!unseen.has(key)) {
      const code = (err as NodeJS.ErrnoException).code ?? "UNKNOWN";
      process.stderr.write(`verax-proxy: ${terminalText(haltSwitchPath(stateDir))} cannot be looked at (${terminalText(code)}): no tool runs until it can\n`);
    }
    unseen.add(key);
    return true;
  }
}
