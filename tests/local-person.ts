/** A person at the terminal of `verax install` or `verax panel`, for the tests. Run as a program it is one in a process of its own. */
import { strict as assert } from "node:assert";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

import { runLocal, type LocalDeps, type LocalFlags } from "../packages/body/src/local-run.ts";

export const ENTER = "\r";
export const CTRL_C = "\x03";
export const CTRL_D = "\x04";

export type Person = {
  press(keys: string): void;
  /** Everything shown so far. */
  shown(): string;
  /** Waits until `what` has been shown `times` times. */
  sees(what: string | RegExp, times?: number): Promise<RegExpMatchArray>;
  /** The ports a browser was opened at. */
  opened: number[];
  exit: Promise<number>;
  /** The window is closed: from now on every write to it fails. */
  closeWindow(): void;
};

export const NOWHERE = resolve("no-protected-install-here");

export function sit(home: string, command: "install" | "panel" = "install", flags: LocalFlags = {}, deps: LocalDeps = {}): Person {
  const input = new PassThrough();
  const output = new PassThrough();
  let text = "";
  output.on("data", (chunk: Buffer) => (text += chunk.toString("utf8")));
  // What readline writes to move the cursor is not something a person reads.
  const shown = (): string => text.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replaceAll("\r", "");
  const opened: number[] = [];
  let over = false;
  const exit = runLocal(command, flags, {
    input,
    output,
    home,
    protectedDir: () => NOWHERE,
    open: async (port) => (opened.push(port), true),
    waits: { unfinishedMs: 0, portlessMs: 20_000, stepMs: 20 },
    ...deps,
  }).finally(() => (over = true));
  return {
    press: (keys) => void input.write(keys),
    shown,
    sees: async (what, times = 1) => {
      const pattern = typeof what === "string" ? new RegExp(what.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g") : new RegExp(what.source, "g");
      for (const until = performance.now() + 60_000; ; ) {
        const found = [...shown().matchAll(pattern)];
        if (found.length >= times) return found[times - 1]!;
        if (over || performance.now() > until) assert.fail(`never shown: ${what}\n${shown()}`);
        await new Promise((next) => setTimeout(next, 10));
      }
    },
    opened,
    exit,
    closeWindow: () => void output.destroy(Object.assign(new Error("write EIO"), { code: "EIO" })),
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [home, command, flags] = process.argv.slice(2) as [string, "install" | "panel", string];
  const person = sit(home, command, JSON.parse(flags) as LocalFlags, { waits: { unfinishedMs: 20_000, portlessMs: 30_000, stepMs: 50 } });
  process.on("message", (keys: string) => person.press(keys));
  const code = await person.exit;
  process.send!({ code, shown: person.shown(), opened: person.opened }, () => process.exit(0));
}
