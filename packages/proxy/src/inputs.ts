import { join } from "node:path";
import { sha256Canonical } from "./hash.ts";
import { appendDurable, ledgerFs } from "./ledger.ts";
import { readLedgerLines } from "./ledger-lines.ts";
import type { DecisionInputs, InputsLog } from "./types.ts";

type Row = { ref: string; inputs: DecisionInputs };

export class MemoryInputsLog implements InputsLog {
  private readonly rows = new Map<string, DecisionInputs>();

  async append(ref: string, inputs: DecisionInputs): Promise<void> {
    this.rows.set(ref, inputs);
  }

  async get(ref: string): Promise<DecisionInputs | null> {
    return this.rows.get(ref) ?? null;
  }

  async getMatching(ref: string, hash: string): Promise<DecisionInputs | null> {
    const row = this.rows.get(ref);
    if (!row) return null;
    return sha256Canonical(row) === hash ? row : null;
  }

  async readIndex(): Promise<Map<string, DecisionInputs>> {
    const map = new Map<string, DecisionInputs>();
    for (const [ref, inputs] of this.rows) {
      map.set(`${sha256Canonical(inputs)}:${ref}`, inputs);
    }
    return map;
  }
}

export class FileInputsLog implements InputsLog {
  private readonly dir: string;
  private readonly resolve: (() => { active: string; all: string[] }) | undefined;
  private readonly note: ((ref: string, inputs: DecisionInputs) => void) | undefined;

  constructor(
    dir: string,
    resolve?: () => { active: string; all: string[] },
    note?: (ref: string, inputs: DecisionInputs) => void,
  ) {
    this.dir = dir;
    this.resolve = resolve;
    this.note = note;
  }

  private paths(): { active: string; all: string[] } {
    if (this.resolve) return this.resolve();
    const root = join(this.dir, "inputs.jsonl");
    return { active: root, all: [root] };
  }

  async append(ref: string, inputs: DecisionInputs): Promise<void> {
    await appendDurable(this.paths().active, `${JSON.stringify({ ref, inputs })}\n`);
    // Handed to the ledger in memory: the decision that follows needs the
    // principal for its index line and must not read this file back.
    this.note?.(ref, inputs);
  }

  async get(ref: string): Promise<DecisionInputs | null> {
    let found: DecisionInputs | null = null;
    for (const path of this.paths().all) {
      let text: string;
      try {
        text = await ledgerFs.readFile(path, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
        throw err;
      }
      for (const line of text.split("\n")) {
        if (line === "") continue;
        const row = JSON.parse(line) as Row;
        if (row.ref === ref) found = row.inputs;
      }
    }
    return found;
  }

  async getMatching(ref: string, hash: string): Promise<DecisionInputs | null> {
    let found: DecisionInputs | null = null;
    for (const path of this.paths().all) {
      let text: string;
      try {
        text = await ledgerFs.readFile(path, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
        throw err;
      }
      for (const line of text.split("\n")) {
        if (line === "") continue;
        const row = JSON.parse(line) as Row;
        if (row.ref !== ref) continue;
        if (sha256Canonical(row.inputs) === hash) found = row.inputs;
      }
    }
    return found;
  }

  /** One read of every inputs file. The last row for a ref and hash wins, as `getMatching` does. */
  async readIndex(): Promise<Map<string, DecisionInputs>> {
    const map = new Map<string, DecisionInputs>();
    for (const path of this.paths().all) {
      let text: string;
      try {
        text = await ledgerFs.readFile(path, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
        throw err;
      }
      for (const line of text.split("\n")) {
        if (line === "") continue;
        const row = JSON.parse(line) as Row;
        if (typeof row.ref !== "string") continue;
        map.set(`${sha256Canonical(row.inputs)}:${row.ref}`, row.inputs);
      }
    }
    return map;
  }
}

/**
 * The inputs files read for a report, never written. A line with a repeated
 * member name is left out, and `unreadLines` counts each such physical line
 * once however many lookups read it. Lookups answer as `FileInputsLog`'s do
 * on the lines left. The proxy, the operator removal and revocation syncs and
 * the session taint rebuild keep `FileInputsLog`: the rows they read feed
 * what they write and sign.
 */
export class CheckedInputsLog implements InputsLog {
  private readonly files: () => readonly string[];
  private readonly leftOut = new Map<string, Set<number>>();

  constructor(files: () => readonly string[]) {
    this.files = files;
  }

  async append(): Promise<void> {
    throw new Error("inputs-readonly");
  }

  async get(ref: string): Promise<DecisionInputs | null> {
    let found: DecisionInputs | null = null;
    for (const row of this.rows()) if (row.ref === ref) found = row.inputs;
    return found;
  }

  async getMatching(ref: string, hash: string): Promise<DecisionInputs | null> {
    let found: DecisionInputs | null = null;
    for (const row of this.rows()) {
      if (row.ref === ref && sha256Canonical(row.inputs) === hash) found = row.inputs;
    }
    return found;
  }

  async readIndex(): Promise<Map<string, DecisionInputs>> {
    const map = new Map<string, DecisionInputs>();
    for (const row of this.rows()) {
      if (typeof row.ref !== "string") continue;
      map.set(`${sha256Canonical(row.inputs)}:${row.ref}`, row.inputs);
    }
    return map;
  }

  /** Lines left out so far, each physical line once. */
  unreadLines(): number {
    let n = 0;
    for (const lines of this.leftOut.values()) n += lines.size;
    return n;
  }

  private rows(): Row[] {
    const rows: Row[] = [];
    for (const path of this.files()) {
      const read = readLedgerLines(path);
      if (read.unreadAt.length > 0) {
        const seen = this.leftOut.get(path) ?? new Set<number>();
        for (const n of read.unreadAt) seen.add(n);
        this.leftOut.set(path, seen);
      }
      for (const line of read.lines) rows.push(JSON.parse(line) as Row);
    }
    return rows;
  }
}

/** The ref+hash map from one read, when the log can build it. Null means the caller walks record by record. */
export async function readInputsIndex(log: InputsLog): Promise<Map<string, DecisionInputs> | null> {
  const reader = log as InputsLog & { readIndex?: () => Promise<Map<string, DecisionInputs>> };
  if (typeof reader.readIndex !== "function") return null;
  return reader.readIndex();
}

/** The inputs row `hash` names. Last-row `get` is not this. A `getMatching` that returns some other row is not this either. */
export async function inputsMatchingHash(
  log: InputsLog,
  ref: string,
  hash: string,
): Promise<DecisionInputs | null> {
  const matching = log as InputsLog & { getMatching?: (ref: string, hash: string) => Promise<DecisionInputs | null> };
  const row = typeof matching.getMatching === "function" ? await matching.getMatching(ref, hash) : await log.get(ref);
  if (!row) return null;
  return sha256Canonical(row) === hash ? row : null;
}

const STASH = Symbol.for("verax.inputsLog");

export function inputsLogFor(ledger: object): InputsLog {
  const bag = ledger as {
    dir?: unknown;
    inputsPaths?: () => { active: string; all: string[] };
    noteInputs?: (ref: string, inputs: DecisionInputs) => void;
    [STASH]?: InputsLog;
  };
  if (bag[STASH]) return bag[STASH];
  const resolve = typeof bag.inputsPaths === "function" ? () => bag.inputsPaths!() : undefined;
  const note = typeof bag.noteInputs === "function" ? (ref: string, inputs: DecisionInputs) => bag.noteInputs!(ref, inputs) : undefined;
  const log = typeof bag.dir === "string" ? new FileInputsLog(bag.dir, resolve, note) : new MemoryInputsLog();
  bag[STASH] = log;
  return log;
}
