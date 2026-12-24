import { join, relative } from "node:path";
import { sha256Canonical } from "./hash.ts";
import { appendDurable, LedgerRepeatedMemberError, ledgerFs } from "./ledger.ts";
import { readLedgerLines, repeatedMemberLine } from "./ledger-lines.ts";
import type { DecisionInputs, InputsLog } from "./types.ts";
import { ledgerWritesAdmitted } from "./write-admit.ts";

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
  private readonly note: ((ref: string, inputs: DecisionInputs, inputsHash: string) => void) | undefined;
  private readonly ledger: object | undefined;
  private readonly guardOwned: (() => void) | undefined;
  private sealed = false;
  private readonly inflight = new Set<Promise<void>>();

  constructor(
    dir: string,
    resolve?: () => { active: string; all: string[] },
    note?: (ref: string, inputs: DecisionInputs, inputsHash: string) => void,
    bound?: { ledger?: object; guardOwned?: () => void },
  ) {
    this.dir = dir;
    this.resolve = resolve;
    this.note = note;
    this.ledger = bound?.ledger;
    this.guardOwned = bound?.guardOwned;
    // Close may already be in progress. A log born now is sealed, same as one
    // that existed when close started. An admitted write can still append.
    if (ledgerWritersSealed(this.ledger)) this.sealed = true;
  }

  /** No new append is accepted. One already running is left for `drain`. */
  seal(): void {
    this.sealed = true;
  }

  pending(): number {
    return this.inflight.size;
  }

  drain(): Promise<void> {
    return Promise.allSettled([...this.inflight]).then(() => undefined);
  }

  private paths(): { active: string; all: string[] } {
    if (this.resolve) return this.resolve();
    const root = join(this.dir, "inputs.jsonl");
    return { active: root, all: [root] };
  }

  /** The ledger's seam is the only writer; `inputsHash` is the hash it was handed. */
  async append(ref: string, inputs: DecisionInputs, inputsHash?: string): Promise<void> {
    if (this.sealed && !(this.ledger !== undefined && ledgerWritesAdmitted(this.ledger))) {
      throw new Error("ledger-closed");
    }
    this.guardOwned?.();
    const run = appendDurable(this.paths().active, `${JSON.stringify({ ref, inputs })}\n`, {
      owned: this.guardOwned,
      // Handed to the ledger in memory under the hash the decision that follows
      // signs. A row written with no hash is not noted.
      onDurable: () => {
        if (inputsHash !== undefined) this.note?.(ref, inputs, inputsHash);
      },
    });
    this.inflight.add(run);
    try {
      await run;
    } finally {
      this.inflight.delete(run);
    }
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
      for (const row of rowsOfInputsFile(this.dir, path, text)) {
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
      for (const row of rowsOfInputsFile(this.dir, path, text)) {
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
      for (const row of rowsOfInputsFile(this.dir, path, text)) {
        if (typeof row.ref !== "string") continue;
        map.set(`${sha256Canonical(row.inputs)}:${row.ref}`, row.inputs);
      }
    }
    return map;
  }
}

function inputsRel(dir: string, path: string): string {
  const rel = relative(dir, path).replaceAll("\\", "/");
  return rel === "" ? "inputs.jsonl" : rel;
}

/** A repeated member name stops the read before any caller is given a row. */
function rowsOfInputsFile(dir: string, path: string, text: string): Row[] {
  const repeated = repeatedMemberLine(text);
  if (repeated !== null) {
    throw new LedgerRepeatedMemberError(`inputs-line-repeated-member:${inputsRel(dir, path)}:${repeated}`);
  }
  const rows: Row[] = [];
  for (const line of text.split("\n")) {
    if (line === "") continue;
    rows.push(JSON.parse(line) as Row);
  }
  return rows;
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
const WRITERS_SEALED = Symbol.for("verax.writersSealed");

function ledgerWritersSealed(ledger: object | undefined): boolean {
  if (ledger === undefined) return false;
  return (ledger as { [WRITERS_SEALED]?: boolean })[WRITERS_SEALED] === true;
}

export function inputsLogFor(ledger: object): InputsLog {
  const bag = ledger as {
    dir?: unknown;
    inputsPaths?: () => { active: string; all: string[] };
    noteInputs?: (ref: string, inputs: DecisionInputs, inputsHash: string) => void;
    [STASH]?: InputsLog;
  };
  if (bag[STASH]) return bag[STASH];
  const resolve = typeof bag.inputsPaths === "function" ? () => bag.inputsPaths!() : undefined;
  const note =
    typeof bag.noteInputs === "function"
      ? (ref: string, inputs: DecisionInputs, inputsHash: string) => bag.noteInputs!(ref, inputs, inputsHash)
      : undefined;
  const host = bag as { guardOwnedWrite?: () => void };
  const guardOwned = typeof host.guardOwnedWrite === "function" ? () => host.guardOwnedWrite!() : undefined;
  const log =
    typeof bag.dir === "string" ? new FileInputsLog(bag.dir, resolve, note, { ledger, guardOwned }) : new MemoryInputsLog();
  bag[STASH] = log;
  return log;
}
