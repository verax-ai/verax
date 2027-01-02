/**
 * What an installer does with files and tools in a run of the simulated Windows, noted with whether elevated work was
 * safe right before each call. The notes judge nothing.
 *
 * Two limits: a function of `fs` that a test itself puts in place is called by the installer, so its own work is noted
 * as the installer's unless it is in `outside`; and one that answers without calling on leaves no note.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { isUtf8 } from "node:buffer";
import fs from "node:fs";
import promises from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { posix, win32 } from "node:path";
import { fileURLToPath } from "node:url";

import type { Known } from "./install-windows-calls.ts";
import type { Safe } from "./install-windows-safe.ts";

export type NoteKind = "look" | "change" | "tool";

export type Note = {
  run: number;
  kind: NoteKind;
  op: string;
  /** Below the root of the machine, with slashes. Null for a tool that names nothing there. */
  path: string | null;
  /** Whether the call takes everything below `path` with it. */
  tree: boolean;
  /** Whether the call came to its end. */
  ok: boolean;
  q: boolean;
  q0: boolean;
};

/** The root of one machine, as paths are measured from it. */
export type Root = { readonly path: string; readonly windows: boolean; readonly names: readonly string[]; readonly known: Map<string, string | null> };

/** What one run carries in the context of Node. */
export type RunRecord = {
  run: number;
  root: Root;
  notes: Note[];
  /**
   * `q` and `q0` of this run. A note asks for no comparison of the hives: fields that a test sets by hand are seen from
   * the next place on that `windowsSafe` names, at each comparison of the hives and at the beginning of `safe()`.
   */
  safe: () => Safe;
  /** The functions outside of the table that this run called. */
  unlisted: string[];
  /** False from the cut on: the computer is off. */
  on: boolean;
};

export function runRecord(run: number, root: Root, notes: Note[], safe: () => Safe): RunRecord {
  return { run, root, notes, safe, unlisted: [], on: true };
}

// Paths

const WINDOWS_ROOT = /^(?:\\\\\?\\)?[A-Za-z]:[\\/]/;

function strip(path: string, windows: boolean): string {
  if (!windows || !path.startsWith("\\\\?\\")) return path;
  const rest = path.slice(4);
  return /^UNC\\/i.test(rest) ? `\\\\${rest.slice(4)}` : rest;
}

/** The absolute path, from the text alone, and its names. */
function absolute(path: string, windows: boolean, cwd?: string): string[] {
  const ways = windows ? win32 : posix;
  const plain = strip(path, windows);
  const whole = ways.isAbsolute(plain) && (!windows || /^[A-Za-z]:|^[\\/]{2}/.test(plain)) ? ways.resolve(plain) : ways.resolve(cwd ?? process.cwd(), plain);
  const { root } = ways.parse(whole);
  const top = root.replace(/[\\/]+$/, "").replaceAll("\\", "/");
  const rest = whole.slice(root.length);
  return [top, ...(rest === "" ? [] : rest.split(ways.sep))];
}

const folded = (name: string, windows: boolean): string => (windows ? name.toLowerCase() : name);

export function rootOf(path: string, windows = process.platform === "win32" || WINDOWS_ROOT.test(path)): Root {
  const names = absolute(path, windows);
  return { path, windows, names: names.map((name) => folded(name, windows)), known: new Map() };
}

/** The names behind the root, or null when `names` is not at or below it. */
function behind(root: Root, names: string[]): string[] | null {
  const top = root.names;
  if (names.length < top.length) return null;
  for (let i = 0; i < top.length; i += 1) {
    if (folded(names[i]!, root.windows) !== top[i]) return null;
  }
  return names.slice(top.length);
}

/** How many bytes a valid UTF-8 sequence at `at` has, or 0. */
function sequence(bytes: Uint8Array, at: number): number {
  const a = bytes[at]!;
  if (a < 0x80) return 1;
  const b = bytes[at + 1] ?? -1;
  const cont = (n: number): boolean => n >= 0x80 && n <= 0xbf;
  if (a >= 0xc2 && a <= 0xdf) return cont(b) ? 2 : 0;
  if (a >= 0xe0 && a <= 0xef) {
    const low = a === 0xe0 ? 0xa0 : 0x80;
    const high = a === 0xed ? 0x9f : 0xbf;
    return b >= low && b <= high && cont(bytes[at + 2] ?? -1) ? 3 : 0;
  }
  if (a >= 0xf0 && a <= 0xf4) {
    const low = a === 0xf0 ? 0x90 : 0x80;
    const high = a === 0xf4 ? 0x8f : 0xbf;
    return b >= low && b <= high && cont(bytes[at + 2] ?? -1) && cont(bytes[at + 3] ?? -1) ? 4 : 0;
  }
  return 0;
}

/** One name of a path, with the slash in front of it. A name that is no UTF-8 has two. */
function nameOf(bytes: Buffer): string {
  if (isUtf8(bytes)) return `/${bytes.toString("utf8")}`;
  let out = "//";
  for (let at = 0; at < bytes.length; ) {
    const n = sequence(bytes, at);
    if (n === 0) {
      out += `%${bytes[at]!.toString(16).toUpperCase().padStart(2, "0")}`;
      at += 1;
    } else {
      out += bytes[at] === 0x25 ? "%25" : bytes.toString("utf8", at, at + n);
      at += n;
    }
  }
  return out;
}

/** `path` as a note writes it, or null when it is not below `root`. */
export function notePath(root: Root, path: string | Uint8Array): string | null {
  if (typeof path === "string") {
    const had = root.known.get(path);
    if (had !== undefined) return had;
    const names = behind(root, absolute(path, root.windows));
    const out = names === null ? null : names.length === 0 ? "/" : `/${names.join("/")}`;
    // Only a whole path is kept: another depends on the directory of the process.
    if (root.windows ? /^[A-Za-z]:[\\/]/.test(path) : path.startsWith("/")) {
      if (root.known.size >= 4096) root.known.clear();
      root.known.set(path, out);
    }
    return out;
  }
  const bytes = Buffer.from(path.buffer, path.byteOffset, path.byteLength);
  const latin = bytes.toString("latin1");
  const ways = root.windows ? win32 : posix;
  const cwd = ways.isAbsolute(latin) ? undefined : Buffer.from(process.cwd()).toString("latin1");
  const names = absolute(latin, root.windows, cwd);
  const top = root.names;
  if (names.length < top.length) return null;
  for (let i = 0; i < top.length; i += 1) {
    if (folded(Buffer.from(names[i]!, "latin1").toString("utf8"), root.windows) !== top[i]) return null;
  }
  if (names.length === top.length) return "/";
  let out = "";
  for (let i = top.length; i < names.length; i += 1) out += nameOf(Buffer.from(names[i]!, "latin1"));
  return out;
}

/** Whether the note's path is `path` or lies below it, or lies above it and the note takes its tree. */
export function touches(note: Pick<Note, "path" | "tree">, path: string): boolean {
  if (note.path === null) return false;
  const windows = process.platform === "win32";
  const a = folded(note.path, windows);
  const b = folded(path, windows);
  const under = (inner: string, outer: string): boolean => inner === outer || inner.startsWith(outer === "/" ? "/" : `${outer}/`);
  return under(a, b) || (note.tree && under(b, a));
}

// The layer

type Call = (this: unknown, ...args: unknown[]) => unknown;
type Place = string | Buffer;

type Layer = {
  context: AsyncLocalStorage<RunRecord | undefined>;
  /** What each descriptor that was opened in a run was opened as. */
  opened: Map<number, Place>;
};

const LAYER = Symbol.for("verax.install-windows-notes");
const holder = globalThis as unknown as Record<symbol, Layer | undefined>;

const { O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_TRUNC } = fs.constants;

function onlyReads(flags: unknown): boolean {
  if (flags === undefined || flags === null) return true;
  if (typeof flags === "string") return flags === "r" || flags === "rs" || flags === "sr";
  if (typeof flags === "number") return (flags & (O_WRONLY | O_RDWR)) === O_RDONLY && (flags & (O_CREAT | O_TRUNC)) === 0;
  return false;
}

const recursive = (options: unknown): boolean => typeof options === "object" && options !== null && (options as { recursive?: unknown }).recursive === true;

function placeOf(value: unknown): Place | undefined {
  if (typeof value === "string") return value;
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof URL) {
    try {
      return fileURLToPath(value);
    } catch {
      return undefined;
    }
  }
  return undefined;
}

type End = { kind: NoteKind; op: string; at: number; fd?: boolean; tree?: (args: unknown[]) => boolean };
type Row = { ends: (args: unknown[]) => End[] };

const one = (kind: NoteKind, op: string, more: Partial<End> = {}): Row => {
  const ends: End[] = [{ kind, op, at: 0, ...more }];
  return { ends: () => ends };
};
const look = (op: string, more?: Partial<End>): [string, Row] => [op, one("look", op, more)];
const change = (op: string, more?: Partial<End>): [string, Row] => [op, one("change", op, more)];

const openLook: End[] = [{ kind: "look", op: "openSync", at: 0 }];
const openChange: End[] = [{ kind: "change", op: "openSync", at: 0 }];
const copyEnds: End[] = [
  { kind: "look", op: "copyFileSync", at: 0 },
  { kind: "change", op: "copyFileSync", at: 1 },
];
const always = (): boolean => true;
const renameEnds: End[] = [
  { kind: "change", op: "renameSync from", at: 0, tree: always },
  { kind: "change", op: "renameSync to", at: 1, tree: always },
];
const withRecursive = (args: unknown[]): boolean => recursive(args[1]);

const TABLE = new Map<string, Row>([
  look("accessSync"),
  look("existsSync"),
  look("lstatSync"),
  look("statSync"),
  look("readdirSync", { tree: withRecursive }),
  look("readlinkSync"),
  look("realpathSync"),
  look("readFileSync", { fd: true }),
  ["openSync", { ends: (args) => (onlyReads(args[1]) ? openLook : openChange) }],
  look("fstatSync", { fd: true }),
  look("readSync", { fd: true }),
  change("mkdirSync"),
  change("rmdirSync"),
  change("rmSync", { tree: withRecursive }),
  change("unlinkSync"),
  change("chmodSync"),
  change("writeFileSync", { fd: true }),
  change("writeSync", { fd: true }),
  change("fchmodSync", { fd: true }),
  change("fchownSync", { fd: true }),
  change("fsyncSync", { fd: true }),
  change("symlinkSync", { at: 1 }),
  ["copyFileSync", { ends: () => copyEnds }],
  ["renameSync", { ends: () => renameEnds }],
]);

export const UNLISTED = "the notes of the simulated Windows do not know this function of fs";

function noted(record: RunRecord, kind: NoteKind, op: string, path: string | null, tree: boolean, safe: Safe): Note {
  const note: Note = { run: record.run, kind, op, path, tree, ok: false, q: safe.q, q0: safe.q0 };
  record.notes.push(note);
  return note;
}

function install(): Layer {
  const context = new AsyncLocalStorage<RunRecord | undefined>();
  const opened = new Map<number, Place>();

  /** The real function, called without a context. */
  const through = (real: Call, self: unknown, args: unknown[]): unknown => context.exit(() => real.apply(self, args));

  const listed = (name: string, real: Call, row: Row): Call =>
    function (this: unknown, ...args: unknown[]): unknown {
      const record = context.getStore();
      if (record === undefined || !record.on) {
        const got = record === undefined ? real.apply(this, args) : through(real, this, args);
        if (name === "openSync") opened.delete(got as number);
        return got;
      }
      const made: Note[] = [];
      let safe: Safe | undefined;
      for (const end of row.ends(args)) {
        const given = args[end.at];
        const place = end.fd && typeof given === "number" ? opened.get(given) : placeOf(given);
        if (place === undefined) continue;
        const path = notePath(record.root, place);
        if (path === null) continue;
        safe ??= record.safe();
        made.push(noted(record, end.kind, end.op, path, end.tree?.(args) ?? false, safe));
      }
      const got = through(real, this, args);
      for (const note of made) note.ok = true;
      if (name === "openSync") {
        const place = placeOf(args[0]);
        if (place === undefined) opened.delete(got as number);
        else opened.set(got as number, typeof place === "string" ? place : Buffer.from(place));
      }
      return got;
    };

  const unlisted = (name: string, real: Call): Call =>
    function (this: unknown, ...args: unknown[]): unknown {
      const record = context.getStore();
      if (record === undefined) return real.apply(this, args);
      if (record.on) {
        const below = (value: unknown): boolean => {
          const place = placeOf(value);
          return place !== undefined && notePath(record.root, place) !== null;
        };
        const first = args[0];
        const named = typeof first === "number" ? opened.get(first) : undefined;
        if ((named !== undefined && below(named)) || below(first) || below(args[1])) {
          record.unlisted.push(name);
          throw new Error(`${UNLISTED}: ${name}`);
        }
      }
      return through(real, this, args);
    };

  const closing = (real: Call): Call =>
    function (this: unknown, ...args: unknown[]): unknown {
      opened.delete(args[0] as number);
      return context.getStore() === undefined ? real.apply(this, args) : through(real, this, args);
    };

  /** Keeps what Node hangs on a function, with the same layer over a function there. */
  const kept = (wrapper: Call, real: Call, again: (call: Call) => Call): Call => {
    Object.defineProperty(wrapper, "name", { value: real.name, configurable: true });
    Object.defineProperty(wrapper, "length", { value: real.length, configurable: true });
    for (const key of Reflect.ownKeys(real)) {
      if (key === "name" || key === "length" || key === "prototype" || key === "arguments" || key === "caller" || key === "native") continue;
      const found = Object.getOwnPropertyDescriptor(real, key)!;
      if (typeof found.value === "function") found.value = again(found.value as Call);
      Object.defineProperty(wrapper, key, found);
    }
    return wrapper;
  };

  const over = (module: Record<string, unknown>, prefix: string, table: Map<string, Row>): void => {
    for (const name of Object.keys(module)) {
      const found = Object.getOwnPropertyDescriptor(module, name)!;
      // Classes and constants stay.
      if (typeof found.value !== "function" || /^[A-Z]/.test(name)) continue;
      const real = found.value as Call & { native?: Call };
      const row = table.get(name);
      const make = (call: Call, as: string): Call => (name === "closeSync" && prefix === "" ? closing(call) : row ? listed(name, call, row) : unlisted(as, call));
      const wrapper = kept(make(real, `${prefix}${name}`), real, (call) => make(call, `${prefix}${name}`));
      if (typeof real.native === "function") {
        const native = real.native;
        Object.defineProperty(wrapper, "native", { ...Object.getOwnPropertyDescriptor(real, "native")!, value: kept(make(native, `${prefix}${name}.native`), native, (call) => make(call, `${prefix}${name}.native`)) });
      }
      module[name] = wrapper;
    }
  };

  over(fs as unknown as Record<string, unknown>, "", TABLE);
  over(promises as unknown as Record<string, unknown>, "fs/promises.", new Map());
  syncBuiltinESMExports();
  return { context, opened };
}

const layer = (holder[LAYER] ??= install());

/** Calls `call` in the context of this run. */
export function within<T>(record: RunRecord, call: () => T): T {
  return layer.context.run(record, call);
}

/** Wraps a function so that it runs in the context of no run. */
export function outside<A extends unknown[], R>(call: (...args: A) => R): (...args: A) => R {
  return function (this: unknown, ...args: A): R {
    return layer.context.exit(() => call.apply(this, args));
  };
}

// Tools

/** The notes of a known call of a tool, made before it is answered. `answered` writes their `ok`. */
export function toolNotes(record: RunRecord, known: Known): Note[] {
  if (!record.on) return [];
  const { call, values } = known;
  const places: [string, boolean][] = [];
  const add = (where: string | undefined, tree: boolean): void => {
    if (where === undefined) return;
    const path = notePath(record.root, where);
    if (path !== null) places.push([path, tree]);
  };
  if (call.name === "operator-list" || call.name === "operator-enroll") {
    // They work in a process of their own, or are only an answer: what they really touch is not seen here.
    add(values.state, true);
  } else if (call.name === "npm-install" || call.name === "npm-install-tarball") {
    add(values.codeDir, true);
  } else {
    if (values.target !== undefined) {
      const all = values.target.endsWith("\\*");
      const tree = all || (win32.basename(call.tool).toLowerCase() === "icacls.exe" && call.words.includes("/T"));
      add(all ? values.target.slice(0, -2) : values.target, tree);
    }
    if (call.stdin === "paths") for (const path of known.paths ?? []) add(path, false);
  }
  const safe = record.safe();
  if (places.length === 0) return [noted(record, "tool", call.name, null, false, safe)];
  return places.map(([path, tree]) => noted(record, "tool", call.name, path, tree, safe));
}

export function answered(notes: readonly Note[], status: number | null): void {
  for (const note of notes) note.ok = status === 0;
}

/** The error of a run that called a function outside of the table. */
export type Unlisted = Error & { returned?: number };

export function unlistedError(names: readonly string[], returned?: number): Unlisted {
  const error: Unlisted = new Error(`${UNLISTED}: ${[...new Set(names)].join(", ")}`);
  if (returned !== undefined) error.returned = returned;
  return error;
}
