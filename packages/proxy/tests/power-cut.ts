// What a disk can have left when the power goes. Code works on the files of a
// directory here, each step that it takes on them is noted, and with it what a
// cut right behind that step leaves.
import fs, { lstatSync, readdirSync, statSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { dirname, join, relative } from "node:path";

import { approvalFs } from "../src/approvals.ts";
import { ledgerFs } from "../src/ledger.ts";

/** A file has what it had at its last sync, but for `zeros`. */
export const LEFT = {
  zeros: "every name and size is there, and what was not synced reads as zeros",
  short: "every name is there",
  journal: "the names are those at the last sync of any file",
  strict: "a name is there once its directory was synced",
} as const;
export type Kind = keyof typeof LEFT;
export type Files = Map<string, Buffer>;
/** `notes`: what the caller had noted by then. */
export type Moment<T> = { step: string; notes: T; left: Record<Kind, Files> };

/** A file, whatever its names are at the moment. `name` is one of them. */
type Node = { name: string; durable: Buffer };

const STEPS = [
  "openSync", "closeSync", "writeSync", "writeFileSync", "truncateSync", "ftruncateSync", "fsyncSync",
  "renameSync", "linkSync", "unlinkSync", "rmSync", "mkdirSync",
] as const;
type Step = (typeof STEPS)[number];

/** Notes what `run` does to the files in `dir`, one moment for each step, and the last one when it is done. */
export async function moments<T extends object>(dir: string, notes: T, run: (notes: T) => unknown): Promise<Moment<T>[]> {
  const real = Object.fromEntries(STEPS.map((name) => [name, fs[name]])) as Record<Step, (...args: unknown[]) => unknown>;
  const { readFileSync: read, existsSync: exists } = fs;
  const open = ledgerFs.open;
  const { renameSync: takes } = approvalFs;
  const seen: Moment<T>[] = [];
  const live = new Map<string, Node>();
  /** Every directory below `dir`, and whether its own name is on the disk for sure. */
  const directories = new Map<string, boolean>();
  for (const name of readdirSync(dir, { recursive: true, encoding: "utf8" }).map((one) => one.replaceAll("\\", "/"))) {
    if (statSync(join(dir, name)).isDirectory()) directories.set(name, true);
    else live.set(name, { name, durable: read(join(dir, name)) });
  }
  const strict = new Map(live);
  let journal = new Map(live);
  /** What a handle is of. For a directory another file is open. */
  const held = new Map<unknown, string>();
  const ofDirectory = new Set<unknown>();
  // What a step calls itself is a part of it.
  let within = false;
  // Whether it synced is seen, and not read from what it was asked: Node 24 passes over `flush` for text.
  let flushed = false;

  const inside = (at: unknown): string | undefined => {
    const name = relative(dir, String(held.get(at) ?? at)).replaceAll("\\", "/");
    return name.startsWith("..") || /^\w:/.test(name) ? undefined : name;
  };
  const now = ({ name }: Node): Buffer => read(join(dir, name));
  const born = (name: string): void => void (live.has(name) || live.set(name, { name, durable: Buffer.alloc(0) }));
  const synced = (name: string): void => {
    const node = live.get(name)!;
    node.durable = now(node);
    journal = new Map(live);
  };
  const syncedDirectory = (path: string): void => {
    const here = (name: string): boolean => join(dir, name, "..") === join(path);
    for (const name of [...strict.keys()]) if (here(name)) strict.delete(name);
    for (const [name, node] of live) if (here(name)) strict.set(name, node);
    for (const name of directories.keys()) if (here(name)) directories.set(name, true);
    journal = new Map(live);
  };
  const reached = (name: string): boolean => dirname(name) === "." || (directories.get(dirname(name)) === true && reached(dirname(name)));
  const zeros = (node: Node): Buffer => now(node).map((byte, i) => (byte === node.durable[i] ? byte : 0)) as Buffer;
  const note = (step: string): void => {
    const files = (names: Map<string, Node>, of = ({ durable }: Node) => durable): Files => new Map([...names].map(([name, node]) => [name, of(node)]));
    within = true;
    const left = { zeros: files(live, zeros), short: files(live), journal: files(journal), strict: new Map([...files(strict)].filter(([name]) => reached(name))) };
    within = false;
    seen.push({ step, notes: structuredClone(notes), left });
  };
  const gone = (name: string | undefined): string | undefined => {
    const node = live.get(name ?? "");
    if (name === undefined || !node) return undefined;
    live.delete(name);
    if (node.name === name) node.name = [...live].find(([, one]) => one === node)?.[0] ?? name;
    return name;
  };

  const changes: Record<Step, (result: unknown, args: unknown[], existed: boolean) => string | undefined> = {
    openSync: (fd, [path], existed) => {
      const name = inside(path);
      if (name === undefined) return undefined;
      held.set(fd, String(path));
      if (existed) return undefined;
      born(name);
      return name;
    },
    closeSync: (_, [fd]) => void (held.delete(fd), ofDirectory.delete(fd)),
    writeSync: (_, [fd]) => inside(fd),
    truncateSync: (_, [path]) => inside(path),
    ftruncateSync: (_, [fd]) => inside(fd),
    writeFileSync: (_, [target], existed) => {
      const name = inside(target);
      if (name === undefined) return undefined;
      born(name);
      if (existed) live.get(name)!.durable = Buffer.alloc(0);
      if (flushed) {
        note(`writeFileSync ${name}, before its sync`);
        synced(name);
      }
      return name;
    },
    fsyncSync: (_, [fd]) => {
      if (ofDirectory.has(fd)) syncedDirectory(held.get(fd)!);
      else if (inside(fd) !== undefined) synced(inside(fd)!);
      return inside(fd);
    },
    renameSync: (_, [from, to]) => {
      const node = live.get(inside(from) ?? "");
      if (!node) return undefined;
      const name = inside(to)!;
      live.set(name, node);
      gone(inside(from));
      return name;
    },
    linkSync: (_, [from, to]) => {
      const node = live.get(inside(from) ?? "");
      if (!node) return undefined;
      live.set(inside(to)!, node);
      return inside(to);
    },
    unlinkSync: (_, [path]) => gone(inside(path)),
    rmSync: (_, [path]) => gone(inside(path)),
    mkdirSync: (_, [path]) => {
      let made: string | undefined;
      for (let name = inside(path); name && !directories.has(name); name = dirname(name).replace(/^\.$/, "")) directories.set((made = name), false);
      return made;
    },
  };
  for (const step of STEPS) {
    Object.assign(fs, {
      [step]: (...args: unknown[]) => {
        if (within) {
          flushed ||= step === "fsyncSync";
          return real[step](...args);
        }
        within = true;
        flushed = false;
        let result: unknown;
        const existed = typeof args[0] === "string" && exists(args[0]);
        try {
          // Windows opens and syncs no directory. What somebody wants of one is noted all the same.
          const directory = step === "openSync" && existed && lstatSync(String(args[0])).isDirectory();
          if (directory) ofDirectory.add((result = real.openSync(process.execPath, "r")));
          else if (step !== "fsyncSync" || !ofDirectory.has(args[0])) result = real[step](...args);
          if (directory) held.set(result, String(args[0]));
        } finally {
          within = false;
        }
        const name = ofDirectory.has(result) ? undefined : changes[step](result, args, existed);
        if (name !== undefined) note(`${step} ${name}`);
        return result;
      },
    });
  }
  syncBuiltinESMExports();
  // The queue holds on to the function that was there when it was loaded.
  approvalFs.renameSync = (from, to) => fs.renameSync(from, to);
  ledgerFs.open = (async (path: string, flags: string) => {
    const existed = exists(path);
    const fh = await open(path, flags);
    const name = inside(path)!;
    held.set(fh.fd, path);
    if (!existed) {
      born(name);
      note(`open ${name}`);
    }
    for (const step of ["write", "sync"] as const) {
      const one = fh[step].bind(fh) as (...args: unknown[]) => Promise<unknown>;
      Object.assign(fh, {
        [step]: async (...args: unknown[]) => {
          const result = await one(...args);
          if (step === "sync") synced(name);
          note(`${step} ${name}`);
          return result;
        },
      });
    }
    return fh;
  }) as typeof ledgerFs.open;
  try {
    await run(notes);
    note("done");
  } finally {
    Object.assign(fs, real);
    syncBuiltinESMExports();
    ledgerFs.open = open;
    approvalFs.renameSync = takes;
  }
  return seen;
}
