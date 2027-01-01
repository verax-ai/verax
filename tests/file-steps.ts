/** For tests of a program in this process: every look at a file below one directory can fail, and every change of one. */
import fs, { cpSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";

/** Node keeps the inside of the first `cpSync` and of the first `rmSync({ recursive: true })`. Those two run here once, before anything is put over `fs`. */
const preparedFrom = mkdtempSync(join(tmpdir(), "verax-file-steps-"));
const preparedTo = mkdtempSync(join(tmpdir(), "verax-file-steps-"));
writeFileSync(join(preparedFrom, "a"), "a");
cpSync(preparedFrom, preparedTo, { recursive: true });
rmSync(preparedFrom, { recursive: true });
rmSync(preparedTo, { recursive: true });

/** What a program looks at a file with. */
const LOOKS = ["lstatSync", "statSync", "existsSync", "openSync", "readFileSync", "readdirSync", "readlinkSync", "realpathSync", "fstatSync", "readSync"] as const;

/** What else a program changes files with, and which argument is the file. `writeFileSync` and `renameSync` are asked for on their own. */
const CHANGES = { mkdirSync: 0, rmSync: 0, rmdirSync: 0, unlinkSync: 0, symlinkSync: 1, linkSync: 1, copyFileSync: 1, chmodSync: 0, fchmodSync: 0, fchownSync: 0, fsyncSync: 0, writeSync: 0 } as const;

type Call = (...args: unknown[]) => unknown;

export type Asked = {
  /** Every look, as `lstatSync /file`. One that is answered with true fails, as on a disk that does not give the file for once. */
  look?: ((step: string) => boolean) | undefined;
  /** Every file that is written, and every one that gets a name: the step, and what takes the name. An answer is the code of the error it ends with. */
  write?: (step: string, from: string) => string | undefined;
  /** Every other change, one through a descriptor as well, as `rmSync /file`. An answer is the code of the error it ends with. Node 24 has an empty one for much that `rmSync` meets. */
  change?: ((step: string) => string | undefined) | undefined;
  /** Told of every descriptor that was brought to the disk. */
  synced?: (fd: number) => void;
};

/** Whether that step takes `path` away, alone or with a directory that it is in. */
export function removes(step: string, path: string): boolean {
  const [, how, at = ""] = /^(rmSync|rmdirSync|unlinkSync) (.+)$/.exec(step) ?? [];
  return at === path || (how === "rmSync" && path.startsWith(`${at}/`));
}

/** Makes a directory in `parent` whose name is no text: it ends with half of a pair, which is no UTF-8 either. Null where the disk takes none, as on a Mac. */
export function oddDir(parent: string): Buffer | null {
  const at = Buffer.concat([Buffer.from(`${parent}${sep}a`), Buffer.from([0xed, 0xa0, 0x80])]);
  try {
    mkdirSync(at);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EILSEQ") throw err;
    return null;
  }
  return at;
}

/** A copy with its links: on Windows a link to a directory comes out of `cpSync` as that directory, or not at all when it leads nowhere. A scanner can have one of the files at that moment. */
export function copyTree(from: string, to: string): void {
  for (let tries = 0; ; tries += 1) {
    try {
      cpSync(from, to, { recursive: true });
      break;
    } catch (err) {
      if (tries === 20) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    }
  }
  for (const { parentPath, name } of readdirSync(from, { recursive: true, withFileTypes: true }).filter((entry) => entry.isSymbolicLink())) {
    const copied = join(to, relative(from, parentPath), name);
    if (lstatSync(copied, { throwIfNoEntry: false })?.isSymbolicLink()) continue;
    rmSync(copied, { recursive: true, force: true });
    symlinkSync(readlinkSync(join(parentPath, name)), copied, "junction");
  }
}

/** `live`: the directory, with slashes. */
export function fileSteps(live: string) {
  const real = { ...fs };
  const patched = fs as unknown as Record<string, unknown>;
  const opened = new Map<number, string>();
  const ours = new WeakSet<object>();
  /** Takes back only what was put here: a function that a test put there itself stays, and nothing is put over it without a word. */
  const put = (name: string, call?: Call): void => {
    const there = patched[name] as object;
    const own = ours.has(there);
    if (!call) {
      if (own) patched[name] = (real as unknown as Record<string, unknown>)[name];
      return;
    }
    if (!own && there !== (real as unknown as Record<string, unknown>)[name]) throw new Error(`a test put its own fs.${name} there, and this one would undo that`);
    ours.add(call);
    patched[name] = call;
  };
  /** Above zero while a stand-in or its test looks at a file, and not the program. */
  let own = 0;
  const mine = <A extends unknown[], R>(call: (...args: A) => R) => (...args: A): R => {
    own += 1;
    try {
      return call(...args);
    } finally {
      own -= 1;
    }
  };
  const slashes = (value: unknown): string => String(value).replaceAll("\\", "/");
  return {
    /** Wraps what is not of the program: its looks are not asked for. */
    mine,
    /** Null: nothing is asked any more. */
    watch: (asked: Asked | null): void => {
      const { look, write, change, synced } = asked ?? {};
      const stopped = (name: string, path: string | undefined): void => {
        const code = change && own === 0 && path?.startsWith(live) ? mine(change)(`${name} ${path.slice(live.length)}`) : undefined;
        if (code !== undefined) throw Object.assign(new Error(`${code}: ${name} '${path}'`), { code, path });
      };
      for (const name of LOOKS) {
        const call = real[name] as Call & { native?: Call };
        // A change through a descriptor is asked for by the name that it was opened with.
        if (!look && !(change && name === "openSync")) {
          put(name);
          continue;
        }
        const looking = (through: Call): Call => (...args) => {
          const path = typeof args[0] === "number" ? opened.get(args[0]) : slashes(args[0]);
          // A file that is opened to be written is no look at it.
          const reads = name !== "openSync" || args[1] === undefined || args[1] === "r" || (typeof args[1] === "number" && (args[1] & 3) === fs.constants.O_RDONLY);
          if (look && own === 0 && reads && path?.startsWith(live) && mine(look)(`${name} ${path.slice(live.length)}`)) {
            // As Node says it: it has no error for a caller that only asks whether something is there.
            if (name === "existsSync") return false;
            throw Object.assign(new Error(`EIO: i/o error, ${name} '${path}'`), { code: "EIO" });
          }
          const got = through(...args);
          if (name === "openSync") opened.set(got as number, path ?? "");
          return got;
        };
        put(name, Object.assign(looking(call), call.native ? { native: looking(call.native) } : {}));
      }
      for (const name of ["writeFileSync", "renameSync"] as const) {
        const call = real[name] as Call;
        put(
          name,
          write &&
            ((...args: unknown[]) => {
              if (typeof args[0] === "number") stopped(name, opened.get(args[0]));
              const path = slashes(args[name === "renameSync" ? 1 : 0]);
              const code = own === 0 && path.startsWith(live) ? mine(write)(`${name} ${path.slice(live.length)}`, String(args[0])) : undefined;
              if (code) throw Object.assign(new Error(`${code}: ${name}`), { code });
              return call(...args);
            }),
        );
      }
      for (const [name, nth] of Object.entries(CHANGES)) {
        const call = (real as unknown as Record<string, Call>)[name]!;
        const told = name === "fsyncSync" ? synced : undefined;
        put(
          name,
          change || told
            ? (...args: unknown[]) => {
                const file = args[nth];
                stopped(name, typeof file === "number" ? opened.get(file) : slashes(file));
                const got = call(...args);
                told?.(file as number);
                return got;
              }
            : undefined,
        );
      }
      syncBuiltinESMExports();
    },
  };
}
