// A name is on the disk once it was synced, and not once it is there.
import assert from "node:assert/strict";
import fs, { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import promises from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { after, describe, it } from "node:test";

import { laterSyncName, makeDir, makeDirs, syncName } from "../src/append-line.ts";

const home = mkdtempSync(join(tmpdir(), "verax-sync-name-"));
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
function fresh(): string {
  const dir = join(home, `home-${(made += 1)}`);
  mkdirSync(dir);
  return dir;
}

/** What is opened while `run` runs on a system of that name, as `<flag> <name>`. `fails` gives the code for a name that does not open. */
async function opened(platform: "linux" | "win32", run: () => unknown, fails: (name: string) => string | undefined = () => undefined): Promise<string[]> {
  const system = Object.getOwnPropertyDescriptor(process, "platform")!;
  const { openSync } = fs;
  const { open } = promises;
  const seen: string[] = [];
  const note = (path: unknown, flag: unknown): void => {
    const name = basename(String(path));
    seen.push(`${String(flag)} ${name}`);
    const code = fails(name);
    if (code !== undefined) throw Object.assign(new Error(`${code}: ${name}`), { code });
  };
  Object.assign(fs, {
    openSync: (...args: Parameters<typeof openSync>) => {
      note(args[0], args[1]);
      return openSync(...args);
    },
  });
  Object.assign(promises, {
    open: async (...args: Parameters<typeof open>) => {
      note(args[0], args[1]);
      return open(...args);
    },
  });
  syncBuiltinESMExports();
  Object.defineProperty(process, "platform", { ...system, value: platform });
  try {
    await run();
  } finally {
    Object.defineProperty(process, "platform", system);
    Object.assign(fs, { openSync });
    Object.assign(promises, { open });
    syncBuiltinESMExports();
  }
  return seen;
}

for (const sync of [syncName, laterSyncName]) {
  describe(sync.name, () => {
    const dir = fresh();
    const file = join(dir, "a.json");
    writeFileSync(file, "{}");
    const above = basename(dir);

    it("syncs the directory, and on Windows the file under its name before that", async () => {
      assert.deepEqual(await opened("linux", () => sync(file)), [`r ${above}`]);
      assert.deepEqual(await opened("win32", () => sync(file)), ["r+ a.json", `r+ ${above}`]);
    });

    it("passes over a file that is gone, and what another program holds there", async () => {
      for (const code of ["EBUSY", "ENOENT", "EPERM"]) {
        assert.equal((await opened("win32", () => sync(file), (name) => (name === "a.json" ? code : undefined))).length, 2, code);
      }
      assert.equal((await opened("win32", () => sync(file), (name) => (name === above ? "EBUSY" : undefined))).length, 2);
    });

    it("fails with a disk that failed, and when the directory is gone", async () => {
      for (const at of ["a.json", above]) await assert.rejects(opened("win32", () => sync(file), (name) => (name === at ? "EIO" : undefined)), /EIO/, at);
      for (const system of ["linux", "win32"] as const) {
        for (const code of ["EIO", "ENOENT"]) await assert.rejects(opened(system, () => sync(file), (name) => (name === above ? code : undefined)), { code });
      }
    });
  });
}

describe("directories that are made", () => {
  it("are synced by name, from the first that was missing to the last", async () => {
    const dir = fresh();
    const run = (): string[] => makeDirs(join(dir, "a", "b", "c"));
    // What was there before comes behind the first: `append-line.test.ts` has that.
    const [first, ...others] = await opened("linux", run);
    assert.deepEqual([first, ...others.slice(-2)], [`r ${basename(dir)}`, "r a", "r b"]);
    assert.deepEqual(await opened("linux", run), []);
  });

  it("go again when one of those names does not reach the disk", async () => {
    const dir = fresh();
    for (const at of ["b", "a", basename(dir)]) {
      await assert.rejects(opened("linux", () => makeDirs(join(dir, "a", "b", "c")), (name) => (name === at ? "EIO" : undefined)), /EIO/, at);
      assert.equal(existsSync(join(dir, "a")), false, at);
    }
    await assert.rejects(opened("linux", () => makeDir(join(dir, "a")), () => "EIO"), /EIO/);
    assert.equal(existsSync(join(dir, "a")), false);
    // Somebody else makes the first of them then. Its name is asked for like that of any other that was found.
    mkdirSync(join(dir, "a"));
    assert.ok((await opened("linux", () => makeDirs(join(dir, "a", "b", "c")))).includes(`r ${basename(dir)}`));
  });

  it("are named when this call made them, and go again when it cannot make them all", () => {
    const { mkdirSync: make } = fs;
    const dir = fresh();
    const [a, b, c] = [join(dir, "a"), join(dir, "a", "b"), join(dir, "a", "b", "c")];
    /** What `makeDirs` answers when somebody else makes `theirs` right before it comes to that, and finds no room for `full`. */
    const run = (theirs: string | undefined, full?: string): string[] => {
      rmSync(a, { recursive: true, force: true });
      const one = (at: string, how: object): void => {
        if (at === theirs) make(at);
        if (at === full) throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
        make(at, how);
      };
      Object.assign(fs, {
        mkdirSync: (at: string, how: { recursive?: boolean; mode?: number }) => {
          if (how.recursive !== true) return one(at, how);
          // So does Node: from the top down, and it names the first that it made.
          const missing: string[] = [];
          for (let up = at; !existsSync(up); up = dirname(up)) missing.unshift(up);
          return missing.filter((next) => {
            try {
              one(next, { mode: how.mode });
              return true;
            } catch (err) {
              if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
              return false;
            }
          })[0];
        },
      });
      syncBuiltinESMExports();
      try {
        return makeDirs(c);
      } finally {
        Object.assign(fs, { mkdirSync: make });
        syncBuiltinESMExports();
      }
    };
    assert.deepEqual(run(undefined), [a, b, c]);
    assert.deepEqual(run(b), [a, c]);
    assert.deepEqual(run(c), [a, b]);
    for (const full of [a, b, c]) {
      assert.throws(() => run(undefined, full), { code: "ENOSPC" });
      assert.equal(existsSync(a), false, full);
    }
    assert.throws(() => run(b, c), { code: "ENOSPC" });
    assert.equal(existsSync(b), true);
  });

  it("are not made where a file stands, nor on a drive that is not there", () => {
    const file = join(fresh(), "file");
    writeFileSync(file, "");
    assert.throws(() => makeDirs(file), { code: "EEXIST" });
    assert.throws(() => makeDirs(join(file, "a", "b")));
    if (process.platform !== "win32") return;
    const drive = [..."QRSTUVWXYZ"].map((letter) => `${letter}:\\`).find((root) => !existsSync(root));
    if (drive) assert.throws(() => makeDirs(join(drive, "a", "b")), { code: "ENOENT" });
  });

  it("are made where the names of their files lead, for `join` takes `..` by the text, also behind a link", async () => {
    const { mkdirSync: make } = fs;
    const dir = fresh();
    mkdirSync(join(dir, "data", "release"), { recursive: true });
    // Where the system would go: one that stands there already is not the one that is asked for.
    mkdirSync(join(dir, "data", "out", "a"), { recursive: true });
    if (process.platform !== "win32") symlinkSync(join(dir, "data", "release"), join(dir, "current"));
    const asked: string[] = [];
    Object.assign(fs, { mkdirSync: (at: string, how: object) => (asked.push(at), make(at, how)) });
    syncBuiltinESMExports();
    try {
      await opened("linux", () => {
        makeDirs(`${dir}/current/../out/a`);
        makeDir(`${dir}/current/../one`);
      });
    } finally {
      Object.assign(fs, { mkdirSync: make });
      syncBuiltinESMExports();
    }
    assert.deepEqual(asked, [join(dir, "out"), join(dir, "out", "a"), join(dir, "one")]);
    for (const made of ["out/a", "one"]) writeFileSync(join(`${dir}/current/../${made}`, "file"), "");
    assert.deepEqual([existsSync(join(dir, "out", "a", "file")), existsSync(join(dir, "one", "file")), existsSync(join(dir, "data", "one"))], [true, true, false]);
  });

  it("go again one by one, and stderr names one that stays", () => {
    const { mkdirSync: make } = fs;
    const { write } = process.stderr;
    for (const theirs of ["gone", "used"]) {
      const dir = fresh();
      const [a, b, c] = [join(dir, "a"), join(dir, "a", "b"), join(dir, "a", "b", "c")];

      let said = "";
      Object.assign(fs, {
        mkdirSync: (at: string, how: object) => {
          if (at !== c) return make(at, how);
          if (theirs === "gone") rmSync(b, { recursive: true });
          else writeFileSync(join(b, "somebody"), "");
          throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
        },
      });
      syncBuiltinESMExports();
      process.stderr.write = ((text: string) => ((said += text), true)) as typeof write;
      try {
        assert.throws(() => makeDirs(c), { code: "ENOSPC" });
      } finally {
        process.stderr.write = write;
        Object.assign(fs, { mkdirSync: make });
        syncBuiltinESMExports();
      }
      assert.deepEqual([existsSync(a), said.includes(`${b} `)], theirs === "gone" ? [false, false] : [true, true], said);
    }
  });

  it("go again all of them, also those that the given path only went through", () => {
    const { mkdirSync: make } = fs;
    const dir = fresh();
    const end = join(dir, "second", "end");
    Object.assign(fs, {
      mkdirSync: (at: string, how: object) => {
        if (at.replaceAll("\\", "/").endsWith("second/end")) throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
        return make(at, how);
      },
    });
    syncBuiltinESMExports();
    try {
      assert.throws(() => makeDirs(`${dir}/first/../second/end`), { code: "ENOSPC" });
    } finally {
      Object.assign(fs, { mkdirSync: make });
      syncBuiltinESMExports();
    }
    assert.deepEqual([existsSync(join(dir, "first")), existsSync(join(dir, "second")), existsSync(end)], [false, false, false]);
  });

  it("stay when somebody put something there meanwhile", async () => {
    const dir = fresh();
    const used = (): string => {
      writeFileSync(join(dir, "a", "b", "somebody"), "");
      return "EIO";
    };
    await assert.rejects(opened("linux", () => makeDirs(join(dir, "a", "b")), (name) => (name === "a" ? used() : undefined)), /EIO/);
    assert.equal(existsSync(join(dir, "a", "b", "somebody")), true);
  });

  it("one by itself must not be there yet, and what is above it must", async () => {
    const dir = fresh();
    assert.equal((await opened("linux", () => makeDir(join(dir, "a"))))[0], `r ${basename(dir)}`);
    assert.throws(() => makeDir(join(dir, "a")), { code: "EEXIST" });
    assert.throws(() => makeDir(join(dir, "b", "c")), { code: "ENOENT" });
  });
});
