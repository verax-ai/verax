import { strict as assert } from "node:assert";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import promises from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import { after, before, beforeEach, describe, it } from "node:test";

import { type Call, CALLS, callMatcher, fill, type Gap, gapsOf } from "./install-windows-calls.ts";
import { answered, type Note, type NoteKind, notePath, outside, rootOf, type RunRecord, runRecord, toolNotes, touches, UNLISTED, within } from "./install-windows-notes.ts";
import type { Safe } from "./install-windows-safe.ts";

type Any = (...args: unknown[]) => unknown;
const F = fs as unknown as Record<string, Any>;
const P = promises as unknown as Record<string, Any>;
const { O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_NOFOLLOW, O_APPEND } = fs.constants;

let base = "";
let root = "";
let away = "";
let count = 0;

before(() => {
  base = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-notes-")));
  root = join(base, "root");
  away = join(base, "away");
  mkdirSync(root);
  mkdirSync(away);
});
after(() => rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

/** A stand-in for the record of a run. */
function stand(run = 1, safe: Safe = { q: true, q0: false }, at = root): RunRecord & { now: Safe } {
  const now = { ...safe };
  return Object.assign(runRecord(run, rootOf(at), [], () => ({ ...now })), { now });
}

const note = (kind: NoteKind, op: string, path: string | null, more: Partial<Note> = {}): Note => ({ run: 1, kind, op, path, tree: false, ok: true, q: true, q0: false, ...more });

/** A directory of its own below the root, with a file and a directory in it. */
function place(): { dir: string; at: string; file: string; sub: string } {
  const name = `p${(count += 1)}`;
  const dir = join(root, name);
  mkdirSync(dir);
  const file = join(dir, "file");
  writeFileSync(file, "abc");
  const sub = join(dir, "sub");
  mkdirSync(sub);
  return { dir, at: `/${name}`, file, sub };
}

function notesOf(body: () => unknown, record = stand()): Note[] {
  within(record, body);
  return record.notes;
}

function failing(body: () => unknown, record = stand()): Note[] {
  within(record, () => assert.throws(body));
  return record.notes;
}

const left: number[] = [];
function opened(record: RunRecord, path: string, flags: string | number = "r+"): number {
  const fd = within(record, () => fs.openSync(path, flags));
  record.notes.length = 0;
  return fd;
}
function held(record: RunRecord, path: string, flags: string | number = "r+"): number {
  const fd = opened(record, path, flags);
  left.push(fd);
  return fd;
}

const isUnlisted = (name: string) => (err: unknown): boolean => err instanceof Error && err.message === `${UNLISTED}: ${name}`;

type Place = ReturnType<typeof place>;
type Row = {
  name: string;
  /** Prepares what is needed outside of a run and gives the call. */
  call: (p: Place, record: RunRecord) => () => unknown;
  want: (at: string) => Note[];
  fails?: (p: Place, record: RunRecord) => () => unknown;
  failed?: (at: string) => Note[];
};

const uid = process.getuid?.() ?? 0;
const gid = process.getgid?.() ?? 0;
const link = process.platform === "win32" ? "junction" : "dir";

const fdCall = (name: string, rest: () => unknown[], flags = "r+") => (p: Place, record: RunRecord) => {
  const fd = held(record, p.file, flags);
  return () => F[name]!(fd, ...rest());
};

const ROWS: Row[] = [
  {
    name: "accessSync",
    call: (p) => () => fs.accessSync(p.file),
    want: (at) => [note("look", "accessSync", `${at}/file`)],
    fails: (p) => () => fs.accessSync(join(p.dir, "none")),
    failed: (at) => [note("look", "accessSync", `${at}/none`, { ok: false })],
  },
  {
    name: "existsSync",
    call: (p) => () => fs.existsSync(p.file),
    want: (at) => [note("look", "existsSync", `${at}/file`)],
  },
  {
    name: "lstatSync",
    call: (p) => () => fs.lstatSync(p.file),
    want: (at) => [note("look", "lstatSync", `${at}/file`)],
    fails: (p) => () => fs.lstatSync(join(p.dir, "none")),
    failed: (at) => [note("look", "lstatSync", `${at}/none`, { ok: false })],
  },
  {
    name: "statSync",
    call: (p) => () => fs.statSync(p.file),
    want: (at) => [note("look", "statSync", `${at}/file`)],
    fails: (p) => () => fs.statSync(join(p.dir, "none")),
    failed: (at) => [note("look", "statSync", `${at}/none`, { ok: false })],
  },
  {
    name: "readdirSync",
    call: (p) => () => fs.readdirSync(p.sub),
    want: (at) => [note("look", "readdirSync", `${at}/sub`)],
    fails: (p) => () => fs.readdirSync(join(p.dir, "none")),
    failed: (at) => [note("look", "readdirSync", `${at}/none`, { ok: false })],
  },
  {
    name: "readlinkSync",
    call: (p) => {
      fs.symlinkSync(p.sub, join(p.dir, "link"), link);
      return () => fs.readlinkSync(join(p.dir, "link"));
    },
    want: (at) => [note("look", "readlinkSync", `${at}/link`)],
    fails: (p) => () => fs.readlinkSync(p.file),
    failed: (at) => [note("look", "readlinkSync", `${at}/file`, { ok: false })],
  },
  {
    name: "realpathSync",
    call: (p) => () => fs.realpathSync(p.file),
    want: (at) => [note("look", "realpathSync", `${at}/file`)],
    fails: (p) => () => fs.realpathSync(join(p.dir, "none")),
    failed: (at) => [note("look", "realpathSync", `${at}/none`, { ok: false })],
  },
  {
    name: "readFileSync",
    call: (p) => () => fs.readFileSync(p.file),
    want: (at) => [note("look", "readFileSync", `${at}/file`)],
    fails: (p) => () => fs.readFileSync(join(p.dir, "none")),
    failed: (at) => [note("look", "readFileSync", `${at}/none`, { ok: false })],
  },
  {
    name: "openSync",
    call: (p) => () => fs.openSync(p.file, "r"),
    want: (at) => [note("look", "openSync", `${at}/file`)],
    fails: (p) => () => fs.openSync(join(p.dir, "none"), "r"),
    failed: (at) => [note("look", "openSync", `${at}/none`, { ok: false })],
  },
  {
    name: "fstatSync",
    call: fdCall("fstatSync", () => []),
    want: (at) => [note("look", "fstatSync", `${at}/file`)],
    fails: fdCall("fstatSync", () => [{ get bigint(): boolean { throw new Error("no"); } }]),
    failed: (at) => [note("look", "fstatSync", `${at}/file`, { ok: false })],
  },
  {
    name: "readSync",
    call: fdCall("readSync", () => [Buffer.alloc(2), 0, 2, 0]),
    want: (at) => [note("look", "readSync", `${at}/file`)],
    fails: fdCall("readSync", () => [Buffer.alloc(2), 5, 5, 0]),
    failed: (at) => [note("look", "readSync", `${at}/file`, { ok: false })],
  },
  {
    name: "mkdirSync",
    call: (p) => () => fs.mkdirSync(join(p.dir, "new")),
    want: (at) => [note("change", "mkdirSync", `${at}/new`)],
    fails: (p) => () => fs.mkdirSync(p.sub),
    failed: (at) => [note("change", "mkdirSync", `${at}/sub`, { ok: false })],
  },
  {
    name: "rmdirSync",
    call: (p) => () => fs.rmdirSync(p.sub),
    want: (at) => [note("change", "rmdirSync", `${at}/sub`)],
    fails: (p) => () => fs.rmdirSync(join(p.dir, "none")),
    failed: (at) => [note("change", "rmdirSync", `${at}/none`, { ok: false })],
  },
  {
    name: "rmSync",
    call: (p) => () => fs.rmSync(p.file),
    want: (at) => [note("change", "rmSync", `${at}/file`)],
    fails: (p) => () => fs.rmSync(join(p.dir, "none")),
    failed: (at) => [note("change", "rmSync", `${at}/none`, { ok: false })],
  },
  {
    name: "unlinkSync",
    call: (p) => () => fs.unlinkSync(p.file),
    want: (at) => [note("change", "unlinkSync", `${at}/file`)],
    fails: (p) => () => fs.unlinkSync(join(p.dir, "none")),
    failed: (at) => [note("change", "unlinkSync", `${at}/none`, { ok: false })],
  },
  {
    name: "chmodSync",
    call: (p) => () => fs.chmodSync(p.file, 0o600),
    want: (at) => [note("change", "chmodSync", `${at}/file`)],
    fails: (p) => () => fs.chmodSync(join(p.dir, "none"), 0o600),
    failed: (at) => [note("change", "chmodSync", `${at}/none`, { ok: false })],
  },
  {
    name: "writeFileSync",
    call: (p) => () => fs.writeFileSync(join(p.dir, "new"), "x"),
    want: (at) => [note("change", "writeFileSync", `${at}/new`)],
    fails: (p) => () => fs.writeFileSync(join(p.dir, "none", "new"), "x"),
    failed: (at) => [note("change", "writeFileSync", `${at}/none/new`, { ok: false })],
  },
  {
    name: "writeSync",
    call: fdCall("writeSync", () => ["x"]),
    want: (at) => [note("change", "writeSync", `${at}/file`)],
    fails: fdCall("writeSync", () => ["x"], "r"),
    failed: (at) => [note("change", "writeSync", `${at}/file`, { ok: false })],
  },
  {
    name: "fchmodSync",
    call: fdCall("fchmodSync", () => [0o600]),
    want: (at) => [note("change", "fchmodSync", `${at}/file`)],
    fails: fdCall("fchmodSync", () => ["none"]),
    failed: (at) => [note("change", "fchmodSync", `${at}/file`, { ok: false })],
  },
  {
    name: "fchownSync",
    call: fdCall("fchownSync", () => [uid, gid]),
    want: (at) => [note("change", "fchownSync", `${at}/file`)],
    fails: fdCall("fchownSync", () => ["none", 0]),
    failed: (at) => [note("change", "fchownSync", `${at}/file`, { ok: false })],
  },
  {
    name: "fsyncSync",
    call: fdCall("fsyncSync", () => []),
    want: (at) => [note("change", "fsyncSync", `${at}/file`)],
  },
  {
    name: "symlinkSync",
    call: (p) => () => fs.symlinkSync(p.sub, join(p.dir, "link"), link),
    want: (at) => [note("change", "symlinkSync", `${at}/link`)],
    fails: (p) => () => fs.symlinkSync(p.sub, p.sub, link),
    failed: (at) => [note("change", "symlinkSync", `${at}/sub`, { ok: false })],
  },
  {
    name: "copyFileSync",
    call: (p) => () => fs.copyFileSync(p.file, join(p.dir, "copy")),
    want: (at) => [note("look", "copyFileSync", `${at}/file`), note("change", "copyFileSync", `${at}/copy`)],
    fails: (p) => () => fs.copyFileSync(join(p.dir, "none"), join(p.dir, "copy")),
    failed: (at) => [note("look", "copyFileSync", `${at}/none`, { ok: false }), note("change", "copyFileSync", `${at}/copy`, { ok: false })],
  },
  {
    name: "renameSync",
    call: (p) => () => fs.renameSync(p.file, join(p.dir, "moved")),
    want: (at) => [note("change", "renameSync from", `${at}/file`, { tree: true }), note("change", "renameSync to", `${at}/moved`, { tree: true })],
    fails: (p) => () => fs.renameSync(join(p.dir, "none"), join(p.dir, "moved")),
    failed: (at) => [note("change", "renameSync from", `${at}/none`, { tree: true, ok: false }), note("change", "renameSync to", `${at}/moved`, { tree: true, ok: false })],
  },
  {
    name: "closeSync",
    call: (p, record) => {
      const fd = opened(record, p.file);
      return () => fs.closeSync(fd);
    },
    want: () => [],
    fails: () => () => fs.closeSync(-1),
    failed: () => [],
  },
];

const TABLE = ROWS.map((row) => row.name);

describe("the functions of the table", () => {
  const fds: number[] = [];
  const keep = (name: string, got: unknown): void => {
    if (name === "openSync" && typeof got === "number") fds.push(got);
  };
  const closeAll = (): void => {
    for (const fd of [...fds.splice(0), ...left.splice(0)]) fs.closeSync(fd);
  };

  for (const row of ROWS) {
    it(row.name, () => {
      const p = place();
      const record = stand();
      const call = row.call(p, record);
      keep(row.name, within(record, call));
      assert.deepEqual(record.notes, row.want(p.at));
      if (row.fails) {
        const other = place();
        const second = stand();
        const bad = row.fails(other, second);
        assert.deepEqual(failing(bad, second), row.failed!(other.at));
      }
      closeAll();
    });
  }

  it("existsSync of a missing file is ok", () => {
    const p = place();
    let there: boolean | undefined;
    assert.deepEqual(notesOf(() => (there = existsSync(join(p.dir, "none")))), [note("look", "existsSync", `${p.at}/none`)]);
    assert.equal(there, false);
  });

  it("realpathSync.native is noted as realpathSync", () => {
    const p = place();
    assert.deepEqual(notesOf(() => realpathSync.native(p.file)), [note("look", "realpathSync", `${p.at}/file`)]);
    assert.deepEqual(failing(() => realpathSync.native(join(p.dir, "none"))), [note("look", "realpathSync", `${p.at}/none`, { ok: false })]);
  });

  it("fsyncSync that fails is not ok, where it can fail", () => {
    const p = place();
    const probe = fs.openSync(p.file, "r");
    let can = false;
    try {
      fs.fsyncSync(probe);
    } catch {
      can = true;
    } finally {
      fs.closeSync(probe);
    }
    if (!can) return;
    const record = stand();
    const fd = opened(record, p.file, "r");
    assert.deepEqual(failing(() => fs.fsyncSync(fd), record), [note("change", "fsyncSync", `${p.at}/file`, { ok: false })]);
    fs.closeSync(fd);
  });

  it("rmSync and readdirSync take the tree with recursive", () => {
    const p = place();
    assert.deepEqual(notesOf(() => fs.readdirSync(p.sub, { recursive: true })), [note("look", "readdirSync", `${p.at}/sub`, { tree: true })]);
    assert.deepEqual(notesOf(() => fs.readdirSync(p.sub, { recursive: false })), [note("look", "readdirSync", `${p.at}/sub`)]);
    assert.deepEqual(notesOf(() => fs.rmSync(p.sub, { recursive: true })), [note("change", "rmSync", `${p.at}/sub`, { tree: true })]);
  });

  const flags: [string, unknown[], NoteKind][] = [
    ["none", [], "look"],
    ["null", [null], "look"],
    ["r", ["r"], "look"],
    ["rs", ["rs"], "look"],
    ["sr", ["sr"], "look"],
    ["w", ["w"], "change"],
    ["wx", ["wx"], "change"],
    ["a", ["a"], "change"],
    ["r+", ["r+"], "change"],
    ...(O_NOFOLLOW !== undefined ? ([["O_RDONLY | O_NOFOLLOW", [O_RDONLY | O_NOFOLLOW], "look"]] as [string, unknown[], NoteKind][]) : []),
    ["O_RDONLY", [O_RDONLY], "look"],
    // Other bits do not count, also where the system has no O_NOFOLLOW.
    ["O_RDONLY | O_APPEND", [O_RDONLY | O_APPEND], "look"],
    ["O_RDONLY | O_CREAT", [O_RDONLY | O_CREAT], "change"],
    ["O_RDONLY | O_TRUNC", [O_RDONLY | O_TRUNC], "change"],
    ["O_WRONLY", [O_WRONLY], "change"],
    ["O_RDWR", [O_RDWR], "change"],
  ];
  for (const [what, given, kind] of flags) {
    it(`openSync with ${what} is a ${kind}`, () => {
      const p = place();
      const name = what === "wx" ? "new" : "file";
      const record = stand();
      let ok = true;
      within(record, () => {
        try {
          fds.push(F.openSync!(join(p.dir, name), ...given) as number);
        } catch (err) {
          // Windows refuses to cut a file that is opened only to be read.
          if (what !== "O_RDONLY | O_TRUNC") throw err;
          ok = false;
        }
      });
      assert.deepEqual(record.notes, [note(kind, "openSync", `${p.at}/${name}`, { ok })]);
      closeAll();
    });
  }

  for (const name of ["renameSync", "copyFileSync"] as const) {
    it(`${name} across the root notes only the end inside`, () => {
      const p = place();
      const out = join(away, `out${count}`);
      const [from, to] = name === "renameSync" ? [note("change", "renameSync from", `${p.at}/file`, { tree: true }), note("change", "renameSync to", `${p.at}/back`, { tree: true })] : [note("look", "copyFileSync", `${p.at}/file`), note("change", "copyFileSync", `${p.at}/back`)];
      assert.deepEqual(notesOf(() => fs[name](p.file, out)), [from]);
      assert.deepEqual(notesOf(() => fs[name](out, join(p.dir, "back"))), [to]);
    });
  }

  it("a buffer of 1 MB that is written and read back gives one note each", () => {
    const p = place();
    const big = Buffer.alloc(1024 * 1024, 7);
    const file = join(p.dir, "big");
    assert.deepEqual(notesOf(() => writeFileSync(file, big)), [note("change", "writeFileSync", `${p.at}/big`)]);
    let back: Buffer | undefined;
    assert.deepEqual(notesOf(() => (back = readFileSync(file))), [note("look", "readFileSync", `${p.at}/big`)]);
    assert.ok(back!.equals(big));
  });

  it("a path outside of the root gives no note", () => {
    assert.deepEqual(notesOf(() => existsSync(away)), []);
    assert.deepEqual(notesOf(() => existsSync(`${root}2`)), []);
  });
});

/** The functions of a module of fs, without its classes. */
function functionsOf(module: Record<string, unknown>): string[] {
  return Object.keys(module).filter((name) => typeof Object.getOwnPropertyDescriptor(module, name)!.value === "function" && !/^[A-Z]/.test(name));
}

async function outcome(body: () => unknown): Promise<unknown> {
  try {
    const got = body();
    if (got instanceof Promise) await got;
    return got;
  } catch (err) {
    return err;
  }
}

describe("every other function of fs", () => {
  const others: [string, () => Any][] = [
    ...functionsOf(F).filter((name) => !TABLE.includes(name)).map((name): [string, () => Any] => [name, () => F[name]!]),
    ["realpath.native", () => (fs.realpath as unknown as { native: Any }).native],
    ...functionsOf(P).map((name): [string, () => Any] => [`fs/promises.${name}`, () => P[name]!]),
  ];

  it("ends with an error that names it in a run below the root", async () => {
    assert.ok(others.length > 50);
    const p = place();
    for (const [name, get] of others) {
      const record = stand();
      const got = await outcome(() => within(record, () => get()(p.file, () => undefined)));
      assert.ok(isUnlisted(name)(got), `${name}: ${String(got)}`);
      assert.deepEqual(record.unlisted, [name]);
      assert.deepEqual(record.notes, []);
    }
    assert.equal(readFileSync(p.file, "utf8"), "abc");
  });

  it("leaves the classes and the constants as they are", () => {
    assert.equal(typeof fs.Dirent.prototype.isFile, "function");
    assert.ok(fs.statSync(root) instanceof fs.Stats);
    assert.ok(fs.readdirSync(place().dir, { withFileTypes: true })[0] instanceof fs.Dirent);
    assert.equal(fs.constants, promises.constants);
  });

  it("refuses also when only the second path is below the root, and for a descriptor with a name", async () => {
    const p = place();
    const out = join(away, "source");
    writeFileSync(out, "x");
    const record = stand();
    assert.throws(() => within(record, () => fs.cpSync(out, join(p.dir, "copy"))), isUnlisted("cpSync"));
    assert.ok(isUnlisted("fs/promises.rename")(await outcome(() => within(record, () => promises.rename(out, join(p.dir, "moved"))))));
    const fd = opened(record, p.file);
    assert.throws(() => within(record, () => fs.ftruncateSync(fd, 0)), isUnlisted("ftruncateSync"));
    fs.closeSync(fd);
    assert.deepEqual(record.unlisted, ["cpSync", "fs/promises.rename", "ftruncateSync"]);
    assert.deepEqual([existsSync(out), readFileSync(p.file, "utf8")], [true, "abc"]);
  });

  it("goes through outside of a run and with paths outside of the root", async () => {
    const p = place();
    fs.cpSync(p.file, join(p.dir, "one"));
    fs.truncateSync(join(p.dir, "one"), 1);
    await promises.rename(join(p.dir, "one"), join(p.dir, "two"));
    assert.equal(readFileSync(join(p.dir, "two"), "utf8"), "a");
    const record = stand();
    const a = join(away, "a");
    writeFileSync(a, "xyz");
    await assert.doesNotReject(within(record, async () => {
      fs.cpSync(a, join(away, "b"));
      fs.truncateSync(join(away, "b"), 2);
      await promises.rename(join(away, "b"), join(away, "c"));
    }));
    assert.equal(readFileSync(join(away, "c"), "utf8"), "xy");
    assert.deepEqual([record.unlisted, record.notes], [[], []]);
  });

  it("is in the record of the run also when the installer catches the error", () => {
    const p = place();
    const record = stand();
    const installer = (): number => {
      try {
        fs.truncateSync(p.file, 0);
      } catch {
        return 0;
      }
      return 1;
    };
    assert.equal(within(record, installer), 0);
    assert.deepEqual(record.unlisted, ["truncateSync"]);
  });
});

describe("descriptors", () => {
  const through: [string, NoteKind, () => unknown[]][] = [
    ["fstatSync", "look", () => []],
    ["readSync", "look", () => [Buffer.alloc(1), 0, 1, 0]],
    ["readFileSync", "look", () => []],
    ["writeSync", "change", () => ["x"]],
    ["writeFileSync", "change", () => ["x"]],
    ["fchmodSync", "change", () => [0o600]],
    ["fchownSync", "change", () => [uid, gid]],
    ["fsyncSync", "change", () => []],
  ];
  for (const [name, kind, rest] of through) {
    it(`${name} is noted at what the descriptor was opened as`, () => {
      const p = place();
      const record = stand();
      const fd = opened(record, p.file);
      within(record, () => F[name]!(fd, ...rest()));
      assert.deepEqual(record.notes, [note(kind, name, `${p.at}/file`)]);
      fs.closeSync(fd);
      const unnamed = fs.openSync(p.file, "r+");
      assert.deepEqual(notesOf(() => F[name]!(unnamed, ...rest())), []);
      fs.closeSync(unnamed);
    });
  }

  /** Opens `path` until it gets the number `fd`. */
  function again(fd: number, path: string, open: (path: string) => number): number {
    const held: number[] = [];
    try {
      for (let n = 0; n < 64; n += 1) {
        const got = open(path);
        if (got === fd) return got;
        held.push(got);
      }
      return assert.fail(`no descriptor ${fd} again`);
    } finally {
      for (const one of held) fs.closeSync(one);
    }
  }

  for (const how of ["in the run", "in outside"] as const) {
    it(`loses its name with closeSync ${how}, and the next file with that number has its own`, () => {
      const p = place();
      const next = join(p.dir, "next");
      writeFileSync(next, "n");
      const record = stand();
      const fd = opened(record, p.file);
      within(record, () => (how === "in the run" ? fs.closeSync(fd) : outside(fs.closeSync)(fd)));
      within(record, () => assert.throws(() => fs.fstatSync(fd), { code: "EBADF" }));
      assert.deepEqual(record.notes, []);
      const got = within(record, () => again(fd, next, (path) => fs.openSync(path, "r")));
      record.notes.length = 0;
      within(record, () => fs.fstatSync(got));
      assert.deepEqual(record.notes, [note("look", "fstatSync", `${p.at}/next`)]);
      fs.closeSync(got);
    });
  }

  it("has no name when its number is given again outside of a run", async () => {
    const p = place();
    const record = stand();
    const fd = opened(record, p.file);
    // Closed without closeSync, so that only the next openSync can take the name away.
    await new Promise<void>((resolve, reject) => fs.close(fd, (err) => (err ? reject(err) : resolve())));
    const got = again(fd, p.file, (path) => fs.openSync(path, "r"));
    within(record, () => fs.fstatSync(got));
    assert.deepEqual(record.notes, []);
    fs.closeSync(got);
  });
});

describe("the context of a run", () => {
  it("gives no note without a context", () => {
    const p = place();
    const record = stand();
    within(record, () => undefined);
    existsSync(p.file);
    assert.deepEqual(record.notes, []);
  });

  it("gives none in outside, and one again after it", () => {
    const p = place();
    const record = stand();
    within(record, () => {
      outside(() => existsSync(p.file))();
      assert.deepEqual(record.notes, []);
      existsSync(p.sub);
    });
    assert.deepEqual(record.notes, [note("look", "existsSync", `${p.at}/sub`)]);
  });

  it("gives each of two runs that take turns its own run and q0", async () => {
    const p = place();
    const one = stand(1, { q: true, q0: true });
    const two = stand(2, { q: true, q0: false });
    const turn = () => new Promise((resolve) => setImmediate(resolve));
    const work = (record: RunRecord, path: string) =>
      within(record, async () => {
        for (let n = 0; n < 3; n += 1) {
          existsSync(path);
          await turn();
        }
      });
    await Promise.all([work(one, p.file), work(two, p.sub)]);
    assert.deepEqual(one.notes, Array(3).fill(note("look", "existsSync", `${p.at}/file`, { run: 1, q0: true })));
    assert.deepEqual(two.notes, Array(3).fill(note("look", "existsSync", `${p.at}/sub`, { run: 2, q0: false })));
  });

  it("has no context while the real function runs", () => {
    const p = place();
    let inside = 0;
    // Node reads this option inside of the real lstatSync.
    const options = {
      get bigint(): boolean {
        inside += 1;
        existsSync(p.sub);
        return false;
      },
    };
    assert.deepEqual(notesOf(() => fs.lstatSync(p.file, options)), [note("look", "lstatSync", `${p.at}/file`)]);
    assert.ok(inside > 0);
  });

  it("takes q and q0 right before the call", () => {
    const p = place();
    const record = stand(1, { q: true, q0: true });
    within(record, () => {
      existsSync(p.file);
      record.now.q = false;
      record.now.q0 = false;
      existsSync(p.file);
    });
    assert.deepEqual(record.notes.map(({ q, q0 }) => [q, q0]), [[true, true], [false, false]]);
  });

  it("keeps the q and q0 from before a call that changes them itself", () => {
    const p = place();
    const record = stand(1, { q: true, q0: true });
    // Node reads this option inside of the real lstatSync.
    const options = {
      get bigint(): boolean {
        record.now.q = false;
        record.now.q0 = false;
        return false;
      },
    };
    within(record, () => fs.lstatSync(p.file, options));
    assert.equal(record.now.q, false);
    assert.deepEqual(record.notes, [note("look", "lstatSync", `${p.at}/file`, { q0: true })]);
  });

  it("keeps the name that a Buffer had when it was opened", () => {
    const p = place();
    const record = stand();
    const path = Buffer.from(p.file);
    within(record, () => {
      const fd = fs.openSync(path, "r");
      path.fill(0x78);
      fs.fstatSync(fd);
      fs.closeSync(fd);
    });
    assert.deepEqual(record.notes, [note("look", "openSync", `${p.at}/file`), note("look", "fstatSync", `${p.at}/file`)]);
  });

  it("asks anew where a relative path leads when the directory of the process is another one", () => {
    const p = place();
    const from = process.cwd();
    const record = stand();
    try {
      process.chdir(p.dir);
      within(record, () => existsSync("name"));
      process.chdir(p.sub);
      within(record, () => existsSync("name"));
    } finally {
      process.chdir(from);
    }
    assert.deepEqual(record.notes, [note("look", "existsSync", `${p.at}/name`), note("look", "existsSync", `${p.at}/sub/name`)]);
  });

  it("gives no note from the cut on", () => {
    const p = place();
    const record = stand();
    within(record, () => {
      existsSync(p.file);
      record.on = false;
      existsSync(p.sub);
    });
    assert.deepEqual(record.notes, [note("look", "existsSync", `${p.at}/file`)]);
  });

  it("notes what a function of a test passes on, and not what it answers itself or does in outside", () => {
    const p = place();
    const there = F.existsSync!;
    const record = stand();
    F.existsSync = (path) => {
      outside(() => writeFileSync(join(p.dir, "own"), "x"))();
      if (path === p.sub) return true;
      return there(path);
    };
    syncBuiltinESMExports();
    try {
      within(record, () => {
        existsSync(p.file);
        existsSync(p.sub);
      });
    } finally {
      F.existsSync = there;
      syncBuiltinESMExports();
    }
    assert.equal(existsSync(join(p.dir, "own")), true);
    assert.deepEqual(record.notes, [note("look", "existsSync", `${p.at}/file`)]);
    within(record, () => existsSync(p.sub));
    assert.deepEqual(record.notes.at(-1), note("look", "existsSync", `${p.at}/sub`));
  });

  it("is put over fs once for the process", async () => {
    const was = F.existsSync;
    const url = new URL("./install-windows-notes.ts?again", import.meta.url).href;
    const second = (await import(url)) as typeof import("./install-windows-notes.ts");
    assert.equal(F.existsSync, was);
    const p = place();
    const record = stand();
    second.within(record, () => existsSync(p.file));
    assert.deepEqual(record.notes, [note("look", "existsSync", `${p.at}/file`)]);
  });
});

describe("paths", () => {
  it("writes the root as /", () => {
    assert.deepEqual(notesOf(() => existsSync(root)), [note("look", "existsSync", "/")]);
  });

  it("makes a path absolute from the text alone", () => {
    const r = rootOf(root);
    assert.equal(notePath(r, join(root, "a", "..", "b", "c")), "/b/c");
    assert.equal(notePath(r, `${root}/a//b/./c/`), "/a/b/c");
    const cwd = process.cwd();
    process.chdir(root);
    try {
      assert.equal(notePath(r, "x/y"), "/x/y");
    } finally {
      process.chdir(cwd);
    }
  });

  it("finds the root on Windows without regard to case and without the long path prefix", { skip: process.platform !== "win32" && "needs Windows" }, () => {
    const p = place();
    assert.deepEqual(notesOf(() => existsSync(p.file.toUpperCase())), [note("look", "existsSync", `${p.at}/file`.toUpperCase())]);
    assert.deepEqual(notesOf(() => existsSync(`\\\\?\\${p.file}`)), [note("look", "existsSync", `${p.at}/file`)]);
    assert.deepEqual(notesOf(() => existsSync(Buffer.from(`\\\\?\\${p.file}`))), [note("look", "existsSync", `${p.at}/file`)]);
  });

  it("takes a Buffer", () => {
    const p = place();
    assert.deepEqual(notesOf(() => fs.lstatSync(Buffer.from(p.file))), [note("look", "lstatSync", `${p.at}/file`)]);
    assert.deepEqual(notesOf(() => existsSync(Buffer.from(root))), [note("look", "existsSync", "/")]);
  });

  it("writes a name that is no UTF-8 so that two names never become one", () => {
    const r = rootOf(root);
    const below = (...parts: (string | number[])[]): string | null =>
      notePath(r, Buffer.concat([Buffer.from(root), ...parts.map((part) => (typeof part === "string" ? Buffer.from(part) : Buffer.from(part)))]));
    assert.equal(below("/", [0xe9]), "//%E9");
    assert.equal(below("/", [0xc3, 0xa9]), "/é");
    assert.equal(below("/", [0xed, 0xa0, 0x80]), "//%ED%A0%80");
    assert.equal(below("/", [0x25, 0x45, 0x39]), "/%E9");
    assert.equal(below("/", [0x25, 0x45, 0x39, 0xe9]), "//%25E9%E9");
    const odd = below("/a%b/", [0xe9]);
    assert.equal(odd, "/a%b//%E9");
    assert.equal(touches({ path: odd, tree: false }, "/a%b"), true);
    assert.equal(touches({ path: odd, tree: false }, "/a%b/%E9"), false);
    assert.equal(below("/", [0xc3, 0xa9, 0xff]), "//é%FF");
  });

  it("touches the path, what lies below it, and what lies above it with tree", () => {
    const at = (path: string | null, tree = false) => ({ path, tree });
    assert.equal(touches(at("/data/state"), "/data/state"), true);
    assert.equal(touches(at("/data/state/verax.env"), "/data/state"), true);
    assert.equal(touches(at("/data", true), "/data/state"), true);
    assert.equal(touches(at("/data"), "/data/state"), false);
    assert.equal(touches(at("/", true), "/data/state"), true);
    assert.equal(touches(at("/data/state2"), "/data/state"), false);
    assert.equal(touches(at("/data/state", true), "/data/state2"), false);
    assert.equal(touches(at(null, true), "/"), false);
    assert.equal(touches(at("/DATA/State"), "/data/state"), process.platform === "win32");
  });
});

// Tools

const WIN = "D:\\machine";
const SERVICE = "S-1-5-21-5";
const HEX = "0123456789abcdef0123456789abcdef";
const D = "/data/Verax";
const S = "/data/Verax/state";
const C = "/files/Verax";

/** For each entry: the target that is filled in, and the paths of its notes with their tree. */
const TOOLS: Record<string, { target?: string; notes: [string | null, boolean][] }> = {
  sddl: { target: D, notes: [[D, false]] },
  setowner: { target: "/files/node_modules", notes: [["/files/node_modules", false]] },
  "grant-service-read": { target: C, notes: [[C, false]] },
  "reset-all": { target: `${S}/*`, notes: [[S, true]] },
  "setowner-all": { target: `${D}/install.json`, notes: [[`${D}/install.json`, true]] },
  "sddl-batch": { notes: [[C, false], [`${S}/keys`, false]] },
  reparsepoint: { target: `${D}/install-tmp-${HEX}`, notes: [[`${D}/install-tmp-${HEX}`, false]] },
  "grant-admins": { target: `${D}/agent-token`, notes: [[`${D}/agent-token`, false]] },
  "task-lookup": { notes: [[null, false]] },
  whoami: { notes: [[null, false]] },
  "parent-modules-confirm": { notes: [[null, false]] },
  "service-sid-or-none": { notes: [[null, false]] },
  "grant-person-file": { target: `${D}/agent-token/S-1-5-21-1/agent.token`, notes: [[`${D}/agent-token/S-1-5-21-1/agent.token`, false]] },
  "profile-image-path": { notes: [[null, false]] },
  "service-sid": { notes: [[null, false]] },
  "parent-modules-create": { notes: [[null, false]] },
  "npm-audit": { notes: [[null, false]] },
  "npm-install": { notes: [[C, true]] },
  "grant-state": { target: S, notes: [[S, false]] },
  "grant-install-json": { target: `${D}/install.json`, notes: [[`${D}/install.json`, false]] },
  "grant-person-tokens": { target: `${D}/agent-token/S-1-5-21-1`, notes: [[`${D}/agent-token/S-1-5-21-1`, false]] },
  "task-register": { notes: [[null, false]] },
  "task-start": { notes: [[null, false]] },
  "account-create": { notes: [[null, false]] },
  "acl-owner": { target: "/data", notes: [["/data", false]] },
  "account-delete": { notes: [[null, false]] },
  "task-end": { notes: [[null, false]] },
  "task-disable": { notes: [[null, false]] },
  "task-delete": { notes: [[null, false]] },
  "account-update": { notes: [[null, false]] },
  "operator-list": { notes: [[S, true]] },
  reset: { target: S, notes: [[S, false]] },
  "service-sid-noninteractive": { notes: [[null, false]] },
  "task-query": { notes: [[null, false]] },
  netstat: { notes: [[null, false]] },
  tasklist: { notes: [[null, false]] },
  "icacls-look": { target: `${C}/node_modules`, notes: [[`${C}/node_modules`, false]] },
  "operator-enroll": { notes: [[S, true]] },
  "stop-question": { notes: [[null, false]] },
  "stop-record-remove": { notes: [[null, false]] },
  "account-off": { notes: [[null, false]] },
  "account-off-new": { notes: [[null, false]] },
  "stop-record-write": { notes: [[null, false]] },
  "account-enable": { notes: [[null, false]] },
  "account-create-now": { notes: [[null, false]] },
  "account-update-now": { notes: [[null, false]] },
  "grant-install-json-read": { target: `${D}/install.json`, notes: [[`${D}/install.json`, false]] },
  "reparse-credentials": { target: `${S}/operator-credentials.json`, notes: [[`${S}/operator-credentials.json`, false]] },
  "reparse-removed": { target: `${S}/operator-removed`, notes: [[`${S}/operator-removed`, false]] },
  "reparse-env": { target: `${S}/verax.env`, notes: [[`${S}/verax.env`, false]] },
  "reparse-panel-identity": { target: `${S}/panel-identity.pem`, notes: [[`${S}/panel-identity.pem`, false]] },
  "reparse-pairing": { target: `${S}/operator-pairing.json`, notes: [[`${S}/operator-pairing.json`, false]] },
  "npm-install-tarball": { notes: [[C, true]] },
  "reg-program-files": { notes: [[null, false]] },
  "reg-program-data": { notes: [[null, false]] },
  "reg-system-root": { notes: [[null, false]] },
};

const onDisk = (path: string): string => `${WIN}${path.replaceAll("/", "\\")}`;

describe("the notes of tools", () => {
  let matcher: ReturnType<typeof callMatcher>;
  before(() => {
    matcher = callMatcher(WIN);
  });
  let record: RunRecord;
  beforeEach(() => {
    record = runRecord(3, rootOf(WIN, true), [], () => ({ q: false, q0: true }));
  });

  const find = (call: Call, target?: string, paths = [onDisk(C), "C:\\Windows\\System32", onDisk(`${S}/keys`)]) => {
    const values: Partial<Record<Gap, string>> = {};
    for (const gap of gapsOf(call)) values[gap] = gap === "target" ? onDisk(target!) : matcher.candidates(call, gap, SERVICE)[0]!.replace("<hex>", HEX);
    const argv = [call.tool, ...call.words.map((word) => fill(word, values))];
    const stdin = call.stdin === "password" ? "Abcdefghijkmnopqrstuvwxyz2345678\n" : call.stdin === "paths" ? JSON.stringify(paths) : undefined;
    const found = matcher.find(argv, stdin, SERVICE, false);
    assert.deepEqual(found.map((one) => one.call.name), [call.name]);
    return found[0]!;
  };

  it("has a row for every entry of CALLS", () => {
    assert.deepEqual(CALLS.map((call) => call.name).sort(), Object.keys(TOOLS).sort());
  });

  for (const call of CALLS) {
    it(`notes ${call.name}`, () => {
      const row = TOOLS[call.name];
      assert.ok(row, `no row for ${call.name}`);
      const known = find(call, row.target);
      for (const [status, ok] of [[0, true], [1, false]] as const) {
        record.notes.length = 0;
        const made = toolNotes(record, known);
        assert.ok(made.length > 0 && made.every((one) => !one.ok));
        answered(made, status);
        assert.deepEqual(record.notes, row.notes.map(([path, tree]) => ({ run: 3, kind: "tool", op: call.name, path, tree, ok, q: false, q0: true })));
      }
    });
  }

  it("gives one note without a path when nothing of a call lies below the root", () => {
    const batch = CALLS.find((call) => call.form === 6)!;
    assert.deepEqual(toolNotes(record, find(batch, undefined, ["C:\\Windows\\System32"])).map((one) => one.path), [null]);
    const owner = CALLS.find((call) => call.name === "acl-owner")!;
    const values = { target: "D:\\" };
    const [known] = matcher.find([owner.tool, ...owner.words.map((word) => fill(word, values))], undefined, SERVICE, false);
    assert.deepEqual(toolNotes(record, known!).map((one) => one.path), [null]);
  });

  it("writes a target that ends with \\* as its directory with tree", () => {
    const look = CALLS.find((call) => call.name === "icacls-look")!;
    const known = find(look, C);
    const notes = toolNotes(record, { ...known, values: { target: `${win32.join(WIN, "files", "Verax")}\\*` } });
    assert.deepEqual(notes.map(({ path, tree }) => [path, tree]), [[C, true]]);
  });

  it("keeps nothing of a password", () => {
    const create = CALLS.find((call) => call.name === "account-create")!;
    toolNotes(record, find(create));
    assert.ok(!JSON.stringify(record.notes).includes("Abcdefghijkmnopqrstuvwxyz2345678"));
  });
});
