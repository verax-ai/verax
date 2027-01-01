import { strict as assert } from "node:assert";
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { type ExecResult, type InstallIo, stopService, systemToolEnv, windowsPowerShellArgv, windowsPowerShellScripts, windowsServicePassword } from "../packages/body/src/install.ts";
import {
  ACCOUNT_NOT_UNDERSTOOD,
  accountEnableBody,
  accountOffBody,
  accountOffNewBody,
  COMMAND_LOCK_NAME,
  enableAccount,
  removeRecord,
  stepOne,
  type StepOne,
  type StepOneInput,
  STOP_ACCESS_LIST,
  STOP_OWNER,
  STOP_SID_MARK,
  stopFlushBody,
  stopFlushCall,
  stopRecordMakeBody,
  stopRecordOurs,
  stopRecordRemoveBody,
  stopRecordWriteBody,
  type StopRun,
  type CommandLock,
  decideStop,
  LOCK_EXCLUSIVE,
  LOCK_TEMPORARY,
  type LockFs,
  openCommandLock,
  readStopFacts,
  STOP_NOT_UNDERSTOOD,
  STOP_QUESTION_MARK,
  STOP_VALUES,
  type StopAccountFacts,
  type StopAnswer,
  stopFailed,
  type StopFacts,
  stopQuestion,
  stopQuestionBody,
  type StopReason,
  type StopRecordFacts,
  type StopValue,
  type StopValueName,
} from "../packages/body/src/windows-service-stop.ts";
import { accountUnreadText, lockText, markerUnreadText, recordStaysText, stepFailedText } from "../packages/body/src/windows-service-stop.ts";
import { type Fake, type Shot, type StopScript, uninstalled, windowsInstall } from "./install-windows.ts";
import type { Key, KeyName } from "./install-windows-power.ts";

const ON_WINDOWS = process.platform !== "win32" && "needs Windows";
const SOURCE = fileURLToPath(new URL("../packages/body/src/windows-service-stop.ts", import.meta.url));

// The lock

/** The real `fs`, noting each call. */
function noting(over: Partial<LockFs> = {}): { fs: LockFs; calls: string[]; flags: number[] } {
  const calls: string[] = [];
  const flags: number[] = [];
  const all: Record<string, unknown> = {};
  for (const name of Object.keys(fs)) {
    const call = (over as Record<string, unknown>)[name] ?? (fs as unknown as Record<string, unknown>)[name];
    if (typeof call !== "function") continue;
    all[name] = (...args: unknown[]) => {
      calls.push(name);
      if (name === "openSync") flags.push(args[1] as number);
      return (call as (...a: unknown[]) => unknown)(...args);
    };
  }
  return { fs: all as unknown as LockFs, calls, flags };
}

function held(lock: CommandLock): Extract<CommandLock, { held: true }> {
  assert.equal(lock.held, true, JSON.stringify(lock));
  return lock as Extract<CommandLock, { held: true }>;
}

/** Locks that a test took, let go of at its end also when it fails. */
const taken: CommandLock[] = [];
function take(...args: Parameters<typeof openCommandLock>): CommandLock {
  let lock: CommandLock | undefined;
  assert.doesNotThrow(() => {
    lock = openCommandLock(...args);
  });
  taken.push(lock!);
  return lock!;
}

function inDir(body: (dir: string, path: string) => void | Promise<void>): Promise<void> {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-lock-")));
  return Promise.resolve()
    .then(() => body(dir, join(dir, "verax-command-6f0c1be2a94d7358.lock")))
    .finally(() => {
      for (const lock of taken.splice(0)) if (lock.held) lock.close();
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    });
}

const busy = (call: () => unknown): void => assert.throws(call, { code: "EBUSY" });

/** A process that takes the lock when told to, says what it got, and lets go when told to. */
function contender(dir: string, child = false): { proc: ChildProcess; next: () => Promise<string>; tell: (word: string) => void; gone: Promise<void> } {
  const code = [
    `import { spawn } from "node:child_process";`,
    `import { openCommandLock } from ${JSON.stringify(pathToFileURL(SOURCE).href)};`,
    "let lock;",
    "process.on('message', (word) => {",
    "  if (word === 'go') {",
    `    lock = openCommandLock(${JSON.stringify(dir)});`,
    child ? "    const c = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { detached: true, stdio: 'ignore', windowsHide: true }); c.unref(); process.send(String(c.pid));" : "",
    "    process.send(lock.held ? 'held' : lock.why);",
    "    if (!lock.held) process.disconnect();",
    "  } else if (word === 'let go') { lock.close(); process.disconnect(); }",
    "});",
    "process.send('ready');",
  ].join("\n");
  const proc = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", code], {
    stdio: ["ignore", "ignore", "inherit", "ipc"],
    windowsHide: true,
  });
  const got: string[] = [];
  const waiting: ((word: string) => void)[] = [];
  proc.on("message", (word) => {
    const w = waiting.shift();
    if (w) w(String(word));
    else got.push(String(word));
  });
  const gone = new Promise<void>((resolve) => proc.once("exit", () => resolve()));
  return {
    proc,
    gone,
    tell: (word) => void proc.send(word),
    next: () =>
      new Promise<string>((resolve, reject) => {
        const word = got.shift();
        if (word !== undefined) return resolve(word);
        waiting.push(resolve);
        void gone.then(() => reject(new Error("the process ended")));
      }),
  };
}

describe("the lock of the commands on every system", () => {
  it("throws on another platform before any call of fs", () => {
    const { fs: watched, calls } = noting();
    assert.throws(() => openCommandLock("C:\\Program Files", { platform: "linux", fs: watched }), /Windows/);
    assert.deepEqual(calls, []);
  });

  it("keeps the name of the lock and has the two flags as numbers of its own", () => {
    assert.equal(COMMAND_LOCK_NAME, "verax-command-6f0c1be2a94d7358.lock");
    assert.equal(LOCK_EXCLUSIVE, 0x10000000);
    assert.equal(LOCK_TEMPORARY, 0x40);
    const text = readFileSync(SOURCE, "utf8");
    assert.match(text, /export const LOCK_EXCLUSIVE = 0x10000000;/);
    assert.match(text, /export const LOCK_TEMPORARY = 0x40;/);
    assert.doesNotMatch(text, /constants\.UV_FS_O_|constants\[/);
  });

  it("opens with both flags after the lstat, and closes once", () => {
    const seen: string[] = [];
    const fake: LockFs = {
      lstatSync: (path) => {
        seen.push(`lstat ${path}`);
        throw Object.assign(new Error("none"), { code: "ENOENT" });
      },
      openSync: (path, flags) => {
        seen.push(`open ${path} ${flags}`);
        return 7;
      },
      closeSync: (fd) => void seen.push(`close ${fd}`),
    };
    const lock = held(openCommandLock("D:\\Files", { platform: "win32", fs: fake }));
    lock.close();
    lock.close();
    const at = "D:\\Files\\verax-command-6f0c1be2a94d7358.lock";
    assert.deepEqual(seen, [`lstat ${at}`, `open ${at} ${fs.constants.O_RDWR | fs.constants.O_CREAT | 0x10000000 | 0x40}`, "close 7"]);
  });

  it("says busy for EBUSY and error for every other failure", () => {
    const at = "D:\\Files\\verax-command-6f0c1be2a94d7358.lock";
    const failing = (code: string): Error => Object.assign(new Error(code), { code });
    const none = (): never => {
      throw failing("ENOENT");
    };
    const lockWith = (lstatSync: LockFs["lstatSync"], openSync: LockFs["openSync"]) =>
      openCommandLock("D:\\Files", { platform: "win32", fs: { lstatSync, openSync, closeSync: () => undefined } });
    assert.deepEqual(lockWith(none, () => { throw failing("EBUSY"); }), { held: false, why: "busy" });
    assert.deepEqual(lockWith(() => { throw failing("EBUSY"); }, none), { held: false, why: "busy" });
    for (const code of ["EACCES", "EPERM", "ENOENT", "EEXIST"]) {
      const err = failing(code);
      assert.deepEqual(lockWith(none, () => { throw err; }), { held: false, why: "error", path: at, error: err });
    }
    const err = failing("EACCES");
    assert.deepEqual(lockWith(() => { throw err; }, () => 3), { held: false, why: "error", path: at, error: err });
  });

  describe("a file that its holder is just letting go of", () => {
    const at = "D:\\Files\\verax-command-6f0c1be2a94d7358.lock";
    const failing = (code: string): Error => Object.assign(new Error(code), { code });
    /** Each look and each opening takes the next answer of its list, and the last one again and again. */
    function lockOf(looks: (string | { size: number })[], opens: (string | number)[]) {
      const seen = { looks: 0, opens: 0, errors: [] as Error[] };
      const next = <T>(list: T[], n: number): T => list[Math.min(n, list.length - 1)]!;
      const fail = (code: string): never => {
        const err = failing(code);
        seen.errors.push(err);
        throw err;
      };
      const fs: LockFs = {
        lstatSync: () => {
          const one = next(looks, seen.looks++);
          return typeof one === "string" ? fail(one) : { isFile: () => true, size: one.size };
        },
        openSync: () => {
          const one = next(opens, seen.opens++);
          return typeof one === "string" ? fail(one) : one;
        },
        closeSync: () => undefined,
      };
      const from = performance.now();
      const lock = openCommandLock("D:\\Files", { platform: "win32", fs });
      return { lock, seen, ms: performance.now() - from };
    }

    it("is asked again after EPERM, from the look on, and is taken", () => {
      const { lock, seen } = lockOf(["ENOENT"], ["EPERM", "EPERM", 7]);
      assert.equal(lock.held, true);
      assert.deepEqual([seen.looks, seen.opens], [3, 3]);
      const looked = lockOf(["EPERM", "EPERM", { size: 0 }], [7]);
      assert.equal(looked.lock.held, true);
      assert.deepEqual([looked.seen.looks, looked.seen.opens], [3, 1]);
    });

    it("is told as it is when somebody else was faster, or put something there", () => {
      const other = lockOf(["ENOENT"], ["EPERM", "EBUSY"]);
      assert.deepEqual(other.lock, { held: false, why: "busy" });
      assert.equal(other.seen.opens, 2);
      const foreign = lockOf(["ENOENT", { size: 1 }], ["EPERM", 7]);
      assert.deepEqual(foreign.lock, { held: false, why: "foreign", path: at });
      assert.equal(foreign.seen.opens, 1);
    });

    it("is an error when EPERM stays for half a second, and the computer rests in between", () => {
      const { lock, seen, ms } = lockOf(["ENOENT"], ["EPERM"]);
      assert.deepEqual(lock, { held: false, why: "error", path: at, error: seen.errors.at(-1) });
      assert.equal((lock as { error: NodeJS.ErrnoException }).error.code, "EPERM");
      assert.ok(ms >= 500 && ms < 5000, `${ms} ms`);
      assert.ok(seen.opens > 2 && seen.opens <= 27, `${seen.opens} times`);
    });

    it("is not asked again after another failure", () => {
      for (const code of ["EACCES", "ENOENT", "EEXIST", "EBUSY"]) assert.equal(lockOf(["ENOENT"], [code, 7]).seen.opens, 1, code);
      assert.equal(lockOf(["EACCES", "ENOENT"], [7]).seen.opens, 0);
    });
  });

  it("takes nothing that is no ordinary file, also when it is empty", () => {
    const at = "D:\\Files\\verax-command-6f0c1be2a94d7358.lock";
    let opened = 0;
    const lock = openCommandLock("D:\\Files", {
      platform: "win32",
      fs: { lstatSync: () => ({ isFile: () => false, size: 0 }), openSync: () => (opened += 1), closeSync: () => undefined },
    });
    assert.deepEqual(lock, { held: false, why: "foreign", path: at });
    assert.equal(opened, 0);
  });
});

describe("the lock of the commands on Windows", { skip: ON_WINDOWS }, () => {
  it("keeps a second opening, a reading, a removal and a renaming out, and is gone after the closing", () =>
    inDir((dir, path) => {
      const lock = held(take(dir));
      try {
        busy(() => fs.closeSync(fs.openSync(path, "r+")));
        busy(() => readFileSync(path));
        busy(() => fs.unlinkSync(path));
        busy(() => fs.renameSync(path, `${path}.away`));
        assert.deepEqual(take(dir), { held: false, why: "busy" });
      } finally {
        lock.close();
      }
      assert.equal(existsSync(path), false);
      const again = held(take(dir));
      again.close();
      assert.equal(existsSync(path), false);
    }));

  it("is held by exactly one of 20 processes that start at one sign", () =>
    inDir(async (dir, path) => {
      const all = Array.from({ length: 20 }, () => contender(dir));
      try {
        assert.deepEqual(await Promise.all(all.map((one) => one.next())), Array(20).fill("ready"));
        for (const one of all) one.tell("go");
        const said = await Promise.all(all.map((one) => one.next()));
        assert.equal(said.filter((word) => word === "held").length, 1, said.join(" "));
        assert.equal(said.filter((word) => word === "busy").length, 19, said.join(" "));
        assert.deepEqual(take(dir), { held: false, why: "busy" });
        const holder = all[said.indexOf("held")]!;
        holder.tell("let go");
        await Promise.all(all.map((one) => one.gone));
        assert.equal(existsSync(path), false);
        held(take(dir)).close();
      } finally {
        for (const one of all) one.proc.kill();
      }
    }));

  it("is free for the next one when its holder is killed", () =>
    inDir(async (dir, path) => {
      const holder = contender(dir);
      try {
        assert.equal(await holder.next(), "ready");
        holder.tell("go");
        assert.equal(await holder.next(), "held");
        assert.deepEqual(take(dir), { held: false, why: "busy" });
        holder.proc.kill("SIGKILL");
        await holder.gone;
        assert.equal(existsSync(path), false);
        held(take(dir)).close();
      } finally {
        holder.proc.kill();
      }
    }));

  it("is free for the next one when its holder is killed and a child of it lives on", () =>
    inDir(async (dir, path) => {
      const holder = contender(dir, true);
      let child = 0;
      try {
        assert.equal(await holder.next(), "ready");
        holder.tell("go");
        child = Number(await holder.next());
        assert.equal(await holder.next(), "held");
        holder.proc.kill("SIGKILL");
        await holder.gone;
        assert.equal(process.kill(child, 0), true);
        assert.equal(existsSync(path), false);
        held(take(dir)).close();
        assert.equal(process.kill(child, 0), true);
      } finally {
        holder.proc.kill();
        if (child) process.kill(child);
      }
    }));

  it("takes an empty file that nobody holds, and it is gone afterwards", () =>
    inDir((dir, path) => {
      writeFileSync(path, "");
      const { fs: watched, calls } = noting();
      const lock = held(take(dir, { fs: watched }));
      assert.deepEqual(calls, ["lstatSync", "openSync"]);
      lock.close();
      assert.equal(existsSync(path), false);
    }));

  const foreign: [string, (dir: string, path: string) => void][] = [
    ["a file with one byte", (_, path) => writeFileSync(path, "x")],
    ["a directory", (_, path) => mkdirSync(path)],
    [
      "a junction",
      (dir, path) => {
        mkdirSync(join(dir, "target"));
        symlinkSync(join(dir, "target"), path, "junction");
      },
    ],
    ["a junction that leads nowhere", (dir, path) => symlinkSync(join(dir, "nowhere"), path, "junction")],
  ];
  for (const [name, put] of foreign) {
    it(`leaves ${name} as it stands and only looks at it`, () =>
      inDir((dir, path) => {
        put(dir, path);
        const look = () => {
          const st = lstatSync(path);
          return [st.mode, st.size, st.ino, st.isSymbolicLink() ? readlinkSync(path) : st.isFile() ? readFileSync(path, "utf8") : ""];
        };
        const was = look();
        const { fs: watched, calls } = noting();
        assert.deepEqual(take(dir, { fs: watched }), { held: false, why: "foreign", path });
        assert.deepEqual(calls, ["lstatSync"]);
        assert.deepEqual(look(), was);
      }));
  }

  it("says error with the path for a directory that is not there", () =>
    inDir((dir) => {
      const missing = join(dir, "missing");
      const lock = take(missing);
      assert.equal(lock.held, false);
      assert.ok(!lock.held && lock.why === "error");
      assert.equal(lock.path, join(missing, "verax-command-6f0c1be2a94d7358.lock"));
      assert.equal((lock.error as NodeJS.ErrnoException).code, "ENOENT");
    }));
});

// The decision

const SID = "S-1-5-21-111-222-333-1001";
const OTHER_SID = "S-1-5-21-111-222-333-1002";
const PERSON = "S-1-5-21-111-222-333-500";
const DATE = "134261983861889825";
const OURS = "Verax body service account";
const LIST = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";

type Full = { account: StopAccountFacts; record: StopRecordFacts; thisStart: boolean; task: "stopped" };

const full = (): Full => ({
  account: { sid: SID, description: OURS, enabled: false, passwordLastSet: DATE },
  record: {
    owner: "S-1-5-32-544",
    accessList: LIST,
    values: {
      Format: { kind: "DWord", data: 1 },
      Sid: { kind: "String", data: SID },
      PasswordLastSet: { kind: "String", data: DATE },
      Complete: { kind: "DWord", data: 1 },
    },
  },
  thisStart: false,
  task: "stopped",
});

const changed = (change: (facts: Full & StopFacts) => void): StopFacts => {
  const facts = full() as Full & StopFacts;
  change(facts);
  return facts;
};

const quiet: StopAnswer = { account: "ours", sid: SID, enabled: false, answer: "QUIET", against: [], errors: [], task: "stopped", record: true };
const one = (against: StopReason[], more: Partial<StopAnswer> = {}): StopAnswer => ({ ...quiet, answer: "ONE", against, ...more });
const value = (name: StopValueName, to: StopValue | null) => (facts: Full & StopFacts): void => {
  facts.record.values[name] = to;
};
const list = (to: string | null) => (facts: Full & StopFacts): void => {
  facts.record.accessList = to;
};

describe("the decision of the stop question", () => {
  it("has the values of K in one place", () => {
    assert.deepEqual(STOP_VALUES, {
      Format: { kind: "DWord", holds: 1 },
      Sid: { kind: "String", holds: "sid" },
      PasswordLastSet: { kind: "String", holds: "passwordLastSet" },
      Complete: { kind: "DWord", holds: 1 },
    });
    assert.deepEqual(Object.keys(STOP_VALUES), ["Format", "Sid", "PasswordLastSet", "Complete"]);
  });

  it("says QUIET for a full set of facts", () => {
    assert.deepEqual(decideStop(full(), true), quiet);
    assert.deepEqual(decideStop(full(), false), quiet);
    assert.deepEqual(decideStop({ ...full(), task: "missing" }, true), { ...quiet, task: "missing" });
  });

  const cases: [string, (facts: Full & StopFacts) => void, StopAnswer][] = [
    ["the account an error", (f) => void ((f as StopFacts).account = { error: "a" }), one(["account-unread"], { account: "unread", sid: null, enabled: null, errors: ["a"] })],
    ["the record an error", (f) => void ((f as StopFacts).record = { error: "r" }), one(["record-unread"], { errors: ["r"], record: null })],
    ["this start an error", (f) => void ((f as StopFacts).thisStart = { error: "v" }), one(["record-unread"], { errors: ["v"] })],
    ["the task an error", (f) => void ((f as StopFacts).task = { error: "t" }), one(["task-unread"], { errors: ["t"], task: null })],
    ["the account not there", (f) => void ((f as StopFacts).account = null), one(["account-missing"], { account: "none", sid: null, enabled: null })],
    [
      "the account foreign",
      (f) => {
        f.account.description = "somebody";
        f.record.values.Sid = { kind: "String", data: OTHER_SID };
      },
      one(["account-foreign", "record-other-account"], { account: "foreign" }),
    ],
    ["the account enabled", (f) => void (f.account.enabled = true), one(["account-enabled"], { enabled: true })],
    [
      "a foreign account enabled",
      (f) => {
        f.account.description = "somebody";
        f.account.enabled = true;
        (f as StopFacts).record = null;
      },
      one(["account-foreign", "account-enabled", "record-missing"], { account: "foreign", enabled: true, record: false }),
    ],
    ["the task on", (f) => void ((f as StopFacts).task = "present"), one(["task-on"], { task: "present" })],
    ["K not there", (f) => void ((f as StopFacts).record = null), one(["record-missing"], { record: false })],
    ["Format not there", value("Format", null), one(["record-incomplete"])],
    ["Format of another kind", value("Format", { kind: "QWord", data: null }), one(["record-incomplete"])],
    ["Format as text", value("Format", { kind: "String", data: "1" }), one(["record-incomplete"])],
    ["Format of another kind with 1", value("Format", { kind: "QWord", data: 1 }), one(["record-incomplete"])],
    ["Format of another content", value("Format", { kind: "DWord", data: 2 }), one(["record-incomplete"])],
    ["Sid not there", value("Sid", null), one(["record-other-account"])],
    ["Sid of another kind", value("Sid", { kind: "ExpandString", data: null }), one(["record-other-account"])],
    ["Sid of another kind with the SID", value("Sid", { kind: "ExpandString", data: SID }), one(["record-other-account"])],
    ["Sid of another content", value("Sid", { kind: "String", data: OTHER_SID }), one(["record-other-account"])],
    ["PasswordLastSet not there", value("PasswordLastSet", null), one(["record-other-password"])],
    ["PasswordLastSet of another kind", value("PasswordLastSet", { kind: "QWord", data: null }), one(["record-other-password"])],
    ["PasswordLastSet of another kind with the date", value("PasswordLastSet", { kind: "ExpandString", data: DATE }), one(["record-other-password"])],
    ["PasswordLastSet of another content", value("PasswordLastSet", { kind: "String", data: "1" }), one(["record-other-password"])],
    ["Complete not there", value("Complete", null), one(["record-incomplete"])],
    ["Complete of another kind", value("Complete", { kind: "Binary", data: null }), one(["record-incomplete"])],
    ["Complete of another content", value("Complete", { kind: "DWord", data: 0 }), one(["record-incomplete"])],
    ["the owner a person", (f) => void (f.record.owner = PERSON), one(["record-not-ours"])],
    ["the owner SYSTEM", (f) => void (f.record.owner = "S-1-5-18"), quiet],
    ...["KA", "KW", "0xF003F", "GA"].map((rights): [string, (f: Full & StopFacts) => void, StopAnswer] => [
      `a second writer with ${rights}`,
      list(`${LIST}(A;CI;${rights};;;${PERSON})`),
      one(["record-not-ours"]),
    ]),
    ["a second writer by an alias", list(`${LIST}(A;CI;KA;;;BU)`), one(["record-not-ours"])],
    ...["KR", "GR", "0x20019"].map((rights): [string, (f: Full & StopFacts) => void, StopAnswer] => [
      `one that may only read with ${rights}`,
      list(`${LIST}(A;CI;${rights};;;BU)`),
      quiet,
    ]),
    ["the two by their SIDs", list("D:P(A;CI;KA;;;S-1-5-18)(A;CI;KA;;;S-1-5-32-544)"), quiet],
    ["an entry that denies", list(`${LIST}(D;CI;KA;;;${PERSON})`), quiet],
    ["an empty access list", list("D:P"), quiet],
    ["no access list", list(null), one(["record-not-ours"])],
    ["an empty text for the access list", list(""), one(["record-not-ours"])],
    ["a null access list of Windows", list("D:NO_ACCESS_CONTROL"), one(["record-not-ours"])],
    ["an entry of an unknown type", list(`${LIST}(OA;CI;KR;;;BU)`), one(["record-not-ours"])],
    ["an entry with unknown rights", list(`${LIST}(A;CI;ZZ;;;BA)`), one(["record-not-ours"])],
    ["an entry with unknown flags", list(`${LIST}(A;ZZ;KA;;;BA)`), one(["record-not-ours"])],
    ["an entry with an unknown SID", list(`${LIST}(A;CI;KR;;;ZZ)`), one(["record-not-ours"])],
    ["an entry with an object", list(`${LIST}(A;CI;KA;abc;;BA)`), one(["record-not-ours"])],
    ["an entry with too few fields", list(`${LIST}(A;CI;KA;;BA)`), one(["record-not-ours"])],
    ["something after the entries", list(`${LIST}S:(AU;SA;KA;;;WD)`), one(["record-not-ours"])],
    ["V there", (f) => void (f.thisStart = true), { ...quiet, answer: "WAIT", against: ["this-start"] }],
    [
      "V there and one more reason",
      (f) => {
        f.thisStart = true;
        f.account.enabled = true;
      },
      one(["account-enabled", "this-start"], { enabled: true }),
    ],
    ["two dates that differ by 1", value("PasswordLastSet", { kind: "String", data: "134261983861889826" }), one(["record-other-password"])],
    ["a date with a zero in front", value("PasswordLastSet", { kind: "String", data: `0${DATE}` }), one(["record-other-password"])],
    ["no password date and K with a date", (f) => void (f.account.passwordLastSet = null), one(["record-other-password"])],
    [
      "no password date and K with null",
      (f) => {
        f.account.passwordLastSet = null;
        f.record.values.PasswordLastSet = { kind: "String", data: null };
      },
      one(["record-other-password"]),
    ],
    [
      "no password date and K without the value",
      (f) => {
        f.account.passwordLastSet = null;
        f.record.values.PasswordLastSet = null;
      },
      one(["record-other-password"]),
    ],
    ["the description with one letter changed while K knows the SID", (f) => void (f.account.description = "Verax body service accounT"), quiet],
    ["the description right and K with another SID", value("Sid", { kind: "String", data: OTHER_SID }), one(["record-other-account"])],
    [
      "both wrong",
      (f) => {
        f.account.description = "Verax body service accounT";
        f.record.values.Sid = { kind: "String", data: OTHER_SID };
      },
      one(["account-foreign", "record-other-account"], { account: "foreign" }),
    ],
    [
      "K knows the SID and is not of us",
      (f) => {
        f.account.description = "changed";
        f.record.owner = PERSON;
      },
      one(["account-foreign", "record-not-ours"], { account: "foreign" }),
    ],
    [
      "K knows the SID in another kind",
      (f) => {
        f.account.description = "changed";
        f.record.values.Sid = { kind: "ExpandString", data: SID };
      },
      one(["account-foreign", "record-other-account"], { account: "foreign" }),
    ],
    [
      "every reason in its order",
      (f) => {
        f.account.description = "changed";
        f.account.enabled = true;
        (f as StopFacts).task = "present";
        f.thisStart = true;
        f.record.owner = PERSON;
        f.record.values = { Format: null, Sid: null, PasswordLastSet: null, Complete: null };
      },
      one(["account-foreign", "account-enabled", "task-on", "record-not-ours", "record-incomplete", "record-other-account", "record-other-password", "this-start"], {
        account: "foreign",
        enabled: true,
        task: "present",
      }),
    ],
  ];
  for (const [name, change, want] of cases) {
    it(name, () => assert.deepEqual(decideStop(changed(change), true), want));
  }

  it("gives the errors in the order of the parts", () => {
    const facts: StopFacts = { task: { error: "t" }, thisStart: { error: "v" }, record: { error: "r" }, account: { error: "a" } };
    assert.deepEqual(decideStop(facts, true), one(["account-unread", "task-unread", "record-unread"], { account: "unread", sid: null, enabled: null, errors: ["a", "r", "v", "t"], task: null, record: null }));
  });

  for (const stateThere of [true, false]) {
    const state = stateThere ? "with a state" : "without a state";
    it(`knows the account by K when V is an error, ${state}`, () => {
      const facts = changed((f) => {
        f.account.description = "changed";
        (f as StopFacts).thisStart = { error: "v" };
      });
      assert.deepEqual(decideStop(facts, stateThere), one(["record-unread"], { errors: ["v"] }));
    });
    it(`knows nothing of an account with another description when K is an error, ${state}`, () => {
      const facts = changed((f) => {
        f.account.description = "changed";
        (f as StopFacts).record = { error: "r" };
      });
      assert.deepEqual(decideStop(facts, stateThere), one(["account-unread", "record-unread"], { account: "unread", errors: ["r"], record: null }));
    });
    it(`says ONE for an account that was not read, ${state}`, () => {
      assert.deepEqual(decideStop({ ...full(), account: { error: "a" } }, stateThere), one(["account-unread"], { account: "unread", sid: null, enabled: null, errors: ["a"] }));
    });
  }

  const none: [string, StopFacts, StopReason[], string[], StopAnswer["task"], boolean | null][] = [
    ["a clean computer", { account: null, record: null, thisStart: false, task: "missing" }, ["account-missing", "record-missing"], [], "missing", false],
    ["K of an earlier account", { ...full(), account: null }, ["account-missing"], [], "stopped", true],
    ["K and V", { ...full(), account: null, thisStart: true, task: "present" }, ["account-missing", "task-on", "this-start"], [], "present", true],
    ["a broken K", { ...changed((f) => { f.record.owner = PERSON; f.record.values.Complete = null; }), account: null }, ["account-missing", "record-not-ours", "record-incomplete"], [], "stopped", true],
    ["errors of the other parts", { account: null, record: { error: "r" }, thisStart: { error: "v" }, task: { error: "t" } }, ["account-missing", "task-unread", "record-unread"], ["r", "v", "t"], null, null],
  ];
  for (const [name, facts, against, errors, task, record] of none) {
    it(`no account and ${name}, with a state and without`, () => {
      const base = { account: "none" as const, sid: null, enabled: null, errors, task, record };
      assert.deepEqual(decideStop(facts, true), { ...base, answer: "ONE", against });
      assert.deepEqual(decideStop(facts, false), { ...base, answer: "QUIET", against: [] });
    });
  }

  const stranger: StopAccountFacts = { sid: OTHER_SID, description: "somebody", enabled: false, passwordLastSet: DATE };
  const foreignCases: [string, StopFacts, StopReason[], string[], StopAnswer["task"], boolean | null][] = [
    ["nothing else", { account: stranger, record: null, thisStart: false, task: "missing" }, ["account-foreign", "record-missing"], [], "missing", false],
    ["K of another account", { ...full(), account: stranger }, ["account-foreign", "record-other-account"], [], "stopped", true],
    [
      "enabled, the task on and V",
      { ...full(), account: { ...stranger, enabled: true, passwordLastSet: null }, task: "present", thisStart: true },
      ["account-foreign", "account-enabled", "task-on", "record-other-account", "record-other-password", "this-start"],
      [],
      "present",
      true,
    ],
    ["errors of V and the task", { account: stranger, record: null, thisStart: { error: "v" }, task: { error: "t" } }, ["account-foreign", "task-unread", "record-unread", "record-missing"], ["v", "t"], null, false],
  ];
  for (const [name, facts, against, errors, task, record] of foreignCases) {
    it(`a foreign account and ${name}, with a state and without`, () => {
      const base = { account: "foreign" as const, sid: OTHER_SID, enabled: (facts.account as StopAccountFacts).enabled, errors, task, record };
      assert.deepEqual(decideStop(facts, true), { ...base, answer: "ONE", against });
      assert.deepEqual(decideStop(facts, false), { ...base, answer: "QUIET", against: [] });
    });
  }
});

// The line

const coded = (text: string | Buffer): string => `${STOP_QUESTION_MARK}${Buffer.from(text).toString("base64")}`;
const lineOf = (facts: unknown): string => `${coded(JSON.stringify(facts))}\r\n`;
/** Base64 whose unused bits before the padding are set. */
function uncanonical(text: string): string {
  let padded = text;
  while (Buffer.byteLength(padded) % 3 === 0) padded += " ";
  const b64 = Buffer.from(padded).toString("base64");
  const at = b64.indexOf("=") - 1;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  return `${STOP_QUESTION_MARK}${b64.slice(0, at)}${alphabet[alphabet.indexOf(b64[at]!) + 1]}${b64.slice(at + 1)}`;
}
const asked = (said: ExecResult, stateThere = true): StopAnswer => stopQuestion({ run: () => said, stateThere });
const unusable = (error = STOP_NOT_UNDERSTOOD): StopAnswer => ({
  account: "unread",
  sid: null,
  enabled: null,
  answer: "ONE",
  against: ["account-unread", "task-unread", "record-unread"],
  errors: [error],
  task: null,
  record: null,
});

describe("the line of the stop question", () => {
  it("runs the body of the script and decides from its line", () => {
    const bodies: string[] = [];
    const got = stopQuestion({
      run: (body) => {
        bodies.push(body);
        return { status: 0, stdout: lineOf(full()), stderr: "" };
      },
      stateThere: true,
    });
    assert.deepEqual(bodies, [stopQuestionBody()]);
    assert.deepEqual(got, quiet);
  });

  it("hands on whether a state is there", () => {
    const said = { status: 0, stdout: lineOf({ ...full(), account: null }) };
    assert.equal(asked(said, false).answer, "QUIET");
    assert.equal(asked(said, true).answer, "ONE");
  });

  it("reads letters outside of ASCII and passes over other lines", () => {
    const facts = changed((f) => void (f.account.description = "\u00e7\u011f\u0131\u015f"));
    assert.deepEqual(readStopFacts({ status: 0, stdout: `noise\r\n${lineOf(facts)}more\n` }), { facts });
  });

  const good = lineOf(full());
  const without = (part: string): unknown => Object.fromEntries(Object.entries(full()).filter(([name]) => name !== part));
  const wrong: [string, ExecResult, string?][] = [
    ["no line", { status: 0, stdout: "" }],
    ["no output at all", { status: 0 }],
    ["two lines", { status: 0, stdout: good + good }],
    ["a mark inside of a line", { status: 0, stdout: `x${good}` }],
    ["broken Base64", { status: 0, stdout: `${STOP_QUESTION_MARK}!!!!\n` }],
    ["Base64 with a stray sign", { status: 0, stdout: `${good.trim()}*\n` }],
    ["Base64 without its end", { status: 0, stdout: `${STOP_QUESTION_MARK}${Buffer.from(JSON.stringify(full()) + " ").toString("base64").replace(/=+$/, "")}A\n` }],
    ["empty Base64", { status: 0, stdout: `${STOP_QUESTION_MARK}\n` }],
    ["Base64 that is not canonical", { status: 0, stdout: `${uncanonical(JSON.stringify(full()))}\n` }],
    ["no UTF-8", { status: 0, stdout: `${coded(Buffer.from(JSON.stringify(changed((f) => void (f.account.description = "\u00ff"))), "latin1"))}\n` }],
    ["broken JSON", { status: 0, stdout: `${coded('{"account":')}\n` }],
    ["JSON that is a list", { status: 0, stdout: lineOf([]) }],
    ...["account", "record", "thisStart", "task"].map((part): [string, ExecResult] => [`the part ${part} missing`, { status: 0, stdout: lineOf(without(part)) }]),
    ["a part more", { status: 0, stdout: lineOf({ ...full(), more: 1 }) }],
    ["enabled as text", { status: 0, stdout: lineOf({ ...full(), account: { ...full().account, enabled: "false" } }) }],
    ["a date as a number", { status: 0, stdout: lineOf({ ...full(), account: { ...full().account, passwordLastSet: 134261983861889825 } }) }],
    ["a date that is no number", { status: 0, stdout: lineOf({ ...full(), account: { ...full().account, passwordLastSet: "today" } }) }],
    ["a SID missing", { status: 0, stdout: lineOf({ ...full(), account: { description: OURS, enabled: false, passwordLastSet: DATE } }) }],
    ["an error that is no text", { status: 0, stdout: lineOf({ ...full(), account: { error: 1 } }) }],
    ["the record as text", { status: 0, stdout: lineOf({ ...full(), record: "K" }) }],
    ["the owner as a number", { status: 0, stdout: lineOf({ ...full(), record: { ...full().record, owner: 1 } }) }],
    ["the access list as a number", { status: 0, stdout: lineOf({ ...full(), record: { ...full().record, accessList: 1 } }) }],
    ["a value missing", { status: 0, stdout: lineOf({ ...full(), record: { ...full().record, values: { Format: null } } }) },
    ],
    ["a value as text", { status: 0, stdout: lineOf(changed(value("Format", "1" as unknown as StopValue))) }],
    ["a DWord as text", { status: 0, stdout: lineOf(changed(value("Format", { kind: "DWord", data: "1" }))) }],
    ["a String as a number", { status: 0, stdout: lineOf(changed(value("Sid", { kind: "String", data: 1 }))) }],
    ["data of another kind", { status: 0, stdout: lineOf(changed(value("Sid", { kind: "QWord", data: 1 }))) }],
    ["this start as text", { status: 0, stdout: lineOf({ ...full(), thisStart: "false" }) }],
    ["an unknown task", { status: 0, stdout: lineOf({ ...full(), task: "running" }) }],
    ["an exit code other than 0 with a good line", { status: 1, stdout: good, stderr: "verax-ps-error: broken\r\n" }, "verax-ps-error: broken"],
    ["an exit code other than 0 that says nothing", { status: 1, stdout: good, stderr: "" }],
    ["a tool that was killed", { status: null, stdout: good }],
  ];
  for (const [name, said, error] of wrong) {
    it(`${name} is no usable line`, () => {
      assert.deepEqual(asked(said, true), unusable(error));
      assert.deepEqual(asked(said, false), unusable(error));
    });
  }
});

describe("the text of the stop question", () => {
  it("is in the list of the scripts of the product", () => {
    const entry = windowsPowerShellScripts().find((item) => item.id === "stop-question");
    assert.equal(entry?.script, windowsPowerShellArgv(stopQuestionBody()).at(-1));
  });

  it("asks for verax-svc and K in the 64-bit view, for reading", () => {
    const body = stopQuestionBody();
    assert.match(body, /\$user\.Name -eq 'verax-svc'/);
    assert.equal(body.split("[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)").length, 3);
    assert.ok(body.includes("$k = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped', $false)"));
    assert.ok(body.includes("$v = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped\\ThisStart', $false)"));
    assert.doesNotMatch(body, /SetValue|CreateSubKey|DeleteSubKey|DeleteValue|Set-LocalUser|Enable-LocalUser|Disable-LocalUser|New-LocalUser/);
    assert.match(body, /ConvertTo-Json -InputObject \$facts -Compress -Depth [4-9]/);
  });

  it("looks for the task as the task lookup of today does", () => {
    const lookup = windowsPowerShellScripts().find((item) => item.id === "task-lookup")!.script.split("\n").at(-1)!;
    const mine = lookup.replace(/\[Console\]::Out\.Write\('(\w+)'\)/g, "$facts['task'] = '$1'");
    assert.ok(stopQuestionBody().includes(mine));
  });

  it("takes another account, hive and key", () => {
    const body = stopQuestionBody({ account: "o'neil", hive: "CurrentUser", key: "Software\\x" });
    assert.ok(body.includes("$user.Name -eq 'o''neil'"));
    assert.ok(body.includes("[Microsoft.Win32.RegistryHive]::CurrentUser"));
    assert.ok(body.includes("OpenSubKey('Software\\x', $false)"));
    assert.ok(body.includes("OpenSubKey('Software\\x\\ThisStart', $false)"));
    assert.throws(() => stopQuestionBody({ hive: "LocalMachine; exit" as "LocalMachine" }));
    assert.throws(() => stopQuestionBody({ key: "" }));
    assert.throws(() => stopQuestionBody({ account: "" }));
  });

  it("imports from install.ts types only", () => {
    const imports = readFileSync(SOURCE, "utf8").split("\n").filter((line) => line.includes("install.ts"));
    assert.deepEqual(imports, ['import type { ExecResult, InstallIo } from "./install.ts";']);
  });
});

// The simulated Windows

async function withMachine(body: (on: Fake) => Promise<void> | void): Promise<void> {
  const on = await windowsInstall();
  try {
    await body(on);
  } catch (err) {
    // The first failure is the one to see; a stop that was not used up comes after it.
    await on.close().catch(() => undefined);
    throw err;
  }
  await on.close();
}

const through = (on: Fake) => (body: string): ExecResult => on.does(windowsPowerShellArgv(body));
const ask = (on: Fake, stateThere = true): StopAnswer => stopQuestion({ run: through(on), stateThere });
function factsOf(on: Fake): StopFacts {
  const read = readStopFacts(through(on)(stopQuestionBody()));
  assert.ok("facts" in read, JSON.stringify(read));
  return read.facts;
}

const PASSWORD = "Abcdefghijkmnopqrstuvwxyz2345678";

function keyFor(on: Fake): Key {
  return {
    owner: "S-1-5-32-544",
    accessList: LIST,
    values: {
      Format: { kind: "dword", data: 1 },
      Sid: { kind: "string", data: on.account.sid },
      PasswordLastSet: { kind: "string", data: String(on.account.passwordLastSet) },
      Complete: { kind: "dword", data: 1 },
    },
  };
}

/** A disabled account of ours, K and V. */
function stopped(on: Fake): void {
  assert.equal(on.accounts.create({ password: PASSWORD, disabled: true, description: OURS }).status, 0);
  assert.equal(on.registry.put("K", keyFor(on)).ok, true);
  assert.equal(on.registry.put("V", { owner: "S-1-5-32-544", accessList: LIST, values: {} }).ok, true);
}

const recordFacts = (on: Fake): StopRecordFacts => ({
  owner: "S-1-5-32-544",
  accessList: LIST,
  values: {
    Format: { kind: "DWord", data: 1 },
    Sid: { kind: "String", data: on.account.sid },
    PasswordLastSet: { kind: "String", data: String(on.account.passwordLastSet) },
    Complete: { kind: "DWord", data: 1 },
  },
});

describe("the stop question through the simulated Windows", { skip: ON_WINDOWS }, () => {
  it("finds a clean computer quiet", () =>
    withMachine((on) => {
      assert.deepEqual(factsOf(on), { account: null, record: null, thisStart: false, task: "missing" });
      assert.deepEqual(ask(on, false), { account: "none", sid: null, enabled: null, answer: "QUIET", against: [], errors: [], task: "missing", record: false });
    }));

  it("finds a healthy service on", () =>
    withMachine(async (on) => {
      const said = await on.run(["install", "--port", String(on.port), "--no-panel"]);
      assert.equal(said.code, 0, said.err);
      const got = ask(on);
      assert.equal(got.account, "ours");
      assert.ok(got.against.includes("account-enabled"), got.against.join());
      assert.ok(got.against.includes("task-on"), got.against.join());
      assert.equal(got.answer, "ONE");
      on.task.enabled = false;
      assert.equal(factsOf(on).task, "present");
      on.task.runs = false;
      assert.equal(factsOf(on).task, "stopped");
    }));

  it("says WAIT with K and V, QUIET after a restart and WAIT after a fast startup", () =>
    withMachine(async (on) => {
      stopped(on);
      const sid = on.account.sid;
      assert.deepEqual(factsOf(on), {
        account: { sid, description: OURS, enabled: false, passwordLastSet: String(on.account.passwordLastSet) },
        record: recordFacts(on),
        thisStart: true,
        task: "missing",
      });
      const wait: StopAnswer = { account: "ours", sid, enabled: false, answer: "WAIT", against: ["this-start"], errors: [], task: "missing", record: true };
      assert.deepEqual(ask(on), wait);
      const shot = on.picture();
      on.power.restart();
      assert.deepEqual(ask(on), { ...wait, answer: "QUIET", against: [] });
      await on.putBack(shot);
      on.power.fastStartup();
      assert.deepEqual(ask(on), wait);
    }));

  it("still tells V when K is denied", () =>
    withMachine((on) => {
      stopped(on);
      on.registry.next("look", "denied");
      const facts = factsOf(on);
      assert.deepEqual(facts.record, { error: "Requested registry access is not allowed." });
      assert.equal(facts.thisStart, true);
      on.registry.next("look", "denied");
      assert.deepEqual(ask(on).against, ["this-start"], "denied once, it is asked again");
      // Of each question the first look is at K and the second at V.
      for (const skip of [0, 1, 1]) on.registry.next("look", "denied", { skip });
      assert.deepEqual(ask(on).against, ["record-unread", "this-start"]);
    }));

  it("keeps the facts of K when V is denied", () =>
    withMachine((on) => {
      stopped(on);
      on.registry.next("look", "denied", { skip: 1 });
      const facts = factsOf(on);
      assert.deepEqual(facts.record, recordFacts(on));
      assert.deepEqual(facts.thisStart, { error: "Requested registry access is not allowed." });
      for (const skip of [1, 1, 1]) on.registry.next("look", "denied", { skip });
      assert.deepEqual(ask(on).against, ["record-unread"]);
    }));

  it("gives a failure of a key as an error of its part and a missing one as not there", () =>
    withMachine((on) => {
      stopped(on);
      on.registry.next("look", "failed");
      on.registry.next("look", "missing");
      const facts = factsOf(on);
      assert.ok(stopFailed(facts.record));
      assert.equal(facts.thisStart, false);
      on.registry.next("look", "missing");
      on.registry.next("look", "failed");
      const next = factsOf(on);
      assert.equal(next.record, null);
      assert.ok(stopFailed(next.thisStart));
    }));

  it("names other kinds as .NET does and gives no date for 0", () =>
    withMachine((on) => {
      stopped(on);
      on.account.passwordLastSet = 0;
      on.registry.put("K", {
        owner: PERSON,
        accessList: "D:",
        values: { format: { kind: "qword", data: 1n }, Sid: { kind: "binary", data: new Uint8Array([1]) }, Complete: {} },
      });
      const facts = factsOf(on);
      assert.equal((facts.account as StopAccountFacts).passwordLastSet, null);
      assert.deepEqual(facts.record, {
        owner: PERSON,
        accessList: "D:",
        values: { Format: { kind: "QWord", data: null }, Sid: { kind: "Binary", data: null }, PasswordLastSet: null, Complete: { kind: "Unknown", data: null } },
      });
    }));

  it("leaves the machine as it was", () =>
    withMachine((on) => {
      stopped(on);
      const shot = () => {
        const { at: _, ...rest } = on.picture();
        return rest;
      };
      const was = shot();
      ask(on);
      assert.deepEqual(shot(), was);
      assert.deepEqual(on.unknown, []);
    }));
});

describe("the commands", { skip: ON_WINDOWS }, () => {
  it("an install asks the stop question and takes the lock, and an uninstall does both", () =>
    withMachine(async (on) => {
      const steps: string[] = [];
      on.watch({
        look: (step) => (steps.push(step), false),
        write: (step) => (steps.push(step), undefined),
        change: (step) => (steps.push(step), undefined),
      });
      const fails = (command: string): boolean => (steps.push(command), false);
      const made = await on.run(["install", "--port", String(on.port), "--panel-port", String(on.panelPort)], { fails });
      assert.equal(made.code, 0, made.err);
      assert.ok(steps.length > 100);
      assert.equal(steps.filter((step) => step.includes(STOP_QUESTION_MARK)).length, 1);
      assert.equal(steps.filter((step) => step.startsWith("lstatSync ") && step.includes(COMMAND_LOCK_NAME)).length, 1);
      steps.length = 0;
      const gone = await uninstalled(on, ["uninstall"], { fails, second: { fails } });
      assert.equal(gone.code, 0, gone.err);
      assert.equal(steps.filter((step) => step.includes(STOP_QUESTION_MARK)).length, 2);
      assert.equal(steps.filter((step) => step.startsWith("lstatSync ") && step.includes(COMMAND_LOCK_NAME)).length, 2);
    }));
});

// The real text

const POWERSHELL = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");

function realRun(body: string): ExecResult {
  const [file, ...args] = windowsPowerShellArgv(body);
  const ran = spawnSync(file!, args, { encoding: "utf8", windowsHide: true, shell: false, env: systemToolEnv("win32"), timeout: 60_000 });
  return { status: ran.status, stdout: ran.stdout ?? "", stderr: ran.stderr ?? "" };
}

function realFacts(options: Parameters<typeof stopQuestionBody>[0]): StopFacts {
  const said = realRun(stopQuestionBody(options));
  assert.equal(said.status, 0, said.stderr);
  assert.equal(said.stdout!.trim().split(/\r?\n/).length, 1);
  const read = readStopFacts(said);
  assert.ok("facts" in read, `${JSON.stringify(read)} ${said.stdout}`);
  return read.facts;
}

function recordOf(facts: StopFacts): StopRecordFacts {
  assert.ok(facts.record !== null && !stopFailed(facts.record), JSON.stringify(facts.record));
  return facts.record;
}

/** What a script of the test's own gives back, as JSON. */
function own<T>(script: string): T {
  const wrapped = `$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n$out = & {\n${script}\n}\n[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $out -Compress -Depth 5))))`;
  const ran = spawnSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(wrapped, "utf16le").toString("base64")], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 60_000,
  });
  assert.equal(ran.status, 0, ran.stderr);
  return JSON.parse(Buffer.from(ran.stdout.trim(), "base64").toString("utf8")) as T;
}

const q = (text: string): string => `'${text.replaceAll("'", "''")}'`;

describe("the real text of the stop question on Windows", { skip: ON_WINDOWS }, () => {
  const key = `Software\\verax-stop-test-${randomBytes(8).toString("hex")}`;
  const where = { account: `verax-none-${randomBytes(4).toString("hex")}`, hive: "CurrentUser" as const, key };
  const TEXT = "\u00c7\u011f\u0131\u015f\u00f6\u00fc \u65e5\u672c";
  const DIGITS = "134383074850820712";

  /** Makes K anew with these values, and V when asked. */
  const make = (values: [string, string, string][], v = true): void => {
    own<boolean>([
      `$base = [Microsoft.Win32.Registry]::CurrentUser`,
      `$base.DeleteSubKeyTree(${q(key)}, $false)`,
      `$k = $base.CreateSubKey(${q(key)})`,
      ...values.map(([name, kind, data]) => `$k.SetValue(${q(name)}, ${data}, [Microsoft.Win32.RegistryValueKind]::${kind})`),
      v ? `$k.CreateSubKey('ThisStart', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile).Close()` : "",
      `$k.Close()`,
      `$true`,
    ].join("\n"));
  };
  const four: [string, string, string][] = [
    ["Format", "DWord", "1"],
    ["Sid", "String", q(SID)],
    ["PasswordLastSet", "String", q(DIGITS)],
    ["Complete", "DWord", "1"],
  ];
  const security = (): { owner: string; accessList: string } =>
    own(
      // Not Get-Acl: a PowerShell 7 around the tests can put its own modules in front, and this one then does not load.
      `$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(${q(key)})\n$acl = $k.GetAccessControl('Owner, Access')\n$k.Close()\n[ordered]@{ owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; accessList = $acl.GetSecurityDescriptorSddlForm('Access') }`,
    );
  const remove = (): void => {
    own<boolean>(`[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree(${q(key)}, $false); $true`);
  };

  before(() => make(four));
  after(remove);

  it("gives back all four values, the owner and the access list", () => {
    make(four);
    const facts = realFacts(where);
    const sec = security();
    assert.match(sec.owner, /^S-1-/);
    assert.match(sec.accessList, /^D:/);
    assert.deepEqual(facts.record, {
      ...sec,
      values: {
        Format: { kind: "DWord", data: 1 },
        Sid: { kind: "String", data: SID },
        PasswordLastSet: { kind: "String", data: DIGITS },
        Complete: { kind: "DWord", data: 1 },
      },
    });
    assert.equal(facts.thisStart, true);
    assert.equal(facts.account, null);
  });

  it("gives null for a value that is missing", () => {
    make(four.filter(([name]) => name !== "Complete"));
    const record = recordOf(realFacts(where));
    assert.equal(record.values.Complete, null);
    assert.deepEqual(record.values.Format, { kind: "DWord", data: 1 });
  });

  it("names other kinds and gives no data for them", () => {
    make([
      ["Format", "QWord", "[long]1"],
      ["Sid", "Binary", "[byte[]](1, 2)"],
      ["PasswordLastSet", "ExpandString", q("%TEMP%")],
      ["Complete", "DWord", "1"],
    ]);
    const record = recordOf(realFacts(where));
    assert.deepEqual(record.values, {
      Format: { kind: "QWord", data: null },
      Sid: { kind: "Binary", data: null },
      PasswordLastSet: { kind: "ExpandString", data: null },
      Complete: { kind: "DWord", data: 1 },
    });
  });

  it("keeps letters outside of ASCII and 18 digits", () => {
    make([["Sid", "String", q(TEXT)], ["PasswordLastSet", "String", q(DIGITS)]], false);
    const facts = realFacts(where);
    const record = recordOf(facts);
    assert.deepEqual(record.values.Sid, { kind: "String", data: TEXT });
    assert.deepEqual(record.values.PasswordLastSet, { kind: "String", data: DIGITS });
    assert.equal(facts.thisStart, false);
  });

  it("finds a value whose name has other capitals", () => {
    make([["format", "DWord", "1"]], false);
    assert.deepEqual(recordOf(realFacts(where)).values.Format, { kind: "DWord", data: 1 });
  });

  it("gives null and false without a key", () => {
    remove();
    const facts = realFacts(where);
    assert.equal(facts.record, null);
    assert.equal(facts.thisStart, false);
  });

  it("keeps V when K cannot be read", () => {
    make(four);
    // K denies reading its values to this person; V below it stays readable.
    own<boolean>([
      `$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(${q(key)}, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')`,
      `$sec = $k.GetAccessControl()`,
      `$me = [Security.Principal.WindowsIdentity]::GetCurrent().User`,
      `$sec.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($me, 'QueryValues', 'None', 'None', 'Deny')))`,
      `$k.SetAccessControl($sec)`,
      `$k.Close()`,
      `$true`,
    ].join("\n"));
    try {
      const facts = realFacts(where);
      assert.ok(stopFailed(facts.record), JSON.stringify(facts.record));
      assert.equal(facts.thisStart, true);
    } finally {
      own<boolean>([
        `$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(${q(key)}, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')`,
        `$sec = $k.GetAccessControl()`,
        `$me = [Security.Principal.WindowsIdentity]::GetCurrent().User`,
        `[void]$sec.RemoveAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($me, 'QueryValues', 'None', 'None', 'Deny')))`,
        `$k.SetAccessControl($sec)`,
        `$k.Close()`,
        `$true`,
      ].join("\n"));
    }
  });

  it("keeps K when V cannot be read", () => {
    make(four);
    const rule = (how: "AddAccessRule" | "RemoveAccessRule"): void => {
      own<boolean>([
        `$v = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(${q(`${key}\\ThisStart`)}, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')`,
        `$sec = $v.GetAccessControl()`,
        `$me = [Security.Principal.WindowsIdentity]::GetCurrent().User`,
        `[void]$sec.${how}((New-Object System.Security.AccessControl.RegistryAccessRule($me, 'QueryValues', 'None', 'None', 'Deny')))`,
        `$v.SetAccessControl($sec)`,
        `$v.Close()`,
        `$true`,
      ].join("\n"));
    };
    rule("AddAccessRule");
    try {
      const facts = realFacts(where);
      assert.ok(stopFailed(facts.thisStart), JSON.stringify(facts.thisStart));
      assert.deepEqual(recordOf(facts).values.Format, { kind: "DWord", data: 1 });
    } finally {
      rule("RemoveAccessRule");
    }
  });

  it("gives the facts of Get-LocalUser for an account of this Windows", () => {
    const { users } = own<{ users: (StopAccountFacts & { name: string })[] }>(
      `[ordered]@{ users = @(foreach ($u in Get-LocalUser) { $p = $null; if ($null -ne $u.PasswordLastSet) { $p = [string]$u.PasswordLastSet.ToFileTimeUtc() }; [ordered]@{ name = $u.Name; sid = $u.SID.Value; description = [string]$u.Description; enabled = $u.Enabled; passwordLastSet = $p } }) }`,
    );
    const dated = users.find((u) => u.passwordLastSet !== null);
    const undated = users.find((u) => u.passwordLastSet === null);
    assert.ok(dated || undated);
    for (const user of [dated, undated]) {
      if (!user) continue;
      const { name, ...want } = user;
      assert.deepEqual(realFacts({ ...where, account: name }).account, want);
    }
  });

  it("keeps the other parts when the list of accounts fails", () => {
    make(four);
    const body = stopQuestionBody(where);
    assert.ok(body.includes("foreach ($user in Get-LocalUser)"));
    const read = readStopFacts(realRun(body.replace("foreach ($user in Get-LocalUser)", "foreach ($user in $(throw 'no list'))")));
    assert.ok("facts" in read);
    assert.deepEqual(read.facts.account, { error: "no list" });
    assert.equal(read.facts.thisStart, true);
    assert.deepEqual(recordOf(read.facts).values.Format, { kind: "DWord", data: 1 });
  });

  it("answers for the task as the task lookup of today does", () => {
    const lookup = windowsPowerShellScripts().find((item) => item.id === "task-lookup")!.script;
    const ran = spawnSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", lookup], { encoding: "utf8", windowsHide: true, env: systemToolEnv("win32") });
    const task = realFacts(where).task;
    if (ran.status === 0 && ["missing", "stopped", "present"].includes(ran.stdout.trim())) assert.equal(task, ran.stdout.trim());
    else assert.ok(stopFailed(task), JSON.stringify(task));
  });

  it("tells missing, present and stopped apart for tasks of this Windows", () => {
    const tasks = own<{ on: string | null; off: string | null }>([
      "$c = New-Object -ComObject Schedule.Service; $c.Connect()",
      "$on = $null; $off = $null",
      "foreach ($t in $c.GetFolder('\\').GetTasks(1)) { if ($t.Name -notmatch '^[A-Za-z0-9 ._-]+$') { continue }; if ($t.Enabled -or $t.GetInstances(0).Count -gt 0) { if ($null -eq $on) { $on = $t.Name } } elseif ($null -eq $off) { $off = $t.Name } }",
      "[ordered]@{ on = $on; off = $off }",
    ].join("\n"));
    const named = (name: string): StopFacts["task"] => {
      const body = stopQuestionBody(where);
      assert.ok(body.includes("GetTask('Verax Body')"));
      const read = readStopFacts(realRun(body.replace("GetTask('Verax Body')", `GetTask('${name}')`)));
      assert.ok("facts" in read);
      return read.facts.task;
    };
    assert.equal(named(`verax-no-task-${randomBytes(6).toString("hex")}`), "missing");
    if (tasks.on !== null) assert.equal(named(tasks.on), "present");
    if (tasks.off !== null) assert.equal(named(tasks.off), "stopped");
  });
});

// Step one

/** The operations of each script, written out here. */
const OPS: Record<StopScript, string[]> = {
  "stop-record-remove": ["look-K", "remove-Complete", "remove-V", "remove-K", "look-K-gone", "flush"],
  "account-off": ["disable", "read-back", "set-password"],
  "account-off-new": ["create", "leave-group", "read-back"],
  "stop-record-write": ["read-account", "look-K-absent", "make-K", "make-V", "look-K", "look-V", "write-Format", "write-Sid", "write-PasswordLastSet", "write-Complete", "flush"],
  "account-enable": ["enable", "read-back"],
};
const opsOf = (script: StopScript): string[] => OPS[script].map((operation) => `${script} ${operation}`);
const doneOps = (on: Fake): string[] => on.operations.map(({ script, operation }) => `${script} ${operation}`);
const stepOps = (made: boolean): string[] => [...opsOf("stop-record-remove"), ...opsOf(made ? "account-off-new" : "account-off"), ...opsOf("stop-record-write")];

const ADMINS = "S-1-5-32-544";
const runOn = (on: Fake): StopRun => (body, stdin) => on.does(windowsPowerShellArgv(body), stdin);
const serviceOn = (on: Fake) => (io: InstallIo) => stopService("win32", (argv, stdin) => on.does(argv, stdin), io);
const step = (on: Fake, made = false, more: Partial<StepOneInput> = {}): StepOne =>
  stepOne({ run: runOn(on), stopService: serviceOn(on), password: windowsServicePassword, made, ...more });

function keyNow(on: Fake, name: KeyName): Key | null {
  const said = on.registry.look(name);
  return said.ok ? said.key : null;
}

const scriptFailed = (message: string): string => `verax-ps-error: ${message}\r\n${message}\r\n${message}`;

function installed(on: Fake): void {
  assert.equal(on.accounts.create({ password: PASSWORD, disabled: false, description: OURS }).status, 0);
  Object.assign(on.task, { there: true, enabled: true, sid: on.account.sid, password: on.account.passwordLastSet });
  on.start();
  on.power.restart();
  on.start();
  assert.equal(factsOf(on).task, "present");
  assert.equal(on.safe().q, false);
}

function wentWell(got: StepOne): Extract<StepOne, { ok: true }> {
  assert.equal(got.ok, true, JSON.stringify(got));
  return got as Extract<StepOne, { ok: true }>;
}
function failedOne(got: StepOne): Extract<StepOne, { ok: false }> {
  assert.equal(got.ok, false, JSON.stringify(got));
  return got as Extract<StepOne, { ok: false }>;
}

/** Which script a body is. */
function scriptOf(body: string): string {
  if (body === stopQuestionBody()) return "stop-question";
  if (body === stopRecordRemoveBody()) return "stop-record-remove";
  if (body === accountOffBody()) return "account-off";
  if (body === accountOffNewBody()) return "account-off-new";
  if (body === accountEnableBody()) return "account-enable";
  if (body.includes(stopRecordMakeBody())) return "stop-record-write";
  return "unknown";
}

/** A run that notes its calls and lets a test answer for one. */
function notingRun(base: StopRun, over: Partial<Record<string, (body: string, stdin?: string) => ExecResult>> = {}) {
  const calls: { script: string; body: string; stdin: string | undefined; said: ExecResult }[] = [];
  const run: StopRun = (body, stdin) => {
    const script = scriptOf(body);
    const call = { script, body, stdin, said: { status: null } as ExecResult };
    calls.push(call);
    call.said = (over[script] ?? base)(body, stdin);
    return call.said;
  };
  return { run, calls, scripts: () => calls.map((one) => one.script) };
}

const drop = (shot: Shot): void => rmSync(shot.at, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });

/** Calls `see` after each change of the registry. */
function between(on: Fake, see: () => void): () => void {
  const registry = on.registry as unknown as Record<string, (...args: unknown[]) => unknown>;
  const kept: Record<string, (...args: unknown[]) => unknown> = {};
  for (const name of ["make", "write", "remove", "removeValue", "flush"]) {
    const was = registry[name]!;
    kept[name] = was;
    registry[name] = (...args) => {
      const answer = was(...args);
      see();
      return answer;
    };
  }
  return () => Object.assign(registry, kept);
}

const hasComplete = (key: Key | null): boolean => key !== null && Object.keys(key.values).some((name) => name.toLowerCase() === "complete");

/** Watches that K with `Complete` and without V is only what a restart left. */
function completeWatch(on: Fake, restarted: boolean) {
  let since = restarted;
  let moments = 0;
  const see = (): void => {
    moments += 1;
    const k = keyNow(on, "K");
    const v = keyNow(on, "V");
    if (v !== null) since = false;
    if (hasComplete(k) && v === null) assert.ok(since, `K with Complete and without V after ${doneOps(on).at(-1) ?? "the start"}`);
  };
  see();
  const end = between(on, see);
  return { see, end, moments: () => moments };
}

/** Asks the question and holds that QUIET comes only where it is safe. */
function heldQuestion(on: Fake, where: string): StopAnswer {
  const got = ask(on, true);
  if (got.answer === "QUIET") assert.equal(on.safe().q, true, `QUIET without q: ${where}`);
  return got;
}

/** Each state that a power cut can leave, from one picture. */
async function eachCut(on: Fake, shot: Shot, where: string, see: (got: StopAnswer) => void = () => undefined): Promise<number> {
  await on.putBack(shot);
  const open = on.power.open();
  let cuts = 0;
  for (let software = 0; software <= open.software; software += 1) {
    for (let accounts = 0; accounts <= open.accounts; accounts += 1) {
      await on.putBack(shot);
      on.power.cut({ software, accounts });
      cuts += 1;
      see(heldQuestion(on, `${where} cut ${software}/${accounts}`));
    }
  }
  return cuts;
}

type Start = { name: string; made: boolean; restarted: boolean; set: (on: Fake) => void };
const STARTS: Start[] = [
  { name: "an installed service", made: false, restarted: false, set: installed },
  {
    name: "a stopped service",
    made: false,
    restarted: false,
    set: (on) => {
      installed(on);
      assert.equal(serviceOn(on)({ stdout: { write: () => 0 }, stderr: { write: () => 0 } }).code, null);
    },
  },
  {
    name: "a record of an earlier step one with the task on again",
    made: false,
    restarted: false,
    set: (on) => {
      installed(on);
      wentWell(step(on));
      on.task.enabled = true;
    },
  },
  {
    name: "a record of an earlier step one with the account enabled again",
    made: false,
    restarted: false,
    set: (on) => {
      installed(on);
      wentWell(step(on));
      on.accounts.enable();
    },
  },
  {
    name: "a record of an earlier step one after a restart",
    made: false,
    restarted: true,
    set: (on) => {
      installed(on);
      wentWell(step(on));
      on.power.restart();
      assert.equal(ask(on).answer, "QUIET");
    },
  },
  { name: "a state without an account", made: true, restarted: false, set: () => undefined },
];

type Seen = { k: Key | null; v: Key | null; account: Fake["account"]; open: { software: number; accounts: number } };
const seenNow = (on: Fake): Seen => ({ k: keyNow(on, "K"), v: keyNow(on, "V"), account: { ...on.account }, open: on.power.open() });

/** The machine as it is, with the counter of passwords, which only grows, as whether it moved. */
function shapeOf(seen: Seen, first: Seen): unknown {
  const moved = seen.account.passwordLastSet !== first.account.passwordLastSet;
  const k = seen.k === null ? null : { ...seen.k, values: { ...seen.k.values } };
  if (k?.values.PasswordLastSet && moved && k.values.PasswordLastSet.data === String(seen.account.passwordLastSet)) {
    k.values.PasswordLastSet = { kind: "string", data: "moved" };
  }
  return [k, seen.v, { ...seen.account, passwordLastSet: moved ? "moved" : "same" }];
}

/** What the machine shows after an operation that changes something. */
function effectOf(op: string, before: Seen, now: Seen, where: string): void {
  const [script, operation] = op.split(" ");
  const values = now.k?.values ?? {};
  switch (operation) {
    case "remove-Complete":
      assert.equal(hasComplete(now.k), false, where);
      assert.equal(now.k !== null, before.k !== null, where);
      assert.deepEqual(now.v, before.v, where);
      break;
    case "remove-V":
      assert.equal(now.v, null, where);
      assert.equal(now.k !== null, before.k !== null, where);
      break;
    case "remove-K":
      assert.equal(now.k, null, where);
      break;
    case "flush":
      assert.equal(now.open.software, 0, where);
      break;
    case "disable":
      assert.equal(now.account.enabled, false, where);
      assert.equal(now.account.passwordLastSet, before.account.passwordLastSet, where);
      break;
    case "set-password":
      assert.ok(now.account.passwordLastSet > before.account.passwordLastSet, where);
      break;
    case "create":
      assert.equal(now.account.exists, true, where);
      assert.equal(now.account.enabled, false, where);
      assert.equal(now.account.given, before.account.given + 1, where);
      break;
    case "make-K":
      assert.deepEqual(now.k, { owner: ADMINS, accessList: LIST, values: {} }, where);
      assert.equal(now.v, null, where);
      break;
    case "make-V":
      assert.deepEqual(now.v, { owner: ADMINS, accessList: LIST, values: {} }, where);
      assert.deepEqual(values, {}, where);
      break;
    case "write-Format":
      assert.deepEqual(Object.keys(values), ["Format"], where);
      break;
    case "write-Sid":
      assert.deepEqual(Object.keys(values), ["Format", "Sid"], where);
      assert.deepEqual(values.Sid, { kind: "string", data: now.account.sid }, where);
      break;
    case "write-PasswordLastSet":
      assert.deepEqual(Object.keys(values), ["Format", "Sid", "PasswordLastSet"], where);
      assert.deepEqual(values.PasswordLastSet, { kind: "string", data: String(now.account.passwordLastSet) }, where);
      break;
    case "write-Complete":
      assert.deepEqual(Object.keys(values), ["Format", "Sid", "PasswordLastSet", "Complete"], where);
      assert.ok(now.open.software > 0, where);
      break;
  }
  if (script === "account-off-new") assert.equal(now.account.enabled, false, where);
}

const counted = { starts: 0, stops: 0, cuts: 0, moments: 0 };

describe("every stop of step one", { skip: ON_WINDOWS }, () => {
  after(() => {
    console.log(`every stop: ${counted.starts} starts, ${counted.stops} stops, ${counted.cuts} cuts, ${counted.moments} moments`);
  });

  for (const start of STARTS) {
    it(`does exactly the operations of the list from ${start.name}`, () =>
      withMachine((on) => {
        start.set(on);
        on.operations.length = 0;
        const watch = completeWatch(on, start.restarted);
        wentWell(step(on, start.made));
        watch.end();
        assert.deepEqual(doneOps(on), stepOps(start.made));
        assert.equal(ask(on).answer, "WAIT");
      }));

    it(`leaves nothing unsafe at any stop from ${start.name}`, { timeout: 600_000 }, () =>
      withMachine(async (on) => {
        start.set(on);
        const begin = on.picture();
        const list = stepOps(start.made);
        counted.starts += 1;
        let previous: Seen | null = null;
        for (let i = 0; i < list.length; i += 1) {
          const op = list[i]!;
          const [script, operation] = op.split(" ") as [StopScript, string];
          for (const how of ["before", "after"] as const) {
            const where = `${start.name}: ${how} ${op}`;
            await on.putBack(begin);
            on.operations.length = 0;
            const first = seenNow(on);
            const watch = completeWatch(on, start.restarted);
            on.stopAt({ script, operation, how });
            const got = failedOne(step(on, start.made));
            watch.see();
            watch.end();
            counted.moments += watch.moments();
            counted.stops += 1;
            assert.deepEqual(doneOps(on), list.slice(0, how === "before" ? i : i + 1), where);
            assert.equal(got.at, script === "stop-record-remove" ? "record" : script === "stop-record-write" ? "stopped" : "account", where);
            assert.equal(got.code, 1, where);
            const now = seenNow(on);
            if (how === "before") {
              assert.deepEqual(shapeOf(now, first), shapeOf(previous ?? first, first), where);
            } else {
              effectOf(op, first, now, where);
              previous = now;
            }

            const shot = on.picture();
            const killed = heldQuestion(on, `${where} killed`);
            on.power.restart();
            heldQuestion(on, `${where} restart`);
            await on.putBack(shot);
            on.power.fastStartup();
            const fast = heldQuestion(on, `${where} fast startup`);
            if (fast.answer === "QUIET") assert.equal(killed.answer, "QUIET", where);
            counted.cuts += await eachCut(on, shot, where);

            await on.putBack(shot);
            drop(shot);
            const again = ask(on, true);
            wentWell(step(on, again.account === "none"));
            assert.equal(ask(on).answer, "WAIT", where);
            const done = on.picture();
            on.power.restart();
            assert.equal(heldQuestion(on, `${where} again restart`).answer, "QUIET", where);
            await on.putBack(done);
            drop(done);
            on.power.fastStartup();
            assert.equal(ask(on).answer, "WAIT", where);
          }
        }
        drop(begin);
      }));
  }
});

describe("the result of step one", { skip: ON_WINDOWS }, () => {
  it("gives the SID, made and what was said when all went well", () =>
    withMachine((on) => {
      installed(on);
      const seen = notingRun(runOn(on));
      const got = step(on, false, {
        run: seen.run,
        stopService: (io) => {
          io.stdout.write("one\n");
          io.stderr.write("two\n");
          return serviceOn(on)(io);
        },
      });
      assert.deepEqual(got, { ok: true, sid: on.account.sid, made: false, said: "one\ntwo\n" });
      assert.deepEqual(seen.scripts(), ["stop-record-remove", "account-off", "stop-record-write"]);
      assert.equal(seen.calls[2]!.body, stopRecordWriteBody({ sid: on.account.sid }));
      assert.deepEqual(factsOf(on).record, recordFacts(on));
      assert.equal(factsOf(on).thisStart, true);
    }));

  it("stops the service through the stopService of the installer", () =>
    withMachine(async (on) => {
      const said = await on.run(["install", "--port", String(on.port), "--no-panel"]);
      assert.equal(said.code, 0, said.err);
      assert.equal(factsOf(on).task, "present");
      assert.deepEqual(step(on), { ok: true, sid: on.account.sid, made: false, said: "" });
      assert.equal(factsOf(on).task, "stopped");
      assert.equal(ask(on).answer, "WAIT");
      assert.deepEqual(on.unknown, []);
    }));

  const failures: [string, string, string[]][] = [
    ["record", "stop-record-remove", ["stop-record-remove"]],
    ["account", "account-off", ["stop-record-remove", "account-off"]],
    ["stopped", "stop-record-write", ["stop-record-remove", "account-off", "stop-record-write"]],
  ];
  for (const [at, script, upTo] of failures) {
    it(`ends at ${at} and asks once what stands`, () =>
      withMachine((on) => {
        installed(on);
        const seen = notingRun(runOn(on), { [script]: () => ({ status: 7, stdout: "", stderr: "verax-ps-error: broken\r\n" }) });
        const got = step(on, false, {
          run: seen.run,
          stopService: (io) => {
            io.stderr.write("noted\n");
            return serviceOn(on)(io);
          },
        });
        assert.deepEqual(got, { ok: false, at, code: 7, error: "verax-ps-error: broken", said: "noted\n", on: false, enabled: at !== "stopped" });
        assert.deepEqual(seen.scripts(), [...upTo, "stop-question"]);
      }));

    it(`keeps code null when the tool of ${at} was killed`, () =>
      withMachine((on) => {
        installed(on);
        const seen = notingRun(runOn(on), { [script]: () => ({ status: null }) });
        const got = failedOne(step(on, false, { run: seen.run }));
        assert.deepEqual([got.at, got.code, got.error], [at, null, null]);
        assert.deepEqual(seen.scripts(), [...upTo, "stop-question"]);
      }));
  }

  it("ends at service with the code of stopService", () =>
    withMachine((on) => {
      installed(on);
      const seen = notingRun(runOn(on));
      const got = step(on, false, {
        run: seen.run,
        stopService: (io) => {
          io.stderr.write("schtasks exit 5: Access is denied.\n");
          io.stderr.write("the service still runs, or can be started\n");
          return { code: 5 };
        },
      });
      assert.deepEqual(got, {
        ok: false,
        at: "service",
        code: 5,
        error: "schtasks exit 5: Access is denied.",
        said: "schtasks exit 5: Access is denied.\nthe service still runs, or can be started\n",
        on: true,
        enabled: true,
      });
      assert.deepEqual(seen.scripts(), ["stop-question"]);
    }));

  it("ends at service without an error when the wait ran out", () =>
    withMachine((on) => {
      installed(on);
      const got = step(on, false, {
        stopService: (io) => {
          io.stderr.write("the service still runs, or can be started\n");
          return { code: 1 };
        },
      });
      assert.deepEqual(got, { ok: false, at: "service", code: 1, error: null, said: "the service still runs, or can be started\n", on: true, enabled: true });
    }));

  it("takes the error of the real stopService", () =>
    withMachine((on) => {
      installed(on);
      const exec = (argv: string[]): ExecResult => (argv.includes("/DISABLE") ? { status: 5, stdout: "", stderr: "Access is denied.\n" } : on.does(argv));
      const got = failedOne(step(on, false, { stopService: (io) => stopService("win32", exec, io) }));
      assert.deepEqual([got.at, got.code, got.error], ["service", 5, "schtasks exit 5: Access is denied."]);
      assert.equal(got.said, "schtasks exit 5: Access is denied.\nthe service still runs, or can be started\n");
    }));

  it("takes the error of the real stopService that could not read the service", () =>
    withMachine((on) => {
      installed(on);
      const exec = (): ExecResult => ({ status: 3, stdout: "", stderr: "no scheduler\n" });
      const got = failedOne(step(on, false, { stopService: (io) => stopService("win32", exec, io) }));
      assert.deepEqual([got.at, got.code], ["service", 3]);
      assert.match(got.error ?? "", /no scheduler$/);
      assert.equal(got.said, `${got.error}\nwhether the service runs could not be read\n`);
    }));

  it("goes on only when stopService gives no code: 0 is a code too", () =>
    withMachine((on) => {
      installed(on);
      const seen = notingRun(runOn(on));
      const got = failedOne(step(on, false, { run: seen.run, stopService: () => ({ code: 0 }) }));
      assert.deepEqual([got.at, got.code, got.error], ["service", 0, null]);
      assert.deepEqual(seen.scripts(), ["stop-question"]);
    }));

  it("gives null for what the one question did not read", () =>
    withMachine((on) => {
      installed(on);
      const broken = (): ExecResult => ({ status: 3, stderr: "no\n" });
      const facts: StopFacts = { ...factsOf(on), task: "stopped" };
      const line = (more: Partial<StopFacts>): ExecResult => ({ status: 0, stdout: lineOf({ ...facts, ...more }) });
      const cases: [ExecResult | "throws", boolean | null, boolean | null][] = [
        [{ status: 1, stderr: "question" }, null, null],
        [{ status: null }, null, null],
        [{ status: 0, stdout: "nothing" }, null, null],
        ["throws", null, null],
        [line({ task: { error: "t" } }), null, true],
        [line({ account: { error: "a" } }), false, null],
        [line({ account: null }), false, null],
        [line({ task: "missing", record: { error: "r" } }), false, true],
        [line({ task: "present" }), true, true],
        [line({ account: { ...(facts.account as StopAccountFacts), enabled: false } }), false, false],
      ];
      for (const [answer, isOn, enabled] of cases) {
        const seen = notingRun(runOn(on), {
          "stop-record-remove": broken,
          "stop-question": () => {
            if (answer === "throws") throw new Error("gone");
            return answer;
          },
        });
        let got: StepOne | undefined;
        assert.doesNotThrow(() => (got = step(on, false, { run: seen.run })));
        assert.deepEqual(got, { ok: false, at: "record", code: 3, error: "no", said: "", on: isOn, enabled });
        assert.deepEqual(seen.scripts(), ["stop-record-remove", "stop-question"]);
      }
    }));

  for (const [name, stdout] of [
    ["no SID", ""],
    ["two SIDs", `${STOP_SID_MARK}${SID}\r\n${STOP_SID_MARK}${SID}\r\n`],
    ["two SIDs in one line", `${STOP_SID_MARK}${SID} ${SID}\r\n`],
    ["a SID without its mark", `${SID}\r\n`],
    ["a mark without a SID", `${STOP_SID_MARK}nobody\r\n`],
  ] as const) {
    it(`ends at account with 0 when the tool prints ${name}`, () =>
      withMachine((on) => {
        installed(on);
        const seen = notingRun(runOn(on), { "account-off": () => ({ status: 0, stdout, stderr: "" }) });
        let got: StepOne | undefined;
        assert.doesNotThrow(() => (got = step(on, false, { run: seen.run })));
        assert.deepEqual(got, { ok: false, at: "account", code: 0, error: ACCOUNT_NOT_UNDERSTOOD, said: "", on: false, enabled: true });
        assert.deepEqual(seen.scripts(), ["stop-record-remove", "account-off", "stop-question"]);
      }));
  }

  it("prints nothing and looks at no directory", () =>
    withMachine((on) => {
      installed(on);
      const looked: string[] = [];
      const calls = fs as unknown as Record<string, (...args: unknown[]) => unknown>;
      const kept: Record<string, (...args: unknown[]) => unknown> = {};
      for (const name of ["lstatSync", "statSync", "existsSync", "openSync", "readFileSync", "readdirSync", "realpathSync", "accessSync"]) {
        const was = calls[name]!;
        kept[name] = was;
        calls[name] = (...args) => {
          looked.push(name);
          return was(...args);
        };
      }
      syncBuiltinESMExports();
      const out = process.stdout.write;
      const err = process.stderr.write;
      const printed: string[] = [];
      process.stdout.write = ((s: string) => (printed.push(String(s)), true)) as typeof process.stdout.write;
      process.stderr.write = ((s: string) => (printed.push(String(s)), true)) as typeof process.stderr.write;
      let got: StepOne;
      let bad: StepOne;
      try {
        got = step(on);
        bad = step(on, false, { stopService: (io) => (io.stderr.write("x\n"), { code: 1 }) });
      } finally {
        process.stdout.write = out;
        process.stderr.write = err;
        Object.assign(calls, kept);
        syncBuiltinESMExports();
      }
      wentWell(got);
      failedOne(bad);
      assert.deepEqual(printed, []);
      assert.deepEqual(looked, []);
      assert.equal(process.exitCode, undefined);
    }));
});

describe("the scripts of step one on the simulated Windows", { skip: ON_WINDOWS }, () => {
  const write = (on: Fake, sid = on.account.sid): ExecResult => runOn(on)(stopRecordWriteBody({ sid }));
  const off = (on: Fake): void => {
    assert.equal(on.accounts.create({ password: PASSWORD, disabled: true, description: OURS }).status, 0);
  };

  const refusals: [string, (on: Fake) => string, string][] = [
    ["enabled", (on) => (on.accounts.enable(), on.account.sid), "The account is not disabled."],
    ["gone", (on) => (on.accounts.remove(), on.account.sid), "The account is not there."],
    ["of another SID", () => PERSON, "The account has another SID."],
    ["without a password date", (on) => ((on.account.passwordLastSet = 0), on.account.sid), "The account has no date of its password."],
  ];
  for (const [name, set, why] of refusals) {
    it(`writes no record for an account that is ${name}`, () =>
      withMachine((on) => {
        off(on);
        const said = write(on, set(on));
        assert.equal(said.status, 1);
        assert.equal(said.stderr!.trim(), scriptFailed(why));
        assert.equal(keyNow(on, "K"), null);
        assert.equal(keyNow(on, "V"), null);
      }));
  }

  it("leaves a K that is there already as it was", () =>
    withMachine((on) => {
      off(on);
      const old: Key = { owner: PERSON, accessList: "D:", values: { Format: { kind: "dword", data: 9 }, Other: { kind: "string", data: "x" } } };
      on.registry.put("K", old);
      const said = write(on);
      assert.equal(said.status, 1);
      assert.equal(said.stderr!.trim(), scriptFailed("The registry key of the stopped service is there already."));
      assert.deepEqual(keyNow(on, "K"), old);
      assert.equal(keyNow(on, "V"), null);
    }));

  it("ends at stopped with 1 when the last flush fails, and waits", () =>
    withMachine(async (on) => {
      installed(on);
      on.stopAt({ script: "stop-record-write", operation: "flush", how: "before" });
      const got = step(on);
      assert.deepEqual(got, { ok: false, at: "stopped", code: 1, error: scriptFailed("stopped before flush"), said: "", on: false, enabled: false });
      assert.equal(ask(on).answer, "WAIT");
      assert.ok(on.power.open().software > 0);
      const shot = on.picture();
      assert.ok((await eachCut(on, shot, "last flush")) > 1);
      drop(shot);
    }));

  it("ends at stopped when the registry fails the last flush", () =>
    withMachine((on) => {
      installed(on);
      on.registry.next("flush", "failed", { skip: 1 });
      const got = failedOne(step(on));
      assert.deepEqual([got.at, got.code], ["stopped", 1]);
      assert.equal(ask(on).answer, "WAIT");
    }));

  for (const name of ["K", "V"] as const) {
    it(`gives ${name} its owner and access list from its first moment`, () =>
      withMachine((on) => {
        off(on);
        on.stopAt({ script: "stop-record-write", operation: `make-${name}`, how: "after" });
        assert.equal(write(on).status, 1);
        assert.deepEqual(keyNow(on, name), { owner: ADMINS, accessList: LIST, values: {} });
      }));
    it(`fails when ${name} was not made`, () =>
      withMachine((on) => {
        off(on);
        on.stopAt({ script: "stop-record-write", operation: `make-${name}`, how: "says well" });
        assert.equal(write(on).status, 1);
        assert.equal(hasComplete(keyNow(on, "K")), false);
      }));
  }

  it("makes a K that the question finds to be of us", () =>
    withMachine((on) => {
      installed(on);
      wentWell(step(on));
      assert.equal(stopRecordOurs(recordOf(factsOf(on))), true);
      assert.deepEqual(ask(on).against, ["this-start"]);
    }));

  it("makes a new account that is disabled at every operation", () =>
    withMachine((on) => {
      const states: boolean[] = [];
      const create = on.accounts.create;
      on.accounts.create = (made) => {
        const said = create(made);
        states.push(on.account.enabled);
        return said;
      };
      const given = on.account.given;
      const seen = notingRun(runOn(on));
      const got = wentWell(step(on, true, { run: seen.run }));
      assert.equal(got.made, true);
      assert.equal(got.sid, on.account.sid);
      assert.equal(on.account.given, given + 1);
      assert.deepEqual(states, [false]);
      assert.deepEqual(seen.scripts(), ["stop-record-remove", "account-off-new", "stop-record-write"]);
      assert.equal(on.account.description, OURS);
      for (const operation of OPS["account-off-new"]) {
        on.accounts.remove();
        on.stopAt({ script: "account-off-new", operation, how: "after" });
        assert.equal(runOn(on)(accountOffNewBody(), `${PASSWORD}\n`).status, 1);
        assert.equal(on.account.exists, true);
        assert.equal(on.account.enabled, false, operation);
      }
    }));

  it("fails when the new account was not made", () =>
    withMachine((on) => {
      on.stopAt({ script: "account-off-new", operation: "create", how: "says well" });
      const got = failedOne(step(on, true));
      assert.deepEqual([got.at, got.code, got.enabled], ["account", 1, null]);
    }));

  it("leaves the description and the SID of an account that is there", () =>
    withMachine((on) => {
      on.accounts.create({ password: PASSWORD, disabled: false, description: "changed by hand" });
      const { sid, passwordLastSet } = on.account;
      const got = wentWell(step(on));
      assert.equal(got.sid, sid);
      assert.equal(on.account.sid, sid);
      assert.equal(on.account.description, "changed by hand");
      assert.equal(on.account.enabled, false);
      assert.ok(on.account.passwordLastSet > passwordLastSet);
    }));

  it("sets no password when the disabling only says well", () =>
    withMachine((on) => {
      installed(on);
      const was = on.account.passwordLastSet;
      on.stopAt({ script: "account-off", operation: "disable", how: "says well" });
      const said = runOn(on)(accountOffBody(), `${windowsServicePassword()}\n`);
      assert.equal(said.status, 1);
      assert.equal(said.stderr!.trim(), scriptFailed("The account is not disabled."));
      assert.equal(on.account.passwordLastSet, was);
      assert.equal(on.account.enabled, true);
    }));

  it("fails account-off without an account", () =>
    withMachine((on) => {
      const got = failedOne(step(on));
      assert.deepEqual([got.at, got.code, got.on, got.enabled], ["account", 1, false, null]);
    }));
});

describe("the two calls before the registration", { skip: ON_WINDOWS }, () => {
  it("enables the account and touches nothing else", () =>
    withMachine((on) => {
      stopped(on);
      const { at: _, ...was } = on.picture();
      assert.deepEqual(enableAccount({ run: runOn(on) }), { ok: true });
      assert.deepEqual(doneOps(on), opsOf("account-enable"));
      const { at: __, ...now } = on.picture();
      assert.deepEqual(now.account, { ...was.account, enabled: true });
      assert.deepEqual(now.registry, was.registry);
      assert.deepEqual(now.task, was.task);
    }));

  it("gives the failure of the enabling", () =>
    withMachine((on) => {
      stopped(on);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      assert.deepEqual(enableAccount({ run: runOn(on) }), { ok: false, code: 1, error: scriptFailed("stopped before enable") });
      assert.equal(on.account.enabled, false);
    }));

  it("finds an enabling that only says well", () =>
    withMachine((on) => {
      stopped(on);
      on.stopAt({ script: "account-enable", operation: "enable", how: "says well" });
      let said: ExecResult | undefined;
      const got = enableAccount({ run: (body) => (said = runOn(on)(body)) });
      assert.equal(said!.status, 1);
      assert.deepEqual(got, { ok: false, code: 1, error: scriptFailed("The account is not enabled.") });
      assert.equal(on.account.enabled, false);
    }));

  it("fails to enable an account that is not there", () =>
    withMachine((on) => {
      assert.deepEqual(enableAccount({ run: runOn(on) }), { ok: false, code: 1, error: scriptFailed("Enable-LocalUser : User verax-svc was not found.") });
    }));

  it("keeps the code of a killed tool", () => {
    assert.deepEqual(enableAccount({ run: () => ({ status: null }) }), { ok: false, code: null, error: null });
    assert.deepEqual(removeRecord({ run: () => ({ status: null }) }), { ok: false, code: null, error: null });
  });

  const records: [string, (on: Fake) => void][] = [
    ["K with V", stopped],
    ["K without V", (on) => (stopped(on), on.power.restart())],
    ["K without Complete", (on) => (stopped(on), void on.registry.removeValue("K", "Complete"))],
    ["no K", () => undefined],
  ];
  for (const [name, set] of records) {
    it(`removes the record from ${name} and flushes`, () =>
      withMachine((on) => {
        set(on);
        on.task.there = true;
        assert.ok(on.power.open().software > 0);
        assert.deepEqual(removeRecord({ run: runOn(on) }), { ok: true, was: name !== "no K" });
        assert.deepEqual(doneOps(on), opsOf("stop-record-remove"));
        assert.equal(keyNow(on, "K"), null);
        assert.equal(keyNow(on, "V"), null);
        assert.equal(on.power.open().software, 0);
      }));
  }

  for (const operation of ["remove-Complete", "remove-V", "remove-K", "flush"]) {
    it(`fails when ${operation} fails`, () =>
      withMachine((on) => {
        stopped(on);
        on.stopAt({ script: "stop-record-remove", operation, how: "before" });
        assert.deepEqual(removeRecord({ run: runOn(on) }), { ok: false, code: 1, error: scriptFailed(`stopped before ${operation}`) });
        assert.deepEqual(doneOps(on), opsOf("stop-record-remove").slice(0, OPS["stop-record-remove"].indexOf(operation)));
      }));
  }

  it("fails when the registry refuses a removal or the flush", () =>
    withMachine((on) => {
      stopped(on);
      on.registry.next("remove", "denied");
      assert.equal(removeRecord({ run: runOn(on) }).ok, false);
      on.registry.next("remove", "denied", { skip: 1 });
      assert.equal(removeRecord({ run: runOn(on) }).ok, false);
      assert.ok(keyNow(on, "K") !== null);
      on.registry.next("flush", "failed");
      assert.deepEqual(removeRecord({ run: runOn(on) }), { ok: false, code: 1, error: scriptFailed("The registry key could not be changed.") });
    }));

  it("finds K when its removal only says well", () =>
    withMachine((on) => {
      stopped(on);
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "says well" });
      assert.deepEqual(removeRecord({ run: runOn(on) }), { ok: false, code: 1, error: scriptFailed("The registry key of the stopped service is still there.") });
      assert.equal(hasComplete(keyNow(on, "K")), false);
    }));
});

describe("the password of step one", { skip: ON_WINDOWS }, () => {
  for (const made of [false, true]) {
    it(`goes over stdin alone, a new one each run (made ${made})`, () =>
      withMachine((on) => {
        const passwords: string[] = [];
        for (let n = 0; n < 2; n += 1) {
          on.stop();
          on.accounts.remove();
          on.registry.put("K", null);
          on.registry.put("V", null);
          on.operations.length = 0;
          if (!made) installed(on);
          const seen = notingRun(runOn(on));
          let done: StepOne | undefined;
          assert.doesNotThrow(() => {
            done = step(on, made, {
              run: seen.run,
              password: () => {
                const one = windowsServicePassword();
                passwords.push(one);
                return one;
              },
            });
          });
          const got = wentWell(done!);
          const secret = passwords.at(-1)!;
          assert.equal(passwords.length, n + 1);
          assert.deepEqual(
            seen.calls.filter((call) => call.stdin !== undefined).map((call) => [call.script, call.stdin]),
            [[made ? "account-off-new" : "account-off", `${secret}\n`]],
          );
          const shown = JSON.stringify([seen.calls.map(({ body, said }) => [windowsPowerShellArgv(body), said]), got, on.operations, on.unknown, on.notes]);
          assert.equal(shown.includes(secret), false);
        }
        assert.notEqual(passwords[0], passwords[1]);
      }));
  }

  it("is in no error and no result of a failure", () =>
    withMachine((on) => {
      installed(on);
      const secret = windowsServicePassword();
      on.stopAt({ script: "account-off", operation: "set-password", how: "after" });
      const seen = notingRun(runOn(on));
      const got = failedOne(step(on, false, { run: seen.run, password: () => secret }));
      assert.equal(JSON.stringify([got, seen.calls.map((call) => call.said), on.operations]).includes(secret), false);
      const echoing = notingRun(runOn(on), { "account-off": () => ({ status: 1, stderr: `bad ${secret}, ${secret}` }) });
      const echoed = failedOne(step(on, false, { run: echoing.run, password: () => secret }));
      assert.equal(echoed.error, "bad ***, ***");
    }));

  it("is made only when the account is reached", () =>
    withMachine((on) => {
      installed(on);
      let asked = 0;
      failedOne(step(on, false, { stopService: () => ({ code: 1 }), password: () => (asked++, PASSWORD) }));
      const { run } = notingRun(runOn(on), { "stop-record-remove": () => ({ status: 7 }) });
      assert.equal(failedOne(step(on, false, { run, password: () => (asked++, PASSWORD) })).at, "record");
      assert.equal(asked, 0);
    }));
});

/** The places of these pieces in a text, each found once. */
function orderIn(text: string, pieces: string[]): number[] {
  return pieces.map((piece) => {
    const at = text.indexOf(piece);
    assert.ok(at >= 0, `missing: ${piece}`);
    assert.equal(text.indexOf(piece, at + 1), -1, `twice: ${piece}`);
    return at;
  });
}
function inOrder(text: string, pieces: string[]): void {
  const at = orderIn(text, pieces);
  assert.deepEqual(at, [...at].sort((a, b) => a - b), `out of order: ${pieces.join(" | ")}`);
}

const K_PATH = "'SOFTWARE\\Verax\\ServiceStopped'";
const V_PATH = "'SOFTWARE\\Verax\\ServiceStopped\\ThisStart'";
const FLUSH = "$flushedWith = $flush.Invoke($null, [object[]]@($flushed.Handle))";

describe("the texts of step one", () => {
  it("are in the list of the scripts of the product", () => {
    const list = new Map(windowsPowerShellScripts().map(({ id, script }) => [id, script]));
    const bodies: [string, string][] = [
      ["stop-record-remove", stopRecordRemoveBody()],
      ["account-off", accountOffBody()],
      ["account-off-new", accountOffNewBody()],
      ["stop-record-write", stopRecordWriteBody({ sid: "S-1-5-21-1001" })],
      ["account-enable", accountEnableBody()],
    ];
    for (const [id, body] of bodies) assert.equal(list.get(id), windowsPowerShellArgv(body).at(-1), id);
  });

  it("removes Complete, then V, then K, looks and flushes", () => {
    const body = stopRecordRemoveBody();
    inOrder(body, [
      `$k = $base.OpenSubKey(${K_PATH}, $true)`,
      "$k.DeleteValue('Complete', $false)",
      `$base.DeleteSubKeyTree(${V_PATH}, $false)`,
      `$base.DeleteSubKeyTree(${K_PATH}, $false)`,
      `$k = $base.OpenSubKey(${K_PATH}, $false)`,
      "if ($null -ne $k) { throw 'The registry key of the stopped service is still there.' }",
      FLUSH,
    ]);
    assert.equal(body.match(/Delete/g)?.length, 3);
    assert.ok(body.endsWith(`${stopFlushBody()}\n[Console]::Out.WriteLine($was)`));
  });

  it("makes K, then V, then the three values, Complete and the flush", () => {
    const body = stopRecordWriteBody({ sid: SID });
    inOrder(body, [
      "if ($null -eq $user) { throw 'The account is not there.' }",
      "if ($user.Enabled -ne $false) { throw 'The account is not disabled.' }",
      `if ($sid -cne '${SID}') { throw 'The account has another SID.' }`,
      "if ($null -eq $user.PasswordLastSet) { throw 'The account has no date of its password.' }",
      "if ($null -ne $seen) { throw 'The registry key of the stopped service is there already.' }",
      `$k = $base.CreateSubKey(${K_PATH}, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::None, $sec)`,
      "$v = $k.CreateSubKey('ThisStart', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile, $sec)",
      "if ($null -eq $seen) { throw 'The registry key of the stopped service was not made.' }",
      `$seen = $base.OpenSubKey(${V_PATH}, $false)`,
      "if ($null -eq $seen) { throw 'The registry key of this start was not made.' }",
      "$k.SetValue('Format', [int]1, [Microsoft.Win32.RegistryValueKind]::DWord)",
      "$k.SetValue('Sid', [string]$sid, [Microsoft.Win32.RegistryValueKind]::String)",
      "$k.SetValue('PasswordLastSet', [string]$set, [Microsoft.Win32.RegistryValueKind]::String)",
      "$k.SetValue('Complete', [int]1, [Microsoft.Win32.RegistryValueKind]::DWord)",
      FLUSH,
    ]);
    assert.equal(body.match(/SetValue/g)?.length, 4);
    assert.ok(body.endsWith(stopRecordMakeBody()));
    assert.ok(body.includes("$set = $user.PasswordLastSet.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)"));
  });

  it("keeps the owner and the access list of the key", () => {
    assert.equal(STOP_OWNER, "S-1-5-32-544");
    assert.equal(STOP_ACCESS_LIST, "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)");
    const body = stopRecordWriteBody({ sid: SID });
    inOrder(body, [
      "$owner = 'S-1-5-32-544'",
      "$list = 'D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)'",
      "$sec.SetSecurityDescriptorSddlForm(('O:' + $owner + $list), [System.Security.AccessControl.AccessControlSections]'Owner, Access')",
      "$k = $base.CreateSubKey(",
    ]);
  });

  it("shares one flush through RegFlushKey on SOFTWARE opened for reading", () => {
    const flush = stopFlushBody();
    assert.ok(stopRecordRemoveBody().includes(flush));
    assert.ok(stopRecordWriteBody({ sid: SID }).includes(flush));
    inOrder(flush, [
      "[Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64",
      "$flushed = $flushBase.OpenSubKey('SOFTWARE', $false)",
      "GetType('Microsoft.Win32.Win32Native')",
      "GetMethod('RegFlushKey', [Reflection.BindingFlags]'NonPublic, Static')",
      "if ($null -eq $flush) { throw 'The method RegFlushKey of Microsoft.Win32.Win32Native is not there.' }",
      FLUSH,
      "if ($flushedWith -ne 0) { throw ('RegFlushKey gave ' + [string]$flushedWith + '.') }",
    ]);
    for (const body of [stopRecordRemoveBody(), stopRecordWriteBody({ sid: SID })]) {
      assert.doesNotMatch(body, /\.Flush\(/);
      assert.doesNotMatch(body, /Add-Type|csc/i);
      assert.doesNotMatch(body, /catch/);
    }
  });

  it("disables the account, reads it back and then sets the password", () => {
    const body = accountOffBody();
    inOrder(body, [
      "$plain = [Console]::In.ReadLine()",
      "$sec = ConvertTo-SecureString -String $plain -AsPlainText -Force",
      "Disable-LocalUser -Name 'verax-svc'",
      "foreach ($one in Get-LocalUser) { if ($one.Name -eq 'verax-svc') { $user = $one } }",
      "if ($user.Enabled -ne $false) { throw 'The account is not disabled.' }",
      "Set-LocalUser -Name 'verax-svc' -Password $sec",
      `[Console]::Out.WriteLine(('${STOP_SID_MARK}' + $sid))`,
    ]);
    assert.deepEqual(body.match(/\b[A-Z][a-z]+-Local[A-Za-z]+/g), ["Disable-LocalUser", "Get-LocalUser", "Set-LocalUser"]);
    assert.doesNotMatch(body, /Description|secedit|Group|icacls/);
  });

  it("makes the new account disabled with the flags and the description of today", () => {
    const body = accountOffNewBody();
    const today = windowsPowerShellScripts().find((item) => item.id === "account-create")!.script;
    const flags = "-PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'Verax body service account'";
    assert.ok(today.includes(`New-LocalUser -Name 'verax-svc' -Password $sec -Disabled ${flags}`));
    const group = "Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue";
    assert.ok(today.includes(group));
    inOrder(body, [
      "$plain = [Console]::In.ReadLine()",
      `$sid = (New-LocalUser -Name 'verax-svc' -Password $sec -Disabled ${flags}).SID.Value`,
      group,
      "if ($user.Enabled -ne $false) { throw 'The account is not disabled.' }",
      `[Console]::Out.WriteLine(('${STOP_SID_MARK}' + $sid))`,
    ]);
    assert.doesNotMatch(body, /Enable-LocalUser/);
  });

  it("enables the account and reads it back", () => {
    const body = accountEnableBody();
    inOrder(body, ["Enable-LocalUser -Name 'verax-svc'", "Get-LocalUser", "if ($user.Enabled -ne $true) { throw 'The account is not enabled.' }"]);
    assert.deepEqual(body.match(/\b[A-Z][a-z]+-Local[A-Za-z]+/g), ["Enable-LocalUser", "Get-LocalUser"]);
  });

  it("takes another account, hive, key, owner and access list", () => {
    const where = { account: "o'neil", hive: "CurrentUser" as const, key: "Software\\x" };
    const remove = stopRecordRemoveBody({ hive: where.hive, key: where.key });
    assert.equal(remove.split("[Microsoft.Win32.RegistryHive]::CurrentUser").length, 3);
    assert.ok(remove.includes("DeleteSubKeyTree('Software\\x\\ThisStart', $false)"));
    assert.ok(remove.includes("DeleteSubKeyTree('Software\\x', $false)"));
    const write = stopRecordWriteBody({ ...where, sid: SID, owner: PERSON, accessList: `D:P(A;CI;KA;;;${PERSON})` });
    assert.equal(write.split("[Microsoft.Win32.RegistryHive]::CurrentUser").length, 3);
    assert.ok(write.includes("$one.Name -eq 'o''neil'"));
    assert.ok(write.includes("CreateSubKey('Software\\x',"));
    assert.ok(write.includes(`$owner = '${PERSON}'`));
    assert.ok(write.includes(`$list = 'D:P(A;CI;KA;;;${PERSON})'`));
    assert.ok(accountOffBody({ account: "o'neil" }).includes("Disable-LocalUser -Name 'o''neil'"));
    assert.ok(accountOffNewBody({ account: "o'neil" }).includes("New-LocalUser -Name 'o''neil'"));
    assert.ok(accountEnableBody({ account: "o'neil" }).includes("Enable-LocalUser -Name 'o''neil'"));
    assert.throws(() => stopRecordWriteBody({ sid: "x'; exit" }));
    assert.throws(() => stopRecordWriteBody({ sid: SID, owner: "BA" }));
    assert.throws(() => stopRecordWriteBody({ sid: SID, accessList: "O:BA" }));
    assert.throws(() => stopRecordRemoveBody({ hive: "x" as "LocalMachine" }));
    for (const key of ["", "\\SOFTWARE", "SOFTWARE\\", "a\nb", "a\u0000b"]) assert.throws(() => stopRecordRemoveBody({ key }), JSON.stringify(key));
    assert.throws(() => accountOffBody({ account: "*" }));
    assert.throws(() => accountOffNewBody({ account: "" }));
    assert.throws(() => accountEnableBody({ account: "a?" }));
    assert.throws(() => stopFlushCall("a'b"));
  });
});

describe("the real texts of step one on Windows", { skip: ON_WINDOWS }, () => {
  const top = `Software\\verax-step-test-${randomBytes(8).toString("hex")}`;
  const key = `${top}\\K`;
  const where = { hive: "CurrentUser" as const, key };
  let me = { sid: "", name: "" };

  const make = (v: boolean, complete = true): void => {
    own<boolean>([
      "$base = [Microsoft.Win32.Registry]::CurrentUser",
      `$base.DeleteSubKeyTree(${q(key)}, $false)`,
      `$k = $base.CreateSubKey(${q(key)})`,
      "$k.SetValue('Format', 1, [Microsoft.Win32.RegistryValueKind]::DWord)",
      complete ? "$k.SetValue('Complete', 1, [Microsoft.Win32.RegistryValueKind]::DWord)" : "",
      v ? "$k.CreateSubKey('ThisStart', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile).Close()" : "",
      "$k.Close()",
      "$true",
    ].join("\n"));
  };
  const there = (path = key): boolean => own<boolean>(`$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(${q(path)}); if ($null -eq $k) { $false } else { $k.Close(); $true }`);
  const clear = (): void => void own<boolean>(`[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree(${q(key)}, $false); $true`);
  const refusedWith = (said: ExecResult, words: RegExp): void => {
    assert.equal(said.status, 1, said.stdout);
    assert.match(said.stderr ?? "", /^verax-ps-error: /);
    assert.match(said.stderr ?? "", words);
  };

  before(() => {
    me = own<{ sid: string; name: string }>(
      `[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey(${q(top)}).Close(); $i = [Security.Principal.WindowsIdentity]::GetCurrent(); [ordered]@{ sid = $i.User.Value; name = $i.Name.Split('\\')[-1] }`,
    );
  });
  after(() => void own<boolean>(`[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree(${q(top)}, $false); $true`));

  for (const [name, set] of [
    ["K with V below it", () => make(true)],
    ["K without V", () => make(false)],
    ["K without Complete", () => make(true, false)],
    ["no K", clear],
  ] as const) {
    it(`removes the record from ${name}`, () => {
      set();
      const said = realRun(stopRecordRemoveBody(where));
      assert.equal(said.status, 0, said.stderr);
      assert.equal(there(), false);
      assert.equal(there(top), true);
    });
  }

  it("removes K with whatever else is below it", () => {
    make(true);
    own<boolean>(`[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey(${q(`${key}\\Other\\Deeper`)}).Close(); $true`);
    const said = realRun(stopRecordRemoveBody(where));
    assert.equal(said.status, 0, said.stderr);
    assert.equal(there(), false);
  });

  it("refuses to write the record for the person's own enabled account", () => {
    clear();
    const said = realRun(stopRecordWriteBody({ ...where, account: me.name, sid: me.sid, owner: me.sid, accessList: `D:P(A;CI;KA;;;${me.sid})` }));
    refusedWith(said, /The account is not disabled\./);
    assert.equal(there(), false);
  });

  it("refuses to write the record for an account that is not there", () => {
    clear();
    const said = realRun(stopRecordWriteBody({ ...where, account: `verax-none-${randomBytes(4).toString("hex")}`, sid: me.sid }));
    refusedWith(said, /The account is not there\./);
    assert.equal(there(), false);
  });

  it("makes the keys and writes the values as the question reads them", () => {
    clear();
    const asked = `D:P(A;CI;KA;;;${me.sid})`;
    // Windows writes some accounts by a name of two letters: the built-in administrator is LA.
    const list = own<string>(`$s = [System.Security.AccessControl.RegistrySecurity]::new()\n$s.SetSecurityDescriptorSddlForm(${q(asked)})\n$s.GetSecurityDescriptorSddlForm('Access')`);
    const part = stopRecordMakeBody({ ...where, owner: me.sid, accessList: asked });
    const said = realRun(`$sid = ${q(SID)}\n$set = ${q(DATE)}\n${part}`);
    assert.equal(said.status, 0, said.stderr);
    const facts = realFacts({ ...where, account: `verax-none-${randomBytes(4).toString("hex")}` });
    assert.deepEqual(facts.record, {
      owner: me.sid,
      accessList: list,
      values: {
        Format: { kind: "DWord", data: 1 },
        Sid: { kind: "String", data: SID },
        PasswordLastSet: { kind: "String", data: DATE },
        Complete: { kind: "DWord", data: 1 },
      },
    });
    assert.equal(facts.thisStart, true);
    const v = own<{ owner: string; accessList: string; volatile: boolean; values: number }>([
      `$v = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(${q(`${key}\\ThisStart`)}, $true)`,
      "$s = $v.GetAccessControl('Owner, Access')",
      "$volatile = $false",
      "try { $v.CreateSubKey('probe', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::None).Close() } catch { $volatile = $true }",
      "$out = [ordered]@{ owner = $s.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; accessList = $s.GetSecurityDescriptorSddlForm('Access'); volatile = $volatile; values = $v.ValueCount }",
      "$v.Close()",
      "$out",
    ].join("\n"));
    assert.deepEqual(v, { owner: me.sid, accessList: list, volatile: true, values: 0 });
    refusedWith(realRun(`$sid = ${q(SID)}\n$set = '1'\n${part}`), /there already/);
    assert.deepEqual(recordOf(realFacts({ ...where, account: "verax-none" })).values.PasswordLastSet, { kind: "String", data: DATE });
  });

  it("builds the real owner and access list", () => {
    const lines = stopRecordMakeBody().split("\n").filter((line) => /^\$owner = |^\$list = |^\$sec/.test(line));
    assert.equal(lines.length, 4);
    const got = own<{ owner: string; accessList: string }>(
      `${lines.join("\n")}\n[ordered]@{ owner = $sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; accessList = $sec.GetSecurityDescriptorSddlForm('Access') }`,
    );
    assert.deepEqual(got, { owner: "S-1-5-32-544", accessList: "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)" });
  });

  it("flushes the hive with 0", () => {
    const said = realRun(`${stopFlushBody({ hive: "CurrentUser" })}\n[Console]::Out.WriteLine([string]$flushedWith)`);
    assert.equal(said.status, 0, said.stderr);
    assert.equal(said.stdout!.trim(), "0");
  });

  it("names 1018 for the handle of a key that was removed meanwhile", () => {
    clear();
    const said = realRun([
      "$b = [Microsoft.Win32.Registry]::CurrentUser",
      `$flushed = $b.CreateSubKey(${q(key)})`,
      `$b.DeleteSubKeyTree(${q(key)})`,
      stopFlushCall(),
    ].join("\n"));
    refusedWith(said, /RegFlushKey gave 1018\./);
  });

  it("fails for a closed handle", () => {
    make(false);
    const said = realRun([`$flushed = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(${q(key)})`, "$flushed.Handle.Close()", stopFlushCall()].join("\n"));
    refusedWith(said, /Invoke/);
    clear();
  });

  it("says that a method is not there", () => {
    refusedWith(realRun(stopFlushBody({ hive: "CurrentUser", method: "RegFlushNothing" })), /The method RegFlushNothing of Microsoft\.Win32\.Win32Native is not there\./);
  });

  const standIn = `verax-none-${randomBytes(4).toString("hex")}`;
  /** Runs an account script against stand-ins of the cmdlets of the accounts. */
  const stubbed = (body: string, state: { exists?: boolean; enabled?: boolean; stays?: boolean; sid?: string; dated?: boolean; group?: boolean }): ExecResult & { log: string[] } => {
    const text = body.split("\n").filter((line) => !line.startsWith("Import-Module")).join("\n");
    // Only names that no account of this computer has, and only cmdlets that have a stand-in.
    assert.equal(text.includes("verax-svc"), false);
    for (const cmdlet of text.match(/\b[A-Z][a-z]+-Local[A-Za-z]+/g) ?? []) {
      assert.ok(["Get-LocalUser", "Disable-LocalUser", "Enable-LocalUser", "Set-LocalUser", "New-LocalUser", "Remove-LocalGroupMember"].includes(cmdlet), cmdlet);
    }
    const stubs = [
      "$global:log = [System.Collections.Generic.List[string]]::new()",
      `$global:acct = [pscustomobject]@{ exists = $${state.exists ?? true}; enabled = $${state.enabled ?? true}; sid = ${q(state.sid ?? SID)}; dated = $${state.dated ?? true} }`,
      `$global:stays = $${state.stays ?? false}`,
      `function global:Get-LocalUser { if ($global:acct.exists) { $d = $null; if ($global:acct.dated) { $d = [datetime]::new(2026, 1, 2, 3, 4, 5, [DateTimeKind]::Utc) }; [pscustomobject]@{ Name = ${q(standIn)}; Enabled = $global:acct.enabled; SID = [pscustomobject]@{ Value = $global:acct.sid }; PasswordLastSet = $d } } }`,
      "function global:Disable-LocalUser { param($Name) $global:log.Add('disable'); if (-not $global:acct.exists) { throw 'no user' }; if (-not $global:stays) { $global:acct.enabled = $false } }",
      "function global:Enable-LocalUser { param($Name) $global:log.Add('enable'); if (-not $global:acct.exists) { throw 'no user' }; if (-not $global:stays) { $global:acct.enabled = $true } }",
      "function global:Set-LocalUser { param($Name, $Password) $global:log.Add('password') }",
      "function global:New-LocalUser { param($Name, $Password, [switch]$Disabled, [switch]$PasswordNeverExpires, [switch]$UserMayNotChangePassword, [switch]$AccountNeverExpires, $Description) $global:log.Add('create'); $global:acct.exists = $true; $global:acct.enabled = (-not $Disabled) -or $global:stays; [pscustomobject]@{ SID = [pscustomobject]@{ Value = $global:acct.sid } } }",
      `function global:Remove-LocalGroupMember { [CmdletBinding()] param($SID, $Member) $global:log.Add('group'); ${state.group === false ? "Write-Error 'not a member'" : ""} }`,
      "function global:ConvertTo-SecureString { param($String, [switch]$AsPlainText, [switch]$Force) 'secure' }",
    ].join("\n");
    const script = [
      stubs,
      "$ErrorActionPreference = 'Stop'",
      "Set-StrictMode -Version 3",
      "$code = 0",
      `try {\n${text}\n} catch { [Console]::Error.WriteLine($_.Exception.Message); $code = 1 }`,
      "[Console]::Error.WriteLine('LOG:' + ($global:log -join ','))",
      "exit $code",
    ].join("\n");
    const [file, ...args] = windowsPowerShellArgv("");
    const ran = spawnSync(file!, [...args.slice(0, -1), script], {
      encoding: "utf8",
      windowsHide: true,
      shell: false,
      env: systemToolEnv("win32"),
      input: `${PASSWORD}\n`,
      timeout: 60_000,
    });
    const stderr = ran.stderr ?? "";
    const log = /LOG:(.*)/.exec(stderr)?.[1]?.trim() ?? "";
    return { status: ran.status, stdout: ran.stdout ?? "", stderr, log: log === "" ? [] : log.split(",") };
  };

  it("runs the text of account-off against stand-ins", () => {
    const good = stubbed(accountOffBody({ account: standIn }), {});
    assert.equal(good.status, 0, good.stderr);
    assert.deepEqual(good.log, ["disable", "password"]);
    assert.equal(good.stdout!.trim(), `${STOP_SID_MARK}${SID}`);
    const stays = stubbed(accountOffBody({ account: standIn }), { stays: true });
    assert.equal(stays.status, 1);
    assert.match(stays.stderr!, /The account is not disabled\./);
    assert.deepEqual(stays.log, ["disable"]);
    assert.equal(stays.stdout, "");
  });

  it("runs the text of account-off-new against stand-ins", () => {
    const good = stubbed(accountOffNewBody({ account: standIn }), { exists: false, group: false });
    assert.equal(good.status, 0, good.stderr);
    assert.deepEqual(good.log, ["create", "group"]);
    assert.equal(good.stdout!.trim(), `${STOP_SID_MARK}${SID}`);
    const stays = stubbed(accountOffNewBody({ account: standIn }), { exists: false, stays: true });
    assert.equal(stays.status, 1);
    assert.match(stays.stderr!, /The account is not disabled\./);
  });

  it("runs the text of account-enable against stand-ins", () => {
    assert.equal(stubbed(accountEnableBody({ account: standIn }), { enabled: false }).status, 0);
    const stays = stubbed(accountEnableBody({ account: standIn }), { enabled: false, stays: true });
    assert.equal(stays.status, 1);
    assert.match(stays.stderr!, /The account is not enabled\./);
  });

  it("runs the checks of the account in the text of stop-record-write against stand-ins", () => {
    const body = stopRecordWriteBody({ ...where, account: standIn, sid: SID, owner: me.sid, accessList: `D:P(A;CI;KA;;;${me.sid})` });
    clear();
    const other = stubbed(body, { enabled: false, sid: PERSON });
    assert.equal(other.status, 1);
    assert.match(other.stderr!, /The account has another SID\./);
    const undated = stubbed(body, { enabled: false, dated: false });
    assert.equal(undated.status, 1);
    assert.match(undated.stderr!, /The account has no date of its password\./);
    assert.equal(there(), false);
    const good = stubbed(body, { enabled: false });
    assert.equal(good.status, 0, good.stderr);
    const record = recordOf(realFacts({ ...where, account: "verax-none" }));
    assert.deepEqual(record.values.Sid, { kind: "String", data: SID });
    assert.deepEqual(record.values.PasswordLastSet, { kind: "String", data: String(BigInt(Date.UTC(2026, 0, 2, 3, 4, 5)) * 10_000n + 116_444_736_000_000_000n) });
    clear();
  });
});

describe("the texts write out what a terminal would act on", () => {
  // Each end of the ranges, letters that stand beside them, and both forms of the end of a line.
  const ERROR = "  \u001b[2Ja\u0009b\u0000\u000b\u001f\u007f\u0080\u009b\u009f \u202a\u202e\u2066\u2069 \u00a0\u00fc\u015f\u2029\u202f\u2065\r\nsecond\rthird\r\n";
  const TOLD =
    "\\u001b[2Ja\\u0009b\\u0000\\u000b\\u001f\\u007f\\u0080\\u009b\\u009f \\u202a\\u202e\\u2066\\u2069 \u00a0\u00fc\u015f\u2029\u202f\u2065\nsecond\\u000dthird.";
  const LINE = "the line";
  const failed = (at: "service" | "record" | "account" | "stopped") => ({ ok: false as const, at, code: 1, error: ERROR, said: "", on: false, enabled: false });
  const rows: [string, string][] = [
    ["a marker that was not read", markerUnreadText(ERROR, LINE)],
    ["an account that was not read", accountUnreadText({ errors: [ERROR] }, LINE)],
    ["a key that stays", recordStaysText({ ok: false, code: 1, error: ERROR }, LINE)],
    ["a lock that was not opened", lockText({ held: false, why: "error", path: "C:\\x", error: new Error(ERROR) }, LINE)],
    ...(["service", "record", "account", "stopped"] as const).map((at): [string, string] => [`step one that failed at ${at}`, stepFailedText(failed(at), { made: false, line: LINE })]),
  ];
  for (const [name, text] of rows) it(name, () => assert.ok(text.includes(TOLD), JSON.stringify(text)));

  it("the path of a lock, in one line", () => {
    const path = "C:\\a\u001b[1m\u202eb\nc\\x";
    for (const text of [lockText({ held: false, why: "foreign", path }, LINE), lockText({ held: false, why: "error", path, error: new Error("no") }, LINE)]) {
      assert.ok(text.startsWith("C:\\a\\u001b[1m\\u202eb\\nc\\x "), JSON.stringify(text));
    }
  });
});

describe("the commands and step one", { skip: ON_WINDOWS }, () => {
  it("an install uses removeRecord and enableAccount, and an uninstall uses the scripts of step one", () =>
    withMachine(async (on) => {
      const made = await on.run(["install", "--port", String(on.port), "--panel-port", String(on.panelPort)]);
      assert.equal(made.code, 0, made.err);
      assert.deepEqual(doneOps(on), [...opsOf("stop-record-remove"), ...opsOf("account-enable")]);
      assert.deepEqual(on.notes.filter((note) => Object.hasOwn(OPS, note.op)).map((note) => note.op), ["stop-record-remove", "account-enable"]);
      const gone = await uninstalled(on, ["uninstall"]);
      assert.equal(gone.code, 0, gone.err);
      assert.deepEqual(doneOps(on), [...opsOf("stop-record-remove"), ...opsOf("account-enable"), ...stepOps(false), ...opsOf("stop-record-remove")]);
      assert.deepEqual(on.notes.filter((note) => Object.hasOwn(OPS, note.op)).map((note) => note.op), ["stop-record-remove", "account-enable", "stop-record-remove", "account-off", "stop-record-write", "stop-record-remove"]);
    }));
});
