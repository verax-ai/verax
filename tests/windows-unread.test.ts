// What a Windows install and uninstall do when Windows cannot say something for a moment, or not at all.
import { strict as assert } from "node:assert";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";

import type { ExecResult } from "../packages/body/src/install.ts";
import { decideStop, onlyTaskUnread, taskUnreadText } from "../packages/body/src/windows-service-stop.ts";
import { type Fake, typedAgain, uninstalled, windowsInstall } from "./install-windows.ts";

const ON_WINDOWS = process.platform !== "win32" && "needs Windows";
const MARK = "VERAX_STOP_QUESTION:";
const KEEP = ["uninstall", "--keep-state"];
const installOf = (on: Fake, extra: string[] = []): string[] => ["install", "--port", String(on.port), "--no-panel", ...extra];
const asks = (argv: readonly string[]): boolean => argv.join(" ").includes("VERAX_STOP_QUESTION");
/** The directory that an install makes for npm, by its last name. */
const PRIVATE = /[\\/]install-tmp-[^\\/]+$/i;
const lines = (err: string): string[] => err.split("\n").filter((line) => line.startsWith("Run: "));

const machineOf = (on: Fake): unknown => ({ account: { ...on.account }, task: { ...on.task }, keys: on.registry.now(), state: existsSync(on.state), code: existsSync(on.codeDir) });

async function withMachine(body: (on: Fake) => Promise<void>, opts: Parameters<typeof windowsInstall>[0] = {}): Promise<void> {
  const on = await windowsInstall(opts);
  try {
    await body(on);
  } finally {
    await on.close();
  }
}

/** The answer of this machine to the question, with an error in the place of one part. */
function unread(on: Fake, argv: readonly string[], part: "task" | "thisStart"): ExecResult {
  const said = on.does([...argv]);
  const facts = JSON.parse(Buffer.from(said.stdout!.trim().slice(MARK.length), "base64").toString("utf8")) as Record<string, unknown>;
  facts[part] = { error: "The Task Scheduler does not answer." };
  return { ...said, stdout: `${MARK}${Buffer.from(JSON.stringify(facts), "utf8").toString("base64")}\r\n` };
}

/** The disk does not say what stands at the places that `at` names. Gives back what ends that. */
function diskSilent(at: (path: string) => boolean): () => void {
  const open = fs as unknown as Record<"lstatSync", (...args: unknown[]) => unknown>;
  const real = open.lstatSync;
  open.lstatSync = (...args) => {
    if (at(String(args[0]))) throw Object.assign(new Error(`EIO: i/o error, lstat '${String(args[0])}'`), { code: "EIO" });
    return real(...args);
  };
  syncBuiltinESMExports();
  return () => {
    open.lstatSync = real;
    syncBuiltinESMExports();
  };
}

/** The first `times` questions of a run get no word about the task. */
function firstUnread(on: Fake, times: number): { fails: (command: string, argv: string[]) => boolean | ExecResult; asked: () => number } {
  let asked = 0;
  return { fails: (_, argv) => (asks(argv) && (asked += 1) <= times ? unread(on, argv, "task") : false), asked: () => asked };
}

async function stoppedOnce(on: Fake): Promise<void> {
  assert.equal((await typedAgain(on, installOf(on))).code, 0);
  assert.equal((await on.run(KEEP)).code, 3010);
  on.power.restart();
}

describe("what Windows cannot say", { skip: ON_WINDOWS }, () => {
  it("asks again for a task that could not be read, and goes on without another restart", () =>
    withMachine(async (on) => {
      await stoppedOnce(on);
      const first = firstUnread(on, 2);
      const said = await on.run(KEEP, { fails: first.fails });
      assert.equal(said.code, 0, said.err);
      assert.equal(first.asked(), 3);
    }));

  it("ends with the error, and asks for no restart, when only the task cannot be read", () =>
    withMachine(async (on) => {
      await stoppedOnce(on);
      const refused = async (argv: string[]): Promise<void> => {
        const before = machineOf(on);
        const said = await on.run(argv, { fails: firstUnread(on, 99).fails });
        assert.equal(said.code, 1, said.err);
        assert.match(said.err, /^The scheduled task Verax Body could not be read\. The Task Scheduler does not answer\. Nothing was changed\. A restart is not needed for this\.\nRun: /);
        assert.equal(lines(said.err).length, 1);
        assert.deepEqual(machineOf(on), before);
      };
      await refused(KEEP);
      await refused(["uninstall"]);
      assert.equal((await on.run(KEEP)).code, 0);
      await refused(installOf(on, ["--force"]));
      assert.equal((await on.run(installOf(on, ["--force"]))).code, 0);
    }));

  it("says what could not be read when it stops a service because of it", () =>
    withMachine(async (on) => {
      assert.equal((await typedAgain(on, installOf(on))).code, 0);
      const said = await on.run(KEEP, { fails: firstUnread(on, 99).fails });
      assert.equal(said.code, 3010, said.err);
      assert.match(said.err, /^Whether the service is off could not be read whole, so this run stops it: The Task Scheduler does not answer\.\n/);
      assert.equal(lines(said.err).length, 1);
    }));

  it("asks again beside an account of somebody else, and leaves it alone", () =>
    withMachine(async (on) => {
      assert.equal(on.accounts.create({ password: "Theirs-1", disabled: false, description: "backup job" }).status, 0);
      const first = firstUnread(on, 1);
      const said = await on.run(["uninstall"], { fails: first.fails });
      assert.deepEqual([said.code, first.asked(), on.account.enabled], [0, 2, true], said.err);
    }));

  it("names the error of the task, also when the registry could not be read", () => {
    const failed = (error: string) => ({ error });
    const theirs = { sid: "S-1-5-21-1-2-3-1001", description: "backup job", enabled: true, passwordLastSet: "1" };
    const answer = decideStop({ account: theirs, record: null, thisStart: failed("registry"), task: failed("scheduler") }, false);
    assert.equal(onlyTaskUnread(answer), true);
    assert.match(taskUnreadText(answer, "x"), /could not be read\. scheduler\. Nothing/);
  });

  it("does not ask again when the first answer is enough", () =>
    withMachine(async (on) => {
      let asked = 0;
      const said = await on.run(["uninstall"], {
        fails: (_, argv) => {
          if (!asks(argv)) return false;
          asked += 1;
          return asked === 1 ? unread(on, argv, "thisStart") : true;
        },
      });
      assert.deepEqual([said.code, asked], [0, 1], said.err);
    }));

  for (const task of [false, true]) {
    it(`leaves an account of somebody else alone when the task ${task ? "that is there " : ""}could not be read`, () =>
      withMachine(async (on) => {
        assert.equal(on.accounts.create({ password: "Theirs-1", disabled: false, description: "backup job" }).status, 0);
        if (task) Object.assign(on.task, { there: true, enabled: true });
        // What an earlier full uninstall leaves.
        mkdirSync(dirname(on.state), { recursive: true });
        writeFileSync(join(dirname(on.state), "install.json"), JSON.stringify({ version: "0.14.0", codeDir: on.codeDir }));
        const before = machineOf(on);
        for (const argv of [["uninstall"], KEEP, installOf(on)]) {
          const said = await on.run(argv, { fails: firstUnread(on, 99).fails });
          assert.equal(said.code, 1, said.err);
          assert.match(said.err, /^The scheduled task Verax Body could not be read\. The Task Scheduler does not answer\. /);
          assert.doesNotMatch(said.err, /Set-LocalUser/);
          assert.deepEqual(machineOf(on), before);
        }
      }));
  }

  it("prints both lines of a failed install when the disk cannot look at a private directory", () =>
    withMachine(async (on) => {
      let broken = false;
      const again = diskSilent((path) => broken && PRIVATE.test(path));
      try {
        const said = await on.run(installOf(on), { fails: (_, argv) => argv.join(" ").includes("Enable-LocalUser") && (broken = true) });
        assert.equal(said.code, 1, said.err);
        assert.equal(lines(said.err).length, 2, said.err);
      } finally {
        again();
      }
    }));

  it("says whose the task can be when an install fails before it has made its own", () =>
    withMachine(async (on) => {
      const said = await on.run(installOf(on), {
        fails: (_, argv) => {
          if (!argv.join(" ").includes("Enable-LocalUser")) return false;
          on.task.there = true;
          on.task.enabled = true;
          return true;
        },
      });
      assert.equal(said.code, 1, said.err);
      assert.equal(said.err.split("Look first whose it is.").length, 2, said.err);
      assert.ok(said.err.indexOf("Look first whose it is") < said.err.indexOf("Run: "), said.err);
    }));

  for (const how of ["cannot be read", "makes the question throw"]) {
    it(`prints both lines and says to look for a task when it ${how} after the enabling failed`, () =>
      withMachine(async (on) => {
        let failed = false;
        let asked = 0;
        const said = await on.run(installOf(on), {
          fails: (_, argv) => {
            const text = argv.join(" ");
            if (text.includes("Enable-LocalUser")) return (failed = true);
            if (!failed || !text.includes("[Console]::Out.Write('present')")) return false;
            asked += 1;
            if (how !== "cannot be read" && asked === 1) throw new Error("spawn failed");
            return asked <= 3;
          },
        });
        assert.ok(asked > 0);
        assert.equal(said.code, 1, said.err);
        assert.equal(said.err.split("Look first whose it is.").length, 2, said.err);
        assert.equal(lines(said.err).length, 2, said.err);
      }));
  }

  const registrations: [string, () => ExecResult | true][] = [
    ["ends with an error before it registers", () => ({ status: 1, stdout: "", stderr: "New-ScheduledTaskAction : refused\n" })],
    ["ends without a code", () => ({ status: null, stdout: "", stderr: "" })],
    ["cannot be started", () => { throw new Error("spawn failed"); }],
  ];
  for (const [how, answer] of registrations) {
    it(`says whose the task can be when the registration ${how}, and another program has made one meanwhile`, () =>
      withMachine(async (on) => {
        const said = await on.run(installOf(on), {
          fails: (_, argv) => {
            if (!argv.join(" ").includes("Register-ScheduledTask")) return false;
            Object.assign(on.task, { there: true, enabled: true });
            return answer();
          },
        });
        assert.equal(said.code, 1, said.err);
        assert.equal(said.err.split("Look first whose it is.").length, 2, said.err);
        assert.ok(said.err.indexOf("Look first whose it is.") < said.err.indexOf("Run: "), said.err);
        assert.equal(lines(said.err).length, 2, said.err);
      }));
  }

  it("says whose the task can be when another program makes one only after the install has failed", () =>
    withMachine(async (on) => {
      let failed = false;
      let told = false;
      let asked = 0;
      let made = false;
      const said = await on.run(installOf(on), {
        stderrWrite: (text) => {
          if (text.includes("Look first whose it is.")) told = true;
        },
        fails: (_, argv) => {
          const text = argv.join(" ");
          if (text.includes("Register-ScheduledTask")) return (failed = true);
          if (!failed || made || !text.includes("[Console]::Out.Write('present')")) return false;
          // Without the sentence, only behind a question that found nothing.
          if (!told && (asked += 1) === 1) return false;
          made = true;
          Object.assign(on.task, { there: true, enabled: true });
          return false;
        },
      });
      assert.deepEqual([made, on.task.there, on.task.enabled], [true, true, false], said.err);
      assert.equal(said.code, 1, said.err);
      assert.equal(said.err.split("Look first whose it is.").length, 2, said.err);
      assert.ok(said.err.indexOf("Look first whose it is.") < said.err.indexOf("Run: "), said.err);
      assert.equal(lines(said.err).length, 2, said.err);
    }));

  it("does not take a directory for the registration by its name", async () => {
    const was = { TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR };
    const base = mkdtempSync(join(tmpdir(), "verax-named-"));
    const named = join(base, "Register-ScheduledTask");
    mkdirSync(named);
    try {
      process.env.TEMP = process.env.TMP = process.env.TMPDIR = named;
      await withMachine(async (on) => {
        assert.ok(on.root.includes("Register-ScheduledTask"), on.root);
        let register = 0;
        const said = await on.run(installOf(on), {
          fails: (_, argv) => {
            if (!argv.join(" ").includes("Register-ScheduledTask -TaskName")) return false;
            register += 1;
            Object.assign(on.task, { there: true, enabled: true });
            return true;
          },
        });
        assert.equal(register, 1, said.err);
        assert.equal(said.code, 1, said.err);
        assert.equal(said.err.split("Look first whose it is.").length, 2, said.err);
      });
    } finally {
      for (const [name, value] of Object.entries(was)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
      rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("says nothing of another program's task when the install had registered its own", () =>
    withMachine(
      async (on) => {
        const said = await on.run(installOf(on), { healthTimeoutMs: 400 });
        assert.equal(said.code, 1, said.err);
        assert.match(said.err, /install-health-timeout:/);
        assert.doesNotMatch(said.err, /Look first/);
        assert.equal(lines(said.err).length, 2, said.err);
      },
      { answersHealth: () => false },
    ));

  it("names tarballs that the install would refuse before the two lines of an upgrade", () =>
    withMachine(async (on) => {
      assert.equal((await typedAgain(on, installOf(on))).code, 0);
      const empty = join(on.root, "no tarballs");
      mkdirSync(empty);
      const folder = join(on.root, "packs");
      const notFile = join(folder, "verax-ai-body-0.14.1.tgz");
      mkdirSync(notFile, { recursive: true });
      for (const [dir, why, whole] of [
        [empty, "has no tarballs", `--from-tarballs ${empty} has no tarballs\n`],
        [join(on.root, "not there"), "is not a directory", `--from-tarballs ${join(on.root, "not there")} is not a directory\n`],
        [folder, "is not a regular file", `could not hash ${notFile}: it is not a regular file\n`],
      ] as const) {
        const said = await on.run(installOf(on, ["--from-tarballs", dir]));
        assert.equal(said.code, 78, said.err);
        assert.ok(said.err.includes(whole), said.err);
        assert.ok(said.err.indexOf(why) < said.err.indexOf("uninstall --keep-state\n&"), said.err);
      }
    }));

  it("does not read a tarball that the disk cannot tell to be a file", () =>
    withMachine(async (on) => {
      assert.equal((await typedAgain(on, installOf(on))).code, 0);
      const pack = join(on.root, "packs", "verax-ai-body-0.14.1.tgz");
      mkdirSync(dirname(pack));
      writeFileSync(pack, "x");
      const open = fs as { statSync: typeof fs.statSync; readFileSync: typeof fs.readFileSync };
      const { statSync, readFileSync: read } = open;
      let reads = 0;
      open.statSync = ((...args: Parameters<typeof statSync>) => {
        if (String(args[0]) === pack) throw Object.assign(new Error("EIO: i/o error, stat"), { code: "EIO" });
        return statSync(...args);
      }) as typeof statSync;
      open.readFileSync = ((...args: Parameters<typeof read>) => {
        if (String(args[0]) === pack) reads += 1;
        return read(...args);
      }) as typeof read;
      syncBuiltinESMExports();
      try {
        const said = await on.run(installOf(on, ["--from-tarballs", dirname(pack)]));
        assert.equal(said.code, 78, said.err);
        assert.ok(said.err.includes(`could not hash ${pack}: EIO EIO: i/o error, stat\n`), said.err);
        assert.equal(reads, 0);
      } finally {
        Object.assign(open, { statSync, readFileSync: read });
        syncBuiltinESMExports();
      }
    }));

  it("warns before the two lines of an upgrade when install.json is gone or broken", () =>
    withMachine(async (on) => {
      assert.equal((await typedAgain(on, installOf(on))).code, 0);
      const marker = join(dirname(on.state), "install.json");
      const good = readFileSync(marker);
      const warned = /install\.json is not there or is not whole, and without it the second line below is refused\. .*put that file back/;
      assert.doesNotMatch((await on.run(installOf(on))).err, warned);
      for (const bytes of [null, "{"]) {
        if (bytes === null) rmSync(marker);
        else writeFileSync(marker, bytes);
        const said = await on.run(installOf(on));
        assert.equal(said.code, 78);
        assert.match(said.err, warned);
        assert.ok(said.err.search(warned) < said.err.indexOf("uninstall --keep-state\n&"), said.err);
      }
      // Another thing that stands in the way does not take its place.
      const own = join(on.codeDir, "mine.txt");
      writeFileSync(own, "mine");
      const both = await on.run(installOf(on));
      assert.match(both.err, warned);
      assert.ok(both.err.includes(own), both.err);
      rmSync(own);
      writeFileSync(marker, good);
      assert.doesNotMatch((await on.run(installOf(on))).err, warned);
    }));

  it("does not say that nothing was removed when it cannot tell whether the task went", () =>
    withMachine(async (on) => {
      await stoppedOnce(on);
      let deleted = false;
      const said = await on.run(KEEP, {
        fails: (_, argv) => {
          if (argv.includes("/Delete")) return !(deleted = true);
          return deleted;
        },
      });
      assert.equal(said.code, 1, said.err);
      assert.match(said.err, /could not be confirmed removed/);
      assert.doesNotMatch(said.err, /Nothing was removed/);
    }));

  it("ends a full uninstall with 0 when the disk cannot look at a settings copy", () =>
    withMachine(async (on) => {
      assert.equal((await typedAgain(on, installOf(on))).code, 0);
      const copy = join(dirname(on.state), "verax.env.before-20261229T141500Z-0123456789abcdef");
      mkdirSync(dirname(copy), { recursive: true });
      writeFileSync(copy, "VERAX_PORT=1\n");
      assert.equal((await on.run(["uninstall"])).code, 3010);
      on.power.restart();
      const again = diskSilent((path) => path === copy);
      try {
        const said = await on.run(["uninstall"]);
        assert.equal(said.code, 0, said.err);
        assert.match(said.out, /Files with the name of a settings copy are at .*0123456789abcdef/);
      } finally {
        again();
      }
    }));

  it("keeps the lock until the last line of a refusal for the port of the panel is written", () =>
    withMachine(
      async (on) => {
        assert.equal((await typedAgain(on, ["install", "--port", String(on.port), "--panel-port", "65535"])).code, 0);
        assert.equal((await uninstalled(on, KEEP)).code, 0);
        let second: { code: number; err: string } | null = null;
        // The first look for another port waits until a second command has ended.
        const portFree = async (port: number): Promise<boolean> => {
          if (port === 65535) return false;
          if (port !== on.port && second === null) {
            // A lock that is given back too early goes before the next turn of the event loop.
            await new Promise((resolve) => setImmediate(resolve));
            second = await on.run(["uninstall"]);
          }
          return true;
        };
        const said = await on.run(["install", "--force", "--port", String(on.port)], { portFree });
        assert.equal(said.code, 78, said.err);
        assert.match(said.err, /To give it another one:\nRun: /);
        assert.equal(second!.code, 75, second!.err);
      },
      { panel: true },
    ));
});
