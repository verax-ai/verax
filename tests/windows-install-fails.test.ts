// An install for Windows that fails from the call that enables the account on: nothing in the state is taken back,
// step one is done, and the two lines lead to a healthy service. The copy of the earlier settings is made before
// `verax.env` is written over, and is taken away only by the run that made it.
import { strict as assert } from "node:assert";
import crypto, { createHash } from "node:crypto";
import fs, {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve, win32 } from "node:path";
import { describe, it } from "node:test";

import { installFlags, reportHealthTimeout, twoLines } from "../packages/body/src/install.ts";
import { openCommandLock } from "../packages/body/src/windows-service-stop.ts";
import { SETTINGS_COPY, settingsCopyName } from "../packages/body/src/settings-copy.ts";
import { machine, standInNode } from "./install-machine.ts";
import { type Extra, type Fake, installed, SWITCHED_OFF, type SwitchedOff, uninstalled, windowsInstall } from "./install-windows.ts";
import { type Note, touches } from "./install-windows-notes.ts";

const ON_WINDOWS = process.platform !== "win32" && "needs Windows";
const EVERY = process.env.VERAX_EVERY_FAULT === "1";
const CUTS_MS = EVERY ? 7_200_000 : 180_000;
const STATE = "/data/Verax/state";
const KEEP = ["uninstall", "--keep-state"];
const CLI = '& "$env:ProgramFiles\\verax-cli\\verax.cmd"';
const ORDER = "Save the two lines below. Run the first one, and when it asks for it restart Windows and run it again, until it ends without an error. Only then run the second.";
const NOT_BACK = "The install failed. It is not taken back.";
const STOPPED = "The service is stopped and its account is disabled.";
const WROTE_ENV = "This install wrote verax.env and has not put the earlier settings back. The next install uses the file as it stands then. Give --days and --from-tarballs again if you need them.";
const NONE_BEFORE = "There were none before.";
const TASK_NOT_OURS =
  "This install did not get as far as a scheduled task Verax Body of its own, or could not confirm it. If a task of that name is there, it may be stopped and disabled now, and the first line below removes it. Look first whose it is. Is it not of Verax, do not run the lines: rename or move that task, then run the same command again.";
const COPIES_LINE = (files: readonly string[]): string =>
  `Files with the name of a settings copy are at ${files.join(", ")}. Verax does not use them. Look into them before you remove them.`;

async function withMachine(body: (on: Fake) => Promise<void> | void, opts: { panel?: boolean; answersHealth?: () => boolean } = {}): Promise<void> {
  const on = await windowsInstall(opts);
  try {
    await body(on);
  } catch (err) {
    await on.close().catch(() => undefined);
    throw err;
  }
  await on.close();
}

const gone = (at: string): void => rmSync(at, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
const installOf = (on: Fake, force = false, extra: string[] = []): string[] => ["install", "--port", String(on.port), "--no-panel", ...(force ? ["--force"] : []), ...extra];
const panelOf = (on: Fake, force = false): string[] => ["install", "--port", String(on.port), "--panel-port", String(on.panelPort), ...(force ? ["--force"] : [])];
const notesOf = (on: Fake, run: number): Note[] => on.notes.filter((note) => note.run === run);
const toolsOf = (on: Fake, run: number): string[] => notesOf(on, run).filter((note) => note.kind === "tool").map((note) => note.op);
const copiesIn = (on: Fake): string[] =>
  existsSync(dirname(on.state))
    ? readdirSync(dirname(on.state))
        .filter((name) => SETTINGS_COPY.test(name))
        .map((name) => join(dirname(on.state), name))
        .sort()
    : [];
const tempsIn = (on: Fake): string[] =>
  existsSync(dirname(on.state)) ? readdirSync(dirname(on.state)).filter((name) => /^install-tmp-[0-9a-f]{32}$/.test(name)) : [];
const flagsOf = (on: Fake, argv: string[]): string =>
  installFlags(
    {
      port: argv.includes("--port") ? on.port : undefined,
      days: argv.includes("--days") ? Number(argv[argv.indexOf("--days") + 1]) : 30,
      panelPort: argv.includes("--no-panel") ? null : argv.includes("--panel-port") ? Number(argv[argv.indexOf("--panel-port") + 1]) : undefined,
      ...(argv.includes("--from-tarballs") ? { fromTarballs: argv[argv.indexOf("--from-tarballs") + 1] } : {}),
      ...(argv.includes("--operator-door") ? { operatorDoor: { origin: argv[argv.indexOf("--operator-door") + 1]! } } : {}),
    },
    argv,
  );

function afterEnableNoState(on: Fake, run: number, where = ""): void {
  const notes = notesOf(on, run);
  const enable = notes.findIndex((note) => note.op === "account-enable");
  assert.ok(enable >= 0, `${where}: account-enable was not called`);
  const later = notes.slice(enable).filter((note) => touches(note, STATE));
  assert.deepEqual(
    later.map((note) => `${note.kind} ${note.op} ${note.path}`),
    [],
    `${where}: work in the state after the enabling began`,
  );
}

function stopOnce(on: Fake, run: number, where = ""): void {
  const tools = toolsOf(on, run);
  const enable = tools.indexOf("account-enable");
  assert.ok(enable >= 0, `${where}: account-enable was not called`);
  const after = tools.slice(enable + 1);
  assert.ok(after.includes("task-lookup") || after.includes("stop-record-remove") || after.includes("task-disable"), `${where}: step one did not run: ${after.join(",")}`);
  // A failure before the registration has no task to stop.
  const once = on.task.there ? 1 : 0;
  assert.equal(after.filter((op) => op === "task-end").length, once, `${where}: ${after.join(",")}`);
  assert.equal(after.filter((op) => op === "task-disable").length, once, `${where}: ${after.join(",")}`);
  assert.equal(after.filter((op) => op === "account-off").length, 1, `${where}: ${after.join(",")}`);
  assert.equal(tools.filter((op) => op === "account-enable").length, 1, where);
}

function switchedOff(on: Fake, where = ""): void {
  assert.equal(on.account.exists, true, where);
  assert.equal(on.account.enabled, false, where);
  assert.equal(on.task.runs, false, where);
  if (on.task.there) assert.equal(on.task.enabled, false, where);
  assert.equal(existsSync(on.codeDir), true, where);
  assert.equal(existsSync(on.state), true, where);
}

function failedEnd(err: string, flags: string, where = ""): void {
  const next = twoLines(flags);
  assert.equal(next.order, ORDER, where);
  assert.equal(err.includes("It is not taken back."), true, `${where}: ${err}`);
  assert.equal(err.endsWith(`${next.order}\nRun: ${next.first}\nRun: ${next.second}\n`), true, `${where}: ${err}`);
  assert.equal(err.includes("Nothing has been removed."), false, where);
  assert.equal(err.includes("The log of the service is") || !err.includes("install-health-timeout:"), true, where);
  const runLines = [...err.matchAll(/^Run: .+$/gm)].map((one) => one[0]);
  assert.deepEqual(runLines, [`Run: ${next.first}`, `Run: ${next.second}`], `${where}: ${err}`);
}

function bodyLogUntouched(on: Fake, run: number, where = ""): void {
  const notes = notesOf(on, run).filter((note) => note.path !== null && /(?:^|\/)body\.log$/i.test(note.path.replaceAll("\\", "/")) && /read|open|tail/i.test(note.op));
  assert.deepEqual(
    notes.map((note) => `${note.kind} ${note.op} ${note.path}`),
    [],
    `${where}: body.log was opened`,
  );
}

function stateAtEnable(on: Fake, run: number): string {
  const notes = notesOf(on, run);
  const enable = notes.findIndex((note) => note.op === "account-enable");
  assert.ok(enable >= 0);
  return bytesOf(on.state);
}

function bytesOf(at: string): string {
  if (!existsSync(at)) return "";
  const names = readdirSync(at, { recursive: true, encoding: "utf8" }).sort();
  return names
    .map((name) => {
      const file = join(at, name);
      const st = lstatSync(file);
      return `${name} ${st.isDirectory() ? "dir" : st.isSymbolicLink() ? "link" : readFileSync(file).toString("base64")}`;
    })
    .join("\n");
}

function keysOf(on: Fake): Record<string, string> {
  const dir = join(on.state, "keys");
  if (!existsSync(dir)) return {};
  const out: Record<string, string> = {};
  for (const name of readdirSync(dir).sort()) out[name] = readFileSync(join(dir, name)).toString("base64");
  return out;
}

async function keepState(on: Fake): Promise<void> {
  const said = await uninstalled(on, KEEP);
  assert.equal(said.code, 0, said.err);
  on.power.restart();
}

async function keptNow(on: Fake, argv = installOf(on)): Promise<void> {
  assert.equal((await on.run(argv)).code, 0);
  await keepState(on);
}

async function fromFailed(on: Fake, install: string[], firstErr = ""): Promise<void> {
  const lines = [...(firstErr || "").matchAll(/^Run: & "\$env:ProgramFiles\\verax-cli\\verax\.cmd" (.+)$/gm)].map((one) => one[1]!.split(" "));
  const firstArgv = lines[0] ?? KEEP;
  const secondArgv = lines[1] ?? (install.includes("--force") ? install : [...install, "--force"]);
  let first = await uninstalled(on, firstArgv);
  if (first.code === 3010) {
    on.power.restart();
    first = await uninstalled(on, firstArgv);
  }
  if (first.code === 3010) {
    on.power.restart();
    first = await uninstalled(on, firstArgv);
  }
  assert.equal(first.code, 0, first.err);
  const again = await installed(on, secondArgv);
  assert.equal(again.code, 0, again.err);
}

async function cutRun(on: Fake, argv: string[], call: number, after: boolean, how: "stop" | "power"): Promise<SwitchedOff> {
  try {
    await on.run(argv, { cutAt: { call, after, event: (power) => (how === "power" ? power.cut() : undefined) } });
  } catch (err) {
    assert.equal((err as Error).message, SWITCHED_OFF);
    return err as SwitchedOff;
  }
  assert.fail(`call ${call} was not cut`);
}

function wholeRun(err: string): boolean {
  return /^Run: .+\nuninstall --keep-state\n/m.test(err) || (err.includes(`${CLI} uninstall --keep-state\n`) && err.includes(`${CLI} install --force`));
}

describe("windows install fails", { skip: ON_WINDOWS, concurrency: 1 }, () => {
  it("installFlags and twoLines write the flags of the install", () => {
    const argv = ["install", "--port", "8711", "--days", "7", "--operator-door", "https://door.example", "--from-tarballs", "C:\\packs", "--panel-port", "8791"];
    const flags = installFlags(
      { port: 8711, days: 7, operatorDoor: { origin: "https://door.example" }, fromTarballs: "C:\\packs", panelPort: 8791 },
      argv,
    );
    assert.equal(flags, ` --port 8711 --days 7 --operator-door https://door.example --from-tarballs ${resolve("C:\\packs")} --panel-port 8791`);
    const none = installFlags({ days: 30, panelPort: null }, ["install", "--no-panel"]);
    assert.equal(none, " --no-panel");
    const typedDefault = installFlags({ days: 30 }, ["install", "--days", "30"]);
    assert.equal(typedDefault, " --days 30");
    // The line is typed later, in another directory: a short path would lead elsewhere.
    const short = installFlags({ days: 30, fromTarballs: "packs", panelPort: null }, ["install", "--from-tarballs", "packs", "--no-panel"]);
    assert.equal(short, ` --from-tarballs ${resolve("packs")} --no-panel`);
    assert.notEqual(resolve("packs"), "packs");
    const next = twoLines(flags);
    assert.equal(next.order, ORDER);
    assert.equal(next.first, `${CLI} uninstall --keep-state`);
    assert.equal(next.second, `${CLI} install --force${flags}`);
    assert.equal(settingsCopyName(new Date("2026-12-29T14:15:00Z"), "0123456789abcdef"), "verax.env.before-20261229T141500Z-0123456789abcdef");
  });

  for (const [name, start] of [
    ["a clean install without the panel", async (on: Fake) => installOf(on)],
    ["a clean install with the panel", async (on: Fake) => panelOf(on)],
    ["an install over a kept state without the panel", async (on: Fake) => (await keptNow(on), installOf(on, true))],
    ["an install over a kept state with the panel", async (on: Fake) => (await keptNow(on, panelOf(on)), panelOf(on, true))],
  ] as const) {
    it(`${name}: no work in the state after the enabling, at each step from there`, { timeout: 180_000 }, () =>
      withMachine(async (on) => {
        const argv = await start(on);
        const picture = on.picture();
        const names: string[] = [];
        const whole = await on.run(argv, { fails: (command) => (names.push(command), false) });
        assert.equal(whole.code, 0, whole.err);
        const enable = names.findIndex((one) => one.includes("Enable-LocalUser"));
        assert.ok(enable >= 0, names.join(" | "));
        const startAt = names.findIndex((one, n) => n >= enable && one.includes("Start-ScheduledTask"));
        assert.ok(startAt >= enable, names.join(" | "));
        const later = names.slice(enable, startAt + 1);
        assert.ok(later.length >= 3, later.join(" | "));
        let failed = 0;
        const tryFail = async (where: string, extra: Extra): Promise<void> => {
          await on.putBack(picture);
          let atEnable = "";
          const said = await on.run(argv, {
            ...extra,
            fails: (command, argv2, stdin) => {
              if (atEnable === "" && command.includes("Enable-LocalUser")) atEnable = existsSync(on.state) ? bytesOf(on.state) : "";
              return extra.fails?.(command, argv2, stdin) ?? false;
            },
          });
          failed += 1;
          assert.equal(said.code, 1, `${where}: ${said.code} ${said.err}`);
          afterEnableNoState(on, said.run, where);
          stopOnce(on, said.run, where);
          switchedOff(on, where);
          assert.deepEqual(tempsIn(on), [], where);
          failedEnd(said.err, flagsOf(on, argv), where);
          bodyLogUntouched(on, said.run, where);
          assert.equal(atEnable === "" ? false : bytesOf(on.state) === atEnable, true, `${where}: the state changed after the enabling`);
        };
        for (const command of later) {
          await tryFail(`before ${command.slice(0, 80)}`, { fails: (one) => one === command });
        }
        await on.putBack(picture);
        on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
        {
          const said = await on.run(argv);
          failed += 1;
          assert.equal(said.code, 1, said.err);
          afterEnableNoState(on, said.run, "enable before");
          switchedOff(on, "enable before");
          failedEnd(said.err, flagsOf(on, argv), "enable before");
        }
        await on.putBack(picture);
        on.stopAt({ script: "account-enable", operation: "enable", how: "after" });
        {
          const said = await on.run(argv);
          failed += 1;
          assert.equal(said.code, 1, said.err);
          afterEnableNoState(on, said.run, "enable after");
        }
        await on.putBack(picture);
        on.stopAt({ script: "account-enable", operation: "enable", how: "says well" });
        {
          const said = await on.run(argv);
          failed += 1;
          assert.equal(said.code, 1, said.err);
          afterEnableNoState(on, said.run, "enable says well");
        }
        await on.putBack(picture);
        on.stopAt({ script: "account-enable", operation: "read-back", how: "before" });
        {
          const said = await on.run(argv);
          failed += 1;
          assert.equal(said.code, 1, said.err);
          afterEnableNoState(on, said.run, "read-back before");
        }
        await on.putBack(picture);
        {
          let said: Awaited<ReturnType<typeof on.run>> | undefined;
          let thrown: unknown;
          try {
            said = await on.run(argv, {
              fails: (command) => {
                if (command.includes("Start-ScheduledTask")) throw new Error("the start threw");
                return false;
              },
            });
          } catch (err) {
            thrown = err;
          }
          failed += 1;
          assert.equal(thrown, undefined, String(thrown));
          assert.equal(said?.code, 1, said?.err);
          assert.equal(said?.err.includes("The install failed: the start threw. It is not taken back."), true, said?.err);
          afterEnableNoState(on, said!.run, "start threw");
        }
        await on.putBack(picture);
        {
          const said = await on.run(argv, {
            stdoutWrite: (text) => {
              if (text.includes("service is running") || text.includes("code ")) throw new Error("the last text could not be written");
            },
          });
          failed += 1;
          assert.equal(said.code, 1, said.err);
          assert.equal(said.err.includes("The install failed: the last text could not be written. It is not taken back."), true, said.err);
          afterEnableNoState(on, said.run, "last text");
        }
        assert.ok(failed >= later.length + 5, `${failed} failures`);
      }, { panel: name.includes("with the panel") }));
  }

  it("a wait for health or for the panel that runs out is a failed install, and the state stays", { timeout: 60_000 }, async () => {
    for (const panel of [false, true]) {
      const on = await windowsInstall({ panel, answerIdentity: panel ? false : undefined, answersHealth: () => (panel ? true : false) });
      try {
        const argv = panel ? panelOf(on) : installOf(on);
        if (panel) {
          const said = await on.run(argv, { healthTimeoutMs: 400 });
          assert.equal(said.code, 1, said.err);
          assert.match(said.err, new RegExp(`install-panel-timeout:${on.panelPort}\n`));
          afterEnableNoState(on, said.run, "panel wait");
          switchedOff(on, "panel wait");
          failedEnd(said.err, flagsOf(on, argv), "panel wait");
        } else {
          const said = await on.run(argv, { healthTimeoutMs: 400 });
          assert.equal(said.code, 1, said.err);
          assert.match(said.err, new RegExp(`install-health-timeout:${on.port}\n`));
          assert.equal(said.err.includes(`The log of the service is ${join(on.state, "body.log")}.`), true, said.err);
          afterEnableNoState(on, said.run, "health wait");
          switchedOff(on, "health wait");
          failedEnd(said.err, flagsOf(on, argv), "health wait");
          bodyLogUntouched(on, said.run, "health wait");
          // Step one is the only thing that is done, and it begins with its own stop.
          const tools = toolsOf(on, said.run);
          assert.deepEqual(tools.slice(tools.lastIndexOf("acl-owner") + 1), ["task-lookup", "task-disable", "task-end", "task-lookup", "stop-record-remove", "account-off", "stop-record-write"]);
        }
      } finally {
        await on.close();
      }
    }
  });

  it("a screen that takes no line does not keep the service on: at each write from the enabling on, and at all of them", { timeout: 120_000 }, async () => {
    const failing = async (throws: (nth: number) => boolean): Promise<number> => {
      const on = await windowsInstall({ answersHealth: () => false });
      try {
        let written = 0;
        let said: Awaited<ReturnType<typeof on.run>> | undefined;
        let threw: unknown;
        try {
          said = await on.run(installOf(on), {
            healthTimeoutMs: 100,
            stderrWrite: () => {
              if (!on.notes.some((note) => note.op === "account-enable")) return;
              written += 1;
              if (throws(written)) throw new Error("EPIPE: the screen is gone");
            },
          });
        } catch (err) {
          threw = err;
        }
        switchedOff(on, `${written} writes, ${String(threw ?? "nothing thrown")}`);
        assert.equal(threw, undefined, `the install threw: ${String(threw)}`);
        assert.equal(said?.code, 1, said?.err);
        assert.deepEqual(tempsIn(on), []);
        return written;
      } finally {
        await on.close();
      }
    };
    const all = await failing(() => false);
    assert.ok(all >= 5, `only ${all} writes`);
    const kept: string[] = [];
    for (let nth = 1; nth <= all; nth += 1) await failing((at) => at === nth).catch((err: Error) => kept.push(`write ${nth} of ${all}: ${err.message.split("\n")[0]}`));
    await failing(() => true).catch((err: Error) => kept.push(`all: ${err.message.split("\n")[0]}`));
    assert.deepEqual(kept, []);
  });

  it("what comes after a healthy plan is no failed install", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      const argv = panelOf(on);
      let pairing: Awaited<ReturnType<typeof on.run>> | undefined;
      let pairingThrow: unknown;
      try {
        pairing = await on.run(argv, {
          fails: (command) => {
            if (command.includes("operator") && command.includes("list")) throw new Error("the pairing threw");
            return false;
          },
        });
      } catch (err) {
        pairingThrow = err;
      }
      assert.equal(pairingThrow instanceof Error && pairingThrow.message === "the pairing threw", true, String(pairingThrow ?? pairing?.err));
      assert.equal(on.task.runs, true);
      assert.equal(on.account.enabled, true);
      const last = on.notes.filter((note) => note.kind === "tool").at(-1);
      assert.equal(last?.op === "task-disable" || last?.op === "stop-record-remove", false, on.notes.filter((n) => n.kind === "tool").map((n) => n.op).join(","));

      await uninstalled(on, KEEP);
      on.power.restart();
      let portThrow: unknown;
      let port: Awaited<ReturnType<typeof on.run>> | undefined;
      try {
        port = await on.run(installOf(on, true), {
          portFree: async () => {
            if (on.task.runs) throw new Error("the look for a free port threw");
            return true;
          },
        });
      } catch (err) {
        portThrow = err;
      }
      assert.equal(String(portThrow ?? port?.err).includes("It is not taken back."), false, String(portThrow ?? port?.err));
      assert.equal(on.task.runs, true);

      await uninstalled(on, KEEP);
      on.power.restart();
      let shutThrow: unknown;
      let shut: Awaited<ReturnType<typeof on.run>> | undefined;
      try {
        shut = await on.run(installOf(on, true), {
          stdoutWrite: (text) => {
            if (text.includes("The panel is shut")) throw new Error("the line about the panel could not be written");
          },
        });
      } catch (err) {
        shutThrow = err;
      }
      assert.equal(String(shutThrow ?? shut?.err).includes("It is not taken back."), false, String(shutThrow ?? shut?.err));
      assert.equal(on.task.runs, true);
    }, { panel: true }));

  it("the whole text of a failed install, compared", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const clean = await on.run(argv);
      const flags = flagsOf(on, argv);
      const next = twoLines(flags);
      assert.equal(clean.code, 1, clean.err);
      assert.equal(
        clean.err,
        [
          "powershell exit 1: verax-ps-error: stopped before enable",
          "stopped before enable",
          "stopped before enable",
          NOT_BACK,
          TASK_NOT_OURS,
          STOPPED,
          WROTE_ENV,
          NONE_BEFORE,
          next.order,
          `Run: ${next.first}`,
          `Run: ${next.second}`,
          "",
        ].join("\n"),
      );

      await fromFailed(on, argv, clean.err);
      await keepState(on);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const kept = await on.run(installOf(on, true));
      const copy = copiesIn(on);
      assert.equal(copy.length, 1, copiesIn(on).join(","));
      const keptFlags = flagsOf(on, installOf(on, true));
      const keptNext = twoLines(keptFlags);
      assert.equal(kept.code, 1, kept.err);
      assert.equal(
        kept.err.endsWith(
          [
            NOT_BACK,
            TASK_NOT_OURS,
            STOPPED,
            WROTE_ENV,
            `The settings from before are in ${copy[0]}.`,
            keptNext.order,
            `Run: ${keptNext.first}`,
            `Run: ${keptNext.second}`,
            "",
          ].join("\n"),
        ),
        true,
        kept.err,
      );
    }));

  it("step one that fails at each of its four parts stands in the text, without its own first and last line", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      const picture = on.picture();
      const startFail = { fails: (command: string) => command.includes("Start-ScheduledTask") };
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", nth: 2, how: "before" });
      const record = await on.run(argv, startFail);
      assert.equal(record.code, 1, record.err);
      assert.equal(record.err.includes("Removing the registry key"), true, record.err);
      assert.equal(record.err.includes("Nothing has been removed."), false, record.err);
      assert.equal(record.err.includes("Step one failed:") || record.err.includes("failed"), true, record.err);
      failedEnd(record.err, flagsOf(on, argv), "record");

      await on.putBack(picture);
      on.stopAt({ script: "account-off", operation: "disable", how: "before" });
      const account = await on.run(argv, startFail);
      assert.equal(account.code, 1, account.err);
      assert.equal(account.err.includes("Disabling the account"), true, account.err);
      failedEnd(account.err, flagsOf(on, argv), "account");

      await on.putBack(picture);
      on.stopAt({ script: "stop-record-write", operation: "flush", how: "before" });
      const stopped = await on.run(argv, startFail);
      assert.equal(stopped.code, 1, stopped.err);
      assert.equal(stopped.err.includes("Writing the registry key"), true, stopped.err);
      failedEnd(stopped.err, flagsOf(on, argv), "stopped");

      await on.putBack(picture);
      const service = await on.run(argv, {
        fails: (command) => {
          if (command.includes("Start-ScheduledTask")) return true;
          if (command.includes("/DISABLE") || command.includes("/End")) return { status: 1, stdout: "", stderr: "ERROR: Access is denied.\n" };
          return false;
        },
      });
      assert.equal(service.code, 1, service.err);
      assert.equal(service.err.includes("ERROR: Access is denied."), true, service.err);
      assert.equal(service.err.includes("Stopping the service failed") || service.err.includes("the service still runs"), true, service.err);
      failedEnd(service.err, flagsOf(on, argv), "service");

      await on.putBack(picture);
      const thrown = await on.run(argv, {
        fails: (command) => {
          if (command.includes("Start-ScheduledTask")) return true;
          if (command.includes("Disable-LocalUser") || command.includes("Set-LocalUser")) throw new Error("step one threw");
          return false;
        },
      });
      assert.equal(thrown.code, 1, thrown.err);
      assert.equal(thrown.err.includes("Step one failed: step one threw."), true, thrown.err);
      assert.equal(thrown.err.includes("Whether the service runs could not be asked."), true, thrown.err);
      assert.equal(thrown.err.includes("Its account is not there, or it could not be asked."), true, thrown.err);
      failedEnd(thrown.err, flagsOf(on, argv), "step one threw");

      await on.putBack(picture);
      const waited = await on.run(argv, {
        fails: (command) => {
          if (command.includes("Start-ScheduledTask")) return true;
          if (command.includes("/DISABLE") || command.includes("/End")) return { status: 0, stdout: "", stderr: "" };
          return false;
        },
      });
      assert.equal(waited.code, 1, waited.err);
      assert.equal(waited.err.includes("the service still runs, or can be started"), true, waited.err);
      assert.equal(waited.err.includes("ERROR:"), false, waited.err);
      failedEnd(waited.err, flagsOf(on, argv), "wait ran out");
    }));

  it("a private directory that cannot be removed is named, and the code stays 1", () =>
    withMachine(async (on) => {
      const held = { rmSync: fs.rmSync, rmdirSync: fs.rmdirSync, unlinkSync: fs.unlinkSync };
      const busy = (at: string): never => {
        throw Object.assign(new Error(`EBUSY: resource busy or locked, rm '${at}'`), { code: "EBUSY" });
      };
      Object.assign(fs, {
        rmSync: (...args: Parameters<typeof held.rmSync>) => (String(args[0]).includes("install-tmp-") ? busy(String(args[0])) : held.rmSync(...args)),
        rmdirSync: (...args: Parameters<typeof held.rmdirSync>) => (String(args[0]).includes("install-tmp-") ? busy(String(args[0])) : held.rmdirSync(...args)),
        unlinkSync: (...args: Parameters<typeof held.unlinkSync>) => (String(args[0]).includes("install-tmp-") ? busy(String(args[0])) : held.unlinkSync(...args)),
      });
      syncBuiltinESMExports();
      try {
        on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
        const said = await on.run(installOf(on));
        assert.equal(said.code, 1, said.err);
        assert.equal(said.err.includes("rm exit 1:"), true, said.err);
        const left = tempsIn(on);
        assert.equal(left.length, 1, left.join(","));
        const stays = said.err.split("\n").filter((line) => line.includes(join(dirname(on.state), left[0]!)));
        assert.equal(stays.length, 1, said.err);
        assert.match(stays[0]!, /^rm exit 1: EBUSY/);
        failedEnd(said.err, flagsOf(on, installOf(on)));
      } finally {
        Object.assign(fs, held);
        syncBuiltinESMExports();
      }
    }));

  it("a tool that ends with 78, 75, 3010 or without a number gives 1", () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      const picture = on.picture();
      for (const status of [78, 75, 3010, null] as const) {
        await on.putBack(picture);
        const said = await on.run(argv, {
          fails: (command) => (command.includes("Start-ScheduledTask") ? { status, stdout: "", stderr: `ended with ${String(status)}\n` } : false),
        });
        assert.equal(said.code, 1, `${String(status)}: ${said.code} ${said.err}`);
        failedEnd(said.err, flagsOf(on, argv), String(status));
        switchedOff(on, String(status));
      }
    }));

  it("the two lines as printed lead to a healthy service, also after a restart of the screen", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      assert.equal((await on.run(panelOf(on))).code, 0);
      on.stays();
      writeFileSync(join(on.state, "decisions.jsonl"), "a row\n");
      writeFileSync(join(on.state, "policy.json"), `${readFileSync(join(on.state, "policy.json"), "utf8")}`);
      const keys = keysOf(on);
      const policy = readFileSync(join(on.state, "policy.json"));
      const ledger = existsSync(join(on.state, "decisions.jsonl")) ? readFileSync(join(on.state, "decisions.jsonl")) : Buffer.alloc(0);
      await keepState(on);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const failed = await on.run(panelOf(on, true));
      assert.equal(failed.code, 1, failed.err);
      const printed = [...failed.err.matchAll(/^Run: & "\$env:ProgramFiles\\verax-cli\\verax\.cmd" (.+)$/gm)].map((one) => one[1]!.split(" "));
      assert.equal(printed.length, 2, failed.err);
      const lock = openCommandLock(on.files);
      assert.equal(lock.held, true);
      try {
        const busy = await on.run(printed[0]!);
        assert.equal(busy.code, 75, busy.err);
      } finally {
        if (lock.held) lock.close();
      }
      const first = await uninstalled(on, printed[0]!);
      assert.equal(first.first?.code ?? first.code, 3010, first.err);
      if (first.code === 3010) {
        on.power.restart();
        assert.equal((await uninstalled(on, printed[0]!)).code, 0);
      } else assert.equal(first.code, 0, first.err);
      const second = await on.run(printed[1]!);
      assert.equal(second.code, 0, second.err);
      assert.equal(on.task.runs, true);
      assert.deepEqual(keysOf(on), keys);
      assert.equal(readFileSync(join(on.state, "policy.json")).equals(policy), true);
      assert.equal(readFileSync(join(on.state, "decisions.jsonl")).equals(ledger), true);
      assert.equal(on.staying(), null);

      // Once more with the two lines alone, the screen thrown away at the restart.
      await uninstalled(on, KEEP);
      on.power.restart();
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const again = await on.run(panelOf(on, true));
      const saved = [...again.err.matchAll(/^Run: & "\$env:ProgramFiles\\verax-cli\\verax\.cmd" (.+)$/gm)].map((one) => one[1]!.split(" "));
      let down = await on.run(saved[0]!);
      if (down.code === 3010) {
        on.power.restart();
        down = await on.run(saved[0]!);
      }
      assert.equal(down.code, 0, down.err);
      assert.equal((await on.run(saved[1]!)).code, 0);

      await uninstalled(on, KEEP);
      on.power.restart();
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const other = await on.run(panelOf(on, true));
      const otherLines = [...other.err.matchAll(/^Run: & "\$env:ProgramFiles\\verax-cli\\verax\.cmd" (.+)$/gm)].map((one) => one[1]!.split(" "));
      let firstOther = await on.run(otherLines[0]!);
      if (firstOther.code === 3010) {
        on.power.restart();
        firstOther = await on.run(otherLines[0]!);
      }
      assert.equal(firstOther.code, 0, firstOther.err);
      const stranger = await on.run(otherLines[1]!, { env: { USERPROFILE: "C:\\Users\\other-admin", USERNAME: "other-admin" } });
      assert.equal(stranger.code, 78, stranger.err);
      assert.equal(stranger.err.includes("USERPROFILE"), true, stranger.err);
      assert.equal(stranger.err.includes("It is not taken back."), false, stranger.err);
    }, { panel: true }));

  it("where step one had failed, the first line asks anew what the service is", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      const picture = on.picture();
      const startFail = { fails: (command: string) => command.includes("Start-ScheduledTask") };
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", nth: 2, how: "before" });
      const failed = await on.run(argv, startFail);
      assert.equal(failed.code, 1, failed.err);
      const first = await on.run(KEEP);
      assert.equal(first.code, 3010, first.err);
      on.power.restart();
      const then = await on.run(KEEP);
      assert.equal(then.code, 0, then.err);

      await on.putBack(picture);
      await on.run(argv);
      await uninstalled(on, KEEP);
      on.power.restart();
      on.stopAt({ script: "stop-record-write", operation: "flush", how: "after" });
      const flushed = await on.run(installOf(on, true), startFail);
      assert.equal(flushed.code, 1, flushed.err);
      const wait = await on.run(KEEP);
      assert.equal(wait.code, 3010, wait.err);
      const tools = toolsOf(on, wait.run).filter((op) => op !== "whoami" && op !== "stop-question");
      assert.deepEqual(tools, [], tools.join(","));
    }));

  it("with each flag the settings after the two lines are those of an install that did not fail", { timeout: 180_000 }, () =>
    withMachine(async (on) => {
      const packs = join(on.root, "packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "x");
      const cases: string[][] = [
        installOf(on),
        ["install", "--port", String(on.port), "--no-panel", "--days", "7"],
        ["install", "--port", String(on.port), "--no-panel", "--days", "90"],
        ["install", "--port", String(on.port), "--no-panel", "--days", "30"],
        ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)],
        ["install", "--port", String(on.port), "--no-panel", "--from-tarballs", packs],
        ["install", "--port", String(on.port), "--no-panel", "--operator-door", "https://door.example"],
      ];
      for (const argv of cases) {
        const picture = on.picture();
        on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
        const failed = await on.run(argv);
        assert.equal(failed.code, 1, `${argv.join(" ")}: ${failed.err}`);
        const printed = [...failed.err.matchAll(/^Run: & "\$env:ProgramFiles\\verax-cli\\verax\.cmd" (.+)$/gm)].map((one) => one[1]!);
        assert.equal(printed.length, 2, failed.err);
        if (argv.includes("--days")) assert.equal(printed[1]!.includes(`--days ${argv[argv.indexOf("--days") + 1]}`), true, printed[1]);
        if (argv.includes("--from-tarballs")) assert.equal(printed[1]!.includes(`--from-tarballs ${resolve(packs)}`), true, printed[1]);
        const days = argv.includes("--days") ? Number(argv[argv.indexOf("--days") + 1]) : 30;
        const hashOf = (file: string): string => createHash("sha256").update(readFileSync(file)).digest("hex");
        const hashesOf = (argv2: string[]): string[] => argv2.filter((word) => word.endsWith(".tgz") && existsSync(word)).map(hashOf);
        const lifeOf = (): number => {
          const token = readFileSync(join(on.state, "local-issuer", "agent.token"), "utf8").trim();
          const body = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")) as { exp: number; iat: number };
          return Math.round((body.exp - body.iat) / 86_400);
        };
        const recoveredHashes: string[] = [];
        const first = await uninstalled(on, printed[0]!.split(" "));
        assert.equal(first.code, 0, first.err);
        const second = await on.run(printed[1]!.split(" "), {
          fails: (_command, argv2) => (recoveredHashes.push(...hashesOf(argv2)), false),
        });
        if (second.code === 3010) {
          on.power.restart();
          assert.equal((await on.run(printed[1]!.split(" "), { fails: (_command, argv2) => (recoveredHashes.push(...hashesOf(argv2)), false) })).code, 0);
        } else assert.equal(second.code, 0, second.err);
        const after = readFileSync(join(on.state, "verax.env"));
        const recoveredLife = lifeOf();
        await uninstalled(on, ["uninstall"]);
        on.power.restart();
        if (on.account.exists) on.accounts.remove();
        const healthyHashes: string[] = [];
        const healthy = await on.run(argv, {
          fails: (_command, argv2) => (healthyHashes.push(...hashesOf(argv2)), false),
        });
        assert.equal(healthy.code, 0, healthy.err);
        if (!argv.includes("--from-tarballs")) {
          assert.equal(readFileSync(join(on.state, "verax.env")).equals(after), true, argv.join(" "));
        }
        assert.equal(recoveredLife, days, argv.join(" "));
        assert.equal(lifeOf(), days, argv.join(" "));
        if (argv.includes("--from-tarballs")) {
          const want = [hashOf(join(packs, "verax-ai-body-0.14.0.tgz"))];
          assert.deepEqual([...new Set(recoveredHashes)].sort(), want);
          assert.deepEqual([...new Set(healthyHashes)].sort(), want);
        }
        await on.putBack(picture);
      }
    }));

  it("a task that is there at the registration", () =>
    withMachine(async (on) => {
      const said = await on.run(installOf(on), {
        fails: (command) => {
          if (command.includes("Register-ScheduledTask")) {
            on.task.there = true;
            on.task.enabled = true;
            on.task.runs = true;
            return { status: 1, stdout: "", stderr: "HRESULT 0x800700b7,Register-ScheduledTask\n" };
          }
          return false;
        },
      });
      assert.equal(said.code, 1, said.err);
      assert.equal(said.err.split("A scheduled task Verax Body is there already.\n").length, 2, said.err);
      assert.equal(said.err.split(TASK_NOT_OURS).length, 2, said.err);
      assert.equal(said.err.includes("delete it"), false, said.err);
      assert.equal(said.err.indexOf(TASK_NOT_OURS) < said.err.indexOf("Run: "), true, said.err);
      afterEnableNoState(on, said.run, "a task there already");
      switchedOff(on, "a task there already");
      failedEnd(said.err, flagsOf(on, installOf(on)), "a task there already");
    }));

  for (const how of ["stop", "power"] as const) {
    it(`a ${how} at each call from the enabling on, and the line on the screen after it`, { timeout: CUTS_MS }, () =>
      withMachine(async (on) => {
        const argv = installOf(on);
        const names: string[] = [];
        const start = on.picture();
        const whole = await on.run(argv, { fails: (command) => (names.push(command), false) });
        assert.equal(whole.code, 0, whole.err);
        const enable = names.findIndex((one) => one.includes("Enable-LocalUser"));
        assert.ok(enable >= 0);
        let cuts = 0;
        for (let i = enable; i < names.length; i += 1) {
          const after = EVERY ? false : i % 2 === 1 === (how === "stop");
          const moments = EVERY ? [false, true] : [after];
          for (const when of moments) {
            await on.putBack(start);
            const off = await cutRun(on, argv, i, when, how);
            cuts += 1;
            const screen = `${off.out}${off.err}`;
            if (!wholeRun(screen) && !screen.includes(`${CLI} uninstall --keep-state\n`) ) {
              const refused = await on.run(argv);
              if (existsSync(on.codeDir) && refused.code === 78) {
                const lines = [...refused.err.matchAll(/uninstall --keep-state|install --force/g)];
                assert.ok(lines.length >= 1, refused.err);
                await uninstalled(on, KEEP);
                on.power.restart();
                const again = await on.run(argv.includes("--force") ? argv : [...argv, "--force"]);
                if (again.code === 3010) {
                  on.power.restart();
                  assert.equal((await on.run(argv.includes("--force") ? argv : [...argv, "--force"])).code, 0, again.err);
                } else assert.equal(again.code, 0, `${how} ${i} ${when}: ${again.err}`);
              } else if (refused.code === 3010) {
                on.power.restart();
                assert.equal((await on.run(argv)).code, 0, refused.err);
              } else if (refused.code !== 0) {
                await fromFailed(on, argv, refused.err);
              }
            } else {
              await fromFailed(on, argv, off.err);
            }
          }
        }
        assert.equal(cuts, EVERY ? (names.length - enable) * 2 : names.length - enable);
        assert.ok(cuts > 0);
      }));
  }

  it("the copy: a read-back that is one byte other, a name that is taken, a clock that goes back", { timeout: 180_000 }, () =>
    withMachine(async (on) => {
      await keptNow(on);
      const env = join(on.state, "verax.env");
      const before = readFileSync(env);
      const { readFileSync: read } = fs;
      let copies = 0;
      Object.assign(fs, {
        readFileSync: (...args: Parameters<typeof read>) => {
          const got = read(...args);
          if (String(args[0]).includes("verax.env.before-") && String(args[0]).includes(".tmp") && Buffer.isBuffer(got) && got.length > 0) {
            copies += 1;
            const other = Buffer.from(got);
            other[0] = other[0]! ^ 1;
            return other;
          }
          return got;
        },
      });
      syncBuiltinESMExports();
      try {
        const said = await on.run(installOf(on, true));
        assert.equal(said.code, 1, said.err);
        assert.equal(read(env).equals(before), true);
        assert.deepEqual(copiesIn(on), []);
        assert.ok(copies > 0, "the copy was not read back");
        assert.equal(said.err.includes("It is not taken back."), false, said.err);
      } finally {
        Object.assign(fs, { readFileSync: read });
        syncBuiltinESMExports();
      }

      const heldRandom = crypto.randomBytes;
      const RealDate = Date;
      const frozen = RealDate.now();
      class Frozen extends RealDate {
        constructor(value?: string | number | Date) {
          if (value === undefined) super(frozen);
          else super(value);
        }
        static override now(): number {
          return frozen;
        }
      }
      const elsewhere = join(on.root, "elsewhere");
      mkdirSync(elsewhere);
      writeFileSync(join(elsewhere, "note.txt"), "theirs");
      const kinds: [string, string, (at: string) => void, (at: string) => boolean][] = [
        ["a file", "a", (at) => writeFileSync(at, "theirs"), (at) => readFileSync(at, "utf8") === "theirs"],
        ["a directory", "b", (at) => mkdirSync(at), (at) => lstatSync(at).isDirectory() && readdirSync(at).length === 0],
        ["a link", "c", (at) => symlinkSync(elsewhere, at, "junction"), (at) => lstatSync(at).isSymbolicLink() && readFileSync(join(elsewhere, "note.txt"), "utf8") === "theirs"],
      ];
      // The install that failed had given the account a new password: the next one asks for a restart.
      await keepState(on);
      for (const [kind, letter, put, untouched] of kinds) {
        globalThis.Date = Frozen as DateConstructor;
        const taken = join(dirname(on.state), settingsCopyName(new Date(), letter.repeat(16)));
        put(taken);
        // The install asks for random bytes in other places too: only the first name of a copy is the one that is taken.
        let names = 0;
        const stoodAt: boolean[] = [];
        crypto.randomBytes = ((size: number) => {
          if (!String(new Error().stack).includes("settingsCopyName")) return heldRandom(size);
          names += 1;
          stoodAt.push(untouched(taken));
          return names === 1 ? Buffer.from(letter.repeat(16), "hex") : heldRandom(size);
        }) as typeof crypto.randomBytes;
        syncBuiltinESMExports();
        try {
          const named = await on.run(installOf(on, true));
          assert.equal(named.code, 0, `${kind}: ${named.err}`);
          assert.deepEqual([names, ...stoodAt], [2, true, true], `${kind}: names asked for`);
          assert.equal(untouched(taken), true, `${kind} was changed`);
          assert.deepEqual(copiesIn(on), [taken], kind);
        } finally {
          crypto.randomBytes = heldRandom;
          globalThis.Date = RealDate;
          syncBuiltinESMExports();
          rmSync(taken, { recursive: true, force: true });
        }
        await keepState(on);
      }

      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const firstFail = await on.run(installOf(on, true));
      assert.equal(firstFail.code, 1, firstFail.err);
      const firstCopy = copiesIn(on);
      assert.equal(firstCopy.length, 1, firstCopy.join(","));
      await fromFailed(on, installOf(on, true), firstFail.err);
      await keepState(on);
      const back = RealDate.now() - 86_400_000;
      class Back extends RealDate {
        constructor(value?: string | number | Date) {
          if (value === undefined) super(back);
          else super(value);
        }
        static override now(): number {
          return back;
        }
      }
      globalThis.Date = Back as DateConstructor;
      try {
        on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
        const secondFail = await on.run(installOf(on, true));
        assert.equal(secondFail.code, 1, secondFail.err);
        const both = copiesIn(on);
        assert.equal(both.length, 2, both.join(","));
        assert.equal(both.some((file) => file === firstCopy[0]), true, both.join(","));
        assert.equal(both[0] === both[1], false, both.join(","));
      } finally {
        globalThis.Date = RealDate;
      }

      await keepState(on);
      const envAgain = join(on.state, "verax.env");
      const stood = readFileSync(envAgain);
      const earlier = copiesIn(on);
      const { openSync: open } = fs;
      let flushed = 0;
      Object.assign(fs, {
        openSync: (...args: Parameters<typeof open>) => {
          if (String(args[0]).includes("verax.env.before-") && !String(args[0]).includes(".tmp") && args[1] === "r+") {
            flushed += 1;
            throw Object.assign(new Error("EIO: syncName of the copy"), { code: "EIO" });
          }
          return open(...args);
        },
      });
      syncBuiltinESMExports();
      try {
        const syncFailed = await on.run(installOf(on, true));
        assert.equal(syncFailed.code, 1, syncFailed.err);
        assert.equal(syncFailed.err.includes("It is not taken back."), false, syncFailed.err);
        assert.equal(readFileSync(envAgain).equals(stood), true);
        assert.deepEqual(copiesIn(on), earlier);
        assert.ok(flushed > 0, "syncName of the copy was not asked");
      } finally {
        Object.assign(fs, { openSync: open });
        syncBuiltinESMExports();
      }
    }));

  it("settings that another program holds at the copy: the words of before, no copy, and the text as it was", () =>
    withMachine(async (on) => {
      await keptNow(on);
      const env = join(on.state, "verax.env");
      const before = readFileSync(env);
      const { openSync: open, readFileSync: read } = fs;
      let armed = false, asked = 0;
      const holds = (at: unknown): void => {
        if (!armed || !String(at).replaceAll("\\", "/").endsWith("/state/verax.env")) return;
        asked += 1;
        throw Object.assign(new Error(`EBUSY: resource busy or locked, open '${String(at)}'`), { code: "EBUSY" });
      };
      Object.assign(fs, {
        openSync: (...args: Parameters<typeof open>) => (holds(args[0]), open(...args)),
        readFileSync: (...args: Parameters<typeof read>) => (holds(args[0]), read(...args)),
      });
      syncBuiltinESMExports();
      let said: Awaited<ReturnType<typeof on.run>>;
      try {
        // From the last tool ahead of the step `init` on.
        said = await on.run(installOf(on, true), { fails: (command) => ((armed ||= command.includes("Set-LocalUser")), false) });
      } finally {
        Object.assign(fs, { openSync: open, readFileSync: read });
        syncBuiltinESMExports();
      }
      assert.ok(asked > 0, "verax.env was not asked for");
      assert.equal(said.code, 1, said.err);
      assert.match(said.err, /^verax install stopped: refusing: .*state\\verax\.env could not be read$/m);
      assert.equal(said.err.includes("It is not taken back."), false, said.err);
      assert.equal(readFileSync(env).equals(before), true);
      assert.deepEqual(copiesIn(on), []);
      assert.equal(on.account.enabled, false);
    }));

  it("when the copy goes, and when it stays", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      assert.equal((await on.run(installOf(on))).code, 0);
      assert.deepEqual(copiesIn(on), []);
      await keepState(on);
      const healthy = await on.run(installOf(on, true));
      assert.equal(healthy.code, 0, healthy.err);
      assert.deepEqual(copiesIn(on), []);
      assert.equal(healthy.err.includes("The settings from before"), false, healthy.err);

      await keepState(on);
      const failed = await on.run(installOf(on, true), { fails: (command) => command.includes("--omit=dev") });
      assert.notEqual(failed.code, 0, failed.err);
      assert.equal(failed.err.includes("It is not taken back."), false, failed.err);
      assert.deepEqual(copiesIn(on), []);

      await keepState(on);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const behind = await on.run(installOf(on, true));
      assert.equal(behind.code, 1, behind.err);
      assert.equal(copiesIn(on).length, 1);
      assert.equal(behind.err.includes(`The settings from before are in ${copiesIn(on)[0]}.`), true, behind.err);

      const leftover = copiesIn(on)[0]!;
      await fromFailed(on, installOf(on, true), behind.err);
      assert.equal(existsSync(leftover), true);
      await keepState(on);
      const again = await on.run(installOf(on, true));
      assert.equal(again.code, 0, again.err);
      assert.equal(existsSync(leftover), true);
      assert.equal(again.err.includes("The settings from before"), false, again.err);
      assert.equal(again.out.includes("settings copy"), false, again.out);

      await keepState(on);
      const heldRm = fs.rmSync;
      Object.assign(fs, {
        rmSync: (...args: Parameters<typeof heldRm>) => {
          if (String(args[0]).includes("verax.env.before-") && !String(args[0]).includes(".tmp")) {
            throw Object.assign(new Error(`EBUSY: resource busy or locked, rm '${String(args[0])}'`), { code: "EBUSY" });
          }
          return heldRm(...args);
        },
      });
      syncBuiltinESMExports();
      try {
        const stuck = await on.run(installOf(on, true));
        assert.equal(stuck.code, 0, stuck.err);
        assert.equal(copiesIn(on).some((file) => file !== leftover), true, copiesIn(on).join(","));
        const own = copiesIn(on).find((file) => file !== leftover)!;
        assert.equal(stuck.err.includes(`The settings from before are in ${own}.`), true, stuck.err);
      } finally {
        Object.assign(fs, { rmSync: heldRm });
        syncBuiltinESMExports();
      }
    }));

  it("a full uninstall names the copies that are files, and nothing else", () =>
    withMachine(async (on) => {
      assert.equal((await on.run(installOf(on))).code, 0);
      const root = dirname(on.state);
      const one = join(root, "verax.env.before-20261229T141500Z-0123456789abcdef");
      const two = join(root, "verax.env.before-20261229T141501Z-fedcba9876543210");
      writeFileSync(one, "one");
      writeFileSync(two, "two");
      writeFileSync(join(root, "verax.env.before-notes"), "no");
      writeFileSync(join(root, "verax.env.before-20261229T141500Z-0123456789abcdef.tmp"), "tmp");
      writeFileSync(join(root, "verax.env.before-20261229T14150Z-0123456789abcdef"), "short");
      writeFileSync(join(root, "verax.env.before-20261229T141500Z-0123456789ABC DEF"), "space");
      mkdirSync(join(root, "verax.env.before-20261229T141502Z-aaaaaaaaaaaaaaaa"));
      try {
        symlinkSync(one, join(root, "verax.env.before-20261229T141503Z-bbbbbbbbbbbbbbbb"));
      } catch {
        // A link needs a privilege that this account may lack. The directory above is still not named.
      }
      const kept = await uninstalled(on, KEEP);
      assert.equal(kept.code, 0, kept.err);
      assert.equal(kept.out.includes("settings copy"), false, kept.out);
      on.power.restart();
      assert.equal((await on.run(installOf(on, true))).code, 0);
      const full = await uninstalled(on, ["uninstall"]);
      assert.equal(full.code, 0, full.err);
      const named = [one, two].sort();
      assert.equal(full.out.includes(COPIES_LINE(named)), true, full.out);
      assert.equal(full.out.includes("verax.env.before-notes"), false, full.out);
      assert.equal(readFileSync(one, "utf8"), "one");
      assert.equal(readFileSync(two, "utf8"), "two");
      const listedAgain = await uninstalled(on, ["uninstall"]);
      assert.equal(listedAgain.code, 0, listedAgain.err);
      assert.equal(listedAgain.out.includes(COPIES_LINE(named)), true, listedAgain.out);

      const held = fs.readdirSync;
      Object.assign(fs, {
        readdirSync: (...args: Parameters<typeof held>) => {
          if (String(args[0]).replaceAll("\\", "/").endsWith("/Verax") || String(args[0]).replaceAll("\\", "/").endsWith("/data/Verax")) {
            throw Object.assign(new Error("EACCES: listing refused"), { code: "EACCES" });
          }
          return held(...args);
        },
      });
      syncBuiltinESMExports();
      try {
        const again = await uninstalled(on, ["uninstall"]);
        assert.equal(again.code, 0, again.err);
        assert.equal(again.out.includes("settings copy"), false, again.out);
      } finally {
        Object.assign(fs, { readdirSync: held });
        syncBuiltinESMExports();
      }
    }));

  it("the text about verax.env, and body.log never opened", { timeout: 60_000 }, async () => {
    await withMachine(async (on) => {
      const healthy = await on.run(installOf(on));
      assert.equal(healthy.code, 0, healthy.err);
      bodyLogUntouched(on, healthy.run, "healthy");
      assert.equal(healthy.err.includes("This install wrote verax.env"), false, healthy.err);
      writeFileSync(join(on.state, "body.log"), "secret\n");
      await keepState(on);
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const failed = await on.run(installOf(on, true));
      assert.equal(failed.err.includes(WROTE_ENV), true, failed.err);
      bodyLogUntouched(on, failed.run, "failed");
    });
    const held: { on?: Fake; armed: boolean } = { armed: false };
    const on = await windowsInstall({
      answersHealth: () => {
        if (!held.armed) return true;
        writeFileSync(join(held.on!.state, "verax.env"), "VERAX_BIND=127.0.0.1:3\n# during health\n");
        return false;
      },
    });
    held.on = on;
    try {
      assert.equal((await on.run(installOf(on))).code, 0);
      await keepState(on);
      held.armed = true;
      const changed = await on.run(installOf(on, true), { healthTimeoutMs: 400 });
      assert.equal(changed.code, 1, changed.err);
      assert.equal(changed.err.includes(WROTE_ENV), true, changed.err);
      assert.equal(readFileSync(join(on.state, "verax.env"), "utf8"), "VERAX_BIND=127.0.0.1:3\n# during health\n");
    } finally {
      await on.close();
    }
  });

  for (const command of ["uninstall --keep-state", "install --force"] as const) {
    it(`a link at body.log stops ${command} after the restart, with nothing changed`, () =>
      withMachine(async (on) => {
        assert.equal((await on.run(installOf(on))).code, 0);
        if (command === "install --force") await keepState(on);
        else {
          // This run stops the service and does not look into the state.
          assert.equal((await on.run(KEEP)).code, 3010);
          on.power.restart();
        }
        const elsewhere = join(on.root, "elsewhere");
        mkdirSync(elsewhere);
        // A junction needs no right that only some accounts have.
        symlinkSync(elsewhere, join(on.state, "body.log"), "junction");
        const was = [on.account.enabled, on.task.there, existsSync(on.codeDir)];
        const said = await on.run(command === "install --force" ? installOf(on, true) : KEEP);
        assert.equal(said.code, 78, said.err);
        assert.equal(said.err.includes(`refusing: ${join(on.state, "body.log")} is a reparse point. Move it, then run the same command`), true, said.err);
        assert.deepEqual([on.account.enabled, on.task.there, existsSync(on.codeDir)], was);
        assert.equal(lstatSync(join(on.state, "body.log")).isSymbolicLink(), true);
      }));
  }

  it("the earlier settings of several forms, and a change of verax.env while the copy is made", { timeout: 180_000 }, () =>
    withMachine(async (on) => {
      await keptNow(on);
      const env = join(on.state, "verax.env");
      const start = on.picture();
      const forms: [string, string][] = [
        ["empty", ""],
        ["comments", `# kept\r\n${readFileSync(env, "utf8").replaceAll("\n", "\r\n")}`],
        ["unknown", `not a setting\n${readFileSync(env, "utf8")}`],
        ["same", readFileSync(env, "utf8")],
      ];
      for (const [name, text] of forms) {
        await on.putBack(start);
        writeFileSync(env, text);
        const before = readFileSync(env);
        on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
        const said = await on.run(installOf(on, true));
        assert.equal(said.code, 1, `${name}: ${said.err}`);
        const copy = copiesIn(on);
        assert.equal(copy.length, 1, `${name}: ${copy.join(",")}`);
        assert.equal(readFileSync(copy[0]!).equals(before), true, name);
      }

      await on.putBack(start);
      writeFileSync(env, Buffer.from([0xff, 0xfe, 0x00]));
      const bad = await on.run(installOf(on, true));
      assert.notEqual(bad.code, 0, bad.err);
      assert.deepEqual(copiesIn(on), []);
      assert.equal(readFileSync(env).equals(Buffer.from([0xff, 0xfe, 0x00])), true);

      await on.putBack(start);
      const judged = readFileSync(env);
      const { openSync: open, readFileSync: read } = fs;
      const envFd = new Set<number>();
      let prepared = 0;
      Object.assign(fs, {
        openSync: (...args: Parameters<typeof open>) => {
          const fd = open(...args);
          if (String(args[0]).replaceAll("\\", "/").endsWith("/verax.env")) envFd.add(fd);
          return fd;
        },
        readFileSync: (...args: Parameters<typeof read>) => {
          const got = read(...args);
          if ((typeof args[0] === "number" && envFd.has(args[0])) || String(args[0]).replaceAll("\\", "/").endsWith("/verax.env")) {
            prepared += 1;
            if (prepared === 1) writeFileSync(env, "VERAX_BIND=127.0.0.1:8\n");
          }
          return got;
        },
      });
      syncBuiltinESMExports();
      try {
        const between = await on.run(installOf(on, true));
        assert.equal(between.code, 1, between.err);
        assert.equal(between.err.includes("was changed while this install ran"), true, between.err);
        assert.equal(between.err.includes("It is not taken back."), false, between.err);
        assert.equal(readFileSync(env, "utf8"), "VERAX_BIND=127.0.0.1:8\n");
        assert.deepEqual(copiesIn(on), []);
        assert.equal(prepared > 0, true, "verax.env was not read");
      } finally {
        Object.assign(fs, { openSync: open, readFileSync: read });
        syncBuiltinESMExports();
      }
      await on.putBack(start);
      writeFileSync(env, judged);

      const stood = readFileSync(env);
      const { writeFileSync: write } = fs;
      let changedOnce = false;
      Object.assign(fs, {
        writeFileSync: (...args: Parameters<typeof write>) => {
          if (!changedOnce && String(args[0]).includes("verax.env.before-") && String(args[0]).includes(".tmp")) {
            changedOnce = true;
            write(env, "VERAX_BIND=127.0.0.1:1\n");
          }
          return write(...args);
        },
      });
      syncBuiltinESMExports();
      try {
        const changed = await on.run(installOf(on, true));
        assert.equal(changed.code, 1, changed.err);
        assert.equal(changed.err.includes("was changed while this install ran"), true, changed.err);
        assert.equal(changed.err.includes("It is not taken back."), false, changed.err);
        assert.equal(readFileSync(env, "utf8"), "VERAX_BIND=127.0.0.1:1\n");
        assert.equal(changedOnce, true, "the copy was not begun");
        const left = copiesIn(on);
        assert.equal(left.length, 1, left.join(","));
        assert.equal(changed.err.includes(`The settings from before are in ${left[0]}.`), true, changed.err);
      } finally {
        Object.assign(fs, { writeFileSync: write });
        syncBuiltinESMExports();
      }
      await on.putBack(start);
      writeFileSync(env, stood);

      const { openSync: openFile } = fs;
      let named = false;
      Object.assign(fs, {
        openSync: (...args: Parameters<typeof openFile>) => {
          const fd = openFile(...args);
          if (!named && String(args[0]).includes("verax.env.before-") && !String(args[0]).includes(".tmp")) {
            named = true;
            writeFileSync(env, "VERAX_BIND=127.0.0.1:2\n");
          }
          return fd;
        },
      });
      syncBuiltinESMExports();
      try {
        const later = await on.run(installOf(on, true));
        assert.equal(later.code, 1, later.err);
        assert.equal(later.err.includes("was changed while this install ran"), true, later.err);
        assert.equal(readFileSync(env, "utf8"), "VERAX_BIND=127.0.0.1:2\n");
        assert.equal(named, true, "the copy did not get its name");
        const left = copiesIn(on);
        assert.equal(left.length, 1, left.join(","));
        assert.equal(later.err.includes(`The settings from before are in ${left[0]}.`), true, later.err);
      } finally {
        Object.assign(fs, { openSync: openFile });
        syncBuiltinESMExports();
      }
    }));

  it("a cut and an error at each write of the copy keeps the earlier text", { timeout: CUTS_MS }, () =>
    withMachine(async (on) => {
      await keptNow(on);
      const env = join(on.state, "verax.env");
      const before = readFileSync(env);
      const picture = on.picture();
      const kinds = ["write", "rename", "flush", "remove"] as const;
      let cuts = 0;
      const earlierKept = (): void => {
        const envNow = existsSync(env) ? readFileSync(env) : Buffer.alloc(0);
        const copies = copiesIn(on).filter((file) => existsSync(file) && lstatSync(file).isFile());
        const held = envNow.equals(before) || copies.some((file) => readFileSync(file).equals(before));
        assert.equal(held, true, `earlier text lost; copies ${copies.join(",")}`);
      };
      for (const kind of kinds) {
        await on.putBack(picture);
        const held = {
          writeFileSync: fs.writeFileSync,
          renameSync: fs.renameSync,
          fsyncSync: fs.fsyncSync,
          openSync: fs.openSync,
          rmSync: fs.rmSync,
          unlinkSync: fs.unlinkSync,
        };
        const hit = (at: string): boolean => at.includes("verax.env.before-");
        const copyFd = new Set<number>();
        Object.assign(fs, {
          writeFileSync: (...args: Parameters<typeof held.writeFileSync>) => {
            if (kind === "write" && hit(String(args[0]))) throw Object.assign(new Error("copy write failed"), { code: "EIO" });
            return held.writeFileSync(...args);
          },
          renameSync: (...args: Parameters<typeof held.renameSync>) => {
            if (kind === "rename" && (hit(String(args[0])) || hit(String(args[1])))) throw Object.assign(new Error("copy rename failed"), { code: "EIO" });
            return held.renameSync(...args);
          },
          openSync: (...args: Parameters<typeof held.openSync>) => {
            const fd = held.openSync(...args);
            if (hit(String(args[0]))) copyFd.add(fd);
            return fd;
          },
          fsyncSync: (...args: Parameters<typeof held.fsyncSync>) => {
            if (kind === "flush" && copyFd.has(args[0] as number)) throw Object.assign(new Error("copy flush failed"), { code: "EIO" });
            return held.fsyncSync(...args);
          },
          rmSync: (...args: Parameters<typeof held.rmSync>) => {
            if (kind === "remove" && hit(String(args[0])) && !String(args[0]).includes(".tmp")) throw Object.assign(new Error("copy remove failed"), { code: "EIO" });
            return held.rmSync(...args);
          },
          unlinkSync: (...args: Parameters<typeof held.unlinkSync>) => {
            if (kind === "remove" && hit(String(args[0])) && !String(args[0]).includes(".tmp")) throw Object.assign(new Error("copy remove failed"), { code: "EIO" });
            return held.unlinkSync(...args);
          },
        });
        syncBuiltinESMExports();
        try {
          const said = await on.run(installOf(on, true));
          cuts += 1;
          earlierKept();
          if (kind === "remove") {
            assert.equal(said.code, 0, said.err);
            assert.equal(copiesIn(on).length > 0, true, said.err);
            assert.equal(said.err.includes("The settings from before are in"), true, said.err);
          } else {
            assert.equal(said.code, 1, `${kind}: ${said.err}`);
            assert.equal(said.err.includes("It is not taken back."), false, said.err);
            if (said.err.includes("The settings from before are in") || copiesIn(on).length > 0) {
              assert.equal(copiesIn(on).some((file) => said.err.includes(file)), true, said.err);
            }
          }
        } finally {
          Object.assign(fs, held);
          syncBuiltinESMExports();
        }
      }
      assert.equal(cuts, kinds.length);
    }));

  it("the copy stays when the bytes after the taking back are other, unread, or saved by somebody", { timeout: 180_000 }, () =>
    withMachine(async (on) => {
      await keptNow(on);
      const env = join(on.state, "verax.env");
      const before = readFileSync(env);
      const picture = on.picture();

      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "before" });
      const taken = await on.run(installOf(on, true));
      assert.equal(taken.code, 1, taken.err);
      assert.equal(taken.err.includes("It is not taken back."), false, taken.err);
      assert.equal(readFileSync(env).equals(before), true);
      assert.deepEqual(copiesIn(on), []);

      await on.putBack(picture);
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "before" });
      const saved = await on.run(installOf(on, true), {
        fails: () => {
          if (copiesIn(on).length > 0) writeFileSync(env, "VERAX_BIND=127.0.0.1:9\n");
          return false;
        },
      });
      assert.equal(saved.code, 1, saved.err);
      assert.equal(saved.err.includes("It is not taken back."), false, saved.err);
      const left = copiesIn(on);
      assert.equal(left.length, 1, `${left.join(",")} ${saved.err}`);
      assert.equal(saved.err.includes(`The settings from before are in ${left[0]}.`), true, saved.err);
      assert.equal(readFileSync(left[0]!).equals(before), true);

      await on.putBack(picture);
      const { openSync: open } = fs;
      let opens = 0;
      Object.assign(fs, {
        openSync: (...args: Parameters<typeof open>) => {
          if (String(args[0]).replaceAll("\\", "/").endsWith("/verax.env")) {
            opens += 1;
            if (opens >= 10) throw Object.assign(new Error("EIO: verax.env"), { code: "EIO" });
          }
          return open(...args);
        },
      });
      syncBuiltinESMExports();
      try {
        on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "before" });
        const unread = await on.run(installOf(on, true));
        assert.equal(unread.code, 1, unread.err);
        const copies = copiesIn(on);
        assert.equal(copies.length, 1, `${copies.join(",")} ${unread.err}`);
        assert.equal(unread.err.includes(`The settings from before are in ${copies[0]}.`), true, unread.err);
      } finally {
        Object.assign(fs, { openSync: open });
        syncBuiltinESMExports();
      }
    }));

  it("before the enabling all is as in 0.14.0: taken back, the same code", () =>
    withMachine(async (on) => {
      const argv = installOf(on);
      const picture = on.picture();
      for (const command of ["--omit=dev", "signatures", "New-LocalUser"]) {
        await on.putBack(picture);
        const said = await on.run(argv, { fails: (one) => one.includes(command) });
        assert.notEqual(said.code, 0, said.err);
        assert.equal(said.err.includes("It is not taken back."), false, said.err);
        assert.equal(said.err.includes(WROTE_ENV), false, said.err);
        assert.equal(on.account.exists, false, command);
        assert.equal(existsSync(on.codeDir), false, command);
      }
      await on.putBack(picture);
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "before" });
      const record = await on.run(argv);
      assert.equal(record.code, 1, record.err);
      assert.equal(record.err.includes("It is not taken back."), false, record.err);
      assert.equal(on.account.exists, false);
    }));
});

describe("linux and macos install fails as on the base", () => {
  it("the health report reads the end of body.log on Linux and macOS, and on Windows names it only", () => {
    const state = mkdtempSync(join(tmpdir(), "verax-health-report-"));
    try {
      const report = (platform: NodeJS.Platform): string => {
        const err: string[] = [];
        reportHealthTimeout(platform, state, 8080, () => ({ status: 1, stdout: "", stderr: "" }), {
          stdout: { write: (text: string) => err.push(text) },
          stderr: { write: (text: string) => err.push(text) },
        });
        return err.join("");
      };
      for (const platform of ["linux", "darwin"] as const) assert.match(report(platform), /^body\.log missing: .+body\.log$/m, platform);
      writeFileSync(join(state, "body.log"), `${Array.from({ length: 70 }, (_, n) => `line ${n + 1} of the log`).join("\n")}\n`);
      for (const platform of ["linux", "darwin"] as const) {
        const said = report(platform);
        assert.deepEqual([said.includes("line 70 of the log\n"), said.includes("line 11 of the log\n"), said.includes("line 10 of the log\n")], [true, true, false], `${platform}: ${said}`);
        assert.equal(said.includes("The log of the service is"), false, `${platform}: ${said}`);
      }
      const windows = report("win32");
      assert.equal(windows.includes(`The log of the service is ${win32.join(state, "body.log")}.\n`), true, windows);
      assert.equal(windows.includes("of the log"), false, windows);
      assert.equal(windows.includes("body.log missing"), false, windows);
    } finally {
      gone(state);
    }
  });

  for (const platform of ["linux", "darwin"] as const) {
    it(`${platform}: a failure at a step keeps the words and the code of a taking back`, { timeout: 120_000 }, async (t) => {
      const node = standInNode();
      if (node === undefined) {
        t.skip("no root-owned binary to stand in for Node");
        return;
      }
      const on = await machine(platform, node, false);
      try {
        const refused = { status: 1, stdout: "", stderr: "not now\n" };
        for (const halt of [platform === "darwin" ? "-create /Users/" : "useradd", "ask for health"]) {
          on.before((step) => (step.includes(halt) || step === halt ? refused : null));
          const said = await on.run("install", "--port", String(on.port), "--no-panel");
          on.before();
          assert.notEqual(said.code, 0, `${halt}: ${said.err}`);
          assert.equal(said.err.includes("It is not taken back."), false, `${halt}: ${said.err}`);
          assert.equal(said.err.includes("The log of the service is"), false, `${halt}: ${said.err}`);
          assert.equal(said.err.includes(WROTE_ENV), false, `${halt}: ${said.err}`);
          assert.equal(existsSync(on.code), false, `${halt}: ${said.err}`);
        }
      } finally {
        on.close();
      }
    });
  }
});
