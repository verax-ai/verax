// Every line that 0.14.1 prints to be run, and two texts of the screen: the refusal for a standing
// code directory, and the port of the panel at the last look.
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { describe, it } from "node:test";

import { psQuoted } from "../packages/body/src/connect-text.ts";
import { DEFAULT_PANEL_PORT } from "../packages/body/src/env-upgrade.ts";
import { loopbackPortFree, parseInstallArgs, parseUninstallArgs } from "../packages/body/src/install.ts";
import { ipv6LoopbackPortFree } from "../packages/body/src/loopback.ts";
import { heldLock } from "./install-machine.ts";
import { type Fake, installed, SWITCHED_OFF, type SwitchedOff, uninstalled, windowsInstall } from "./install-windows.ts";
import { freePort } from "./loopback-ports.ts";

const ON_WINDOWS = process.platform !== "win32" && "needs Windows";
const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const CLI = '& "$env:ProgramFiles\\verax-cli\\verax.cmd"';
const KEEP = ["uninstall", "--keep-state"];
const ORDER_FAIL = "Save the two lines below. Run the first one, and when it asks for it restart Windows and run it again, until it ends without an error. Only then run the second.";
const ORDER_STAND = "Save both lines first. Run the first one, and when it asks for it restart Windows and run it again, until it ends without an error. Only then run the second.";
const AGAIN = "If its install did not end well, or to install it again:";
const PANEL_BUSY = (port: number): string =>
  `To have the panel at this port, free it and add --panel-port ${port} to the same line. To give it another one:`;
const SET_LOCAL_USER = "Set-LocalUser -Name verax-svc -Description 'Verax body service account'";
const WORDS = [
  "@sample",
  "a,b",
  "a=b",
  "+x",
  "--x.y",
  "--x:y",
  "-x.y",
  "--days",
  "a%b",
  "a;b",
  "$x",
  "it's x",
  "C:\\a b\\p",
  "C:\\a.b-c_d\\p",
  "/delete",
  "https://localhost:9443",
  "{x}",
  "#x",
  "~x",
  "a#b",
  "(x)",
] as const;

async function withMachine(body: (on: Fake) => Promise<void> | void, opts: { panel?: boolean } = {}): Promise<void> {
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
const installOf = (on: Fake, extra: string[] = []): string[] => ["install", "--port", String(on.port), "--no-panel", ...extra];
const panelOf = (on: Fake, extra: string[] = []): string[] => ["install", "--port", String(on.port), ...extra];
const markerOf = (on: Fake): string => join(dirname(on.state), "install.json");
const toolsOf = (on: Fake, run: number): string[] => on.notes.filter((note) => note.run === run && note.kind === "tool").map((note) => note.op);

async function installedOk(on: Fake, argv: string[]): Promise<void> {
  const said = await installed(on, argv);
  assert.equal(said.code, 0, said.err);
}

async function kept(on: Fake, argv = installOf(on)): Promise<void> {
  await installedOk(on, argv);
  const down = await uninstalled(on, KEEP);
  assert.equal(down.code, 0, down.err);
}

async function cleaned(on: Fake): Promise<void> {
  if (!existsSync(on.codeDir) && !on.account.exists && !existsSync(on.state)) return;
  const down = await uninstalled(on, ["uninstall"]);
  if (down.code === 3010) {
    on.power.restart();
    assert.equal((await on.run(["uninstall"])).code, 0, "clean");
  } else assert.equal(down.code, 0, down.err);
  if (on.account.exists) on.accounts.remove();
}

function standing(on: Fake, opts: { version?: string; source?: string } = {}): void {
  const file = markerOf(on);
  const marker = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
  if (opts.version !== undefined) marker.version = opts.version;
  if (opts.source !== undefined) marker.source = opts.source;
  writeFileSync(file, `${JSON.stringify(marker)}\n`);
}

function printedOf(err: string): string[] {
  return err.split(/\r?\n/).filter((line) => line.startsWith("Run: ") || line.startsWith(`${CLI} `));
}

function commandOf(line: string): string {
  return line.startsWith("Run: ") ? line.slice(5) : line;
}

function shim(): { files: string; dir: string } {
  const files = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-lines-")));
  const dir = join(files, "verax-cli");
  mkdirSync(dir);
  writeFileSync(join(dir, "program.js"), 'require("fs").appendFileSync(process.env.VERAX_WORDS, JSON.stringify(process.argv.slice(2)) + "\\n");');
  writeFileSync(
    join(dir, "verax.cmd"),
    [
      "@ECHO off",
      "GOTO start",
      ":find_dp0",
      "SET dp0=%~dp0",
      "EXIT /b",
      ":start",
      "SETLOCAL",
      "CALL :find_dp0",
      "",
      'IF EXIST "%dp0%\\node.exe" (',
      '  SET "_prog=%dp0%\\node.exe"',
      ") ELSE (",
      '  SET "_prog=node"',
      ")",
      "",
      'endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & set PATHEXT=%PATHEXT:;.JS;=;% & "%_prog%"  "%dp0%\\program.js" %*',
      "",
    ].join("\r\n"),
  );
  return { files, dir };
}

function powerShell(script: string, cwd: string): string {
  const ran = spawnSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], {
    cwd,
    encoding: "utf8",
    windowsHide: true,
  });
  assert.equal(ran.status, 0, `${ran.stdout}${ran.stderr}`);
  return ran.stdout;
}
const ps = psQuoted;

function handed(lines: readonly string[], cwd: string, files: string): string[][] {
  const words = join(files, "verax-cli", `words-${process.hrtime.bigint()}.txt`);
  writeFileSync(words, "");
  powerShell([`$env:ProgramFiles = ${ps(files)}`, `$env:VERAX_WORDS = ${ps(words)}`, ...lines.map(commandOf)].join("\n"), cwd);
  const text = readFileSync(words, "utf8").trim();
  return text === "" ? [] : text.split(/\r?\n/).map((one) => JSON.parse(one) as string[]);
}

function hashesOf(dir: string): string[] {
  return readdirSync(dir)
    .filter((name) => name.endsWith(".tgz"))
    .map((name) => createHash("sha256").update(readFileSync(join(dir, name))).digest("hex"))
    .sort();
}

function parserTakes(words: string[]): void {
  if (words[0] === "install") {
    const parsed = parseInstallArgs(words);
    assert.equal("error" in parsed, false, JSON.stringify(parsed));
    return;
  }
  if (words[0] === "uninstall") {
    const parsed = parseUninstallArgs(words);
    assert.equal("error" in parsed, false, JSON.stringify(parsed));
    return;
  }
  assert.fail(`no parser for ${words[0]}`);
}

function quoted(word: string): string {
  return /^(?:--?[A-Za-z][\w-]*|[\w/][\w./:\\-]*)$/.test(word) ? word : psQuoted(word);
}

async function firstOpenPanelPort(taken: readonly number[] = []): Promise<number> {
  for (let port = DEFAULT_PANEL_PORT; port <= 65535; port += 1) {
    if (taken.includes(port)) continue;
    if ((await loopbackPortFree(port)) && (await ipv6LoopbackPortFree(port))) return port;
  }
  throw new Error("no free panel port");
}

async function throughShell(lines: readonly string[], want: readonly (readonly string[])[]): Promise<string[][]> {
  const { files } = shim();
  const other = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-from-")));
  try {
    const got = handed(lines, other, files);
    assert.deepEqual(got, want);
    for (const words of got) parserTakes(words);
    return got;
  } finally {
    gone(files);
    gone(other);
  }
}

describe("the words of a line, each between two others", { skip: ON_WINDOWS }, () => {
  it("arrives as one word and unchanged", () => {
    const { files } = shim();
    const other = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-from-")));
    try {
      const lines = WORDS.map((word) => `${CLI} install left ${quoted(word)} right`);
      const got = handed(lines, other, files);
      assert.deepEqual(
        got,
        WORDS.map((word) => ["install", "left", word, "right"]),
      );
    } finally {
      gone(files);
      gone(other);
    }
  });

  it("the parser takes no value that begins with -", () => {
    assert.deepEqual(parseInstallArgs(["install", "--from-tarballs", "-x"]), { error: "--from-tarballs needs a directory" });
    assert.equal("error" in parseUninstallArgs(["uninstall", "--unused", "-x"]), true);
  });
});

describe("every printed line is run", { skip: ON_WINDOWS }, () => {
  it("the same line of each restart, with the flags of the screen", { timeout: 180_000 }, () =>
    withMachine(async (on) => {
      const packs = join(on.root, "packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "pack-one");
      const door = `http://localhost:${await freePort(on.port, on.panelPort)}`;
      const cases: { start: string[]; argv: string[]; want: string[] }[] = [
        { start: installOf(on), argv: KEEP, want: ["uninstall", "--keep-state"] },
        { start: installOf(on), argv: ["uninstall"], want: ["uninstall"] },
        { start: installOf(on), argv: ["uninstall", "--keep-state", "--force", "--unused", "sample"], want: ["uninstall", "--keep-state", "--force", "--unused", "sample"] },
        { start: installOf(on), argv: ["uninstall", "--keep-state", "--force", "--unused", "@sample"], want: ["uninstall", "--keep-state", "--force", "--unused", "@sample"] },
        { start: installOf(on), argv: ["install", "--force", "--port", String(on.port), "--no-panel"], want: ["install", "--force", "--port", String(on.port), "--no-panel"] },
        { start: installOf(on), argv: ["install", "--force", "--port", String(on.port), "--no-panel", "--days", "7"], want: ["install", "--force", "--port", String(on.port), "--no-panel", "--days", "7"] },
        { start: installOf(on), argv: ["install", "--force", "--port", String(on.port), "--no-panel", "--days", "90"], want: ["install", "--force", "--port", String(on.port), "--no-panel", "--days", "90"] },
        { start: installOf(on), argv: ["install", "--force", "--port", String(on.port), "--no-panel", "--days", "30"], want: ["install", "--force", "--port", String(on.port), "--no-panel", "--days", "30"] },
        {
          start: installOf(on),
          argv: ["install", "--force", "--port", String(on.port), "--panel-port", String(on.panelPort)],
          want: ["install", "--force", "--port", String(on.port), "--panel-port", String(on.panelPort)],
        },
        {
          start: installOf(on, ["--from-tarballs", packs]),
          argv: ["install", "--force", "--port", String(on.port), "--no-panel", "--from-tarballs", packs],
          want: ["install", "--force", "--port", String(on.port), "--no-panel", "--from-tarballs", resolve(packs)],
        },
        {
          start: installOf(on),
          argv: ["install", "--force", "--port", String(on.port), "--no-panel", "--operator-door", door],
          want: ["install", "--force", "--port", String(on.port), "--no-panel", "--operator-door", door],
        },
      ];
      for (const { start, argv, want } of cases) {
        await installedOk(on, start);
        if (argv[0] === "install") {
          const down = await uninstalled(on, KEEP);
          assert.equal(down.code, 0, down.err);
          // A kept state of 0.14.0: the account is enabled and K is gone, so the next install asks for a restart.
          assert.equal(on.registry.remove("K").ok, true);
          assert.equal(on.accounts.enable().status, 0);
          on.power.restart();
        }
        const said = await on.run(argv);
        assert.equal(said.code, 3010, `${argv.join(" ")}: ${said.err}`);
        const line = said.err.slice(said.err.lastIndexOf("Run: ")).trimEnd();
        assert.equal(said.err.endsWith(`${line}\n`), true, said.err);
        assert.equal(line.startsWith("Run: "), true, said.err);
        const [got] = await throughShell([line], [want]);
        if (want.includes("--from-tarballs")) {
          const dir = got![got!.indexOf("--from-tarballs") + 1]!;
          assert.deepEqual(hashesOf(dir), hashesOf(packs));
        }
        on.power.restart();
        const then = await on.run(argv);
        assert.equal(then.code, 0, then.err);
        await cleaned(on);
      }
    }));

  it("a busy lock, a relative --from-tarballs with a blank and an apostrophe, also before that directory is looked at", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      const packs = join(on.root, "it's packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "pack-two");
      const typed = relative(process.cwd(), packs);
      const argv = ["install", "--from-tarballs", typed, "--port", String(on.port), "--no-panel"];
      const lock = join(on.files, "verax-command-6f0c1be2a94d7358.lock");
      const looked = (run: number): boolean => on.notes.some((note) => note.run === run && String(note.path ?? "").includes("it's packs"));
      let inner: Promise<{ code: number; err: string; run: number }> | undefined;
      let started!: () => void;
      let nested = 0;
      const ready = new Promise<void>((resolveReady) => {
        started = resolveReady;
      });
      const first = on.run(installOf(on), {
        seen: (_, when) => {
          if (when !== "before" || inner !== undefined || !heldLock(lock)) return;
          nested += 1;
          inner = on.run(argv, { portFree: async () => true });
          started();
        },
      });
      await ready;
      assert.equal(nested, 1);
      const busy = await inner!;
      assert.equal(busy.code, 75, busy.err);
      assert.equal(looked(busy.run), false, "the lock was refused after that directory was looked at");
      const line = busy.err.slice(busy.err.lastIndexOf("Run: ")).trimEnd();
      const [got] = await throughShell([line], [["install", "--from-tarballs", resolve(typed), "--port", String(on.port), "--no-panel"]]);
      assert.deepEqual(hashesOf(got![got!.indexOf("--from-tarballs") + 1]!), hashesOf(packs));
      const startedInstall = await first;
      assert.equal(startedInstall.code, 0, startedInstall.err);
      await cleaned(on);

      mkdirSync(join(on.files, "verax-command-6f0c1be2a94d7358.lock"));
      const taken = await on.run(argv, { portFree: async () => true });
      assert.equal(taken.code, 1, taken.err);
      assert.equal(looked(taken.run), false, "the taken lock name was refused after that directory was looked at");
      const takenLine = taken.err.slice(taken.err.lastIndexOf("Run: ")).trimEnd();
      await throughShell([takenLine], [["install", "--from-tarballs", resolve(typed), "--port", String(on.port), "--no-panel"]]);
      gone(join(on.files, "verax-command-6f0c1be2a94d7358.lock"));
    }));

  it("the Set-LocalUser line is parsed by PowerShell and touches no account of this computer", () => {
    const script = [
      "$ErrorActionPreference = 'Stop'",
      `$ast = [System.Management.Automation.Language.Parser]::ParseInput(${ps(SET_LOCAL_USER)}, [ref]$null, [ref]$null)`,
      "$cmd = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) | Select-Object -First 1",
      "$cmd.GetCommandName()",
      "$cmd.CommandElements | ForEach-Object { $_.Extent.Text }",
      "function Set-LocalUser {",
      "  param($Name, $Description)",
      "  [pscustomobject]@{ Name = $Name; Description = $Description } | ConvertTo-Json -Compress",
      "}",
      SET_LOCAL_USER,
    ].join("\n");
    const said = powerShell(script, tmpdir()).trim().split(/\r?\n/);
    assert.equal(said[0], "Set-LocalUser");
    assert.equal(said.includes("-Name"), true, said.join("|"));
    assert.equal(said.includes("verax-svc"), true, said.join("|"));
    assert.equal(said.includes("-Description"), true, said.join("|"));
    const last = JSON.parse(said.at(-1)!) as { Name: string; Description: string };
    assert.deepEqual(last, { Name: "verax-svc", Description: "Verax body service account" });
  });

  it("the two lines of a failed install, with each flag of the screen", { timeout: 180_000 }, () =>
    withMachine(async (on) => {
      const packs = join(on.root, "packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "pack-three");
      const door = `http://localhost:${await freePort(on.port, on.panelPort)}`;
      const cases: { argv: string[]; second: string[] }[] = [
        { argv: installOf(on), second: ["install", "--force", "--port", String(on.port), "--no-panel"] },
        { argv: installOf(on, ["--days", "7"]), second: ["install", "--force", "--port", String(on.port), "--days", "7", "--no-panel"] },
        { argv: installOf(on, ["--days", "90"]), second: ["install", "--force", "--port", String(on.port), "--days", "90", "--no-panel"] },
        { argv: installOf(on, ["--days", "30"]), second: ["install", "--force", "--port", String(on.port), "--days", "30", "--no-panel"] },
        { argv: ["install", "--force", "--port", String(on.port), "--no-panel"], second: ["install", "--force", "--port", String(on.port), "--no-panel"] },
        { argv: panelOf(on, ["--panel-port", String(on.panelPort)]), second: ["install", "--force", "--port", String(on.port), "--panel-port", String(on.panelPort)] },
        {
          argv: installOf(on, ["--from-tarballs", packs]),
          second: ["install", "--force", "--port", String(on.port), "--from-tarballs", resolve(packs), "--no-panel"],
        },
        {
          argv: installOf(on, ["--operator-door", door]),
          second: ["install", "--force", "--port", String(on.port), "--operator-door", door, "--no-panel"],
        },
      ];
      for (const { argv, second } of cases) {
        on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
        const failed = await on.run(argv);
        assert.equal(failed.code, 1, failed.err);
        const lines = printedOf(failed.err);
        assert.equal(lines.length, 2, failed.err);
        assert.equal(failed.err.includes(ORDER_FAIL), true, failed.err);
        const got = await throughShell(lines, [KEEP, second]);
        if (argv.includes("--from-tarballs")) {
          const dir = got[1]![got[1]!.indexOf("--from-tarballs") + 1]!;
          assert.deepEqual(hashesOf(dir), hashesOf(packs));
        }
        const first = await uninstalled(on, got[0]!);
        assert.equal(first.code, 0, first.err);
        const then = await installed(on, got[1]!);
        assert.equal(then.code, 0, then.err);
        await cleaned(on);
      }
    }));
});

describe("a standing code directory", { skip: ON_WINDOWS }, () => {
  const sameText = (on: Fake, second: string, more: string[] = []): string =>
    [
      `refusing: ${on.codeDir} already exists. To upgrade, run verax uninstall --keep-state first`,
      "installed 0.14.0",
      "this command 0.14.0",
      AGAIN,
      `${CLI} uninstall --keep-state`,
      second,
      ORDER_STAND,
      ...more,
      "The service stops between these two lines.",
      "Records, rules, passkeys, and settings stay.",
      "Agents that use the local token reconnect with the new token.",
      "",
    ].join("\n");

  async function twoLinesEndWell(on: Fake, err: string): Promise<void> {
    const lines = printedOf(err);
    assert.equal(lines.length >= 2, true, err);
    const got = await throughShell(lines.slice(0, 2), [
      ["uninstall", "--keep-state"],
      ["install", "--force", "--port", String(on.port), "--no-panel"],
    ]);
    const first = await uninstalled(on, got[0]!);
    assert.equal(first.code, 0, first.err);
    const then = await installed(on, got[1]!);
    assert.equal(then.code, 0, then.err);
  }

  it("a healthy install: the whole text, and the two lines end with 0", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      await installedOk(on, installOf(on));
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, sameText(on, `${CLI} install --force --port ${on.port} --no-panel`), said.err);
      assert.equal(said.err.includes("upgrade is not needed"), false);
      assert.equal(said.err.includes("To reinstall:"), false);
      assert.equal(said.err.includes("Run: "), false);
      await twoLinesEndWell(on, said.err);
    }));

  it("a failed install, then the same line: the order, and the two lines end with 0", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
      const failed = await on.run(installOf(on));
      assert.equal(failed.code, 1, failed.err);
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, sameText(on, `${CLI} install --force --port ${on.port} --no-panel`), said.err);
      await twoLinesEndWell(on, said.err);
    }));

  it("an install that was killed at the enabling, then the same line", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      let enable = -1;
      const probe = await on.run(installOf(on), {
        seen: (n, when) => {
          if (when !== "after") return;
          const last = [...on.notes].reverse().find((note) => note.kind === "tool");
          if (last?.op === "account-enable") enable = n;
        },
      });
      assert.equal(probe.code, 0, probe.err);
      assert.ok(enable >= 0, toolsOf(on, probe.run).join(","));
      await cleaned(on);
      assert.equal(existsSync(on.codeDir), false);
      assert.equal(existsSync(on.state), false);
      assert.equal(on.account.exists, false);
      let cuts = 0;
      try {
        await on.run(installOf(on), {
          cutAt: {
            call: enable,
            after: true,
            event: () => {
              cuts += 1;
            },
          },
        });
        assert.fail("the enabling was not cut");
      } catch (err) {
        assert.equal((err as Error).message, SWITCHED_OFF);
        assert.equal((err as SwitchedOff).err.includes("Run: "), false);
      }
      assert.equal(cuts, 1);
      on.power.restart();
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err.includes(AGAIN), true, said.err);
      assert.equal(said.err.includes(ORDER_STAND), true, said.err);
      const lines = printedOf(said.err);
      const got = await throughShell(lines.slice(0, 2), [
        ["uninstall", "--keep-state"],
        ["install", "--force", "--port", String(on.port), "--no-panel"],
      ]);
      const first = await uninstalled(on, got[0]!);
      assert.equal(first.code, 0, first.err);
      const then = await installed(on, got[1]!);
      assert.equal(then.code, 0, then.err);
    }));

  it("one of an older version: To upgrade, and the order", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      await installedOk(on, installOf(on));
      standing(on, { version: "0.13.1" });
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(
        said.err,
        [
          `refusing: ${on.codeDir} already exists. To upgrade, run verax uninstall --keep-state first`,
          "installed 0.13.1",
          "this command 0.14.0",
          "To upgrade:",
          `${CLI} uninstall --keep-state`,
          `${CLI} install --force --port ${on.port} --no-panel`,
          ORDER_STAND,
          "The service stops between these two lines.",
          "Records, rules, passkeys, and settings stay.",
          "Agents that use the local token reconnect with the new token.",
          "",
        ].join("\n"),
        said.err,
      );
      await twoLinesEndWell(on, said.err);
    }));

  it("one from packages: the word about packages stays behind the order", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      const packs = join(on.root, "packs");
      mkdirSync(packs);
      writeFileSync(join(packs, "verax-ai-body-0.14.0.tgz"), "pack-four");
      await installedOk(on, installOf(on, ["--from-tarballs", packs]));
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(
        said.err,
        sameText(on, `${CLI} install --force --port ${on.port} --no-panel`, ["this install was made from tarballs; add --from-tarballs"]),
        said.err,
      );
    }));

  it("a relative --from-tarballs has its full path", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      await installedOk(on, installOf(on));
      const said = await on.run(["install", "--port", String(on.port), "--no-panel", "--from-tarballs", "packs"]);
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err.includes(`--from-tarballs ${resolve("packs")}`), true, said.err);
    }));

  it("a newer version: the text of today, which has no line to run", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      await installedOk(on, installOf(on));
      standing(on, { version: "0.15.0" });
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, `refusing: ${on.codeDir} already exists\ninstalled 0.15.0\nthis command 0.14.0\n`);
      assert.deepEqual(printedOf(said.err), []);
    }));

  it("a code directory in which nothing shows an install: word for word as today", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      mkdirSync(on.codeDir, { recursive: true });
      writeFileSync(join(on.codeDir, "readme.txt"), "theirs");
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(
        said.err,
        `refusing: ${on.codeDir} is there already, and nothing in it says that verax install made it. If it is from an install that was stopped, delete it; if it is yours, move it away. Then run the same command\n`,
      );
      assert.equal(said.err.includes(ORDER_STAND), false, said.err);
      assert.deepEqual(printedOf(said.err), []);
    }));

  it("the panel of a shut service: the third line stays, without Run:", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      await installedOk(on, installOf(on));
      const said = await on.run(panelOf(on));
      assert.equal(said.code, 78, said.err);
      const panel = await firstOpenPanelPort([on.port]);
      assert.equal(
        said.err,
        [
          `refusing: ${on.codeDir} already exists. To upgrade, run verax uninstall --keep-state first`,
          "installed 0.14.0",
          "this command 0.14.0",
          AGAIN,
          `${CLI} uninstall --keep-state`,
          `${CLI} install --force --port ${on.port} --panel-port ${panel}`,
          ORDER_STAND,
          "The service stops between these two lines.",
          "Records, rules, passkeys, and settings stay.",
          "Agents that use the local token reconnect with the new token.",
          "",
        ].join("\n"),
        said.err,
      );
      assert.equal(said.err.includes("Run: "), false, said.err);
      const lines = printedOf(said.err);
      assert.equal(lines.length, 2, said.err);
      await throughShell(lines, [
        ["uninstall", "--keep-state"],
        ["install", "--force", "--port", String(on.port), "--panel-port", String(panel)],
      ]);
    }));

  it("the door at localhost: the third line stays, without Run:", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      await installedOk(on, installOf(on));
      const env = join(on.state, "verax.env");
      writeFileSync(env, `${readFileSync(env, "utf8")}VERAX_OPERATOR_DOOR=http://localhost:18788\nVERAX_OPERATOR_BIND=127.0.0.1:18788\n`);
      const said = await on.run(panelOf(on));
      assert.equal(said.code, 78, said.err);
      const panel = await firstOpenPanelPort([on.port, 18788]);
      assert.equal(said.err.includes("The operator door at localhost stays."), true, said.err);
      assert.equal(said.err.includes(`${CLI} install --force --port ${on.port} --panel-port ${panel}`), true, said.err);
      assert.equal(said.err.includes("Run: "), false, said.err);
      const lines = printedOf(said.err);
      assert.equal(lines.length, 3, said.err);
      await throughShell(lines, [
        ["uninstall", "--keep-state"],
        ["install", "--force", "--port", String(on.port)],
        ["install", "--force", "--port", String(on.port), "--panel-port", String(panel)],
      ]);
    }));
});

describe("the port of the panel at the last look", { skip: ON_WINDOWS }, () => {
  it("a port that the failed install had chosen by itself is in use meanwhile", { timeout: 120_000 }, () =>
    withMachine(
      async (on) => {
        on.stopAt({ script: "account-enable", operation: "enable", how: "before" });
        const failed = await on.run(panelOf(on));
        assert.equal(failed.code, 1, failed.err);
        const env = readFileSync(join(on.state, "verax.env"), "utf8");
        const chosen = Number(/VERAX_OPERATOR_PANEL_PORT=(\d+)/.exec(env)?.[1]);
        assert.equal(Number.isInteger(chosen), true, env);
        const down = await uninstalled(on, KEEP);
        assert.equal(down.code, 0, down.err);
        const said = await on.run(["install", "--force", "--port", String(on.port)], { portFree: async (port) => port !== chosen });
        assert.equal(said.code, 78, said.err);
        assert.equal(said.err.startsWith(`port-busy:${chosen}\n${PANEL_BUSY(chosen)}\nRun: `), true, said.err);
        const line = said.err.slice(said.err.lastIndexOf("Run: ")).trimEnd();
        assert.equal(said.err.endsWith(`${line}\n`), true, said.err);
        const free = Number(/--panel-port (\d+)\s*$/.exec(line)?.[1]);
        assert.equal(Number.isInteger(free) && free !== chosen, true, line);
        await throughShell([line], [["install", "--force", "--port", String(on.port), "--panel-port", String(free)]]);
        const opened = await installed(on, ["install", "--force", "--port", String(on.port), "--panel-port", String(chosen)]);
        assert.equal(opened.code, 0, opened.err);
        assert.equal(readFileSync(join(on.state, "verax.env"), "utf8").includes(`VERAX_OPERATOR_PANEL_PORT=${chosen}`), true);
      },
      { panel: true },
    ));

  it("also 65535", { timeout: 120_000 }, () =>
    withMachine(
      async (on) => {
        await installedOk(on, ["install", "--port", String(on.port), "--panel-port", "65535"]);
        await uninstalled(on, KEEP);
        const said = await on.run(["install", "--force", "--port", String(on.port)], { portFree: async (port) => port !== 65535 });
        assert.equal(said.code, 78, said.err);
        assert.equal(said.err.startsWith(`port-busy:65535\n${PANEL_BUSY(65535)}\nRun: `), true, said.err);
      },
      { panel: true },
    ));

  it("one that the person had chosen: both ways stand there", { timeout: 120_000 }, () =>
    withMachine(
      async (on) => {
        await installedOk(on, panelOf(on, ["--panel-port", String(on.panelPort)]));
        await uninstalled(on, KEEP);
        const said = await on.run(["install", "--force", "--port", String(on.port)], { portFree: async (port) => port !== on.panelPort });
        assert.equal(said.code, 78, said.err);
        assert.equal(said.err.includes(PANEL_BUSY(on.panelPort)), true, said.err);
        const opened = await installed(on, ["install", "--force", "--port", String(on.port), "--panel-port", String(on.panelPort)]);
        assert.equal(opened.code, 0, opened.err);
      },
      { panel: true },
    ));

  it("no verax.env before, and the port is taken between the first look and the last", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      let seen = 0;
      const said = await on.run(["install", "--port", String(on.port)], {
        portFree: async (port) => {
          if (port !== DEFAULT_PANEL_PORT) return true;
          seen += 1;
          return seen === 1;
        },
      });
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err.includes(`port-busy:${DEFAULT_PANEL_PORT}`), true, said.err);
      assert.equal(said.err.includes(PANEL_BUSY(DEFAULT_PANEL_PORT)), true, said.err);
      assert.ok(seen >= 2, `the panel port was looked at ${seen} times`);
      const line = said.err.slice(said.err.lastIndexOf("Run: ")).trimEnd();
      await throughShell([line], [["install", "--port", String(on.port), "--panel-port", String(Number(/--panel-port (\d+)\s*$/.exec(line)?.[1]))]]);
      const opened = await installed(on, ["install", "--port", String(on.port), "--panel-port", String(DEFAULT_PANEL_PORT)]);
      assert.equal(opened.code, 0, opened.err);
    }));

  it("--panel-port typed, and the port is taken between the first look and the last: nothing is added", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      let seen = 0;
      const said = await on.run(panelOf(on, ["--panel-port", String(on.panelPort)]), {
        portFree: async (port) => {
          if (port !== on.panelPort) return true;
          seen += 1;
          return seen === 1;
        },
      });
      assert.equal(seen, 2);
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, `port-busy:${on.panelPort}\n`);
    }));

  it("a kept state, no port typed, and the port of the service is taken: nothing is added", { timeout: 120_000 }, () =>
    withMachine(
      async (on) => {
        await installedOk(on, panelOf(on, ["--panel-port", String(on.panelPort)]));
        await uninstalled(on, KEEP);
        const said = await on.run(["install", "--force"], { portFree: async (port) => port !== on.port });
        assert.equal(said.code, 78, said.err);
        assert.equal(said.err, `port-busy:${on.port}\n`);
      },
      { panel: true },
    ));

  it("--panel-port typed, --no-panel typed, none free, the port of the service: nothing is added", { timeout: 120_000 }, () =>
    withMachine(async (on) => {
      const typed = await on.run(panelOf(on, ["--panel-port", String(on.panelPort)]), { portFree: async (port) => port !== on.panelPort });
      assert.equal(typed.code, 78, typed.err);
      assert.equal(typed.err, `port-busy:${on.panelPort}\n`);
      const shut = await on.run(installOf(on), { portFree: async (port) => port !== on.port });
      assert.equal(shut.err, `port-busy:${on.port}\n`);
      const none = await on.run(["install", "--port", String(on.port)], { portFree: async (port) => port === on.port });
      assert.equal(none.code, 78, none.err);
      assert.equal(none.err.includes("To have the panel"), false, none.err);
      const service = await on.run(["install", "--port", String(on.port)], { portFree: async (port) => port !== on.port });
      assert.equal(service.err, `port-busy:${on.port}\n`);
    }));

  it("Windows says the task is on or off: serviceStands, and nothing is added", { timeout: 120_000 }, () =>
    withMachine(
      async (on) => {
        await installedOk(on, panelOf(on, ["--panel-port", String(on.panelPort)]));
        await uninstalled(on, KEEP);
        for (const enabled of [true, false]) {
          const said = await on.run(["install", "--force", "--port", String(on.port)], {
            portFree: async (port) => {
              if (port !== on.panelPort) return true;
              Object.assign(on.task, { there: true, enabled });
              return false;
            },
          });
          assert.equal(said.code, 78, said.err);
          assert.equal(
            said.err,
            "refusing: scheduled task Verax Body is there already. If it is from an earlier Verax, run verax uninstall --keep-state; if it is yours, delete it. Then run the same command\n",
            said.err,
          );
          assert.equal(said.err.includes("To have the panel"), false, said.err);
          Object.assign(on.task, { there: false, enabled: false });
        }
      },
      { panel: true },
    ));
});

describe("as in 0.14.0, word for word", { skip: ON_WINDOWS }, () => {
  it("a kept state without --force", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      await kept(on);
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, `refusing: ${on.state} already exists\nrun the same command with --force to keep the records\n`);
    }));

  it("the task alone", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      Object.assign(on.task, { there: true, enabled: true });
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(
        said.err,
        "refusing: scheduled task Verax Body is there already. If it is from an earlier Verax, run verax uninstall --keep-state; if it is yours, delete it. Then run the same command\n",
      );
    }));

  it("a foreign file", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      await installedOk(on, installOf(on));
      writeFileSync(join(on.codeDir, "company.txt"), "x");
      const said = await on.run(installOf(on));
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err.includes("company.txt"), true, said.err);
    }));

  it("a healthy install", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      const said = await installed(on, installOf(on));
      assert.equal(said.code, 0, said.err);
      assert.equal(said.err.includes("Run: "), false, said.err);
    }));

  it("an install that cannot read the account", { timeout: 60_000 }, () =>
    withMachine(async (on) => {
      const said = await on.run(installOf(on), { fails: (_, argv) => argv.join(" ").includes("VERAX_STOP_QUESTION") });
      assert.equal(said.code, 78, said.err);
      assert.equal(said.err, "refusing: the account verax-svc could not be read, so it is not known whose it is. Run the same command again\n");
    }));
});

describe("file-steps: the first copy and the first removal of a process", { skip: ON_WINDOWS }, () => {
  const child = (body: string): string => {
    const work = mkdtempSync(join(tmpdir(), "verax-file-steps-"));
    const file = join(work, "child.mjs");
    writeFileSync(file, body);
    try {
      const ran = spawnSync(process.execPath, ["--experimental-strip-types", file], {
        encoding: "utf8",
        windowsHide: true,
        cwd: process.cwd(),
      });
      assert.equal(ran.status, 0, `${ran.stdout}${ran.stderr}`);
      return ran.stdout;
    } finally {
      gone(work);
    }
  };

  const cover = (how: "copy" | "remove"): string => `
import { strict as assert } from "node:assert";
import fs, { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

let copies = 0;
let removes = 0;
const realCp = fs.cpSync;
const realRm = fs.rmSync;
fs.cpSync = (...args) => { copies += 1; return realCp(...args); };
fs.rmSync = (...args) => { removes += 1; return realRm(...args); };
syncBuiltinESMExports();
assert.equal(copies, 0);
assert.equal(removes, 0);

const stepsUrl = pathToFileURL(${JSON.stringify(join(process.cwd(), "tests", "file-steps.ts"))}).href;
const { fileSteps } = await import(stepsUrl);
assert.ok(copies > 0, "the preparation copied");
assert.ok(removes > 0, "the preparation removed");

const live = mkdtempSync(join(tmpdir(), "verax-cover-"));
writeFileSync(join(live, "a"), "a");
const watched = fileSteps(live.replaceAll("\\\\", "/"));
let covers = 0;
watched.watch({
  look: () => { covers += 1; return false; },
  change: () => { covers += 1; return undefined; },
  write: () => { covers += 1; return undefined; },
});
let underWatch = 0;
if (${JSON.stringify(how)} === "copy") {
  const to = mkdtempSync(join(tmpdir(), "verax-cover-to-"));
  cpSync(live, to, { recursive: true });
  underWatch += 1;
  rmSync(to, { recursive: true, force: true });
} else {
  const extra = mkdtempSync(join(tmpdir(), "verax-cover-rm-"));
  writeFileSync(join(extra, "a"), "a");
  rmSync(extra, { recursive: true });
  underWatch += 1;
}
assert.equal(underWatch, 1, "the first ${how} came while watch was on");
watched.watch(null);
covers = 0;
if (${JSON.stringify(how)} === "copy") {
  const to = mkdtempSync(join(tmpdir(), "verax-cover-to-"));
  cpSync(live, to, { recursive: true });
  rmSync(to, { recursive: true, force: true });
} else {
  mkdirSync(join(live, "again"));
  writeFileSync(join(live, "again", "a"), "a");
  rmSync(join(live, "again"), { recursive: true });
}
assert.equal(covers, 0, "after watch(null) no cover is called");
rmSync(live, { recursive: true, force: true });
`;

  it("before the preparation nothing was copied or removed, and the first copy under watch does not stick", () => {
    child(cover("copy"));
  });

  it("the first removal under watch does not stick", () => {
    child(cover("remove"));
  });

  it("gives no note for the work of the functions of a test, by itself", { timeout: 120_000 }, () => {
    const isolation = Number(process.versions.node.split(".")[0]) >= 23 ? "--test-isolation=none" : "--experimental-test-isolation=none";
    const ran = spawnSync(
      process.execPath,
      [
        "--experimental-strip-types",
        "--test",
        isolation,
        "--test-name-pattern=gives no note for the work of the functions of a test",
        "tests/install-windows-machine.test.ts",
      ],
      { encoding: "utf8", windowsHide: true, cwd: process.cwd() },
    );
    assert.equal(ran.status, 0, `${ran.stdout}${ran.stderr}`);
    assert.match(ran.stdout, /pass 1/);
    assert.doesNotMatch(ran.stdout, /ENOTEMPTY/);
  });
});
