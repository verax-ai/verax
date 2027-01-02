// What stands where Verax is installed and is not of Verax: a service file that somebody changed, a file of theirs beside the
// code or in it. An uninstall leaves it where it is, or moves it beside its place and says so. Then what one look or one answer
// does not show: a name below a file, a service manager that is busy for a moment, a directory whose account is gone.
import { strict as assert } from "node:assert";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import fs, {
  appendFileSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmdirSync, rmSync, symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join, sep } from "node:path";
import { describe, it } from "node:test";

import {
  liveInstalledChecks, planInstall, readSddlBatch, serviceAclFiles, systemToolEnv, systemToolPath, verifyServiceAcl, type ExecResult,
} from "../packages/body/src/install.ts";
import { expandLocalAccountAliases } from "../packages/body/src/desktop.ts";
import { oddDir, removes } from "./file-steps.ts";
import { installed, machine, standInNode, type Run } from "./install-machine.ts";
import { uninstalled, windowsMachine } from "./install-windows.ts";
import { freePort } from "./loopback-ports.ts";

type Installed = Awaited<ReturnType<typeof installed>>;

const REFUSED: ExecResult = { status: 1, stdout: "", stderr: "not now\n" };
const HEALTH = "ask for health";
const THEIRS = "theirs\n";
const BOTH = [["--keep-state"], []];
const STOPPED = "The service is stopped and its account is disabled since before the last restart.\n";
/** What a full uninstall leaves that made an account for a state of another program. */
const madeGone = (state: string): string => `${STOPPED}already absent: scheduled task Verax Body\nalready absent: ${join(dirname(state), "agent-token", "S-1-5-21-1")}\nremoved: account verax-svc\nremoved: registry key HKLM\\SOFTWARE\\Verax\\ServiceStopped\n`;

/** The commands that a refusal names for an account that is left, as a shell takes them. */
const named = ({ err }: Run): string[][] =>
  (/ If it is left from an install, run (.+), then the same command/.exec(err)?.[1] ?? "")
    .split(", then ")
    .map((line) => (line.match(/'[^']*'|\S+/g) ?? []).map((word) => word.replaceAll("'", "")));

/** The accounts that an uninstall leaves and names, for no record calls them ours, and the command that deletes each. */
const left = ({ err }: Run): { name: string; line: string }[] =>
  [...err.matchAll(/^(.+) stays: no record says that verax install made it\. If it is from an install, and no file here belongs to it any more, delete it: (.+)$/gm)]
    .map(([, name = "", line = ""]) => ({ name, line }));
const unclaimed = (run: Run): string[] => left(run).map(({ name }) => name);
/** Somebody types the commands that `left` has. */
const typeThem = (on: { tool: (words: string[]) => unknown }, run: Run): void => {
  for (const { line } of left(run)) on.tool((line.match(/'[^']*'|\S+/g) ?? []).map((word) => word.replaceAll("'", "")));
};

/** Where the command says that it keeps what stood at `path`. Null when it says nothing of it. */
function keptAs({ err }: Run, path: string): string | null {
  const start = `${path} is kept as `;
  const line = err.split("\n").find((one) => one.startsWith(start));
  return line === undefined ? null : (/^(.+\.[0-9a-f]{8}(?:\/verax\.env)?): ./.exec(line.slice(start.length))?.[1] ?? null);
}

/** Whether that step takes away the state or something in it. */
function goesIn(on: { root: string; state: string }, step: string): boolean {
  const at = /^(?:rmSync|rmdirSync|unlinkSync) (.+)$/.exec(step)?.[1] ?? "";
  const state = on.state.slice(on.root.length);
  return at === state || at.startsWith(`${state}/`);
}

for (const platform of ["linux", "darwin"] as const) {
  describe(`${platform}: what is not of Verax`, () => {
    const onMachine = (name: string, body: (on: Installed, node: string) => Promise<void>): void => {
      it(name, async (t) => {
        const node = standInNode();
        if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
        const on = await installed(platform, node);
        try {
          await body(on, node);
        } finally {
          on.close();
        }
      });
    };

    onMachine("a service file goes when it is as Verax wrote it, and is kept when it is not", async (on) => {
      const wrote = readFileSync(on.service, "utf8");
      const record = readFileSync(on.marker, "utf8");
      const { serviceFile, ...older } = JSON.parse(record) as Record<string, unknown>;
      assert.match(String(serviceFile), /^[0-9a-f]{64}$/);
      const nodeIn = platform === "linux" ? /(?<=ExecStart=).+?(?= \S+cli\.js)/ : /(?<=<array>\s*<string>)[^<]+/;
      const option = platform === "linux" ? " --trace-warnings" : "</string>\n    <string>--trace-warnings";
      const back = on.copy();
      // Releases up to 0.13.1 say nothing of the file in their record. Theirs has the same words, whatever the path of Node.
      for (const [says, whole] of [[record, wrote], [`${JSON.stringify(older, null, 2)}\n`, wrote.replace(nodeIn, "/usr/bin/node")]] as const) {
        for (const [what, text, goes] of [
          ["as it was written", whole, true],
          ["with another Node", whole.replace(nodeIn, "/usr/local/bin/node"), says !== record],
          ["with a Node below R&D", whole.replace(nodeIn, platform === "darwin" ? "/opt/R&amp;D/node" : "/opt/R&D/node"), says !== record],
          ["with an option for Node", whole.replace(nodeIn, (node) => `${node}${option}`), false],
          ["with a Node of no path", whole.replace(nodeIn, "node"), false],
          ["with a line more", `${whole}# theirs\n`, false],
          ["cut short", whole.slice(0, -20), false],
          ["empty", "", false],
        ] as const) {
          for (const flags of BOTH) {
            writeFileSync(on.marker, says);
            writeFileSync(on.service, text);
            on.reload();
            const said = await on.ok("uninstall", ...flags);
            const at = keptAs(said, on.service);
            const after = `${what}, ${flags.join() || "whole"}: ${said.err}`;
            assert.deepEqual([on.running(), on.registered(), at === null], [false, false, goes], after);
            assert.deepEqual(readdirSync(dirname(on.service)), at === null ? [] : [basename(at)], after);
            if (at !== null) assert.equal(readFileSync(at, "utf8"), text, after);
            back();
          }
        }
      }
      // A directory there is not what an install made either.
      rmSync(on.service);
      mkdirSync(on.service);
      writeFileSync(`${on.service}/theirs`, THEIRS);
      const said = await on.ok("uninstall", "--keep-state");
      assert.equal(readFileSync(`${keptAs(said, on.service)}/theirs`, "utf8"), THEIRS, said.err);
    });

    onMachine("a record that is not Verax's own is not taken for one, nor written over", async (on) => {
      const back = on.copy();
      const flags = ["--force", "--port", String(on.port), "--no-panel"];
      writeFileSync(on.marker, THEIRS);
      if (platform === "linux") {
        // It stands in the code, which an uninstall that keeps the state takes only when all of it is of the install.
        const was = on.digest();
        const refused = await on.run("uninstall", "--keep-state");
        assert.deepEqual([refused.code, on.digest()], [78, was], refused.err);
        assert.match(refused.err, /install\.json is not of the install.* Move it/);
        rmSync(on.marker);
        await on.ok("uninstall", "--keep-state");
      } else {
        const kept = await on.ok("uninstall", "--keep-state");
        assert.equal(readFileSync(keptAs(kept, on.marker) ?? on.marker, "utf8"), THEIRS, kept.err);
      }
      back();
      // An install writes its own there.
      await on.ok("uninstall", "--keep-state");
      if (platform === "darwin") {
        mkdirSync(dirname(on.marker), { recursive: true });
        writeFileSync(on.marker, THEIRS);
      }
      const said = await on.ok("install", ...flags);
      if (platform === "darwin") assert.equal(readFileSync(keptAs(said, on.marker) ?? on.marker, "utf8"), THEIRS, said.err);
      on.upgraded(said.err);
    });

    onMachine("an account that no record names: what the refusal says leads to an install", async (on) => {
      const flags = ["--force", "--port", String(on.port), "--no-panel"];
      await on.ok("uninstall", "--keep-state");
      rmSync(on.kept);
      const refused = await on.run("install", ...flags);
      assert.equal(refused.code, 78, refused.err);
      const [give = [], remove = [], ...rest] = named(refused);
      // The state is root's before its account goes: nobody else gets a number that has files there.
      assert.deepEqual([basename(give[0] ?? ""), ...give.slice(1)], ["chown", "-R", platform === "linux" ? "root:root" : "root:wheel", on.state], refused.err);
      assert.deepEqual(rest, []);
      on.tool(give);
      on.tool(remove);
      assert.deepEqual([on.has().user, on.owner()], [false, "root"], refused.err);
      let said = await on.run("install", ...flags);
      // On macOS the group is an entry of its own.
      if (said.code === 78) {
        for (const argv of named(said)) on.tool(argv);
        said = await on.run("install", ...flags);
      }
      assert.deepEqual([said.code, on.owner()], [0, "service"], said.err);
      assert.equal(readFileSync(`${on.state}/decisions.jsonl`, "utf8"), "decisions.jsonl\n");
    });

    onMachine("what a refusal says to type reaches no directory of somebody else", async (on) => {
      const flags = ["--force", "--port", String(on.port), "--no-panel"];
      await on.ok("uninstall", "--keep-state");
      rmSync(on.kept);
      const back = on.copy();
      // The directory that a link leads to can be anybody's.
      const theirs = join(on.root, "led-to");
      renameSync(on.state, theirs);
      symlinkSync(theirs, on.state, "junction");
      const linked = await on.run("install", ...flags);
      assert.deepEqual([linked.code, /chown/.test(linked.err)], [78, false], linked.err);
      unlinkSync(on.state);
      renameSync(theirs, on.state);
      back();
      // On macOS the owner is read with lstat, and below a test root all of it counts as root's.
      if (platform === "darwin") return;
      on.setOwnerName("postgres");
      const other = await on.run("install", ...flags);
      assert.deepEqual([other.code, /chown/.test(other.err)], [78, false], other.err);
      // No answer is no name.
      on.setOwnerName("");
      const unread = await on.run("install", ...flags);
      assert.equal(unread.code, 78, unread.err);
      assert.match(unread.err, /the owner of .+ could not be read\. Run the same command again/);
    });

    for (const file of ["still stands", "is gone too"]) onMachine(`the code is gone by hand, and the service file ${file}: each step that is named works, up to an install`, async (on) => {
      const flags = ["--force", "--port", String(on.port), "--no-panel"];
      rmSync(on.code, { recursive: true });
      if (existsSync(on.marker)) rmSync(on.marker);
      if (file === "is gone too") {
        rmSync(on.service);
        on.reload();
      }
      // The service runs on without its code, and an account cannot be deleted then. It is not at the port of this install.
      const elsewhere = await on.run("install", "--force", "--port", String(await freePort(on.port)), "--no-panel");
      assert.equal(on.running(), true);
      assert.match(elsewhere.err, /^refusing: .+ is there already\. If it is from an earlier Verax, run verax uninstall --keep-state/m);
      const steps: string[] = [];
      let said = await on.run("install", ...flags);
      for (let round = 0; said.code !== 0 && round < 6; round += 1) {
        assert.equal(said.code, 78, `${steps.join("\n")}\n${said.err}`);
        if (/run verax uninstall --keep-state/.test(said.err)) {
          steps.push("verax uninstall --keep-state");
          await on.ok("uninstall", "--keep-state");
        }
        for (const argv of named(said).filter((words) => words.length > 0)) {
          steps.push(argv.join(" "));
          const ran = on.tool(argv);
          assert.equal(ran.status, 0, `${steps.join("\n")}\n${ran.stderr}`);
        }
        said = await on.run("install", ...flags);
      }
      assert.deepEqual([said.code, steps[0]], [0, "verax uninstall --keep-state"], `${steps.join("\n")}\n${said.err}`);
      assert.equal(readFileSync(`${on.state}/decisions.jsonl`, "utf8"), "decisions.jsonl\n");
    });

    // On Linux the record is in the code, and an install makes that directory itself.
    if (platform === "darwin") {
      onMachine("a directory with the name of the record is kept beside it, and the install goes on", async (on) => {
        await on.ok("uninstall", "--keep-state");
        mkdirSync(on.marker, { recursive: true });
        writeFileSync(join(on.marker, "theirs.txt"), THEIRS);
        const said = await on.ok("install", "--force", "--port", String(on.port), "--no-panel");
        const beside = keptAs(said, on.marker) ?? "";
        assert.equal(existsSync(join(beside, "theirs.txt")) && readFileSync(join(beside, "theirs.txt"), "utf8"), THEIRS, said.err);
        assert.equal(lstatSync(on.marker).isFile() && typeof JSON.parse(readFileSync(on.marker, "utf8")).version, "string");
        await on.ok("uninstall");
        assert.equal(readFileSync(join(beside, "theirs.txt"), "utf8"), THEIRS);
      });
    }

    it("an install does not end for an answer of launchd that is not known", { skip: platform !== "darwin" && "launchd is of macOS" }, async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node);
      try {
        let asked = 0;
        on.before((step) => (step.includes("/launchctl print ") && (asked += 1) > 0 ? { status: 64, stdout: "", stderr: "" } : null));
        await on.ok("install", "--port", String(on.port), "--no-panel");
        assert.ok(asked > 0, "launchd was not asked");
      } finally {
        on.close();
      }
    });

    it("the state of a first install that fails is root's when it stays", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node, false);
      try {
        on.wait(150);
        // Nobody answers, and the settings cannot be moved out of the way.
        on.before((step) => (step === HEALTH || /^renameSync .*-kept\.[0-9a-f]{8}\/verax\.env$/.test(step) ? REFUSED : null));
        const failed = await on.run("install", "--port", String(on.port), "--no-panel");
        on.before();
        assert.deepEqual([failed.code === 0, on.has().user, on.owner(), existsSync(`${on.state}/verax.env`)], [false, false, "root", true], failed.err);
        on.wait(0);
        await on.ok("install", "--force", "--port", String(on.port), "--no-panel");
      } finally {
        on.close();
      }
    });

    it("a service file that is changed while an install waits, when the service cannot be stopped", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node);
      try {
        on.wait(150);
        let waited = false;
        on.before((step) => {
          if (step === HEALTH && !waited) appendFileSync(on.service, THEIRS);
          waited ||= step === HEALTH;
          return waited && /^(ask for health|.*systemctl stop verax|.*launchctl bootout .*)$/.test(step) ? REFUSED : null;
        });
        const failed = await on.run("install", "--port", String(on.port), "--no-panel");
        on.before();
        assert.match(failed.err, /Run verax uninstall --keep-state, which goes on from there/);
        const said = await on.ok("uninstall", "--keep-state");
        const at = keptAs(said, on.service);
        assert.ok(at !== null && readFileSync(at, "utf8").endsWith(THEIRS), said.err);
        assert.deepEqual([on.running(), on.registered()], [false, false]);
      } finally {
        on.close();
      }
    });

    onMachine("without a whole list of the code, the directory is kept beside its place", async (on) => {
      const list = `${on.code}/MANIFEST.sha256`;
      const listed = readFileSync(list, "utf8");
      const record = readFileSync(on.marker, "utf8");
      const files = [`${on.code}/theirs.json`, `${on.code}/node_modules/theirs/rules.json`];
      const back = on.copy();
      const lines = [...listed.matchAll(/\n/g)].slice(0, -1).map(({ index }) => listed.slice(0, index + 1));
      assert.ok(lines.length > 1, listed);
      for (const cut of [null, "", listed.slice(0, 100), listed.slice(0, -1), ...lines]) {
        if (cut === null) rmSync(list);
        else writeFileSync(list, cut);
        for (const file of files) {
          mkdirSync(dirname(file), { recursive: true });
          writeFileSync(file, THEIRS);
        }
        const said = await on.ok("uninstall", "--keep-state");
        const at = keptAs(said, on.code) ?? "nowhere";
        assert.deepEqual(files.map((file) => readFileSync(file.replace(on.code, at), "utf8")), [THEIRS, THEIRS], said.err);
        assert.equal(existsSync(on.code), false, said.err);
        await on.ok("install", "--force");
        on.upgraded(said.err);
        back();
        // Without the state everything goes, as its notes say.
        if (cut === null) rmSync(list);
        else writeFileSync(list, cut);
        await on.ok("uninstall");
        on.gone(`cut to ${cut?.length}`);
        back();
      }
      // An empty one is nobody's.
      rmSync(on.code, { recursive: true });
      mkdirSync(on.code);
      writeFileSync(on.kept, record);
      const said = await on.ok("uninstall", "--keep-state");
      assert.deepEqual([existsSync(on.code), said.err], [false, ""]);
    });

    onMachine("a file of somebody's with the name of a record", async (on) => {
      const record = readFileSync(on.marker, "utf8");
      const places = platform === "darwin" ? [on.marker, on.kept] : [on.kept];
      const back = on.copy();
      for (const place of places) {
        for (const flags of BOTH) {
          const broken = '{\n  "version": "1.2.3",\n  "notes": "theirs",\n}\n';
          const edited = record.replace(/\n\}\n$/, ",\n}\n");
          for (const text of ["{}\n", "[]", THEIRS, '{\n  "version": "1.2.3"\n}\n', broken, edited, "", record.slice(0, 20), record.slice(0, 60), record.slice(0, -3)]) {
            writeFileSync(place, text);
            const said = await on.ok("uninstall", ...flags);
            const at = keptAs(said, place);
            assert.equal(at && readFileSync(at, "utf8"), text, `${place} ${flags.join()}: ${said.err}`);
            back();
          }
        }
      }
      // An install that ends well takes the kept record away, and no file of somebody's.
      await on.ok("uninstall");
      mkdirSync(dirname(on.kept), { recursive: true });
      writeFileSync(on.kept, THEIRS);
      const said = await on.ok("install", "--port", String(on.port), "--no-panel", "--force");
      const at = keptAs(said, on.kept);
      assert.equal(at && readFileSync(at, "utf8"), THEIRS, said.err);
      // Somebody saves another one while the first is moved out of the way.
      writeFileSync(on.kept, THEIRS);
      let more = "";
      on.changes(() => {
        if (more === "" && !existsSync(on.kept)) writeFileSync(on.kept, (more = `more of ${THEIRS}`));
        return undefined;
      });
      const { err } = await on.ok("uninstall", "--keep-state");
      on.changes();
      const texts = [...err.matchAll(/ is kept as (.+\.[0-9a-f]{8}): /g)].map(([, name = ""]) => readFileSync(name, "utf8"));
      assert.deepEqual(texts, [THEIRS, `more of ${THEIRS}`], err);
      back();
      // One that comes there while the whole of Verax goes.
      on.before((step) => {
        if (/userdel verax$|-delete \/Users\/_verax$/.test(step)) writeFileSync(on.kept, THEIRS);
        return null;
      });
      const whole = await on.ok("uninstall");
      on.before();
      assert.equal(readFileSync(keptAs(whole, on.kept) ?? on.kept, "utf8"), THEIRS, whole.err);
    });

    onMachine("a file of somebody's that comes into the code while the service stops", async (on) => {
      const file = `${on.code}/node_modules/theirs.json`;
      on.before((step) => {
        if (/systemctl (disable --now|stop) verax|launchctl bootout /.test(step)) writeFileSync(file, THEIRS);
        return null;
      });
      const said = await on.run("uninstall", "--keep-state");
      on.before();
      assert.equal(existsSync(file) && readFileSync(file, "utf8"), THEIRS, said.err);
      assert.notEqual(said.code, 0);
      assert.match(said.err, /theirs\.json is not of the install.* Move it/);
      rmSync(file);
      await on.ok("uninstall", "--keep-state");
      await on.ok("install", "--force");
      on.upgraded(said.err);
    });

    onMachine("a removal of the code that was stopped goes on where it was", async (on) => {
      const code = on.code.slice(on.root.length);
      const back = on.copy();
      for (let nth = 0, more = true; more; nth += 1) {
        let taken = 0;
        on.changes((step) => {
          if (!/^(rmSync|rmdirSync|unlinkSync) /.test(step) || !step.includes(` ${code}`) || (taken += 1) <= nth) return undefined;
          // A removal of the whole goes in an order of its own, and the list can be what it came to before it stopped.
          if (step === `rmSync ${code}` && readdirSync(on.code).length > 1) rmSync(`${on.code}/MANIFEST.sha256`);
          return "EIO";
        });
        const stopped = await on.run("uninstall", "--keep-state");
        on.changes();
        more = taken > nth;
        assert.equal(stopped.code !== 0, more, `${nth}: ${stopped.err}`);
        const said = await on.ok("uninstall", "--keep-state");
        assert.deepEqual([existsSync(on.code), said.err.includes(" is kept as ")], [false, false], `${nth}: ${said.err}`);
        await back();
      }
    });

    onMachine("what the disk does not give is not called somebody's", async (on) => {
      const back = on.copy();
      const record = /^readFileSync .*\/(verax-install|install|install-kept)\.json(\.[0-9a-f]{8})?$/;
      for (const command of [["uninstall", "--keep-state"], ["uninstall"], ["install", "--force"]]) {
        if (command[0] === "install") await on.ok("uninstall", "--keep-state");
        const before = on.copy();
        for (let nth = 0, more = true; more; nth += 1) {
          let read = 0;
          on.looks((step) => record.test(step) && (read += 1) > nth);
          const said = await on.run(...command);
          on.looks();
          more = read > nth;
          assert.doesNotMatch(said.err, /verax install did not write it/, `${command.join(" ")}, from read ${nth} on: ${said.err}`);
          before();
        }
        back();
      }
      // One look that fails is made again.
      for (const flags of BOTH) {
        let missed = 0;
        on.looks((step) => /\.[0-9a-f]{8}$/.test(step) && (missed += 1) === 1);
        const said = await on.ok("uninstall", ...flags);
        on.looks();
        assert.deepEqual([missed > 0, said.err.includes(" is kept as ")], [true, false], said.err);
        back();
      }
    });

    onMachine("a service file that went is gone from the disk before anything else is asked", async (on) => {
      const file = on.service.slice(on.root.length);
      const steps: string[] = [];
      on.before((step) => (steps.push(step), null));
      on.changes((step) => (steps.push(step), undefined));
      await on.ok("uninstall", "--keep-state");
      on.changes();
      on.before();
      const after = steps.slice(steps.findIndex((step) => step.startsWith(`rmSync ${file}.`)) + 1);
      const more = after.slice(0, after.findIndex((step) => !/^\w+Sync /.test(step)));
      assert.ok(more.includes(`fsyncSync ${dirname(file)}`), steps.join("\n"));
    });

    it("links with these names to a directory of another program are left alone", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node, false);
      try {
        const [elsewhere, places] = [`${on.root}/elsewhere`, [on.code, on.state]];
        for (const at of [`${elsewhere}/empty`, ...places.map((one) => dirname(one))]) mkdirSync(at, { recursive: true });
        writeFileSync(`${elsewhere}/theirs.txt`, THEIRS);
        for (const to of [elsewhere, `${elsewhere}/empty`]) {
          for (const at of places) symlinkSync(to, at, "junction");
          for (const flags of BOTH) {
            const said = await on.ok("uninstall", ...flags);
            assert.equal(said.out, "nothing to remove\n", said.err);
            for (const at of places) {
              assert.equal(said.err.includes(`${at} stays: nothing in it says that verax install made it.`), at === on.code || flags.length === 0, said.err);
              assert.equal(lstatSync(at).isSymbolicLink(), true, said.err);
            }
          }
          for (const at of places) rmSync(at);
        }
        assert.deepEqual([readdirSync(elsewhere).sort(), readFileSync(`${elsewhere}/theirs.txt`, "utf8")], [["empty", "theirs.txt"], THEIRS]);
      } finally {
        on.close();
      }
    });

    it("directories and a service of another program with these names are left alone", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node, false);
      try {
        const places = [on.code, on.state, on.service, on.kept];
        // With the names of ours, and not our text.
        const theirs = [`${on.code}/bin/start`, `${on.code}/MANIFEST.sha256`, `${on.code}/node_modules/@verax-ai/body/package.json`, `${on.state}/verax.env`, on.service, `${on.kept}/theirs.json`];
        for (const file of theirs) {
          mkdirSync(dirname(file), { recursive: true });
          writeFileSync(file, THEIRS);
        }
        // It has the name of our record, and is none.
        writeFileSync(on.marker, '{ "name": "theirs" }');
        // It runs, as far as systemd knows.
        const steps: string[] = [];
        on.before((step) => {
          steps.push(step);
          return / show verax /.test(step) ? { status: 0, stdout: "LoadState=loaded\nActiveState=active\nFragmentPath=/etc/systemd/system/verax.service\n", stderr: "" } : null;
        });
        for (const flags of BOTH) {
          const said = await on.ok("uninstall", ...flags);
          assert.equal(said.out, "nothing to remove\n", said.err);
          for (const at of flags.length > 0 ? places.filter((one) => one !== on.state && one !== on.kept) : places) {
            assert.ok(said.err.includes(`${at} stays: nothing in it says that verax install made it.`), said.err);
          }
          for (const file of theirs) assert.equal(readFileSync(file, "utf8"), THEIRS);
        }
        on.before();
        assert.deepEqual(steps.filter((step) => /(systemctl|launchctl) (?!show|print)/.test(step)), []);
        assert.equal(readFileSync(on.marker, "utf8"), '{ "name": "theirs" }');
        rmSync(on.marker);
        const install = ["install", "--port", String(on.port), "--no-panel"];
        const refused = await on.run(...install);
        assert.equal(refused.code, 78, refused.err);
        assert.ok(refused.err.includes(`refusing: ${on.code} is there already, and nothing in it says that verax install made it.`), refused.err);
        assert.doesNotMatch(refused.err, /uninstall/);
        for (const file of theirs) assert.equal(readFileSync(file, "utf8"), THEIRS);
        for (const at of places) rmSync(at, { recursive: true });
        // An empty one holds nothing of anybody's.
        mkdirSync(on.code);
        await on.ok("uninstall");
        assert.equal(existsSync(on.code), false);
        await on.ok(...install);
      } finally {
        on.close();
      }
    });

    onMachine("a service that runs on when everything of it is gone by hand is stopped", async (on) => {
      const back = on.copy();
      for (const flags of BOTH) {
        for (const at of [on.code, on.state, on.marker]) rmSync(at, { recursive: true, force: true });
        writeFileSync(on.service, THEIRS);
        let said = await on.ok("uninstall", ...flags);
        if (platform === "linux") {
          // Another program can have a service with that name. Whoever knows that none has does what stderr says.
          assert.deepEqual([on.running(), readFileSync(on.service, "utf8")], [true, THEIRS]);
          assert.ok(said.err.includes(`${on.service} stays: nothing in it says`), said.err);
          rmSync(on.service);
          said = await on.ok("uninstall", ...flags);
        } else {
          assert.equal(readFileSync(keptAs(said, on.service) ?? on.service, "utf8"), THEIRS, said.err);
        }
        assert.deepEqual([on.running(), existsSync(on.service)], [false, false], said.err);
        back();
      }
    });

    onMachine("somebody's files where the code was stay, and the rest of the install goes", async (on) => {
      const mine = `${on.code}/bin/start`;
      await on.ok("uninstall", "--keep-state");
      mkdirSync(dirname(mine), { recursive: true });
      writeFileSync(mine, THEIRS);
      const said = await on.ok("uninstall");
      assert.deepEqual([readFileSync(mine, "utf8"), existsSync(on.state), existsSync(on.kept), on.has().user], [THEIRS, false, false, false], said.err);
      assert.ok(said.err.includes(`${on.code} stays: nothing in it says that verax install made it`), said.err);
      // An empty one is nobody's.
      rmSync(dirname(mine), { recursive: true });
      await on.ok("uninstall");
      assert.equal(existsSync(on.code), false);
    });

    onMachine("somebody's files where the state was stay as well, and the rest of the install goes", async (on) => {
      const mine = `${on.state}/data.db`;
      await on.ok("uninstall", "--keep-state");
      rmSync(on.state, { recursive: true });
      assert.equal(on.owner(), "root", "one that is made anew is root's");
      mkdirSync(on.state);
      writeFileSync(mine, THEIRS);
      const said = await on.ok("uninstall");
      assert.deepEqual([existsSync(mine) && readFileSync(mine, "utf8"), existsSync(on.kept), on.has().user], [THEIRS, false, false], said.err);
      assert.ok(said.err.includes(`${on.state} stays: nothing in it says that verax install made it`), said.err);
      assert.ok(!said.out.includes(`: ${on.state}\n`), said.out);
    });

    onMachine("the account stays as long as a state that stays belongs to it", async (on) => {
      await on.ok("uninstall", "--keep-state");
      rmSync(`${on.state}/verax.env`);
      const back = on.copy();
      const left = (): boolean[] => [existsSync(on.state), on.has().user, on.has().group, existsSync(on.kept)];
      for (const [owner, why] of [[undefined, `${on.state} belongs to it`], ["", `the owners in ${on.state} could not be read`]] as const) {
        on.setOwnerName(owner);
        const said = await on.run("uninstall");
        assert.deepEqual([said.code, ...left()], [1, true, true, true, true], said.err);
        assert.ok(said.err.includes(` stays, for ${why}`), said.err);
      }
      on.setOwnerName(undefined);
      // As stderr says it: the directory is deleted, or it gets another owner.
      rmSync(on.state, { recursive: true });
      const gone = await on.ok("uninstall");
      assert.deepEqual(left(), [false, false, false, false], gone.err);
      back();
      // The directory alone is not all that belongs to the account.
      on.tool(["/usr/bin/chown", "root", on.state]);
      const half = await on.run("uninstall");
      assert.deepEqual([half.code, ...left()], [1, true, true, true, true], half.err);
      const give = / with everything in it \((.+)\), then run verax uninstall again$/m.exec(half.err)?.[1] ?? "";
      on.tool((give.match(/'[^']*'|\S+/g) ?? []).map((word) => word.replaceAll("'", "")));
      const given = await on.ok("uninstall");
      assert.deepEqual(left(), [true, false, false, false], given.err);
      back();
      on.setOwnerName("postgres");
      const theirs = await on.ok("uninstall");
      assert.deepEqual(left(), [true, false, false, false], theirs.err);
    });

    onMachine("a group that stands there without its account is named before anything is changed", async (on) => {
      await on.ok("uninstall");
      on.setAccount({ user: false, group: true });
      const was = on.digest();
      const flags = ["--port", String(on.port), "--no-panel"];
      const said = await on.run("install", ...flags);
      assert.deepEqual([said.code, on.digest() === was], [78, true], said.err);
      const [asks, deletes] = platform === "darwin"
        ? ["dscl . -list /Groups PrimaryGroupID", ["dscl", ".", "-delete", "/Groups/_verax"]] as const
        : ["getent group root verax", ["groupdel", "verax"]] as const;
      assert.deepEqual(named(said).map(([tool = "", ...rest]) => [basename(tool), ...rest]), [[...deletes]], said.err);
      on.before((step) => (step.includes(asks) ? REFUSED : null));
      const unread = await on.run("install", ...flags);
      on.before();
      assert.deepEqual([unread.code, on.digest() === was, /could not be read/.test(unread.err)], [78, true, true], unread.err);
      for (const words of named(said)) on.tool(words);
      await on.ok("install", ...flags);
      assert.deepEqual([on.has().user, on.has().group], [true, true]);
    });

    onMachine("a new account gets numbers that nobody has, and one that has other numbers than the record is not taken", async (on) => {
      const flags = ["--port", String(on.port), "--no-panel"];
      await on.ok("uninstall");
      await on.ok("install", ...flags);
      const { uid, gid, first = gid } = on.has();
      if (platform === "darwin") assert.deepEqual([uid, gid, first], ["201", "201", "201"]);
      await on.ok("uninstall", "--keep-state");
      const back = on.copy();
      // Linux names the group in the service file: what else the account belongs to does not matter there.
      for (const other of [{ uid: "777" }, { gid: "777", first }, ...(platform === "darwin" ? [{ first: "777" }] : [])]) {
        on.setAccount(other);
        const was = on.digest();
        const said = await on.run("install", "--force", ...flags);
        assert.deepEqual([said.code, on.digest() === was], [78, true], `${JSON.stringify(other)}: ${said.err}`);
        assert.match(said.err, /already exists, and no record of verax install matches it/);
        back();
      }
      await on.ok("install", "--force", ...flags);
      assert.equal(on.running(), true);
    });

    onMachine("settings that the disk does not give stop no uninstall that leaves them", async (on) => {
      await on.ok("uninstall", "--keep-state");
      on.looks((step) => step.startsWith("openSync ") && step.endsWith("/verax.env"));
      const said = await on.ok("uninstall", "--keep-state");
      on.looks();
      assert.deepEqual([existsSync(`${on.state}/verax.env`), on.has().user], [true, true], said.err);
    });

    onMachine("a removal of the state that stops half way goes on when it is typed again", async (on) => {
      const state = on.state.slice(on.root.length);
      const back = on.copy();
      for (const at of [`${state}/keys`, state]) {
        on.changes((step) => {
          if (!removes(step, at)) return undefined;
          // A removal of the whole goes in an order of its own, and what it came to before it stopped is gone.
          if (step === `rmSync ${state}` && readdirSync(on.state).length > 1) rmSync(`${on.state}/verax.env`);
          return "EIO";
        });
        const stopped = await on.run("uninstall");
        on.changes();
        assert.equal(stopped.code, 1, `${at}: ${stopped.out}${stopped.err}`);
        assert.doesNotMatch(stopped.err, /disk is mounted/);
        const said = await on.ok("uninstall");
        assert.deepEqual([existsSync(on.state), existsSync(on.kept), on.has().user], [false, false, false], `${at}: ${said.err}`);
        await back();
      }
    });

    /** The kernel calls a directory busy that a disk is mounted on, whatever is in it. Node 22 stops there. Node 24 has taken by then what is on the disk, and has no code for it. */
    const mounted = (on: Installed, dir: string, node: 22 | 24) => (step: string): string | undefined => {
      const at = dir.slice(on.root.length);
      if (!removes(step, at)) return undefined;
      if (node === 22 || step.startsWith("rmdirSync ")) return "EBUSY";
      for (const name of readdirSync(dir)) rmSync(`${dir}/${name}`, { recursive: true });
      return "";
    };

    onMachine("a disk that is mounted on a directory of ours, or below it, is emptied, and all of it goes when the disk is off", async (on) => {
      const back = on.copy();
      const scope = `${on.code}/node_modules/@verax-ai`;
      for (const node of [22, 24] as const) {
        for (const [dir, ...flags] of [[on.state], [`${on.state}/keys`], [on.code], [on.code, "--keep-state"], [scope, "--keep-state"]] as const) {
          on.changes(mounted(on, dir, node));
          for (const time of ["first", "again"]) {
            const said = await on.run("uninstall", ...flags);
            assert.deepEqual([said.code, readdirSync(dir), on.has().user], [1, [], true], `Node ${node}, ${time}, ${dir}: ${said.err}`);
            const at = dir.replaceAll("\\", "/");
            assert.ok(said.err.includes(`rm exit 1: EBUSY: rmdirSync '${at}'. A disk is mounted there, and it is empty now: take it off (umount), then run the same command\n`), said.err);
          }
          on.changes();
          const last = await on.ok("uninstall", ...flags);
          assert.deepEqual([existsSync(dir), on.has().user], [false, flags.length > 0], last.err);
          await back();
        }
      }
    });

    onMachine("a file that cannot go is named, whatever Node says of the directory that it is in", async (on) => {
      const file = `${on.state}/keys/record.private.pem`;
      for (const [code, why] of [["EPERM", "EROFS"], ["", "EBUSY"]] as const) {
        on.changes((step) => (removes(step, file.slice(on.root.length)) ? (step.startsWith("rmSync ") ? code : why) : undefined));
        const said = await on.run("uninstall");
        on.changes();
        assert.deepEqual([said.code, existsSync(file), existsSync(`${on.state}/verax.env`)], [1, true, true], said.err);
        assert.ok(said.err.includes(`rm exit 1: ${why}: unlinkSync '${file.replaceAll("\\", "/")}'\n`), said.err);
      }
      const last = await on.ok("uninstall");
      assert.deepEqual([existsSync(on.state), on.has().user], [false, false], last.err);
    });

    onMachine("a link in the state goes alone, also where it is taken by hand", async (on) => {
      const elsewhere = `${on.root}/elsewhere`;
      const link = `${on.state}/tenants/link`;
      for (const dir of [elsewhere, dirname(link)]) mkdirSync(dir, { recursive: true });
      writeFileSync(`${elsewhere}/table`, THEIRS);
      symlinkSync(elsewhere, link, "junction");
      const byHand = [dirname(link), link].map((path) => `rmSync ${path.slice(on.root.length)}`);
      on.changes((step) => (byHand.includes(step) ? "EIO" : undefined));
      const said = await on.run("uninstall");
      on.changes();
      assert.deepEqual([said.code, existsSync(on.state), readFileSync(`${elsewhere}/table`, "utf8")], [0, false, THEIRS], said.err);
    });

    // What still runs of the service could put a link in the place of a directory while root goes through it.
    onMachine("the state is root's before an uninstall goes through it, and stays whole when it cannot be", async (on) => {
      const back = on.copy();
      const took = `take ${on.state}`;
      const steps: string[] = [];
      on.before((step) => (step === took ? (steps.push(took), steps.length === 1 ? REFUSED : null) : null));
      on.changes((step) => void (goesIn(on, step) && steps.push(step)));
      const names = readdirSync(on.state);
      const refused = await on.run("uninstall");
      assert.deepEqual([refused.code, steps, readdirSync(on.state), on.has().user], [1, [took], names, true], refused.err);
      assert.match(refused.err, /^rm exit 1: refusing: stopped$/m);
      const last = await on.ok("uninstall");
      assert.deepEqual([steps.slice(0, 2), steps.lastIndexOf(took), existsSync(on.state)], [[took, took], 1, false], last.err);
      assert.ok(steps.length > 2);
      // Nobody goes through a link.
      await back();
      renameSync(on.state, `${on.state}.moved`);
      symlinkSync(`${on.state}.moved`, on.state, "junction");
      on.giveToRoot();
      steps.splice(0, steps.length, "");
      const linked = await on.run("uninstall");
      assert.deepEqual([linked.code, steps.includes(took), lstatSync(on.state, { throwIfNoEntry: false })], [0, false, undefined], linked.err);
    });

    it("a state that a failed install made is root's before it goes", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node, false);
      try {
        const took = `take ${on.state}`;
        const steps: string[] = [];
        let waited = false;
        on.before((step) => {
          if (step === HEALTH) waited = true;
          if (waited && step === took) steps.push(took);
          return step === HEALTH ? REFUSED : null;
        });
        on.changes((step) => void (waited && goesIn(on, step) && steps.push(step)));
        on.wait(50);
        const failed = await on.run("install", "--port", String(on.port), "--no-panel");
        assert.notEqual(failed.code, 0);
        assert.deepEqual([steps[0], steps.lastIndexOf(took), steps.length > 1, existsSync(on.state)], [took, 0, true, false], failed.err);
      } finally {
        on.close();
      }
    });

    onMachine("only root can take the state, whoever has a directory in it and whatever other name a file has", async (on) => {
      on.takes();
      const deep = `${on.state}/tenants/deep`;
      mkdirSync(deep, { recursive: true });
      writeFileSync(`${deep}/file`, "one\n");
      linkSync(`${deep}/file`, `${on.root}/second`);
      const odd = oddDir(on.state);
      if (odd) mkdirSync(Buffer.concat([odd, Buffer.from("/in")]));
      const names = readdirSync(on.state);
      const steps: string[] = [];
      on.changes((step) => void steps.push(step));
      const said = await on.run("uninstall");
      if (process.getuid?.() === 0) {
        assert.deepEqual([said.code, existsSync(on.state)], [0, false], said.err);
        for (const dir of [deep, ...(odd ? [`${odd}/in`] : [])]) {
          const taken = steps.indexOf(`fchownSync ${dir.slice(on.root.length)}`);
          assert.ok(taken >= 0 && taken < steps.findIndex((step) => goesIn(on, step)), `${dir}\n${steps.join("\n")}`);
        }
      } else {
        assert.deepEqual([said.code, readdirSync(on.state), on.has().user], [1, names, true], said.err);
        assert.ok(said.err.includes(`rm exit 1: refusing: ${on.state} could not be taken: EPERM`), said.err);
      }
      assert.equal(readFileSync(`${on.root}/second`, "utf8"), "one\n");
    });

    onMachine("a name in the state is shown escaped", async (on) => {
      const file = `${on.state}/keys/x\u202ey`;
      const stuck = (step: string): string | undefined => (removes(step, file.slice(on.root.length)) ? "EIO" : undefined);
      writeFileSync(file, "");
      on.changes(stuck);
      const said = await on.run("uninstall");
      assert.equal(said.code, 1);
      assert.ok(said.err.includes(String.raw`/keys/x\u202ey'`) && !said.err.includes("\u202e"), JSON.stringify(said.err));
      on.changes();
      await on.ok("uninstall");
      on.changes(stuck);
      on.before((step) => {
        if (step !== HEALTH) return null;
        mkdirSync(dirname(file), { recursive: true });
        writeFileSync(file, "");
        return REFUSED;
      });
      on.wait(50);
      const failed = await on.run("install", "--port", String(on.port), "--no-panel");
      assert.notEqual(failed.code, 0);
      assert.ok(failed.err.includes(String.raw`/keys/x\u202ey'`) && !failed.err.includes("\u202e"), JSON.stringify(failed.err));
    });

    onMachine("no other error is taken for a mounted disk", async (on) => {
      oddDir(on.state);
      on.changes((step) => (removes(step, on.state.slice(on.root.length)) ? "EIO" : undefined));
      const said = await on.run("uninstall");
      assert.deepEqual([said.code, readdirSync(on.state)], [1, []], said.err);
      assert.doesNotMatch(said.err, /disk is mounted/);
    });

    onMachine("a disk of another program in the place of ours stops no uninstall", async (on) => {
      await on.ok("uninstall");
      for (const dir of [on.code, on.state]) {
        mkdirSync(dir, { recursive: true });
        writeFileSync(`${dir}/table`, THEIRS);
        on.changes(mounted(on, dir, 24));
        const said = await on.ok("uninstall");
        on.changes();
        assert.equal(readFileSync(`${dir}/table`, "utf8"), THEIRS);
        assert.ok(said.err.includes(`${dir} stays: nothing in it says that verax install made it`), said.err);
        assert.equal(said.out, "nothing to remove\n");
        rmSync(dir, { recursive: true });
      }
    });

    onMachine("an uninstall that is typed while an upgrade waits for the service: nothing of what it took comes back", async (on) => {
      const upgrade = ["install", "--force", "--port", String(on.port), "--no-panel"];
      on.wait(400);
      for (const flags of BOTH) {
        await on.ok("uninstall", "--keep-state");
        let other: Promise<Run> | undefined;
        on.before((step) => {
          if (step === HEALTH) other ??= on.run("uninstall", ...flags);
          return null;
        });
        const said = await on.run(...upgrade);
        on.before();
        const { user, group } = on.has();
        const stays = flags.length > 0;
        assert.deepEqual([said.code, (await other)?.code, on.running(), existsSync(on.code), existsSync(on.service)], [1, 0, false, false, false], said.err);
        assert.deepEqual([existsSync(`${on.state}/verax.env`), existsSync(on.kept), user, group], [stays, stays, stays, stays], said.err);
        await on.ok(...upgrade);
      }
    });

    onMachine("a service of ours that has nothing else of Verax beside it takes no directory with it", async (on) => {
      if (platform !== "darwin") return;
      const mine = [`${on.code}/bin/start`, `${on.state}/verax.env`];
      for (const at of [on.code, on.state, on.marker]) rmSync(at, { recursive: true, force: true });
      writeFileSync(on.service, THEIRS);
      for (const file of mine) {
        mkdirSync(dirname(file), { recursive: true });
        writeFileSync(file, THEIRS);
      }
      const said = await on.ok("uninstall");
      assert.deepEqual([on.running(), existsSync(on.service)], [false, false], said.err);
      for (const file of mine) {
        assert.equal(readFileSync(file, "utf8"), THEIRS);
        assert.ok(said.err.includes(`${dirname(file).replace(/\/bin$/, "")} stays: nothing in it says`), said.err);
      }
    });

    onMachine("settings that the disk does not give are not taken for somebody's", async (on) => {
      on.stop();
      for (const at of [on.code, on.marker, on.service]) rmSync(at, { recursive: true, force: true });
      on.looks((step) => step.startsWith("openSync ") && step.endsWith("/verax.env"));
      const said = await on.run("uninstall");
      on.looks();
      assert.deepEqual([said.code === 0, existsSync(`${on.state}/verax.env`)], [false, true], said.err);
      assert.match(said.err, /verax\.env could not be read/);
      await on.ok("uninstall");
      assert.equal(existsSync(on.state), false);
    });

    onMachine("an account that no record calls ours stays and is named, one that was there before stays, and one of ours goes", async (on) => {
      const names = platform === "darwin" ? ["user _verax", "group _verax"] : ["account verax", "group verax"];
      const back = on.copy();
      const whole = await on.ok("uninstall");
      assert.deepEqual([unclaimed(whole), on.has().user, on.has().group], [[], false, false], whole.err);
      const clean = await on.run("uninstall");
      assert.deepEqual([clean.code, clean.out, clean.err], [0, "nothing to remove\n", ""]);
      // An uninstall up to 0.13.1 whose state directory cannot go ends there, and its record went with the code.
      for (const [user, group, stay] of [[true, true, names], [false, true, names.slice(1)]] as const) {
        on.setAccount({ user, group });
        const said = await on.run("uninstall");
        assert.deepEqual([said.code, said.out, unclaimed(said)], [0, "nothing to remove\n", stay], said.err);
        assert.deepEqual([on.has().user, on.has().group], [user, group], said.err);
        const kept = await on.run("uninstall", "--keep-state");
        assert.deepEqual([kept.code, kept.err], [0, ""]);
        typeThem(on, said);
        assert.deepEqual([on.has().user, on.has().group], [false, false], said.err);
      }
      on.setAccount({ user: true, group: true });
      mkdirSync(dirname(on.kept), { recursive: true });
      writeFileSync(on.kept, '{ "theirs": 1 }\n');
      const other = await on.run("uninstall");
      assert.deepEqual([other.code, unclaimed(other), existsSync(on.kept)], [0, names, true], other.err);
      rmSync(on.kept);
      // Nor is what a file with the name of the record says of the account, when no install wrote that file.
      for (const said of [{}, { version: "0.14.0" }, { codeDir: on.code }, { version: 14, codeDir: on.code }, { version: "0.14.0", codeDir: null }]) {
        mkdirSync(dirname(on.marker), { recursive: true });
        writeFileSync(on.marker, `${JSON.stringify({ ...said, createdUser: true, createdGroup: true }, null, 2)}\n`);
        const claimed = await on.run("uninstall");
        assert.deepEqual([claimed.code, unclaimed(claimed), on.has().user, on.has().group], [0, names, true, true], claimed.err);
        assert.equal(existsSync(on.marker), true, claimed.err);
        rmSync(dirname(on.marker), { recursive: true });
      }
      // One that could not be asked for is told of as well.
      let asked = 0;
      on.before((step) => (/getent (?:passwd|group) root verax$|dscl \. -read \/(?:Users|Groups)\/_verax /.test(step) ? ((asked += 1), REFUSED) : null));
      const unanswered = await on.run("uninstall");
      on.before();
      const unknown = names.map((name) => `whether ${name} is there could not be read. If an install left it, run verax uninstall again\n`).join("");
      assert.deepEqual([unanswered.code, unanswered.err, asked], [0, unknown, 2]);
      await back();
      const record = JSON.parse(readFileSync(on.marker, "utf8")) as Record<string, unknown>;
      assert.deepEqual([record.createdUser, record.createdGroup], [true, true]);
      writeFileSync(on.marker, `${JSON.stringify({ ...record, createdUser: false, createdGroup: false }, null, 2)}\n`);
      const before = await on.ok("uninstall");
      assert.deepEqual([unclaimed(before), existsSync(on.state), on.has().user], [[], false, true], before.err);
    });

    onMachine("a question about the account that gets no answer says nothing of whose it is", async (on) => {
      const upgrade = ["install", "--force", "--port", String(on.port), "--no-panel"];
      const name = platform === "darwin" ? "_verax" : "verax";
      const asks = platform === "darwin" ? /dscl \. -(?:read|list) \/(?:Users|Groups)(?:\/_verax)? |\/id -u _verax$/ : /getent (?:passwd|group) root verax$/;
      await on.ok("uninstall", "--keep-state");
      for (const record of [true, false]) {
        if (!record) rmSync(on.kept);
        const back = on.copy();
        let count = 0;
        on.before((step) => (asks.test(step) && (count += 1), null));
        assert.equal((await on.run(...upgrade)).code, record ? 0 : 78);
        assert.ok(count > 0);
        for (let nth = 1; nth <= count; nth += 1) {
          back();
          const was = on.digest();
          let asked = 0;
          on.before((step) => (asks.test(step) && (asked += 1) === nth ? REFUSED : null));
          const said = await on.run(...upgrade);
          on.before();
          assert.deepEqual([said.code, said.err], [78, `refusing: the account ${name} could not be read, so it is not known whose it is. Run the same command again\n`], `${nth} of ${count}`);
          assert.equal(on.digest(), was);
          const again = await on.run(...upgrade);
          assert.equal(again.code, record ? 0 : 78, again.err);
          if (record) on.upgraded(again.err);
        }
        back();
      }
    });

    onMachine("an account that an install which was stopped left without a number is made whole, or named with the command that deletes it", async (on) => {
      if (platform !== "darwin") return;
      const install = ["install", "--port", String(on.port), "--no-panel"];
      await on.ok("uninstall");
      const back = on.copy();
      for (const [made, code] of [
        [[["/Users/_verax"]], 0],
        [[["/Groups/_verax"]], 0],
        [[["/Users/_verax"], ["/Users/_verax", "UniqueID", "321"]], 78],
      ] as const) {
        for (const words of made) on.tool(["dscl", ".", "-create", ...words]);
        const said = await on.run(...install);
        assert.equal(said.code, code, said.err);
        if (code !== 0) for (const words of named(said)) on.tool(words);
        if (code !== 0) await on.ok(...install);
        back();
      }
    });

    onMachine("a place whose name a terminal would not show is named in a command that can be typed", async (on) => {
      const place = `${on.root}/Bu\u0308yu\u0308k disk's`;
      mkdirSync(place);
      renameSync(on.state, `${place}/state`);
      symlinkSync(`${place}/state`, on.state, "junction");
      on.setOwnerName(platform === "linux" ? "verax" : "_verax");
      const said = await on.run("uninstall");
      const line = / with everything in it \((.+)\), then run verax uninstall again$/m.exec(said.err)?.[1] ?? "";
      assert.match(line, /^\S*chown -R root:\w+ \$'[ -~]+'$/, said.err);
      const word = line.slice(line.indexOf("$'"));
      const bytes = word.slice(2, -1).replace(/\\x([0-9a-f]{2})/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
      assert.equal(realpathSync(Buffer.from(bytes, "latin1").toString("utf8")), realpathSync(`${place}/state`));
      if (sep !== "/" || process.env.OS === "Windows_NT") return;
      const asBash = (typed: string): string => spawnSync("bash", ["-c", `printf %s ${typed}`], { encoding: "utf8" }).stdout;
      assert.equal(asBash(word), realpathSync(`${place}/state`));
      // Windows has no name with this one in it.
      const slash = `${on.root}/a\\b`;
      renameSync(place, slash);
      rmSync(on.state);
      symlinkSync(`${slash}/state`, on.state, "junction");
      const other = await on.run("uninstall");
      const typed = / with everything in it \(\S*chown -R root:\w+ (.+)\), then run verax uninstall again$/m.exec(other.err)?.[1] ?? "";
      assert.equal(asBash(typed), realpathSync(`${slash}/state`), other.err);
    });

    it("a panel record in the code that somebody changed goes with the code when the install fails, and is not said to be kept", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node, true);
      try {
        const record = `${on.code}/panel.json`;
        let was = "";
        on.before((step) => {
          if (step !== HEALTH) return null;
          was = readFileSync(record, "utf8");
          writeFileSync(record, THEIRS);
          return REFUSED;
        });
        on.wait(400);
        const said = await on.run("install", "--port", String(on.port), "--panel-port", String(on.panelPort));
        on.before();
        assert.deepEqual([said.code === 0, was === "", existsSync(on.code), keptAs(said, record)], [false, false, false, null], said.err);
      } finally {
        on.close();
      }
    });

    it("a file of somebody's in the place of a record is kept beside the code, and is there when the install fails", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      // It has what a record of an install has, and none of a panel.
      const other = `${JSON.stringify({ version: "1.0.0", codeDir: "/srv/theirs" })}\n`;
      const cases = [
        ...["with a panel", "--no-panel"].flatMap((panel) => [THEIRS, other].map((text) => ({ name: "panel.json", panel, text }))),
        ...(platform === "linux" ? [{ name: "install.json", panel: "with a panel", text: THEIRS }] : []),
      ];
      for (const { name, panel, text } of cases) {
        const on = await machine(platform, node, true);
        try {
          const what = `${name}, ${panel}, ${text}`;
          const record = `${on.code}/${name}`;
          let saved = false;
          on.before((step) => {
            // The code has come, and the record of the install has not.
            if (!saved && existsSync(`${on.code}/node_modules`)) {
              writeFileSync(record, text);
              saved = true;
            }
            return step === HEALTH ? REFUSED : null;
          });
          on.wait(150);
          const said = await on.run("install", "--port", String(on.port), ...(panel === "--no-panel" ? [panel] : ["--panel-port", String(on.panelPort)]));
          on.before();
          assert.deepEqual([said.code === 0, saved, existsSync(on.code)], [false, true, false], `${what}: ${said.err}`);
          const kept = keptAs(said, record);
          assert.ok(kept !== null, `${what}: ${said.err}`);
          assert.equal(existsSync(kept) && readFileSync(kept, "utf8"), text, `${what}: ${said.err}`);
        } finally {
          on.close();
        }
      }
    });

    onMachine("one sign of an install is enough for an uninstall, the code goes with one of its own, and the state with any but a record", async (on) => {
      const back = on.copy();
      const signs = {
        record: on.marker, packages: `${on.code}/node_modules`, list: `${on.code}/MANIFEST.sha256`, settings: `${on.state}/verax.env`, service: on.service,
      };
      for (const left of Object.keys(signs)) {
        for (const [sign, at] of Object.entries(signs)) if (sign !== left) rmSync(at, { recursive: true });
        writeFileSync(`${on.code}/more`, "");
        const said = await on.run("uninstall");
        const stays = { [on.code]: left !== "packages" && left !== "list", [on.state]: left === "record" };
        assert.deepEqual([existsSync(`${on.code}/more`), existsSync(on.state), on.running()], [...Object.values(stays), false], `${left}: ${said.err}`);
        // Its account goes only with the state. The other signs do not say whose it is.
        assert.deepEqual([said.code, on.has().user, unclaimed(said).length], left === "record" ? [1, true, 0] : [0, true, 2], `${left}: ${said.err}`);
        for (const [at, one] of Object.entries(stays)) {
          assert.equal(said.err.includes(`${at} stays: nothing in it says that verax install made it`), one, `${left}: ${said.err}`);
        }
        back();
      }
    });

    it("settings that somebody wrote while a first install waits are kept when it fails", async (t) => {
      const node = standInNode();
      if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
      const on = await machine(platform, node, false);
      try {
        const settings = `${on.state}/verax.env`;
        const bare = on.copy();
        const found = on.found();
        // A full disk has no room for the directory that they are moved into.
        for (const [theirs, full] of [[true, false], [true, true], [false, true], [false, false]]) {
          on.wait(150);
          on.before((step) => {
            if (step !== HEALTH) return null;
            if (theirs) appendFileSync(settings, `# ${THEIRS}`);
            return REFUSED;
          });
          let asked = 0;
          on.changes((step) => (full && /^mkdirSync \/.*-kept\.[0-9a-f]{8}$/.test(step) ? ((asked += 1), "ENOSPC") : undefined));
          const failed = await on.run("install", "--port", String(on.port), "--no-panel");
          on.before();
          on.changes();
          assert.deepEqual([failed.code === 0, on.has().user, asked > 0], [false, false, full], failed.err);
          const at = keptAs(failed, settings);
          if (theirs && !full) {
            assert.ok(at !== null && readFileSync(at, "utf8").endsWith(`# ${THEIRS}`), failed.err);
            assert.equal(existsSync(on.state), false, failed.err);
            // The file is the service's still. The next account can get its number, and with it what the settings say.
            assert.deepEqual(readdirSync(dirname(at)), ["verax.env"]);
            if (process.platform !== "win32") assert.equal(lstatSync(dirname(at)).mode & 0o777, 0o700);
          } else if (theirs) {
            assert.ok(at === null && failed.err.includes(`${settings} was not moved, and ${on.state} stays with it: `), failed.err);
            assert.deepEqual([readFileSync(settings, "utf8").endsWith(`# ${THEIRS}`), on.owner()], [true, "root"], failed.err);
          } else found(failed.err);
          bare();
        }
      } finally {
        on.close();
      }
    });

    if (platform === "darwin") {
      onMachine("beside the code, only a file has the name of a file and only a directory that of a directory", async (on) => {
        const root = dirname(on.marker);
        const [file, dir] = [`${root}/install.json.123.00ff00ff00ff00ff.tmp`, `${root}/.install-tmp-${"0a".repeat(16)}`];
        const back = on.copy();
        for (const flags of BOTH) {
          mkdirSync(file);
          writeFileSync(`${file}/theirs`, THEIRS);
          writeFileSync(dir, THEIRS);
          const said = await on.ok("uninstall", ...flags);
          assert.deepEqual([readFileSync(`${file}/theirs`, "utf8"), readFileSync(dir, "utf8")], [THEIRS, THEIRS], said.err);
          back();
          writeFileSync(file, "{");
          mkdirSync(`${dir}/npm`, { recursive: true });
          await on.ok("uninstall", ...flags);
          assert.deepEqual([existsSync(file), existsSync(dir)], [false, false]);
          back();
        }
      });
    }

    onMachine("an install where one is installed says how that is upgraded", async (on) => {
      const was = on.digest();
      const said = await on.run("install", "--port", String(on.port), "--no-panel");
      assert.equal(said.code, 78, said.err);
      assert.match(said.err, /uninstall --keep-state\r?\n.*install --force/);
      assert.deepEqual([on.digest() === was, on.running()], [true, true]);
      // The service has that port, and its settings, which say so, are gone.
      rmSync(`${on.state}/verax.env`);
      const without = await on.run("install", "--port", String(on.port), "--no-panel");
      assert.equal(without.code, 78, without.err);
      assert.match(without.err, /uninstall --keep-state\r?\n.*install --force/);
      assert.doesNotMatch(without.err, /port-busy/);
    });

    onMachine("a service file that stands there is named before an install makes anything", async (on) => {
      await on.ok("uninstall");
      mkdirSync(dirname(on.service), { recursive: true });
      writeFileSync(on.service, THEIRS);
      const steps: string[] = [];
      on.before((step) => (steps.push(step), null));
      const said = await on.run("install", "--port", String(on.port), "--no-panel");
      on.before();
      assert.equal(said.code, 78, said.err);
      assert.ok(said.err.includes(`refusing: ${on.service} is there already`), said.err);
      assert.ok(steps.length > 0);
      assert.deepEqual(steps.filter((step) => /npm|useradd|groupadd|dscl \. -create|chown|chmod|^(mkdir|writeFile|rename)Sync/.test(step)), []);
      assert.equal(readFileSync(on.service, "utf8"), THEIRS);
    });

    onMachine("a file that comes into the place of the record while that is written is kept", async (on) => {
      await on.ok("uninstall");
      let came = false;
      on.before((step) => {
        if (step.startsWith("writeFileSync ") && step.includes(basename(on.marker)) && !existsSync(on.marker)) {
          writeFileSync(on.marker, THEIRS);
          came = true;
        }
        return null;
      });
      const said = await on.run("install", "--port", String(on.port), "--no-panel");
      on.before();
      assert.deepEqual([came, said.code], [true, 0], said.err);
      assert.equal(readFileSync(keptAs(said, on.marker) ?? on.marker, "utf8"), THEIRS, said.err);
      assert.equal(on.running(), true);
    });

    onMachine("a stopped service is not what has a port that is taken", async (on) => {
      on.tool(platform === "linux" ? ["systemctl", "stop", "verax"] : ["launchctl", "bootout", "system/com.verax-ai.body"]);
      assert.equal(on.running(), false);
      for (const at of [on.code, on.state, on.marker, on.service, on.kept]) rmSync(at, { recursive: true, force: true });
      const other = createServer().listen(on.port, "127.0.0.1");
      try {
        await once(other, "listening");
        const said = await on.run("install", "--port", String(on.port), "--no-panel");
        assert.equal(said.code, 78, said.err);
        assert.ok(said.err.includes(`port-busy:${on.port}`), said.err);
      } finally {
        other.close();
      }
    });

    onMachine("one question that the service manager does not answer stops nothing", async (on) => {
      const asks = platform === "linux" ? / show verax / : / print system\//;
      const back = on.copy();
      for (const command of [["uninstall", "--keep-state"], ["uninstall"], ["install", "--force"]]) {
        if (command[0] === "install") await on.ok("uninstall", "--keep-state");
        const before = on.copy();
        for (let nth = 0, more = true; more; nth += 1) {
          let asked = 0;
          on.before((step) => (asks.test(step) && (asked += 1) - 1 === nth ? REFUSED : null));
          const said = await on.run(...command);
          on.before();
          more = asked > nth;
          assert.equal(said.code, 0, `${command.join(" ")}, question ${nth}: ${said.err}`);
          before();
        }
        back();
      }
    });

    if (platform === "linux") {
      const other: ExecResult = { status: 0, stdout: "LoadState=loaded\nActiveState=active\nFragmentPath=/usr/lib/systemd/system/verax.service\n", stderr: "" };

      onMachine("a link that another program has in the place of the service file stays there, and all of the install goes", async (on) => {
        on.stop();
        rmSync(on.service);
        symlinkSync(on.home, on.service, "junction");
        const steps: string[] = [];
        on.before((step) => {
          if (/\/systemctl (?!show )/.test(step)) steps.push(step);
          return / show verax /.test(step) ? other : null;
        });
        const said = await on.ok("uninstall");
        on.before();
        assert.deepEqual([lstatSync(on.service).isSymbolicLink(), readdirSync(dirname(on.service)), steps], [true, [basename(on.service)], []], said.err);
        on.gone(said.err);
      });

      onMachine("a service that was started again is stopped while its name is still its own", async (on) => {
        for (const unanswered of [0, 1, 2]) {
          const back = on.copy();
          let [asked, started, again] = [0, false, false];
          on.before((step) => {
            if (existsSync(on.service)) return null;
            if (!started) on.start();
            started = true;
            again ||= /systemctl daemon-reload$/.test(step);
            if (!/ show verax /.test(step)) return null;
            // Once systemd has read its files again, the name is that of another program, which has a unit in its own directory.
            if (again) return other;
            return (asked += 1) <= unanswered ? REFUSED : null;
          });
          const said = await on.run("uninstall", "--keep-state");
          on.before();
          assert.deepEqual([said.code, on.running()], [0, false], `${unanswered} unanswered: ${said.err}`);
          back();
        }
      });
    }

    onMachine("a directory that was moved to another disk: the uninstall takes the link in its place, and says where the files stay", async (on) => {
      const back = on.copy();
      const disk = join(on.root, "disk");
      const moved = (dir: string): string[] => {
        renameSync(dir, disk);
        symlinkSync(disk, dir, "junction");
        return readdirSync(disk).sort();
      };
      /** The next account could get the number of the one that is gone, and with it the keys. */
      const kept = async (files: string[]): Promise<void> => {
        for (const tries of ["first", "second"]) {
          const said = await on.run("uninstall");
          const left = [lstatSync(on.state).isSymbolicLink(), on.has().user, on.has().group, existsSync(on.kept)];
          assert.deepEqual([said.code, ...left, readdirSync(disk).sort()], [1, true, true, true, true, files], `${tries}: ${said.err}`);
          assert.match(said.err, / stays, for \S+disk belongs to it, or something in it, and .+ leads there\. Delete both, or give the directory to root with everything in it \(.+chown -R root:\w+ \S+disk'?\), then run verax uninstall again$/m);
          assert.doesNotMatch(said.out, /removed: (account|user|group) /);
        }
      };
      /** The keys can be on a disk that is not mounted now. */
      const nowhere = async (): Promise<void> => {
        const said = await on.run("uninstall");
        const left = [lstatSync(on.state).isSymbolicLink(), on.has().user, on.has().group, existsSync(on.kept), existsSync(on.code)];
        assert.deepEqual([said.code, ...left], [1, true, true, true, true, false], said.err);
        assert.match(said.err, / stays, for .+ leads to \S+disk, which cannot be reached now\. Mount the disk that it is on, or delete the link if that directory is gone, then run verax uninstall again$/m);
      };
      const mounted = moved(on.state);
      on.setOwnerName(platform === "linux" ? "verax" : "_verax");
      renameSync(disk, `${disk}-away`);
      await nowhere();
      renameSync(`${disk}-away`, disk);
      await kept(mounted);
      rmSync(disk, { recursive: true });
      await nowhere();
      on.setOwnerName(undefined);
      unlinkSync(on.state);
      const gone = await on.ok("uninstall");
      on.gone(gone.err);
      back();
      for (const dir of [on.state, on.code]) {
        const files = moved(dir);
        if (dir === on.state) {
          await kept(files);
          on.tool(["chown", "-R", "root", disk]);
        }
        const said = await on.ok("uninstall");
        assert.deepEqual([lstatSync(dir, { throwIfNoEntry: false }), readdirSync(disk).sort()], [undefined, files], said.err);
        assert.match(said.err, new RegExp(`^${dir} was a link\\. What it leads to stays: \\S+disk$`, "m"));
        on.gone(said.err);
        rmSync(disk, { recursive: true });
        back();
      }
      // Without an account there is nothing to wait for.
      moved(on.state);
      rmSync(disk, { recursive: true });
      on.setAccount({ user: false, group: false });
      const said = await on.ok("uninstall");
      assert.equal(lstatSync(on.state, { throwIfNoEntry: false }), undefined, said.err);
      on.gone(said.err);
    });

    onMachine("a state directory that was root's is root's again after an install that failed", async (on) => {
      await on.ok("uninstall", "--keep-state");
      on.setAccount({ user: false, group: false });
      on.giveToRoot();
      const args = ["install", "--port", String(on.port), "--no-panel", "--force"];
      const back = on.copy();
      on.wait(150);
      on.before((step) => (step === HEALTH ? REFUSED : null));
      const failed = await on.run(...args);
      on.before();
      assert.deepEqual([failed.code === 0, on.owner(), on.has().user], [false, "root", false], failed.err);
      on.wait(0);
      await on.ok(...args);
      back();
      // When it cannot be given back, the account that it is of stays, and both commands are named.
      let taken = 0;
      on.wait(150);
      on.before((step) => (step === HEALTH || (step === `take ${on.state}` && (taken += 1) === 2) ? REFUSED : null));
      const stuck = await on.run(...args);
      on.before();
      assert.deepEqual([on.owner(), on.has().user], ["service", true], stuck.err);
      const group = platform === "linux" ? "root" : "wheel";
      // As a shell takes it: on macOS the path has a space.
      const give = stuck.err.indexOf(`chown -R root:${group} ${platform === "linux" ? on.state : `'${on.state}'`}\n`);
      const then = stuck.err.search(platform === "linux" ? /userdel verax$/m : /dscl \. -delete \/Users\/_verax$/m);
      assert.ok(give >= 0 && then > give, stuck.err);
      // Not before what stopped it is looked at: that command would give a second name of somebody's file away too.
      assert.match(stuck.err, /^refusing: stopped\n.* was not given back to root\. When that is settled, and before its account is deleted, run: /m);
    });
  });
}

describe("win32: what is not of Verax", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("a file of somebody's beside the token, and one in code without a whole list", async () => {
    const on = await windowsMachine();
    try {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const tokens = join(dirname(on.state), "agent-token");
      const [sid = ""] = readdirSync(tokens);
      const back = on.copy();
      for (const flags of BOTH) {
        const theirs = ["panel.json", "theirs.json"];
        for (const name of theirs) writeFileSync(join(tokens, sid, name), THEIRS);
        const said = await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
        assert.deepEqual(readdirSync(join(tokens, sid)).sort(), theirs, said.err);
        for (const name of theirs) assert.equal(readFileSync(join(tokens, sid, name), "utf8"), THEIRS);
        assert.ok(said.err.includes(join(tokens, sid)), said.err);
        assert.ok(!said.out.includes(join(tokens, sid)), said.out);
        await back();
        const { out } = await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
        assert.equal(existsSync(join(tokens, sid)), false);
        assert.ok(out.includes(`removed: ${join(tokens, sid)}\n`), out);
        await back();
      }
      rmSync(join(on.code, "MANIFEST.sha256"));
      writeFileSync(join(on.code, "node_modules", "theirs.json"), THEIRS);
      const said = await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
      const beside = readdirSync(dirname(on.code)).filter((name) => name.startsWith(`${basename(on.code)}.`));
      assert.equal(beside.length, 1, said.err);
      assert.equal(readFileSync(join(dirname(on.code), beside[0] ?? "", "node_modules", "theirs.json"), "utf8"), THEIRS);
      assert.ok(said.err.includes(beside[0] ?? "nothing"), said.err);
    } finally {
      on.close();
    }
  });

  it("an uninstall that is typed while an upgrade waits for the service is turned away, and takes everything afterwards", async () => {
    const on = await windowsMachine();
    try {
      const upgrade = ["install", "--force", "--port", String(on.port), "--no-panel"];
      await on.ok(...upgrade);
      on.wait(400);
      for (const flags of BOTH) {
        await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
        let other: Promise<Run> | undefined;
        on.before((step) => {
          if (step === HEALTH) other ??= uninstalled(on, ["uninstall", ...flags]);
          return null;
        });
        const said = await on.run(...upgrade);
        on.before();
        const turned = await other;
        assert.deepEqual([said.code, turned?.code, on.running(), on.registered(), existsSync(on.code)], [0, 75, true, true, true], said.err);
        assert.match(turned?.err ?? "", /^Another verax install or uninstall is running\. Wait until it has ended\.\nRun: /);
        await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
        assert.deepEqual([on.running(), on.registered(), existsSync(on.code)], [false, false, false]);
        assert.equal(existsSync(join(on.state, "verax.env")), flags.length > 0);
        await on.ok(...upgrade);
      }
    } finally {
      on.close();
    }
  });

  it("a directory that another program holds is no disk", async () => {
    const on = await windowsMachine();
    try {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      on.changes((step) => (/^(rmSync|rmdirSync) .*\/Verax\/state$/.test(step) ? "EBUSY" : undefined));
      const said = await uninstalled(on, ["uninstall"]);
      on.changes();
      assert.deepEqual([said.code, readdirSync(on.state)], [1, []], said.err);
      assert.doesNotMatch(said.err, /disk is mounted/);
      await uninstalled(on, ["uninstall"], { as: "ok" });
      assert.equal(existsSync(on.state), false);
    } finally {
      on.close();
    }
  });
});

describe("win32: links to somewhere else", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  /** A machine with a directory of somebody's outside Verax, and what makes a link to it. */
  const withLinks = async (body: (on: Awaited<ReturnType<typeof windowsMachine>>, link: (at: string | Buffer, to?: string) => void) => Promise<void>): Promise<void> => {
    const on = await windowsMachine();
    const elsewhere = join(on.root, "elsewhere");
    // With names that Verax has as well: what goes through a link would take them.
    const theirs = ["theirs.txt", "agent.token", join("S-1-5-21-1", "agent.token")].map((name) => join(elsewhere, name));
    try {
      for (const file of theirs) {
        mkdirSync(dirname(file), { recursive: true });
        writeFileSync(file, THEIRS);
      }
      mkdirSync(join(elsewhere, "empty"));
      await body(on, (at, to = "") => symlinkSync(join(elsewhere, to), at, "junction"));
      for (const file of theirs) assert.equal(existsSync(file) && readFileSync(file, "utf8"), THEIRS, file);
      assert.deepEqual(readdirSync(join(elsewhere, "empty")), []);
    } finally {
      await on.close();
    }
  };

  it("one beside the token stays, and stops no uninstall", () =>
    withLinks(async (on, link) => {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const tokens = join(dirname(on.state), "agent-token");
      const at = join(tokens, readdirSync(tokens)[0] ?? "");
      const back = on.copy();
      for (const name of ["panel.json", "agent.token", "elsewhere"]) {
        for (const flags of BOTH) {
          rmSync(join(at, name), { force: true });
          link(join(at, name));
          const said = await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
          assert.deepEqual([on.registered(), existsSync(on.code), existsSync(on.state)], [false, false, flags.length > 0], said.err);
          assert.ok(said.err.includes(`${at} stays: ${name} is not from this install`), said.err);
          assert.equal(lstatSync(join(at, name)).isSymbolicLink(), true);
          await back();
        }
      }
    }));

  it("one in the code or in the state, or where the token's directory is, is named before the first step", () =>
    withLinks(async (on, link) => {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const tokens = join(dirname(on.state), "agent-token");
      const inside = [on.code, join(on.code, "node_modules")].map((dir) => join(dir, "elsewhere"));
      const inState = [on.state, join(on.state, "local-issuer")].map((dir) => join(dir, "elsewhere"));
      for (const at of [...inside, join(tokens, readdirSync(tokens)[0] ?? ""), tokens, ...inState]) {
        const own = existsSync(at);
        if (own) renameSync(at, `${at}.own`);
        link(at);
        const later = inState.includes(at);
        for (const flags of BOTH) {
          const said = await uninstalled(on, ["uninstall", ...flags]);
          assert.equal(said.code, 78, said.err);
          const why = flags.length > 0 && at.startsWith(on.code) ? "is not of the install" : "is a reparse point. Move it, then run the same command";
          assert.ok(said.err.includes(`refusing: ${at} ${why}`) && said.err.endsWith("; nothing was removed\n"), said.err);
          assert.equal(said.out, later ? STOPPED : "");
          assert.equal(said.first?.code, at === inState[0] && flags === BOTH[0] ? 3010 : undefined);
        }
        assert.deepEqual([on.running(), on.registered(), existsSync(join(on.code, "MANIFEST.sha256")), existsSync(join(on.state, "verax.env"))], [!later, true, true, true]);
        rmdirSync(at);
        if (own) renameSync(`${at}.own`, at);
      }
      await uninstalled(on, ["uninstall"], { as: "ok" });
      assert.deepEqual([existsSync(on.code), existsSync(on.state), existsSync(tokens) && readdirSync(tokens).length > 0], [false, false, false]);
    }));

  it("one in the place of a node_modules directory that the install had made stays, and stops no uninstall", () =>
    withLinks(async (on, link) => {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const marker = join(dirname(on.state), "install.json");
      const made = [join(dirname(on.code), "node_modules"), join(on.root, "node_modules")];
      writeFileSync(marker, `${JSON.stringify({ ...JSON.parse(readFileSync(marker, "utf8")), parentModuleDirs: made }, null, 2)}\n`);
      for (const dir of made) {
        assert.equal(existsSync(dir), false);
        link(dir);
      }
      const said = await uninstalled(on, ["uninstall"], { as: "ok" });
      for (const dir of made) {
        assert.equal(lstatSync(dir).isSymbolicLink(), true, said.err);
        assert.ok(said.err.includes(`${dir} stays: it is not from this install\n`), said.err);
        rmdirSync(dir);
      }
      assert.deepEqual([existsSync(on.code), existsSync(on.state)], [false, false]);
    }));

  it("one in the place of the code or of the state is named, and stays, also where nothing is installed", () =>
    withLinks(async (on, link) => {
      for (const at of [on.code, on.state]) {
        mkdirSync(dirname(at), { recursive: true });
        for (const to of ["", "empty"]) {
          link(at, to);
          for (const flags of BOTH) {
            const said = await uninstalled(on, ["uninstall", ...flags]);
            // The state is not asked about where it is to stay.
            const met = at === on.code || flags.length === 0;
            const before = at === on.state ? STOPPED : "";
            assert.deepEqual([said.code, said.out, lstatSync(at).isSymbolicLink()], [met ? 78 : 0, `${before}${met ? "" : "nothing to remove\n"}`, true], said.err);
            assert.equal(said.err.includes(`refusing: ${at} is a reparse point. Move it, then run the same command; nothing was removed\n`), met, said.err);
          }
          rmdirSync(at);
        }
      }
    }));

  it("one that comes while an uninstall runs stops it there, and the same command goes on", () =>
    withLinks(async (on, link) => {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const at = join(on.state, "to\u202eelsewhere");
      let came = false;
      on.changes(() => {
        if (!came) {
          came = true;
          link(at);
        }
        return undefined;
      });
      const said = await uninstalled(on, ["uninstall"]);
      on.changes();
      // 78 is for a command that has changed nothing.
      assert.equal(said.code, 1, said.err);
      assert.ok(said.err.includes(`${join(on.state, "to\\u202eelsewhere")} is a reparse point. Move it, then run the same command\n`), said.err);
      assert.deepEqual([on.registered(), existsSync(on.code), existsSync(at)], [false, false, true]);
      rmdirSync(at);
      await uninstalled(on, ["uninstall"], { as: "ok" });
      assert.equal(existsSync(on.state), false);
    }));

  it("one in a directory whose name is no text stops all three commands before anything is changed", () =>
    withLinks(async (on, link) => {
      const install = ["install", "--port", String(on.port), "--no-panel"];
      await on.ok(...install);
      const refused = async (...commands: string[][]): Promise<void> => {
        const odd = oddDir(on.state)!;
        const at = Buffer.concat([odd, Buffer.from(`${sep}link`)]);
        link(at);
        const was = [on.registered(), existsSync(on.code)];
        for (const argv of commands) {
          const said = argv[0] === "uninstall" ? await uninstalled(on, argv) : await on.run(...argv);
          assert.deepEqual([said.code, on.registered(), existsSync(on.code)], [78, ...was], said.err);
          assert.ok(said.err.includes(`refusing: ${at} is a reparse point. Move it, then run the same command`), said.err);
        }
        for (const dir of [at, odd]) rmdirSync(dir);
      };
      await refused(["uninstall"], ["uninstall", "--keep-state"]);
      await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
      await refused([...install, "--force"]);
      await on.ok(...install, "--force");
    }));

  it("a file with the name of the token's directory stays, and stops no uninstall", () =>
    withLinks(async (on) => {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const tokens = join(dirname(on.state), "agent-token");
      const at = join(tokens, readdirSync(tokens)[0] ?? "");
      rmSync(at, { recursive: true });
      writeFileSync(at, THEIRS);
      const back = on.copy();
      for (const flags of BOTH) {
        const said = await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
        assert.equal(readFileSync(at, "utf8"), THEIRS);
        assert.ok(said.err.includes(`${at} stays: it is not from this install\n`), said.err);
        assert.ok(!said.out.includes(at), said.out);
        await back();
      }
    }));

  it("a first install that fails follows none on its way back", () =>
    withLinks(async (on, link) => {
      const root = dirname(on.state);
      const tokens = join(root, "agent-token");
      on.wait(150);
      const back = on.copy();
      for (const at of [join(tokens, "S-1-5-21-2"), join(tokens, "S-1-5-21-1"), tokens]) {
        let came = false;
        on.before((step) => {
          if (step !== HEALTH) return null;
          if (!came) {
            came = true;
            if (existsSync(at)) renameSync(at, join(on.root, "own"));
            link(at);
          }
          return REFUSED;
        });
        const said = await on.run("install", "--port", String(on.port), "--no-panel");
        on.before();
        // Behind the enabling the install is not taken back, so the way back does not follow the link either.
        assert.equal(said.code, 1, said.err);
        assert.equal(said.err.includes("It is not taken back."), true, said.err);
        assert.equal(lstatSync(at).isSymbolicLink(), true, said.err);
        assert.equal(said.err.includes(`${root} stays: agent-token is not from this install`), false, said.err);
        for (const file of ["agent.token", join("S-1-5-21-1", "agent.token")]) assert.equal(existsSync(join(on.root, "elsewhere", file)), true, `${at}: ${file}`);
        rmdirSync(at);
        rmSync(join(on.root, "own"), { recursive: true, force: true });
        on.takeOut();
        await back();
      }
    }));

  it("one in a directory of another program is no reason to stop", () =>
    withLinks(async (on, link) => {
      for (const dir of [on.code, on.state]) {
        mkdirSync(dir, { recursive: true });
        link(join(dir, "elsewhere"));
      }
      for (const flags of BOTH) {
        const said = await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
        assert.equal(said.out, flags.length > 0 ? `${STOPPED}nothing to remove\n` : madeGone(on.state), said.err);
        assert.ok(said.err.includes(`${on.code} stays: nothing in it says that verax install made it.`), said.err);
        for (const dir of [on.code, on.state]) assert.equal(lstatSync(join(dir, "elsewhere")).isSymbolicLink(), true);
      }
    }));
});

describe("win32: records and the account", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("a first install: a scanner's copy in the new root stops nothing, and a file of somebody's beside the token stays when it fails", async () => {
    const on = await windowsMachine();
    let scanner: ReturnType<typeof spawn> | undefined;
    try {
      const root = dirname(on.state);
      const flags = ["--port", String(on.port), "--no-panel"];
      const back = on.copy();
      const copy = join(root, "INSTALL.JSON.tmp");
      // It runs before the copy is there: the install waits a second for the copy to go, and a program can take longer to start.
      const waits = "process.stdout.write('.'); const t = setInterval(() => { if (!fs.existsSync(process.argv[1])) return; clearInterval(t); setTimeout(() => fs.rmSync(process.argv[1]), 200); }, 20)";
      scanner = spawn(process.execPath, ["-e", waits, copy], { stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
      const over = once(scanner, "exit").then(() => {
        throw new Error("the program that plays the scanner ended before it was ready");
      });
      await Promise.race([once(scanner.stdout!, "data"), over]);
      let put = false;
      on.before(() => {
        if (!put && existsSync(root)) {
          put = true;
          writeFileSync(copy, "{");
        }
        return null;
      });
      // Typed once: `ok` types a command again that a real scanner stopped.
      const first = await on.run("install", ...flags);
      on.before();
      assert.equal(first.code, 0, first.err);
      assert.ok(put);
      if (scanner.exitCode === null) await once(scanner, "exit");
      assert.deepEqual([scanner.exitCode, existsSync(copy)], [0, false]);
      await back();
      on.wait(150);
      let theirs = "";
      on.before((step) => {
        if (step !== HEALTH) return null;
        const [sid = ""] = readdirSync(join(root, "agent-token"));
        writeFileSync((theirs = join(root, "agent-token", sid, "theirs.json")), THEIRS);
        return REFUSED;
      });
      const failed = await on.run("install", ...flags);
      on.before();
      // Behind the enabling the install is not taken back: the file of somebody's stays where it is.
      assert.equal(failed.code, 1, failed.err);
      assert.equal(failed.err.includes("It is not taken back."), true, failed.err);
      assert.equal(existsSync(theirs) && readFileSync(theirs, "utf8"), THEIRS, failed.err);
    } finally {
      scanner?.kill();
      await on.close();
    }
  });

  it("directories of another program with these names are left alone", async () => {
    const on = await windowsMachine();
    try {
      const theirs = [join(on.code, "bin", "start.exe"), join(on.state, "data.db")];
      for (const file of theirs) {
        mkdirSync(dirname(file), { recursive: true });
        writeFileSync(file, THEIRS);
      }
      for (const flags of BOTH) {
        const said = await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
        assert.equal(said.out, flags.length > 0 ? `${STOPPED}nothing to remove\n` : madeGone(on.state), said.err);
        assert.ok(said.err.includes(`${on.code} stays: nothing in it says that verax install made it.`), said.err);
        assert.equal(said.err.includes(`${on.state} stays: `), flags.length === 0, said.err);
        for (const file of theirs) assert.equal(readFileSync(file, "utf8"), THEIRS);
      }
      const flags = ["--port", String(on.port), "--no-panel"];
      const refused = await on.run("install", ...flags);
      assert.equal(refused.code, 78, refused.err);
      for (const file of theirs) assert.equal(readFileSync(file, "utf8"), THEIRS);
      // The record of an install that is gone stays on Windows. What comes there later is no part of that install.
      for (const at of [on.code, on.state]) rmSync(at, { recursive: true });
      on.takeOut();
      await on.ok("install", ...flags);
      await uninstalled(on, ["uninstall"], { as: "ok" });
      assert.equal(existsSync(join(dirname(on.state), "install.json")), true);
      mkdirSync(dirname(theirs[0] ?? ""), { recursive: true });
      writeFileSync(theirs[0] ?? "", THEIRS);
      mkdirSync(on.state, { recursive: true });
      writeFileSync(theirs[1] ?? "", THEIRS);
      const said = await uninstalled(on, ["uninstall"], { as: "ok" });
      for (const at of theirs) assert.equal(existsSync(at) && readFileSync(at, "utf8"), THEIRS, said.err);
      for (const at of [on.code, on.state]) assert.ok(said.err.includes(`${at} stays: nothing in it says that verax install made it.`), said.err);
    } finally {
      await on.close();
    }
  });

  it("an account that no record calls ours stays and is named, and one of ours goes", async () => {
    const on = await windowsMachine();
    try {
      await on.ok("install", "--port", String(on.port), "--no-panel");
      const back = on.copy();
      const record = join(dirname(on.state), "install.json");
      for (const theirs of [false, true]) {
        rmSync(record);
        // What no install wrote says nothing of the account.
        if (theirs) writeFileSync(record, `${JSON.stringify({ createdAccount: true }, null, 2)}\n`);
        const said = await uninstalled(on, ["uninstall"], { as: "ok" });
        assert.deepEqual([unclaimed(said), on.has().user, existsSync(on.code), existsSync(on.state)], [[], false, false, false], said.err);
        assert.ok(said.out.includes("removed: account verax-svc\n"), said.out);
        assert.deepEqual(unclaimed(await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" })), []);
        typeThem(on, said);
        assert.equal(on.has().user, false, said.err);
        await back();
      }
      const whole = await uninstalled(on, ["uninstall"], { as: "ok" });
      assert.deepEqual([unclaimed(whole), on.has().user], [[], false], whole.err);
      assert.deepEqual(unclaimed(await uninstalled(on, ["uninstall"], { as: "ok" })), []);
    } finally {
      await on.close();
    }
  });

  it("the state is gone by hand: the steps that an install names work", async () => {
    const on = await windowsMachine();
    try {
      const flags = ["--port", String(on.port), "--no-panel"];
      await on.ok("install", ...flags);
      rmSync(on.state, { recursive: true, maxRetries: 10, retryDelay: 50 });
      const refused = await on.run("install", ...flags);
      assert.equal(refused.code, 78, refused.err);
      assert.match(refused.err, /uninstall --keep-state\r?\n.*install --force/, refused.err);
      // The service runs on and has its port. That is not what stands in the way.
      assert.ok(refused.err.includes(`the settings were not read: ${on.state} is not a directory of this install`), refused.err);
      assert.doesNotMatch(refused.err, /port-busy/);
      await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
      await on.ok("install", "--force", ...flags);
    } finally {
      await on.close();
    }
  });

  it("the code is gone by hand and its task still runs: the uninstall is named, with a port and without, and leads to an install", { skip: process.platform !== "win32" && "needs Windows" }, async () => {
    const on = await windowsMachine();
    try {
      const flags = ["--port", String(on.port), "--no-panel"];
      await on.ok("install", ...flags);
      rmSync(on.code, { recursive: true, maxRetries: 10, retryDelay: 50 });
      for (const more of [flags, ["--no-panel"]]) {
        const refused = await on.run("install", ...more);
        assert.equal(refused.code, 78, refused.err);
        assert.match(refused.err, /^refusing: scheduled task Verax Body is there already\. If it is from an earlier Verax, run verax uninstall --keep-state; /m);
        assert.doesNotMatch(refused.err, /port-busy|schtasks|not created by/);
      }
      await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
      assert.equal(on.running(), false);
      await on.ok("install", "--force", ...flags);
    } finally {
      await on.close();
    }
  });

  it("a record of somebody's is kept, and an account that could not be read is nobody else's", async () => {
    const on = await windowsMachine();
    try {
      const flags = ["install", "--force", "--port", String(on.port), "--panel-port", String(on.panelPort)];
      await on.ok("install", ...flags.slice(2));
      const tokens = join(dirname(on.state), "agent-token");
      const [sid = ""] = readdirSync(tokens);
      await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
      const back = on.copy();
      const record = join(tokens, sid, "panel.json");
      mkdirSync(dirname(record), { recursive: true });
      writeFileSync(record, THEIRS);
      const said = await on.ok(...flags);
      assert.equal(readFileSync(keptAs(said, record) ?? record, "utf8"), THEIRS, said.err);
      assert.match(readFileSync(record, "utf8"), /publicKey/);
      await back();
      on.before((step) => (step.includes("foreach ($user in Get-LocalUser)") ? REFUSED : null));
      const refused = await on.run(...flags);
      on.before();
      assert.equal(refused.code, 78, refused.err);
      assert.match(refused.err, /could not be read.* Run the same command again/);
      assert.equal(on.has().user, true);
      await on.ok(...flags);
    } finally {
      on.close();
    }
  });
});

describe("win32: a panel record that somebody changed", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("stays beside its place when the install that wrote it fails", async () => {
    const on = await windowsMachine();
    try {
      const flags = ["--force", "--port", String(on.port), "--panel-port", String(on.panelPort)];
      const tokens = join(dirname(on.state), "agent-token");
      const record = (): string => join(tokens, readdirSync(tokens)[0] ?? "", "panel.json");
      const back = on.copy();
      // Another text, and a record that somebody changed: one that is none any more, and one that still is.
      const spaced = (wrote: string): string => `${JSON.stringify(JSON.parse(wrote), null, 7)}\n`;
      for (const change of [(): string => THEIRS, (wrote: string): string => wrote.replace(/\}\s*$/, ',"theirs":1}\n'), spaced, null]) {
        let was = "";
        let text = "";
        on.before((step) => {
          if (step !== HEALTH) return null;
          was = record();
          text = change === null ? "" : change(readFileSync(was, "utf8"));
          if (change !== null) writeFileSync(was, text);
          return REFUSED;
        });
        const said = await on.run("install", ...flags);
        on.before();
        assert.notEqual(said.code, 0, said.err);
        // Behind the enabling the install is not taken back: the record stays where it is, changed or not.
        assert.equal(said.err.includes("It is not taken back."), true, said.err);
        assert.equal(was === "", false, said.err);
        assert.equal(existsSync(was), true, said.err);
        assert.equal(keptAs(said, was), null, said.err);
        if (change !== null) assert.equal(readFileSync(was, "utf8"), text, said.err);
        await back();
      }
    } finally {
      on.close();
    }
  });
});

describe("win32: a question about the account of the service", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("that gets no answer says nothing of whose it is", async () => {
    const on = await windowsMachine();
    try {
      const upgrade = ["install", "--force", "--port", String(on.port), "--no-panel"];
      await on.ok("install", ...upgrade.slice(2));
      await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
      const back = on.copy();
      const silent = /net(\.exe)?"? user verax-svc$|foreach \(\$user in Get-LocalUser\)/i;
      let asked = 0;
      // It is asked three times.
      on.before((step) => (silent.test(step) && (asked += 1) <= 3 ? REFUSED : null));
      const said = await on.run(...upgrade);
      on.before();
      assert.deepEqual([said.code, said.err], [78, "refusing: the account verax-svc could not be read, so it is not known whose it is. Run the same command again\n"]);
      assert.equal(asked, 3);
      await on.ok(...upgrade);
      await back();
    } finally {
      await on.close();
    }
  });
});

describe("win32: the number of the account that calls", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("is asked for once more, and an uninstall that is not told says what stays", async () => {
    const on = await windowsMachine();
    try {
      await on.ok("install", "--port", String(on.port), "--panel-port", String(on.panelPort));
      const back = on.copy();
      const tokens = join(dirname(on.state), "agent-token");
      for (const silent of [1, Infinity]) {
        let asked = 0;
        on.before((step) => (/whoami(\.exe)?"? \/user/i.test(step) && (asked += 1) <= silent ? REFUSED : null));
        const said = await uninstalled(on, ["uninstall", "--keep-state"]);
        on.before();
        assert.ok(asked > 1, said.err);
        assert.deepEqual([said.code, readdirSync(tokens).length, said.err.includes(tokens)], silent === 1 ? [0, 0, false] : [1, 1, true], said.err);
        const again = await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
        assert.equal(readdirSync(tokens).length, 0, again.err);
        // Where nothing is left of anybody, there is nothing to say.
        on.before((step) => (/whoami(\.exe)?"? \/user/i.test(step) ? REFUSED : null));
        const none = await uninstalled(on, ["uninstall", "--keep-state"]);
        on.before();
        assert.deepEqual([none.code, none.err.includes(tokens)], [0, false], none.err);
        await back();
      }
    } finally {
      await on.close();
    }
  });
});

describe("files whose rights are checked", () => {
  it("rights: a state directory that is used again keeps no entry of an account that is gone", { skip: process.platform !== "win32" && "needs Windows" }, () => {
    const tool = ([file = "", ...args]: string[], input?: string): ExecResult =>
      spawnSync(file, args, { encoding: "utf8", input, windowsHide: true, shell: false, env: systemToolEnv("win32") });
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-acl-")));
    try {
      const me = /S-1-[0-9-]+/.exec(tool([systemToolPath("whoami", "win32"), "/user", "/fo", "csv", "/nh"]).stdout ?? "")?.[0] ?? "";
      const plan = planInstall("win32", { ProgramData: root, ProgramFiles: join(root, "files"), USERPROFILE: root }, {
        execPath: "C:\\Program Files\\nodejs\\node.exe",
        bodyVersion: "0.0.0",
        npmCli: "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js",
        port: 8801,
        days: 30,
        force: true,
        stateExists: true,
        markerExists: true,
        windowsMachineRoots: { programData: root, programFiles: join(root, "files") },
        userSid: me,
      });
      assert.ok(plan.ok, plan.ok ? "" : plan.message);
      const state = join(root, "Verax", "state");
      const key = join(state, "keys", "record.private.pem");
      mkdirSync(dirname(key), { recursive: true });
      const gone = "S-1-5-21-1111111111-2222222222-3333333333-1001";
      const full = [gone, me, "BA", "SY"].map((sid) => `(A;OICI;FA;;;${sid})`).join("");
      const icacls = systemToolPath("icacls", "win32");
      // icacls itself takes no number that nobody has.
      const before = tool([systemToolPath("powershell", "win32"), "-NoProfile", "-NonInteractive", "-Command",
        `$acl = [System.Security.AccessControl.DirectorySecurity]::new(); $acl.SetSecurityDescriptorSddlForm('D:PAI${full}', 'Access'); [System.IO.Directory]::SetAccessControl('${state}', $acl)`]);
      assert.equal(before.status, 0, before.stderr);
      writeFileSync(key, "");
      const rights = (kind: string): boolean[] => {
        const read = readSddlBatch(tool, [state, key]);
        return [state, key].map((file) => {
          // SDDL has a short name for the built-in administrator, who runs the hosted machine.
          const text = expandLocalAccountAliases(read.get(file)?.text ?? "", me.endsWith("-500") ? { LA: me } : {});
          assert.match(text, /S-1-5-21-/, kind);
          return verifyServiceAcl(text, "state", { svcSid: me, file }).ok;
        });
      };
      assert.deepEqual(rights("before"), [false, false]);
      // This account stands in for the service's. Giving a directory to Administrators needs their rights.
      const steps = plan.ops.flatMap((op) => (op.op === "argv" && op.argv[0] === icacls && op.argv[1]?.startsWith(state) && !op.argv.includes("/setowner") ? [op.argv] : []));
      for (const argv of steps) {
        const ran = tool(argv.map((word) => word.replace(/^verax-svc:/, `*${me}:`)));
        assert.equal(ran.status, 0, `${argv.join(" ")}\n${ran.stdout}${ran.stderr}`);
      }
      assert.deepEqual(rights("after"), [true, true]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  for (const [platform, code] of [["linux", "/opt/verax"], ["darwin", "/Library/Verax/code"]] as const) {
    it(`${platform}: a mode and an owner that could not be read are a fault, not nothing`, () => {
      const { existsSync, statSync } = fs;
      const refused = (): never => {
        throw Object.assign(new Error("EACCES: permission denied, stat"), { code: "EACCES" });
      };
      try {
        Object.assign(fs, { existsSync: (name: string) => name === code, statSync: refused });
        syncBuiltinESMExports();
        const said = liveInstalledChecks(platform, {}, () => REFUSED).filter(({ id }) => id === "install-mode");
        assert.deepEqual(said.map(({ level }) => level), ["fail"]);
        assert.match(said[0]?.detail ?? "", /^the mode and the owner of .+ could not be read$/);
      } finally {
        Object.assign(fs, { existsSync, statSync });
        syncBuiltinESMExports();
      }
    });
  }

  it("a keys directory that cannot be read is not one without keys", { skip: process.platform !== "win32" && "needs Windows" }, () => {
    const root = mkdtempSync(join(tmpdir(), "verax-acl-"));
    const real = fs.readdirSync;
    try {
      assert.equal(serviceAclFiles(root, "state").length, 2);
      mkdirSync(join(root, "keys"));
      writeFileSync(join(root, "keys", "record.private.pem"), "");
      assert.equal(serviceAclFiles(root, "state").length, 3);
      fs.readdirSync = (() => {
        throw Object.assign(new Error("EIO: i/o error, scandir"), { code: "EIO" });
      }) as unknown as typeof fs.readdirSync;
      syncBuiltinESMExports();
      assert.throws(() => serviceAclFiles(root, "state"), /EIO/);
    } finally {
      fs.readdirSync = real;
      syncBuiltinESMExports();
      rmSync(root, { recursive: true, force: true });
    }
  });
});
