// Every step of an install is made to fail, every look at a file in an uninstall once, and every third of an install, for each
// system another third. Then a person does what the command said. What was somebody's own stays theirs, no code goes from under a
// service, and the next install holds. After one fault the machine is as it was before. Every step of the way back is made to fail
// too, after the last step of the install. With VERAX_EVERY_FAULT=1 it is after each of them, and every look: that takes minutes.
import { strict as assert } from "node:assert";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { describe, it } from "node:test";

import { type ExecResult } from "../packages/body/src/install.ts";
import { installed, LINES, machine, standInNode, type Run } from "./install-machine.ts";
import { uninstalled, windowsMachine } from "./install-windows.ts";

type Machine = Awaited<ReturnType<typeof machine>> | Awaited<ReturnType<typeof windowsMachine>>;

const REFUSED: ExecResult = { status: 1, stdout: "", stderr: "not now\n" };
const HEALTH = "ask for health";
const EVERY = process.env.VERAX_EVERY_FAULT === "1";
/** A minute and a half on a machine that does nothing else, which is near the two minutes that the runner gives a test. A hosted one takes longer. */
const LIMIT = { timeout: EVERY ? 7_200_000 : 600_000 };
/** Node 22 holds the tests of a describe to one limit together. */
const TOGETHER = { timeout: 3 * LIMIT.timeout };

/** What a person types after an install that failed: what it named, the install again, and the two lines that this one may name. */
async function goOn(on: Machine, failed: Run, args: readonly string[]): Promise<void> {
  const named = / Run verax (uninstall(?: --keep-state)?),/.exec(failed.err)?.[1];
  if (named) await uninstalled(on, named.split(" "), { as: "ok" });
  for (const [, line = ""] of failed.err.matchAll(/ delete it before the next one: (.+)$/gm)) on.tool(line.split(" "));
  // On Windows a directory of Verax without a record is refused. It names settings that could not be moved, or what a scanner has.
  const stays = / stays: (?:(?:state|[^\s,]+\.tmp)(?:, )?)+ (?:is|are) not from this install\. If nothing in it is yours, remove it before the next install/i;
  if ("takeOut" in on && (stays.test(failed.err) || /\.tmp appeared in /i.test(failed.err))) on.takeOut();
  if (failed.err.includes("It is not taken back.")) {
    await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
    await on.ok("install", ...args.filter((arg) => arg !== "--force"), "--force");
    return;
  }
  const again = ["install", ...args.filter((arg) => arg !== "--force"), ...(args.includes("--force") || existsSync(on.state) ? ["--force"] : [])];
  const next = await on.typed(...again);
  if (next.code === 0) return;
  assert.match(next.err, /uninstall --keep-state\r?\n.*install --force/, `after: ${failed.err}\nthen: ${next.err}`);
  await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
  await on.ok(...again, ...(again.includes("--force") ? [] : ["--force"]));
}

/** What is on the machine. The copies of it as it was before are no place where somebody finds their file. */
const everything = (on: Machine) =>
  readdirSync(on.root, { withFileTypes: true })
    .filter((top) => top.isDirectory() && !top.name.startsWith("copy"))
    .flatMap((top) => readdirSync(`${on.root}/${top.name}`, { recursive: true, withFileTypes: true }));

/** Whether a file with this text is there. Settings that are kept get the lines they lack. What a scanner has can go before it is read. */
const kept = (on: Machine, text: string): boolean =>
  everything(on).some((entry) => {
    try {
      return entry.isFile() && readFileSync(`${entry.parentPath}/${entry.name}`, "utf8").includes(text);
    } catch (err) {
      if (/\.tmp$/i.test(entry.name) && (err as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw err;
    }
  });

/** The directory that an install works in goes with it, or is named. */
function nothingLeftToWorkIn(on: Machine, said: string): void {
  for (const { name } of everything(on)) assert.ok(!/install-tmp-[0-9a-f]{32}$/.test(name) || said.includes(name), `${name} stays, and nobody says so: ${said}`);
}

/** One fault leaves the machine as `found` saw it, and stderr says of nothing that it stays. */
function wholeAgain(found: (after: string) => void, { err }: Run): void {
  found(err);
  assert.doesNotMatch(err, / was not moved, and |^rm exit /m);
}

function nothingFromUnderAService(on: Machine): void {
  assert.ok(existsSync(on.code) || !on.running(), "the service runs, and its code is gone");
  assert.ok(existsSync(on.code) || !on.registered(), "the machine would start the service, and its code is gone");
}

const SYSTEMS = ["linux", "darwin", "win32"] as const;
for (const platform of SYSTEMS) {
  const needsNode = (name: string, body: (node: string) => Promise<void>): void => {
    if (platform === "win32") return void it(name, { ...LIMIT, skip: process.platform !== "win32" && "needs Windows" }, () => body(""));
    it(name, LIMIT, async (t) => {
      const node = standInNode();
      if (node === undefined) t.skip("no root-owned binary to stand in for Node");
      else await body(node);
    });
  };

  /** A machine without Verax. On macOS an administrator has a file of their own where the code goes, and says `--force`. */
  const bare = async (node: string) => {
    const on = platform === "win32" ? await windowsMachine() : await machine(platform, node, true);
    const args = ["--port", String(on.port), "--panel-port", String(on.panelPort)];
    const theirs = platform === "darwin" ? ["theirs, beside the code\n"] : [];
    for (const text of theirs) {
      mkdirSync(dirname(on.code), { recursive: true });
      writeFileSync(`${dirname(on.code)}/theirs.json`, text);
      args.push("--force");
    }
    return { on, args, theirs };
  };
  /** An installed service with a line of the administrator's own in its settings, and with records. */
  const complete = async (node: string): Promise<Machine> => {
    if (platform !== "win32") return installed(platform, node, true);
    const on = await windowsMachine();
    await on.ok("install", "--port", String(on.port), "--panel-port", String(on.panelPort));
    writeFileSync(`${on.state}/verax.env`, `${readFileSync(`${on.state}/verax.env`, "utf8")}${LINES}`);
    writeFileSync(`${on.state}/decisions.jsonl`, "decisions.jsonl\n");
    return on;
  };
  /** A machine between the two commands of an upgrade, with settings, rules and records of its owner. */
  const between = async (node: string) => {
    const on = await complete(node);
    await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
    return { on, args: ["--port", String(on.port), "--panel-port", String(on.panelPort), "--force"], theirs: [LINES] };
  };

  describe(`${platform} install with two faults`, TOGETHER, () => {
    for (const [name, prepare] of [["a first install", bare], ["an upgrade", between]] as const) {
      needsNode(`${name}: each step, and with it each step of the way back`, async (node) => {
        const { on, args, theirs } = await prepare(node);
        const found = on.found();
        const bad: string[] = [];
        const settings = existsSync(`${on.state}/verax.env`) ? readFileSync(`${on.state}/verax.env`, "utf8") : null;
        /** One install whose step `first` fails, and then the step `second` after that. Null when there is no such step. */
        const attempt = async (first: number, second: number): Promise<string[] | null> => {
          let steps = 0;
          let what = "";
          const after: string[] = [];
          const saved = `VERAX_THEIRS=${first}.${second}\n`;
          on.before((step) => {
            if (what !== "" && step !== HEALTH) return (after.push(step), after.length - 1 === second ? REFUSED : null);
            if (what !== HEALTH && step !== HEALTH) return (steps += 1) - 1 === first ? ((what = step), REFUSED) : null;
            if (first >= 0) return null;
            // Somebody saves settings of their own while the install waits for its service.
            if (what === "") writeFileSync(`${on.state}/verax.env`, saved);
            what = HEALTH;
            return REFUSED;
          });
          const done = await on.run("install", ...args);
          on.before();
          if (what === "") return null;
          try {
            nothingFromUnderAService(on);
            nothingLeftToWorkIn(on, done.err);
            const own = first < 0 ? [saved, ...theirs.filter((text) => text !== LINES)] : theirs;
            for (const text of own) assert.ok(kept(on, text), `gone after the install: ${text}`);
            if (first >= 0 && second < 0 && done.code !== 0) {
              if (platform === "win32" && done.err.includes("It is not taken back.")) {
                assert.equal(done.code, 1, done.err);
                assert.equal(existsSync(on.code), true, done.err);
                assert.equal(existsSync(on.state), true, done.err);
              } else wholeAgain(found, done);
            }
            if (first >= 0 && settings !== null && done.code !== 0 && !/ were not put back: /.test(done.err) && !done.err.includes("It is not taken back.")) {
              assert.equal(readFileSync(`${on.state}/verax.env`, "utf8"), settings, done.err);
            }
            if (done.code !== 0) await goOn(on, done, args);
            for (const text of own) assert.ok(kept(on, text), `gone after what the command named: ${text}`);
          } catch (err) {
            bad.push(`${what} | ${after[second] ?? "-"} | ${(err as Error).message.split("\n").slice(0, 6).join(" / ")}`);
          }
          return after;
        };
        try {
          on.wait(150);
          const back = on.copy();
          // Below zero: the service does not answer.
          let first = -1;
          for (; ; first += 1) {
            const after = await attempt(first, -1);
            await back();
            if (after === null) break;
            for (let second = 0; second < after.length && (first < 0 || EVERY); second += 1) {
              await attempt(first, second);
              await back();
            }
          }
          assert.deepEqual(bad, []);
          assert.ok(first > 5, `${first} steps failed`);
        } finally {
          on.close();
        }
      });
    }
  });

  describe(`${platform} with a disk that does not give a file for once`, TOGETHER, () => {
    type Which = { counts: () => boolean; first: number; by: number };
    /** Runs `command` once for each look at a file that `counts` lets in, from the `first` on each `by`th, and has that one fail. */
    const eachLook = async (on: Machine, command: () => Promise<Run>, after: (done: Run) => Promise<void>, which: Partial<Which> = {}): Promise<void> => {
      const { counts, first, by }: Which = { counts: () => true, first: 0, by: 1, ...which };
      const bad: string[] = [];
      const back = on.copy();
      let nth = first;
      for (; ; nth += by) {
        let looks = 0;
        let what = "";
        on.looks((step) => {
          if (!counts() || (looks += 1) - 1 !== nth) return false;
          what = step;
          return true;
        });
        try {
          const done = await command().finally(() => {
            on.looks();
            on.before();
          });
          if (what !== "") await after(done);
        } catch (err) {
          bad.push(`${what} | ${(err as Error).message.split("\n").slice(0, 6).join(" / ")}`);
        }
        await back();
        if (what === "") break;
      }
      assert.deepEqual(bad, []);
      assert.ok(nth > first + by, `${(nth - first) / by} looks failed`);
    };

    for (const flags of [[], ["--keep-state"]]) {
      needsNode(["uninstall", ...flags].join(" "), async (node) => {
        const on = await complete(node);
        try {
          const back = on.copy();
          await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
          const clean = on.found();
          await back();
          await eachLook(on, () => uninstalled(on, ["uninstall", ...flags]), async (done) => {
            nothingFromUnderAService(on);
            assert.ok(!/^verax uninstall stopped: /m.test(done.err) || /^run the same command again: it goes on from there$/m.test(done.err), done.err);
            if (done.code !== 0) await uninstalled(on, ["uninstall", ...flags], { as: "ok" });
            clean(done.err);
            assert.deepEqual([on.running(), on.registered(), on.has().user, on.has().group], [false, false, flags.length > 0, flags.length > 0], done.err);
          });
        } finally {
          on.close();
        }
      });
    }

    needsNode("uninstall --keep-state with a file of the administrator's own in the code directory", async (node) => {
      const on = await complete(node);
      const theirs = `${on.code}/theirs.json`;
      try {
        writeFileSync(theirs, "theirs\n");
        await eachLook(on, () => uninstalled(on, ["uninstall", "--keep-state"]), async (done) => {
          assert.notEqual(done.code, 0, done.out);
          assert.deepEqual([existsSync(theirs), on.running()], [true, true], done.err);
        });
      } finally {
        on.close();
      }
    });

    const third = EVERY ? {} : { first: SYSTEMS.indexOf(platform), by: 3 };
    for (const [name, prepare] of [["a first install", bare], ["an upgrade", between]] as const) {
      for (const answers of [true, false]) {
        needsNode(answers ? name : `the way back of ${name}`, async (node) => {
          const { on, args, theirs } = await prepare(node);
          const found = on.found();
          try {
            on.wait(150);
            // On Windows a failure at the wait for health is behind the enabling: there is no way back, and so no look of one.
            if (platform === "win32" && !answers) {
              on.before((step) => (step === HEALTH ? REFUSED : null));
              const done = await on.run("install", ...args);
              on.before();
              nothingFromUnderAService(on);
              nothingLeftToWorkIn(on, done.err);
              for (const text of theirs) assert.ok(kept(on, text), `gone after the install: ${text}`);
              assert.equal(done.code, 1, done.err);
              assert.equal(done.err.includes("It is not taken back."), true, done.err);
              assert.equal(existsSync(on.code), true, done.err);
              assert.equal(existsSync(on.state), true, done.err);
              await goOn(on, done, args);
              for (const text of theirs) assert.ok(kept(on, text), `gone after what the command named: ${text}`);
              return;
            }
            let counted = false;
            const command = (): Promise<Run> => {
              counted = answers;
              on.before((step) => {
                if (answers || step !== HEALTH) return null;
                counted = true;
                return REFUSED;
              });
              return on.run("install", ...args);
            };
            await eachLook(on, command, async (done) => {
              nothingFromUnderAService(on);
              nothingLeftToWorkIn(on, done.err);
              for (const text of theirs) assert.ok(kept(on, text), `gone after the install: ${text}`);
              // Where the service answers, the look that failed is what ended the install, and its way back has none.
              if (answers && done.code !== 0) {
                if (platform === "win32" && done.err.includes("It is not taken back.")) {
                  assert.equal(done.code, 1, done.err);
                  assert.equal(existsSync(on.code), true, done.err);
                  assert.equal(existsSync(on.state), true, done.err);
                } else wholeAgain(found, done);
              }
              if (done.code !== 0) await goOn(on, done, args);
              for (const text of theirs) assert.ok(kept(on, text), `gone after what the command named: ${text}`);
            }, { counts: () => counted, ...third });
          } finally {
            on.close();
          }
        });
      }
    }
  });
}
