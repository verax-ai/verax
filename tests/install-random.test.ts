// An administrator installs Verax, upgrades it and takes it away, in an order that nobody wrote down. Steps fail meanwhile, the
// machine goes down, files of Verax are lost, somebody saves files of their own, and takes a directory or the account away by hand.
// What happens is drawn from a number, and VERAX_SEED=<number> has it again (<number>-<number>: all between). Whatever it was: no
// record and no file of somebody's is lost by a command, or moved without a word. No command takes the code from under a service.
// And who does what stands on the screen comes to an install that holds, and from there to a machine without Verax.
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { describe, it } from "node:test";

import { type ExecResult } from "../packages/body/src/install.ts";
import { removes } from "./file-steps.ts";
import { heldLock, machine, standInNode, treeDigest, type Run } from "./install-machine.ts";
import { installed, uninstalled, windowsMachine, windowsNow } from "./install-windows.ts";

type Machine = Awaited<ReturnType<typeof machine>> | Awaited<ReturnType<typeof windowsMachine>>;

const [FROM = 1, TO = FROM] = (process.env.VERAX_SEED ?? (process.env.VERAX_EVERY_FAULT === "1" ? "1-3000" : "1-60")).split("-").map(Number);
const SEEDS = Array.from({ length: TO - FROM + 1 }, (_, n) => FROM + n);
/** The sixty take a minute on a machine that does nothing else. */
const LIMIT = { timeout: SEEDS.length > 60 ? 7_200_000 : 300_000 };

/** The same draws for the same number. */
function draws(seed: number) {
  let at = Math.imul(seed, 0x9e3779b1);
  const next = (): number => {
    at = (at + 0x6d2b79f5) | 0;
    let t = Math.imul(at ^ (at >>> 15), 1 | at);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const below = (n: number): number => Math.floor(next() * n);
  return { below, one: <T>(of: readonly T[]): T => of[below(of.length)]!, chance: (p: number): boolean => next() < p, part: next };
}
type Draws = ReturnType<typeof draws>;

/** A file of somebody's: its text, where it is, and whether it was put there while the last command ran. */
type Theirs = { text: string; at: string; fresh: boolean; made?: string };

const slashes = (path: string): string => path.replaceAll("\\", "/");
/** What is in a file, and where a link leads. */
const text = (file: string): string | null => {
  try {
    const found = lstatSync(file);
    return found.isFile() ? readFileSync(file, "utf8") : found.isSymbolicLink() ? `-> ${readlinkSync(file)}` : null;
  } catch {
    return null;
  }
};
/** Settings are kept with the lines that they lack, so a line of somebody's is looked for in them. */
const holds = (file: string, theirs: string): boolean => (theirs.startsWith("VERAX_") ? (text(file)?.includes(theirs) ?? false) : text(file) === theirs);

/** What somebody writes in a file: JSON, JSON that is broken, what says that it is a record, and what begins as the file did. */
const written = (n: number, was: string, kind: number): string =>
  [`{"theirs":${n}}\n`, `{"theirs":${n},\n`, `{"createdUser":true,"createdGroup":true,"createdAccount":true,"theirs":${n}}\n`, `${was.slice(0, was.length / 2)}\n"theirs": ${n}\n`][kind % 4]!;

/** Every file and every link that is there now, but for the copies that this test makes of the machine. */
const files = (on: Machine): string[] =>
  readdirSync(on.root, { withFileTypes: true })
    .filter((top) => top.isDirectory() && !top.name.startsWith("copy"))
    .flatMap((top) => readdirSync(`${on.root}/${top.name}`, { recursive: true, withFileTypes: true }))
    .filter((entry) => entry.isFile() || entry.isSymbolicLink())
    .map((entry) => slashes(`${entry.parentPath}/${entry.name}`))
    .filter((at) => !heldLock(at));

const HEX = "0123456789abcdef";

/** The files by which an install of Verax is known. */
const OURS = /\/node_modules\/@verax-ai\/|\/(install|install-kept|verax-install)\.json$|\/verax\.env$|\/MANIFEST\.sha256$|\/verax\.service$|\.plist$/;

/** Those by which the directory of its code is. */
const CODE = /\/node_modules\/@verax-ai\/body\/package\.json$|\/MANIFEST\.sha256$/;

/** Where Verax has files of its own, and where somebody can have one beside them. */
function places(on: Machine): { own: string[]; beside: string[] } {
  const [code, state] = [slashes(on.code), slashes(on.state)];
  const inCode = [`${code}/MANIFEST.sha256`, `${code}/panel.json`, `${code}/node_modules/@verax-ai/body/package.json`, `${code}/node_modules/@verax-ai/body/dist/cli.js`];
  const [byCode, byState] = [dirname(code), dirname(state)];
  const beside = [`${code}/theirs.json`, `${code}/node_modules/theirs.json`, `${state}/theirs.json`, `${byState}/theirs.json`];
  if (!("service" in on)) {
    const token = `${byState}/agent-token/S-1-5-21-1`;
    return { own: [...inCode, `${byState}/install.json`, `${token}/panel.json`, `${state}/verax.env`], beside: [...beside, `${token}/theirs.json`] };
  }
  const names = on.marker.startsWith(code) ? [] : [`${byCode}/theirs.json`, `${byCode}/.install-tmp-${HEX}${HEX}`, `${byCode}/install.json.7.${HEX}.tmp/theirs.json`];
  return { own: [...inCode, on.marker, on.kept, on.service, `${state}/verax.env`], beside: [...beside, ...names, `${on.service}.d/theirs.conf`, `${on.home}/.verax/theirs.json`] };
}

type Kind = "step" | "change" | "look";
const WHATS = ["fails", "fails on", "all fail", "did it", "saved", "lost", "down"] as const;
type Event = { kind: Kind; nth: number; what: (typeof WHATS)[number]; place: number; half: boolean };

/** What goes wrong during one command that takes so many steps. */
function trouble(draw: Draws, many: number, steps: Record<Kind, number>): Event[] {
  return Array.from({ length: many }, () => {
    const what = draw.one<Event["what"]>(["fails", "fails", "fails on", "all fail", "did it", "saved", "saved", "saved", "lost", "down"]);
    // Only a tool can do what it is told and say that it did not.
    const kind = what === "did it" ? "step" : draw.one<Kind>(["step", "step", "change", "look"]);
    return { kind, nth: Math.floor(draw.part() * steps[kind]), what, place: draw.below(1 << 20), half: draw.chance(0.5) };
  });
}

for (const platform of ["linux", "darwin", "win32"] as const) {
  describe(`${platform}: an administrator, and what goes wrong`, () => {
    it("loses no file of somebody's, and what is said leads on", { ...LIMIT, skip: platform === "win32" && process.platform !== "win32" && "needs Windows" }, async (t) => {
      const node = platform === "win32" ? "" : standInNode();
      if (node === undefined) return void t.skip("no root-owned binary to stand in for Node");
      const on: Machine = platform === "win32" ? await windowsMachine() : await machine(platform, node, true);
      const bad: string[] = [];
      /** How often each of the things that go wrong did. */
      const came = Object.fromEntries(WHATS.map((what) => [what, 0])) as Record<Event["what"], number>;
      let theirs: Theirs[] = [];
      let story: string[] = [];
      let count = 0;

      /** Both say whether it came to that. */
      const save = (at: string, half: boolean, kind: number, step = ""): boolean => {
        // What takes a name in the very moment that somebody saves a file of that name: one of the two is lost.
        if (slashes(step).endsWith(at.slice(on.root.length))) return false;
        const settings = basename(at) === "verax.env";
        if (settings && !existsSync(dirname(at))) return false;
        // Through a link the file that it leads to would change, and that is somebody's too.
        if (lstatSync(at, { throwIfNoEntry: false })?.isSymbolicLink()) return false;
        // The machine looks who owns the state before that is made anew.
        if ("owner" in on) on.owner();
        const was = text(at);
        const line = settings ? `VERAX_THEIRS=${(count += 1)}\n` : written((count += 1), was ?? "", kind);
        const all = settings || (half && at.endsWith(".service")) ? `${was ?? ""}${line}` : line;
        let made = theirs.find((one) => one.at === at)?.made;
        try {
          made = mkdirSync(dirname(at), { recursive: true }) ?? made;
          writeFileSync(at, all);
        } catch {
          // Something of another kind stands there.
          return false;
        }
        theirs = [...theirs.filter((one) => one.at !== at || holds(at, one.text)), { text: settings ? line : all, at, fresh: true, ...(made === undefined ? {} : { made }) }];
        story.push(`  saved: ${at.slice(on.root.length)}${settings ? "" : `, ${["JSON", "JSON that is broken", "what says that it is a record", "what begins as it did"][kind % 4]}`}`);
        return true;
      };
      /** What is no file, where Verax has one: a directory with a file of somebody's in it, or a link that leads to one. */
      let odd: string[] = [];
      const put = (at: string, link: boolean): void => {
        if (theirs.some((file) => file.at === at || file.at.startsWith(`${at}/`)) || !existsSync(dirname(at))) return;
        const line = `{"theirs":${(count += 1)}}\n`;
        const file = link ? `${slashes(on.root)}/theirs/${count}/theirs.json` : `${at}/theirs.json`;
        if ("owner" in on) on.owner();
        rmSync(at, { recursive: true, force: true });
        mkdirSync(dirname(file), { recursive: true });
        writeFileSync(file, line);
        theirs.push({ text: line, at: file, fresh: true });
        if (link) {
          try {
            symlinkSync(file, at);
          } catch {
            // Windows lets not everybody link to a file.
            symlinkSync(dirname(file), at, "junction");
          }
          theirs.push({ text: text(at)!, at, fresh: true });
        }
        odd.push(at);
        story.push(`  ${link ? "a link" : "a directory"} is put at ${at.slice(on.root.length)}`);
      };
      const lose = (at: string, half: boolean): boolean => {
        const was = text(at);
        if (was === null || basename(at) === "verax.env" || odd.includes(at)) return false;
        if (half) writeFileSync(at, was.slice(0, was.length / 2));
        else rmSync(at);
        // With their file go the directories that somebody made for it, when nothing else came into them.
        const made = half ? undefined : theirs.find((one) => one.at === at)?.made;
        if (made !== undefined && existsSync(made) && !files(on).some((one) => one.startsWith(`${slashes(made)}/`))) rmSync(made, { recursive: true });
        // Half a file of somebody's is still no file of Verax.
        theirs = theirs.filter((one) => half || one.at !== at).map((one) => (one.at === at ? { ...one, text: text(at) ?? "" } : one));
        story.push(`  ${half ? "cut short" : "lost"}: ${at.slice(on.root.length)}`);
        return true;
      };

      /** What somebody takes away with their own hands: a directory of Verax with all that is in it, or its account. */
      const byHand = (draw: Draws): void => {
        const above = platform === "linux" ? [] : [dirname(slashes(platform === "darwin" ? on.code : on.state))];
        const what = draw.one([slashes(on.code), slashes(on.code), slashes(on.state), ...above, "the account", ...("owner" in on ? ["the owner"] : [])]);
        if (what === "the owner" && existsSync(on.state)) {
          on.tool(["chown", "root", on.state]);
          return void story.push("given to root by hand: the directory of the state, and nothing in it");
        }
        if (what === "the account") {
          if ("owner" in on) on.owner();
          on.tool(platform === "linux" ? ["userdel", "verax"] : platform === "darwin" ? ["dscl", ".", "-delete", "/Users/_verax"] : ["net", "user", "verax-svc", "/delete"]);
          return void story.push(`deleted by hand: the account${on.has().user ? ", which is refused" : ""}`);
        }
        if (!existsSync(what)) return;
        rmSync(what, { recursive: true, maxRetries: 10, retryDelay: 50 });
        theirs = theirs.filter((file) => !file.at.startsWith(`${what}/`));
        story.push(`deleted by hand: ${what.slice(on.root.length)}`);
      };

      const kindOf = (step: string): Kind => (/^(writeFileSync|renameSync) /.test(step) ? "change" : "step");
      const alone = (): void => {
        on.before();
        on.changes();
        on.looks();
      };
      /** How many steps of each kind a command takes as the machine stands, which is as it was afterwards. */
      const steps = async (argv: string[]): Promise<Record<Kind, number>> => {
        const counts: Record<Kind, number> = { step: 0, change: 0, look: 0 };
        const back = on.copy(true);
        on.before((step: string) => ((counts[kindOf(step)] += 1), null));
        on.changes(() => void (counts.change += 1));
        on.looks(() => ((counts.look += 1), false));
        on.wait(150);
        await (argv[0] === "uninstall" ? uninstalled(on, argv) : installed(on, argv)).finally(alone);
        await back();
        return counts;
      };

      /** One command, and what goes wrong meanwhile. After a machine that went down there is nothing to read. */
      const type = async (argv: string[], events: Event[]): Promise<Run & { down: boolean }> => {
        const counts: Record<Kind, number> = { step: 0, change: 0, look: 0 };
        const failing: { of: Event["what"]; fails: (kind: Kind, step: string) => boolean }[] = [];
        const done = new Set<Event>();
        /** What a tool can change of the machine. */
        const machineNow = (): string => JSON.stringify([on.has(), "owner" in on ? on.owner() : "", on.running(), on.registered(), treeDigest(on.root), ...("takeOut" in on ? [windowsNow(on)] : [])]);
        const { own, beside } = places(on);
        let then: { back: (boots: boolean) => void | Promise<void>; theirs: Theirs[] } | undefined;
        for (const one of theirs) one.fresh = false;
        const ask = (kind: Kind, step: string, words?: string[], stdin?: string): "ok" | "fails" | ExecResult => {
          if (then) return "ok";
          const nth = (counts[kind] += 1) - 1;
          let answer: "ok" | "fails" | ExecResult = "ok";
          for (const one of events) {
            if (one.kind !== kind) continue;
            if (one.what === "did it") {
              // Most of what the tools are asked for changes nothing. It comes with the first that does, from its place on.
              if (!words || nth < one.nth || done.has(one) || answer !== "ok") continue;
              const was = machineNow();
              answer = "service" in on ? on.tool(words) : on.tool(words, stdin);
              if (answer.status !== 0 || machineNow() === was) continue;
              done.add(one);
              story.push(`  did it at ${step.slice(0, 160)}`);
              came["did it"] += 1;
              answer = { ...answer, status: 1, stderr: "it did, and says that it did not\n" };
              continue;
            }
            if (one.nth !== nth) continue;
            story.push(`  ${one.what} at ${step.slice(0, 160)}`);
            let happened = one.what === "fails" || one.what === "down";
            if (one.what === "saved") happened = save(beside.concat(own)[one.place % (beside.length + own.length)]!, one.half, one.place >> 10, step);
            if (one.what === "lost") happened = lose(own[one.place % own.length]!, one.half);
            if (one.what === "down") then = { back: on.copy(true), theirs: theirs.map((file) => ({ ...file })) };
            if (one.what === "fails") answer = "fails";
            if (one.what === "fails on") failing.push({ of: one.what, fails: (_, at) => at === step });
            // All that this tool is asked, or all that is written.
            if (one.what === "all fail") failing.push({ of: one.what, fails: (also, at) => (kind === "step" ? also === kind && at.split(" ")[0] === step.split(" ")[0] : also === kind) });
            if (happened) came[one.what] += 1;
            const [, goes] = /^(?:rmSync|rmdirSync|unlinkSync) (.+)$/.exec(step) ?? [];
            if (goes !== undefined && answer === "fails") {
              // What cannot go now cannot go a moment later either. What goes as a whole can go by half, up to a name in it that stays.
              let stuck = goes;
              const dir = `${on.root}${goes}`;
              if (one.half && lstatSync(dir, { throwIfNoEntry: false })?.isDirectory()) {
                const names = readdirSync(dir).sort();
                const half = Math.floor(names.length / 2);
                for (const name of names.slice(0, half)) rmSync(`${dir}/${name}`, { recursive: true });
                if (names.length > 0) stuck = `${goes}/${names[half]}`;
              }
              failing.push({ of: "fails", fails: (also, at) => also === "change" && removes(at, stuck) });
            }
          }
          const failed = answer === "ok" || (typeof answer === "object" && answer.status === 0) ? failing.find(({ fails }) => fails(kind, step)) : undefined;
          if (failed) came[failed.of] += 1;
          return failed ? "fails" : answer;
        };
        on.before((step: string, words?: string[], stdin?: string) => {
          const got = ask(kindOf(step), step, words, stdin);
          return got === "ok" ? null : got === "fails" ? { status: 1, stdout: "", stderr: "not now\n" } : got;
        });
        on.changes((step) => (ask("change", step) === "ok" ? undefined : "EIO"));
        on.looks((step) => ask("look", step) !== "ok");
        // Where nothing goes wrong the answer comes, and on a busy machine it can take its time.
        on.wait(events.length === 0 ? 60_000 : 150);
        story.push(`verax ${argv.join(" ")}`);
        const told = (one: Run): string => `  = ${one.code} ${`${one.out}${one.err}`.trim().replaceAll(on.root, "").replaceAll("\n", "\n    ")}`;
        const restarting = (first: Run): boolean => {
          if (then) return false;
          story.push(told(first), "  restart", `verax ${argv.join(" ")}`);
          return true;
        };
        const said = await (argv[0] === "uninstall" ? uninstalled(on, argv, { restarting }) : installed(on, argv, { restarting })).finally(alone);
        if (then) {
          await then.back(true);
          theirs = then.theirs;
        }
        story.push(then ? "  = the machine went down" : `  = ${said.code} ${`${said.out}${said.err}`.trim().replaceAll(on.root, "").replaceAll("\n", "\n    ")}`);
        return { ...said, down: then !== undefined };
      };

      const ownerless = (): boolean => "owner" in on && existsSync(on.state) && on.owner() === "nobody";

      /** What holds after every command. */
      const sound = (argv: string[], { code, out, err, down }: Run & { down: boolean }, was: ReturnType<typeof now>): void => {
        const said = slashes(`${out}${err}`);
        const [inCode, inState] = [`${slashes(on.code)}/`, `${slashes(on.state)}/`];
        const whole = argv[0] === "uninstall" && !argv.includes("--keep-state");
        const madeHere = argv[0] === "install" && (code !== 0 || down) && !(platform === "win32" && said.includes("It is not taken back."));
        /** Left alone and named, for nothing here was of an install. */
        const stays = (at: string): boolean => said.includes(`${slashes(at)} stays: nothing in it says that verax install made it`);
        // An uninstall that keeps nothing takes both directories of Verax, and an install that fails the ones that it made. The code
        // is no place for somebody's file while a command makes it or takes it away.
        const goes = (file: Theirs): boolean =>
          (file.at.startsWith(inCode) && ((whole && was.codeOurs) || file.fresh || (madeHere && !was.code))) ||
          (file.at.startsWith(inState) && ((whole && was.stateOurs) || (madeHere && !was.state && !file.text.startsWith("VERAX_"))));
        const there = files(on);
        // What stood in the code when the install wrote the list of its files is one of them from then on.
        const list = argv[0] === "install" ? (text(`${inCode}MANIFEST.sha256`) ?? "") : "";
        theirs = theirs.filter((file) => !(file.fresh && file.at.startsWith(inCode) && list.includes(createHash("sha256").update(file.text).digest("hex"))));
        theirs = theirs.filter((file) => {
          if (holds(file.at, file.text)) return true;
          const now = there.find((at) => holds(at, file.text));
          if (now === undefined) {
            assert.ok(goes(file), `gone: ${file.at}`);
            return false;
          }
          let named = now;
          while (named.length > on.root.length && !said.includes(named)) named = dirname(named);
          assert.ok(down || goes(file) || named.length > on.root.length + 1, `moved without a word: ${file.at} to ${now}`);
          file.at = now;
          return true;
        });
        assert.ok(existsSync(on.code) || !on.running() || (was.running && !was.codeOurs), "the service runs, and its code is gone");
        const theirService = "service" in on && (theirs.some((file) => file.at === slashes(on.service)) || odd.includes(slashes(on.service)));
        assert.ok(existsSync(on.code) || !on.registered() || theirService || (was.registered && !was.codeOurs), "the machine would start the service, and its code is gone");
        assert.ok(was.ownerless || !ownerless(), "the state is of an account that is gone");
        if (down) return;
        assert.doesNotMatch(said, /TypeError|ReferenceError|undefined|\[object |NaN/);
        const lost = story.slice(was.told).filter((line) => line.startsWith("  lost: "));
        if (lost.length === 0) assert.doesNotMatch(said, /ENOENT/, "that a file is not there leads nobody on");
        assert.ok(code === 0 || err.trim() !== "", "it fails without a word");
        for (const [, kept = ""] of said.matchAll(/ is kept as (.+?): /g)) assert.ok(existsSync(kept), `said to be kept, and gone: ${kept}`);
        for (const work of works()) assert.ok(said.includes(work) || was.works.includes(work), `${work} stays, and nobody says so`);
        if (was.all !== null && code === 78) assert.equal(files(on).sort().join("\n"), was.all, "refused, and something changed");
        // But for the directory that an install which was stopped had worked in: that is Verax's own, whatever else is there.
        const rest = (all: string): string => all.split("\n").filter((at) => !was.works.some((work) => at.includes(`/${work}/`))).join("\n");
        // On Windows the entry of the task is of Verax, too, and it is in no file.
        const entry = platform === "win32" && was.registered;
        if (was.all !== null && argv[0] === "uninstall" && !was.seen && !was.running && !entry) assert.equal(rest(files(on).sort().join("\n")), rest(was.all), "nothing was of Verax, and something went");
        if (argv[0] === "uninstall" && was.user && !was.seen) {
          if (platform === "win32" && whole && code === 0) assert.equal(on.has().user, false, "an account of ours stayed");
          else assert.ok(on.has().user, "nothing was of Verax, and the account went");
        }
        if (was.all !== null) assert.doesNotMatch(said, /port-busy/, "the port is Verax's own");
        if (code !== 0) return;
        if (argv[0] === "install") {
          // Somebody can delete the service file while the install waits for the first answer of the service.
          const registered = on.registered() || ("service" in on && lost.includes(`  lost: ${slashes(on.service).slice(on.root.length)}`));
          assert.deepEqual([on.running(), registered, existsSync(on.code), existsSync(on.state), on.has().user], [true, true, true, true, true]);
          if ("owner" in on) assert.equal(on.owner(), "service");
        } else {
          // On Linux another program can have a service with that name.
          if (!("service" in on && platform === "linux" && stays(on.service))) assert.equal(on.running(), false, "it runs after an uninstall");
          const left = (at: string): boolean => existsSync(at) && !stays(at);
          if (theirs.every((file) => !file.fresh) && odd.length === 0) {
            assert.deepEqual([on.registered() && !("service" in on && stays(on.service)), left(on.code), whole && left(on.state)], [false, false, false]);
          }
        }
      };
      /** The directories that an install works in. One whose machine went down leaves its own. */
      const works = (): string[] =>
        readdirSync(on.root, { recursive: true, encoding: "utf8" })
          .filter((at) => !at.startsWith("copy"))
          .map((at) => basename(slashes(at)))
          .filter((name) => /install-tmp-[0-9a-f]{32}$/.test(name) && !name.includes(HEX));
      /** Settings that somebody added a line to still have those of Verax. A list or a package that somebody wrote in can still name it. */
      const names = (at: string): boolean =>
        holds(at, "VERAX_STATE_DIR=") || (CODE.test(at) && (text(at) ?? "").includes(at.endsWith(".json") ? '"@verax-ai/body"' : "node_modules/@verax-ai/body/"));
      const shows = (sign: RegExp, inside = ""): boolean =>
        files(on).some((at) => at.startsWith(inside) && sign.test(at) && (!theirs.some((file) => file.at === at) || names(at)));
      const now = (quiet: boolean) => {
        const codeOurs = shows(CODE, `${slashes(on.code)}/`);
        // A record can be of an install that is gone. It says nothing of what stands where the state was.
        const service = "service" in on && (text(on.service) ?? "").includes("node_modules/@verax-ai/body/");
        return {
          code: existsSync(on.code), state: existsSync(on.state), running: on.running(), registered: on.registered(),
          all: quiet ? files(on).sort().join("\n") : null, ownerless: ownerless(), works: works(), told: story.length,
          user: on.has().user, seen: shows(OURS), codeOurs, stateOurs: codeOurs || service || holds(`${slashes(on.state)}/verax.env`, "VERAX_STATE_DIR="),
        };
      };
      /** What the last uninstall said, when there was nothing for it to remove. */
      let nothing = "";
      const command = async (argv: string[], events: Event[] = []): Promise<Run & { down: boolean }> => {
        const was = now(events.length === 0);
        const done = await type(argv, events);
        if (argv[0] === "uninstall") nothing = /^nothing to remove$/m.test(`${done.out}${done.err}`) ? slashes(`${done.out}${done.err}`) : "";
        sound(argv, done, was);
        return done;
      };

      /** Somebody takes their own files out of a place that a command wants free. What else is there goes when it is told so. */
      const moveAway = (at: string, rest: boolean): void => {
        const place = slashes(at);
        for (const was of new Set(theirs.map((file) => file.at))) {
          if (was !== place && !was.startsWith(`${place}/`)) continue;
          const to = `${on.root}/theirs/${(count += 1)}`;
          mkdirSync(dirname(to), { recursive: true });
          renameSync(was, to);
          for (const file of theirs) if (file.at === was) file.at = slashes(to);
        }
        if (rest) rmSync(at, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
        odd = odd.filter((one) => one !== place);
        story.push(`moved away: ${at.slice(on.root.length)}${rest ? ", and the rest removed" : ""}`);
      };
      /** Reads what the last command said, does it, and answers with the next command. Null when it says nothing that can be done. */
      let tried = "";
      const nextOf = (said: Run, last: string[], goal: string[]): string[] | null => {
        const all = `${said.out}${said.err}`;
        const find = (pattern: RegExp): string => pattern.exec(all)?.[1] ?? "";
        const typed = (line: string): void => {
          story.push(line);
          on.tool((line.match(/'[^']*'|\S+/g) ?? []).map((word) => word.replaceAll("'", "")));
        };
        let did = false;
        for (const [, line = ""] of all.matchAll(/(?: is deleted, run:| delete it before the next one:) (.+)$/gm)) (typed(line), (did = true));
        const account = find(/ If it is left from an install, run (.+), then the same command/);
        if (account) return (account.split(", then ").forEach(typed), last);
        const mine = find(/refusing: (.+) is there already\. If it is from an earlier Verax/);
        if (mine) {
          // It is from no earlier Verax, so the other half of the sentence is left: "if it is yours, stop it", or "move it away".
          if (nothing && /; if it is yours, stop it\. Then run the same command/.test(all)) return ((nothing = ""), typed("systemctl stop verax"), last);
          if (nothing.includes(`${slashes(mine)} stays: nothing in it says`)) return (moveAway(mine, true), last);
          if (!theirs.some((file) => file.at === slashes(mine)) && !odd.includes(slashes(mine))) return ["uninstall", "--keep-state"];
          return (moveAway(mine, odd.includes(slashes(mine))), last);
        }
        // "The number has no name, and you know that no other account has had it since", as STATUS says it.
        const number = find(/refusing: (.+) is not owned by root or verax\. If this directory is from a previous Verax/);
        if (number) return (typed(`chown -R root '${number}'`), ["install", ...goal.slice(1).filter((flag) => flag !== "--force"), "--force"]);
        const strange = find(/refusing: (.+) is there already, and nothing in it says that verax install made it/) || find(/^(.+) stays: nothing in it says/m);
        if (strange) return (moveAway(strange, true), last);
        const give = find(/ with everything in it \((.+)\), then run verax uninstall again$/m);
        if (give) return (typed(give), last);
        const nowhere = find(/ stays, for (.+?) leads to .+, which cannot be reached now/);
        if (nowhere) return (moveAway(nowhere, true), last);
        const foreign = find(/refusing: (.+) is not of the install, or was changed after it/) || find(/refusing: (.+) is a reparse point\. Move it, then run the same command/) || find(/refusing: (.+) is not a regular file\. Put the settings there as one plain text file, or move it away/);
        if (foreign) return (moveAway(foreign, true), last);
        const unread = find(/refusing: (.+) could not be read\. Run the same command again, and if that does not help, move it away first/);
        if (unread && tried === unread) return (moveAway(unread, true), last);
        tried = unread;
        const left = find(/refusing: (.+) was not created by verax install/) || find(/ appeared in (.+)\. If nothing in it is yours/) || find(/^(.+) stays: .* not from this install\. If nothing in it is yours/m);
        if (left) return (moveAway(left, true), last);
        if (/ To upgrade, run verax uninstall --keep-state first| Run verax uninstall --keep-state, which goes on|uninstall --keep-state\r?\n.*install --force/.test(all)) return ["uninstall", "--keep-state"];
        if (/run the same command with --force to keep the records/.test(all)) return [...goal, "--force"];
        if (/run the same command again|run verax uninstall again/i.test(all) || /^Run: /m.test(all)) return last;
        return did ? goal : null;
      };
      /** From wherever the machine is to an install that holds. */
      const comeTo = async (last: Run & { down: boolean }, goal: string[]): Promise<void> => {
        let argv = goal;
        let said: Run = last;
        for (let tries = 0, before = "", same = 0; tries < 12; tries += 1) {
          argv = (tries > 0 || !last.down ? nextOf(said, argv, goal) : null) ?? goal;
          said = await command(argv);
          const again = `${argv.join(" ")}\n${said.out}${said.err}`;
          // "Run the same command again, and if that does not help, ...": the second time the same is said there is still something to do.
          same = said.code !== 0 && again === before ? same + 1 : 0;
          if (same === 2) break;
          before = again;
          if (said.code === 0 && argv[0] === "install") return;
          if (said.code === 0) argv = said === last ? argv : [...goal, ...(argv.includes("--keep-state") ? ["--force"] : [])];
          if (said.code === 0) {
            said = await command(argv);
            if (said.code === 0) return;
          }
        }
        assert.fail("what the commands say does not lead to an install");
      };

      try {
        const flags = ["--port", String(on.port)];
        const shut = [...flags, "--no-panel"];
        const open = "panelPort" in on ? [...flags, "--panel-port", String(on.panelPort)] : shut;
        const bare = on.copy();
        await on.ok("install", ...open);
        const records = ["policy.json", "decisions.jsonl", "keys/record.private.pem"].map((name) => ({ text: `the ${name} of this service\n`, at: `${slashes(on.state)}/${name}`, fresh: false }));
        for (const { at, text: record } of records) {
          mkdirSync(dirname(at), { recursive: true });
          writeFileSync(at, record);
        }
        const starts: { back: () => void | Promise<void>; records: Theirs[] }[] = [{ back: on.copy(), records }];
        // As a release before this one left it: its record says less.
        const marker = "marker" in on ? on.marker : `${dirname(on.state)}/install.json`;
        const { serviceFile: _file, parentModuleDirs: _dirs, createdTask: _task, ...old } = JSON.parse(readFileSync(marker, "utf8")) as Record<string, unknown>;
        writeFileSync(marker, `${JSON.stringify(old, null, 2)}\n`);
        starts.push({ back: on.copy(), records });
        await starts[0]!.back();
        await uninstalled(on, ["uninstall", "--keep-state"], { as: "ok" });
        starts.push({ back: on.copy(), records }, { back: bare, records: [] });
        for (const seed of SEEDS) {
          const draw = draws(seed);
          story = [];
          odd = [];
          count = 0;
          try {
            const start = draw.one(starts.concat(starts[0]!));
            theirs = start.records.map((record) => ({ ...record }));
            await start.back();
            rmSync(`${on.root}/theirs`, { recursive: true, force: true });
            let last: Run & { down: boolean } = { code: 0, out: "", err: "", down: true };
            for (let n = draw.one([1, 2, 2, 3]); n > 0; n -= 1) {
              if (draw.chance(0.4)) {
                const { own, beside } = places(on);
                if (draw.chance(0.7)) save(draw.one(beside.concat(own)), draw.chance(0.5), draw.below(4));
                else lose(draw.one(own), draw.chance(0.5));
              }
              if (draw.chance(0.2)) byHand(draw);
              if (draw.chance(0.15)) put(slashes(draw.one(places(on).own)), draw.chance(0.5));
              const args = draw.one([["install", ...draw.one([open, shut])], ["install", ...draw.one([open, shut]), "--force"], ["uninstall"], ["uninstall", "--keep-state"], ["uninstall", "--keep-state"]]);
              const many = draw.one([0, 1, 1, 2]);
              last = await command(args, many === 0 ? [] : trouble(draw, many, await steps(args)));
            }
            story.push("from here on nothing goes wrong");
            await comeTo(last, ["install", ...shut]);
            const { code, err } = await command(["uninstall"]);
            assert.deepEqual([on.running(), on.registered(), existsSync(on.code), existsSync(on.state)], [false, false, false, false], "an uninstall leaves something");
            assert.deepEqual([code, on.has().user, on.has().group], [0, false, false], `the last uninstall: ${err}`);
            if (platform === "darwin") assert.deepEqual(works(), [], "an uninstall leaves the directory of an install that was stopped");
          } catch (err) {
            bad.push(`VERAX_SEED=${seed}: ${(err as Error).message.split("\n").slice(0, 12).join("\n")}\n${story.join("\n")}`);
          }
        }
        if (bad.length === 0 && SEEDS.length >= 60) for (const what of WHATS) assert.ok(came[what] > 0, `nothing ever ${what}: ${JSON.stringify(came)}`);
        if (process.env.VERAX_CAME) console.log(platform, JSON.stringify(came));
        assert.equal(bad.length, 0, `${bad.length} of ${SEEDS.length}: ${bad.map((one) => one.split("\n")[0]).join("\n")}\n\n${bad.slice(0, 3).join("\n\n")}`);
      } finally {
        on.close();
      }
    });
  });
}
