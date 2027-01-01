// The Windows job of install-e2e.yml uninstalls through tests/e2e/uninstall.ts. Here that helper judges the product itself,
// on the simulated Windows of the install suites: what the product does now has to be what the helper asks for.
// The helper is synchronous and the machine is not. So each step is done once, what can be seen after it is kept, and the
// helper begins again with the kept steps until it needs no new one.
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { describe, it } from "node:test";

import { windowsPowerShellArgv } from "../packages/body/src/install.ts";
import { stopQuestionBody } from "../packages/body/src/windows-service-stop.ts";
import { type Computer, uninstalled as judged, type UninstallOpts } from "./e2e/uninstall.ts";
import { type Fake, installed, uninstalled, windowsInstall } from "./install-windows.ts";

const FULL = ["uninstall"];
const KEEP = ["uninstall", "--keep-state"];
const CALLER = "S-1-5-21-1000";
/** The machine keeps the kind of a value in small letters. */
const NET_KINDS: Record<string, string> = { dword: "DWord", string: "String" };
const needs = Symbol("a new step");

type Seen = { account: any; record: any; task: any; files: Map<string, string | null>; stop: any };
type Step = { kind: "run" | "V"; words?: string[]; said?: { code: number; stdout: string; stderr: string }; seen: Seen };

function filesOf(on: Fake): Map<string, string | null> {
  const out = new Map<string, string | null>();
  const walk = (at: string): void => {
    if (!existsSync(at)) return;
    const info = lstatSync(at);
    if (!info.isDirectory()) return void out.set(at, createHash("sha256").update(readFileSync(at)).digest("hex"));
    out.set(at, null);
    for (const name of readdirSync(at)) walk(join(at, name));
  };
  walk(on.data);
  walk(on.files);
  return out;
}

function look(on: Fake): Seen {
  const { K, V } = on.registry.now();
  const values: any = {};
  for (const name of ["Format", "Sid", "PasswordLastSet", "Complete"]) {
    const v = K?.values[name] as any;
    values[name] = v === undefined ? null : { kind: NET_KINDS[v.kind] ?? v.kind, data: v.data };
  }
  return {
    account: on.account.exists ? { there: true, sid: on.account.sid, passwordLastSet: String(on.account.passwordLastSet), enabled: on.account.enabled } : { there: false },
    record: K === null ? { there: false } : { there: true, owner: K.owner, accessList: K.accessList, thisStart: V !== null, values },
    task: on.task.there ? { there: true, enabled: on.task.enabled, running: on.program()?.ofEntry === true } : { there: false },
    files: filesOf(on),
    stop: on.does(windowsPowerShellArgv(stopQuestionBody())),
  };
}

async function together(on: Fake, opts: UninstallOpts) {
  const steps: Step[] = [];
  const start = look(on);
  for (;;) {
    let at = -1;
    let want: { kind: "run" | "V"; words?: string[] } | null = null;
    const now = (): Seen => (at < 0 ? start : steps[at]!.seen);
    const step = (kind: "run" | "V", words?: string[]): Step => {
      at += 1;
      const have = steps[at];
      if (have) {
        assert.deepEqual([have.kind, have.words], [kind, words]);
        return have;
      }
      want = { kind, words };
      throw needs;
    };
    const under = (path: string) => [...now().files.keys()].filter((f) => f.startsWith(path + sep)).map((f) => relative(path, f).split(sep).join("/"));
    const computer: Computer = {
      platform: "win32",
      run: (argv) => {
        const words = argv[0] === "powershell" ? argv.at(-1)!.split("\n")[0]!.replace('& "$env:ProgramFiles\\verax-cli\\verax.cmd" ', "").split(" ") : argv.slice(2);
        return step("run", words).said!;
      },
      account: () => now().account,
      record: () => now().record,
      task: () => now().task,
      present: (p) => now().files.has(p),
      names: under,
      invokingSid: () => CALLER,
      askStop: () => now().stop,
      removeThisStart: () => void step("V"),
      digest: (p) => now().files.get(p) ?? assert.fail(`no file ${p}`),
      processes: () => [{ name: "powershell.exe", pid: 4, owner: CALLER }],
      now: () => 0,
      pause: () => undefined,
      tell: () => undefined,
      cli: "C:\\verax-cli\\dist\\cli.js",
      stateDir: on.state,
      codeDir: on.codeDir,
      marker: join(dirname(on.state), "install.json"),
      tokenDir: on.tokenDir,
    };
    try {
      return { said: judged(opts, computer), steps };
    } catch (err) {
      if (err !== needs && want === null) throw Object.assign(err as Error, { steps });
    }
    const next = want as unknown as { kind: "run" | "V"; words?: string[] };
    if (next.kind === "V") {
      assert.equal(on.registry.remove("V").ok, true);
      on.registry.flush();
      steps.push({ kind: "V", words: undefined, seen: look(on) });
    } else {
      const ran = await on.run(next.words!);
      steps.push({ kind: "run", words: next.words, said: { code: ran.code, stdout: ran.out, stderr: ran.err }, seen: look(on) });
    }
    assert.ok(steps.length < 9);
  }
}

async function withMachine(body: (on: Fake) => Promise<void>, opts: { panel?: boolean } = {}): Promise<void> {
  const on = await windowsInstall(opts);
  try {
    await body(on);
  } finally {
    await on.close().catch(() => undefined);
  }
}
const make = async (on: Fake, extra: string[] = ["--no-panel"]) => {
  const said = await installed(on, ["install", "--port", String(on.port), ...extra]);
  assert.equal(said.code, 0, said.err);
};
const codes = (steps: Step[]): string => steps.map((s) => (s.kind === "V" ? "V" : s.said!.code)).join(" ");

type Case = { name: string; opts: UninstallOpts; want: string; panel?: boolean; prepare: (on: Fake) => Promise<void> | void };
const CASES: Case[] = [];
for (const keep of [false, true]) {
  const k = keep ? "keep" : "full";
  CASES.push(
    { name: `running ${k}`, opts: { from: "running", keep }, want: "3010 V 0", prepare: (on) => make(on) },
    { name: `running ${k}, panel`, opts: { from: "running", keep }, want: "3010 V 0", panel: true, prepare: (on) => make(on, []) },
    { name: `running ${k}, waitToo`, opts: { from: "running", keep, waitToo: true }, want: "3010 3010 V 0", prepare: (on) => make(on) },
    { name: `any ${k}, service runs`, opts: { from: "any", keep }, want: "3010 V 0", prepare: (on) => make(on) },
    { name: `any ${k}, nothing there`, opts: { from: "any", keep }, want: "0", prepare: () => undefined },
    {
      name: `state-alone ${k}`,
      opts: { from: "state-alone", keep },
      want: "3010 V 0",
      prepare: (on) => void mkdirSync(on.state, { recursive: true }),
    },
    {
      name: `any ${k}, kept and restarted`,
      opts: { from: "any", keep },
      want: "0",
      prepare: async (on) => {
        await make(on);
        assert.equal((await uninstalled(on, KEEP)).code, 0);
        on.power.restart();
      },
    },
    {
      name: `any ${k}, removed and restarted (install.json alone)`,
      opts: { from: "any", keep },
      want: "0",
      prepare: async (on) => {
        await make(on);
        assert.equal((await uninstalled(on, FULL)).code, 0);
        on.power.restart();
      },
    },
    {
      name: `any ${k}, stopped and not restarted`,
      opts: { from: "any", keep },
      want: "3010 V 0",
      prepare: async (on) => {
        await make(on);
        assert.equal((await on.run(keep ? KEEP : FULL)).code, 3010);
      },
    },
    {
      name: `running ${k}, installed over a kept state`,
      opts: { from: "running", keep },
      want: "3010 V 0",
      prepare: async (on) => {
        await make(on);
        assert.equal((await uninstalled(on, KEEP)).code, 0);
        const said = await installed(on, ["install", "--force", "--port", String(on.port), "--no-panel"]);
        assert.equal(said.code, 0, said.err);
      },
    },
  );
}

describe("the helper of the Windows job and the product", { skip: process.platform !== "win32" && "needs Windows", concurrency: 3 }, () => {
  for (const one of CASES) {
    it(one.name, () =>
      withMachine(
        async (on) => {
          await one.prepare(on);
          const { steps } = await together(on, one.opts).catch((err: any) => {
            const last = err.steps?.at(-1);
            throw new Error(`${err.message}\nsteps: ${codes(err.steps ?? [])}\n${last?.said ? `${last.said.stdout}${last.said.stderr}` : ""}`);
          });
          assert.equal(codes(steps), one.want);
        },
        { panel: one.panel },
      ),
    );
  }
});
