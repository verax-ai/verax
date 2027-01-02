import { strict as assert } from "node:assert";
import { AsyncResource } from "node:async_hooks";
import fs, { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { syncBuiltinESMExports } from "node:module";
import { basename, dirname, join, win32 } from "node:path";
import { after, before, describe, it } from "node:test";

import { type ExecResult, windowsPowerShellScripts } from "../packages/body/src/install.ts";
import { namesUnder } from "./install-machine.ts";
import { type Account, back, cutOf, cutThrough, type Extra, type Fake, type Program, type Ran, type Shot, stops, SWITCHED_OFF, type SwitchedOff, typedAgain, uninstalled, UNKNOWN_CALL, windowsInstall, windowsMachine } from "./install-windows.ts";
import { type Call, CALLS, callMatcher, fill, type Gap, gapsOf, moduleDirs, parentModulesOf, parentModulesText, scriptsOf } from "./install-windows-calls.ts";
import { type Answer, type Key, type KeyName, type Power, REGISTRY_KEYS, REGISTRY_VIEW } from "./install-windows-power.ts";
import { type Note, touches, UNLISTED, type Unlisted } from "./install-windows-notes.ts";
import type { Safe } from "./install-windows-safe.ts";
import { serviceState, taskScheduler } from "./service-state.ts";

const PASSWORD = "Abcdefghijkmnopqrstuvwxyz2345678";
const OTHER = "Zyxwvutsrqponmkjihgfedcba8765432";
const HEX = "0123456789abcdef0123456789abcdef";
const HEX2 = "fedcba9876543210fedcba9876543210";
const PERSON = "S-1-5-21-1";
const NODE = "C:\\Program Files\\nodejs\\node.exe";
const NPM = "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js";

const form = (n: number): Call => {
  const call = CALLS.find((one) => one.form === n);
  assert.ok(call, `form ${n}`);
  return call;
};

type Places = { root: string; data: string; files: string; state: string; codeDir: string };

/** The parent modules as this test works them out. */
function parents(codeDir: string): string[] {
  const out: string[] = [];
  let dir = win32.dirname(codeDir);
  for (;;) {
    if (win32.basename(dir).toLowerCase() !== "node_modules") out.push(win32.join(dir, "node_modules"));
    const up = win32.dirname(dir);
    if (up === dir) return out;
    dir = up;
  }
}

function values(at: Places, service: string, hex = HEX): Record<Gap, string> {
  const dataRoot = join(at.data, "Verax");
  const tmp = join(dataRoot, `install-tmp-${hex}`);
  return {
    target: dataRoot,
    service,
    anySid: "S-1-5-21-7-8-9-1001",
    person: PERSON,
    parentModules: parents(at.codeDir).map((dir) => `'${dir}'`).join(", "),
    node: NODE,
    npmCli: NPM,
    codeDir: at.codeDir,
    state: at.state,
    cli: join(at.codeDir, "node_modules", "@verax-ai", "body", "dist", "cli.js"),
    envFile: join(at.state, "verax.env"),
    logFile: join(at.state, "body.log"),
    emptyNpmrc: join(tmp, "empty-npmrc"),
    emptyGlobalrc: join(tmp, "empty-globalrc"),
    rightsCfg: join(tmp, "verax-rights.cfg"),
    rightsDb: join(tmp, "verax-rights.sdb"),
    rightsAfter: join(tmp, "verax-rights-after.cfg"),
    tarball: join(tmp, "verax-ai-body-0.14.0.tgz"),
  };
}

/** One target that each form with a `<target>` takes, and one that it refuses. */
function targets(at: Places): Record<number, [string, string]> {
  const dataRoot = join(at.data, "Verax");
  const tokens = join(dataRoot, "agent-token");
  const mine = join(tokens, PERSON);
  return {
    1: [dataRoot, at.codeDir],
    2: [join(at.files, "node_modules"), at.codeDir],
    3: [at.codeDir, at.state],
    4: [`${at.state}\\*`, `${dataRoot}\\*`],
    5: [join(dataRoot, "install.json"), dataRoot],
    7: [join(dataRoot, `install-tmp-${HEX}`), at.codeDir],
    8: [tokens, at.state],
    13: [join(mine, "agent.token"), mine],
    19: [at.state, at.codeDir],
    20: [join(dataRoot, "install.json"), at.state],
    21: [mine, tokens],
    25: [at.data, at.files],
    32: [at.state, at.codeDir],
    37: [join(at.codeDir, "node_modules"), at.state],
    48: [join(dataRoot, "install.json"), at.state],
    49: [join(at.state, "operator-credentials.json"), at.codeDir],
    50: [join(at.state, "operator-removed"), at.codeDir],
    51: [join(at.state, "verax.env"), at.codeDir],
    52: [join(at.state, "panel-identity.pem"), at.codeDir],
    53: [join(at.state, "operator-pairing.json"), at.codeDir],
  };
}

function argvOf(call: Call, at: Places, service: string, change: Partial<Record<Gap, string>> = {}): string[] {
  const target = targets(at)[call.form]?.[0];
  const all = { ...values(at, service), ...(target ? { target } : {}), ...change };
  return [call.tool, ...call.words.map((word) => fill(word, all))];
}

function stdinOf(call: Call, at: Places): string | undefined {
  if (call.stdin === "password") return `${PASSWORD}\n`;
  if (call.stdin === "paths") return JSON.stringify([at.codeDir, at.state]);
  return undefined;
}

/** A call that the machine is to know. */
function taken(on: Fake, argv: string[], stdin?: string): ExecResult {
  let said: ExecResult | undefined;
  assert.doesNotThrow(() => {
    said = on.does(argv, stdin);
  });
  return said!;
}

const send = (on: Fake, n: number, stdin?: string, change?: Partial<Record<Gap, string>>): ExecResult => {
  const call = form(n);
  return taken(on, argvOf(call, on, on.account.sid, change), stdin ?? stdinOf(call, on));
};

function refused(on: Fake, argv: string[], stdin?: string): void {
  const was = on.unknown.length;
  assert.throws(() => on.does(argv, stdin), new RegExp(UNKNOWN_CALL));
  assert.equal(on.unknown.length, was + 1);
  assert.deepEqual(on.unknown.at(-1), { tool: argv[0] ?? "", words: argv.slice(1) });
}

async function withMachine(body: (on: Fake) => Promise<void> | void): Promise<void> {
  const on = await windowsInstall();
  try {
    await body(on);
  } finally {
    await on.close();
  }
}

const made = (on: Fake, password = PASSWORD): void => {
  assert.equal(on.accounts.create({ password, disabled: false, description: "made" }).status, 0);
};

const registered = (on: Fake): void => {
  made(on);
  assert.equal(send(on, 22).status, 0);
};

describe("the scripts of the product", () => {
  it("each fits one script of the list, or was not seen in a run", () => {
    const temp = "C:\\ProgramData\\Verax\\install-tmp";
    const examples: Partial<Record<Gap, string>> = {
      target: "C:\\ProgramData\\Verax",
      person: "S-1-5-21-1001",
      service: "S-1-5-21-1",
      anySid: "S-1-5-21-1001",
      rightsCfg: `${temp}\\verax-rights.cfg`,
      rightsDb: `${temp}\\verax-rights.sdb`,
      rightsAfter: `${temp}\\verax-rights-after.cfg`,
      node: "C:\\Program Files\\nodejs\\node.exe",
      cli: "C:\\Program Files\\Verax\\node_modules\\@verax-ai\\body\\dist\\cli.js",
      envFile: "C:\\ProgramData\\Verax\\state\\body.env",
      logFile: "C:\\ProgramData\\Verax\\state\\body.log",
      parentModules: parentModulesText(["C:\\node_modules", "C:\\Program Files\\node_modules"]),
    };
    const notSeen = ["directory-owner-sid", "file-owner"];
    const known = scriptsOf().map((script) => fill(script, examples));
    const product = windowsPowerShellScripts();
    for (const { id, script } of product) {
      const fitting = known.filter((one) => one === script).length;
      assert.equal(fitting, notSeen.includes(id) ? 0 : 1, `${id} fits ${fitting} scripts of the list`);
    }
    for (const id of notSeen) assert.ok(product.some((one) => one.id === id), `${id} is no script of the product`);
    const texts = new Set(product.filter(({ id }) => !notSeen.includes(id)).map(({ script }) => script));
    // The forms of 0.14.0 stay beside the new ones, so that both versions can run on this machine.
    assert.equal(known.length, texts.size + 2);
  });

  it("forms 15 and 33 share one script", () => {
    assert.equal(form(15).words.at(-1), form(33).words.at(-1));
    assert.deepEqual([form(15).words.includes("-NonInteractive"), form(33).words.includes("-NonInteractive")], [false, true]);
  });

  it("the scheduler keeps giving null for what is not its own", () => {
    const scheduler = taskScheduler({ there: true, enabled: true, runs: true });
    assert.equal(scheduler.exec(["C:\\Windows\\System32\\whoami.exe", "/user"]), null);
    assert.equal(serviceState(["C:\\Windows\\System32\\whoami.exe", "/user"]), null);
    assert.equal(scheduler.exec(["schtasks", "/Delete", "/TN", "Verax Body", "/F"])?.status, 0);
    assert.deepEqual(scheduler.task, { there: false, enabled: true, runs: true });
  });

  it("the module directories leave out a directory called node_modules", () => {
    assert.deepEqual(moduleDirs("D:\\a\\Node_Modules\\b"), ["D:\\a\\Node_Modules\\b\\node_modules", "D:\\a\\node_modules", "D:\\node_modules"]);
    assert.deepEqual(parentModulesOf("D:\\files\\Verax"), ["D:\\files\\node_modules", "D:\\node_modules"]);
  });
});

describe("the calls of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  let on: Fake;
  before(async () => {
    on = await windowsInstall();
  });
  after(async () => {
    await on.close();
  });

  it("has one entry for each recorded form but 38", () => {
    assert.deepEqual(CALLS.map((call) => call.form), Array.from({ length: 57 }, (_, i) => i + 1).filter((n) => n !== 38));
    assert.equal(new Set(CALLS.map((call) => call.name)).size, CALLS.length);
  });

  for (const call of CALLS) {
    it(`form ${call.form} (${call.name}) takes its call and refuses another`, () => {
      on.stop();
      on.accounts.remove();
      const argv = argvOf(call, on, on.account.sid);
      const stdin = stdinOf(call, on);
      const was = on.unknown.length;
      const said = taken(on, argv, stdin);
      assert.equal(on.unknown.length, was);
      assert.ok(!said.stderr?.includes(UNKNOWN_CALL));
      if (call.owner === "fixed") assert.deepEqual(said, call.answer);
      const gaps = gapsOf(call);
      const gap = gaps.includes("target") ? "target" : gaps[0];
      if (gap === undefined) {
        refused(on, argv.slice(0, -1), stdin);
      } else {
        const wrong = gap === "target" ? targets(on)[call.form]![1] : gap === "anySid" ? "no-sid" : gap === "service" ? PERSON : gap === "person" ? on.account.sid : gap === "parentModules" ? parentModulesText([join(on.codeDir, "node_modules")]) : join(on.root, "elsewhere");
        refused(on, argvOf(call, on, on.account.sid, { [gap]: wrong }), stdin);
      }
      refused(on, [...argv, "more"], stdin);
      refused(on, [`D:${call.tool.slice(2)}`, ...argv.slice(1)], stdin);
    });
  }

  it("takes every target that a form shows", () => {
    const matcher = callMatcher(on.root);
    for (const call of CALLS.filter((one) => one.targets)) {
      const all = matcher.candidates(call, "target", on.account.sid);
      assert.ok(all.length > 0, call.name);
      for (const target of all) {
        const argv = argvOf(call, on, on.account.sid, { target: target.replace("<hex>", HEX) });
        assert.deepEqual(matcher.find(argv, undefined, on.account.sid, false).map((one) => one.call.form), [call.form], `${call.name} ${target}`);
      }
    }
  });

  it("takes the rights of the state for the state and refuses them for the code directory", () => {
    assert.equal(send(on, 19).status, 0);
    refused(on, argvOf(form(19), on, on.account.sid, { target: on.codeDir }));
  });

  it("compares words one by one", () => {
    const end = form(27);
    refused(on, [end.tool, "/End", "/TN", "Verax", "Body"]);
    refused(on, [end.tool, "/End /TN", "Verax Body"]);
    refused(on, [form(36).tool, "/v", "/fi", "USERNAME", "eq", "verax-svc"]);
    refused(on, [end.tool, "/TN", "/End", "Verax Body"]);
  });

  it("takes a SID of the account or of the person, as the form shows", () => {
    refused(on, argvOf(form(3), on, on.account.sid, { service: PERSON }));
    refused(on, argvOf(form(13), on, on.account.sid, { person: on.account.sid }));
    refused(on, argvOf(form(21), on, on.account.sid, { target: join(on.data, "Verax", "agent-token", on.account.sid) }));
    refused(on, argvOf(form(14), on, on.account.sid, { person: on.account.sid }));
  });

  it("takes a gap that comes twice only with the same value", () => {
    const twice: Call = { ...form(1), form: 100, words: ["<target>", "<target>"], tool: "C:\\twice.exe" };
    const matcher = callMatcher(on.root, [twice]);
    const [a, b] = [join(on.data, "Verax"), join(on.files, "node_modules")];
    assert.equal(matcher.find([twice.tool, a, a], undefined, on.account.sid, false).length, 1);
    assert.equal(matcher.find([twice.tool, a, b], undefined, on.account.sid, false).length, 0);
  });

  it("takes one temporary directory in a call, and another in the next", () => {
    const npm = form(17);
    const audit = (change: Partial<Record<Gap, string>>) => argvOf(npm, on, on.account.sid, change);
    assert.equal(on.does(audit({})).status, 0);
    assert.equal(on.does([npm.tool, ...npm.words.map((word) => fill(word, values(on, on.account.sid, HEX2)))]).status, 0);
    refused(on, audit({ emptyGlobalrc: values(on, on.account.sid, HEX2).emptyGlobalrc }));
    refused(on, argvOf(form(24), on, on.account.sid, { rightsDb: values(on, on.account.sid, HEX2).rightsDb }), `${PASSWORD}\n`);
    refused(on, audit({ emptyNpmrc: values(on, on.account.sid).emptyGlobalrc, emptyGlobalrc: values(on, on.account.sid).emptyNpmrc }));
    for (const hex of [HEX.toUpperCase(), HEX.slice(1), `${HEX}0`, "g".repeat(32)]) {
      refused(on, [npm.tool, ...npm.words.map((word) => fill(word, values(on, on.account.sid, hex)))]);
    }
  });

  it("takes only the form of stdin that the entry has", () => {
    refused(on, argvOf(form(10), on, on.account.sid), "");
    refused(on, argvOf(form(24), on, on.account.sid));
    refused(on, argvOf(form(24), on, on.account.sid), `${PASSWORD.slice(1)}\n`);
    refused(on, argvOf(form(24), on, on.account.sid), `${PASSWORD}\n${PASSWORD}\n`);
    refused(on, argvOf(form(6), on, on.account.sid));
    refused(on, argvOf(form(6), on, on.account.sid), "{}");
  });

  for (const n of [11, 16]) {
    it(`form ${n} takes the whole list of parent modules in its order`, () => {
      const call = form(n);
      const all = parents(on.codeDir);
      const with_ = (dirs: string[]) => argvOf(call, on, on.account.sid, { parentModules: parentModulesText(dirs) });
      assert.equal(on.does(with_(all)).status, 0);
      refused(on, with_(all.slice(0, -1)));
      refused(on, with_([all[0]!, ...all]));
      refused(on, with_([all[1]!, all[0]!, ...all.slice(2)]));
      refused(on, with_([join(on.codeDir, "node_modules"), ...all]));
    });
  }

  it("asks the SDDL question about the paths that it knows", () => {
    const call = form(6);
    const argv = argvOf(call, on, on.account.sid);
    const ask = (paths: unknown) => taken(on, argv, JSON.stringify(paths));
    const refuse = (paths: unknown) => refused(on, argv, JSON.stringify(paths));
    const good = [
      on.codeDir,
      join(on.codeDir, "any", "file.txt"),
      on.state,
      join(on.state, "keys", "record.private.pem"),
      join(on.data, "Verax"),
      NODE,
      NPM,
      "C:\\Windows\\System32\\reg.exe",
      on.root,
      dirname(on.root),
      join(on.files, "WindowsPowerShell", "Modules"),
      join(on.files, "WindowsPowerShell"),
      ...moduleDirs(win32.dirname(NPM)),
      ...parents(on.codeDir),
      "C:\\",
    ];
    const unique = [...new Set(good)];
    assert.deepEqual(Object.keys(JSON.parse(ask(unique).stdout ?? "")), unique);
    refuse([]);
    refuse([on.codeDir, on.codeDir]);
    refuse([`${on.codeDir}2`]);
    refuse([`${on.codeDir}2\\file`]);
    refuse([`${on.state}2`]);
    refuse([`${on.codeDir}\\..\\other`]);
    refuse(["Verax"]);
    refuse([join(on.data, "node_modules")]);
    refuse(["C:\\Program Files\\nodejs\\node_modules\\node_modules"]);
    refuse([join(on.root, "home")]);
    refuse([1]);
  });

  it("knows the real path of an allowed path and the directories above it", () => {
    const real = join(on.root, "real");
    mkdirSync(join(real, "files"), { recursive: true });
    const linked = join(on.root, "linked");
    symlinkSync(real, linked, "junction");
    const matcher = callMatcher(linked);
    const call = form(6);
    const argv = [call.tool, ...call.words];
    const found = (paths: string[]) => matcher.find(argv, JSON.stringify(paths), on.account.sid, false).length;
    assert.equal(found([join(linked, "files")]), 1);
    assert.equal(found([join(real, "files"), real]), 1);
    assert.equal(found([join(real, "other")]), 0);
    const netstat = realpathSync.native("C:\\Windows\\System32\\netstat.exe");
    assert.equal(found([netstat]), 1);
  });

  it("answers for a target outside its root and leaves it alone", () => {
    const outside = parents(on.codeDir).find((dir) => !dir.startsWith(on.root))!;
    const was = existsSync(outside);
    assert.equal(send(on, 2, undefined, { target: outside }).status, 0);
    assert.equal(send(on, 16).status, 0);
    assert.equal(existsSync(outside), was);
  });

  it("gives the three answers that were wrong", () => {
    assert.deepEqual(send(on, 14), { status: 0, stdout: `${join(on.root, "home")}\n`, stderr: "" });
    const created = send(on, 16);
    assert.equal(created.status, 0);
    assert.deepEqual((created.stdout ?? "").trimEnd().split("\n"), parents(on.codeDir).map((dir) => `VERAX_PARENT_MODULE_EXISTED:${dir}`));
    assert.doesNotMatch(created.stdout ?? "", /CREATED/);
    assert.deepEqual(send(on, 11), { status: 0, stdout: "", stderr: "" });
  });

  it("works out the SDDL and the look with icacls as before", () => {
    on.rootAcl.closed = false;
    assert.match(send(on, 1).stdout ?? "", /^O:BAG:SYD:AI/);
    assert.match(JSON.parse(send(on, 6, JSON.stringify([join(on.data, "Verax")])).stdout ?? "{}")[join(on.data, "Verax")], /^O:BAG:SYD:AI/);
    send(on, 8, undefined, { target: join(on.data, "Verax") });
    assert.equal(on.rootAcl.closed, true);
    assert.match(send(on, 1).stdout ?? "", /^O:BAG:SYD:PAI/);
    send(on, 32, undefined, { target: join(on.data, "Verax") });
    assert.equal(on.rootAcl.closed, false);
    assert.equal(send(on, 37, undefined, { target: on.codeDir }).stdout, `O:BAG:SYD:PAI(A;OICI;0x1200a9;;;${on.account.sid})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`);
  });

  it("takes a tool by its short name from a test only", () => {
    const matcher = callMatcher(on.root);
    const short = ["net", "user", "verax-svc", "/delete"];
    assert.deepEqual(matcher.find(short, undefined, on.account.sid, true).map((one) => one.call.form), [26]);
    assert.equal(matcher.find(short, undefined, on.account.sid, false).length, 0);
    on.accounts.remove();
    made(on);
    assert.equal(on.does(short).status, 0);
    assert.equal(on.account.exists, false);
  });

  it("changes nothing for an unknown call and keeps no stdin of it", () => {
    on.stop();
    on.accounts.remove();
    const argv = argvOf(form(24), on, on.account.sid, { rightsCfg: join(on.root, "x") });
    let message = "";
    assert.throws(() => on.does(argv, `${PASSWORD}\n`), (err: Error) => ((message = err.message), true));
    assert.equal(on.account.exists, false);
    assert.ok(!message.includes(PASSWORD));
    assert.ok(!JSON.stringify(on.unknown).includes(PASSWORD));
  });

  it("refuses a call that two entries take", () => {
    const copy = { ...form(10), form: 100, name: "copy" };
    CALLS.push(copy);
    try {
      refused(on, argvOf(form(10), on, on.account.sid));
    } finally {
      CALLS.pop();
    }
    assert.equal(send(on, 10).status, 0);
  });

  it("stages the packages for the npm install alone", async () => {
    await withMachine((fresh) => {
      send(fresh, 17);
      send(fresh, 31);
      assert.equal(existsSync(fresh.codeDir), false);
      send(fresh, 18);
      assert.ok(existsSync(join(fresh.codeDir, "node_modules", "@verax-ai", "body", "dist", "cli.js")));
    });
  });
});

describe("a run of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("throws at its end when a call was unknown, and asks no fault about it", async () => {
    await withMachine(async (on) => {
      const install = ["install", "--port", String(on.port), "--no-panel"];
      const asked: string[] = [];
      // The machine forgets one form for this run, so that the installer's call of it is unknown.
      const at = CALLS.indexOf(form(18));
      const [forgotten] = CALLS.splice(at, 1);
      try {
        await assert.rejects(
          on.run(install, {
            healthTimeoutMs: 500,
            fails: (command) => {
              asked.push(command);
              return false;
            },
          }),
          (err: Error) => err.message.includes(UNKNOWN_CALL) && err.message.includes("--omit=dev"),
        );
      } finally {
        CALLS.splice(at, 0, forgotten!);
      }
      assert.ok(on.unknown.length > 0);
      assert.equal(existsSync(join(on.codeDir, "node_modules")), false);
      for (const { tool, words } of on.unknown) assert.ok(!asked.includes([tool, ...words].join("\n")));
      // What was unknown before does not end the next run.
      const count = on.unknown.length;
      await on.run(["uninstall"]);
      assert.equal(on.unknown.length, count);
    });
  });

  it("gives back what a fault answers, and a test's own call inside a fault is done once", async () => {
    await withMachine(async (on) => {
      let faults = 0;
      let inside = 0;
      const said = await on.run(["install", "--port", String(on.port), "--no-panel"], {
        fails: (command, argv, stdin) => {
          if (!command.includes("New-LocalUser")) return false;
          faults += 1;
          inside = on.does(argv, stdin).status ?? -1;
          return { status: 1, stdout: "", stderr: "the fault's own\n" };
        },
      });
      assert.deepEqual([faults, inside], [1, 0]);
      assert.match(said.err, /the fault's own/);
    });
  });

  it("answers the operator as before", async () => {
    await withMachine(async (on) => {
      const said = await on.run(["install", "--port", String(on.port), "--panel-port", String(on.panelPort)], {
        terminal: true,
        enroll: { status: 0, stdout: "87654321\n", stderr: "" },
      });
      assert.equal(said.code, 0, said.err);
      assert.equal(said.asked.length, 2);
      assert.match(said.asked[0]!, /operator list/);
      assert.match(said.asked[1]!, /operator enroll --panel/);
      assert.match(said.out, /87654321/);
      assert.equal(on.task.sid, on.account.sid);
      assert.equal(on.task.password, on.account.passwordLastSet);
    });
  });

  it("keeps the unknown calls when the machine is put back", async () => {
    const on = await windowsMachine();
    try {
      const restore = on.copy();
      assert.throws(() => on.tool(["nothing"]), new RegExp(UNKNOWN_CALL));
      await restore();
      assert.deepEqual(on.unknown, [{ tool: "nothing", words: [] }]);
    } finally {
      await on.close();
    }
  });
});

describe("the account of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("is made, changed, enabled, disabled and removed", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.account, { exists: false, sid: "S-1-5-21-5", given: 0, enabled: false, description: "", passwordLastSet: 0 });
      assert.deepEqual(on.accounts.create({ password: PASSWORD, disabled: true, description: "one" }), { status: 0, stdout: "", stderr: "" });
      // passwordLastSet stands in for the time that Windows keeps.
      assert.deepEqual(on.account, { exists: true, sid: "S-1-5-21-5", given: 1, enabled: false, description: "one", passwordLastSet: 1 });
      on.accounts.set({ description: "two" });
      assert.deepEqual([on.account.description, on.account.passwordLastSet, on.account.enabled], ["two", 1, false]);
      on.accounts.set({ password: PASSWORD });
      assert.deepEqual([on.account.description, on.account.passwordLastSet], ["two", 2]);
      on.accounts.enable();
      assert.deepEqual(on.account, { exists: true, sid: "S-1-5-21-5", given: 1, enabled: true, description: "two", passwordLastSet: 2 });
      on.accounts.disable();
      assert.deepEqual(on.account, { exists: true, sid: "S-1-5-21-5", given: 1, enabled: false, description: "two", passwordLastSet: 2 });
      on.accounts.enable();
      assert.equal(on.accounts.remove().status, 0);
      assert.deepEqual(on.account, { exists: false, sid: "S-1-5-21-5", given: 1, enabled: false, description: "", passwordLastSet: 0 });
      made(on);
      assert.deepEqual([on.account.sid, on.account.given, on.account.passwordLastSet], ["S-1-5-21-6", 2, 3]);
    });
  });

  it("refuses what cannot be done and changes nothing then", async () => {
    await withMachine((on) => {
      const none = { ...on.account };
      assert.deepEqual(on.accounts.set({ password: PASSWORD }), { status: 1, stdout: "", stderr: "Set-LocalUser : User verax-svc was not found.\n" });
      assert.deepEqual(on.accounts.enable(), { status: 1, stdout: "", stderr: "Enable-LocalUser : User verax-svc was not found.\n" });
      assert.deepEqual(on.accounts.disable(), { status: 1, stdout: "", stderr: "Disable-LocalUser : User verax-svc was not found.\n" });
      assert.deepEqual(on.accounts.remove(), { status: 2, stdout: "", stderr: "not found\n" });
      assert.deepEqual(on.account, none);
      made(on);
      assert.equal(on.account.passwordLastSet, 1);
      const there = { ...on.account };
      assert.deepEqual(on.accounts.create({ password: OTHER, disabled: true, description: "x" }), { status: 1, stdout: "", stderr: "New-LocalUser : User verax-svc already exists.\n" });
      assert.deepEqual(on.account, there);
      on.accounts.set({ password: OTHER });
      assert.equal(on.account.passwordLastSet, 2);
    });
  });

  it("is made or set by the script of 0.14.0 and then enabled", async () => {
    await withMachine((on) => {
      assert.equal(send(on, 30).status, 1);
      assert.deepEqual(send(on, 24), { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-5\n", stderr: "" });
      assert.deepEqual([on.account.enabled, on.account.description, on.account.passwordLastSet], [true, "Verax body service account", 1]);
      assert.equal(send(on, 24).status, 1);
      on.accounts.disable();
      assert.deepEqual(send(on, 30, `${OTHER}\n`), { status: 0, stdout: "VERAX_SVC_SID:S-1-5-21-5\n", stderr: "" });
      assert.deepEqual([on.account.enabled, on.account.passwordLastSet], [true, 2]);
      assert.equal(send(on, 26).status, 0);
      assert.deepEqual(send(on, 26), { status: 2, stdout: "", stderr: "not found\n" });
    });
  });

  it("has the password at its number after the machine was put back", async () => {
    await withMachine(async (on) => {
      made(on, PASSWORD);
      const shot = { step: "", at: join(on.root, "none"), account: { ...on.account }, task: { ...on.task }, closed: false };
      on.accounts.set({ password: OTHER });
      await back(on, shot);
      assert.equal(on.account.passwordLastSet, 1);
      assert.equal(send(on, 22, `${OTHER}\n`).status, 1);
      assert.equal(send(on, 22, `${PASSWORD}\n`).status, 0);
      on.accounts.set({ password: PASSWORD });
      assert.equal(on.account.passwordLastSet, 3);
    });
  });

  it("shows its passwords nowhere", async () => {
    await withMachine((on) => {
      registered(on);
      const seen = [JSON.stringify(on.account), JSON.stringify(on.task), JSON.stringify(send(on, 22)), JSON.stringify(send(on, 24))];
      for (const text of seen) assert.ok(!text.includes(PASSWORD));
      assert.ok(!JSON.stringify(Object.values(on).filter((value) => typeof value !== "function")).includes(PASSWORD));
    });
  });

  it("can be set by hand", async () => {
    await withMachine((on) => {
      Object.assign(on.account, { exists: true, sid: "S-1-5-21-2" });
      assert.equal(send(on, 12).stdout, "S-1-5-21-2\n");
      assert.equal(send(on, 30).status, 0);
      assert.deepEqual([on.account.sid, on.account.enabled, on.account.passwordLastSet], ["S-1-5-21-2", true, 1]);
    });
  });
});

describe("registration and start of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("refuses a task that is there already before it asks the account", async () => {
    await withMachine((on) => {
      Object.assign(on.task, { there: true, enabled: true, runs: false });
      assert.deepEqual(send(on, 22), { status: 1, stdout: "", stderr: "HRESULT 0x800700b7,Register-ScheduledTask\n" });
    });
  });

  it("refuses to register for an account that is missing or disabled", async () => {
    await withMachine((on) => {
      assert.equal(send(on, 22).status, 1);
      assert.equal(on.task.there, false);
      made(on);
      on.accounts.disable();
      assert.match(send(on, 22).stderr ?? "", /This user can't sign in because this account is currently disabled\./);
      assert.equal(on.task.there, false);
    });
  });

  it("refuses to register with another password, or with none known (not measured)", async () => {
    await withMachine((on) => {
      made(on);
      assert.equal(send(on, 22, `${OTHER}\n`).status, 1);
      on.account.passwordLastSet = 0;
      assert.equal(send(on, 22).status, 1);
      on.account.passwordLastSet = 7;
      assert.equal(send(on, 22).status, 1);
      assert.equal(on.task.there, false);
    });
  });

  it("registers with the SID and the number of the password", async () => {
    await withMachine((on) => {
      registered(on);
      assert.deepEqual(on.task, { there: true, enabled: true, runs: false, sid: on.account.sid, password: 1 });
      assert.equal(send(on, 23).status, 0);
      assert.equal(on.task.runs, true);
      assert.notEqual(on.serves(), undefined);
    });
  });

  it("answers the questions of before first when it starts", async () => {
    await withMachine((on) => {
      assert.equal(send(on, 23).stderr, "HRESULT 0x80070002,Start-ScheduledTask\n");
      registered(on);
      on.accounts.disable();
      on.task.enabled = false;
      assert.equal(send(on, 23).stderr, "HRESULT 0x80070002,Start-ScheduledTask\n");
    });
  });

  const blocked: [string, (on: Fake) => void][] = [
    ["a disabled account", (on) => void on.accounts.disable()],
    ["a missing account (not measured)", (on) => void on.accounts.remove()],
    ["another SID (not measured)", (on) => void (on.account.sid = "S-1-5-21-77")],
    ["another password (not measured)", (on) => void on.accounts.set({ password: OTHER })],
    ["no known password (not measured)", (on) => void (on.account.passwordLastSet = 0)],
  ];
  for (const [what, block] of blocked) {
    it(`starts no program for ${what}, and says that it did`, async () => {
      await withMachine((on) => {
        registered(on);
        block(on);
        assert.deepEqual(send(on, 23), { status: 0, stdout: "", stderr: "" });
        assert.equal(on.task.runs, false);
        assert.equal(on.serves(), undefined);
      });
    });
  }

  it("starts when the same password was written once more", async () => {
    await withMachine((on) => {
      registered(on);
      on.accounts.set({ password: PASSWORD });
      assert.notEqual(on.account.passwordLastSet, on.task.password);
      send(on, 23);
      assert.equal(on.task.runs, true);
    });
  });

  it("takes SID and password away with /Delete and with stop", async () => {
    await withMachine((on) => {
      registered(on);
      send(on, 29);
      assert.deepEqual(["sid" in on.task, "password" in on.task], [false, false]);
      on.stop();
      send(on, 22);
      assert.equal(on.task.sid, on.account.sid);
      on.stop();
      assert.deepEqual(["sid" in on.task, "password" in on.task], [false, false]);
    });
  });

  it("starts a task that a test made by hand as before", async () => {
    await withMachine((on) => {
      Object.assign(on.task, { there: true, enabled: true, runs: false });
      assert.equal(send(on, 23).status, 0);
      assert.equal(on.task.runs, true);
    });
  });

  it("carries the new fields in a shot and puts them back", async () => {
    await withMachine(async (on) => {
      const shots = await stops(on, ["install", "--port", String(on.port), "--no-panel"]);
      const last = shots.at(-1)!;
      assert.deepEqual([last.account.enabled, last.account.passwordLastSet, last.task.sid, last.task.password], [true, 1, last.account.sid, 1]);
      assert.notEqual(last.account, on.account);
      assert.notEqual(last.task, on.task);
      on.accounts.remove();
      await back(on, last);
      assert.deepEqual(on.account, last.account);
      assert.deepEqual([on.task.sid, on.task.password], [last.task.sid, 1]);
      await back(on, shots[0]!);
      assert.equal(on.task.sid, undefined);
    });
  });

  it("boots a copy only when the account of its task can sign in", async () => {
    const on = await windowsMachine();
    try {
      const at: Places = { root: on.root, data: join(on.root, "data"), files: join(on.root, "files"), state: on.state, codeDir: on.code };
      const call = (n: number, stdin?: string, change?: Partial<Record<Gap, string>>) => on.tool(argvOf(form(n), at, "S-1-5-21-5", change), stdin);
      mkdirSync(on.state, { recursive: true });
      writeFileSync(join(on.state, "verax.env"), "");
      call(18);
      call(24, `${PASSWORD}\n`);
      assert.equal(call(22, `${PASSWORD}\n`).status, 0);
      const good = on.copy();
      await good(true);
      assert.equal(on.running(), true);
      call(30, `${OTHER}\n`);
      const stale = on.copy();
      await stale(true);
      assert.equal(on.running(), false);
      await good(true);
      assert.equal(on.running(), true);
      call(26);
      const gone = on.copy();
      await gone(true);
      assert.equal(on.running(), false);
    } finally {
      await on.close();
    }
  });
});

describe("typedAgain", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  const result = (code: number, err: string) => ({ code, out: `out ${code}`, err, asked: [] as string[], run: code + 1 });

  async function captured<T>(body: () => Promise<T>): Promise<{ value: T; lines: string[] }> {
    const lines: string[] = [];
    const log = console.log;
    console.log = (...args: unknown[]) => void lines.push(args.join(" "));
    try {
      return { value: await body(), lines };
    } finally {
      console.log = log;
    }
  }

  it("tells the first result and how often it repeated", async () => {
    await withMachine(async (on) => {
      const results = [result(1, "EPERM\n"), result(2, "EBUSY\n"), result(0, "")];
      let n = 0;
      on.run = async () => results[n++]!;
      const { value, lines } = await captured(() => typedAgain(on, ["install"]));
      assert.deepEqual(value, { ...results[2], first: results[0], repeats: 2 });
      assert.equal(on.repeated, 2);
      assert.equal(lines.length, 2);
      for (const line of lines) assert.ok(!line.includes("\n"));
      await back(on, { step: "", at: join(on.root, "none"), account: { ...on.account }, task: { ...on.task }, closed: false });
      assert.equal(on.repeated, 2);
    });
  });

  it("repeats at most five times and not at all when nothing is busy", async () => {
    await withMachine(async (on) => {
      let n = 0;
      on.run = async () => result((n += 1), "x.tmp\n");
      const { value, lines } = await captured(() => typedAgain(on, ["uninstall"]));
      assert.deepEqual([n, value.code, value.first.code, value.repeats, on.repeated, lines.length], [6, 6, 1, 5, 5, 5]);
      on.run = async () => result(0, "");
      const once = await captured(() => typedAgain(on, ["uninstall"]));
      assert.deepEqual([once.value.repeats, once.lines.length, on.repeated], [0, 0, 5]);
    });
  });

  it("does not repeat a run that throws", async () => {
    await withMachine(async (on) => {
      let n = 0;
      on.run = async () => {
        n += 1;
        throw new Error("EPERM");
      };
      await assert.rejects(typedAgain(on, ["install"]), /EPERM/);
      assert.deepEqual([n, on.repeated], [1, 0]);
    });
  });
});

const ADMINS = "S-1-5-32-544";
const MISSING = { ok: false, why: "missing" };
const DONE = { ok: true };
const NO_TASK = { status: 1, stdout: "", stderr: "ERROR: The system cannot find the file specified.\n" };
const WENT = { status: 0, stdout: "", stderr: "" };

const fresh = (): Key => ({ owner: ADMINS, accessList: "", values: {} });

function keyOf(on: Fake, name: KeyName): Key {
  const said = on.registry.look(name);
  assert.ok(said.ok, `${name} is not there`);
  return said.key;
}

const keyOrNone = (on: Fake, name: KeyName): Key | null => {
  const said = on.registry.look(name);
  return said.ok ? said.key : null;
};

const cliOf = (on: { codeDir: string }): string => join(on.codeDir, "node_modules", "@verax-ai", "body", "dist", "cli.js");
const envOf = (on: { state: string }): string => join(on.state, "verax.env");

/** The two files that a start of the events asks for. */
function whole(on: Fake, settings = "VERAX_ONE=1\n"): void {
  mkdirSync(dirname(cliOf(on)), { recursive: true });
  writeFileSync(cliOf(on), "");
  mkdirSync(on.state, { recursive: true });
  writeFileSync(envOf(on), settings);
}

/** An account, an entry and the files, all on the disk. */
function ready(on: Fake, settings?: string): void {
  whole(on, settings);
  registered(on);
  on.power.restart();
  assert.equal(on.task.runs, true);
}

const installOf = (on: Fake): string[] => ["install", "--port", String(on.port), "--no-panel"];

async function installed(on: Fake): Promise<Shot> {
  const said = await typedAgain(on, installOf(on));
  assert.equal(said.code, 0, said.err);
  return on.picture();
}

async function rejection(run: Promise<unknown>): Promise<Error & { cause?: Error }> {
  try {
    await run;
  } catch (err) {
    return err as Error & { cause?: Error };
  }
  assert.fail("the run did not reject");
}

function switchedOff(err: unknown): SwitchedOff {
  assert.ok(err instanceof Error);
  assert.equal(err.message, SWITCHED_OFF);
  const off = err as SwitchedOff;
  assert.equal(typeof off.out, "string");
  assert.equal(typeof off.err, "string");
  return off;
}

/** The calls of a run that is not cut. */
async function callsOf(on: Fake, argv: string[], extra: Extra = {}): Promise<string[]> {
  const calls: string[] = [];
  const fails = (command: string): boolean => (calls.push(command), false);
  const said = argv[0] === "uninstall" ? await uninstalled(on, argv, { ...extra, fails, second: { ...extra, fails } }) : await on.run(argv, { ...extra, fails });
  assert.equal(said.code, 0, said.err);
  return calls;
}

async function forgetting<T>(n: number, body: () => Promise<T>): Promise<T> {
  const at = CALLS.indexOf(form(n));
  const [forgotten] = CALLS.splice(at, 1);
  try {
    return await body();
  } finally {
    CALLS.splice(at, 0, forgotten!);
  }
}

describe("the registry of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("knows K and V of the 64-bit view and nothing else", async () => {
    assert.equal(REGISTRY_VIEW, "64-bit");
    assert.deepEqual(REGISTRY_KEYS, { K: "HKLM\\SOFTWARE\\Verax\\ServiceStopped", V: "HKLM\\SOFTWARE\\Verax\\ServiceStopped\\ThisStart" });
    await withMachine((on) => {
      assert.deepEqual(on.registry.look("K"), MISSING);
      assert.deepEqual(on.registry.look("V"), MISSING);
      assert.deepEqual(on.registry.make("X" as KeyName), MISSING);
      assert.deepEqual(on.registry.look("X" as KeyName), MISSING);
      // HKLM\SOFTWARE is always there: K can be made at once.
      assert.deepEqual(on.registry.make("K"), { ok: true, was: false });
    });
  });

  it("makes K and V without values, and leaves one that is there", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.registry.make("V"), MISSING);
      assert.deepEqual(on.registry.look("V"), MISSING);
      assert.deepEqual(on.registry.make("K"), { ok: true, was: false });
      // Owner and access list are values to begin a test with, not those that Windows gives.
      assert.deepEqual(keyOf(on, "K"), fresh());
      assert.deepEqual(on.registry.make("V"), { ok: true, was: false });
      assert.deepEqual(keyOf(on, "V"), fresh());
      on.registry.write("K", "Format", "dword", 1);
      const k = keyOf(on, "K");
      const v: Key = { owner: PERSON, accessList: "mine", values: { a: { kind: "string", data: "b" } } };
      on.registry.put("V", v);
      assert.deepEqual(on.registry.make("K"), { ok: true, was: true });
      assert.deepEqual(on.registry.make("V"), { ok: true, was: true });
      assert.deepEqual(keyOf(on, "K"), k);
      assert.deepEqual(keyOf(on, "V"), v);
    });
  });

  it("gives a deep copy of a key when it is looked at", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.registry.make("V");
      on.registry.write("K", "Bytes", "binary", new Uint8Array([1, 2, 3]));
      on.registry.write("K", "Big", "qword", 2n ** 60n);
      const one = keyOf(on, "K");
      assert.deepEqual(one, { owner: ADMINS, accessList: "", values: { Bytes: { kind: "binary", data: new Uint8Array([1, 2, 3]) }, Big: { kind: "qword", data: 2n ** 60n } } });
      assert.equal(typeof one.values.Big!.data, "bigint");
      one.owner = PERSON;
      one.accessList = "changed";
      (one.values.Bytes!.data as Uint8Array)[0] = 9;
      one.values.Big!.data = 0n;
      assert.deepEqual(keyOf(on, "K"), { owner: ADMINS, accessList: "", values: { Bytes: { kind: "binary", data: new Uint8Array([1, 2, 3]) }, Big: { kind: "qword", data: 2n ** 60n } } });
      const v = keyOf(on, "V");
      v.owner = PERSON;
      assert.deepEqual(keyOf(on, "V"), fresh());
      on.registry.remove("K");
      assert.deepEqual(on.registry.look("K"), MISSING);
      assert.deepEqual(on.registry.look("V"), MISSING);
    });
  });

  it("writes one value of the four kinds, whatever the capitals of its name", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.registry.write("K", "Format", "dword", 1), MISSING);
      on.registry.make("K");
      const bytes = new Uint8Array([4, 5]);
      assert.deepEqual(on.registry.write("K", "Sid", "string", "S-1"), DONE);
      assert.deepEqual(on.registry.write("K", "Format", "dword", 1), DONE);
      assert.deepEqual(on.registry.write("K", "PasswordLastSet", "qword", 7n), DONE);
      assert.deepEqual(on.registry.write("K", "Bytes", "binary", bytes), DONE);
      bytes[0] = 0;
      assert.deepEqual(keyOf(on, "K").values, {
        Sid: { kind: "string", data: "S-1" },
        Format: { kind: "dword", data: 1 },
        PasswordLastSet: { kind: "qword", data: 7n },
        Bytes: { kind: "binary", data: new Uint8Array([4, 5]) },
      });
      on.registry.write("K", "FORMAT", "dword", 2);
      on.registry.write("K", "sid", "string", "S-2");
      assert.deepEqual(Object.keys(keyOf(on, "K").values), ["Sid", "Format", "PasswordLastSet", "Bytes"]);
      assert.deepEqual(keyOf(on, "K").values.Format, { kind: "dword", data: 2 });
      assert.deepEqual(keyOf(on, "K").values.Sid, { kind: "string", data: "S-2" });
      const was = keyOf(on, "K");
      const write = on.registry.write as (name: string, value: string, kind: string, data: unknown) => Answer;
      assert.equal(write("K", "Other", "expand", "x").ok, false);
      assert.equal(write("K", "Other", "qword", 7).ok, false);
      assert.equal(write("K", "Other", "dword", "7").ok, false);
      assert.deepEqual(keyOf(on, "K"), was);
    });
  });

  it("compares binary values by their bytes", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.registry.write("K", "Bytes", "binary", new Uint8Array([1, 2]));
      on.registry.flush();
      on.registry.write("K", "Bytes", "binary", Buffer.from([1, 2]));
      assert.equal(on.power.open().software, 0);
      on.registry.write("K", "Bytes", "binary", new Uint8Array([1, 3]));
      assert.equal(on.power.open().software, 1);
    });
  });

  it("removes K and V with it", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.registry.remove("K"), MISSING);
      on.registry.make("K");
      on.registry.make("V");
      assert.deepEqual(on.registry.remove("K"), DONE);
      assert.deepEqual([on.registry.look("K"), on.registry.look("V")], [MISSING, MISSING]);
      assert.deepEqual(on.registry.remove("K"), MISSING);
    });
  });

  it("puts the hive software on the disk with flush", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.registry.flush(), DONE);
      made(on);
      on.registry.make("K");
      assert.deepEqual(on.power.open(), { software: 1, accounts: 1 });
      assert.deepEqual(on.registry.flush(), DONE);
      assert.deepEqual(on.power.open(), { software: 0, accounts: 1 });
      on.power.cut({ software: 0, accounts: 0 });
      assert.deepEqual(keyOf(on, "K"), fresh());
      assert.equal(on.account.exists, false);
    });
  });

  it("puts any state at once, also a wrong one", async () => {
    await withMachine((on) => {
      const wrong: Key = { owner: PERSON, accessList: "D:(A;;FA;;;WD)", values: { Format: { kind: "expand", data: "1" }, Complete: {} } };
      assert.deepEqual(on.registry.put("K", wrong), DONE);
      wrong.owner = ADMINS;
      wrong.values.Format!.data = "2";
      assert.deepEqual(keyOf(on, "K"), { owner: PERSON, accessList: "D:(A;;FA;;;WD)", values: { Format: { kind: "expand", data: "1" }, Complete: {} } });
      assert.deepEqual(on.registry.put("V", { owner: "", accessList: "", values: {} }), DONE);
      assert.deepEqual(keyOf(on, "V"), { owner: "", accessList: "", values: {} });
      assert.deepEqual(on.registry.put("K", null), DONE);
      assert.deepEqual(on.registry.look("K"), MISSING);
      assert.deepEqual(on.registry.put("V", null), DONE);
      assert.deepEqual(on.registry.look("V"), MISSING);
    });
  });

  it("only keeps owner and access list: nobody's rights are judged in this step", async () => {
    await withMachine((on) => {
      on.registry.put("K", { owner: "S-1-1-0", accessList: "D:(D;;FA;;;WD)", values: {} });
      assert.deepEqual(on.registry.write("K", "Format", "dword", 1), DONE);
      assert.deepEqual(on.registry.make("V"), { ok: true, was: false });
      assert.deepEqual([keyOf(on, "K").owner, keyOf(on, "K").accessList], ["S-1-1-0", "D:(D;;FA;;;WD)"]);
      assert.deepEqual(on.registry.remove("K"), DONE);
    });
  });

  it("ends the next call of one function with the failure that was ordered", async () => {
    await withMachine((on) => {
      on.registry.next("make", "denied");
      assert.deepEqual(on.registry.flush(), DONE);
      assert.deepEqual(on.registry.make("K"), { ok: false, why: "denied" });
      assert.deepEqual(on.registry.look("K"), MISSING);
      assert.equal(on.power.open().software, 0);
      assert.deepEqual(on.registry.make("K"), { ok: true, was: false });
      on.registry.next("look", "failed");
      assert.deepEqual(on.registry.look("K"), { ok: false, why: "failed" });
      assert.equal(on.registry.look("K").ok, true);
      on.registry.next("write", "missing");
      assert.deepEqual(on.registry.write("K", "a", "dword", 1), MISSING);
      assert.deepEqual(keyOf(on, "K").values, {});
      on.registry.next("remove", "denied");
      assert.deepEqual(on.registry.remove("K"), { ok: false, why: "denied" });
      assert.deepEqual(keyOf(on, "K"), fresh());
    });
  });

  it("skips as many calls as it was told before the failure", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.registry.next("write", "failed", { skip: 2 });
      assert.deepEqual(on.registry.write("K", "a", "dword", 1), DONE);
      assert.deepEqual(on.registry.write("K", "b", "dword", 1), DONE);
      assert.deepEqual(on.registry.write("K", "c", "dword", 1), { ok: false, why: "failed" });
      assert.deepEqual(on.registry.write("K", "d", "dword", 1), DONE);
      assert.deepEqual(Object.keys(keyOf(on, "K").values), ["a", "b", "d"]);
    });
  });

  it("counts only calls that would have ended well, and never put", async () => {
    await withMachine((on) => {
      on.registry.next("make", "failed", { skip: 1 });
      assert.deepEqual(on.registry.make("V"), MISSING);
      assert.deepEqual(on.registry.make("K"), { ok: true, was: false });
      assert.deepEqual(on.registry.make("V"), { ok: false, why: "failed" });
      on.registry.next("look", "denied");
      assert.deepEqual(on.registry.look("V"), MISSING);
      assert.deepEqual(on.registry.put("V", fresh()), DONE);
      assert.deepEqual(on.registry.look("V"), { ok: false, why: "denied" });
      on.registry.remove("K");
      on.registry.next("write", "denied");
      on.registry.next("remove", "denied");
      assert.deepEqual(on.registry.write("K", "a", "dword", 1), MISSING);
      assert.deepEqual(on.registry.remove("K"), MISSING);
      on.registry.put("K", fresh());
      assert.deepEqual(on.registry.write("K", "a", "dword", 1), { ok: false, why: "denied" });
      assert.deepEqual(on.registry.remove("K"), { ok: false, why: "denied" });
      assert.throws(() => on.registry.next("put" as "make", "failed"));
      assert.deepEqual(on.registry.put("K", fresh()), DONE);
    });
  });

  it("does all of a call whose failure was ordered after it", async () => {
    await withMachine((on) => {
      on.registry.next("make", "failed", { after: true });
      assert.deepEqual(on.registry.make("K"), { ok: false, why: "failed" });
      assert.deepEqual(keyOf(on, "K"), fresh());
      on.registry.next("write", "denied", { after: true });
      assert.deepEqual(on.registry.write("K", "a", "dword", 1), { ok: false, why: "denied" });
      assert.deepEqual(keyOf(on, "K").values, { a: { kind: "dword", data: 1 } });
      on.registry.next("remove", "failed", { after: true });
      assert.deepEqual(on.registry.remove("K"), { ok: false, why: "failed" });
      assert.deepEqual(on.registry.look("K"), MISSING);
    });
  });

  it("writes flush to the disk only when its failure comes after it", async () => {
    for (const after of [false, true]) {
      await withMachine((on) => {
        on.registry.make("K");
        on.registry.write("K", "Format", "dword", 1);
        on.registry.flush();
        on.registry.write("K", "Format", "dword", 2);
        on.registry.next("flush", "failed", after ? { after: true } : undefined);
        assert.deepEqual(on.registry.flush(), { ok: false, why: "failed" });
        on.power.cut({ software: 0 });
        assert.deepEqual(keyOf(on, "K").values.Format, { kind: "dword", data: after ? 2 : 1 });
      });
    }
  });

  it("makes a new key with the owner and the access list it was given, and leaves one that is there", async () => {
    await withMachine((on) => {
      const given = { owner: PERSON, accessList: "D:P(A;CI;KA;;;SY)" };
      assert.deepEqual(on.registry.make("K", given), { ok: true, was: false });
      assert.deepEqual(keyOf(on, "K"), { ...given, values: {} });
      assert.deepEqual(on.picture().hives!.software.since.map((state) => state.K), [{ ...given, values: {} }]);
      assert.deepEqual(on.registry.make("V", given), { ok: true, was: false });
      assert.deepEqual(keyOf(on, "V"), { ...given, values: {} });
      const other = { owner: ADMINS, accessList: "D:" };
      assert.deepEqual(on.registry.make("K", other), { ok: true, was: true });
      assert.deepEqual(on.registry.make("V", other), { ok: true, was: true });
      assert.deepEqual(keyOf(on, "K"), { ...given, values: {} });
      assert.deepEqual(keyOf(on, "V"), { ...given, values: {} });
      on.registry.remove("K");
      assert.deepEqual(on.registry.make("K"), { ok: true, was: false });
      assert.deepEqual(keyOf(on, "K"), fresh());
    });
  });

  it("removes V by itself", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.registry.remove("V"), MISSING);
      on.registry.make("K");
      on.registry.write("K", "Format", "dword", 1);
      const k = keyOf(on, "K");
      on.registry.make("V");
      on.registry.next("remove", "denied");
      assert.deepEqual(on.registry.remove("V"), { ok: false, why: "denied" });
      assert.deepEqual(keyOf(on, "V"), fresh());
      assert.deepEqual(on.registry.remove("V"), DONE);
      assert.deepEqual(on.registry.look("V"), MISSING);
      assert.deepEqual(keyOf(on, "K"), k);
      assert.deepEqual(on.registry.remove("V"), MISSING);
      assert.deepEqual(on.registry.remove("X" as KeyName), MISSING);
    });
  });

  it("removes one value of K, whatever the capitals of its name", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.registry.removeValue("K", "Complete"), MISSING);
      on.registry.make("K");
      on.registry.write("K", "Format", "dword", 1);
      on.registry.write("K", "Complete", "dword", 1);
      on.registry.flush();
      assert.deepEqual(on.registry.removeValue("K", "complete"), DONE);
      assert.deepEqual(keyOf(on, "K").values, { Format: { kind: "dword", data: 1 } });
      assert.equal(on.power.open().software, 1);
      assert.deepEqual(on.registry.removeValue("K", "Complete"), MISSING);
      assert.deepEqual(on.registry.removeValue("V" as "K", "Format"), MISSING);
    });
  });
});

describe("the operations of the scripts of step one", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  /** As `withMachine`, and keeps the first failure when a stop was not used up. */
  const withMachine = async (body: (on: Fake) => void): Promise<void> => {
    const on = await windowsInstall();
    try {
      body(on);
    } catch (err) {
      await on.close().catch(() => undefined);
      throw err;
    }
    await on.close();
  };
  const names = (on: Fake): string[] => on.operations.map(({ script, operation }) => `${script} ${operation}`);
  const REMOVE = ["look-K", "remove-Complete", "remove-V", "remove-K", "look-K-gone", "flush"].map((one) => `stop-record-remove ${one}`);

  it("notes each operation that was done, with its script", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.operations, []);
      assert.equal(send(on, 41).status, 0);
      assert.deepEqual(names(on), REMOVE);
      made(on);
      on.accounts.disable();
      assert.equal(send(on, 45).status, 0);
      assert.deepEqual(names(on).slice(6), ["account-enable enable", "account-enable read-back"]);
    });
  });

  it("stops before an operation, which is not done", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "before" });
      const said = send(on, 41);
      assert.equal(said.status, 1);
      assert.match(said.stderr ?? "", /^verax-ps-error: /);
      assert.deepEqual(names(on), REMOVE.slice(0, 3));
      assert.deepEqual(keyOf(on, "K"), fresh());
    });
  });

  it("stops after an operation, which is done", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.stopAt({ script: "stop-record-remove", operation: "remove-K", how: "after" });
      assert.equal(send(on, 41).status, 1);
      assert.deepEqual(names(on), REMOVE.slice(0, 4));
      assert.deepEqual(on.registry.look("K"), MISSING);
      assert.equal(on.power.open().software, 2);
    });
  });

  it("goes on without a change that only says well", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.registry.write("K", "Complete", "dword", 1);
      on.stopAt({ script: "stop-record-remove", operation: "remove-Complete", how: "says well" });
      assert.equal(send(on, 41).status, 0);
      assert.deepEqual(names(on), [REMOVE[0], ...REMOVE.slice(2)]);
      on.registry.make("K");
      on.stopAt({ script: "stop-record-remove", operation: "flush", how: "says well" });
      assert.equal(send(on, 41).status, 0);
      assert.equal(on.power.open().software, 2);
    });
  });

  it("holds for looks and for an operation that finds nothing there", async () => {
    await withMachine((on) => {
      for (const operation of ["look-K", "remove-Complete", "remove-V", "remove-K", "look-K-gone"]) {
        for (const how of ["before", "after"] as const) {
          on.operations.length = 0;
          on.stopAt({ script: "stop-record-remove", operation, how });
          assert.equal(send(on, 41).status, 1, `${operation} ${how}`);
          const at = REMOVE.indexOf(`stop-record-remove ${operation}`);
          assert.deepEqual(names(on), REMOVE.slice(0, how === "before" ? at : at + 1));
        }
      }
    });
  });

  it("counts nth from 1 after the order, also when nothing is there, and only that operation of that script", async () => {
    await withMachine((on) => {
      send(on, 41);
      on.stopAt({ script: "stop-record-remove", operation: "remove-V", nth: 2, how: "before" });
      made(on);
      assert.equal(send(on, 45).status, 0);
      assert.equal(send(on, 41).status, 0);
      on.operations.length = 0;
      assert.equal(send(on, 41).status, 1);
      assert.deepEqual(names(on), REMOVE.slice(0, 2));
      assert.equal(send(on, 41).status, 0);
    });
  });

  it("tells the same operation of another script apart", async () => {
    await withMachine((on) => {
      made(on);
      on.stopAt({ script: "account-enable", operation: "read-back", how: "before" });
      assert.equal(send(on, 42).status, 0);
      assert.equal(send(on, 45).status, 1);
      assert.equal(send(on, 45).status, 0);
    });
  });

  it("refuses says well for an operation that gives something back, and what it does not know", async () => {
    await withMachine((on) => {
      assert.throws(() => on.stopAt({ script: "stop-record-remove", operation: "look-K", how: "says well" }), /gives something back/);
      assert.throws(() => on.stopAt({ script: "account-off", operation: "read-back", how: "says well" }), /gives something back/);
      assert.throws(() => on.stopAt({ script: "stop-record-write", operation: "read-account", how: "says well" }), /gives something back/);
      assert.throws(() => on.stopAt({ script: "stop-question" as "account-off", operation: "look-K", how: "before" }));
      assert.throws(() => on.stopAt({ script: "account-off", operation: "look-K", how: "before" }));
      assert.throws(() => on.stopAt({ script: "account-off", operation: "disable", how: "during" as "before" }));
      assert.throws(() => on.stopAt({ script: "account-off", operation: "disable", nth: 0, how: "before" }));
      assert.throws(() => on.stopAt({ script: "account-off", operation: "disable", nth: 1.5, how: "before" }));
    });
  });

  it("fails the test for an order that was not used up", async () => {
    const on = await windowsInstall();
    on.stopAt({ script: "stop-record-remove", operation: "flush", nth: 2, how: "after" });
    assert.equal(send(on, 41).status, 0);
    await assert.rejects(on.close(), /stop-record-remove flush \(2\) was not used up/);
    assert.equal(existsSync(on.root), false);
  });

  it("ends a script with 1 at the first operation that fails and keeps what was done before", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.registry.write("K", "Complete", "dword", 1);
      on.registry.make("V");
      on.registry.next("remove", "denied");
      const said = send(on, 41);
      assert.equal(said.status, 1);
      assert.match(said.stderr ?? "", /^verax-ps-error: Requested registry access is not allowed\./);
      assert.deepEqual(names(on), REMOVE.slice(0, 2));
      assert.deepEqual(keyOf(on, "K").values, {});
      assert.deepEqual(keyOf(on, "V"), fresh());
    });
  });

  it("compares the machine between the operations", async () => {
    await withMachine((on) => {
      on.registry.make("K");
      on.registry.write("K", "Complete", "dword", 1);
      on.registry.flush();
      on.stopAt({ script: "stop-record-remove", operation: "flush", how: "before" });
      assert.equal(send(on, 41).status, 1);
      assert.deepEqual(on.picture().hives!.software.since.map((state) => state.K), [fresh(), null]);
    });
  });

  it("takes any SID in the gap of stop-record-write and leaves service as it was", async () => {
    await withMachine((on) => {
      const matcher = callMatcher(on.root);
      for (const sid of [PERSON, on.account.sid, "S-1-5-18"]) {
        const found = matcher.find(argvOf(form(44), on, on.account.sid, { anySid: sid }), undefined, on.account.sid, false);
        assert.deepEqual(found.map((one) => [one.call.form, one.values.anySid]), [[44, sid]]);
      }
      for (const wrong of ["", "S-1", "S-1-5", "s-1-5-18", "S-1-5-x", "S-1-5-18x"]) refused(on, argvOf(form(44), on, on.account.sid, { anySid: wrong }));
      refused(on, argvOf(form(3), on, on.account.sid, { service: PERSON }));
      made(on);
      on.accounts.disable();
      const said = send(on, 44, undefined, { anySid: PERSON });
      assert.equal(said.status, 1);
      assert.match(said.stderr ?? "", /another SID/);
      assert.deepEqual(on.registry.look("K"), MISSING);
    });
  });
});

describe("the hives of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("keeps K and the entry in software, and the account without given in accounts", async () => {
    await withMachine((on) => {
      assert.deepEqual(on.power.open(), { software: 0, accounts: 0 });
      registered(on);
      on.registry.put("K", { owner: PERSON, accessList: "list", values: { a: { kind: "dword", data: 1 } } });
      on.registry.make("V");
      send(on, 23);
      on.registry.flush();
      const shot = on.picture();
      assert.deepEqual(shot.hives!.software, {
        disk: { K: { owner: PERSON, accessList: "list", values: { a: { kind: "dword", data: 1 } } }, entry: { there: true, enabled: true, sid: "S-1-5-21-5", password: 1 } },
        since: [],
      });
      assert.deepEqual(shot.hives!.accounts, {
        disk: { exists: false, sid: "S-1-5-21-5", enabled: false, description: "", passwordLastSet: 0 },
        since: [{ exists: true, sid: "S-1-5-21-5", enabled: true, description: "made", passwordLastSet: 1 }],
      });
      on.registry.put("K", null);
      send(on, 29);
      on.accounts.remove();
      on.power.cut({ software: 0, accounts: 1 });
      assert.deepEqual(keyOf(on, "K"), { owner: PERSON, accessList: "list", values: { a: { kind: "dword", data: 1 } } });
      assert.deepEqual(on.task, { there: true, enabled: true, runs: false, sid: "S-1-5-21-5", password: 1 });
      assert.deepEqual(on.account, { exists: true, sid: "S-1-5-21-5", given: 1, enabled: true, description: "made", passwordLastSet: 1 });
    });
  });

  it("adds a state after each function or entry that changed a hive", async () => {
    await withMachine((on) => {
      made(on);
      // Undone by hand afterwards: only the comparison at the end of the function can have seen it.
      on.account.exists = false;
      Object.assign(on.account, { enabled: false, description: "", passwordLastSet: 0 });
      assert.deepEqual(on.power.open(), { software: 0, accounts: 2 });
      on.power.restart();
      made(on);
      on.power.restart();
      send(on, 22);
      on.task.there = false;
      delete on.task.sid;
      delete on.task.password;
      assert.deepEqual(on.power.open(), { software: 2, accounts: 0 });
      on.power.restart();
      on.registry.make("K");
      assert.equal(on.picture().hives!.software.since.length, 1);
      on.registry.write("K", "a", "dword", 1);
      on.registry.put("K", null);
      assert.deepEqual(on.power.open(), { software: 3, accounts: 0 });
    });
  });

  it("adds nothing for a call that changes nothing or only V", async () => {
    await withMachine((on) => {
      ready(on);
      on.registry.make("K");
      on.registry.write("K", "a", "dword", 1);
      on.registry.flush();
      on.registry.make("K");
      on.registry.make("V");
      on.registry.put("V", { owner: PERSON, accessList: "x", values: {} });
      on.registry.look("K");
      on.registry.write("K", "A", "dword", 1);
      on.registry.put("K", keyOf(on, "K"));
      on.accounts.enable();
      on.accounts.set({ description: "made" });
      on.accounts.create({ password: OTHER, disabled: false, description: "x" });
      send(on, 23);
      send(on, 22);
      send(on, 9);
      send(on, 10);
      on.start();
      on.serve("x");
      on.task.runs = true;
      on.account.given = 5;
      assert.deepEqual(on.power.open(), { software: 0, accounts: 0 });
    });
  });

  it("compares set after the password and again after the description, and create once", async () => {
    await withMachine((on) => {
      made(on);
      assert.equal(on.power.open().accounts, 1);
      on.power.restart();
      on.accounts.set({ password: OTHER, description: "later" });
      assert.equal(on.power.open().accounts, 2);
      on.power.cut({ accounts: 1 });
      assert.deepEqual([on.account.passwordLastSet, on.account.description], [2, "made"]);
    });
  });

  it("finds fields that a test set by hand before each function, entry and event", async () => {
    await withMachine((on) => {
      made(on);
      on.power.restart();
      on.account.enabled = false;
      on.accounts.enable();
      assert.equal(on.power.open().accounts, 2);
      on.power.restart();
      on.task.enabled = false;
      on.stop();
      assert.equal(on.power.open().software, 2);
      on.power.restart();
      on.account.description = "by hand";
      assert.equal(on.power.open().accounts, 1);
      on.power.restart();
      on.account.description = "before a picture";
      assert.equal(on.picture().hives!.accounts.since.length, 1);
      on.power.restart();
      on.account.description = "before an event";
      on.power.cut({ accounts: 1 });
      assert.equal(on.account.description, "before an event");
      on.account.description = "before a restart";
      on.power.restart();
      assert.equal(on.account.description, "before a restart");
      on.account.description = "before fast startup";
      on.power.fastStartup();
      assert.equal(on.account.description, "before fast startup");
      on.account.description = "before the registry";
      on.registry.flush();
      on.account.description = "before fast startup";
      assert.equal(on.power.open().accounts, 2);
      send(on, 22);
      on.power.restart();
      on.task.password = 9;
      send(on, 29);
      assert.equal(on.power.open().software, 2);
    });
  });

  it("compares before and after a call of a run that a fault answers", async () => {
    await withMachine(async (on) => {
      made(on);
      on.power.restart();
      on.account.description = "by hand";
      let once = false;
      await on.run(["uninstall"], {
        fails: () => {
          if (!once) {
            once = true;
            on.account.description = "made";
          }
          return true;
        },
      });
      assert.equal(once, true);
      assert.equal(on.power.open().accounts, 2);
    });
  });

  it("takes as not measured that files are on the disk at once, that the entry lies in software, and the order of the account", async () => {
    await withMachine((on) => {
      whole(on, "written\n");
      registered(on);
      on.accounts.disable();
      on.accounts.set({ password: OTHER, description: "next" });
      assert.deepEqual(on.power.open(), { software: 1, accounts: 4 });
      on.power.cut({ software: 0, accounts: 2 });
      assert.equal(readFileSync(envOf(on), "utf8"), "written\n");
      assert.equal(on.task.there, false);
      assert.deepEqual([on.account.exists, on.account.enabled, on.account.passwordLastSet, on.account.description], [true, false, 1, "made"]);
    });
  });
});

describe("the events of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  function before(on: Fake): void {
    ready(on, "old\n");
    on.registry.make("K");
    on.registry.make("V");
    on.accounts.set({ description: "new" });
    writeFileSync(envOf(on), "new\n");
    assert.deepEqual(on.power.open(), { software: 1, accounts: 1 });
  }

  it("restarts with the last states, without V, and starts the program anew", async () => {
    await withMachine((on) => {
      before(on);
      on.power.restart();
      assert.deepEqual(on.power.open(), { software: 0, accounts: 0 });
      assert.deepEqual(keyOf(on, "K"), fresh());
      assert.deepEqual(on.registry.look("V"), MISSING);
      assert.equal(on.account.description, "new");
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "new\n" });
      on.power.cut({ software: 0, accounts: 0 });
      assert.deepEqual([on.registry.look("K").ok, on.account.description], [true, "new"]);
    });
  });

  it("keeps V and the program over fast startup, and starts none", async () => {
    await withMachine((on) => {
      before(on);
      on.power.fastStartup();
      assert.deepEqual(on.power.open(), { software: 0, accounts: 0 });
      assert.deepEqual(keyOf(on, "K"), fresh());
      assert.deepEqual(keyOf(on, "V"), fresh());
      assert.equal(on.account.description, "new");
      // That the program goes on is the unkind assumption of model_q.py, not a measurement.
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "old\n" });
      on.task.enabled = false;
      send(on, 27);
      on.task.enabled = true;
      assert.equal(on.program(), null);
      on.power.fastStartup();
      assert.equal(on.program(), null);
      assert.equal(on.task.runs, false);
    });
  });

  it("comes back from a cut with the states that were chosen", async () => {
    await withMachine(async (on) => {
      before(on);
      const shot = on.picture();
      on.power.cut({ software: 0, accounts: 0 });
      assert.deepEqual(on.power.open(), { software: 0, accounts: 0 });
      assert.deepEqual([on.registry.look("K"), on.registry.look("V")], [MISSING, MISSING]);
      assert.equal(on.account.description, "made");
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "new\n" });
      await on.putBack(shot);
      on.power.cut({ software: 1, accounts: 0 });
      assert.deepEqual([on.registry.look("K").ok, on.account.description], [true, "made"]);
      await on.putBack(shot);
      on.power.cut({ accounts: 0 });
      assert.deepEqual([on.registry.look("K").ok, on.account.description], [true, "made"]);
      await on.putBack(shot);
      on.power.cut();
      assert.deepEqual([on.registry.look("K").ok, on.account.description], [true, "new"]);
      on.power.cut({ software: 0, accounts: 0 });
      assert.deepEqual([on.registry.look("K").ok, on.account.description], [true, "new"]);
    });
  });

  it("refuses a cut with a wrong number and changes nothing", async () => {
    await withMachine((on) => {
      before(on);
      const was = on.picture();
      for (const bad of [-1, 2, 0.5, Number.NaN, Number.POSITIVE_INFINITY, "1" as unknown as number]) {
        assert.throws(() => on.power.cut({ software: bad, accounts: 0 }));
        assert.throws(() => on.power.cut({ software: 0, accounts: bad }));
      }
      const now = on.picture();
      assert.deepEqual({ ...now, at: "" }, { ...was, at: "" });
    });
  });

  it("takes V away with restart and cut, keeps it over fast startup, and makes a new one", async () => {
    await withMachine((on) => {
      const old: Key = { owner: PERSON, accessList: "old", values: { a: { kind: "dword", data: 1 } } };
      on.registry.make("K");
      on.registry.flush();
      on.registry.put("V", old);
      on.power.fastStartup();
      assert.deepEqual(keyOf(on, "V"), old);
      on.power.restart();
      assert.deepEqual(on.registry.look("V"), MISSING);
      assert.deepEqual(on.registry.make("V"), { ok: true, was: false });
      assert.deepEqual(keyOf(on, "V"), fresh());
      on.registry.put("V", old);
      on.power.cut();
      assert.deepEqual(on.registry.look("V"), MISSING);
      assert.deepEqual(on.registry.make("V"), { ok: true, was: false });
      assert.deepEqual(keyOf(on, "V"), fresh());
    });
  });

  it("gives no SID twice after an event", async () => {
    await withMachine((on) => {
      made(on);
      const lost = on.account.sid;
      on.power.cut({ accounts: 0 });
      assert.equal(on.account.exists, false);
      made(on);
      assert.notEqual(on.account.sid, lost);
      assert.equal(on.account.given, 2);
      on.power.restart();
      on.power.fastStartup();
      assert.equal(on.account.given, 2);
    });
  });

  it("turns back neither the unknown calls, the repeats nor the passwords", async () => {
    await withMachine((on) => {
      made(on, PASSWORD);
      on.power.restart();
      on.accounts.set({ password: OTHER });
      assert.throws(() => on.does(["nothing"]), new RegExp(UNKNOWN_CALL));
      on.repeated = 3;
      on.power.cut({ accounts: 0 });
      on.power.restart();
      on.power.fastStartup();
      assert.deepEqual(on.unknown, [{ tool: "nothing", words: [] }]);
      assert.equal(on.repeated, 3);
      assert.equal(on.account.passwordLastSet, 1);
      assert.equal(send(on, 22, `${OTHER}\n`).status, 1);
      assert.equal(send(on, 22, `${PASSWORD}\n`).status, 0);
      on.accounts.set({ password: PASSWORD });
      assert.equal(on.account.passwordLastSet, 3);
    });
  });

  it("decides for itself that a start comes at once with the event, that none comes after fast startup, and that V stays there", async () => {
    await withMachine((on) => {
      whole(on);
      registered(on);
      on.registry.make("K");
      on.registry.make("V");
      on.power.fastStartup();
      assert.equal(on.program(), null);
      assert.equal(on.registry.look("V").ok, true);
      on.power.restart();
      assert.equal(on.program()?.ofEntry, true);
      on.task.enabled = false;
      send(on, 27);
      on.task.enabled = true;
      on.power.cut();
      assert.equal(on.program()?.ofEntry, true);
    });
  });

  it("comes back from a cut at every moment with what the table says", async () => {
    await withMachine(async (on) => {
      const sid = "S-1-5-21-5";
      const key = (values: Key["values"]): Key => ({ owner: ADMINS, accessList: "", values });
      const old = key({
        Format: { kind: "dword", data: 1 },
        Sid: { kind: "string", data: sid },
        PasswordLastSet: { kind: "qword", data: 1n },
        Complete: { kind: "binary", data: new Uint8Array([1]) },
      });
      const k0 = key({});
      const k1 = key({ Format: { kind: "dword", data: 1 } });
      const k2 = key({ ...k1.values, Sid: { kind: "string", data: sid } });
      const k3 = key({ ...k2.values, PasswordLastSet: { kind: "qword", data: 2n } });
      const k4 = key({ ...k3.values, Complete: { kind: "binary", data: new Uint8Array([1]) } });
      const account = (enabled: boolean, passwordLastSet: number): Account => ({ exists: true, sid, given: 1, enabled, description: "made", passwordLastSet });
      const a0 = account(true, 1);
      const a1 = account(false, 1);
      const a2 = account(false, 2);

      made(on);
      on.registry.put("K", old);
      on.power.restart();

      // Each row: the step, then what is there after a cut to each number of software and of accounts.
      const table: [string, () => unknown, (Key | null)[], Account[]][] = [
        ["the start", () => undefined, [old], [a0]],
        ["remove K", () => on.registry.remove("K"), [old, null], [a0]],
        ["flush", () => on.registry.flush(), [null], [a0]],
        ["disable", () => on.accounts.disable(), [null], [a0, a1]],
        ["a new password", () => on.accounts.set({ password: OTHER }), [null], [a0, a1, a2]],
        ["make K", () => on.registry.make("K"), [null, k0], [a0, a1, a2]],
        ["make V", () => on.registry.make("V"), [null, k0], [a0, a1, a2]],
        ["Format", () => on.registry.write("K", "Format", "dword", 1), [null, k0, k1], [a0, a1, a2]],
        ["Sid", () => on.registry.write("K", "Sid", "string", sid), [null, k0, k1, k2], [a0, a1, a2]],
        ["PasswordLastSet", () => on.registry.write("K", "PasswordLastSet", "qword", 2n), [null, k0, k1, k2, k3], [a0, a1, a2]],
        ["Complete", () => on.registry.write("K", "Complete", "binary", new Uint8Array([1])), [null, k0, k1, k2, k3, k4], [a0, a1, a2]],
        ["flush again", () => on.registry.flush(), [k4], [a0, a1, a2]],
      ];
      const pictures: Shot[] = [];
      for (const [, step] of table) {
        step();
        pictures.push(on.picture());
      }
      assert.equal(pictures.length, 12);
      const counts: number[] = [];
      for (const [i, [what, , software, accounts]] of table.entries()) {
        await on.putBack(pictures[i]!);
        const open = on.power.open();
        let pairs = 0;
        for (let s = 0; s <= open.software; s += 1) {
          for (let a = 0; a <= open.accounts; a += 1) {
            await on.putBack(pictures[i]!);
            on.power.cut({ software: s, accounts: a });
            pairs += 1;
            const where = `${what}: software ${s}, accounts ${a}`;
            assert.ok(s < software.length && a < accounts.length, where);
            assert.deepEqual(keyOrNone(on, "K"), software[s], where);
            assert.deepEqual(on.account, accounts[a], where);
            assert.deepEqual(on.registry.look("V"), MISSING, where);
            assert.deepEqual(on.power.open(), { software: 0, accounts: 0 }, where);
          }
        }
        assert.equal(pairs, software.length * accounts.length, what);
        counts.push(pairs);
      }
      assert.deepEqual(counts, [1, 2, 1, 2, 3, 6, 6, 9, 12, 15, 18, 3]);
      assert.equal(counts.reduce((sum, n) => sum + n, 0), 78);
    });
  });
});

describe("a run that is cut", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("sees each call right before it and right after its answer", async () => {
    await withMachine(async (on) => {
      await installed(on);
      const commands: string[] = [];
      const seen: { n: number; when: string; there: boolean; enabled: boolean; files: boolean }[] = [];
      const fails = (command: string): boolean => (commands.push(command), false);
      const from = (first: () => number): Extra => ({ fails, seen: (n, when) => void seen.push({ n: first() + n, when, there: on.task.there, enabled: on.task.enabled, files: existsSync(cliOf(on)) && existsSync(envOf(on)) }) });
      let half = 0;
      const said = await uninstalled(on, ["uninstall"], { ...from(() => 0), restarting: () => ((half = commands.length), true), second: from(() => half) });
      assert.equal(said.code, 0, said.err);
      assert.deepEqual(seen.map(({ n, when }) => `${n} ${when}`), commands.flatMap((_, n) => [`${n} before`, `${n} after`]));
      const around = (step: string) => {
        const n = commands.findIndex((command) => command.split("\n").includes(step));
        assert.ok(n >= 0, step);
        return seen.filter((one) => one.n === n).map(({ there, enabled, files }) => ({ there, enabled, files }));
      };
      assert.deepEqual(around("/DISABLE"), [{ there: true, enabled: true, files: true }, { there: true, enabled: false, files: true }]);
      assert.deepEqual(around("/Delete"), [{ there: true, enabled: false, files: true }, { there: false, enabled: false, files: true }]);
      assert.equal(existsSync(cliOf(on)), false);
    });
  });

  it("cuts an uninstall of 0.14.0 at each call of a tool, before and after it", async () => {
    await withMachine(async (on) => {
      const start = await installed(on);
      const names = (): string[] =>
        [on.data, on.files].flatMap((top) => (existsSync(top) ? namesUnder(top).filter((name) => !name.endsWith(".tmp")).map((name) => `${basename(top)}\\${name}`) : [])).sort();
      // The number of a new password grows with each run: what is held is whether there is a new one.
      const password = start.account.passwordLastSet;
      const now = () => ({ files: names(), entry: { ...on.task }, account: { ...on.account, passwordLastSet: on.account.passwordLastSet === password ? password : password + 1 }, program: on.program(), cli: existsSync(cliOf(on)), env: existsSync(envOf(on)) });
      type Moment = ReturnType<typeof now>;
      const moments: Record<"before" | "after", Moment[]> = { before: [], after: [] };
      const commands: string[] = [];
      const fails = (command: string): boolean => (commands.push(command), false);
      let half = 0;
      const whole_ = await uninstalled(on, ["uninstall"], {
        fails,
        seen: (n, when) => void (moments[when][n] = now()),
        restarting: () => ((half = commands.length), true),
        second: { fails, seen: (n, when) => void (moments[when][half + n] = now()) },
      });
      assert.equal(whole_.code, 0, whole_.err);
      assert.equal(whole_.first?.code, 3010);
      assert.equal(moments.after.length, commands.length);
      const disable = commands.findIndex((command) => command.endsWith("/DISABLE"));
      const end = commands.findIndex((command) => command.includes("\n/End\n"));
      assert.ok(disable >= 0 && end > disable);
      // Files go between two calls.
      assert.ok(moments.after.some((moment, n) => n + 1 < commands.length && moment.files.length !== moments.before[n + 1]!.files.length));
      for (let n = 0; n < commands.length; n += 1) {
        for (const when of ["before", "after"] as const) {
          const where = `call ${n} ${when}`;
          const want = moments[when][n]!;
          await on.putBack(start);
          let events = 0;
          let then: Moment | undefined;
          const err = switchedOff(
            await rejection(
              uninstalled(on, ["uninstall"], cutThrough(n, half, {
                after: when === "after",
                event: (power: Power) => {
                  events += 1;
                  then = now();
                  power.cut();
                },
              })),
            ),
          );
          assert.equal(events, 1, where);
          assert.deepEqual(then, want, where);
          const of = cutOf(n, half).run === 0 ? whole_.first! : whole_;
          assert.ok(of.out.startsWith(err.out), where);
          assert.ok(of.err.startsWith(err.err), where);
          assert.ok(!err.out.includes("removed: account verax-svc"), where);
          assert.ok(!`${err.out}${err.err}`.includes(SWITCHED_OFF), where);
          const { entry, account } = want;
          const starts = entry.there && entry.enabled && account.exists && account.enabled && account.sid === entry.sid && account.passwordLastSet === entry.password && want.cli && want.env;
          assert.equal(on.program() !== null, starts, where);
          assert.equal(on.task.runs, starts, where);
          if ((n > disable && n < end) || (n === disable && when === "after") || (n === end && when === "before")) {
            assert.notEqual(want.program, null, where);
            assert.equal(on.program(), null, where);
          }
          const again = await uninstalled(on, ["uninstall"], { as: "typedAgain" });
          assert.equal(again.code, 0, `${where}: ${again.err}`);
        }
      }
    });
  });

  it("carries what the installer had written at the call, and counts the operator", async () => {
    await withMachine(async (on) => {
      const empty = on.picture();
      let audits = 0;
      const commands: string[] = [];
      const once = (command: string) => command.includes("signatures") && (audits += 1) === 1;
      const first = await on.run(installOf(on), { fails: (command) => (commands.push(command), once(command)) });
      assert.equal(first.code, 0, first.err);
      const second = commands.findIndex((command) => command.includes("signatures")) + 1;
      assert.ok(commands[second]?.includes("signatures"));
      await on.putBack(empty);
      audits = 0;
      const err = switchedOff(await rejection(on.run(installOf(on), { fails: once, cutAt: { call: second, event: () => undefined } })));
      assert.equal(err.err, "npm could not confirm every signature; asking again (2 of 3)\n");
      assert.equal(err.out, "");

      await on.putBack(empty);
      const panel = ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)];
      const all: string[] = [];
      const done = await on.run(panel, { terminal: true, fails: (command) => (all.push(command), false) });
      assert.equal(done.code, 0, done.err);
      const operator = all.findIndex((command) => command.includes("\noperator\nlist\n"));
      assert.ok(operator > 0);
      await on.putBack(empty);
      const asked: string[] = [];
      const off = switchedOff(await rejection(on.run(panel, { terminal: true, fails: (command) => (asked.push(command), false), cutAt: { call: operator, event: () => undefined } })));
      assert.equal(asked.length, operator);
      assert.match(off.out, /service is running/);
      assert.ok(done.out.startsWith(off.out));
      assert.ok(off.out.length < done.out.length);
    });
  });

  it("lets no later call of the run through, and puts the picture back", async () => {
    await withMachine(async (on) => {
      const empty = on.picture();
      const commands = await callsOf(on, installOf(on));
      const at = commands.findIndex((command) => command.includes("Start-ScheduledTask"));
      assert.ok(at > 0);
      await on.putBack(empty);
      const asked: string[] = [];
      const seen: string[] = [];
      const temps = () => readdirSync(join(on.data, "Verax")).filter((name) => name.startsWith("install-tmp-"));
      let cut = false;
      let later = 0;
      let before: string[] = [];
      let then: { there: boolean; account: boolean; program: Program | null; code: boolean; temps: string[]; description: string } | undefined;
      // What the installer changes after the cut, and a change of the machine beside it.
      on.watch({
        change: () => {
          if (cut && (later += 1) === 1) {
            on.stop();
            on.account.description = "later";
          }
          return undefined;
        },
      });
      try {
        switchedOff(
          await rejection(
            on.run(installOf(on), {
              fails: (command) => (asked.push(command), false),
              seen: (n, when) => {
                seen.push(`${n} ${when}`);
                if (n === at) {
                  before = temps();
                  cut = true;
                }
              },
              cutAt: {
                call: at,
                event: () => {
                  cut = false;
                  then = { there: on.task.there, account: on.account.exists, program: on.program(), code: existsSync(cliOf(on)), temps: temps(), description: on.account.description };
                },
              },
            }),
          ),
        );
      } finally {
        on.watch(null);
      }
      assert.equal(asked.length, at);
      assert.equal(seen.at(-1), `${at} before`);
      assert.ok(later > 0);
      assert.equal(before.length, 1);
      assert.deepEqual(then, { there: true, account: true, program: null, code: true, temps: before, description: "Verax body service account" });
      assert.deepEqual([on.task.there, on.account.exists, existsSync(cliOf(on))], [true, true, true]);
    });
  });

  it("cuts after a call whatever its answer was", async () => {
    await withMachine(async (on) => {
      const start = await installed(on);
      const at = (await callsOf(on, ["uninstall"])).findIndex((command) => command.endsWith("/DISABLE"));
      assert.ok(at >= 0);
      await on.putBack(start);
      let events = 0;
      let then = false;
      switchedOff(
        await rejection(
          on.run(["uninstall"], {
            fails: (command) => {
              if (!command.endsWith("/DISABLE")) return false;
              on.account.description = "fault";
              return true;
            },
            cutAt: { call: at, after: true, event: () => ((events += 1), (then = on.account.description === "fault")) },
          }),
        ),
      );
      assert.deepEqual([events, then], [1, true]);
    });
  });

  it("gives the error of the call first when a cut comes after an unknown call", async () => {
    await withMachine(async (on) => {
      const start = await installed(on);
      const commands = await callsOf(on, ["uninstall"]);
      const at = commands.findIndex((command) => command.endsWith("/DISABLE"));
      await on.putBack(start);
      let events = 0;
      const event = () => void (events += 1);
      const after = await forgetting(28, () => rejection(on.run(["uninstall"], { cutAt: { call: at, after: true, event } })));
      assert.ok(after.message.startsWith(UNKNOWN_CALL), after.message);
      switchedOff(after.cause);
      assert.equal(events, 1);
      assert.equal(on.unknown.length, 1);
      await on.putBack(start);
      switchedOff(await forgetting(28, () => rejection(on.run(["uninstall"], { cutAt: { call: at, event } }))));
      assert.equal(events, 2);
      assert.equal(on.unknown.length, 1);
    });
  });

  it("gives no number to a test's own call inside a fault", async () => {
    await withMachine(async (on) => {
      const start = await installed(on);
      const commands = await callsOf(on, ["uninstall"]);
      const i = commands.findIndex((command) => command.endsWith("/DISABLE"));
      for (const [call, after] of [[i, true], [i + 1, false]] as const) {
        await on.putBack(start);
        let n = -1;
        let events = 0;
        let then: { enabled: boolean; program: boolean } | undefined;
        const err = await rejection(
          on.run(["uninstall"], {
            fails: () => {
              n += 1;
              if (n === i) assert.throws(() => on.does(["nothing"]), new RegExp(UNKNOWN_CALL));
              return false;
            },
            cutAt: {
              call,
              after,
              event: () => {
                events += 1;
                then = { enabled: on.task.enabled, program: on.program() !== null };
              },
            },
          }),
        );
        assert.ok(err.message.startsWith(UNKNOWN_CALL), err.message);
        switchedOff(err.cause);
        assert.equal(events, 1);
        assert.equal(n, i);
        // After /DISABLE and before /End.
        assert.deepEqual(then, { enabled: false, program: true });
      }
    });
  });

  it("rejects when the call of the cut was not reached", async () => {
    await withMachine(async (on) => {
      const start = await installed(on);
      let events = 0;
      const event = () => void (events += 1);
      const err = await rejection(on.run(["uninstall"], { cutAt: { call: 1000, event } }));
      assert.equal(err.message, "call 1000 was not reached");
      assert.equal(events, 0);
      assert.deepEqual([on.account.exists, on.account.enabled, on.task.enabled], [true, false, false]);
      await on.putBack(start);
      const both = await rejection(uninstalled(on, ["uninstall"], { second: { cutAt: { call: 1000, event } } }));
      assert.equal(both.message, "call 1000 was not reached");
      assert.equal(events, 0);
      assert.equal(on.account.exists, false);
      await on.putBack(start);
      const unknown = await forgetting(10, () => rejection(on.run(["uninstall"], { cutAt: { call: 1000, event } })));
      assert.ok(unknown.message.startsWith(UNKNOWN_CALL), unknown.message);
      assert.equal(unknown.cause?.message, "call 1000 was not reached");
      assert.equal(events, 0);
    });
  });

  it("leaves another run inside or after it alone", async () => {
    await withMachine(async (on) => {
      const start = await installed(on);
      let inner: Promise<{ code: number; err: string }> | undefined;
      const counted: number[] = [];
      switchedOff(
        await rejection(
          on.run(["uninstall"], {
            fails: () => {
              inner ??= on.run(["uninstall", "--keep-state"], { seen: (n, when) => void (when === "before" && counted.push(n)) });
              return false;
            },
            cutAt: { call: 1, event: () => undefined },
          }),
        ),
      );
      assert.ok(inner);
      const said = await inner;
      assert.equal(said.code, 75, said.err);
      assert.deepEqual(counted, []);
      await on.putBack(start);
      let other: Promise<{ code: number; err: string }> | undefined;
      const numbered: number[] = [];
      switchedOff(
        await rejection(
          on.run(["uninstall"], {
            fails: () => {
              other ??= on.run(installOf(on), { seen: (n, when) => void (when === "before" && numbered.push(n)) });
              return false;
            },
            cutAt: { call: 1, event: () => undefined },
          }),
        ),
      );
      assert.ok(other);
      const saidOther = await other;
      assert.equal(saidOther.code, 75, saidOther.err);
      assert.deepEqual(numbered, []);
      await on.putBack(start);
      const later = await uninstalled(on, ["uninstall"]);
      assert.equal(later.code, 0, later.err);
    });
  });
});

describe("the program and the entry of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("keeps one program with its entry, its SID and its settings", async () => {
    await withMachine((on) => {
      assert.equal(on.program(), null);
      ready(on, "one\n");
      const program = on.program()!;
      assert.deepEqual(program, { ofEntry: true, sid: "S-1-5-21-5", settings: "one\n" });
      program.ofEntry = false;
      program.settings = "changed";
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "one\n" });
      on.serve(`VERAX_OPERATOR_PANEL_PORT=${on.panelPort}\n`);
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: `VERAX_OPERATOR_PANEL_PORT=${on.panelPort}\n` });
      assert.equal(on.task.runs, false);
    });
  });

  it("belongs to the entry that began it until that entry goes", async () => {
    await withMachine((on) => {
      on.start();
      assert.equal(on.program()?.ofEntry, false);
      Object.assign(on.task, { there: true, enabled: true, runs: false });
      on.start();
      assert.deepEqual([on.program()?.ofEntry, on.task.runs], [true, true]);
      on.task.there = false;
      assert.deepEqual([on.program()?.ofEntry, on.task.runs], [false, false]);
      on.task.there = true;
      assert.deepEqual([on.program()?.ofEntry, on.task.runs], [false, false]);
      send(on, 23);
      assert.deepEqual([on.program()?.ofEntry, on.task.runs], [false, false]);
      on.start();
      send(on, 29);
      assert.equal(on.program()?.ofEntry, false);
      made(on);
      send(on, 22);
      assert.deepEqual([on.program()?.ofEntry, on.task.runs], [false, false]);
      on.start();
      on.serve("x");
      assert.deepEqual([on.program()?.ofEntry, on.task.runs], [false, false]);
    });
  });

  it("runs under the SID of the entry, else of the account, else none", async () => {
    await withMachine((on) => {
      on.start();
      assert.equal(on.program()?.sid, null);
      registered(on);
      on.account.sid = "S-1-5-21-77";
      on.start();
      assert.equal(on.program()?.sid, "S-1-5-21-5");
      delete on.task.sid;
      on.start();
      assert.equal(on.program()?.sid, "S-1-5-21-77");
      on.task.sid = "S-1-5-21-5";
      on.task.there = false;
      on.serve("x");
      assert.equal(on.program()?.sid, "S-1-5-21-77");
      on.accounts.remove();
      on.serve("x");
      assert.equal(on.program()?.sid, null);
    });
  });

  it("says with runs whether the program of the present entry lives, and lets a test set it", async () => {
    await withMachine((on) => {
      ready(on);
      assert.equal(on.task.runs, true);
      on.task.runs = false;
      assert.equal(on.program()?.ofEntry, true);
      on.serve("x");
      on.task.runs = true;
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "x" });
      on.stop();
      on.task.runs = true;
      assert.equal(on.program(), null);
    });
  });

  it("tells with running whether any program lives, or what a test set by hand", async () => {
    const on = await windowsMachine();
    try {
      const at: Places = { root: on.root, data: join(on.root, "data"), files: join(on.root, "files"), state: on.state, codeDir: on.code };
      const call = (n: number, stdin?: string) => on.tool(argvOf(form(n), at, "S-1-5-21-5"), stdin);
      assert.equal(on.running(), false);
      on.task.runs = true;
      assert.equal(on.running(), true);
      on.task.runs = false;
      assert.equal(on.running(), false);
      call(24, `${PASSWORD}\n`);
      call(22, `${PASSWORD}\n`);
      call(23);
      assert.equal(on.running(), true);
      on.task.runs = false;
      assert.equal(on.running(), false);
      on.task.runs = true;
      call(29);
      assert.deepEqual([on.running(), on.task.runs], [true, false]);
    } finally {
      await on.close();
    }
  });

  it("leaves a program that lives after /Delete as it is through a new registration and start", async () => {
    const on = await windowsMachine();
    try {
      const at: Places = { root: on.root, data: join(on.root, "data"), files: join(on.root, "files"), state: on.state, codeDir: on.code };
      const call = (n: number, stdin?: string) => on.tool(argvOf(form(n), at, "S-1-5-21-5"), stdin);
      mkdirSync(on.state, { recursive: true });
      writeFileSync(join(on.state, "verax.env"), "first\n");
      call(24, `${PASSWORD}\n`);
      call(22, `${PASSWORD}\n`);
      call(23);
      assert.deepEqual(call(29), WENT);
      assert.deepEqual([on.running(), on.task.runs, on.registered()], [true, false, false]);
      writeFileSync(join(on.state, "verax.env"), "second\n");
      assert.deepEqual(call(22, `${PASSWORD}\n`), WENT);
      assert.deepEqual([on.running(), on.task.runs, on.registered()], [true, false, true]);
      assert.deepEqual(call(23), WENT);
      assert.deepEqual([on.running(), on.task.runs], [true, false]);
      on.task.enabled = false;
      assert.equal(call(9).stdout, "stopped");
    } finally {
      await on.close();
    }
    await withMachine((on) => {
      ready(on, "first\n");
      send(on, 29);
      writeFileSync(envOf(on), "second\n");
      send(on, 22);
      assert.deepEqual(send(on, 23), WENT);
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "first\n" });
    });
  });

  const starts: [string, (on: Fake) => void][] = [
    ["restart", (on) => on.power.restart()],
    ["cut", (on) => on.power.cut()],
    ["/End", (on) => void send(on, 27)],
  ];
  const without: [string, (on: Fake) => void][] = [
    ["a disabled entry", (on) => void (on.task.enabled = false)],
    ["a disabled account", (on) => void on.accounts.disable()],
    ["no account", (on) => void on.accounts.remove()],
    ["another SID", (on) => void (on.account.sid = "S-1-5-21-77")],
    ["another password", (on) => void on.accounts.set({ password: OTHER })],
    ["no cli.js", (on) => rmSync(cliOf(on))],
    ["no verax.env", (on) => rmSync(envOf(on))],
    ["a directory for cli.js", (on) => (rmSync(cliOf(on)), mkdirSync(cliOf(on)))],
    ["a directory for verax.env", (on) => (rmSync(envOf(on)), mkdirSync(envOf(on)))],
  ];
  for (const [name, start] of starts) {
    it(`starts by the rule after ${name}, with the settings of that moment`, async () => {
      await withMachine(async (on) => {
        ready(on, "one\n");
        writeFileSync(envOf(on), "two\n");
        assert.equal(on.program()?.settings, "one\n");
        const shot = on.picture();
        start(on);
        assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "two\n" });
        assert.equal(on.task.runs, true);
        for (const [what, take] of without) {
          await on.putBack(shot);
          take(on);
          start(on);
          assert.equal(on.program(), null, what);
          assert.equal(on.task.runs, false, what);
        }
        if (name !== "/End") {
          await on.putBack(shot);
          send(on, 29);
          start(on);
          assert.equal(on.program(), null, "no entry");
        }
      });
    });
  }

  it("starts with Start-ScheduledTask, without asking for the files", async () => {
    await withMachine((on) => {
      registered(on);
      assert.deepEqual(send(on, 23), WENT);
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "" });
    });
  });

  it("never ends a program with a start of the scheduler", async () => {
    await withMachine((on) => {
      ready(on, "one\n");
      writeFileSync(envOf(on), "two\n");
      assert.deepEqual(send(on, 23), WENT);
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "one\n" });
      on.serve("theirs");
      assert.deepEqual(send(on, 23), WENT);
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "theirs" });
      assert.deepEqual(send(on, 27), WENT);
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "theirs" });
      assert.equal(on.task.runs, false);
    });
  });

  it("has no other starts: none right after a registration, and none after a failure", async () => {
    await withMachine((on) => {
      whole(on);
      registered(on);
      assert.equal(on.program(), null);
      assert.equal(on.task.runs, false);
      on.accounts.disable();
      send(on, 23);
      on.accounts.enable();
      send(on, 9);
      assert.equal(on.program(), null);
    });
  });

  it("leaves the program with a registration and sets runs false", async () => {
    await withMachine((on) => {
      made(on);
      on.serve("x");
      on.task.runs = true;
      assert.deepEqual(send(on, 22), WENT);
      assert.deepEqual(on.task, { there: true, enabled: true, runs: false, sid: "S-1-5-21-5", password: 1 });
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "x" });
    });
  });

  it("turns the entry off with /DISABLE and leaves the program", async () => {
    await withMachine((on) => {
      ready(on);
      const was = on.program();
      assert.deepEqual(send(on, 28), WENT);
      assert.deepEqual(on.task, { there: true, enabled: false, runs: true, sid: "S-1-5-21-5", password: 1 });
      assert.deepEqual(on.program(), was);
    });
  });

  it("ends the program of this entry with /End, and counts the next repetition as come while it is enabled", async () => {
    await withMachine((on) => {
      ready(on, "one\n");
      writeFileSync(envOf(on), "two\n");
      // A decision of this machine, not the timing of Windows.
      assert.deepEqual(send(on, 27), WENT);
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "two\n" });
      send(on, 28);
      assert.deepEqual(send(on, 27), WENT);
      assert.equal(on.program(), null);
      assert.equal(on.task.runs, false);
      on.serve("theirs");
      assert.deepEqual(send(on, 27), WENT);
      assert.equal(on.program()?.settings, "theirs");
    });
  });

  it("takes the entry away with /Delete and leaves the program", async () => {
    await withMachine((on) => {
      ready(on, "one\n");
      assert.deepEqual(send(on, 29), WENT);
      assert.deepEqual(on.task, { there: false, enabled: true, runs: false });
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "one\n" });
    });
  });

  it("refuses /DISABLE, /End and /Delete without an entry (the text is not measured)", async () => {
    await withMachine((on) => {
      on.serve("x");
      for (const n of [28, 27, 29]) {
        assert.deepEqual(send(on, n), NO_TASK);
        assert.deepEqual(on.task, { there: false, enabled: true, runs: false });
        assert.equal(on.program()?.settings, "x");
      }
    });
  });

  it("ends what lives with stop, start and serve, and the last two begin a new one", async () => {
    await withMachine((on) => {
      ready(on, "one\n");
      writeFileSync(envOf(on), "two\n");
      on.start();
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "two\n" });
      assert.equal(on.serves(), "two\n");
      on.serve("three");
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "three" });
      assert.equal(on.task.there, true);
      on.stop();
      assert.equal(on.program(), null);
      assert.equal(on.serves(), undefined);
      assert.deepEqual(on.task, { there: false, enabled: true, runs: false });
    });
  });

  it("answers whether the task is there from the present entry alone", async () => {
    await withMachine((on) => {
      on.serve("theirs");
      assert.equal(send(on, 9).stdout, "missing");
      ready(on);
      assert.equal(send(on, 9).stdout, "present");
      send(on, 28);
      assert.equal(send(on, 9).stdout, "present");
      send(on, 27);
      assert.equal(send(on, 9).stdout, "stopped");
      on.serve("theirs");
      assert.equal(send(on, 9).stdout, "stopped");
      send(on, 29);
      assert.equal(send(on, 9).stdout, "missing");
    });
  });

  it("leaves taskScheduler and serviceState as they were", () => {
    const scheduler = taskScheduler({ there: true, enabled: true, runs: false });
    assert.equal(scheduler.exec(["schtasks", "/End", "/TN", "Verax Body"])?.status, 0);
    assert.equal(scheduler.task.runs, true);
    scheduler.task.enabled = false;
    scheduler.exec(["schtasks", "/End", "/TN", "Verax Body"]);
    assert.equal(scheduler.task.runs, false);
    const none = taskScheduler({ there: false, enabled: true, runs: false });
    for (const step of ["/DISABLE", "/End", "/Delete"]) assert.equal(none.exec(["schtasks", step, "/TN", "Verax Body"])?.status, 0);
    assert.equal(none.exec(["schtasks", "/Query"]), null);
    assert.equal(serviceState(["schtasks", "/End"]), null);
  });
});

describe("the pictures of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("carry all that decides behaviour, and give the same machine twice", async () => {
    await withMachine(async (on) => {
      ready(on, "one\n");
      on.rootAcl.closed = true;
      on.registry.make("K");
      on.registry.write("K", "Bytes", "binary", new Uint8Array([1]));
      on.registry.flush();
      on.registry.write("K", "Bytes", "binary", new Uint8Array([2]));
      on.registry.make("V");
      on.accounts.set({ description: "open" });
      writeFileSync(envOf(on), "two\n");
      const shot = on.picture();
      const state = () => ({
        account: { ...on.account },
        task: { ...on.task },
        closed: on.rootAcl.closed,
        K: keyOrNone(on, "K"),
        V: keyOrNone(on, "V"),
        open: on.power.open(),
        program: on.program(),
        env: readFileSync(envOf(on), "utf8"),
      });
      const was = state();
      assert.deepEqual(was.open, { software: 1, accounts: 1 });
      assert.equal(was.program?.settings, "one\n");
      assert.ok(existsSync(join(shot.at, "data")) && existsSync(join(shot.at, "files")));
      for (let n = 0; n < 2; n += 1) {
        on.stop();
        on.accounts.remove();
        made(on);
        on.rootAcl.closed = false;
        on.registry.put("K", null);
        on.registry.put("V", null);
        on.power.restart();
        rmSync(envOf(on));
        await on.putBack(shot);
        assert.deepEqual(state(), was);
        on.power.cut({ software: 0, accounts: 0 });
        assert.deepEqual(keyOf(on, "K").values.Bytes, { kind: "binary", data: new Uint8Array([1]) });
        assert.equal(on.account.description, "made");
      }
      await on.putBack(shot);
      const again = on.picture();
      assert.deepEqual({ ...again, at: "" }, { ...shot, at: "" });
      (again.registry!.K!.values.Bytes!.data as Uint8Array)[0] = 9;
      again.hives!.software.since.length = 0;
      again.program!.settings = "x";
      assert.deepEqual(state(), was);
    });
  });

  it("stay as they were when the machine goes on after they are put back", async () => {
    await withMachine(async (on) => {
      made(on);
      on.registry.make("K");
      const shot = on.picture();
      const open = on.power.open();
      for (let n = 0; n < 2; n += 1) {
        await on.putBack(shot);
        assert.deepEqual(on.power.open(), open);
        on.registry.write("K", "Format", "dword", 1);
        on.accounts.disable();
        assert.deepEqual(on.power.open(), { software: open.software + 1, accounts: open.accounts + 1 });
      }
    });
  });

  it("are no event when they are put back", async () => {
    await withMachine(async (on) => {
      whole(on);
      registered(on);
      on.registry.make("K");
      on.registry.make("V");
      const shot = on.picture();
      on.start();
      await on.putBack(shot);
      assert.equal(on.program(), null);
      assert.equal(on.task.runs, false);
      assert.deepEqual(on.power.open(), { software: 2, accounts: 1 });
      assert.equal(on.registry.look("V").ok, true);
      on.serve("x");
      const served = on.picture();
      on.stop();
      await back(on, served);
      assert.deepEqual(on.program(), { ofEntry: false, sid: "S-1-5-21-5", settings: "x" });
      assert.equal(on.task.runs, false);
    });
  });

  it("leave out the unknown calls, the repeats and an ordered failure, and put the passwords back", async () => {
    await withMachine(async (on) => {
      made(on);
      const shot = on.picture();
      assert.throws(() => on.does(["nothing"]), new RegExp(UNKNOWN_CALL));
      on.repeated = 2;
      on.accounts.set({ password: OTHER });
      on.registry.next("make", "denied");
      await on.putBack(shot);
      assert.deepEqual(on.unknown, [{ tool: "nothing", words: [] }]);
      assert.equal(on.repeated, 2);
      assert.deepEqual(on.registry.make("K"), { ok: false, why: "denied" });
      assert.deepEqual(shot.passwords, [PASSWORD]);
      on.accounts.set({ password: PASSWORD });
      assert.equal(on.account.passwordLastSet, 2);
      assert.ok(!JSON.stringify({ ...shot, passwords: undefined }).includes(PASSWORD));
    });
  });

  it("give an empty registry and nothing open for a shot without the new fields", async () => {
    await withMachine(async (on) => {
      ready(on, "one\n");
      const old: Shot = { step: "", at: on.picture().at, account: { ...on.account }, task: { ...on.task }, closed: false };
      on.registry.make("K");
      on.registry.make("V");
      on.accounts.disable();
      await back(on, old);
      assert.deepEqual([on.registry.look("K"), on.registry.look("V")], [MISSING, MISSING]);
      assert.deepEqual(on.power.open(), { software: 0, accounts: 0 });
      assert.deepEqual(on.program(), { ofEntry: true, sid: "S-1-5-21-5", settings: "one\n" });
      assert.equal(on.task.runs, true);
      await back(on, { ...old, at: "", task: { ...old.task, runs: false } });
      assert.deepEqual([existsSync(on.data), existsSync(on.files), on.program()], [false, true, null]);
      assert.deepEqual(on.power.open(), { software: 0, accounts: 0 });
    });
  });

  it("lie each in a directory of their own when stops takes them", async () => {
    await withMachine(async (on) => {
      const empty = on.picture();
      const one = await stops(on, installOf(on));
      await on.putBack(empty);
      const two = await stops(on, installOf(on));
      assert.equal(one[0]!.account.sid, two[0]!.account.sid);
      const dirs = [...one, ...two].map((shot) => shot.at);
      assert.equal(new Set(dirs).size, dirs.length);
      assert.ok(one.every((shot) => shot.step !== "" && shot.hives !== undefined));
    });
  });

  it("are what copy puts back, and boots is a restart", async () => {
    const on = await windowsMachine();
    try {
      const at: Places = { root: on.root, data: join(on.root, "data"), files: join(on.root, "files"), state: on.state, codeDir: on.code };
      const call = (n: number, stdin?: string) => on.tool(argvOf(form(n), at, "S-1-5-21-5"), stdin);
      mkdirSync(on.state, { recursive: true });
      writeFileSync(join(on.state, "verax.env"), "");
      call(18);
      call(24, `${PASSWORD}\n`);
      call(22, `${PASSWORD}\n`);
      call(23);
      call(29);
      const restore = on.copy();
      assert.deepEqual(readdirSync(on.root).filter((name) => name.startsWith("copy")), ["copy1"]);
      await restore();
      assert.deepEqual([on.running(), on.registered(), on.task.runs], [true, false, false]);
      await restore(true);
      assert.equal(on.running(), false);
      call(22, `${PASSWORD}\n`);
      const once = on.copy(true);
      assert.ok(existsSync(join(on.root, "copy2")));
      await once(true);
      assert.deepEqual([on.running(), on.task.runs, existsSync(join(on.root, "copy2"))], [true, true, false]);
      rmSync(join(on.state, "verax.env"));
      const bare = on.copy();
      await bare(true);
      assert.equal(on.running(), false);
    } finally {
      await on.close();
    }
  });
});

const q = (on: Fake): boolean => on.safe().q;
const off = (on: Fake): void => {
  assert.equal(on.accounts.create({ password: PASSWORD, disabled: true, description: "made" }).status, 0);
};
const shutBoth = (on: Fake): void => {
  assert.equal(on.accounts.disable().status, 0);
  assert.deepEqual(send(on, 28), WENT);
};

/** A run whose every call of a tool fails. `each` is asked at each of them, from 0. */
async function during(on: Fake, each: (n: number, safe: Safe) => void, argv: string[] = installOf(on), extra: Extra = {}) {
  let n = 0;
  let failure: unknown;
  const said = await on.run(argv, {
    ...extra,
    fails: () => {
      try {
        each(n, on.safe());
      } catch (err) {
        failure ??= err;
      }
      n += 1;
      return true;
    },
  });
  if (failure !== undefined) throw failure;
  assert.ok(n > 0, "the run made no call");
  return said;
}

/** q0 at the first call of a run. */
async function q0Of(on: Fake): Promise<boolean> {
  let first: boolean | undefined;
  await during(on, (_, safe) => void (first ??= safe.q0));
  return first!;
}

/** An install that does `middle` after its first calls and before its account is made. q0 before and after that. */
async function midway(on: Fake, middle: () => Promise<void>): Promise<{ before: boolean[]; after: boolean[] }> {
  const before: boolean[] = [];
  const after: boolean[] = [];
  let done = false;
  let failure: unknown;
  await on.run(installOf(on), {
    portFree: async () => {
      if (before.length > 0 && !done) {
        done = true;
        try {
          await middle();
        } catch (err) {
          failure = err;
        }
      }
      return true;
    },
    fails: () => {
      (done ? after : before).push(on.safe().q0);
      return done;
    },
  });
  if (failure !== undefined) throw failure;
  assert.ok(done && before.length > 0 && after.length > 0, "the middle of the run was not reached");
  return { before, after };
}

const only = (all: boolean[], want: boolean): void => assert.deepEqual([...new Set(all)], [want]);

describe("q of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("is true for a machine that was just made, and q0 is false outside of a run", async () => {
    await withMachine((on) => assert.deepEqual(on.safe(), { q: true, q0: false }));
  });

  it("comes neither from K and V, nor from an answer of the product, nor from a look at whether a program lives", async () => {
    await withMachine(async (on) => {
      registered(on);
      shutBoth(on);
      on.registry.make("K");
      on.registry.write("K", "Format", "dword", 1);
      on.registry.write("K", "Sid", "string", on.account.sid);
      on.registry.write("K", "PasswordLastSet", "dword", on.account.passwordLastSet);
      on.registry.write("K", "Complete", "dword", 1);
      on.registry.flush();
      assert.equal(on.program(), null);
      assert.equal(q(on), false);
      await on.run(["uninstall", "--keep-state"]);
      assert.equal(q(on), false);
      on.power.restart();
      assert.equal(q(on), true);
      on.registry.make("K");
      on.registry.make("V");
      on.registry.put("K", { owner: PERSON, accessList: "x", values: {} });
      assert.equal(q(on), true);
      on.start();
      on.stop();
      assert.equal(on.program(), null);
      assert.equal(q(on), false);
    });
  });

  it("becomes true only at a start of the computer that finds it shut", async () => {
    await withMachine((on) => {
      made(on);
      on.accounts.disable();
      assert.equal(q(on), false);
      on.power.restart();
      assert.equal(q(on), true);
      on.accounts.enable();
      on.accounts.disable();
      on.power.cut();
      assert.equal(q(on), true);
      on.accounts.enable();
      on.power.restart();
      assert.equal(q(on), false);
      on.accounts.disable();
      on.power.cut({ accounts: 0 });
      assert.equal(on.account.enabled, true);
      assert.equal(q(on), false);
    });
  });

  it("becomes false when the account or the entry is no longer shut", async () => {
    await withMachine((on) => {
      off(on);
      on.power.restart();
      on.accounts.enable();
      assert.equal(q(on), false);
      on.accounts.disable();
      on.power.restart();
      Object.assign(on.task, { there: true, enabled: false });
      assert.equal(q(on), true);
      on.task.enabled = true;
      assert.equal(q(on), false);
      on.task.enabled = false;
      on.power.restart();
      assert.equal(q(on), true);
      on.task.there = false;
      on.task.enabled = true;
      assert.equal(q(on), true);
      on.task.there = true;
      assert.equal(q(on), false);
    });
  });

  it("becomes false when a program with a SID begins to live, whoever starts it", async () => {
    await withMachine((on) => {
      off(on);
      on.power.restart();
      on.start();
      assert.equal(on.program()?.sid, "S-1-5-21-5");
      assert.equal(q(on), false);
      on.power.restart();
      assert.equal(q(on), true);
      on.serve("x");
      assert.equal(q(on), false);
      on.power.restart();
      Object.assign(on.task, { there: true, enabled: false, sid: "S-1-5-21-9" });
      on.accounts.remove();
      on.power.restart();
      assert.equal(q(on), true);
      on.start();
      assert.equal(on.program()?.sid, "S-1-5-21-9");
      assert.equal(q(on), false);
    });
    await withMachine((on) => {
      registered(on);
      assert.deepEqual(send(on, 23), WENT);
      assert.equal(on.program()?.sid, "S-1-5-21-5");
      shutBoth(on);
      send(on, 27);
      assert.equal(on.program(), null);
      assert.equal(q(on), false);
    });
  });

  it("stays as it is for a program without a SID", async () => {
    await withMachine((on) => {
      on.start();
      assert.equal(on.program()?.sid, null);
      assert.equal(q(on), true);
      on.serve("x");
      assert.equal(on.program()?.sid, null);
      assert.equal(q(on), true);
      made(on);
      on.accounts.remove();
      on.start();
      assert.equal(q(on), false);
    });
  });

  it("stays as it is in every other case, and over fast startup", async () => {
    await withMachine((on) => {
      off(on);
      on.accounts.set({ password: OTHER, description: "x" });
      on.accounts.disable();
      on.power.fastStartup();
      assert.equal(q(on), true);
      on.accounts.enable();
      on.accounts.disable();
      on.accounts.remove();
      on.stop();
      on.power.fastStartup();
      assert.equal(q(on), false);
    });
  });

  const byHand: [string, (on: Fake) => void, boolean][] = [
    ["disable, /DISABLE, restart", (on) => (shutBoth(on), on.power.restart()), true],
    ["disable, /DISABLE without the restart", shutBoth, false],
    ["disable, restart, /DISABLE", (on) => (on.accounts.disable(), on.power.restart(), send(on, 28)), false],
    ["both, restart, enable, disable", (on) => (shutBoth(on), on.power.restart(), on.accounts.enable(), on.accounts.disable()), false],
    ["both, a cut that takes the disabling back", (on) => (shutBoth(on), on.power.cut({ accounts: 0 })), false],
    ["both, fastStartup", (on) => (shutBoth(on), on.power.fastStartup()), false],
    ["both, restart, remove the account, make one that is not enabled", (on) => (shutBoth(on), on.power.restart(), on.accounts.remove(), off(on)), true],
  ];
  for (const [what, steps, want] of byHand) {
    it(`by hand: ${what} gives ${want}`, async () => {
      await withMachine((on) => {
        registered(on);
        on.power.restart();
        steps(on);
        assert.equal(q(on), want);
      });
    });
  }

  it("is in a picture and comes back with it", async () => {
    await withMachine(async (on) => {
      off(on);
      const good = on.picture();
      assert.equal(good.q, true);
      on.accounts.enable();
      on.accounts.disable();
      const bad = on.picture();
      assert.equal(bad.q, false);
      await on.putBack(good);
      assert.equal(q(on), true);
      await back(on, bad);
      assert.equal(q(on), false);
      assert.ok(!("q0" in good));
    });
  });

  it("stays as it was for a picture without q, and sees what was put back", async () => {
    await withMachine(async (on) => {
      off(on);
      const old: Shot = { step: "", at: "", account: { ...on.account }, task: { ...on.task }, closed: false };
      await on.putBack(old);
      assert.equal(q(on), true);
      await on.putBack({ ...old, account: { ...old.account, enabled: true } });
      assert.equal(q(on), false);
      await on.putBack(old);
      assert.equal(q(on), false);
      on.power.restart();
      const without = on.picture();
      delete without.q;
      await on.putBack({ ...without, task: { ...without.task, there: true, enabled: true } });
      assert.equal(q(on), false);
      on.task.there = false;
      on.power.restart();
      assert.equal(q(on), true);
      await on.putBack({ ...without, program: { ofEntry: false, sid: "S-1-5-21-5", settings: "" } });
      assert.equal(q(on), false);
    });
  });

  it("sees fields set by hand at the comparisons of the hives and at safe()", async () => {
    await withMachine((on) => {
      off(on);
      const places: [string, () => unknown][] = [
        ["safe", () => on.safe()],
        ["open", () => on.power.open()],
        ["picture", () => on.picture()],
        ["account", () => on.accounts.set({})],
        ["entry", () => send(on, 9)],
        ["registry", () => on.registry.flush()],
        ["fastStartup", () => on.power.fastStartup()],
      ];
      for (const [what, place] of places) {
        on.power.restart();
        on.account.enabled = true;
        place();
        on.account.enabled = false;
        assert.equal(q(on), false, what);
      }
      // A limit of the machine: what is changed and put back between two of these places is not seen.
      on.power.restart();
      on.account.enabled = true;
      on.account.enabled = false;
      assert.equal(q(on), true);
    });
  });

  it("is after a cut run what the start makes of the picture", async () => {
    await withMachine(async (on) => {
      off(on);
      on.accounts.enable();
      on.accounts.disable();
      let then: boolean | undefined;
      switchedOff(
        await rejection(
          on.run(["uninstall"], {
            fails: () => false,
            cutAt: { call: 0, event: (power) => ((then = q(on)), power.restart()) },
          }),
        ),
      );
      assert.equal(then, false);
      assert.equal(q(on), true);
      on.accounts.enable();
      switchedOff(await rejection(on.run(["uninstall"], { cutAt: { call: 0, event: (power) => power.cut() } })));
      assert.equal(q(on), false);
    });
  });
});

describe("q0 of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("holds from the first call of a run that begins with nothing until an account is enabled", async () => {
    await withMachine(async (on) => {
      const seen: boolean[] = [];
      await during(on, (n, safe) => {
        seen.push(safe.q0);
        if (n === 0) {
          off(on);
          seen.push(on.safe().q0);
          on.accounts.enable();
          seen.push(on.safe().q0);
          on.accounts.disable();
          seen.push(on.safe().q0);
          on.accounts.remove();
          seen.push(on.safe().q0);
        }
      });
      assert.deepEqual(seen.slice(0, 5), [true, true, false, false, false]);
      only(seen.slice(2), false);
    });
  });

  it("ends when an account is made enabled, and does not come back", async () => {
    await withMachine(async (on) => {
      const seen: boolean[] = [];
      await during(on, (n, safe) => {
        seen.push(safe.q0);
        if (n === 0) {
          made(on);
          on.accounts.disable();
          seen.push(on.safe().q0);
        }
      });
      assert.equal(seen[0], true);
      only(seen.slice(1), false);
    });
  });

  it("is false after the end of the run, also when a picture from inside of it is put back", async () => {
    await withMachine(async (on) => {
      let shot: Shot | undefined;
      let first: boolean | undefined;
      const said = await on.run(["uninstall"], {
        fails: () => {
          first ??= on.safe().q0;
          shot ??= on.picture();
          return false;
        },
      });
      assert.equal(said.code, 0, said.err);
      assert.equal(first, true);
      assert.equal(on.safe().q0, false);
      await on.putBack(shot!);
      assert.equal(on.safe().q0, false);
    });
  });

  it("needs no account and no state directory at the beginning of the run", async () => {
    await withMachine(async (on) => {
      off(on);
      const seen: boolean[] = [];
      await during(on, (n, safe) => {
        seen.push(safe.q0);
        if (n === 0) on.accounts.remove();
      });
      only(seen, false);
      mkdirSync(dirname(on.state), { recursive: true });
      writeFileSync(on.state, "a file");
      assert.equal(await q0Of(on), false);
      rmSync(on.state);
      symlinkSync(join(on.root, "nowhere"), on.state, "junction");
      assert.equal(await q0Of(on), false);
      rmSync(on.state);
      assert.equal(await q0Of(on), true);
    });
  });

  it("is false where a state directory stands and no account, also when one is made not enabled", async () => {
    await withMachine(async (on) => {
      mkdirSync(on.state, { recursive: true });
      const seen: boolean[] = [];
      await during(on, (n, safe) => {
        seen.push(safe.q0);
        if (n === 0) {
          off(on);
          seen.push(on.safe().q0);
          rmSync(on.state, { recursive: true });
          seen.push(on.safe().q0);
        }
      });
      only(seen, false);
    });
  });

  it("takes only ENOENT for a state directory that is not there", async () => {
    await withMachine(async (on) => {
      const real = fs.lstatSync;
      for (const [code, want] of [["EACCES", false], ["EIO", false], ["ENOENT", true]] as const) {
        let asked = 0;
        (fs as unknown as Record<string, unknown>).lstatSync = (path: string, ...rest: unknown[]) => {
          if (path === on.state && asked++ === 0) throw Object.assign(new Error(`${code}: lstat`), { code });
          return (real as (...args: unknown[]) => unknown)(path, ...rest);
        };
        syncBuiltinESMExports();
        try {
          assert.equal(await q0Of(on), want, code);
        } finally {
          (fs as unknown as Record<string, unknown>).lstatSync = real;
          syncBuiltinESMExports();
        }
        assert.ok(asked > 0, code);
      }
    });
  });

  it("holds where only an install.json stands", async () => {
    await withMachine(async (on) => {
      mkdirSync(dirname(on.state), { recursive: true });
      writeFileSync(join(dirname(on.state), "install.json"), "{}");
      assert.equal(await q0Of(on), true);
    });
  });

  it("looks at the state directory as the machine, so that no step of the installer is asked for it", async () => {
    await withMachine(async (on) => {
      const stepsOf = async (): Promise<{ first: boolean | undefined; steps: string[] }> => {
        const steps: string[] = [];
        let first: boolean | undefined;
        let begun = false;
        // A step at the state before the installer has begun fails.
        const early = (step: string): boolean => (steps.push(step), !begun && step.endsWith("/Verax/state"));
        on.watch({
          look: early,
          write: (step) => (early(step) ? "ENOSPC" : undefined),
          change: (step) => (early(step) ? "EACCES" : undefined),
        });
        try {
          await on.run(installOf(on), {
            portFree: async () => {
              if (!begun) steps.push("portFree");
              begun = true;
              return true;
            },
            fails: () => ((first ??= on.safe().q0), true),
          });
        } finally {
          on.watch(null);
        }
        return { first, steps };
      };
      const without = await stepsOf();
      assert.equal(without.first, true);
      assert.ok(without.steps.includes("portFree"));
      assert.ok(!without.steps.slice(0, without.steps.indexOf("portFree")).some((step) => step.endsWith("/Verax/state")), without.steps.join("\n"));
      assert.ok(without.steps.some((step) => step.endsWith("/Verax/state")));
      // With an account the machine does not look at the state: the steps of the installer are the same.
      off(on);
      const withOne = await stepsOf();
      assert.equal(withOne.first, false);
      assert.deepEqual(without.steps, withOne.steps);
    });
  });

  it("ends when a picture is put back in the middle of a run", async () => {
    await withMachine(async (on) => {
      const shot = on.picture();
      const { before, after } = await midway(on, () => on.putBack(shot));
      only(before, true);
      only(after, false);
    });
  });

  it("is its own for a run inside of a run, and the outer one has its own again afterwards", async () => {
    await withMachine(async (on) => {
      let inner: boolean | undefined;
      const before: boolean[] = [];
      const after: boolean[] = [];
      let done = false;
      await on.run(installOf(on), {
        portFree: async () => {
          if (!done) {
            done = true;
            before.push(on.safe().q0);
            off(on);
            await during(on, (n, safe) => {
              inner ??= safe.q0;
              if (n === 0) on.accounts.remove();
            });
            after.push(on.safe().q0);
          }
          return true;
        },
        fails: () => true,
      });
      assert.equal(inner, false);
      only(before, true);
      only(after, true);
    });
  });

  it("ends for every run that is active when an account is enabled in the inner one", async () => {
    await withMachine(async (on) => {
      const inner: boolean[] = [];
      const before: boolean[] = [];
      const after: boolean[] = [];
      let done = false;
      await on.run(installOf(on), {
        portFree: async () => {
          if (!done) {
            done = true;
            before.push(on.safe().q0);
            await during(on, (n, safe) => {
              inner.push(safe.q0);
              if (n === 0) {
                off(on);
                on.accounts.enable();
                inner.push(on.safe().q0);
                on.accounts.remove();
              }
            });
            after.push(on.safe().q0);
          }
          return true;
        },
        fails: () => true,
      });
      assert.equal(inner[0], true);
      only(inner.slice(1), false);
      only(before, true);
      only(after, false);
    });
  });

  it("ends with a run that fails and with one that is cut", async () => {
    await withMachine(async (on) => {
      let first: boolean | undefined;
      const failed = await during(on, (_, safe) => void (first ??= safe.q0));
      assert.notEqual(failed.code, 0);
      assert.deepEqual([first, on.safe().q0], [true, false]);

      first = undefined;
      let then: boolean | undefined;
      switchedOff(
        await rejection(
          on.run(["uninstall"], {
            fails: () => ((first ??= on.safe().q0), false),
            cutAt: { call: 0, after: true, event: (power) => ((then = on.safe().q0), power.cut()) },
          }),
        ),
      );
      assert.deepEqual([first, then, on.safe().q0], [true, false, false]);

      first = undefined;
      const missed = await rejection(on.run(["uninstall"], { fails: () => ((first ??= on.safe().q0), false), cutAt: { call: 1000, event: () => undefined } }));
      assert.equal(missed.message, "call 1000 was not reached");
      assert.deepEqual([first, on.safe().q0], [true, false]);

      const unknown = await forgetting(10, () => rejection(on.run(["uninstall"])));
      assert.ok(unknown.message.startsWith(UNKNOWN_CALL), unknown.message);
      assert.equal(on.safe().q0, false);
    });
  });
});

describe("a program that stays behind on the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("needs a living program with a SID, and only one stays", async () => {
    await withMachine((on) => {
      assert.equal(on.staying(), null);
      assert.throws(() => on.stays());
      on.start();
      assert.equal(on.program()?.sid, null);
      assert.throws(() => on.stays());
      assert.equal(on.staying(), null);
      made(on);
      on.start();
      on.stays();
      assert.equal(on.staying(), "S-1-5-21-5");
      assert.throws(() => on.stays());
      assert.equal(on.staying(), "S-1-5-21-5");
    });
  });

  it("is ended by none of disabling or removing the account, /End, /DISABLE, /Delete, a new registration or stop", async () => {
    await withMachine((on) => {
      ready(on);
      on.stays();
      const steps: [string, () => unknown][] = [
        ["disable", () => on.accounts.disable()],
        ["/DISABLE", () => send(on, 28)],
        ["/End", () => send(on, 27)],
        ["/Delete", () => send(on, 29)],
        ["registration", () => (on.accounts.enable(), assert.deepEqual(send(on, 22), WENT))],
        ["/End of an enabled entry", () => send(on, 27)],
        ["remove", () => on.accounts.remove()],
        ["stop", () => on.stop()],
      ];
      for (const [what, step] of steps) {
        step();
        assert.equal(on.staying(), "S-1-5-21-5", what);
      }
      assert.equal(on.program(), null);
    });
  });

  it("ends with restart and cut, and goes on over fast startup (the worst case, assumed and not measured)", async () => {
    await withMachine((on) => {
      ready(on);
      on.stays();
      on.power.fastStartup();
      assert.equal(on.staying(), "S-1-5-21-5");
      on.power.restart();
      assert.equal(on.staying(), null);
      on.stays();
      on.power.cut();
      assert.equal(on.staying(), null);
    });
  });

  it("does nothing by itself and is not the program", async () => {
    await withMachine(async (on) => {
      ready(on);
      const files = () => readdirSync(on.root, { recursive: true, encoding: "utf8" }).sort();
      const was = { files: files(), program: on.program(), task: { ...on.task }, open: on.power.open() };
      on.stays();
      assert.deepEqual({ files: files(), program: on.program(), task: { ...on.task }, open: on.power.open() }, was);
      on.stop();
      assert.equal(on.program(), null);
      assert.equal(on.serves(), undefined);
      assert.equal(on.task.runs, false);
      assert.equal(send(on, 9).stdout, "missing");
      await assert.rejects(status(on.port, "/healthz"));
      assert.equal(on.staying(), "S-1-5-21-5");
    });
  });

  it("is in a picture and comes back with it", async () => {
    await withMachine(async (on) => {
      ready(on);
      const none = on.picture();
      on.stays();
      const one = on.picture();
      assert.equal(one.staying, "S-1-5-21-5");
      await on.putBack(none);
      assert.equal(on.staying(), null);
      await on.putBack(one);
      assert.equal(on.staying(), "S-1-5-21-5");
      await on.putBack({ step: "", at: "", account: { ...on.account }, task: { ...on.task }, closed: false });
      assert.equal(on.staying(), null);
    });
  });
});

/** The status of an answer on that port. */
function status(port: number, path: string, body?: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const asked = request({ host: "127.0.0.1", port, path, method: body === undefined ? "GET" : "POST", agent: false }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode ?? 0));
    });
    asked.on("error", reject);
    asked.end(body);
  });
}

/** Whether the hooks of the installer have `healthTimeoutMs`, and its value. */
async function hooksOf(run: () => Promise<unknown>): Promise<{ has: boolean; value: unknown }[]> {
  const found: { has: boolean; value: unknown }[] = [];
  const seen = new Set<object>();
  Object.defineProperty(Object.prototype, "posixRoot", {
    configurable: true,
    get(this: Record<string, unknown>) {
      if (Object.hasOwn(this, "windowsMachineRoots") && !seen.has(this)) {
        seen.add(this);
        found.push({ has: Object.hasOwn(this, "healthTimeoutMs"), value: this.healthTimeoutMs });
      }
      return undefined;
    },
  });
  try {
    await run();
  } finally {
    delete (Object.prototype as { posixRoot?: unknown }).posixRoot;
  }
  assert.ok(found.length > 0, "no hooks of the installer were seen");
  return found;
}

describe("the waiting time of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("gives the hooks no healthTimeoutMs at all for \"product\"", async () => {
    await withMachine(async (on) => {
      const fails = () => true;
      assert.deepEqual(await hooksOf(() => on.run(installOf(on), { fails })), [{ has: true, value: 8_000 }]);
      assert.deepEqual(await hooksOf(() => on.run(installOf(on), { fails, healthTimeoutMs: 123 })), [{ has: true, value: 123 }]);
      assert.deepEqual(await hooksOf(() => on.run(installOf(on), { fails, healthTimeoutMs: "product" })), [{ has: false, value: undefined }]);
    });
  });

  it("answers 404 until readyAfterMs has gone by since the program began to live", async () => {
    const on = await windowsInstall({ readyAfterMs: { health: 1_000, panel: 2_000 } });
    const clock = Date.now;
    let now = 1_000_000;
    Date.now = () => now;
    try {
      const health = () => status(on.port, "/healthz");
      const panel = () => status(on.panelPort, "/api/identity", JSON.stringify({ nonce: "n" }));
      on.serve(`VERAX_OPERATOR_PANEL_PORT=${on.panelPort}\n`);
      assert.deepEqual([await health(), await panel()], [404, 404]);
      now += 999;
      assert.equal(await health(), 404);
      now += 1;
      assert.deepEqual([await health(), await panel()], [200, 404]);
      now += 1_000;
      // Without a key of the panel the answer of today is 500.
      assert.deepEqual([await health(), await panel()], [200, 500]);
      const shot = on.picture();
      await on.putBack(shot);
      assert.deepEqual([await health(), await panel()], [404, 404]);
      now += 2_000;
      assert.deepEqual([await health(), await panel()], [200, 500]);
    } finally {
      Date.now = clock;
      await on.close();
    }
  });

  it("gives no healthTimeoutMs in run, typed and ok after wait(\"product\"), and is as before otherwise", async () => {
    const on = await windowsMachine();
    try {
      const install = ["install", "--port", String(on.port), "--no-panel"];
      const empty = on.copy();
      const all = async () => {
        const out: Record<string, unknown> = {};
        for (const name of ["run", "typed", "ok"] as const) {
          await empty();
          out[name] = await hooksOf(() => on[name](...install));
        }
        return out;
      };
      const none = [{ has: false, value: undefined }];
      const today = { run: [{ has: true, value: 60_000 }], typed: [{ has: true, value: 8_000 }], ok: [{ has: true, value: 8_000 }] };
      assert.deepEqual(await all(), today);
      on.wait("product");
      assert.deepEqual(await all(), { run: none, typed: none, ok: none });
      on.before(() => null);
      assert.deepEqual(await all(), { run: none, typed: none, ok: none });
      on.wait(700);
      assert.deepEqual(await all(), { ...today, run: [{ has: true, value: 700 }] });
      on.before();
      assert.deepEqual(await all(), today);
    } finally {
      await on.close();
    }
  });

  it("installs with the product's own waiting time when health answers after 35 seconds", { timeout: 120_000 }, async () => {
    const on = await windowsInstall({ readyAfterMs: { health: 35_000 } });
    try {
      const said = await on.run(installOf(on), { healthTimeoutMs: "product" });
      assert.equal(said.code, 0, said.err);
      assert.match(said.err, /waiting for the body \(30 s\)/);
    } finally {
      await on.close();
    }
  });
});

describe("0.14.0, seen by the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("has q0 until its account is made enabled, and uninstalls while a program stays behind", async () => {
    await withMachine(async (on) => {
      const install = async () => {
        const moments: { account: boolean; safe: Safe }[] = [];
        const said = await on.run(installOf(on), { seen: () => void moments.push({ account: on.account.exists, safe: on.safe() }) });
        assert.equal(said.code, 0, said.err);
        const at = moments.findIndex((one) => one.account && !one.safe.q0);
        assert.ok(at > 0);
        only(moments.slice(0, at).map((one) => one.safe.q0), true);
        for (const { safe } of moments.slice(at)) assert.deepEqual(safe, { q: false, q0: false });
        return moments;
      };
      const first = await install();
      assert.deepEqual(first[0]!.safe, { q: true, q0: true });
      assert.equal(on.account.enabled, true);
      const sid = on.account.sid;
      on.stays();

      let begin: { safe: Safe; staying: string | null } | undefined;
      let later: { safe: Safe; staying: string | null } | undefined;
      const removed: (string | null)[] = [];
      const state = on.state.slice(on.root.length).replaceAll("\\", "/");
      const own = join(on.state, "own");
      writeFileSync(own, "own");
      const ownSeen: (string | null)[] = [];
      on.watch({
        change: (step) => {
          if (step === `rmSync ${state}/own`) ownSeen.push(on.staying());
          else if (step.startsWith(`rmSync ${state}`) || step.startsWith(`rmdirSync ${state}`) || step.startsWith(`unlinkSync ${state}`)) removed.push(on.staying());
          return undefined;
        },
      });
      try {
        let done = false;
        const gone = await overFs(
          "lstatSync",
          (there) => (...args) => {
            if (!done) {
              done = true;
              rmSync(own);
            }
            return there(...args);
          },
          () => uninstalled(on, ["uninstall"], {
            fails: () => ((begin ??= { safe: on.safe(), staying: on.staying() }), false),
            second: { fails: () => ((later ??= { safe: on.safe(), staying: on.staying() }), false) },
          }),
        );
        assert.equal(gone.code, 0, gone.err);
        assert.equal(gone.first?.code, 3010);
        const mine = on.notes.filter((note) => note.op === "rmSync" && note.path === "/data/Verax/state/own");
        assert.deepEqual(mine.map((note) => [note.run, note.q, note.q0]), [[gone.first!.run, false, false]]);
        const inState = on.notes.filter((note) => note.run === gone.run && note.kind === "change" && touches(note, "/data/Verax/state"));
        assert.ok(inState.length > 0);
        only(inState.map((note) => note.q), true);
      } finally {
        on.watch(null);
      }
      assert.deepEqual(begin, { safe: { q: false, q0: false }, staying: sid });
      assert.deepEqual(ownSeen, [sid]);
      assert.deepEqual(later, { safe: { q: true, q0: false }, staying: null });
      assert.ok(removed.length > 0);
      assert.deepEqual([...new Set(removed)], [null]);
      assert.deepEqual([on.account.exists, existsSync(on.state), on.staying()], [false, false, null]);
      assert.equal(existsSync(join(dirname(on.state), "install.json")), true);

      const again = await install();
      const made = again.findIndex((one) => one.account && !one.safe.q0);
      only(again.slice(0, made).map((one) => one.safe.q), true);
      only(again.slice(made).map((one) => one.safe.q), false);
      assert.equal(on.staying(), null);
      on.stays();
      assert.equal(on.staying(), on.account.sid);
      assert.equal(on.safe().q, false);
    });
  });
});

/** The same draws for the same number. */
function drawsOf(seed: number) {
  let at = Math.imul(seed, 0x9e3779b1);
  const next = (): number => {
    at = (at + 0x6d2b79f5) | 0;
    let t = Math.imul(at ^ (at >>> 15), 1 | at);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  return (n: number): number => Math.floor(next() * n);
}

type Told = { account: { sid: number; enabled: boolean } | null; task: { sid: number; enabled: boolean } | null };
/** What a step of a story has left behind. `start`: what a start of the computer found. */
type Left = Told & { step: string; program: boolean; start?: Told };

const isShut = ({ account, task }: Told): boolean => !(account?.enabled ?? false) && !(task?.enabled ?? false);

/** q, read anew from the whole list since its last start. */
function qOf(list: readonly Left[]): boolean {
  let from = list.length - 1;
  while (list[from]!.start === undefined) from -= 1;
  if (!isShut(list[from]!.start!)) return false;
  return list.slice(from).every((one) => isShut(one) && !one.program);
}

describe("stories of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("gives the same q as a second way to get it, over 2,000 stories of 12 steps", { timeout: 300_000 }, async () => {
    const SEED = 141;
    const below = drawsOf(SEED);
    const counts = { madeTrue: 0, notShut: 0, stayed: 0, shutFalse: 0 };
    const kinds = ["make on", "make off", "enable", "disable", "remove", "register", "/DISABLE", "/End", "/Delete", "start task", "enable entry", "on.start", "on.stays", "restart", "fastStartup", "cut", "picture", "put back"] as const;
    type Kind = (typeof kinds)[number];
    const weights: Record<Kind, number> = { "make on": 6, "make off": 2, enable: 3, disable: 8, remove: 1, register: 6, "/DISABLE": 8, "/End": 2, "/Delete": 1, "start task": 4, "enable entry": 2, "on.start": 4, "on.stays": 8, restart: 6, fastStartup: 2, cut: 4, picture: 2, "put back": 2 };
    const bag = kinds.flatMap((kind) => Array<Kind>(weights[kind]).fill(kind));
    const done = new Map<Kind, number>();
    const answers = { true: 0, false: 0 };

    for (let story = 0; story < 2_000; story += 1) {
      const on = await windowsInstall({ panel: false });
      try {
        const files = story % 2 === 0;
        if (files) whole(on);
        type Living = { sid: boolean; ofEntry: boolean } | null;
        type World = { now: Told; software: Told["task"][]; accounts: Told["account"][]; program: Living; staying: boolean; list: Left[] };
        const empty: Told = { account: null, task: null };
        let w: World = { now: empty, software: [null], accounts: [null], program: null, staying: false, list: [{ ...empty, step: "made", program: false, start: empty }] };
        let given = 0;
        let enabledOnce = false;
        const pictures: { shot: Shot; world: World }[] = [];
        const steps: string[] = [];
        const told = () => `seed ${SEED}, story ${story}: ${steps.join(", ")}`;

        const canSignIn = (): boolean => w.now.account !== null && w.now.account.enabled && w.now.account.sid === w.now.task?.sid;
        const boot = (): void => {
          if (w.program === null && w.now.task?.enabled && canSignIn() && files) w.program = { sid: true, ofEntry: true };
        };
        const note = (): void => {
          const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
          if (!same(w.software.at(-1), w.now.task)) w.software.push(w.now.task);
          if (!same(w.accounts.at(-1), w.now.account)) w.accounts.push(w.now.account);
        };
        const can = (kind: Kind): boolean => {
          const { account, task } = w.now;
          switch (kind) {
            case "make on":
            case "make off":
              return account === null;
            case "enable":
              return account !== null && !account.enabled;
            case "disable":
              return account !== null && account.enabled;
            case "remove":
              return account !== null;
            case "register":
              return task === null && account !== null && account.enabled;
            case "/DISABLE":
              return task !== null && task.enabled;
            case "/End":
            case "/Delete":
              return task !== null;
            case "start task":
              return task !== null && task.enabled && canSignIn() && w.program === null;
            case "enable entry":
              return task !== null && !task.enabled;
            case "on.start":
              return true;
            case "on.stays":
              return w.program?.sid === true && !w.staying;
            case "put back":
              return pictures.length > 0;
            default:
              return true;
          }
        };

        for (let n = 0; n < 12; n += 1) {
          let kind = bag[below(bag.length)]!;
          while (!can(kind)) kind = bag[below(bag.length)]!;
          done.set(kind, (done.get(kind) ?? 0) + 1);
          const was = w.now;
          const wasQ = qOf(w.list);
          const wasStaying = w.staying;
          const { account, task } = w.now;
          let name: string = kind;
          let start: Told | undefined;
          const set = (change: Partial<Told>) => void (w.now = { ...w.now, ...change });
          const cold = (s: number, a: number) => {
            w.now = { task: w.software[s]!, account: w.accounts[a]! };
            w.software = [w.now.task];
            w.accounts = [w.now.account];
            w.program = null;
            w.staying = false;
            start = w.now;
            boot();
          };
          switch (kind) {
            case "make on":
            case "make off": {
              const enabled = kind === "make on";
              assert.equal(on.accounts.create({ password: PASSWORD, disabled: !enabled, description: "made" }).status, 0);
              set({ account: { sid: (given += 1), enabled } });
              break;
            }
            case "enable":
              assert.equal(on.accounts.enable().status, 0);
              set({ account: { ...account!, enabled: true } });
              break;
            case "disable":
              assert.equal(on.accounts.disable().status, 0);
              set({ account: { ...account!, enabled: false } });
              break;
            case "remove":
              assert.equal(on.accounts.remove().status, 0);
              set({ account: null });
              break;
            case "register":
              assert.deepEqual(send(on, 22), WENT);
              set({ task: { sid: account!.sid, enabled: true } });
              if (w.program) w.program = { ...w.program, ofEntry: false };
              break;
            case "/DISABLE":
              assert.deepEqual(send(on, 28), WENT);
              set({ task: { ...task!, enabled: false } });
              break;
            case "/End":
              assert.deepEqual(send(on, 27), WENT);
              if (w.program?.ofEntry) w.program = null;
              boot();
              break;
            case "/Delete":
              assert.deepEqual(send(on, 29), WENT);
              set({ task: null });
              if (w.program) w.program = { ...w.program, ofEntry: false };
              break;
            case "start task":
              assert.deepEqual(send(on, 23), WENT);
              w.program = { sid: true, ofEntry: true };
              break;
            case "enable entry":
              on.task.enabled = true;
              set({ task: { ...task!, enabled: true } });
              break;
            case "on.start":
              on.start();
              w.program = { sid: task !== null || account !== null, ofEntry: task !== null };
              break;
            case "on.stays":
              on.stays();
              w.staying = true;
              break;
            case "restart":
              on.power.restart();
              cold(w.software.length - 1, w.accounts.length - 1);
              break;
            case "fastStartup":
              on.power.fastStartup();
              w.software = [w.now.task];
              w.accounts = [w.now.account];
              break;
            case "cut": {
              const software = below(w.software.length);
              const accounts = below(w.accounts.length);
              name = `cut ${software} ${accounts}`;
              on.power.cut({ software, accounts });
              cold(software, accounts);
              break;
            }
            case "picture":
              break;
            case "put back": {
              const which = below(pictures.length);
              name = `put back ${which}`;
              const { shot, world } = pictures[which]!;
              await on.putBack(shot);
              w = { ...world, software: [...world.software], accounts: [...world.accounts], list: [...world.list] };
              break;
            }
          }
          steps.push(name);
          if (kind !== "put back") {
            note();
            w.list.push({ ...w.now, step: name, program: w.program?.sid === true, ...(start ? { start } : {}) });
          }
          if (kind === "picture") pictures.push({ shot: on.picture(), world: { ...w, software: [...w.software], accounts: [...w.accounts], list: [...w.list] } });

          const want = qOf(w.list);
          const got = on.safe().q;
          assert.equal(got, want, told());
          answers[got ? "true" : "false"] += 1;
          if (got) {
            assert.equal(on.program()?.sid ?? null, null, told());
            assert.equal(on.staying(), null, told());
          }
          assert.deepEqual(
            [on.account.exists, on.account.enabled, on.task.there, on.task.there && on.task.enabled, on.program() !== null, on.staying() !== null],
            [w.now.account !== null, w.now.account?.enabled ?? false, w.now.task !== null, w.now.task?.enabled ?? false, w.program !== null, w.staying],
            told(),
          );
          assert.deepEqual(on.power.open(), { software: w.software.length - 1, accounts: w.accounts.length - 1 }, told());

          if (kind === "put back" || kind === "picture") continue;
          if (start) {
            if (!wasQ && got && enabledOnce) counts.madeTrue += 1;
            if (!isShut(start)) counts.notShut += 1;
          } else {
            if ((kind === "disable" || kind === "/DISABLE") && wasStaying && on.staying() !== null) counts.stayed += 1;
            if (!isShut(was) && isShut(w.now) && !wasQ && !got) counts.shutFalse += 1;
          }
          if (kind === "make on" || kind === "enable") enabledOnce = true;
        }
      } finally {
        await on.close();
      }
    }
    console.log(`stories: ${JSON.stringify(counts)}`);
    for (const kind of kinds) assert.ok((done.get(kind) ?? 0) > 0, `${kind} was never done`);
    assert.ok(answers.true > 0 && answers.false > 0);
    for (const [what, count] of Object.entries(counts)) assert.ok(count >= 100, `${what}: ${count}`);
  });
});

const STATE = "/data/Verax/state";
const MARKER = "/data/Verax/install.json";
const LOCKED = "The referenced account is currently locked out and may not be logged on to.\n";

const notesOf = (on: Fake, run: number): Note[] => on.notes.filter((note) => note.run === run);
const panelOf = (on: Fake): string[] => ["install", "--port", String(on.port), "--panel-port", String(on.panelPort)];

/** Every file and directory below `dir`, with its bytes. */
function treeOf(dir: string): Map<string, string> {
  const out = new Map<string, string>();
  if (!existsSync(dir)) return out;
  out.set("", "dir");
  for (const name of readdirSync(dir, { recursive: true, encoding: "utf8" })) {
    const at = join(dir, name);
    out.set(name.replaceAll("\\", "/"), fs.lstatSync(at).isDirectory() ? "dir" : readFileSync(at).toString("base64"));
  }
  return out;
}

/** What is new or has other bytes in `after`. */
const changedIn = (before: Map<string, string>, after: Map<string, string>): string[] => [...after].filter(([name, bytes]) => before.get(name) !== bytes).map(([name]) => name);

/** Notes without what differs from one run to the next. */
const plainNotes = (notes: Note[]): string[] => notes.map(({ kind, op, path, tree, ok }) => `${kind} ${op} ${path?.replace(/\.\d+\.[0-9a-f]+\.tmp$/, ".tmp").replace(/install-tmp-[0-9a-f]{32}/, "install-tmp")} ${tree} ${ok}`);

/** Puts a function of the test over one of `fs` while `body` runs. */
async function overFs<T>(name: string, make: (there: (...args: unknown[]) => unknown) => (...args: unknown[]) => unknown, body: () => Promise<T>): Promise<T> {
  const patched = fs as unknown as Record<string, (...args: unknown[]) => unknown>;
  const there = patched[name]!;
  patched[name] = make(there);
  syncBuiltinESMExports();
  try {
    return await body();
  } finally {
    patched[name] = there;
    syncBuiltinESMExports();
  }
}

/** A run in which the installer calls `truncateSync` below the root and catches the error. */
async function truncating<T>(on: Fake, body: () => Promise<T>): Promise<T> {
  const file = join(on.root, "home", "truncate");
  writeFileSync(file, "abc");
  let caught = 0;
  const got = await overFs(
    "lstatSync",
    (there) => (...args) => {
      if (caught === 0 && String(args[0]).startsWith(on.root)) {
        try {
          fs.truncateSync(file, 0);
        } catch (err) {
          if ((err as Error).message.startsWith(UNLISTED)) caught += 1;
        }
      }
      return there(...args);
    },
    body,
  );
  assert.equal(caught, 1, "truncateSync was not refused in the run");
  return got;
}

describe("the notes of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("notes every file and directory that a real install with the panel makes, and q0 and q until its account is enabled", async () => {
    await withMachine(async (on) => {
      const top = dirname(on.state);
      const before = treeOf(top);
      const said = await on.run(panelOf(on), { terminal: true });
      assert.equal(said.code, 0, said.err);
      assert.equal(said.run, 1);
      const notes = notesOf(on, said.run);
      assert.equal(notes.length, on.notes.length);
      assert.ok(notes.some((note) => note.op === "operator-enroll"));
      const makers = ["mkdirSync", "writeFileSync", "writeSync", "copyFileSync", "symlinkSync", "renameSync to"];
      const made = new Set(notes.filter((note) => note.ok && note.kind === "change" && makers.includes(note.op)).map((note) => note.path));
      const changed = changedIn(before, treeOf(top));
      assert.ok(changed.length > 10);
      const missing = changed.map((name) => (name === "" ? "/data/Verax" : `/data/Verax/${name}`)).filter((path) => !made.has(path));
      assert.deepEqual(missing, []);
      const at = notes.findIndex((note) => note.op === "account-enable");
      assert.ok(at > 0);
      only(notes.slice(0, at).map((note) => note.q0), true);
      only(notes.slice(at + 1).map((note) => note.q0), false);
      only(notes.slice(0, at).map((note) => note.q), true);
      only(notes.slice(at + 1).map((note) => note.q), false);
      const early = notes.slice(0, at).filter((note) => touches(note, STATE));
      assert.ok(early.length > 0);
      assert.ok(early.every((note) => note.q || note.q0));
    });
  });

  it("notes two renames onto install.json and then its owner and rights where a record stands alone, as 0.14.0 does it", async () => {
    await withMachine(async (on) => {
      const first = await on.run(panelOf(on), { terminal: true });
      assert.equal(first.code, 0, first.err);
      const gone = await uninstalled(on, ["uninstall"]);
      assert.equal(gone.code, 0, gone.err);
      assert.deepEqual([on.account.exists, existsSync(on.state), existsSync(join(dirname(on.state), "install.json"))], [false, false, true]);
      const said = await on.run(panelOf(on), { terminal: true });
      assert.equal(said.code, 0, said.err);
      const notes = notesOf(on, said.run);
      const where = (op: string): number[] => notes.flatMap((note, n) => (note.op === op && note.path === MARKER ? [n] : []));
      const renames = where("renameSync to").filter((n) => notes[n]!.ok);
      assert.equal(renames.length, 2);
      for (const op of ["setowner-all", "grant-install-json-read"]) {
        const found = where(op);
        assert.equal(found.length, 1, op);
        assert.equal(notes[found[0]!]!.ok, true, op);
        assert.ok(found[0]! > renames[1]!, op);
      }
    });
  });

  it("notes the removal of the state in a real uninstall of 0.14.0, and q in every note after a restart by hand", async () => {
    await withMachine(async (on) => {
      const shot = await installed(on);
      const removal = (notes: Note[]): Note | undefined => notes.find((note) => note.op === "rmSync" && note.path === STATE && note.tree && note.ok && touches(note, STATE));
      const said = await uninstalled(on, ["uninstall"]);
      assert.equal(said.code, 0, said.err);
      assert.equal(said.first?.code, 3010);
      assert.equal(removal(notesOf(on, said.first!.run)), undefined);
      const notes = notesOf(on, said.run);
      const removed = removal(notes);
      assert.ok(removed);
      assert.deepEqual([removed.q, removed.q0], [true, false]);
      assert.ok(notes.some((note) => note.kind === "tool"));
      assert.deepEqual(notes.filter((note) => note.kind === "tool" && touches(note, STATE)), []);

      // The machine itself still sees work in the state with neither q nor q0.
      await on.putBack(shot);
      let done = false;
      const own = await overFs(
        "lstatSync",
        (there) => (...args) => {
          if (!done) {
            done = true;
            rmSync(on.state, { recursive: true, force: true });
          }
          return there(...args);
        },
        () => on.run(["uninstall"]),
      );
      const seen = removal(notesOf(on, own.run));
      assert.ok(seen);
      assert.deepEqual([seen.q, seen.q0], [false, false]);

      await on.putBack(shot);
      shutBoth(on);
      on.power.restart();
      const again = await uninstalled(on, ["uninstall"]);
      assert.equal(again.code, 0, again.err);
      const later = notesOf(on, again.run);
      assert.ok(removal(later));
      only(later.map((note) => note.q), true);
    });
  });

  it("notes a failed replacing of verax.env over a kept state and what takes it back", async () => {
    await withMachine(async (on) => {
      await installed(on);
      const kept = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(kept.code, 0, kept.err);
      const env = `${STATE}/verax.env`;
      const was = readFileSync(envOf(on), "utf8");
      let neighbour = "";
      let failedAt = -1;
      on.watch({
        write: (step, from) => {
          if (neighbour !== "" || step !== `renameSync ${env}`) return undefined;
          neighbour = from.slice(on.root.length).replaceAll("\\", "/");
          failedAt = on.notes.length;
          return "ENOSPC";
        },
      });
      let said;
      try {
        said = await on.run([...installOf(on), "--force"]);
      } finally {
        on.watch(null);
      }
      assert.notEqual(said.code, 0);
      assert.ok(neighbour.startsWith(`${env}.`), neighbour);
      const before = on.notes.slice(0, failedAt).filter((note) => note.run === said.run);
      const after = on.notes.slice(failedAt).filter((note) => note.run === said.run);
      const wrote = before.findIndex((note) => note.op === "writeFileSync" && note.path === neighbour && note.ok);
      assert.ok(wrote >= 0);
      // The step that watch lets fail does not reach the layer; the looks at its path before it do.
      assert.ok(before.slice(wrote).some((note) => note.path === env && note.kind === "look"));
      assert.ok(!notesOf(on, said.run).some((note) => note.op === "renameSync to" && note.path === env));
      assert.ok(after.some((note) => note.op === "rmSync" && note.path === neighbour && note.ok));
      assert.ok(after.some((note) => note.op === "renameSync to" && note.path === MARKER && note.ok));
      assert.ok(after.some((note) => note.op === "rmSync" && note.path === "/files/Verax" && note.tree && note.ok));
      assert.equal(readFileSync(envOf(on), "utf8"), was);
    });
  });

  it("makes the notes of a tool before fails is asked and writes ok before seen after", async () => {
    await withMachine(async (on) => {
      let from = 0;
      let checked = 0;
      let failure: unknown;
      const check = (body: () => void): void => {
        try {
          body();
        } catch (err) {
          failure ??= err;
        }
      };
      const said = await on.run(installOf(on), {
        seen: (n, when) =>
          check(() => {
            if (when === "before") {
              from = on.notes.length;
              return;
            }
            const made = on.notes.slice(from);
            assert.ok(made.length > 0 && made.every((note) => note.kind === "tool"));
            const want = n === 1 ? false : made[0]!.op === "reparsepoint" ? false : true;
            assert.deepEqual([...new Set(made.map((note) => note.ok))], [want], made[0]!.op);
            checked += 1;
          }),
        fails: (() => {
          let n = -1;
          return () => {
            n += 1;
            check(() => {
              const made = on.notes.slice(from);
              assert.ok(made.length > 0 && made.every((note) => note.kind === "tool" && !note.ok));
            });
            return n === 1;
          };
        })(),
      });
      if (failure !== undefined) throw failure;
      assert.ok(checked > 1, said.err);
    });
  });

  it("gives no note for a call that the machine does not know, nor for on.does()", async () => {
    await withMachine(async (on) => {
      send(on, 10);
      assert.equal(on.notes.length, 0);
      let from = 0;
      let unknownSeen = 0;
      const lengths: number[] = [];
      await forgetting(10, () =>
        rejection(
          on.run(["uninstall"], {
            seen: (_, when) => {
              if (when === "before") {
                from = on.notes.length;
                send(on, 34);
                assert.equal(on.notes.length, from);
              } else if (on.unknown.length > unknownSeen) {
                unknownSeen = on.unknown.length;
                lengths.push(on.notes.length - from);
              }
            },
          }),
        ),
      );
      assert.ok(lengths.length > 0);
      assert.deepEqual([...new Set(lengths)], [0]);
      assert.ok(!on.notes.some((note) => note.op === "whoami" || note.op === "task-query"));
    });
  });

  it("ends a run with the error of a function outside of the table, and what the installer gave back", async () => {
    await withMachine(async (on) => {
      const err = (await truncating(on, () => rejection(on.run(installOf(on))))) as Unlisted;
      assert.equal(err.message, `${UNLISTED}: truncateSync`);
      assert.equal(err.returned, 0);
      assert.equal(on.safe().q0, false);
    });
  });

  it("ends a run whose installer threw with the error of a function outside of the table, without returned", async () => {
    await withMachine(async (on) => {
      const err = (await truncating(on, () => rejection(on.run(installOf(on), { fails: () => { throw new Error("own"); } })))) as Unlisted;
      assert.equal(err.message, `${UNLISTED}: truncateSync`);
      assert.equal(err.returned, undefined);
    });
  });

  it("keeps the errors of an unknown call and of a cut before that of a function outside of the table", async () => {
    await withMachine(async (on) => {
      const start = await installed(on);
      const unknown = await truncating(on, () => forgetting(10, () => rejection(on.run(["uninstall"]))));
      assert.ok(unknown.message.startsWith(UNKNOWN_CALL), unknown.message);
      assert.equal(unknown.cause, undefined);

      await on.putBack(start);
      let events = 0;
      let there = false;
      const event = (): void => {
        events += 1;
        there = on.task.there && existsSync(on.state);
      };
      const off = switchedOff(await truncating(on, () => rejection(on.run(["uninstall"], { cutAt: { call: 1, event } }))));
      assert.equal(off.cause, undefined);
      assert.equal(typeof off.run, "number");
      assert.deepEqual([events, there], [1, true]);

      await on.putBack(start);
      const both = await truncating(on, () => forgetting(10, () => rejection(on.run(["uninstall"], { cutAt: { call: 1, event } }))));
      assert.ok(both.message.startsWith(UNKNOWN_CALL), both.message);
      switchedOff(both.cause);
      assert.equal(events, 2);

      await on.putBack(start);
      const missed = await truncating(on, () => forgetting(10, () => rejection(on.run(["uninstall"], { cutAt: { call: 1000, event } }))));
      assert.ok(missed.message.startsWith(UNKNOWN_CALL), missed.message);
      assert.equal(missed.cause?.message, "call 1000 was not reached");
    });
  });

  it("leaves no note of a call cut before it and one of a call cut after it", async () => {
    await withMachine(async (on) => {
      const empty = on.picture();
      const calls = await callsOf(on, installOf(on));
      const at = calls.findIndex((command) => command.includes("icacls.exe") && command.split("\n")[1] === on.state && command.includes("/grant:r"));
      assert.ok(at > 0);
      for (const [after, want] of [[false, 0], [true, 1]] as const) {
        await on.putBack(empty);
        const off = switchedOff(await rejection(on.run(installOf(on), { cutAt: { call: at, after, event: () => undefined } })));
        const notes = notesOf(on, off.run);
        assert.ok(notes.length > 0);
        assert.equal(notes.filter((note) => note.op === "grant-state" && note.path === STATE).length, want);
        if (after) assert.equal(notes.at(-1)!.op, "grant-state");
      }
    });
  });

  it("gives no note after a cut, although the installer still changes files", async () => {
    await withMachine(async (on) => {
      const empty = on.picture();
      const calls = await callsOf(on, installOf(on));
      const at = calls.findIndex((command) => command.includes("Start-ScheduledTask"));
      assert.ok(at > 0);
      await on.putBack(empty);
      let cutAt = -1;
      let later = 0;
      on.watch({
        change: () => {
          if (cutAt >= 0) later += 1;
          return undefined;
        },
      });
      try {
        switchedOff(
          await rejection(
            on.run(installOf(on), {
              seen: (n) => {
                if (n === at) cutAt = on.notes.length;
              },
              cutAt: { call: at, event: () => undefined },
            }),
          ),
        );
      } finally {
        on.watch(null);
      }
      assert.ok(later > 0);
      assert.equal(on.notes.length, cutAt);
    });
  });

  it("leaves the notes of another run alone at a cut", async () => {
    await withMachine(async (on) => {
      let inner: Promise<{ run: number }> | undefined;
      let atCut = 0;
      const off = switchedOff(
        await rejection(
          on.run(["uninstall"], {
            fails: () => {
              inner ??= on.run(installOf(on), { portFree: async () => (await new Promise((resolve) => setTimeout(resolve, 20)), true), fails: () => true });
              return false;
            },
            seen: (n, when) => {
              if (n === 0 && when === "after") atCut = on.notes.length;
            },
            cutAt: { call: 0, after: true, event: () => undefined },
          }),
        ),
      );
      const said = await inner!;
      assert.notEqual(said.run, off.run);
      const after = on.notes.slice(atCut);
      assert.ok(after.length > 0);
      assert.ok(after.every((note) => note.run === said.run));
    });
  });

  for (const from of ["fails", "portFree"] as const) {
    it(`notes every call once for its own run when a run begins inside of ${from}`, async () => {
      const outerArgv = (on: Fake): string[] => installOf(on);
      const innerArgv = (): string[] => ["uninstall"];
      const files = (notes: Note[]): string[] => plainNotes(notes.filter((note) => note.kind !== "tool"));
      const solo = async (argv: (on: Fake) => string[]): Promise<string[]> => {
        let out: string[] = [];
        await withMachine(async (on) => {
          const said = await on.run(argv(on), { portFree: async () => true, fails: () => true });
          out = files(notesOf(on, said.run));
        });
        return out;
      };
      const [outerWant, innerWant] = [await solo(outerArgv), await solo(innerArgv)];
      await withMachine(async (on) => {
        const matcher = callMatcher(on.root);
        const tools = { outer: [] as string[], inner: [] as string[] };
        const heard = (into: string[], argv: string[], stdin?: string): void => {
          const [known] = matcher.find(argv, stdin, on.account.sid, false);
          into.push(known!.call.name);
        };
        let inner: Promise<Ran> | undefined;
        let firstInner = -1;
        const begin = (): void => {
          if (inner !== undefined) return;
          firstInner = on.notes.length;
          inner = on.run(innerArgv(), { portFree: async () => true, fails: (_, argv, stdin) => (heard(tools.inner, argv, stdin), true) });
        };
        const outer = await on.run(outerArgv(on), {
          portFree: async () => {
            if (from === "portFree" && inner === undefined) {
              begin();
              await inner;
            }
            return true;
          },
          fails: (_, argv, stdin) => {
            heard(tools.outer, argv, stdin);
            if (from === "fails") begin();
            return true;
          },
        });
        const said = await inner!;
        assert.deepEqual([outer.run, said.run], [1, 2]);
        assert.equal(on.notes[firstInner]!.run, 2);
        assert.deepEqual(files(notesOf(on, 1)), outerWant);
        if (from === "fails") {
          assert.equal(said.code, 75, said.err);
          assert.deepEqual(tools.inner, []);
          const innerFiles = files(notesOf(on, 2));
          assert.ok(innerFiles.some((line) => line.includes("verax-command-6f0c1be2a94d7358.lock")));
          assert.equal(innerFiles.at(-1), "change openSync /files/verax-command-6f0c1be2a94d7358.lock false false");
          assert.match(said.err, /^Another verax install or uninstall is running\. Wait until it has ended\.\nRun: /);
        } else {
          assert.deepEqual(files(notesOf(on, 2)), innerWant);
        }
        // The installer keeps the answer of whoami for the process, so the tools are held to what each run called.
        const noted = (run: number): string[] => {
          const out: string[] = [];
          for (const note of notesOf(on, run)) if (note.kind === "tool" && !(note.op === "sddl-batch" && out.at(-1) === "sddl-batch")) out.push(note.op);
          return out;
        };
        assert.deepEqual(noted(1), tools.outer);
        assert.deepEqual(noted(2), tools.inner);
        assert.ok(on.notes.every((note) => note.run === 1 || note.run === 2));
      });
    });
  }

  it("gives each of two runs that are active at once its own q0", async () => {
    await withMachine(async (on) => {
      let inner: Promise<{ run: number }> | undefined;
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      let waiting!: () => void;
      const waits = new Promise<void>((resolve) => (waiting = resolve));
      let both = -1;
      const outer = await on.run(installOf(on), {
        portFree: async () => {
          if (inner === undefined) {
            mkdirSync(on.state, { recursive: true });
            inner = on.run(installOf(on), {
              portFree: async () => {
                waiting();
                await gate;
                return false;
              },
              fails: () => true,
            });
            await waits;
            both = on.notes.length;
          }
          return true;
        },
        fails: () => true,
      });
      const meanwhile = on.notes.slice(both);
      assert.ok(meanwhile.length > 0);
      assert.ok(meanwhile.every((note) => note.run === outer.run));
      only(meanwhile.map((note) => note.q0), true);
      release();
      const said = await inner!;
      const theirs = notesOf(on, said.run);
      assert.ok(theirs.length > 0);
      only(theirs.map((note) => note.q0), false);
    });
  });

  it("has q0 false for a note of a run that has ended", async () => {
    await withMachine(async (on) => {
      let later: (() => void) | undefined;
      const said = await overFs(
        "lstatSync",
        (there) => (...args) => {
          // After the first note the installer is at work.
          if (later === undefined && on.notes.length > 0) later = AsyncResource.bind(() => void existsSync(on.root));
          return there(...args);
        },
        () => on.run(["uninstall"]),
      );
      const before = notesOf(on, said.run);
      only(before.map((note) => note.q0), true);
      later!();
      const last = on.notes.at(-1)!;
      assert.deepEqual([last.run, last.op, last.path, last.q0], [said.run, "existsSync", "/", false]);
    });
  });

  it("asks for no comparison of the hives when it notes", async () => {
    await withMachine(async (on) => {
      let set = false;
      let seenAt = -1;
      on.watch({
        look: () => {
          if (!set) {
            set = true;
            Object.assign(on.account, { exists: true, enabled: true });
            seenAt = on.notes.length;
          }
          return false;
        },
      });
      try {
        await on.run(["uninstall"], { fails: () => true });
      } finally {
        on.watch(null);
      }
      assert.ok(seenAt >= 0);
      assert.equal(on.notes[seenAt]!.q, true);
      assert.equal(on.safe().q, false);
    });
  });

  it("gives no note for the work of the functions of a test", async () => {
    const counted = new Map<string, number>();
    let root = "";
    const work = (name: string): void => {
      counted.set(name, (counted.get(name) ?? 0) + 1);
      writeFileSync(join(root, "home", `${name}.txt`), name);
    };
    const on = await windowsInstall({ answersHealth: () => (work("answersHealth"), true) });
    root = on.root;
    try {
      on.watch({
        look: () => (work("look"), false),
        write: () => (work("write"), undefined),
        change: () => (work("change"), undefined),
        synced: () => work("synced"),
      });
      const said = await on.run(installOf(on), {
        portFree: async () => (work("portFree"), true),
        fails: () => (work("fails"), false),
        seen: () => work("seen"),
      });
      assert.equal(said.code, 0, said.err);
      switchedOff(await rejection(on.run(["uninstall"], { cutAt: { call: 0, event: () => work("event") } })));
      on.watch(null);
      for (const name of ["portFree", "fails", "seen", "event", "answersHealth", "look", "write", "change", "synced"]) {
        assert.ok((counted.get(name) ?? 0) > 0, name);
        assert.equal(readFileSync(join(root, "home", `${name}.txt`), "utf8"), name);
      }
      assert.ok(on.notes.length > 0);
      assert.deepEqual(on.notes.filter((note) => note.path?.startsWith("/home/") && note.path.endsWith(".txt")), []);
      // What the machine itself reads for health and what npm-install stages is not noted.
      assert.ok(!on.notes.some((note) => note.op === "writeFileSync" && note.path?.startsWith("/files/Verax/node_modules/@verax-ai/body/dist/cli.js")));
    } finally {
      await on.close();
    }
  });

  it("gives no note for a step that watch lets fail", async () => {
    await withMachine(async (on) => {
      let stopped = "";
      on.watch({
        change: (step) => {
          if (stopped === "" && step.startsWith("mkdirSync ")) {
            stopped = step.slice("mkdirSync ".length);
            return "EACCES";
          }
          return undefined;
        },
      });
      try {
        await on.run(installOf(on));
      } finally {
        on.watch(null);
      }
      assert.notEqual(stopped, "");
      assert.ok(!on.notes.some((note) => note.op === "mkdirSync" && note.path === stopped));
    });
  });

  it("keeps the notes and the count of runs when a picture is put back", async () => {
    await withMachine(async (on) => {
      const empty = on.picture();
      const one = await on.run(["uninstall"]);
      const had = [...on.notes];
      assert.ok(had.length > 0);
      await on.putBack(empty);
      assert.deepEqual(on.notes, had);
      const two = await on.run(["uninstall"]);
      assert.deepEqual([one.run, two.run], [1, 2]);
      const off = switchedOff(await rejection(on.run(["uninstall"], { cutAt: { call: 0, event: () => undefined } })));
      assert.equal(off.run, 3);
      assert.equal((await on.run(["uninstall"])).run, 4);
    });
  });

  it("ends q0 of a run whose installer throws", async () => {
    await withMachine(async (on) => {
      const own = new Error("the test's own");
      let q0: boolean | undefined;
      const err = await rejection(
        on.run(["install", "--port", String(on.port)], {
          portFree: async () => {
            q0 = on.safe().q0;
            throw own;
          },
        }),
      );
      assert.equal(err, own);
      assert.equal(q0, true);
      assert.equal(on.unknown.length, 0);
      assert.equal(on.safe().q0, false);
    });
  });
});

describe("a locked account of the simulated Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  const refusedLocked = { status: 1, stdout: "", stderr: LOCKED };

  it("is locked by lockOut and unlocked by unlock", async () => {
    await withMachine((on) => {
      assert.throws(() => on.lockOut());
      on.unlock();
      made(on);
      const account = { ...on.account };
      const open = on.power.open();
      on.lockOut();
      assert.deepEqual(on.account, account);
      assert.deepEqual(on.power.open(), open);
      assert.equal(on.picture().locked, on.account.sid);
      assert.deepEqual(send(on, 22), refusedLocked);
      on.unlock();
      on.unlock();
      assert.equal(on.picture().locked, null);
      assert.deepEqual(send(on, 22), WENT);
    });
  });

  it("is the SID that is locked", async () => {
    await withMachine((on) => {
      made(on);
      on.lockOut();
      on.account.sid = "S-1-5-21-77";
      assert.deepEqual(send(on, 22), WENT);
    });
  });

  it("goes with the removal of the account, and a new account is not locked", async () => {
    await withMachine((on) => {
      made(on);
      on.lockOut();
      const sid = on.account.sid;
      assert.equal(on.accounts.remove().status, 0);
      assert.equal(on.picture().locked, null);
      made(on);
      assert.notEqual(on.account.sid, sid);
      assert.deepEqual(send(on, 22), WENT);
    });
  });

  const leaving: [string, (on: Fake) => void][] = [
    ["a new password", (on) => void on.accounts.set({ password: PASSWORD })],
    ["a new description", (on) => void on.accounts.set({ description: "other" })],
    ["disabling and enabling", (on) => (on.accounts.disable(), void on.accounts.enable())],
    ["the update of 0.14.0", (on) => void send(on, 30)],
    ["restart (an assumption)", (on) => on.power.restart()],
    ["fastStartup (an assumption)", (on) => on.power.fastStartup()],
    ["cut (an assumption)", (on) => on.power.cut()],
  ];
  for (const [what, step] of leaving) {
    it(`stays locked after ${what}`, async () => {
      await withMachine((on) => {
        made(on);
        on.lockOut();
        step(on);
        assert.equal(on.picture().locked, on.account.sid);
        assert.deepEqual(send(on, 22), refusedLocked);
      });
    });
  }

  it("is not locked when a cut brings a removed account back", async () => {
    await withMachine((on) => {
      made(on);
      on.power.restart();
      on.lockOut();
      on.accounts.remove();
      on.power.cut({ accounts: 0 });
      assert.equal(on.account.exists, true);
      assert.deepEqual(send(on, 22), WENT);
    });
  });

  it("is in a picture, and a picture without it locks nothing", async () => {
    await withMachine(async (on) => {
      made(on);
      const free = on.picture();
      on.lockOut();
      const locked = on.picture();
      assert.equal(locked.locked, on.account.sid);
      await on.putBack(free);
      assert.equal(on.picture().locked, null);
      await on.putBack(locked);
      assert.deepEqual(send(on, 22), refusedLocked);
      const { locked: _, ...without } = locked;
      await on.putBack(without);
      assert.equal(on.picture().locked, null);
      assert.deepEqual(send(on, 22), WENT);
    });
  });

  it("refuses the registration after the questions of the task and the account and before that of the password", async () => {
    await withMachine((on) => {
      made(on);
      on.lockOut();
      assert.deepEqual(send(on, 22, `${OTHER}\n`), refusedLocked);
      on.accounts.disable();
      assert.match(send(on, 22).stderr ?? "", /currently disabled/);
      on.accounts.enable();
      Object.assign(on.task, { there: true, enabled: true, runs: false });
      assert.equal(send(on, 22).stderr, "HRESULT 0x800700b7,Register-ScheduledTask\n");
      on.task.there = false;
      on.account.exists = false;
      assert.equal(send(on, 22).stderr, "Get-LocalUser : User verax-svc was not found.\n");
      on.account.exists = true;
      assert.deepEqual(send(on, 22), refusedLocked);
      assert.equal(on.task.there, false);
    });
  });

  it("begins no program at a start of the scheduler, a restart or the repetition after /End", async () => {
    await withMachine((on) => {
      whole(on);
      registered(on);
      on.lockOut();
      assert.deepEqual(send(on, 23), WENT);
      assert.equal(on.program(), null);
      on.power.restart();
      assert.equal(on.program(), null);
      assert.deepEqual(send(on, 27), WENT);
      assert.equal(on.program(), null);
      on.unlock();
      send(on, 27);
      assert.notEqual(on.program(), null);
    });
  });

  it("leaves on.start(), on.serve(), a task without a SID and a program that lives as before", async () => {
    await withMachine((on) => {
      ready(on);
      const living = on.program();
      on.lockOut();
      assert.deepEqual(on.program(), living);
      assert.deepEqual(send(on, 23), WENT);
      assert.deepEqual(on.program(), living);
      writeFileSync(envOf(on), "VERAX_ONE=2\n");
      on.start();
      assert.deepEqual([on.program()?.sid, on.serves()], [on.account.sid, "VERAX_ONE=2\n"]);
      on.serve("x");
      assert.equal(on.serves(), "x");
      on.stop();
      Object.assign(on.task, { there: true, enabled: true, runs: false });
      assert.equal(on.task.sid, undefined);
      assert.deepEqual(send(on, 23), WENT);
      assert.equal(on.task.runs, true);
    });
  });

  it("is not known to on.safe()", async () => {
    await withMachine((on) => {
      registered(on);
      on.lockOut();
      on.power.restart();
      assert.deepEqual(on.safe(), { q: false, q0: false });
      on.task.enabled = false;
      on.power.restart();
      assert.equal(on.safe().q, false);
    });
  });

  it("refuses task-register in install --force of 0.14.0 over a kept state", async () => {
    await withMachine(async (on) => {
      await installed(on);
      const kept = await uninstalled(on, ["uninstall", "--keep-state"]);
      assert.equal(kept.code, 0, kept.err);
      const service = () => ({ task: { ...on.task }, program: on.program(), code: existsSync(on.codeDir) });
      const was = { service: service(), state: treeOf(on.state) };
      on.lockOut();
      const said = await on.run(["install", "--force"]);
      const register = notesOf(on, said.run).filter((note) => note.op === "task-register");
      assert.deepEqual(register.map((note) => note.ok), [false]);
      assert.ok(said.err.includes(LOCKED.trim()), said.err);
      // From the registration on the install is not taken back: the code stays, and the account is disabled.
      assert.equal(said.code, 1);
      assert.equal(said.err.includes("It is not taken back."), true, said.err);
      assert.deepEqual(service(), { ...was.service, code: true });
      assert.equal(on.account.enabled, false);
      const now = treeOf(on.state);
      const differ = [...new Set([...was.state.keys(), ...now.keys()])].filter((name) => was.state.get(name) !== now.get(name)).sort();
      assert.deepEqual(differ, ["install-health-nonce", "local-issuer/agent.token", "local-issuer/jwks.json", "local-issuer/key.pem"]);
    });
  });
});
