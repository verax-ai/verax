import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import os, { tmpdir, userInfo } from "node:os";
import { basename, dirname, join } from "node:path";
import { after, describe, it, type TestContext } from "node:test";

import { runCanary } from "../packages/body/src/canary-cli.ts";
import { runHalt } from "../packages/body/src/halt.ts";
import { allowsOnlyWin32, stateDirOfWin32 } from "../packages/body/src/install.ts";
import { actAsOwner, invokedBy, type AccountSys } from "../packages/body/src/state-owner.ts";
import { runWatch } from "../packages/body/src/watch.ts";

const made: string[] = [];
const temp = (): string => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "verax-owner-")));
  made.push(dir);
  return dir;
};
after(() => {
  for (const dir of made) rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

type Owner = { uid: number; gid: number; isDirectory?: boolean };

/** Root on Linux, over a disk whose owners are the ones named here. */
function root(owners: Record<string, Owner>, stuck?: "setgroups" | "setuid" | "silent", named?: number[]): { sys: AccountSys; calls: string[] } {
  const calls: string[] = [];
  let uid = 0;
  let gid = 0;
  const step = (name: string, value: string): void => {
    if (stuck === name) throw new Error("EPERM");
    calls.push(`${name} ${value}`);
  };
  return {
    calls,
    sys: {
      platform: "linux",
      getuid: () => uid,
      getgid: () => gid,
      setgroups: (groups) => step("setgroups", groups.join()),
      // The system looks the account up by its number, and fails for one it has no name for.
      ...(named
        ? {
            initgroups: (of: number, extra: number) => {
              if (!named.includes(of)) throw Object.assign(new Error("unknown"), { code: "ERR_UNKNOWN_CREDENTIAL" });
              step("initgroups", `${of} ${extra}`);
            },
          }
        : {}),
      setgid: (next) => (step("setgid", String(next)), (gid = next), undefined),
      setuid: (next) => (step("setuid", String(next)), stuck === "silent" ? undefined : (uid = next), undefined),
      look: (path) => {
        const owner = owners[basename(path)];
        return owner ? { uid: owner.uid, gid: owner.gid, isDirectory: owner.isDirectory ?? false } : null;
      },
    },
  };
}

const service = { uid: 998, gid: 997, isDirectory: true };

describe("a command in a state directory of another account", () => {
  it("root becomes the owner before it writes: groups, group, user", () => {
    const dir = temp();
    const as = root({ [basename(dir)]: service, "decisions.jsonl": { uid: 998, gid: 997 } });
    assert.equal(actAsOwner(dir, as.sys), null);
    assert.deepEqual(as.calls, ["setgroups 997", "setgid 997", "setuid 998"]);
  });

  it("takes every group of the account, and the one group where the system has no name for it", () => {
    const dir = temp();
    const known = root({ [basename(dir)]: service }, undefined, [998]);
    assert.equal(actAsOwner(dir, known.sys), null);
    assert.deepEqual(known.calls, ["initgroups 998 997", "setgid 997", "setuid 998"]);
    const nameless = root({ [basename(dir)]: service }, undefined, [1]);
    assert.equal(actAsOwner(dir, nameless.sys), null);
    assert.deepEqual(nameless.calls, ["setgroups 997", "setgid 997", "setuid 998"]);
  });

  it("goes no further when the groups cannot be set, for whatever reason but a missing name", () => {
    const dir = temp();
    const as = root({ [basename(dir)]: service });
    as.sys.initgroups = () => {
      throw Object.assign(new Error("not permitted"), { code: "EPERM" });
    };
    assert.equal(actAsOwner(dir, as.sys), "cannot-change-account");
    assert.deepEqual(as.calls, []);
  });

  it("keeps no part of root when the directory's group is root's", () => {
    const dir = temp();
    const as = root({ [basename(dir)]: { ...service, gid: 0 } });
    assert.equal(actAsOwner(dir, as.sys), null);
    assert.deepEqual(as.calls, ["setgroups 65534", "setgid 65534", "setuid 998"]);
  });

  it("looks at the directory a link leads to", () => {
    const dir = temp();
    const link = join(temp(), "link");
    symlinkSync(dir, link, "junction");
    const as = root({ [basename(dir)]: service, link: { uid: 0, gid: 0 } });
    assert.equal(actAsOwner(link, as.sys), null);
    assert.equal(as.calls.at(-1), "setuid 998");
  });

  it("nothing in the directory keeps root, whose owner decides what is there; only the person who types does", (t: TestContext) => {
    const dir = temp();
    for (const name of ["decisions.jsonl", "starts.jsonl"]) writeFileSync(join(dir, name), "");
    const roots = { uid: 0, gid: 0 };
    const owners = { [basename(dir)]: service, "decisions.jsonl": roots, "starts.jsonl": roots };
    const as = root(owners);
    assert.equal(actAsOwner(dir, as.sys), null);
    assert.equal(as.calls.at(-1), "setuid 998");

    t.after(() => delete process.env.VERAX_ROOT_BODY);
    process.env.VERAX_ROOT_BODY = "1";
    const told = root(owners);
    assert.equal(actAsOwner(dir, told.sys), null);
    assert.deepEqual(told.calls, []);
  });

  it("changes nothing in a directory of root's, for anyone else, on Windows and where nothing is", () => {
    const dir = temp();
    const name = basename(dir);
    for (const owners of [
      { [name]: { ...service, uid: 0 } },
      { [name]: { ...service, isDirectory: false } },
    ]) {
      const as = root(owners);
      assert.equal(actAsOwner(dir, as.sys), null);
      assert.deepEqual(as.calls, [], JSON.stringify(owners));
    }
    const as = root({ [name]: service });
    assert.equal(actAsOwner(dir, { ...as.sys, getuid: () => 1000 }), null);
    assert.equal(actAsOwner(dir, { ...as.sys, platform: "win32" }), null);
    assert.equal(actAsOwner(join(dir, "nothing"), as.sys), null);
    assert.deepEqual(as.calls, []);
    assert.equal(existsSync(join(dir, "nothing")), false);
  });

  it("says so when the account does not change", () => {
    const dir = temp();
    assert.equal(actAsOwner(dir, root({ [basename(dir)]: service }, "setgroups").sys), "cannot-change-account");
    assert.equal(actAsOwner(dir, root({ [basename(dir)]: service }, "setuid").sys), "cannot-change-account");
    assert.equal(actAsOwner(dir, root({ [basename(dir)]: service }, "silent").sys), "account-did-not-change");
  });

  it("the record names the account that typed the command", () => {
    assert.equal(invokedBy(), userInfo().username);
  });

  it("and still names it after the command became the owner", async (t: TestContext) => {
    const dir = temp();
    const as = root({ [basename(dir)]: service });
    const real = userInfo();
    const seen = t.mock.method(os, "userInfo", () => ({ ...real, username: as.sys.getuid?.() === 0 ? "root" : "verax-svc" }));
    syncBuiltinESMExports();
    t.after(() => {
      seen.mock.restore();
      syncBuiltinESMExports();
    });
    // A module of its own: the one above has already been asked.
    const fresh = (await import(`../packages/body/src/state-owner.ts?${basename(dir)}`)) as { actAsOwner: typeof actAsOwner; invokedBy: typeof invokedBy };
    assert.equal(fresh.actAsOwner(dir, as.sys), null);
    assert.equal(userInfo().username, "verax-svc");
    assert.equal(fresh.invokedBy(), "root");
  });
});

describe("a stop whose history line cannot be written", () => {
  // A directory at the name of the history file: the switch is written, the line after it is not.
  const blocked = (): string => {
    const dir = temp();
    writeFileSync(join(dir, "decisions.jsonl"), "");
    mkdirSync(join(dir, "halt-history.jsonl"));
    return dir;
  };

  it("verax halt says halted, and ends with 1", () => {
    const dir = blocked();
    let said = "";
    assert.equal(runHalt(dir, (s) => (said += s)), 1);
    assert.match(said, /^halted, but halt-history\.jsonl may have no line for it: E/);
    assert.equal(existsSync(join(dir, "halted")), true);
  });

  it("verax watch says halted", async () => {
    const dir = blocked();
    let out = "";
    let err = "";
    const code = await runWatch([dir, "--once"], { stdout: { write: (s: string) => (out += s) }, stderr: { write: (s: string) => (err += s) } });
    assert.equal(code, 3);
    assert.equal((JSON.parse(out) as { actionResult: string }).actionResult, "halted");
    assert.match(err, /^verax-watch: E/);
  });
});

describe("the canary file on Windows", () => {
  const icacls = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "icacls.exe");
  // LOCAL SERVICE stands in for the service's account.
  const accounts = ["*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-19:(OI)(CI)M"];

  async function listAfterAdd(args: string[]): Promise<string> {
    const dir = temp();
    const mine = /S-1-[0-9-]+/.exec(spawnSync(join(dirname(icacls), "whoami.exe"), ["/user"], { encoding: "utf8" }).stdout)?.[0];
    assert.ok(mine);
    const set = spawnSync(icacls, [dir, ...args, `*${mine}:(OI)(CI)F`], { encoding: "utf8" });
    assert.equal(set.status, 0, set.stderr);
    let out = "";
    let err = "";
    assert.equal(await runCanary(["add", "--state", dir], { write: (s: string) => (out += s) }, { write: (s: string) => (err += s) }, {}), 0, err);
    assert.match(out, /^cny_/);
    const saved = join(temp(), "acl.txt");
    assert.equal(spawnSync(icacls, [join(dir, "canaries.json"), "/save", saved], { encoding: "utf8" }).status, 0);
    return readFileSync(saved, "utf16le");
  }

  it("is the owner's alone in every directory but an installed service's", async (t: TestContext) => {
    if (process.platform !== "win32") return t.skip("Windows access lists");
    for (const args of [["/grant", ...accounts], ["/inheritance:r", "/grant:r", ...accounts]]) {
      const list = await listAfterAdd(args);
      assert.match(list, /D:P/);
      assert.doesNotMatch(list, /;;;(LS|WD|AU|BU|IU)\)/);
    }
  });

  it("an unanswered question about the directory is not an answer", () => {
    const service = "S-1-5-21-1-2-3-1001";
    const mine = "S-1-5-21-1-2-3-1002";
    const dir = "C:\\state";
    const list = `O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;${service})(A;OICI;FA;;;${mine})`;
    const windows = (over: Partial<Record<"list" | "service" | "mine", string | null>>) => {
      const said = { list, service, mine, ...over };
      return stateDirOfWin32(dir, (argv) => {
        const line = argv.join(" ");
        const answer = /Get-LocalUser/.test(line) ? said.service : /whoami/i.test(line) ? said.mine : said.list && JSON.stringify({ [dir]: said.list });
        return answer === null ? { status: 1, stdout: "", stderr: "no answer" } : { status: 0, stdout: `${answer}\r\n`, stderr: "" };
      });
    };
    assert.equal(windows({}), "service");
    assert.equal(windows({ service: "none" }), "own");
    assert.equal(windows({ list: list.replace("PAI", "AI") }), "own");
    for (const silent of [{ list: null }, { service: null }, { service: "" }, { mine: null }]) {
      assert.equal(windows(silent), "unknown", JSON.stringify(silent));
    }
  });

  it("add and remove change nothing while Windows does not say whose directory it is", async (t: TestContext) => {
    if (process.platform !== "win32") return t.skip("Windows access lists");
    const dir = temp();
    const canary = async (args: string[], whose: "own" | "unknown") => {
      let said = "";
      const write = (s: string) => (said += s);
      return { code: await runCanary(args, { write }, { write }, {}, () => whose), said };
    };
    const unread = { code: 1, said: "canary: could not read who may use the state directory; nothing was changed\n" };
    assert.deepEqual(await canary(["add", "--state", dir], "unknown"), unread);
    assert.deepEqual(readdirSync(dir), []);
    const added = await canary(["add", "--state", dir], "own");
    assert.equal(added.code, 0, added.said);
    const before = readFileSync(join(dir, "canaries.json"), "utf8");
    assert.deepEqual(await canary(["remove", "--state", dir, added.said.split("\n")[0]!], "unknown"), unread);
    assert.equal(readFileSync(join(dir, "canaries.json"), "utf8"), before);
  });

  it("a list counts as the service's only when each entry is a plain one for an account that belongs there", () => {
    const service = "S-1-5-21-1-2-3-1001";
    const allowed = new Set(["S-1-5-18", "S-1-5-32-544", service]);
    const own = `(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;${service})`;
    assert.equal(allowsOnlyWin32(`O:BAG:SYD:PAI${own}`, allowed), true);
    assert.equal(allowsOnlyWin32(`O:BAG:SYD:AI${own}`, allowed), false, "the parent's list");
    assert.equal(allowsOnlyWin32("O:BAG:SYD:PAI", allowed), false, "no entry");
    assert.equal(allowsOnlyWin32("O:BAG:SY", allowed), false, "no list");
    for (const more of ["(A;;FR;;;WD)", "(A;;FR;;;AU)", "(A;;FR;;;S-1-5-21-1-2-3-1002)", '(XA;;FX;;;WD;(@User.Title=="x"))', `(XA;;FX;;;${service};(@User.Title=="x"))`, "(D;;FR;;;SY)", "(A;;FR;;;SY", "x"]) {
      assert.equal(allowsOnlyWin32(`O:BAG:SYD:PAI${own}${more}`, allowed), false, more);
    }
  });
});
