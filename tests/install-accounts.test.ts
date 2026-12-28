// The account of the service in every state that a machine can have it in: whether it is there, whose it is, whether a record
// names it, and whether the question about it gets an answer. An install takes one that the record names or makes both the
// account and its group. Of all others it says which command helps, and changes nothing. No command deletes what is not ours.
import { strict as assert } from "node:assert";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { describe, it } from "node:test";

import { systemToolName, type ExecResult } from "../packages/body/src/install.ts";
import { installed, machine, standInNode, type Run } from "./install-machine.ts";

type Installed = Awaited<ReturnType<typeof installed>>;
type Kind = "user" | "group";
/** `half`: macOS makes a record first and gives it its number after that, and the install was stopped in between. */
type State = "none" | "ours" | "other" | "half";

const REFUSED: ExecResult = { status: 1, stdout: "", stderr: "not now\n" };
/** `getent` where it cannot read the accounts: the number that it has for a name which is not there, and no word. */
const SILENT: ExecResult = { status: 2, stdout: "", stderr: "" };
/** It read root, and then no more. */
const CUT: ExecResult = { status: 1, stdout: "root:x:0:0:root:/root:/bin/bash\n", stderr: "" };
const OTHER = "777";

const words = (line: string): string[] => (line.match(/'[^']*'|\S+/g) ?? []).map((word) => word.replaceAll("'", ""));
/** The commands that a refusal names, as a shell takes them. */
const named = ({ err }: Run): string[][] =>
  / If it is left from an install[^,]*, run (.+), then the same command/.exec(err)?.[1]?.split(", then ").map(words) ?? [];
/** The commands of an install that failed and names what it leaves. */
const leaves = ({ err }: Run): { name: string; typed: string[] }[] =>
  [...err.matchAll(/^(.+) stays\. If it is left from this install, delete it before the next one: (.+)$/gm)].map(([, name = "", line = ""]) => ({ name, typed: words(line) }));

const recorded = (on: Installed): unknown[] => {
  const { createdUser, createdGroup, accountUid, accountGid } = JSON.parse(readFileSync(on.marker, "utf8")) as Record<string, unknown>;
  return [createdUser, createdGroup, String(accountUid), String(accountGid)];
};

for (const platform of ["linux", "darwin"] as const) {
  const mac = platform === "darwin";
  const asks = mac ? /dscl \. -(?:read|list) \/(?:Users|Groups)/ : /getent (?:passwd|group) (?:.* )?verax\b/;
  const ofAccount = (step: string): boolean => asks.test(step) && !step.includes("NFSHomeDirectory");

  describe(`${platform}: whose the account is`, () => {
    const onMachine = (name: string, body: (on: Installed) => Promise<void>): void => {
      it(name, async (t) => {
        const node = standInNode();
        if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
        const on = await installed(platform, node);
        try {
          await body(on);
        } finally {
          on.close();
        }
      });
    };

    /** After `--keep-state`: the service and the code are gone, the state, the account and the record are there. */
    const everyState = async (on: Installed, each: (state: { user: State; group: State; record: boolean }, what: string) => Promise<void>): Promise<number> => {
      await on.ok("uninstall", "--keep-state");
      const { uid, gid } = on.has();
      const back = on.copy();
      const states: State[] = ["none", "ours", "other", ...(mac ? (["half"] as const) : [])];
      let count = 0;
      for (const user of states) {
        for (const group of states) {
          for (const record of [true, false]) {
            const there = (state: State): boolean => state === "ours" || state === "other";
            on.setAccount({ user: there(user), group: there(group), uid: user === "other" ? OTHER : uid, gid: group === "other" ? OTHER : gid, first: gid });
            if (user === "half") on.tool(["dscl", ".", "-create", "/Users/_verax"]);
            if (group === "half") on.tool(["dscl", ".", "-create", "/Groups/_verax"]);
            if (!record) rmSync(on.kept);
            // Its files would be those of a number without a name. That refusal has a test of its own.
            if (user !== "ours") on.giveToRoot();
            await each({ user, group, record }, `user ${user}, group ${group}, ${record ? "with" : "without"} a record`);
            count += 1;
            back();
          }
        }
      }
      return count;
    };

    onMachine("an install takes the account of the record or makes both, and names the way out of everything else", async (on) => {
      const install = ["install", "--force", "--port", String(on.port), "--no-panel"];
      let refused = 0;
      const count = await everyState(on, async ({ user, group, record }, what) => {
        const none = [user, group].every((state) => state === "none" || state === "half");
        const ours = record && user === "ours" && group === "ours";
        const was = on.digest();
        const had = JSON.stringify(on.has());
        let said = await on.run(...install);
        const told = [what, said.err];
        if (!none && !ours) {
          refused += 1;
          assert.deepEqual([said.code, on.digest() === was, JSON.stringify(on.has())], [78, true, had], what + said.err);
          // What it says of the account is so whether there is a record or not.
          assert.doesNotMatch(said.err, /not created by verax install/, what);
        } else assert.equal(said.code, 0, what + said.err);
        for (let round = 0; said.code !== 0 && round < 3; round += 1) {
          const commands = named(said);
          assert.notEqual(commands.length, 0, told.join("\n"));
          for (const typed of commands) {
            const ran = on.tool(typed);
            assert.equal(ran.status, 0, `${what}: ${typed.join(" ")}: ${ran.stderr}`);
          }
          said = await on.run(...install);
          told.push(said.err);
        }
        assert.equal(said.code, 0, told.join("\n"));
        for (const time of ["the install", "the upgrade after it"]) {
          const { user: haveUser, group: haveGroup, uid, gid, first = gid } = on.has();
          assert.deepEqual([haveUser, haveGroup, first, on.running()], [true, true, gid, true], `${what}, ${time}`);
          assert.deepEqual(recorded(on), [true, true, uid, gid], `${what}, ${time}`);
          if (time !== "the install") break;
          await on.ok("uninstall", "--keep-state");
          await on.ok(...install);
        }
      });
      assert.deepEqual([count, refused], mac ? [32, 23] : [18, 15]);
    });

    onMachine("an uninstall deletes the account of the record and nobody else's", async (on) => {
      await everyState(on, async ({ user, group, record }, what) => {
        const { uid, gid } = on.has();
        const said = await on.run("uninstall");
        const after = on.has();
        const stays = (state: State): boolean => state === "other" || state === "half" || (state === "ours" && !record);
        assert.deepEqual([after.user, stays(user) && after.uid === uid], [stays(user), stays(user)], `${what}: ${said.err}${said.out}`);
        // Linux deletes no group that is the first one of an account.
        const held = !mac && user === "other" && group === "ours";
        assert.deepEqual([after.group, (stays(group) || held) && after.gid === gid], [stays(group) || held, stays(group) || held], `${what}: ${said.err}${said.out}`);
        // It is done in one go, but for a group that Linux does not give away.
        assert.deepEqual([existsSync(on.state), said.code === 0, existsSync(on.kept)], [false, !(held && record), held && record], `${what}: ${said.err}`);
      });
    });

    for (const [how, answer] of [["a tool that fails", REFUSED], ...(mac ? [] : [["one that says nothing", SILENT], ["one that ends early", CUT]] as const)] as const) {
      onMachine(`without an answer nothing is said of whose it is, and nothing changes: ${how}`, async (on) => {
        const install = ["install", "--force", "--port", String(on.port), "--no-panel"];
        // All that is asked, or only what is asked of the user.
        const ofUser = mac ? /dscl \. -(?:read|list) \/Users/ : /getent passwd /;
        await everyState(on, async ({ user, record }, what) => {
          const was = on.digest();
          const had = JSON.stringify(on.has());
          const unanswered = (only: RegExp): void => on.before((step) => (ofAccount(step) && only.test(step) ? answer : null));
          for (const only of [/./, ofUser]) {
            unanswered(only);
            const said = await on.run(...install);
            assert.deepEqual([said.code, on.digest() === was, JSON.stringify(on.has())], [78, true, had], `${what}: ${said.err}`);
            assert.match(said.err, /could not be read, so it is not known whose it is\. Run the same command again\n$/, what);
          }
          for (const only of [ofUser, /./]) {
            unanswered(only);
            const gone = await on.run("uninstall");
            // Without a record both stay anyway, and what was answered is named.
            assert.equal(JSON.stringify(on.has()), had, `${what}: ${gone.err}`);
            // The record stays with the account, and the command that goes on from there is told.
            assert.equal(existsSync(on.kept), record, `${what}: ${gone.err}`);
            assert.match(gone.err, /run verax uninstall again\n/, what);
            assert.equal(gone.code, record ? 1 : 0, `${what}: ${gone.err}`);
          }
          on.before();
          if (record && user === "ours") {
            await on.ok("uninstall");
            assert.equal(on.has().user, false, what);
          }
        });
      });
    }

    onMachine("a record of an older release, without the numbers, is enough only for an account that is whole", async (on) => {
      const install = ["install", "--force", "--port", String(on.port), "--no-panel"];
      await on.ok("uninstall", "--keep-state");
      const { accountUid, accountGid, ...older } = JSON.parse(readFileSync(on.kept, "utf8")) as Record<string, unknown>;
      assert.deepEqual([String(accountUid), String(accountGid)], [on.has().uid, on.has().gid]);
      writeFileSync(on.kept, `${JSON.stringify(older, null, 2)}\n`);
      const back = on.copy();
      const { gid } = on.has();
      for (const lacks of [{ group: false, first: gid }, ...(mac ? [{ first: OTHER }] : [])]) {
        on.setAccount(lacks);
        const was = on.digest();
        const said = await on.run(...install);
        assert.deepEqual([said.code, on.digest() === was, on.has().user], [78, true, true], `${JSON.stringify(lacks)}: ${said.err}`);
        back();
      }
      await on.ok(...install);
      const { uid } = on.has();
      assert.deepEqual(recorded(on), [true, true, uid, gid]);
    });

    for (const [what, ours] of [["the account", "user"], ["its group", "group"]] as const) {
      if (!mac && ours === "group") continue;
      it(`a step that makes ${what} and says that it failed leaves nothing unsaid`, async (t) => {
        const node = standInNode();
        if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
        const on = await machine(platform, node, false);
        try {
          const install = ["install", "--port", String(on.port), "--no-panel"];
          const makes = mac ? new RegExp(`dscl \\. -create /${ours === "user" ? "Users" : "Groups"}/_verax$`) : /\/useradd .* verax$/;
          for (const did of [true, false]) {
            on.before((step, argv) => {
              if (argv === undefined || !makes.test(step)) return null;
              if (did) on.tool(argv);
              return REFUSED;
            });
            const said = await on.run(...install);
            on.before();
            const names = leaves(said);
            const kinds: Kind[] = !did ? [] : mac ? [ours] : ["user", "group"];
            assert.equal(said.code, 1, said.err);
            assert.deepEqual(names.map(({ name }) => name.replace("account ", "user ").split(" ")[0]), kinds, said.err);
            for (const { typed } of names) assert.equal(on.tool(typed).status, 0, typed.join(" "));
            assert.deepEqual([on.has().user, on.has().group], [false, false], said.err);
          }
          await on.ok(...install);
        } finally {
          on.close();
        }
      });
    }
  });
}

describe("linux: the numbers of a new account", () => {
  it("an install whose account gives no number ends before it writes a record", async (t) => {
    const node = standInNode();
    if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
    const on = await machine("linux", node, false);
    try {
      const install = ["install", "--port", String(on.port), "--no-panel"];
      for (const [kind, answer] of [["passwd", REFUSED], ["group", REFUSED], ["passwd", SILENT], ["group", SILENT]] as const) {
        let made = false;
        on.before((step) => {
          made ||= systemToolName(step.split(" ")[0] ?? "") === "useradd";
          if (made && existsSync(on.marker)) return assert.fail("a record without the numbers");
          return made && step.includes(`getent ${kind} `) && existsSync(on.code) ? answer : null;
        });
        const said = await on.run(...install);
        on.before();
        assert.equal(said.code, 1, said.err);
        assert.match(said.err, /the numbers of the account verax could not be read/);
        for (const { typed } of leaves(said)) on.tool(typed);
        assert.deepEqual([on.has().user, on.has().group, existsSync(on.code), existsSync(on.state)], [false, false, false, false], said.err);
      }
      // One that comes late is taken: the question is asked again before the record.
      let asked = 0;
      let made = false;
      on.before((step) => {
        made ||= systemToolName(step.split(" ")[0] ?? "") === "useradd";
        return made && step.includes("getent passwd ") && (asked += 1) === 1 ? REFUSED : null;
      });
      await on.ok(...install);
      on.before();
      const { accountUid, accountGid } = JSON.parse(readFileSync(on.marker, "utf8")) as Record<string, unknown>;
      assert.deepEqual([asked > 1, String(accountUid), String(accountGid)], [true, on.has().uid, on.has().gid]);
    } finally {
      on.close();
    }
  });
});

describe("darwin: an account of a directory service", () => {
  it("is named before anything changes, with no command that deletes it", async (t) => {
    const node = standInNode();
    if (node === undefined) return t.skip("no root-owned binary to stand in for Node");
    const on = await machine("darwin", node, false);
    try {
      const install = ["install", "--port", String(on.port), "--no-panel"];
      on.serveAccount(true);
      const was = on.digest();
      const said = await on.run(...install);
      assert.deepEqual([said.code, on.digest() === was, on.has().user, on.has().group], [78, true, false, false], said.err);
      assert.match(said.err, /_verax from a directory service/);
      assert.doesNotMatch(said.err, /delete/);
      on.serveAccount(false);
      await on.ok(...install);
      // One of our own is asked for in the lists of this Mac, whatever else has its name.
      on.serveAccount(true);
      await on.ok("uninstall", "--keep-state");
      await on.ok(...install, "--force");
    } finally {
      on.close();
    }
  });
});
