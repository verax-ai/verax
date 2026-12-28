// The installer runs as root, so a child that is the account that typed writes that account's token. It has nothing but
// Node and gets its program as text. The tests that install without root use a function in its place. Both do the same.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import { USER_TOKEN_WRITER, writeAgentTokenFile } from "../packages/body/src/install.ts";

const home = mkdtempSync(join(tmpdir(), "verax-token-child-"));
after(() => rmSync(home, { recursive: true, force: true }));
let made = 0;
function fresh(): string {
  const dir = join(home, `home-${(made += 1)}`);
  mkdirSync(dir);
  return dir;
}

/** Tells on stdout what the child syncs, by the name that it opened. What cannot be opened or synced fails as it would. */
const WATCH = `data:text/javascript,${encodeURIComponent(`
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const { openSync, fsyncSync } = fs;
const names = new Map();
const directory = openSync(process.execPath, "r");
fs.openSync = (path, flag, mode) => {
  const isDirectory = fs.statSync(path, { throwIfNoEntry: false })?.isDirectory() === true;
  const fd = isDirectory ? openSync(process.execPath, "r") : openSync(path, flag, mode);
  names.set(fd, { path, isDirectory });
  return fd;
};
fs.fsyncSync = (fd) => {
  const { path, isDirectory } = names.get(fd);
  console.log(path + (isDirectory ? "" : ": " + fs.readFileSync(path, "utf8")));
  const code = path === process.env.FAILS_AT ? process.env.FAILS_WITH : undefined;
  if (code) throw Object.assign(new Error(code + ": the disk"), { code });
  if (!isDirectory) fsyncSync(fd);
};
syncBuiltinESMExports();
`)}`;

function child(dir: string, file: string, token: string, env: Record<string, string> = {}): { status: number | null; stderr: string; synced: string[] } {
  const ran = spawnSync(process.execPath, ["--import", WATCH, "--input-type=module", "-e", USER_TOKEN_WRITER], {
    input: token,
    encoding: "utf8",
    windowsHide: true,
    env: { ...process.env, NODE_OPTIONS: "", VERAX_TOKEN_DIR: dir, VERAX_TOKEN_PATH: file, ...env },
  });
  return { status: ran.status, stderr: ran.stderr.trim(), synced: ran.stdout.split("\n").filter((line) => line !== "") };
}

/** How the home of the account is found, and whether the token gets there. */
const FOUND: { what: string; make: (dir: string, file: string) => void; written: boolean }[] = [
  { what: "an account without the directory", make: () => {}, written: true },
  { what: "an account with an old token", make: (dir, file) => (mkdirSync(dir), writeFileSync(file, "an older and longer token")), written: true },
  { what: "a file in the place of the directory", make: (dir) => writeFileSync(dir, "mine"), written: false },
  {
    what: "a link in the place of the directory",
    make: (dir) => {
      mkdirSync(`${dir}-real`);
      symlinkSync(`${dir}-real`, dir, "junction");
    },
    written: false,
  },
  { what: "a directory in the place of the token", make: (dir, file) => mkdirSync(join(file, "mine"), { recursive: true }), written: false },
];

describe("the child that writes the token of an account", () => {
  for (const { what, make, written } of FOUND) {
    it(`does what the function in its place does: ${what}`, () => {
      const said = [true, false].map((asChild) => {
        const dir = join(fresh(), ".verax");
        const file = join(dir, "agent.token");
        make(dir, file);
        const before = statSync(file, { throwIfNoEntry: false })?.isFile() ? "" : undefined;
        const ran = asChild ? child(dir, file, "the token") : writeAgentTokenFile(dir, file, "the token");
        const ok = "status" in ran ? ran.status === 0 : ran.ok;
        const why = "status" in ran ? ran.stderr : ran.ok ? "" : ran.error;
        const holds = statSync(file, { throwIfNoEntry: false })?.isFile() ? readFileSync(file, "utf8") : before;
        return { ok, why: why.replaceAll(dir, "<dir>"), holds };
      });
      assert.deepEqual(said[0], said[1]);
      assert.equal(said[0]!.ok, written, said[0]!.why);
      assert.equal(said[0]!.holds, written ? "the token" : undefined);
    });
  }

  it("ends once the token, its name and the directory are on the disk", () => {
    const above = fresh();
    const dir = join(above, ".verax");
    const file = join(dir, "agent.token");
    const { status, stderr, synced } = child(dir, file, "the token");
    assert.equal(status, 0, stderr);
    assert.deepEqual(synced, [`${file}: the token`, dir, above]);
  });

  it("fails with a disk that failed, and not where a directory cannot be synced", () => {
    for (const [at, code, status] of [["file", "EIO", 1], ["dir", "EIO", 1], ["above", "EIO", 1], ["dir", "EINVAL", 0], ["above", "EACCES", 0]] as const) {
      const above = fresh();
      const dir = join(above, ".verax");
      const file = join(dir, "agent.token");
      const ran = child(dir, file, "the token", { FAILS_AT: { file, dir, above }[at], FAILS_WITH: code });
      assert.equal(ran.status, status, `${at} ${code}: ${ran.stderr}`);
      if (status === 1) assert.match(ran.stderr, /EIO: the disk/);
      else assert.equal(existsSync(file), true);
    }
  });
});
