import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import fs, { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { createLocalJWKSet, exportJWK, importPKCS8, jwtVerify, type JSONWebKeySet } from "jose";

import { asBefore, type Changed, putBackChanged, replaceNoted } from "../packages/body/src/atomic-write.ts";
import { readEnvFile } from "../packages/body/src/env-upgrade.ts";
import { readOperatorDoor } from "../packages/body/src/config.ts";
import { runInitLocal } from "../packages/body/src/init-local.ts";
import { type Kind, LEFT, moments } from "../packages/proxy/tests/power-cut.ts";
import { refusedAsElevated } from "./elevated-refusal.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages", "body", "src", "cli.ts");

function run(args: string[]): { status: number; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, ["--experimental-strip-types", cli, ...args], {
    encoding: "utf8",
  });
  return { status: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function payload(token: string): { scope?: string; exp?: number; iss?: string; aud?: string | string[] } {
  const body = token.split(".")[1];
  assert.ok(body, "token-shape");
  return JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as {
    scope?: string;
    exp?: number;
    iss?: string;
    aud?: string | string[];
  };
}

describe("verax init --local", () => {
  it("writes the key, the jwks, the token, the env file and the policy", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-"));
    try {
      const r = run(["init", "--local", stateDir]);
      if (refusedAsElevated(r.status, r.stderr)) return;
      assert.equal(r.status, 0, r.stderr);
      for (const name of ["local-issuer/key.pem", "local-issuer/jwks.json", "local-issuer/agent.token", "verax.env", "policy.json"]) {
        assert.equal(existsSync(join(stateDir, name)), true, name);
      }
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("refuses a second run without --force and leaves the key bytes", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-force-"));
    try {
      const first = run(["init", "--local", stateDir]);
      if (refusedAsElevated(first.status, first.stderr)) return;
      assert.equal(first.status, 0);
      const keyPath = join(stateDir, "local-issuer", "key.pem");
      const before = readFileSync(keyPath);
      const again = run(["init", "--local", stateDir]);
      assert.equal(again.status, 78, again.stderr);
      assert.deepEqual(readFileSync(keyPath), before);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("does not print the token", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-quiet-"));
    try {
      const r = run(["init", "--local", stateDir]);
      if (refusedAsElevated(r.status, r.stderr)) return;
      assert.equal(r.status, 0, r.stderr);
      const token = readFileSync(join(stateDir, "local-issuer", "agent.token"), "utf8").trim();
      assert.ok(token.startsWith("eyJ") && token.length > 40, "token-shape");
      assert.equal(`${r.stdout}${r.stderr}`.includes(token), false);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("mints read and memory only", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-scope-"));
    try {
      const minted = run(["init", "--local", stateDir]);
      if (refusedAsElevated(minted.status, minted.stderr)) return;
      assert.equal(minted.status, 0);
      const token = readFileSync(join(stateDir, "local-issuer", "agent.token"), "utf8").trim();
      const scope = payload(token).scope ?? "";
      const parts = scope.split(/\s+/).filter((s) => s !== "");
      assert.ok(parts.includes("verax:read"));
      assert.ok(parts.includes("verax:memory"));
      assert.equal(parts.includes("verax:approve"), false);
      assert.equal(parts.includes("verax:audit"), false);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("rejects --days 91", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-days-"));
    try {
      const r = run(["init", "--local", stateDir, "--days", "91"]);
      if (refusedAsElevated(r.status, r.stderr)) return;
      assert.equal(r.status, 78, r.stderr);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("writes the chosen port into verax.env and the token audience", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-port-"));
    try {
      const r = run(["init", "--local", stateDir, "--port", "8797"]);
      if (refusedAsElevated(r.status, r.stderr)) return;
      assert.equal(r.status, 0, r.stderr);
      const env = readFileSync(join(stateDir, "verax.env"), "utf8");
      assert.match(env, /^VERAX_BIND=127\.0\.0\.1:8797$/m);
      assert.match(env, /^VERAX_AUDIENCE=http:\/\/127\.0\.0\.1:8797$/m);
      const token = readFileSync(join(stateDir, "local-issuer", "agent.token"), "utf8").trim();
      const aud = payload(token).aud;
      const audiences = Array.isArray(aud) ? aud : [aud];
      assert.ok(audiences.includes("http://127.0.0.1:8797"));
      assert.match(r.stdout, /http:\/\/127\.0\.0\.1:8797\/mcp/);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("writes the operator door into verax.env only when asked, and refuses one the body would refuse", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-door-"));
    try {
      const refused = run(["init", "--local", stateDir, "--operator-door", "https://203.0.113.5"]);
      if (refusedAsElevated(refused.status, refused.stderr)) return;
      assert.equal(refused.status, 78);
      assert.match(refused.stderr, /--operator-door needs a name, not an IP address/);
      assert.equal(existsSync(join(stateDir, "verax.env")), false);

      const clash = run(["init", "--local", stateDir, "--port", "8788", "--operator-door", "https://approve.example.com"]);
      assert.equal(clash.status, 78);
      assert.match(clash.stderr, /--operator-door listens on 8788, which --port has taken/);
      assert.equal(existsSync(join(stateDir, "verax.env")), false);

      const plain = run(["init", "--local", stateDir, "--port", "8797"]);
      assert.equal(plain.status, 0, plain.stderr);
      assert.doesNotMatch(readFileSync(join(stateDir, "verax.env"), "utf8"), /VERAX_OPERATOR/);

      const r = run(["init", "--local", stateDir, "--port", "8797", "--force", "--operator-door", "https://approve.example.com"]);
      assert.equal(r.status, 0, r.stderr);
      const env = readFileSync(join(stateDir, "verax.env"), "utf8");
      assert.match(env, /^VERAX_OPERATOR_DOOR=https:\/\/approve\.example\.com$/m);
      // What was written is what the body reads back as a door.
      const origin = /^VERAX_OPERATOR_DOOR=(.*)$/m.exec(env)?.[1] ?? "";
      assert.deepEqual(readOperatorDoor({ VERAX_OPERATOR_DOOR: origin }), {
        ok: true,
        value: { origin: "https://approve.example.com", rpID: "approve.example.com", bindHost: "127.0.0.1", bindPort: 8788 },
      });
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("rejects a port outside 1024-65535", () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-init-port-range-"));
    try {
      const low = run(["init", "--local", stateDir, "--port", "80"]);
      if (refusedAsElevated(low.status, low.stderr)) return;
      assert.equal(low.status, 78);
      const high = run(["init", "--local", stateDir, "--port", "70000"]);
      if (refusedAsElevated(high.status, high.stderr)) return;
      assert.equal(high.status, 78);
      assert.equal(existsSync(join(stateDir, "verax.env")), false);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  });

  it("quotes the token path when the state dir contains a space", () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-space-"));
    const stateDir = join(parent, "state dir");
    try {
      const r = run(["init", "--local", stateDir]);
      if (refusedAsElevated(r.status, r.stderr)) return;
      assert.equal(r.status, 0, r.stderr);
      const tokenPath = join(stateDir, "local-issuer", "agent.token").replaceAll("\\", "/");
      const shLine = r.stdout.split(/\r?\n/).find((line) => line.includes("$(cat "));
      const psLine = r.stdout.split(/\r?\n/).find((line) => line.includes("Get-Content"));
      assert.ok(shLine, "sh-line");
      assert.ok(psLine, "ps-line");
      assert.equal(pathInsideQuotes(shLine ?? "", tokenPath), true);
      assert.equal(pathInsideQuotes(psLine ?? "", tokenPath), true);
      const envLine = r.stdout.split(/\r?\n/).find((line) => line.includes("serve --env-file"));
      const envPath = join(stateDir, "verax.env").replaceAll("\\", "/");
      assert.equal(pathInsideQuotes(envLine ?? "", envPath), true);
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });
});

describe("a setup that the disk stops", () => {
  const files = (dir: string): Record<string, string> =>
    Object.fromEntries(
      readdirSync(dir, { recursive: true, encoding: "utf8" })
        // A scanner puts its own copy of a removed file there for a moment, under its name in capitals.
        .filter((name) => !/^[^a-z]+\.tmp$/.test(basename(name)) && lstatSync(join(dir, name)).isFile())
        .map((name) => [name, readFileSync(join(dir, name), "utf8")]),
    );
  /** Runs a setup while the disk refuses the steps in `dir` that `refused` names by their number and what they are. */
  const setup = async (dir: string, argv: string[], refused: (n: number, step: string) => boolean, tokenPath?: string): Promise<{ code: number; steps: string[]; said: string }> => {
    const names = ["chmodSync", "lstatSync", "mkdirSync", "openSync", "readFileSync", "renameSync", "statSync", "unlinkSync", "writeFileSync"] as const;
    const open = fs as unknown as Record<string, (...args: unknown[]) => unknown>;
    const real = Object.fromEntries(names.map((name) => [name, open[name]!]));
    const steps: string[] = [];
    for (const name of names) {
      open[name] = (...args: unknown[]) => {
        const at = String(args[name === "renameSync" ? 1 : 0]);
        if (at.startsWith(dir)) {
          const step = `${name} ${basename(at)}`;
          if (refused(steps.push(step), step)) throw Object.assign(new Error(`EIO: i/o error, ${step}`), { code: "EIO" });
        }
        return real[name]!(...args);
      };
    }
    syncBuiltinESMExports();
    const said: string[] = [];
    const io = { stdout: { write: () => true }, stderr: { write: (text: string) => said.push(text) > 0 } };
    try {
      const code = await runInitLocal(["--local", dir, ...argv], io, { noOwnerGrant: true, ...(tokenPath === undefined ? {} : { tokenPath }) });
      return { code, steps, said: said.join("") };
    } catch (err) {
      // What it cannot look at before it writes anything ends it with the error of the disk.
      return { code: 1, steps, said: String(err) };
    } finally {
      Object.assign(open, real);
      syncBuiltinESMExports();
    }
  };
  /** The key that signs, the one that is asked, and the token go together. */
  const oneIssuer = async (dir: string, token = join(dir, "local-issuer", "agent.token")): Promise<void> => {
    const jwks = JSON.parse(readFileSync(join(dir, "local-issuer", "jwks.json"), "utf8")) as JSONWebKeySet;
    const { alg = "", x } = jwks.keys[0] ?? {};
    assert.equal((await exportJWK(await importPKCS8(readFileSync(join(dir, "local-issuer", "key.pem"), "utf8"), alg, { extractable: true }))).x, x);
    await jwtVerify(readFileSync(token, "utf8"), createLocalJWKSet(jwks));
  };

  // A first setup, one that takes the place of another, one that puts the token somewhere else, and one that is told
  // to put it where it writes another file. That one asks Windows at each step who owns the directory: on a busy computer
  // it takes minutes, so its odd steps and its even ones have a test each.
  for (const [kind, from, by] of [["first", 1, 1], ["again", 1, 1], ["outside", 1, 1], ["twice", 1, 2], ["twice", 2, 2]] as const) {
    it(`leaves what was there before, whichever step fails, or an issuer that is whole: ${kind}, ${by === 1 ? "each step" : from === 1 ? "odd steps" : "even steps"}`, async () => {
      const parent = mkdtempSync(join(tmpdir(), "verax-init-stops-"));
      try {
        const before = join(parent, "before");
        mkdirSync(before);
        assert.equal((await setup(before, [], () => false)).code, 0);
        let refusals = 0;
        const dir = join(parent, kind);
        const anew = (): void => {
          // A scanner can hold a file that was just written.
          rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
          if (kind === "first") mkdirSync(dir);
          else cpSync(before, dir, { recursive: true });
        };
        anew();
        const was = files(dir);
        for (let n: number = from; ; n += by) {
          // A directory that is not there yet: who owns one that is there is asked of the system, and that takes long.
          const token = kind === "outside" ? join(dir, `outside-${n}`, "agent.token") : kind === "twice" ? join(dir, "local-issuer", "jwks.json") : undefined;
          const { code, steps, said } = await setup(dir, kind === "first" ? [] : ["--force"], (at) => at === n, token);
          if (code === 0) {
            if (kind !== "twice") await oneIssuer(dir, token);
            anew();
          } else {
            // As it was, so the next setup can start from it.
            assert.deepEqual(files(dir), was, `${steps[n - 1]}: ${said}`);
            refusals += 1;
          }
          if (steps.length < n) break;
        }
        // Linux and macOS refuse the last one before it writes a file, so it has few steps there. Root gets further.
        const least = kind === "twice" && process.platform !== "win32" ? 3 : 30 / by;
        assert.ok(refusals > least, `${refusals} refusals`);
      } finally {
        rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      }
    });
  }

  it("puts a link back as the link it was, and reads nothing through it", async (t) => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-link-"));
    try {
      const dir = join(parent, "state");
      const theirs = join(parent, "theirs.txt");
      writeFileSync(theirs, "kept elsewhere\n");
      assert.equal((await setup(dir, [], () => false)).code, 0);
      const key = join(dir, "local-issuer", "key.pem");
      rmSync(key);
      try {
        symlinkSync(theirs, key, "file");
      } catch (err) {
        t.skip(`symlink not created: ${(err as NodeJS.ErrnoException).code ?? err}`);
        return;
      }
      const stopped = await setup(dir, ["--force"], (_, step) => step === "renameSync jwks.json");
      assert.equal(stopped.code, 1, stopped.said);
      assert.equal(readlinkSync(key), theirs, stopped.said);
      // It looks at the file it wrote over the link before it puts the link back. Before and after that nothing is opened,
      // but that Windows syncs what has the name again, and reads nothing for it.
      const synced = process.platform === "win32" ? 1 : 0;
      const own = stopped.steps.slice(stopped.steps.indexOf("renameSync key.pem"), stopped.steps.lastIndexOf("renameSync key.pem"));
      const opened = (steps: string[]) => steps.filter((step) => /^(open|readFile)Sync key\.pem$/.test(step)).length;
      assert.equal(opened(stopped.steps), opened(own) + synced, stopped.steps.join());
      const done = await setup(dir, ["--force"], () => false);
      assert.equal(done.code, 0, done.said);
      assert.equal(lstatSync(key).isFile(), true);
      await oneIssuer(dir);
      assert.equal(readFileSync(theirs, "utf8"), "kept elsewhere\n");
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("puts a link back whose target is no text", async (t) => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-bytes-"));
    try {
      const dir = join(parent, "state");
      assert.equal((await setup(dir, [], () => false)).code, 0);
      const key = join(dir, "local-issuer", "key.pem");
      const target = Buffer.concat([Buffer.from(join(parent, "theirs-")), Buffer.from([0xff, 0xfe])]);
      rmSync(key);
      try {
        symlinkSync(target, key, "file");
        assert.deepEqual(readlinkSync(key, "buffer"), target);
      } catch (err) {
        t.skip(`no link to such a name here: ${(err as NodeJS.ErrnoException).code ?? err}`);
        return;
      }
      const stopped = await setup(dir, ["--force"], (_, step) => step === "renameSync jwks.json");
      assert.equal(stopped.code, 1, stopped.said);
      assert.deepEqual(readlinkSync(key, "buffer"), target, stopped.said);
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("writes over nothing that is no file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-dir-"));
    try {
      assert.equal((await setup(dir, [], () => false)).code, 0);
      const jwks = join(dir, "local-issuer", "jwks.json");
      rmSync(jwks);
      mkdirSync(jwks);
      writeFileSync(join(jwks, "theirs"), "kept\n");
      const was = files(dir);
      const { code, said } = await setup(dir, ["--force"], () => false);
      assert.equal(code, 1);
      assert.match(said, /refusing: .*jwks\.json is not a file/);
      assert.deepEqual(files(dir), was);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not wait for a pipe that stands where a file belongs", { skip: process.platform === "win32" ? "a directory on Windows holds no pipes" : false }, () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-pipe-"));
    try {
      const again = ["init", "--local", dir, "--force"];
      assert.equal(run(again).status, 0);
      const key = join(dir, "local-issuer", "key.pem");
      rmSync(key);
      assert.equal(spawnSync("mkfifo", [key]).status, 0);
      const r = spawnSync(process.execPath, ["--experimental-strip-types", cli, ...again], { encoding: "utf8", timeout: 60_000 });
      assert.equal(r.status, 1, `${r.signal} ${r.stderr}`);
      assert.match(r.stderr, /refusing: .*key\.pem is not a file/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("follows no link and waits for no pipe that takes the place of a file after the look at it", { skip: process.platform === "win32" ? "Windows has no O_NOFOLLOW" : false }, () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-swap-"));
    const real = fs.lstatSync;
    try {
      const [file, theirs] = [join(dir, "key.pem"), join(dir, "theirs.txt")];
      writeFileSync(theirs, "kept elsewhere\n");
      // The look sees the file that stood there until then.
      Object.assign(fs, { lstatSync: (path: string, options: object) => real(path === file ? theirs : path, options) });
      syncBuiltinESMExports();
      symlinkSync(theirs, file);
      assert.throws(() => asBefore(file), { code: "ELOOP" });
      assert.deepEqual(readEnvFile(file), { ok: false, reason: `refusing: ${file} could not be read`, held: true });
      rmSync(file);
      assert.equal(spawnSync("mkfifo", [file]).status, 0);
      assert.throws(() => asBefore(file), /^Error: refusing: .*key\.pem is not a file$/);
      assert.deepEqual(readEnvFile(file), { ok: false, reason: `refusing: ${file} is not a regular file` });
    } finally {
      Object.assign(fs, { lstatSync: real });
      syncBuiltinESMExports();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("leaves what somebody saved over a file that it takes back", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-saved-"));
    try {
      assert.equal((await setup(dir, [], () => false)).code, 0);
      const was = files(dir);
      const theirs = "VERAX_BIND=127.0.0.1:9999\n";
      let next = "renameSync verax.env";
      // The new settings have their place. Somebody saves theirs there, and then the disk fails.
      const { code, said } = await setup(dir, ["--force"], (_, step) => {
        if (step !== next) return false;
        if (step.startsWith("openSync")) {
          next = "";
          writeFileSync(join(dir, "verax.env"), theirs);
          return true;
        }
        next = `openSync ${basename(dir)}`;
        return false;
      });
      assert.deepEqual([code, next], [1, ""]);
      assert.deepEqual(files(dir), { ...was, "verax.env": theirs });
      assert.ok(said.includes(`${join(dir, "verax.env")} is not as it was before`), said);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("puts back what stood there last, and not what it saw before it began to write", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-saved-"));
    try {
      assert.equal((await setup(dir, [], () => false)).code, 0);
      const was = files(dir);
      const theirs = "VERAX_BIND=127.0.0.1:9999\n";
      let next = "chmodSync verax.env.";
      // The new settings stand beside the old ones when somebody saves theirs. They take that place, and then the disk fails.
      const { code, said } = await setup(dir, ["--force"], (_, step) => {
        if (next === "" || !step.startsWith(next)) return false;
        if (step.startsWith("chmodSync")) {
          next = "renameSync verax.env";
          writeFileSync(join(dir, "verax.env"), theirs);
        } else if (step.startsWith("renameSync")) next = `openSync ${basename(dir)}`;
        else {
          next = "";
          return true;
        }
        return false;
      });
      assert.deepEqual([code, next], [1, ""]);
      assert.deepEqual(files(dir), { ...was, "verax.env": theirs });
      assert.ok(!said.includes("is not as it was before"), said);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("puts a file back that was written twice, in the place of the last time, and what somebody saved between the two", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-twice-"));
    const [twice, once] = [join(dir, "install.json"), join(dir, "verax.service")];
    const { renameSync: rename } = fs;
    try {
      for (const between of [undefined, "saved between\n"]) {
        for (const file of [twice, once]) writeFileSync(file, "before\n");
        const changed: Changed = new Map();
        replaceNoted(changed, twice, "first\n", 0o600);
        replaceNoted(changed, once, "ours\n", 0o600);
        if (between !== undefined) writeFileSync(twice, between);
        replaceNoted(changed, twice, "second\n", 0o600);
        const order: string[] = [];
        Object.assign(fs, { renameSync: (from: string, to: string) => (order.push(to), rename(from, to)) });
        syncBuiltinESMExports();
        try {
          putBackChanged(changed, (path, why) => assert.fail(`${path}: ${why}`));
        } finally {
          Object.assign(fs, { renameSync: rename });
          syncBuiltinESMExports();
        }
        assert.deepEqual(files(dir), { "install.json": between ?? "before\n", "verax.service": "before\n" });
        assert.deepEqual(order, [twice, once]);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("takes away the directories above the one that it was asked for, and names one that stays", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-above-"));
    const theirs = join(parent, "new", "theirs.txt");
    try {
      // Somebody does nothing, takes one of them away, or puts a file into one of them.
      for (const [does, left] of [
        [() => undefined, []],
        [() => rmSync(join(parent, "token"), { recursive: true }), []],
        [() => writeFileSync(theirs, ""), ["new", join("new", "theirs.txt")]],
      ] as const) {
        const { code, said } = await setup(
          join(parent, "new", "state"),
          [],
          (_, step) => {
            if (step !== "renameSync verax.env") return false;
            does();
            return true;
          },
          join(parent, "token", "deep", "agent.token"),
        );
        assert.equal(code, 1, said);
        assert.deepEqual(readdirSync(parent, { recursive: true }).sort(), left, said);
        assert.deepEqual(said.split("\n").filter((line) => line.includes(" stays: ")), left.length === 0 ? [] : [`${join(parent, "new")} was made by this setup and stays: it is not empty, or in use`]);
      }
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("puts the last one back first: a stop on the way back leaves nothing that a stop on the way there would not", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-order-"));
    try {
      assert.equal((await setup(dir, [], () => false)).code, 0);
      const there: string[] = [];
      const back: string[] = [];
      let failed = false;
      // The settings have their place, and their name does not reach the disk.
      const { code, said } = await setup(dir, ["--force"], (_, step) => {
        if (step.startsWith("renameSync ")) (failed ? back : there).push(step);
        return !failed && (failed = there.includes("renameSync verax.env") && step === `openSync ${basename(dir)}`);
      });
      assert.deepEqual([code, there.length > 2], [1, true], said);
      assert.deepEqual(back, there.reverse());
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("waits for a program that holds a file, and looks at the file again before each try", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-held-"));
    const file = join(dir, "verax.env");
    const { renameSync: rename, rmSync: remove } = fs;
    try {
      for (const was of [undefined, "old"]) {
        for (const theirs of [undefined, "theirs"]) {
          remove(file, { force: true });
          if (was !== undefined) writeFileSync(file, was);
          const changed: Changed = new Map();
          replaceNoted(changed, file, "ours", 0o600);
          let tries = 0;
          const held = (at: unknown): void => {
            if (at !== file || (tries += 1) > 1) return;
            // Whoever holds it saves it then.
            if (theirs !== undefined) writeFileSync(file, theirs);
            throw Object.assign(new Error("EBUSY: resource busy or locked"), { code: "EBUSY" });
          };
          const failed: string[] = [];
          Object.assign(fs, {
            renameSync: (...args: Parameters<typeof rename>) => (held(args[1]), rename(...args)),
            rmSync: (...args: Parameters<typeof remove>) => (held(args[0]), remove(...args)),
          });
          syncBuiltinESMExports();
          try {
            putBackChanged(changed, (path, why) => failed.push(`${path}: ${why}`));
          } finally {
            Object.assign(fs, { renameSync: rename, rmSync: remove });
            syncBuiltinESMExports();
          }
          assert.deepEqual([tries > 0, existsSync(file) ? readFileSync(file, "utf8") : undefined], [true, theirs ?? was]);
          assert.deepEqual(failed, theirs === undefined ? [] : [`${file}: it was changed meanwhile, and is left as it is`]);
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("does not bring back a file that somebody took away since", async () => {
    for (const args of [["--force"], []]) {
      const dir = mkdtempSync(join(tmpdir(), "verax-init-taken-"));
      try {
        if (args.length > 0) assert.equal((await setup(dir, [], () => false)).code, 0);
        const { "verax.env": _, ...others } = files(dir);
        let next = "renameSync verax.env";
        const { code, said } = await setup(dir, args, (_, step) => {
          if (step !== next) return false;
          if (step.startsWith("openSync")) {
            next = "";
            rmSync(join(dir, "verax.env"));
            return true;
          }
          next = `openSync ${basename(dir)}`;
          return false;
        });
        assert.deepEqual([code, next], [1, ""]);
        assert.deepEqual(files(dir), others);
        // Where nothing stood before, nothing is missing.
        assert.equal(said.includes(`${join(dir, "verax.env")} is not as it was before`), args.length > 0, said);
      } finally {
        rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      }
    }
  });

  /** What is there once `work` is done. None of it needs luck then, nor does what went. */
  const onTheDisk = async (parent: string, work: () => Promise<void>): Promise<Record<string, string>> => {
    const { left } = (await moments(parent, {}, work)).at(-1)!;
    const now = Object.fromEntries(Object.entries(files(parent)).map(([name, text]) => [name.replaceAll("\\", "/"), text]));
    for (const kind of Object.keys(LEFT) as Kind[]) assert.deepEqual(Object.fromEntries([...left[kind]].map(([name, bytes]) => [name, bytes.toString()])), now, kind);
    return now;
  };

  it("leaves nothing on the disk of a first setup that is taken back", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-none-"));
    const io = { stdout: { write: () => true }, stderr: { write: () => true } };
    try {
      const work = async (): Promise<void> => {
        const open = fs.openSync;
        let failed = false;
        // The settings have their name when the disk fails once.
        Object.assign(fs, {
          openSync: (path: string, ...how: [string]) => {
            if (!failed && String(path) === parent && lstatSync(join(parent, "verax.env"), { throwIfNoEntry: false })) {
              failed = true;
              throw Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
            }
            return open(path, ...how);
          },
        });
        syncBuiltinESMExports();
        try {
          assert.equal(await runInitLocal(["--local", parent], io, { noOwnerGrant: true }), 1);
        } finally {
          Object.assign(fs, { openSync: open });
          syncBuiltinESMExports();
        }
        assert.ok(failed);
      };
      const { left } = (await moments(parent, {}, work)).at(-1)!;
      assert.deepEqual(files(parent), {});
      for (const kind of Object.keys(LEFT) as Kind[]) assert.deepEqual([...left[kind].keys()], [], kind);
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("is on the disk with directories that it found, once it says that it is done", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-found-"));
    const io = { stdout: { write: () => true }, stderr: { write: () => true } };
    try {
      const work = async (): Promise<void> => {
        // Made by hand, or by a setup that ended right there.
        mkdirSync(join(parent, "new", "state"), { recursive: true });
        assert.equal(await runInitLocal(["--local", join(parent, "new", "state")], io, { noOwnerGrant: true }), 0);
      };
      assert.ok("new/state/verax.env" in (await onTheDisk(parent, work)));
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("is on the disk with its directories once it says that it is done", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-cut-"));
    const io = { stdout: { write: () => true }, stderr: { write: () => true } };
    try {
      const work = async (): Promise<void> => assert.equal(await runInitLocal(["--local", join(parent, "new", "state")], io, { noOwnerGrant: true }), 0);
      assert.ok("new/state/verax.env" in (await onTheDisk(parent, work)));
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("takes the old token off the disk when the new one goes to another place", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-moved-"));
    const io = { stdout: { write: () => true }, stderr: { write: () => true } };
    const init = (args: string[], tokenPath?: string): Promise<number> =>
      runInitLocal(["--local", join(parent, "state"), ...args], io, { noOwnerGrant: true, ...(tokenPath === undefined ? {} : { tokenPath }) });
    try {
      assert.equal(await init([]), 0);
      const now = await onTheDisk(parent, async () => assert.equal(await init(["--force"], join(parent, "token", "agent.token")), 0));
      assert.deepEqual(Object.keys(now).filter((name) => name.endsWith("agent.token")), ["token/agent.token"]);
    } finally {
      rmSync(parent, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  it("names what it could not put back", async () => {
    const dir = mkdtempSync(join(tmpdir(), "verax-init-stays-"));
    try {
      assert.equal((await setup(dir, [], () => false)).code, 0);
      const was = files(dir);
      let gone = false;
      // The key is in its place when the disk goes, and does not come back.
      const { code, said } = await setup(dir, ["--force"], (_, step) => (gone ||= step === "renameSync jwks.json"));
      assert.equal(code, 1);
      const key = join("local-issuer", "key.pem");
      const other = Object.entries(files(dir)).filter(([name, text]) => !name.endsWith(".tmp") && was[name] !== text).map(([name]) => name);
      assert.deepEqual(other, [key]);
      assert.ok(said.includes(`${join(dir, key)} is not as it was before`), said);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

function pathInsideQuotes(line: string, path: string): boolean {
  const at = line.indexOf(path);
  if (at < 1) return false;
  const before = line[at - 1];
  const after = line[at + path.length];
  return (before === "'" || before === '"') && after === before;
}
