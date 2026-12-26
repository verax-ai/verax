import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import fs, { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { createLocalJWKSet, exportJWK, importPKCS8, jwtVerify, type JSONWebKeySet } from "jose";

import { asBefore } from "../packages/body/src/atomic-write.ts";
import { readOperatorDoor } from "../packages/body/src/config.ts";
import { runInitLocal } from "../packages/body/src/init-local.ts";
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
      rmSync(parent, { recursive: true, force: true });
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

  it("leaves what was there before, whichever step fails, or an issuer that is whole", async () => {
    const parent = mkdtempSync(join(tmpdir(), "verax-init-stops-"));
    const never = (): boolean => false;
    try {
      const before = join(parent, "before");
      mkdirSync(before);
      assert.equal((await setup(before, [], never)).code, 0);
      let refusals = 0;
      // A first setup, one that takes the place of another, and one that puts the token somewhere else.
      for (const kind of ["first", "again", "outside"]) {
        const dir = join(parent, kind);
        const anew = (): void => {
          rmSync(dir, { recursive: true, force: true });
          if (kind === "first") mkdirSync(dir);
          else cpSync(before, dir, { recursive: true });
        };
        anew();
        const was = files(dir);
        for (let n = 1; ; n += 1) {
          // A directory that is not there yet: who owns one that is there is asked of the system, and that takes long.
          const token = kind === "outside" ? join(dir, `outside-${n}`, "agent.token") : undefined;
          const { code, steps, said } = await setup(dir, kind === "first" ? [] : ["--force"], (at) => at === n, token);
          if (code === 0) {
            await oneIssuer(dir, token);
            anew();
          } else {
            // As it was, so the next setup can start from it.
            assert.deepEqual(files(dir), was, `${kind}: ${steps[n - 1]}: ${said}`);
            refusals += 1;
          }
          if (steps.length < n) break;
        }
      }
      assert.ok(refusals > 30, `${refusals} refusals`);
    } finally {
      rmSync(parent, { recursive: true, force: true });
    }
  });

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
      assert.deepEqual(stopped.steps.filter((step) => /^(open|readFile)Sync key\.pem$/.test(step)), []);
      const done = await setup(dir, ["--force"], () => false);
      assert.equal(done.code, 0, done.said);
      assert.equal(lstatSync(key).isFile(), true);
      await oneIssuer(dir);
      assert.equal(readFileSync(theirs, "utf8"), "kept elsewhere\n");
    } finally {
      rmSync(parent, { recursive: true, force: true });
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
      rmSync(parent, { recursive: true, force: true });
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
      rmSync(file);
      assert.equal(spawnSync("mkfifo", [file]).status, 0);
      assert.throws(() => asBefore(file), /^Error: refusing: .*key\.pem is not a file$/);
    } finally {
      Object.assign(fs, { lstatSync: real });
      syncBuiltinESMExports();
      rmSync(dir, { recursive: true, force: true });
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
