import { strict as assert } from "node:assert";
import { createHook } from "node:async_hooks";
import childProcess, { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import fs, { mkdtempSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it, mock } from "node:test";
import { fileURLToPath } from "node:url";

import { runCli } from "../packages/body/src/cli.ts";
import { runCrypto } from "../packages/body/src/crypto-cli.ts";
import { CRYPTO_JSON_LIMIT, type CryptoInventoryReport, type CryptoInventoryRow, type CryptoOutputFormat } from "../packages/body/src/crypto-inventory.ts";
import { cryptoFileRead } from "../packages/body/src/crypto-state-file.ts";
import { defaultElevated } from "../packages/body/src/install.ts";
import { keepSigningObserveEnv } from "./signing-observe-env.ts";

// An elevated test process (the Windows CI runner) runs the built CLI elevated, and an elevated
// run refuses code the user can change (R14-9). That refusal is what such a run checks; the
// non-elevated runners check the command itself.
const ELEVATED = defaultElevated();
function refusedAsElevated(status: number | null, stderr: string): boolean {
  if (!ELEVATED) return false;
  assert.equal(status, 78, stderr);
  assert.match(stderr, /the verax code at .+ can be changed by/);
  return true;
}

const root = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const distCli = join(root, "packages", "body", "dist", "cli.js");
const HOST = "sentinel-host-pqv0.invalid";
const TOKEN = "sk-sentinel-anchor-pqv0";
const PRIVATE = "sentinel-private-pqv0";

function cleanEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.toUpperCase().startsWith("VERAX_") && value !== undefined) env[key] = value;
  }
  return keepSigningObserveEnv({ ...env, ...extra });
}

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "verax-crypto-cli-"));
}

async function withCwd(dir: string, fn: () => Promise<void>): Promise<void> {
  const previous = process.cwd();
  process.chdir(dir);
  try {
    await fn();
  } finally {
    process.chdir(previous);
  }
}

async function crypto(args: string[], env: NodeJS.ProcessEnv = {}, present?: (report: CryptoInventoryReport, format: CryptoOutputFormat) => { ok: true; text: string } | { ok: false }): Promise<{ status: number; stdout: string; stderr: string }> {
  let stdout = "";
  let stderr = "";
  const status = await runCrypto(args, cleanEnv(env), {
    stdout: { write: (s: string) => (stdout += s) },
    stderr: { write: (s: string) => (stderr += s) },
    ...(present ? { present } : {}),
  });
  return { status, stdout, stderr };
}

const CHILD_EXPORTS = ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"] as const;

function hookChildExports(count: () => void): () => void {
  const restores: Array<() => void> = [];
  for (const name of CHILD_EXPORTS) {
    const original = childProcess[name];
    const wrapped = mock.method(childProcess, name, ((...args: unknown[]) => {
      count();
      return (original as (...values: unknown[]) => unknown)(...args);
    }) as typeof original);
    restores.push(() => wrapped.mock.restore());
  }
  syncBuiltinESMExports();
  return () => {
    for (const restore of restores) restore();
    syncBuiltinESMExports();
  };
}

async function throughCli(args: string[], env: NodeJS.ProcessEnv = {}, elevated = false): Promise<{ status: number; stdout: string; stderr: string; tcp: number; child: number }> {
  let stdout = "";
  let stderr = "";
  let tcp = 0;
  let child = 0;
  const hook = createHook({
    init(_asyncId, type) {
      if (type === "TCPWRAP" || type === "TLSWRAP" || type === "TCPSERVERWRAP") tcp += 1;
      if (type === "PROCESSWRAP") child += 1;
    },
  });
  const unhook = hookChildExports(() => {
    child += 1;
  });
  hook.enable();
  try {
    const status = await runCli(args, {
      elevated: () => elevated,
      codeProbe: () => true,
      env: cleanEnv(env),
      stdout: { write: (s: string) => (stdout += s) },
      stderr: { write: (s: string) => (stderr += s) },
    });
    return { status, stdout, stderr, tcp, child };
  } finally {
    unhook();
    hook.disable();
  }
}

function treeHash(dir: string): string {
  const hash = createHash("sha256");
  const walk = (current: string, prefix: string) => {
    for (const name of readdirSync(current).sort()) {
      const path = join(current, name);
      const rel = prefix === "" ? name : `${prefix}/${name}`;
      const st = statSync(path);
      if (st.isDirectory()) {
        hash.update(`d ${rel}\n`);
        walk(path, rel);
      } else {
        hash.update(`f ${rel} ${st.size}\n`);
        hash.update(readFileSync(path));
      }
    }
  };
  walk(dir, "");
  return hash.digest("hex");
}

function ed25519Public(): string {
  return generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }).toString();
}

function assertQuiet(stderr: string, stdout: string): void {
  assert.equal(stdout, "");
  assert.equal(stdout.includes(HOST), false);
  assert.equal(stderr.includes(HOST), false);
  assert.equal(stderr.includes(TOKEN), false);
  assert.equal(stderr.includes(PRIVATE), false);
  assert.equal(stdout.includes("\u001b"), false);
  assert.equal(stderr.includes("\u001b"), false);
}

describe("verax crypto", () => {
  it("answers help before collection and advertises the implemented flags", async () => {
    const help = await throughCli(["crypto", "--help"]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /^verax - /);
    assert.match(help.stdout, /crypto \[--state <dir>\] \[--env-file <file>\] \[--json \| --format cbom\] \[--probe-tls\]/);
    assert.match(help.stdout, /Redirect\s+stdout to keep a CBOM file/);
    assert.match(help.stdout, /--probe-tls opens a direct TLS connection/);
    assert.equal(help.stdout.includes("schemaVersion=1"), false);
    assert.equal(help.tcp, 0);
    assert.equal(help.child, 0);
    const flagged = await throughCli(["crypto", "--probe-tls", "--help"], { VERAX_ANCHOR_SERVICE: `https://${HOST}/anchor` });
    assert.equal(flagged.status, 0);
    assert.equal(flagged.stdout.includes("schemaVersion=1"), false);
    assert.equal(flagged.tcp, 0);
    assert.equal(flagged.child, 0);
  });

  it("rejects a directory that cannot be listed", { skip: process.platform === "win32" ? false : "icacls is the Windows ACL tool; this check is not run on other platforms" }, async () => {
    const dir = tempDir();
    const user = process.env.USERNAME ?? "";
    assert.notEqual(user, "");
    try {
      assert.equal(spawnSync("icacls", [dir, "/inheritance:r"], { encoding: "utf8" }).status, 0);
      assert.equal(spawnSync("icacls", [dir, "/deny", `${user}:(RD)`], { encoding: "utf8" }).status, 0);
      let blocked = false;
      try {
        readdirSync(dir);
      } catch {
        blocked = true;
      }
      assert.equal(blocked, true);
      const ran = await crypto(["--state", dir], { VERAX_ANCHOR_TOKEN: TOKEN });
      assert.equal(ran.status, 77);
      assert.equal(ran.stderr, "crypto-state-dir\n");
      assert.equal(ran.stdout, "");
      assert.equal(ran.stderr.includes(TOKEN), false);
    } finally {
      spawnSync("icacls", [dir, "/grant", `${user}:(OI)(CI)F`], { encoding: "utf8" });
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects arguments it does not implement and leaves stdout empty", async () => {
    for (const args of [
      ["--format", "text"],
      ["--format", "json"],
      ["--format"],
      ["--json", "--format", "cbom"],
      ["--format", "cbom", "--json"],
      ["--format", "cbom", "--format", "cbom"],
      ["--probe-tls", "--probe-tls"],
      ["--json", "--json"],
      ["--state"],
      ["--state", ""],
      ["--state", "   "],
      ["extra"],
      ["--nope"],
    ]) {
      const ran = await crypto(args, { VERAX_ANCHOR_TOKEN: TOKEN });
      assert.equal(ran.status, 64, args.join(" "));
      assert.equal(ran.stderr, "crypto-usage\n");
      assertQuiet(ran.stderr, ran.stdout);
    }
  });

  it("fails a named env file and a selected state directory without echoing them", async () => {
    const dir = tempDir();
    try {
      const missing = await crypto(["--env-file", join(dir, "missing.env")]);
      assert.equal(missing.status, 78);
      assert.equal(missing.stderr, "crypto-env-file\n");
      assertQuiet(missing.stderr, missing.stdout);
      writeFileSync(join(dir, "bad.env"), "NOT_VERAX=sentinel-env-pqv0\n");
      const bad = await crypto(["--env-file", join(dir, "bad.env")]);
      assert.equal(bad.status, 78);
      assert.equal(bad.stderr, "crypto-env-file\n");
      assert.equal(bad.stderr.includes("NOT_VERAX"), false);
      assert.equal(bad.stdout.includes("sentinel-env-pqv0"), false);
      const absent = await crypto(["--state", join(dir, "no-such-dir")]);
      assert.equal(absent.status, 77);
      assert.equal(absent.stderr, "crypto-state-dir\n");
      assertQuiet(absent.stderr, absent.stdout);
      const file = join(dir, "not-a-dir");
      writeFileSync(file, PRIVATE);
      const regular = await crypto(["--state", file]);
      assert.equal(regular.status, 77);
      assert.equal(regular.stderr, "crypto-state-dir\n");
      assert.equal(regular.stdout.includes(PRIVATE), false);
      assert.equal(regular.stderr.includes(PRIVATE), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stops an env file when the pin value exceeds the byte limit", async () => {
    const dir = tempDir();
    const file = join(dir, "huge.env");
    const pin = "A".repeat(5 * 1024 * 1024);
    writeFileSync(file, `VERAX_JWKS_PIN=${pin}\n`);
    let bytes = 0;
    const original = cryptoFileRead.readSync;
    cryptoFileRead.readSync = ((fd, buffer, offset, length, position) => {
      const n = original(fd, buffer, offset, length, position ?? null);
      bytes += n;
      return n;
    }) as typeof cryptoFileRead.readSync;
    const readFile = fs.readFileSync;
    const fileMock = mock.method(fs, "readFileSync", ((path: fs.PathLike, ...args: unknown[]) => {
      const result = (readFile as (...values: unknown[]) => unknown)(path, ...args);
      if (path === file) bytes += Buffer.isBuffer(result) ? result.length : Buffer.byteLength(String(result));
      return result;
    }) as typeof fs.readFileSync);
    syncBuiltinESMExports();
    try {
      const ran = await crypto(["--env-file", file]);
      assert.equal(ran.status, 78);
      assert.equal(ran.stderr, "crypto-env-file\n");
      assert.equal(ran.stdout, "");
      assert.ok(bytes > 0, `bytes=${bytes}`);
      assert.ok(bytes < pin.length, `bytes=${bytes}`);
      assert.ok(bytes <= CRYPTO_JSON_LIMIT + 64 * 1024, `bytes=${bytes}`);
    } finally {
      cryptoFileRead.readSync = original;
      fileMock.mock.restore();
      syncBuiltinESMExports();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads an env file through a final symlink to a regular file", async (t) => {
    const dir = tempDir();
    const secret = join(dir, "secret.env");
    const link = join(dir, "link.env");
    const pin = '{"keys":[{"kty":"OKP","crv":"Ed25519"}]}';
    writeFileSync(secret, `VERAX_JWKS_PIN=${pin}\n`);
    try {
      symlinkSync(secret, link, "file");
    } catch {
      rmSync(dir, { recursive: true, force: true });
      t.skip("this process cannot create a file link");
      return;
    }
    const opened: string[] = [];
    const original = cryptoFileRead.openSync;
    cryptoFileRead.openSync = ((path: string, flags: Parameters<typeof original>[1]) => {
      opened.push(path);
      return original(path, flags);
    }) as typeof cryptoFileRead.openSync;
    const readFile = fs.readFileSync;
    const fileMock = mock.method(fs, "readFileSync", ((path: fs.PathLike, ...args: unknown[]) => {
      if (typeof path === "string") opened.push(path);
      return (readFile as (...values: unknown[]) => unknown)(path, ...args);
    }) as typeof fs.readFileSync);
    syncBuiltinESMExports();
    try {
      const ran = await crypto(["--env-file", link, "--json"]);
      assert.equal(ran.status, 0, ran.stderr);
      const report = JSON.parse(ran.stdout) as CryptoInventoryReport;
      assert.equal(report.rows.find((row) => row.id === "jwks-source")?.status, "configured");
      assert.equal(report.rows.find((row) => row.id === "jwks-key.1")?.details?.namedCurve, "Ed25519");
      const secretReal = realpathSync(secret);
      assert.equal(opened.some((path) => {
        try {
          return realpathSync(path) === secretReal;
        } catch {
          return false;
        }
      }), true);
    } finally {
      cryptoFileRead.openSync = original;
      fileMock.mock.restore();
      syncBuiltinESMExports();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("follows an env-file symlink to the regular file it names", async () => {
    const dir = tempDir();
    const secret = join(dir, "secret.env");
    const link = join(dir, "link.env");
    const pin = '{"keys":[{"kty":"OKP","crv":"Ed25519"}]}';
    writeFileSync(secret, `VERAX_JWKS_PIN=${pin}\n`);
    writeFileSync(link, "VERAX_JWKS_PIN=not-json\n");
    const originalLstat = cryptoFileRead.lstatSync;
    const originalRealpath = cryptoFileRead.realpathSync;
    cryptoFileRead.lstatSync = ((path: string, options?: { bigint?: boolean }) => {
      const stat = options?.bigint === true ? originalLstat(path, { bigint: true }) : originalLstat(path);
      if (resolve(path) !== resolve(link)) return stat;
      return new Proxy(stat, {
        get(target, prop) {
          if (prop === "isSymbolicLink") return () => true;
          if (prop === "isFile") return () => false;
          if (prop === "isDirectory") return () => false;
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
        },
      });
    }) as typeof cryptoFileRead.lstatSync;
    cryptoFileRead.realpathSync = ((path: string) => (resolve(path) === resolve(link) ? secret : originalRealpath(path))) as typeof cryptoFileRead.realpathSync;
    try {
      const ran = await crypto(["--env-file", link, "--json"]);
      assert.equal(ran.status, 0, ran.stderr);
      const report = JSON.parse(ran.stdout) as CryptoInventoryReport;
      assert.equal(report.rows.find((row) => row.id === "jwks-source")?.status, "configured");
      assert.equal(report.rows.find((row) => row.id === "jwks-key.1")?.details?.namedCurve, "Ed25519");
    } finally {
      cryptoFileRead.lstatSync = originalLstat;
      cryptoFileRead.realpathSync = originalRealpath;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stops an env file when the whole file exceeds the byte limit", async () => {
    const dir = tempDir();
    const file = join(dir, "huge.env");
    const payload = "A".repeat(CRYPTO_JSON_LIMIT + 8192);
    writeFileSync(file, payload);
    let bytes = 0;
    const original = cryptoFileRead.readSync;
    cryptoFileRead.readSync = ((fd, buffer, offset, length, position) => {
      const n = original(fd, buffer, offset, length, position ?? null);
      bytes += n;
      return n;
    }) as typeof cryptoFileRead.readSync;
    const readFile = fs.readFileSync;
    const fileMock = mock.method(fs, "readFileSync", ((path: fs.PathLike, ...args: unknown[]) => {
      const result = (readFile as (...values: unknown[]) => unknown)(path, ...args);
      if (path === file) bytes += Buffer.isBuffer(result) ? result.length : Buffer.byteLength(String(result));
      return result;
    }) as typeof fs.readFileSync);
    syncBuiltinESMExports();
    try {
      const ran = await crypto(["--env-file", file]);
      assert.equal(ran.status, 78);
      assert.equal(ran.stderr, "crypto-env-file\n");
      assert.equal(ran.stdout, "");
      assert.ok(bytes > 0, `bytes=${bytes}`);
      assert.ok(bytes <= CRYPTO_JSON_LIMIT + 1, `bytes=${bytes}`);
      assert.ok(bytes < payload.length, `bytes=${bytes}`);
    } finally {
      cryptoFileRead.readSync = original;
      fileMock.mock.restore();
      syncBuiltinESMExports();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("lets an env file replace VERAX_* and lets --state replace the state directory", async () => {
    const dir = tempDir();
    try {
      const fromProcess = join(dir, "from-process");
      const fromFile = join(dir, "from-file");
      const fromFlag = join(dir, "from-flag");
      for (const path of [fromProcess, fromFile, fromFlag]) mkdirSync(join(path, "keys"), { recursive: true });
      writeFileSync(join(fromFlag, "keys", "record.public.pem"), ed25519Public());
      writeFileSync(join(dir, "process-down.json"), JSON.stringify({ prefix: "alpha", command: "sentinel-command-pqv0", trust: "same-user" }));
      writeFileSync(join(dir, "file-down.json"), JSON.stringify({ prefix: "beta", url: `https://${HOST}/mcp` }));
      writeFileSync(join(dir, "local.env"), `VERAX_STATE_DIR=${fromFile}\nVERAX_DOWNSTREAM=${join(dir, "file-down.json")}\n`);
      await withCwd(dir, async () => {
        const ran = await crypto(["--env-file", "local.env", "--state", "from-flag", "--json"], {
          VERAX_STATE_DIR: fromProcess,
          VERAX_DOWNSTREAM: join(dir, "process-down.json"),
          VERAX_JWKS_URL: `https://${HOST}/jwks`,
          VERAX_ANCHOR_TOKEN: TOKEN,
        });
        assert.equal(ran.status, 0, ran.stderr);
        assert.equal(ran.stderr, "");
        assert.ok(ran.stdout.endsWith("\n"));
        const report = JSON.parse(ran.stdout) as CryptoInventoryReport;
        assert.equal(report.rows.find((row) => row.id === "record-key")?.algorithm, "Ed25519");
        assert.equal(report.rows.find((row) => row.id === "outbound-tls.downstream.downstream-1")?.reason, "tls-not-probed");
        assert.equal(report.rows.find((row) => row.id === "jwks-source")?.status, "not-configured");
        assert.equal(report.rows.some((row) => row.reason === "stdio"), false);
        assert.equal(ran.stdout.includes(HOST), false);
        assert.equal(ran.stdout.includes(TOKEN), false);
        assert.equal(ran.stdout.includes("sentinel-command-pqv0"), false);
        assert.equal(ran.stdout.includes("-----BEGIN"), false);
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("prints CycloneDX on stdout and keeps it aligned with the JSON report", async () => {
    const dir = tempDir();
    try {
      mkdirSync(join(dir, "keys"));
      writeFileSync(join(dir, "keys", "record.public.pem"), `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----\n`);
      writeFileSync(join(dir, "note.json"), JSON.stringify({ host: HOST, token: TOKEN }));
      const before = treeHash(dir);
      const json = await throughCli(["crypto", "--state", dir, "--json"], { VERAX_ANCHOR_TOKEN: TOKEN, VERAX_DOWNSTREAM: join(dir, "note.json") });
      const cbom = await throughCli(["crypto", "--state", dir, "--format", "cbom"], { VERAX_ANCHOR_TOKEN: TOKEN, VERAX_DOWNSTREAM: join(dir, "note.json") });
      assert.equal(json.status, 0, json.stderr);
      assert.equal(cbom.status, 0, cbom.stderr);
      assert.equal(cbom.stderr, "");
      assert.ok(cbom.stdout.endsWith("\n"));
      assert.equal(cbom.tcp, 0);
      assert.equal(cbom.child, 0);
      assert.equal(treeHash(dir), before);
      const report = JSON.parse(json.stdout) as CryptoInventoryReport;
      const bom = JSON.parse(cbom.stdout) as {
        bomFormat: string;
        specVersion: string;
        version: number;
        metadata: { properties: { name: string; value: string }[] };
      };
      assert.equal(bom.bomFormat, "CycloneDX");
      assert.equal(bom.specVersion, "1.6");
      assert.equal(bom.version, 1);
      const stored = bom.metadata.properties.filter((property) => property.name.startsWith("verax:crypto:row:"));
      assert.deepEqual(
        stored.map((property) => JSON.parse(property.value).id),
        report.rows.map((row) => row.id),
      );
      for (const sample of [json.stdout, cbom.stdout, json.stderr, cbom.stderr]) {
        assert.equal(sample.includes(HOST), false);
        assert.equal(sample.includes(TOKEN), false);
        assert.equal(sample.includes(PRIVATE), false);
        assert.equal(sample.includes("-----BEGIN"), false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("prints a classical report and refuses an unsafe rendering", async () => {
    const dir = tempDir();
    try {
      mkdirSync(join(dir, "keys"));
      writeFileSync(join(dir, "keys", "effect.public.pem"), `-----BEGIN PRIVATE KEY-----\n${PRIVATE}\n-----END PRIVATE KEY-----\n`);
      const before = treeHash(dir);
      const ran = await throughCli(["crypto", "--state", dir, "--json"], { VERAX_ANCHOR_TOKEN: TOKEN });
      assert.equal(ran.status, 0, ran.stderr);
      assert.equal(ran.stderr, "");
      assert.equal(ran.tcp, 0);
      assert.equal(ran.child, 0);
      assert.equal(treeHash(dir), before);
      const report = JSON.parse(ran.stdout) as CryptoInventoryReport;
      assert.equal(report.rows.find((row) => row.id === "effect-key")?.reason, "public-key-not-spki");
      assert.equal(report.rows.find((row) => row.id === "pq-sign-probe")?.status, Number(process.versions.node.split(".")[0]) >= 24 ? "measured" : "not-measured");
      assert.equal(ran.stdout.includes(PRIVATE), false);
      assert.equal(ran.stdout.includes(TOKEN), false);
      assert.equal(ran.stdout.includes("-----BEGIN"), false);
      const refused = await crypto([], {}, () => ({ ok: false }));
      assert.equal(refused.status, 1);
      assert.equal(refused.stderr, "crypto-output-refused\n");
      assert.equal(refused.stdout, "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps the shared elevated code refusal in front of crypto", async () => {
    const ran = await throughCli(["crypto", "--probe-tls", "--json"], { VERAX_ANCHOR_TOKEN: TOKEN, VERAX_ALARM_WEBHOOK_URL: `https://user:${TOKEN}@127.0.0.1:1/hook` }, true);
    assert.equal(ran.status, 78);
    assert.equal(ran.stdout, "");
    assert.equal(ran.tcp, 0);
    assert.equal(ran.child, 0);
    assert.equal(ran.stdout.includes("schemaVersion"), false);
    assert.equal(ran.stderr.includes(TOKEN), false);
    assert.equal(ran.stderr.includes("127.0.0.1"), false);
    assert.match(ran.stderr, /can be changed by|could not be found/);
  });

  it("leaves HTTPS unprobed until --probe-tls, then exits 0 on a failed handshake", async () => {
    const secretUrl = `https://user:${TOKEN}@127.0.0.1:1/${PRIVATE}?q=${TOKEN}`;
    const env = { VERAX_ALARM_WEBHOOK_URL: secretUrl, VERAX_ANCHOR_TOKEN: TOKEN };
    const quiet = await throughCli(["crypto", "--json"], env);
    assert.equal(quiet.status, 0, quiet.stderr);
    assert.equal(quiet.stderr, "");
    assert.equal(quiet.tcp, 0);
    assert.equal(quiet.child, 0);
    const idle = JSON.parse(quiet.stdout) as CryptoInventoryReport;
    assert.equal(idle.rows.find((row) => row.id === "outbound-tls.alarm.alarm-1")?.reason, "tls-not-probed");
    assert.equal(quiet.stdout.includes("127.0.0.1"), false);
    assert.equal(quiet.stdout.includes(TOKEN), false);
    assert.equal(quiet.stdout.includes(PRIVATE), false);

    const json = await crypto(["--probe-tls", "--json"], env);
    const text = await crypto(["--probe-tls"], env);
    const cbom = await crypto(["--probe-tls", "--format", "cbom"], env);
    for (const ran of [json, text, cbom]) {
      assert.equal(ran.status, 0, ran.stderr);
      assert.equal(ran.stderr, "");
      assert.equal(ran.stdout.includes("127.0.0.1"), false);
      assert.equal(ran.stdout.includes(TOKEN), false);
      assert.equal(ran.stdout.includes(PRIVATE), false);
      assert.equal(ran.stdout.includes("-----BEGIN"), false);
    }
    const probed = JSON.parse(json.stdout) as CryptoInventoryReport;
    const alarm = probed.rows.find((row) => row.id === "outbound-tls.alarm.alarm-1");
    assert.equal(alarm?.status, "error");
    assert.ok(alarm?.reason === "tls-error" || alarm?.reason === "tls-timeout");
    assert.equal(alarm?.class, null);
    assert.equal(probed.rows.some((row) => row.id.endsWith(".peer-key")), false);
    assert.equal(probed.rows.find((row) => row.id === "inbound-tls")?.reason, "external-termination-unobserved");
    const textLines = text.stdout.trimEnd().split("\n");
    const coverageAt = textLines.indexOf("signing-coverage");
    assert.ok(coverageAt > 0);
    assert.ok(probed.signingCoverage.length > 0);
    assert.equal(textLines.length, coverageAt + 1 + probed.signingCoverage.length);
    const textRows = textLines
      .slice(1, coverageAt)
      .map((line) => {
        const field = (name: string) => line.split(" ").find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1);
        return { id: field("id"), status: field("status"), algorithm: field("algorithm"), class: field("class"), reason: field("reason") };
      });
    assert.deepEqual(
      textRows,
      probed.rows.map((row) => ({
        id: row.id,
        status: row.status,
        algorithm: row.algorithm ?? "-",
        class: row.class ?? "-",
        reason: row.reason ?? "-",
      })),
    );
    const bom = JSON.parse(cbom.stdout) as { metadata: { properties: { name: string; value: string }[] } };
    const stored = bom.metadata.properties.filter((property) => property.name.startsWith("verax:crypto:row:")).map((property) => JSON.parse(property.value) as CryptoInventoryRow);
    assert.deepEqual(stored, probed.rows);
  });

  it("treats an empty --state as a missing value and keeps the environment selection", async () => {
    const dir = tempDir();
    try {
      const dropped = await crypto(["--state", ""], { VERAX_STATE_DIR: dir, VERAX_ANCHOR_TOKEN: TOKEN });
      assert.equal(dropped.status, 64);
      assert.equal(dropped.stderr, "crypto-usage\n");
      assert.equal(dropped.stdout, "");
      assert.equal(dropped.stdout.includes(TOKEN), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads a Windows environment name without regard to case", { skip: process.platform === "win32" ? false : "Windows environment names are case-insensitive; this copy is checked there" }, async () => {
    const dir = tempDir();
    const missing = join(dir, "missing-state");
    try {
      const ran = await crypto([], { verax_state_dir: missing, VERAX_ANCHOR_TOKEN: TOKEN });
      assert.equal(ran.status, 77);
      assert.equal(ran.stderr, "crypto-state-dir\n");
      assert.equal(ran.stdout, "");
      assert.equal(ran.stderr.includes(TOKEN), false);
      assert.equal(ran.stderr.includes(missing), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs the built command without changing the directory it was given", () => {
    const dir = tempDir();
    try {
      writeFileSync(join(dir, "note.txt"), "unchanged");
      const before = treeHash(dir);
      const env = cleanEnv({ VERAX_ANCHOR_TOKEN: TOKEN, VERAX_ANCHOR_SERVICE: `https://${HOST}/anchor` });
      const help = spawnSync(process.execPath, [distCli, "crypto", "--help"], { cwd: dir, env, encoding: "utf8" });
      assert.equal(help.status, 0, help.stderr);
      assert.match(help.stdout, /^verax - /);
      assert.match(help.stdout, /\[--probe-tls\]/);
      assert.equal(help.stdout.includes("schemaVersion=1"), false);
      const ran = spawnSync(process.execPath, [distCli, "crypto", "--json"], { cwd: dir, env, encoding: "utf8" });
      if (refusedAsElevated(ran.status, ran.stderr)) {
        assert.equal(treeHash(dir), before);
        return;
      }
      assert.equal(ran.status, 0, ran.stderr);
      assert.equal(ran.stderr, "");
      assert.ok(ran.stdout.endsWith("\n"));
      const report = JSON.parse(ran.stdout) as CryptoInventoryReport;
      assert.equal(report.observer.process, "verax crypto");
      assert.equal(report.rows.find((row) => row.id === "outbound-tls.anchor.anchor-1")?.reason, "tls-not-probed");
      assert.equal(ran.stdout.includes(HOST), false);
      assert.equal(ran.stdout.includes(TOKEN), false);
      assert.equal(treeHash(dir), before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
