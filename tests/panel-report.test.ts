/**
 * The operator panel's report is `verax report` made in a process of its own.
 * What these tests hold it to: the bytes are the command's, the process reads
 * and writes nothing else, there is one at a time, it does not outlive what
 * asked for it, and the body answers meanwhile.
 */
import { strict as assert } from "node:assert";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { appendFileSync, constants, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { get, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { exportJWK, generateKeyPair, SignJWT } from "jose";

import { credentialsPath, removeCredential } from "../packages/body/src/operator-credentials.ts";
import { openOperatorDoor, PANEL_IDLE_MS } from "../packages/body/src/operator-door.ts";
import { readPanelFiles } from "../packages/body/src/panel-files.ts";
import { runReport } from "../packages/body/src/report-cli.ts";
import { createReportRunner, REPORT_HEAP_MIB, type ReportAnswer } from "../packages/body/src/report-runner.ts";
import { CLOSE_GRACE_MS, listen, operatorDoorOf, operatorPanelOf } from "../packages/body/src/server.ts";
import { freePort, V4 } from "./loopback-ports.ts";
import { approvePolicyFile, AUDIENCE, hold, ISSUER, type Body } from "./operator-door-fixture.ts";
import { call, NO_SETUP, panelAt, refusal, save, session, type Seat } from "./panel-seat.ts";
import { mintSoftwarePasskey, type SoftwarePasskey } from "./software-passkey.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const bodySrc = join(root, "packages", "body", "src");
const vectors = join(root, "test-vectors", "v1");
const WINDOW = { from: "2020-01-01", to: "2099-12-31" };
const never = new AbortController().signal;

const drop = (dir: string): void => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
const text = (made: ReportAnswer): string => {
  assert.ok(made.ok, JSON.stringify(made));
  return made.body.toString("utf8");
};

/** What `verax report` prints and writes for this directory. */
async function atTheTerminal(dir: string, scratch: string): Promise<{ json: string; html: string }> {
  const lines: string[] = [];
  const out = join(scratch, `${String(Math.random()).slice(2)}.html`);
  await runReport([dir, "--from", WINDOW.from, "--to", WINDOW.to, "--json", "--out", out], (line) => lines.push(line));
  assert.equal(lines.length, 1);
  return { json: lines[0]!, html: readFileSync(out, "utf8") };
}

/** Every file under `dir`, by name, length and content. */
function listing(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name))
    .sort()
    .map((path) => `${relative(dir, path)} ${createHash("sha256").update(readFileSync(path)).digest("hex")}`);
}

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

async function until(what: string, ok: () => boolean, ms = 15_000): Promise<void> {
  const end = Date.now() + ms;
  while (!ok()) {
    if (Date.now() > end) throw new Error(`not in ${ms} ms: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

describe("the panel's report, the process", () => {
  let scratch = "";
  before(() => {
    scratch = mkdtempSync(join(tmpdir(), "verax-panel-report-"));
  });
  after(() => drop(scratch));

  /** A stand-in for the entry file, which does what `code` says. */
  const entry = (name: string, code: string): string => {
    const path = join(scratch, `${name}.mjs`);
    writeFileSync(path, code);
    return path;
  };
  const job = { stateDir: ".", ...WINDOW, format: "json" as const };

  /** A copy of a vector with its operator's passkey where a body keeps it. */
  const vector = (name: string): string => {
    const dir = join(scratch, `v-${name}-${String(Math.random()).slice(2)}`);
    cpSync(join(vectors, name, "ledger"), dir, { recursive: true });
    const pinned = join(vectors, name, "pins", "operator-credentials.json");
    if (existsSync(pinned)) copyFileSync(pinned, credentialsPath(dir));
    return dir;
  };

  it("R1 gives the command's bytes for every test vector, and the command's verdict for ledgers that are not whole", async () => {
    const dirs = new Map(readdirSync(vectors).map((name) => [name, vector(name)]));
    const changed = (name: string, change: (dir: string) => void): void => {
      const dir = vector("valid-full");
      change(dir);
      dirs.set(name, dir);
    };
    changed("a passkey taken out of use since", (dir) => {
      const { credentials } = JSON.parse(readFileSync(credentialsPath(dir), "utf8")) as { credentials: { id: string }[] };
      assert.ok(credentials.length > 0);
      removeCredential(dir, credentials[0]!.id);
    });
    changed("a start record that does not read", (dir) => writeFileSync(join(dir, "starts.jsonl"), "{\n"));
    changed("half an approval line", (dir) => writeFileSync(join(dir, "approvals.jsonl"), '{"ref":"half'));
    changed("an approval line that never reads", (dir) => writeFileSync(join(dir, "approvals.jsonl"), "no\n{}\n"));
    changed("no effects file", (dir) => rmSync(join(dir, "effects.jsonl")));
    changed("a changed record", (dir) => {
      const path = join(dir, "decisions.jsonl");
      writeFileSync(path, readFileSync(path, "utf8").replace("allow", "deny"));
    });
    dirs.set("no record at all", join(scratch, "empty"));
    mkdirSync(join(scratch, "empty"));
    dirs.set("no such directory", join(scratch, "nowhere"));

    const verdicts: Record<string, boolean> = {};
    const left = [...dirs];
    const lane = async (): Promise<void> => {
      const runner = createReportRunner();
      for (let next = left.shift(); next; next = left.shift()) {
        const [name, dir] = next;
        const wanted = await atTheTerminal(dir, scratch);
        assert.equal(text(await runner.run({ stateDir: dir, ...WINDOW, format: "json" }, never)), wanted.json, name);
        verdicts[name] = (JSON.parse(wanted.json) as { verification: { ok: boolean } }).verification.ok;
        // The page is made of the same report: one vector that fails says enough of the others.
        if (name.startsWith("fail-") && name !== "fail-record-signature") continue;
        assert.equal(text(await runner.run({ stateDir: dir, ...WINDOW, format: "html" }, never)), wanted.html, name);
      }
    };
    await Promise.all([lane(), lane(), lane(), lane()]);
    assert.equal(Object.keys(verdicts).length, dirs.size);
    assert.deepEqual([verdicts["valid-full"], verdicts["valid-full-2"]], [true, true]);
    assert.deepEqual(
      ["a changed record", "no record at all", "no such directory", "fail-record-signature"].map((name) => verdicts[name]),
      [false, false, false, false],
    );
  });

  it("R2 reads a relative state directory where the body does, not where its own files are", async () => {
    const dir = vector("valid-full");
    const back = process.cwd();
    // From beside it: there is no relative path from one Windows drive to another.
    process.chdir(scratch);
    try {
      const from = relative(process.cwd(), dir);
      assert.equal(isAbsolute(from), false, from);
      const made = text(await createReportRunner().run({ stateDir: from, ...WINDOW, format: "json" }, never));
      assert.equal(made, (await atTheTerminal(dir, scratch)).json);
    } finally {
      process.chdir(back);
    }
  });

  it("R3 changes no file, opens none to write, and does not open a key, a token or a setting", async () => {
    const dir = vector("valid-full");
    mkdirSync(join(dir, "keys"), { recursive: true });
    mkdirSync(join(dir, "local-issuer"));
    const secrets = [join("keys", "record.private.pem"), "agent.token", "verax.env", join("local-issuer", "key.pem")];
    for (const name of secrets) writeFileSync(join(dir, name), "not for the report\n");
    const was = listing(dir);
    const log = join(scratch, "calls.txt");
    // Loaded before the entry file, so what every module of it calls comes through here.
    const watch = entry(
      "watch",
      `import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const real = { append: fs.appendFileSync, open: fs.openSync };
const log = ${JSON.stringify(log)};
let quiet = false;
const note = (line) => { if (quiet) return; quiet = true; real.append(log, line + "\\n"); quiet = false; };
const writes = ["write", "writev", "appendFile", "writeFile", "mkdir", "mkdtemp", "rm", "rmdir", "unlink", "rename", "truncate", "ftruncate", "chmod", "fchmod", "lchmod", "chown", "fchown", "lchown", "utimes", "futimes", "lutimes", "link", "symlink", "copyFile", "cp"];
for (const holder of [fs, fs.promises])
  for (const name of writes.flatMap((n) => [n, n + "Sync"]))
    if (typeof holder[name] === "function") { const was = holder[name]; holder[name] = function (...a) { note("WRITE " + name + " " + String(a[0])); return was.apply(this, a); }; }
fs.createWriteStream = (path) => { note("WRITE createWriteStream " + String(path)); throw new Error("no"); };
for (const holder of [fs, fs.promises])
  for (const name of ["open", "openSync", "readFile", "readFileSync", "createReadStream"])
    if (typeof holder[name] === "function") { const was = holder[name]; holder[name] = function (path, flags, ...a) { note("OPEN " + String(path) + " " + (name.startsWith("open") ? String(flags ?? "r") : "r")); return was.call(this, path, flags, ...a); }; }
syncBuiltinESMExports();
`,
    );
    const child = spawn(
      process.execPath,
      ["--import", new URL(`file:///${watch.replace(/\\/g, "/").replace(/^\//, "")}`).href, "--experimental-strip-types", join(bodySrc, "report-job.ts")],
      // As the runner starts it: what this test process was itself started with stays here.
      { stdio: ["pipe", "pipe", "ignore"], windowsHide: true, env: { SystemRoot: process.env.SystemRoot, NODE_V8_COVERAGE: "" } },
    );
    child.stdout.resume();
    child.stdin.end(JSON.stringify({ v: 1, stateDir: dir, ...WINDOW, format: "html" }));
    assert.deepEqual(await once(child, "close"), [0, null]);
    const calls = readFileSync(log, "utf8").trim().split("\n");
    assert.deepEqual(calls.filter((line) => line.startsWith("WRITE")), []);
    const opened = calls.map((line) => /^OPEN (.*) (\S+)$/.exec(line)!).filter(([, path]) => path!.startsWith(dir));
    // As a number the flags hold more than how it was opened: on Linux and macOS, that no link is followed.
    const { O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND } = constants;
    const reads = (flags: string): boolean => flags === "r" || (/^\d+$/.test(flags) && (Number(flags) & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) === 0);
    assert.deepEqual([...new Set(opened.map(([, , flags]) => flags!))].filter((flags) => !reads(flags)), []);
    const names = opened.map(([, path]) => relative(dir, path!));
    assert.ok(names.includes("decisions.jsonl"), names.join(" "));
    assert.deepEqual(names.filter((name) => secrets.includes(name) || name.startsWith("keys") && name.includes("private")), []);
    assert.deepEqual(listing(dir), was);
  });

  it("R4 the process is told of the body's settings nothing, and is asked on stdin only", async () => {
    const shows = entry("shows", `const v = JSON.stringify({ env: process.env, argv: process.argv.slice(2), exec: process.execArgv, cwd: process.cwd() });
process.stdin.resume().once("end", () => process.stdout.write(Buffer.byteLength(v) + "\\n" + v));`);
    const mine = { VERAX_STATE_DIR: "a-place", VERAX_LOCAL_KEY: "a-secret", NODE_OPTIONS: "--no-warnings", AWS_SECRET_ACCESS_KEY: "another", NODE_V8_COVERAGE: scratch };
    const had = Object.fromEntries(Object.keys(mine).map((name) => [name, process.env[name]]));
    Object.assign(process.env, mine);
    let seen: { env: Record<string, string>; argv: string[]; exec: string[]; cwd: string };
    try {
      seen = JSON.parse(text(await createReportRunner({ entry: shows }).run(job, never)));
    } finally {
      for (const [name, value] of Object.entries(had)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
    // Windows gives every process these of its own accord; macOS the last one.
    const system = ["HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "PATH", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "USERDOMAIN", "USERNAME", "USERPROFILE", "WINDIR", "__CF_USER_TEXT_ENCODING"];
    assert.deepEqual(Object.keys(seen.env).filter((name) => name !== "NODE_V8_COVERAGE" && !system.includes(name.toUpperCase())), []);
    if (process.platform !== "win32") assert.equal(seen.env.PATH, undefined);
    assert.equal(seen.env.NODE_V8_COVERAGE ?? "", "");
    assert.deepEqual([seen.argv, seen.exec], [[], [`--max-old-space-size=${REPORT_HEAP_MIB}`]]);
    assert.equal(relative(join(root, "packages", "body"), seen.cwd), "");
  });

  it("R5 every way of not finishing is an answer, and the next report is made", async () => {
    const said: string[] = [];
    const write = process.stderr.write;
    process.stderr.write = ((chunk: string | Uint8Array) => (said.push(String(chunk)), true)) as typeof process.stderr.write;
    const wait = "setInterval(() => {}, 1000);";
    try {
      for (const [name, code, why, log, opts] of [
        ["a report cut short", 'process.stdout.write("10\\nabc");', "failed", /not whole/, {}],
        ["no length", 'process.stdout.write("{}");', "failed", /not whole/, {}],
        ["nothing", "", "failed", /not whole/, {}],
        ["a fault", 'process.stdout.write("2\\n{}"); throw new Error("why\\u001b[2J");', "failed", /exit code 1: [\s\S]*Error: why\\u001b\[2J/, {}],
        ["a signal", 'process.kill(process.pid, "SIGKILL");', "failed", /ended by SIG|exit code 1/, {}],
        ["too much", 'process.stdout.write("x".repeat(5000)); ' + wait, "failed", /more than 4000 bytes/, { maxBytes: 4000 }],
        ["too long", wait, "too-slow", /not done in 300 ms/, { timeMs: 300 }],
        ["talks without end", 'setInterval(() => process.stderr.write("y".repeat(60000)), 1);', "too-slow", /not done in 900 ms/, { timeMs: 900 }],
      ] as const) {
        const started: ChildProcess[] = [];
        const runner = createReportRunner({ entry: entry("ends", code), started: (child) => started.push(child), ...opts });
        said.length = 0;
        assert.deepEqual(await runner.run(job, never), { ok: false, why }, name);
        assert.match(said.join(""), log, name);
        assert.ok(said.join("").length < 6000 && !said.join("").includes("\u001b"), name);
        assert.ok(!alive(started[0]!.pid!), name);
        entry("ends", 'process.stdout.write("2\\n{}");');
        if (!("timeMs" in opts)) assert.equal(text(await runner.run(job, never)), "{}", name);
      }
      const node = process.execPath;
      const runner = createReportRunner({ entry: entry("ends", 'process.stdout.write("2\\n{}");') });
      try {
        process.execPath = join(scratch, "no-such-node");
        assert.deepEqual(await runner.run(job, never), { ok: false, why: "failed" });
        assert.match(said.join(""), /not started/);
      } finally {
        process.execPath = node;
      }
      assert.equal(text(await runner.run(job, never)), "{}");
    } finally {
      process.stderr.write = write;
    }
  });

  it("R6 there is one at a time, until its process is seen to have ended, and none after a stop", async () => {
    const started: ChildProcess[] = [];
    const runner = createReportRunner({ entry: entry("waits", "setInterval(() => {}, 1000);"), started: (child) => started.push(child) });
    const over = new AbortController();
    const running = runner.run(job, over.signal);
    assert.deepEqual(await runner.run({ ...job, format: "html" }, never), { ok: false, why: "busy" });
    // Held back, as an end the system is slow to give: the place stays taken.
    const kill = started[0]!.kill.bind(started[0]);
    let asked = 0;
    started[0]!.kill = () => ((asked += 1), true);
    over.abort();
    assert.equal(asked, 1);
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.deepEqual(await runner.run(job, never), { ok: false, why: "busy" });
    kill("SIGKILL");
    assert.deepEqual(await running, { ok: false, why: "cancelled" });

    const gone = new AbortController();
    gone.abort();
    assert.deepEqual(await runner.run(job, gone.signal), { ok: false, why: "cancelled" });

    const last = runner.run(job, never);
    runner.stop();
    assert.deepEqual(await last, { ok: false, why: "closing" });
    assert.deepEqual(await runner.run(job, never), { ok: false, why: "closing" });
    assert.equal(started.length, 3);
    assert.deepEqual(started.map((child) => alive(child.pid!)), [false, false, false]);
  });

  it("R7 the file that starts the process is not reached from the path of a tool call", () => {
    const reached = new Set<string>();
    const walk = (path: string): void => {
      if (reached.has(path)) return;
      reached.add(path);
      for (const [, next] of readFileSync(path, "utf8").matchAll(/(?:from|import)\s+"(\.[^"]+\.ts)"/g)) walk(join(dirname(path), next!));
    };
    walk(join(bodySrc, "wiring.ts"));
    assert.ok(reached.has(join(bodySrc, "tools", "memory.ts")));
    assert.ok(!reached.has(join(bodySrc, "report-runner.ts")));
    const by = readdirSync(bodySrc, { recursive: true, encoding: "utf8" })
      .filter((name) => name.endsWith(".ts") && /"\.\/report-(runner|job)\.ts"/.test(readFileSync(join(bodySrc, name), "utf8")));
    assert.deepEqual(by.sort(), ["operator-door.ts", "report-runner.ts", "server.ts"]);
  });
});

type Got = { status: number; headers: IncomingHttpHeaders; body: Buffer };

describe("the panel's report, over HTTP", () => {
  let scratch = "";
  before(() => {
    scratch = mkdtempSync(join(tmpdir(), "verax-panel-report-"));
  });
  after(() => drop(scratch));

  const DAY = new Date().toISOString().slice(0, 10);
  const route = (format: string, from = WINDOW.from, to = WINDOW.to): string => `/api/report?from=${from}&to=${to}&format=${format}`;

  /** The answer as it came, and a way to hang up before it has. */
  function ask(seat: Seat, path: string, token: string, headers: Record<string, string> = {}): { got: Promise<Got>; hangUp: () => void } {
    const req = get({ host: V4, port: seat.port, path, headers: { host: new URL(seat.origin).host, authorization: `Bearer ${token}`, ...headers } });
    const got = new Promise<Got>((resolve, reject) => {
      req.once("error", reject);
      req.once("response", (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.once("error", reject);
        res.once("end", () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks) }));
      });
    });
    got.catch(() => undefined);
    return { got, hangUp: () => void req.destroy() };
  }
  const errorOf = (got: Got): [number, unknown] => [got.status, (JSON.parse(got.body.toString("utf8")) as { error?: unknown }).error];

  type Rig = Body & { panel: Seat; at: Seat; door: Seat; passkey: SoftwarePasskey; token: string; started: ChildProcess[] };

  /** A body with a panel. `slow` makes its reports wait until the file `go` is there, and hold a processor meanwhile. */
  async function rig(slow: boolean): Promise<Rig & { go: () => void }> {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-panel-report-"));
    const passkey = mintSoftwarePasskey();
    save(stateDir, passkey, "panel");
    const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
    const jwksFile = join(stateDir, "jwks.json");
    writeFileSync(jwksFile, JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid: "local-1", alg: "ES256", use: "sig" }] }));
    const go = join(scratch, `go-${String(Math.random()).slice(2)}`);
    const waits = join(scratch, `waits-${String(Math.random()).slice(2)}.mjs`);
    writeFileSync(waits, `import { existsSync } from "node:fs"; while (!existsSync(${JSON.stringify(go)})); process.stdout.write("2\\n{}");`);
    const started: ChildProcess[] = [];
    const reports = createReportRunner({ started: (child) => started.push(child), ...(slow ? { entry: waits } : {}) });
    const config = panelAt(await freePort());
    const server = await listen(
      {
        issuer: ISSUER,
        jwksUrl: "",
        jwksFile,
        audience: AUDIENCE,
        stateDir,
        bindHost: V4,
        bindPort: 0,
        policyFile: approvePolicyFile(stateDir),
        tlsTerminated: false,
        operatorDoor: { origin: "https://door.example.test", rpID: "door.example.test", bindHost: V4, bindPort: 0 },
        operatorPanel: config,
      },
      { reports },
    );
    const portOf = (listener: { address(): AddressInfo | string | null } | null): number => (listener!.address() as AddressInfo).port;
    const panel: Seat = { port: portOf(operatorPanelOf(server)), origin: config.origin, rpID: config.rpID };
    const main = `http://${V4}:${portOf(server)}`;
    const doorPort = portOf(operatorDoorOf(server));
    let shut: Promise<void> | undefined;
    return {
      stateDir,
      main,
      doorPort,
      server,
      panel,
      at: { port: portOf(server), origin: main, rpID: "" },
      door: { port: doorPort, origin: "https://door.example.test", rpID: "door.example.test" },
      passkey,
      token: await session(panel, passkey),
      started,
      go: () => writeFileSync(go, ""),
      local: (scope, sub = "agent-1") =>
        new SignJWT({ scope })
          .setProtectedHeader({ alg: "ES256", kid: "local-1" })
          .setIssuer(ISSUER)
          .setAudience(AUDIENCE)
          .setSubject(sub)
          .setJti(String(Math.random()))
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(privateKey),
      close: () => (shut ??= new Promise<void>((resolve) => server.close(() => resolve()))),
    };
  }

  /**
   * Asks until a report is being made. The process of the last one is gone a moment before the body has seen it end,
   * and until then the place is taken.
   */
  async function making(at: Rig, token: string): Promise<ReturnType<typeof ask>> {
    const before = at.started.length;
    for (const end = Date.now() + 15_000; ; ) {
      const report = ask(at.panel, route("json"), token);
      let refused: Got | undefined;
      report.got.then((got) => (refused = got), () => undefined);
      await until("a report is being made", () => at.started.length > before || refused !== undefined);
      if (at.started.length > before) return report;
      assert.deepEqual(errorOf(refused!), [503, "busy"]);
      assert.ok(Date.now() < end, "the place is not free again");
      await new Promise((next) => setTimeout(next, 20));
    }
  }

  async function withRig(slow: boolean, run: (at: Awaited<ReturnType<typeof rig>>) => Promise<void>): Promise<void> {
    const at = await rig(slow);
    try {
      await run(at);
    } finally {
      await at.close();
      drop(at.stateDir);
    }
  }

  it("R8 a running body's report is the command's, to the byte, as a file to keep", async () => {
    await withRig(false, async (at) => {
      await hold(at, "report-r8");
      const wanted = await atTheTerminal(at.stateDir, scratch);
      const json = await ask(at.panel, route("json"), at.token).got;
      assert.deepEqual([json.status, json.headers["content-type"]], [200, "application/json"]);
      assert.equal(json.body.toString("utf8"), wanted.json);
      const report = JSON.parse(wanted.json) as { recordCount: number; verification: { ok: boolean; problems: string[] } };
      assert.deepEqual(report.verification, { ...report.verification, ok: true, problems: [] });
      assert.ok(report.recordCount > 0);

      const html = await ask(at.panel, route("html"), at.token).got;
      assert.equal(html.body.toString("utf8"), wanted.html);
      assert.deepEqual(
        [html.status, html.headers["content-type"], html.headers["content-disposition"], html.headers["x-content-type-options"], html.headers["cache-control"]],
        [200, "text/html; charset=utf-8", 'attachment; filename="verax-report-2020-01-01-to-2099-12-31.html"', "nosniff", "no-store"],
      );

      // A sound ledger with nothing in the window counts nothing, and a ledger that is not sound has no counts.
      const early = JSON.parse((await ask(at.panel, route("json", "2020-01-01", "2020-01-01"), at.token).got).body.toString("utf8"));
      assert.deepEqual([early.verification.ok, early.recordCount], [true, 0]);
      appendFileSync(join(at.stateDir, "decisions.jsonl"), "{}\n");
      const bad = await ask(at.panel, route("json"), at.token).got;
      const told = JSON.parse(bad.body.toString("utf8"));
      assert.deepEqual([bad.status, told.verification.ok, told.recordCount], [200, false, null]);
    });
  });

  it("R9 is refused to everyone but the panel's own operator, and answers three parameters once each", async () => {
    await withRig(false, async (at) => {
      const away = mintSoftwarePasskey();
      save(at.stateDir, away);
      const elsewhere = await session(at.door, away);
      const path = route("json", DAY, DAY);
      for (const [who, token] of [
        ["nobody", undefined],
        ["the door's session", elsewhere],
        ["an agent", await at.local("verax:read verax:memory")],
        ["an audit token", await at.local("verax:read verax:audit verax:approve")],
      ] as const) {
        assert.deepEqual(refusal(await call(at.panel, "GET", path, { token })), [401, "unauthorized"], who);
      }
      assert.deepEqual(refusal(await call(at.door, "GET", path, { token: elsewhere })), [404, "not-found"]);
      for (const token of [undefined, at.token, await at.local("verax:read verax:audit verax:approve")]) {
        assert.deepEqual(refusal(await call(at.at, "GET", path, { token })), [404, "not-found"]);
      }
      for (const [query, error] of [
        ["", "bad-query"],
        [`from=${DAY}&to=${DAY}`, "bad-query"],
        [`from=${DAY}&to=${DAY}&format=json&format=json`, "bad-query"],
        [`from=${DAY}&from=${DAY}&format=json`, "bad-query"],
        [`from=${DAY}&to=${DAY}&format=json&dir=C:/`, "bad-query"],
        [`from=${DAY}&to=${DAY}&Format=json`, "bad-query"],
        [`from=${DAY}&to=${DAY}&format=text`, "bad-format"],
        [`from=${DAY}&to=${DAY}&format=`, "bad-format"],
        [`from=2026-12-02&to=2026-12-01&format=json`, "bad-window"],
        [`from=2026-02-30&to=2026-03-01&format=json`, "bad-window"],
        [`from=2026-2-3&to=2026-03-01&format=json`, "bad-window"],
        [`from=&to=&format=html`, "bad-window"],
        [`from=2026-12-01%0d%0aX-A:b&to=2026-12-01&format=html`, "bad-window"],
      ] as const) {
        assert.deepEqual(refusal(await call(at.panel, "GET", `/api/report?${query}`, { token: at.token })), [400, error], query);
      }
      assert.equal(at.started.length, 0);
    });
  });

  it("R9b a session that may not audit is refused, and nothing is started", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-panel-report-"));
    const passkey = mintSoftwarePasskey();
    save(stateDir, passkey, "panel");
    const config = panelAt(await freePort());
    const started: ChildProcess[] = [];
    const server = await openOperatorDoor({
      door: config,
      stateDir,
      services: {} as never,
      scopes: new Set(["verax:approve"]),
      panel: { inventoryFile: null, files: readPanelFiles(), downstream: [], setup: () => NO_SETUP, reports: createReportRunner({ started: (child) => started.push(child) }) },
    });
    try {
      const seat: Seat = { port: (server.address() as AddressInfo).port, origin: config.origin, rpID: config.rpID };
      const token = await session(seat, passkey);
      assert.deepEqual(refusal(await call(seat, "GET", route("json"), { token })), [403, "scope-missing"]);
      assert.equal(started.length, 0);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      drop(stateDir);
    }
  });

  it("R10 while one is made the agents are answered and the halt takes hold, and a second one is told to wait", async () => {
    await withRig(true, async (at) => {
      const agent = await at.local("verax:read verax:memory");
      const first = ask(at.panel, route("html"), at.token);
      await until("the report is being made", () => at.started.length === 1);
      for (const format of ["json", "html"]) {
        const second = await ask(at.panel, route(format), at.token).got;
        assert.deepEqual([...errorOf(second), second.headers["retry-after"]], [503, "busy", "5"]);
      }
      const inTime = async <T>(what: string, work: Promise<T>): Promise<T> => {
        const at0 = performance.now();
        const done = await work;
        assert.ok(performance.now() - at0 < 1_000, `${what} took ${Math.round(performance.now() - at0)} ms`);
        return done;
      };
      const put = (id: string) =>
        fetch(`${at.main}/mcp`, {
          method: "POST",
          headers: { authorization: `Bearer ${agent}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "memory.get", arguments: { id } } }),
        }).then((res) => res.text());
      await put("warm");
      await inTime("a health answer", fetch(`${at.main}/healthz`).then((res) => res.text()));
      await inTime("a tool call", put("one"));
      const halted = await inTime("the halt", call(at.panel, "POST", "/api/halt", { token: at.token, body: {} }));
      assert.equal(halted.status, 200, JSON.stringify(halted.body));
      assert.match(await inTime("a call after the halt", put("two")), /halt/i);
      assert.equal(at.started.length, 1);
      at.go();
      const done = await first.got;
      assert.deepEqual([done.status, done.body.toString("utf8")], [200, "{}"]);
      assert.equal((await ask(at.panel, route("json"), at.token).got).status, 200);
    });
  });

  it("R11 the process ends with the call, the session or the passkey that asked for it", async () => {
    await withRig(true, async (at) => {
      let token = at.token;
      const running = async (): Promise<{ report: ReturnType<typeof ask>; pid: number }> => {
        const report = await making(at, token);
        return { report, pid: at.started.at(-1)!.pid! };
      };
      const hungUp = await running();
      hungUp.report.hangUp();
      await until("the process ends when the caller hangs up", () => !alive(hungUp.pid));

      const signedOut = await running();
      assert.equal((await call(at.panel, "POST", "/api/signout", { token })).status, 200);
      assert.deepEqual(errorOf(await signedOut.report.got), [401, "unauthorized"]);
      assert.ok(!alive(signedOut.pid));

      token = await session(at.panel, at.passkey);
      const taken = await running();
      assert.ok(removeCredential(at.stateDir, at.passkey.id));
      assert.deepEqual(errorOf(await taken.report.got).slice(0, 1), [401]);
      assert.ok(!alive(taken.pid));

      // The place is free again each time.
      const other = mintSoftwarePasskey();
      save(at.stateDir, other, "panel");
      token = await session(at.panel, other);
      const last = await running();
      at.go();
      assert.equal((await last.report.got).status, 200);
    });
  });

  it("R11b asking for a report is use of the session from when it is asked, and a page's own poll is not", async () => {
    await withRig(true, async (at) => {
      const ends = async (): Promise<number> => (await call(at.panel, "GET", "/api/session", { token: at.token })).body.expiresAtMs as number;
      const was = await ends();
      await new Promise((next) => setTimeout(next, 50));
      const polled = ask(at.panel, route("json"), at.token, { "x-verax-poll": "1" });
      await until("a report is being made", () => at.started.length === 1);
      assert.equal(await ends(), was);
      polled.hangUp();
      await until("its process is gone", () => !alive(at.started[0]!.pid!));
      const from = Date.now();
      const report = await making(at, at.token);
      // It is not there yet, and the session already has its whole time again.
      const now = await ends();
      assert.ok(now >= from + PANEL_IDLE_MS && now > was, `${now - from}`);
      at.go();
      assert.equal((await report.got).status, 200);
    });
  });

  it("R12 a body that closes ends the report first, and does not wait for it", async () => {
    await withRig(true, async (at) => {
      const report = ask(at.panel, route("json"), at.token);
      await until("the report is being made", () => at.started.length === 1);
      const from = performance.now();
      const shut = at.close();
      assert.deepEqual(errorOf(await report.got), [503, "closing"]);
      await shut;
      assert.ok(performance.now() - from < CLOSE_GRACE_MS - 1_000, `closed in ${Math.round(performance.now() - from)} ms`);
      assert.ok(!alive(at.started[0]!.pid!));
    });
  });

  it("R13 what a report could not do is said without its reason", async () => {
    const stateDir = mkdtempSync(join(tmpdir(), "verax-panel-report-"));
    const passkey = mintSoftwarePasskey();
    save(stateDir, passkey, "panel");
    const config = panelAt(await freePort());
    let answer: ReportAnswer = { ok: false, why: "failed" };
    const server = await openOperatorDoor({
      door: config,
      stateDir,
      services: {} as never,
      panel: { inventoryFile: null, files: readPanelFiles(), downstream: [], setup: () => NO_SETUP, reports: { run: async () => answer, stop: () => undefined } },
    });
    try {
      const seat: Seat = { port: (server.address() as AddressInfo).port, origin: config.origin, rpID: config.rpID };
      const token = await session(seat, passkey);
      const told = async () => {
        const got = await ask(seat, route("html"), token).got;
        return [got.status, got.body.toString("utf8")];
      };
      assert.deepEqual(await told(), [500, '{"error":"report-failed"}']);
      answer = { ok: false, why: "too-slow" };
      assert.deepEqual(await told(), [503, '{"error":"report-too-slow"}']);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      drop(stateDir);
    }
  });
});
