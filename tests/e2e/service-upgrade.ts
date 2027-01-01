/**
 * Run by the install workflow on a machine with no Verax service on it, as the
 * account that ran the install's shell. It installs a service, uses it, upgrades it with the
 * two documented commands and checks what had to stay and what had to change.
 *
 *   service-upgrade.ts <tarballs> pr       installs this pull request's packages, and
 *                                          kills the first upgrade half way
 *   service-upgrade.ts <tarballs> 0.14.0   installs that release from the registry; 0.13.1 as well
 *
 * It removes the service at the end and looks for anything left behind.
 */
import { strict as assert } from "node:assert";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

import { uninstalled } from "./uninstall.ts";

const [tarballs = "", from = ""] = process.argv.slice(2);
assert.ok(tarballs !== "" && from !== "", "usage: service-upgrade.ts <tarballs> <pr|version>");

const win = process.platform === "win32";
const mac = process.platform === "darwin";
const PORT = 8801;
const DOOR = "http://localhost:8788";
const files = process.env.ProgramFiles ?? "";
const data = process.env.ProgramData ?? "";
const prefix = win ? join(files, "verax-cli") : "/opt/verax-cli";
const cli = join(prefix, ...(win ? [] : ["lib"]), "node_modules", "@verax-ai", "body", "dist", "cli.js");
const npmCli = join(dirname(process.execPath), ...(win ? [] : ["..", "lib"]), "node_modules", "npm", "bin", "npm-cli.js");
const codeDir = win ? join(files, "Verax") : mac ? "/Library/Verax/code" : "/opt/verax";
const stateDir = win ? join(data, "Verax", "state") : mac ? "/Library/Application Support/Verax/state" : "/var/lib/verax";
const keptMarker = win ? null : mac ? "/Library/Application Support/Verax/install-kept.json" : "/var/lib/verax-install.json";
const account = win ? "verax-svc" : mac ? "_verax" : "verax";
const packed = readdirSync(tarballs).filter((name) => name.endsWith(".tgz")).map((name) => join(tarballs, name));

/** The Windows runner is an administrator already. Elsewhere sudo keeps the invoking account's name. */
const elevated = (argv: string[]): string[] => (win ? argv : ["sudo", "-E", "env", `PATH=${process.env.PATH}`, ...argv]);

function run(argv: string[], input?: string): { status: number | null; text: string; out: string } {
  const done = spawnSync(argv[0]!, argv.slice(1), { encoding: "utf8", input: input ?? "", maxBuffer: 64 * 1024 * 1024, timeout: 10 * 60_000 });
  if (done.error) throw done.error;
  return { status: done.status, text: `${done.stdout}${done.stderr}`, out: done.stdout };
}

function ok(argv: string[], input?: string): string {
  const done = run(argv, input);
  assert.equal(done.status, 0, `${argv.join(" ")}\n${done.text}`);
  return done.out;
}

const verax = (...args: string[]) => run(elevated([process.execPath, cli, ...args]));
function veraxOk(...args: string[]): string {
  const done = verax(...args);
  console.log(`$ verax ${args.join(" ")}\n${done.text}`);
  assert.equal(done.status, 0, `verax ${args.join(" ")} ended with ${done.status}`);
  return done.out;
}

function adminCopy(specs: string[]): void {
  ok(elevated([process.execPath, npmCli, "install", "-g", "--prefix", prefix, "--no-audit", "--no-fund", ...specs]));
  if (win) return;
  ok(["sudo", "chown", "-R", "0:0", prefix]);
  ok(["sudo", "chmod", "-R", "go-w", prefix]);
}

/** Reads and writes in the state directory go through a child that may. */
const node = (script: string, ...args: string[]): string => ok(elevated([process.execPath, "-e", script, ...args]));
const digest = (name: string): string => createHash("sha256").update(node("process.stdout.write(require('fs').readFileSync(process.argv[1]).toString('base64'))", join(stateDir, name))).digest("hex");
const settings = (): string => node("process.stdout.write(require('fs').readFileSync(process.argv[1], 'utf8'))", join(stateDir, "verax.env"));
const present = (path: string): boolean => node("process.stdout.write(String(require('fs').existsSync(process.argv[1])))", path) === "true";
const hasAccount = (): boolean => run(win ? ["net", "user", account] : ["id", account]).status === 0;

function agentToken(): string {
  const file = win
    ? join(data, "Verax", "agent-token", /S-1-[0-9-]+/.exec(ok(["whoami", "/user"]))![0], "agent.token")
    : join(homedir(), ".verax", "agent.token");
  return ok([process.execPath, "-e", "process.stdout.write(require('fs').readFileSync(process.argv[1], 'utf8').trim())", file]);
}

/** Every question on a connection of its own: one that stood idle while a command ran here can be closed at the other end. */
const fresh = { connection: "close" };

async function call(name: string, args: Record<string, unknown>, token = agentToken()): Promise<{ status: number; text: string }> {
  const answer = await fetch(`http://127.0.0.1:${PORT}/mcp`, {
    method: "POST",
    headers: { ...fresh, authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
  });
  return { status: answer.status, text: await answer.text() };
}

/** The result of a call that worked. The door answers 200 for a call that was refused as well. */
function result(said: { status: number; text: string }): string {
  assert.equal(said.status, 200, said.text);
  const line = said.text.split(/\r?\n/).find((row) => row.startsWith("data:"));
  const answer = JSON.parse(line ? line.slice(5) : said.text) as { error?: unknown; result?: { isError?: boolean } };
  assert.ok(answer.error === undefined && answer.result !== undefined && answer.result.isError !== true, said.text);
  return JSON.stringify(answer.result);
}

async function put(id: string): Promise<void> {
  result(await call("memory.put", { id, body: { note: `kept ${id}` }, source: { uri: "file://e2e", retrievedAtMs: Date.now() }, validUntilMs: Date.now() + 86_400_000 }));
}

async function has(id: string): Promise<void> {
  const said = result(await call("memory.get", { id }));
  assert.ok(said.includes(`kept ${id}`), said);
}

async function answers(): Promise<void> {
  assert.equal((await fetch(`http://127.0.0.1:${PORT}/healthz`, { headers: fresh })).status, 200);
  assert.equal((await fetch(`${DOOR}/`, { headers: fresh })).status, 200, "the operator door");
}

process.on("exit", (code) => {
  if (code === 0) return;
  for (const name of ["body.log", "body.err"]) {
    const log = run(elevated([process.execPath, "-e", "process.stdout.write(require('fs').readFileSync(process.argv[1], 'utf8').slice(-4000))", join(stateDir, name)]));
    if (log.status === 0) console.log(`--- ${name}\n${log.out}`);
  }
});

const kept = ["keys/record.public.pem", "policy.json", "operator-credentials.json"];
const upgrade = ["install", "--force", "--from-tarballs", tarballs];

// An earlier step of the workflow may have left its service running.
if (existsSync(cli)) uninstalled({ from: from === "pr" ? "running" : "any" });

// The service as it was, with something of each kind in it.
adminCopy(from === "pr" ? packed : [`@verax-ai/body@${from}`]);
const first = ["install", ...(from === "pr" ? ["--from-tarballs", tarballs] : []), "--port", String(PORT), "--operator-door", DOOR];
// 0.13.1 asks npm for the attestations once, and npm calls one invalid whatever kept it from checking it. Later versions ask again themselves.
let done = verax(...first);
for (let tries = 1; tries < 3 && from === "0.13.1" && done.status !== 0 && done.text.includes("invalid attestation"); tries += 1) {
  console.log(done.text);
  done = verax(...first);
}
console.log(`$ verax ${first.join(" ")}\n${done.text}`);
assert.equal(done.status, 0, `verax ${first.join(" ")} ended with ${done.status}`);
await answers();
await put("before");
await has("before");
const pairing = veraxOk("operator", "enroll", "--state", stateDir).trim();
ok([process.execPath, "--experimental-strip-types", "tests/e2e/operator-door-probe.ts", DOOR, "enrol", pairing]);
node("require('fs').appendFileSync(process.argv[1], '# mine\\nVERAX_ALARM_RETRY_MS=1500\\n')", join(stateDir, "verax.env"));
const before = kept.map(digest);
const envBefore = settings();
const tokenBefore = agentToken();

// Up to 0.13.1 what an administrator's command wrote was root's.
veraxOk("halt", stateDir);
veraxOk("resume", stateDir);
const ofRoot = (): string => ok(["sudo", "find", stateDir, "!", "-user", account]);
if (!win) assert.equal(/halt-history\.jsonl/.test(ofRoot()), from === "0.13.1", ofRoot());

// The new command first looks, and stops nothing.
if (from !== "pr") adminCopy(packed);
const looked = verax("install", "--from-tarballs", tarballs);
console.log(looked.text);
assert.equal(looked.status, 78);
assert.match(
  looked.text,
  win && from === "pr" ? /If its install did not end well, or to install it again:/ : from === "pr" ? /To reinstall:/ : /To upgrade:/,
);
if (from !== "pr") assert.ok(looked.text.includes(`installed ${from}`));
assert.doesNotMatch(looked.text, /were not read|refuses|must be/);
await answers();
assert.equal(settings(), envBefore);

// An access list on macOS outlives a change of owner and mode: the upgrade has to take it off.
if (mac) ok(["sudo", "chmod", "+a", "everyone allow add_file,delete_child", join(stateDir, "keys")]);
uninstalled({ from: "running", keep: true, waitToo: from === "pr" });
assert.ok(hasAccount(), `${account} went away with --keep-state`);
assert.ok(!existsSync(codeDir));
if (keptMarker) assert.ok(present(keptMarker), "the kept marker");

if (!win) {
  // A second name of a file of root's in the kept directory: chown -R would give that file away.
  const theirs = join(dirname(stateDir), "verax-e2e-of-root");
  const planted = join(stateDir, "keys", "planted");
  ok(["sudo", "sh", "-c", 'echo root > "$1" && ln "$1" "$2"', "sh", theirs, planted]);
  const refused = verax(...upgrade);
  assert.equal(refused.status, 78, refused.text);
  assert.ok(refused.text.includes(`${planted} has a second name`), refused.text);
  assert.equal(node("process.stdout.write(String(require('fs').statSync(process.argv[1]).uid))", theirs), "0");
  assert.ok(!existsSync(codeDir), "a refused install left its code");
  ok(["sudo", "rm", planted, theirs]);
}

if (from === "pr") {
  // Killed as soon as the new code is there: the two commands must still finish the job.
  const [command, ...rest] = elevated([process.execPath, cli, ...upgrade]);
  const half = spawn(command!, rest, { stdio: "ignore" });
  const ended = new Promise<void>((resolve) => half.once("exit", () => resolve()));
  const landed = join(codeDir, "node_modules", "@verax-ai", "body", "package.json");
  for (let i = 0; i < 1200 && !present(landed) && half.exitCode === null; i += 1) await new Promise((resolve) => setTimeout(resolve, 100));
  assert.ok(present(landed), "the new code never came");
  assert.equal(half.exitCode, null, "the install ended before it could be killed");
  ok(win ? ["taskkill", "/T", "/F", "/PID", String(half.pid)] : ["sudo", "pkill", "-KILL", "-f", "[d]ist/cli.js install"]);
  if (!win) run(["sudo", "pkill", "-KILL", "-f", "[n]pm-cli.js"]);
  const late = setTimeout(() => assert.fail("the killed install did not end"), 60_000);
  await ended;
  clearTimeout(late);
  assert.notEqual(half.exitCode, 0, "the install was done before the kill");
  const answered = verax(...upgrade);
  assert.equal(answered.status, 78, answered.text);
  assert.match(answered.text, /uninstall --keep-state\r?\n.*install --force/);
  const cleared = uninstalled({ from: "any", keep: true });
  const said = `${cleared.last.stdout}${cleared.last.stderr}`;
  console.log(said);
  assert.equal(cleared.last.code, 0);
  assert.ok(hasAccount(), `${account} went away after a half install`);
  // Code without its list of files is put aside and named. Nothing in it is anybody's, so it goes, as the message says.
  const aside = / is kept as (.+?): it has no whole list /.exec(said)?.[1];
  if (aside !== undefined) {
    assert.ok(aside.startsWith(`${codeDir}.`) && dirname(aside) === dirname(codeDir), aside);
    node("require('fs').rmSync(process.argv[1], { recursive: true })", aside);
  }
}
// The upgrade gives the service what was root's.
veraxOk(...upgrade);

// No port and no door were named again: both are the ones it had.
await answers();
assert.ok(settings().startsWith(envBefore), "a line of the settings file changed");
assert.deepEqual(kept.map(digest), before, kept.join(", "));
assert.notEqual(agentToken(), tokenBefore);
assert.equal((await call("memory.get", { id: "before" }, tokenBefore)).status, 401, "the old token is not refused as one");
await has("before");
await put("after");
await has("after");
if (mac) assert.doesNotMatch(ok(["sudo", "ls", "-led", join(stateDir, "keys")]), /allow/);
if (keptMarker) assert.ok(!present(keptMarker), "the kept marker outlived a finished install");

// What an administrator types beside the running service: the service has to be able to read what each command wrote.
veraxOk("halt", stateDir);
assert.match((await call("memory.get", { id: "after" })).text, /denied:halted/);
veraxOk("resume", stateDir);
await has("after");
const canary = /^cny_[0-9a-f]+$/m.exec(veraxOk("canary", "add", "--state", stateDir))?.[0];
assert.ok(canary, "no canary id");
await has("after");
veraxOk("taint", "clear", stateDir, "--session", "nobody");
veraxOk("canary", "remove", "--state", stateDir, canary);
await has("after");
if (!win) assert.equal(ofRoot(), "", "a file the service does not own");
veraxOk("verify", stateDir);

uninstalled({ from: "running" });
assert.ok(!hasAccount(), `${account} is left behind`);
// macOS: 0.13.1 does not install where the directory above the state or the code is left.
for (const left of [codeDir, stateDir, ...(keptMarker ? [keptMarker] : []), ...(mac ? [dirname(stateDir), dirname(codeDir)] : [])]) assert.ok(!present(left), `${left} is left behind`);
console.log(`ok: upgraded from ${from}`);
