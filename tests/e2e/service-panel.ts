/**
 * Run by the install workflow after the existing upgrade steps. It installs a
 * service with the panel, checks the identity answer, then the upgrade and
 * removal of the two panel files. Linux and macOS also run `verax panel` under
 * a virtual terminal. Windows measures the normal-window function with
 * injection, because the job has no unelevated terminal of the same SID.
 *
 *   service-panel.ts <tarballs>
 */
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { askPanelIdentity, PANEL_IDENTITY_FILE, PANEL_RECORD_FILE, readPanelRecord } from "../../packages/body/src/panel-identity.ts";
import { uninstalled } from "./uninstall.ts";

const tarballs = process.argv[2] ?? "";
assert.ok(tarballs !== "", "usage: service-panel.ts <tarballs>");

const win = process.platform === "win32";
const mac = process.platform === "darwin";
const PORT = 8801;
// The port of a new install that names none, or a later one when this machine cannot give it, and one that is named.
let PANEL = 8790;
const MOVED = 18795;
const files = process.env.ProgramFiles ?? "";
const data = process.env.ProgramData ?? "";
const prefix = win ? join(files, "verax-cli") : "/opt/verax-cli";
const cli = join(prefix, ...(win ? [] : ["lib"]), "node_modules", "@verax-ai", "body", "dist", "cli.js");
const veraxBin = win ? join(prefix, "verax.cmd") : join(prefix, "bin", "verax");
const codeDir = win ? join(files, "Verax") : mac ? "/Library/Verax/code" : "/opt/verax";
const stateDir = win ? join(data, "Verax", "state") : mac ? "/Library/Application Support/Verax/state" : "/var/lib/verax";
const here = dirname(fileURLToPath(import.meta.url));

const elevated = (argv: string[]): string[] => (win ? argv : ["sudo", "-E", "env", `PATH=${process.env.PATH}`, ...argv]);

function run(argv: string[], env?: NodeJS.ProcessEnv): { status: number | null; text: string } {
  const done = spawnSync(argv[0]!, argv.slice(1), { encoding: "utf8", env: env ?? process.env, timeout: 10 * 60_000 });
  if (done.error) throw done.error;
  return { status: done.status, text: `${done.stdout}${done.stderr}` };
}

function ok(argv: string[]): string {
  const done = run(argv);
  assert.equal(done.status, 0, `${argv.join(" ")}\n${done.text}`);
  return done.text;
}

/** Windows PowerShell finds its own modules only without the module path of the PowerShell 7 this job is typed in. */
function windowsPowerShell(command: string): string {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toLowerCase() !== "psmodulepath"));
  const done = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command], env);
  assert.equal(done.status, 0, `${command}\n${done.text}`);
  return done.text;
}

const verax = (...args: string[]) => run(elevated([process.execPath, cli, ...args]));
function veraxOk(...args: string[]): string {
  const done = verax(...args);
  console.log(`$ verax ${args.join(" ")}\n${done.text}`);
  assert.equal(done.status, 0, `verax ${args.join(" ")} ended with ${done.status}\n${done.text}`);
  return done.text;
}

const node = (script: string, ...args: string[]): string => ok(elevated([process.execPath, "-e", script, ...args]));
const present = (path: string): boolean => node("process.stdout.write(String(require('fs').existsSync(process.argv[1])))", path) === "true";

function invokingSid(): string {
  return /S-1-[0-9-]+/.exec(ok(["whoami", "/user"]))![0];
}

function recordPath(): string {
  return win ? join(data, "Verax", "agent-token", invokingSid(), PANEL_RECORD_FILE) : join(codeDir, PANEL_RECORD_FILE);
}

function keyPath(): string {
  return join(stateDir, PANEL_IDENTITY_FILE);
}

async function identityHolds(port: number): Promise<void> {
  const record = readPanelRecord(recordPath());
  assert.ok(record, recordPath());
  assert.equal(record.origin, `http://localhost:${port}`);
  assert.equal(await askPanelIdentity(record), "yes");
}

/** What a connection to a port ends with: "open", or the code of its error. */
function knock(host: string, port: number): Promise<string> {
  return new Promise((resolve) => {
    const socket = connect({ host, port });
    const end = (what: string): void => {
      socket.destroy();
      resolve(what);
    };
    socket.setTimeout(10_000, () => end("no answer"));
    socket.once("connect", () => end("open"));
    socket.once("error", (err) => end((err as NodeJS.ErrnoException).code ?? err.message));
  });
}

/** Refused on both loopbacks, or a machine without the second one. Any other error says nothing about the panel. */
async function silent(port: number): Promise<void> {
  for (const host of ["127.0.0.1", "::1"]) {
    const what = await knock(host, port);
    assert.ok(what === "ECONNREFUSED" || (host === "::1" && /^(EADDRNOTAVAIL|EAFNOSUPPORT)$/.test(what)), `${host} ${port}: ${what}`);
  }
}

async function panelShut(): Promise<void> {
  for (const port of [PANEL, MOVED]) await silent(port);
  assert.equal(existsSync(recordPath()), false, "panel.json is still there");
  assert.equal(present(keyPath()), false, "panel-identity.pem is still there");
}

function readableNotWritable(path: string): void {
  readFileSync(path);
  let wrote = false;
  try {
    writeFileSync(path, readFileSync(path));
    wrote = true;
  } catch {
    wrote = false;
  }
  assert.equal(wrote, false, `${path} was writable`);
}

function panelUnderTerminal(): void {
  const env = { ...process.env, SSH_CONNECTION: "127.0.0.1 65535 127.0.0.1 22" };
  // `script` on macOS reads a terminal or a pipe. It refuses a socket, which is what spawnSync gives, and /dev/null.
  const command = mac ? 'script -q /dev/null "$0" panel' : 'script -qec "$0 panel" /dev/null';
  const ran = run(["sh", "-c", `: | ${command}`, veraxBin], env);
  console.log(ran.text);
  assert.equal(ran.status, 0, ran.text);
  assert.ok(ran.text.includes(`http://localhost:${PANEL}/`), ran.text);
  // The line it shows for a new code, typed as it stands.
  const line = /^ +(sudo .+ operator enroll --panel --state .+?)\r?$/m.exec(ran.text)?.[1];
  assert.ok(line, ran.text);
  const typed = run(["sh", "-c", line]);
  assert.equal(typed.status, 0, `${line}\n${typed.text}`);
  assert.match(typed.text, /^[0-9]{8}$/m);
}

if (existsSync(cli)) uninstalled({ from: "any" });
// Another program at one of the ports would make every answer below mean nothing.
for (const port of [PANEL, MOVED]) await silent(port);

veraxOk("install", "--from-tarballs", tarballs, "--port", String(PORT));
assert.equal((await fetch(`http://127.0.0.1:${PORT}/healthz`)).status, 200);
PANEL = Number(new URL(readPanelRecord(recordPath())?.origin ?? "http://localhost:1").port);
assert.ok(PANEL >= 8790 && PANEL < 8800, String(PANEL));
await identityHolds(PANEL);
// What `verax panel` tells an administrator to type for a new code.
assert.match(veraxOk("operator", "enroll", "--panel", "--state", stateDir), /^[0-9]{8}$/m);
if (!win) {
  readableNotWritable(recordPath());
  panelUnderTerminal();
} else {
  const sid = invokingSid();
  const svc = /S-1-[0-9-]+/.exec(windowsPowerShell("(Get-LocalUser -Name 'verax-svc').SID.Value"))![0];
  // By SID and number: the text form writes the built-in administrator, who this job runs as, as LA.
  const rules = windowsPowerShell(
    `(Get-Acl -LiteralPath '${recordPath().replace(/'/g, "''")}').GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { "$($_.IdentityReference.Value) $($_.AccessControlType) $([int]$_.FileSystemRights)" }`,
  ).trim().split(/\r?\n/);
  console.log(rules.join("\n"));
  assert.equal(rules.some((rule) => rule.startsWith(`${svc} `)), false, "the service account may read where its panel is recorded");
  const mine = rules.filter((rule) => rule.startsWith(`${sid} `));
  // Read, or read and execute, with synchronize: nothing that writes, deletes or changes who may.
  assert.ok(mine.length === 1 && /^\S+ Allow (1179785|1179817)$/.test(mine[0]!), rules.join("\n"));
  ok([process.execPath, "--experimental-strip-types", join(here, "panel-window.ts")]);
}

uninstalled({ from: "running", keep: true });
veraxOk("install", "--force", "--from-tarballs", tarballs, "--port", String(PORT), "--no-panel");
await panelShut();

uninstalled({ from: "running", keep: true });
veraxOk("install", "--force", "--from-tarballs", tarballs, "--port", String(PORT));
await panelShut();

uninstalled({ from: "running", keep: true });
veraxOk("install", "--force", "--from-tarballs", tarballs, "--port", String(PORT), "--panel-port", String(MOVED));
await identityHolds(MOVED);
await silent(PANEL);

uninstalled({ from: "running", keep: true });
veraxOk("install", "--force", "--from-tarballs", tarballs, "--port", String(PORT), "--no-panel");
await panelShut();

// The removal of a service whose panel is open.
uninstalled({ from: "running", keep: true });
veraxOk("install", "--force", "--from-tarballs", tarballs, "--port", String(PORT), "--panel-port", String(MOVED));
await identityHolds(MOVED);

uninstalled({ from: "running" });
await panelShut();
assert.equal(existsSync(codeDir), false, "the code directory after uninstall");
console.log("ok: panel of the installed service");
