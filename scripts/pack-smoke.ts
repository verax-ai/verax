#!/usr/bin/env node
// Installs what npm would publish, from a directory that is not this one, and
// asks the installed thing to speak. The repository tree proves nothing here:
// Node does not run TypeScript out of node_modules, so a package whose entry
// points at src/*.ts installs cleanly and then fails on first import.
//
// Run: node --experimental-strip-types scripts/pack-smoke.ts [dir]
// With a directory, the three tarballs in it are the ones tried and nothing is
// packed: the release tries the files it is about to send.

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve as resolvePath } from "node:path";

import { defaultElevated } from "../packages/body/src/install.ts";
import { packReportFiles } from "./pack-report.ts";
import { readShipVersion } from "./sbom.ts";

const PACKAGES = ["@verax-ai/inventory", "@verax-ai/proxy", "@verax-ai/body"] as const;

// npm and npx are scripts on Windows and need a shell; node is an executable
// whose path holds a space, and a shell would split it.
function run(cmd: string, args: string[], cwd: string): { status: number; out: string; stdout: string } {
  const shell = process.platform === "win32" && cmd !== process.execPath;
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", shell });
  return { status: r.status ?? 1, out: `${r.stdout ?? ""}${r.stderr ?? ""}`, stdout: r.stdout ?? "" };
}

const failures: string[] = [];
function check(ok: boolean, what: string, detail = ""): void {
  process.stdout.write(`${ok ? "ok  " : "FAIL"} ${what}${detail ? ` - ${detail}` : ""}\n`);
  if (!ok) failures.push(what);
}

const repo = process.cwd();
const shipVersion = readShipVersion(repo);
const given = process.argv[2] ? resolvePath(process.argv[2]) : null;
const packDir = given ?? mkdtempSync(join(tmpdir(), "verax-pack-"));
const tarballs = new Map<string, string>();
const shipped = new Map<string, string[]>();

for (const name of PACKAGES) {
  if (!given) {
    const packed = run("npm", ["pack", "-w", name, "--pack-destination", packDir, "--ignore-scripts=false", "--silent"], repo);
    check(packed.status === 0, `npm pack ${name}`, packed.status === 0 ? "" : packed.out.slice(0, 400));
  }
  const file = `${name.replace("@", "").replace("/", "-")}-${shipVersion}.tgz`;
  if (!existsSync(join(packDir, file))) {
    check(false, `tarball for ${name}`, file);
    continue;
  }
  tarballs.set(name, join(packDir, file));
  // Read out of the tarball itself: the checkout can hold less than what was packed, or more.
  const listing = run("npm", ["pack", "--dry-run", "--json", `./${file}`], packDir);
  const { files, why } = packReportFiles(listing.stdout, name);
  shipped.set(name, files);
  check(files.length > 0, `${name}: npm lists the packed files`, why);
  check(!files.some((f) => /^(src|tests)\//.test(f)), `${name}: no sources or tests in the tarball`);
  check(
    !files.some((f) => f.endsWith(".ts") && !f.endsWith(".d.ts")),
    `${name}: no TypeScript entry files`,
    files.filter((f) => f.endsWith(".ts") && !f.endsWith(".d.ts")).join(" "),
  );
  check(files.includes("dist/index.js"), `${name}: ships dist/index.js`);
  // npm renders README.md as the package page and shows nothing without it;
  // the license text has to travel with what it licenses.
  check(files.includes("README.md"), `${name}: ships README.md`);
  check(files.includes("LICENSE"), `${name}: ships LICENSE`);
  check(!files.some((f) => /(^|\/)state\/|\.pem$|dev-token/.test(f)), `${name}: no keys or state`);
}

// A consumer that is not this repository. The two libraries are pinned through
// overrides because they are not on the registry yet; body asks for them by name.
// An elevated run (the Windows CI runner has no UAC) refuses code the user can change, and a
// temp directory under the profile is such code. There the consumer goes under Program Files,
// which only administrators can write: the same place the README puts the CLI.
const consumerParent =
  process.platform === "win32" && defaultElevated("win32") && process.env.ProgramFiles
    ? process.env.ProgramFiles
    : tmpdir();
const consumer = mkdtempSync(join(consumerParent, "verax-consumer-"));
writeFileSync(
  join(consumer, "package.json"),
  `${JSON.stringify(
    {
      name: "verax-pack-smoke",
      private: true,
      version: "1.0.0",
      type: "module",
      dependencies: { "@verax-ai/body": `file:${tarballs.get("@verax-ai/body")}` },
      overrides: {
        "@verax-ai/proxy": `file:${tarballs.get("@verax-ai/proxy")}`,
        "@verax-ai/inventory": `file:${tarballs.get("@verax-ai/inventory")}`,
      },
    },
    null,
    2,
  )}\n`,
  "utf8",
);

const install = run("npm", ["install", "--silent", "--no-audit", "--no-fund"], consumer);
check(install.status === 0, "clean install of the published packages", install.out.slice(0, 600));

// The panel's page as it was installed: what the body serves is read from here.
type PanelList = { version?: string; files?: Record<string, { file: string; type: string; sha256: string }> };
const installedBody = join(consumer, "node_modules", "@verax-ai", "body");
let panel: PanelList = {};
try {
  panel = JSON.parse(readFileSync(join(installedBody, "dist", "panel.json"), "utf8")) as PanelList;
} catch {
  // the check below says so
}
const panelFiles = Object.entries(panel.files ?? {});
check(
  panel.version === shipVersion && panelFiles.some(([path]) => path === "/") && panelFiles.some(([, row]) => row.file.endsWith(".js")),
  "the body carries the panel's page, built for this version",
  `version ${panel.version} files ${panelFiles.length}`,
);
const packedPage = (shipped.get("@verax-ai/body") ?? []).filter((f) => f.startsWith("dist/panel/")).sort();
const listedPage = panelFiles.map(([, row]) => `dist/panel/${row.file}`).sort();
check(packedPage.length > 0 && packedPage.join() === listedPage.join(), "the page's list names every file of it in the tarball, and no other");

const help = run("npx", ["--no-install", "verax", "--help"], consumer);
check(help.status === 0 && /Usage: verax/.test(help.out), "verax --help from the installed bin", help.out.slice(0, 300));

const version = run("npx", ["--no-install", "verax", "--version"], consumer);
check(/^\d+\.\d+\.\d+/.test(version.out.trim()), "verax --version prints a version", version.out.trim().slice(0, 80));

const demo = run("npx", ["--no-install", "verax", "demo"], consumer);
check(demo.status === 0, "verax demo from the installed bin exits 0 without a TTY", demo.out.slice(0, 400));

writeFileSync(join(consumer, "probe.mjs"), 'import("@verax-ai/body").then(() => console.log("imported"));\n', "utf8");
const probe = run(process.execPath, ["probe.mjs"], consumer);
check(probe.status === 0 && /imported/.test(probe.out), "importing @verax-ai/body in a plain Node process", probe.out.slice(0, 300));

// The installed bin, never this repository's sources. On Windows npx is a
// script, so it needs a shell; the same rule as run().
function spawnVerax(args: string[], env: NodeJS.ProcessEnv): ChildProcess {
  const shell = process.platform === "win32";
  return spawn(shell ? "npx.cmd" : "npx", ["--no-install", "verax", ...args], {
    cwd: consumer,
    env,
    shell,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address() as AddressInfo;
      probe.close(() => resolve(port));
    });
  });

function envFromState(stateDir: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.startsWith("VERAX_") && !key.startsWith("VERAX_SIGNING_OBSERVE_")) delete env[key];
  }
  for (const line of readFileSync(join(stateDir, "verax.env"), "utf8").split(/\r?\n/)) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (m) env[m[1]] = m[2];
  }
  env.VERAX_BIND = "127.0.0.1:0";
  return env;
}

function stopChild(child: ChildProcess): Promise<void> {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
    }, 5_000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    // On Windows the bin runs under a shell: killing the shell leaves `verax serve` running
    // and holding the consumer directory. Take the whole tree down.
    if (process.platform === "win32" && child.pid !== undefined) {
      spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      child.kill("SIGTERM");
    }
  });
}

function listen(env: NodeJS.ProcessEnv): Promise<{ child: ChildProcess; port: number }> {
  return new Promise((resolve, reject) => {
    const child = spawnVerax(["serve"], env);
    let err = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(new Error(`no listen: ${err.slice(0, 400)}`));
      // An elevated start first checks who can change the code (one PowerShell on Windows).
    }, 60_000);
    const onExit = (code: number | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`exit ${code}: ${err.slice(0, 400)}`));
    };
    child.once("exit", onExit);
    child.stderr?.on("data", (chunk: Buffer | string) => {
      err += String(chunk);
      const m = /listening [^\s:]+:(\d+)/.exec(err);
      if (!m || settled) return;
      settled = true;
      clearTimeout(timer);
      child.off("exit", onExit);
      resolve({ child, port: Number(m[1]) });
    });
  });
}

type ToolReply = { status: number; isError: boolean; text: string };

function toolText(body: string): { isError: boolean; text: string } {
  const candidates = [body.trim()];
  for (const line of body.split(/\r?\n/)) {
    const data = /^data:\s*(.*)$/.exec(line.trim());
    if (data?.[1] && data[1] !== "[DONE]") candidates.push(data[1]);
  }
  for (const raw of candidates) {
    try {
      const msg = JSON.parse(raw) as {
        result?: { isError?: boolean; content?: Array<{ text?: string }> };
        error?: { message?: string };
      };
      if (msg.error) return { isError: true, text: msg.error.message ?? "jsonrpc-error" };
      if (!msg.result) continue;
      const text = (msg.result.content ?? []).map((part) => part.text ?? "").join("");
      return { isError: msg.result.isError === true, text };
    } catch {
      // not this candidate
    }
  }
  return { isError: true, text: body.slice(0, 300) };
}

async function toolsCall(port: number, token: string, params: Record<string, unknown>): Promise<ToolReply> {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params }),
  });
  const parsed = toolText(await res.text());
  return { status: res.status, isError: parsed.isError, text: parsed.text };
}

const stateDir = mkdtempSync(join(tmpdir(), "verax-pack-state-"));
let serving: ChildProcess | undefined;
try {
  const init = run("npx", ["--no-install", "verax", "init", "--local", stateDir], consumer);
  const tokenPath = join(stateDir, "local-issuer", "agent.token");
  const token = existsSync(tokenPath) ? readFileSync(tokenPath, "utf8").trim() : "";
  check(init.status === 0 && token.startsWith("eyJ"), "verax init --local writes the agent token", init.out.slice(0, 300));

  if (init.status === 0 && token.startsWith("eyJ")) {
    try {
      const panelPort = await freePort();
      const up = await listen({ ...envFromState(stateDir), VERAX_OPERATOR_PANEL_PORT: String(panelPort) });
      serving = up.child;
      const wrong: string[] = [];
      for (const [path, row] of panelFiles) {
        const got = await fetch(`http://localhost:${panelPort}${path}`);
        const digest = createHash("sha256").update(Buffer.from(await got.arrayBuffer())).digest("hex");
        const guarded = got.headers.get("content-security-policy")?.startsWith("default-src 'none'") === true;
        if (got.status !== 200 || got.headers.get("content-type") !== row.type || digest !== row.sha256 || !guarded) wrong.push(`${path} ${got.status}`);
      }
      check(panelFiles.length > 0 && wrong.length === 0, "the panel's listener serves every file of the page as it was built", wrong.join(" "));
      const health = await fetch(`http://127.0.0.1:${up.port}/healthz`);
      check(health.status === 200, "verax serve answers /healthz", `status ${health.status}`);
      await health.arrayBuffer();

      const allowed = await toolsCall(up.port, token, {
        name: "memory.put",
        arguments: {
          id: "pack-smoke-note",
          body: { text: "installed" },
          source: { kind: "pack-smoke" },
          validUntilMs: Date.now() + 60 * 60 * 1000,
        },
      });
      check(
        allowed.status === 200 && allowed.isError === false,
        "memory.put the default local policy allows",
        `status ${allowed.status} ${allowed.text.slice(0, 200)}`,
      );

      const denied = await toolsCall(up.port, token, {
        name: "message.send",
        arguments: { to: "ops@example.invalid", text: "no" },
      });
      check(
        denied.status === 200 && denied.isError === true && denied.text.includes("denied:"),
        "a call the default local policy denies is denied",
        `status ${denied.status} ${denied.text.slice(0, 200)}`,
      );
    } catch (err) {
      check(false, "verax serve from the installed bin", err instanceof Error ? err.message : "serve failed");
    }
  }
} finally {
  if (serving) await stopChild(serving);
}

const verified = run("npx", ["--no-install", "verax", "verify", stateDir, "--json"], consumer);
let verdict = "";
let decisions = 0;
let ok = false;
try {
  const parsed = JSON.parse(verified.stdout) as { ok?: boolean; decisions?: number };
  ok = parsed.ok === true;
  decisions = typeof parsed.decisions === "number" ? parsed.decisions : 0;
  verdict = `ok=${parsed.ok} decisions=${parsed.decisions}`;
} catch {
  verdict = verified.out.slice(0, 300);
}
check(verified.status === 0 && ok && decisions >= 2, "verax verify --json ok with at least 2 decisions", verdict);

// npm install -g does not hoist: the proxy and the inventory land under the
// body's own node_modules, so neither is a sibling of the body. The README
// installs that way. Move both there and ask the same bin again.
const nested = join(consumer, "node_modules", "@verax-ai", "body", "node_modules", "@verax-ai");
mkdirSync(nested, { recursive: true });
for (const dep of ["proxy", "inventory"]) {
  renameSync(join(consumer, "node_modules", "@verax-ai", dep), join(nested, dep));
}
const nestedBin = join(consumer, "node_modules", "@verax-ai", "body", "dist", "cli.js");
const nestedDemo = run(process.execPath, [nestedBin, "demo"], consumer);
check(nestedDemo.status === 0, "verax demo with the proxy nested under the body (npm install -g layout)", nestedDemo.out.slice(0, 400));
const initDir = join(consumer, "init-local-state");
const nestedInit = run(process.execPath, [nestedBin, "init", "--local", initDir], consumer);
check(
  nestedInit.status === 0 && existsSync(join(initDir, "policy.json")),
  "verax init --local with the nested layout writes policy.json",
  nestedInit.out.slice(0, 400),
);

// Last, because it damages the installed copy. Asked for a panel whose page is
// not the one that was built, the body says so and does not start.
const script = panelFiles.find(([, row]) => row.file.endsWith(".js"))?.[1].file;
if (script && nestedInit.status === 0) {
  appendFileSync(join(installedBody, "dist", "panel", script), " ");
  const refused = await listen({ ...envFromState(initDir), VERAX_OPERATOR_PANEL_PORT: String(await freePort()) }).then(
    async (up) => (await stopChild(up.child), "it started"),
    (err: Error) => err.message,
  );
  check(/^exit 78: .*the operator panel's page cannot be read/s.test(refused), "a changed page stops the start with exit 78", refused);
}

// Windows releases file handles a moment after a process exits.
const cleanup = { recursive: true, force: true, maxRetries: 10, retryDelay: 200 } as const;
rmSync(stateDir, cleanup);
if (!given) rmSync(packDir, cleanup);
rmSync(consumer, cleanup);

process.stdout.write(`\npack-smoke: ${failures.length === 0 ? "green" : `${failures.length} failed`}\n`);
process.exit(failures.length === 0 ? 0 : 1);
