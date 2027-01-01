import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

import {
  STOP_ACCESS_LIST,
  STOP_DESCRIPTION,
  STOP_OWNER,
  STOP_QUESTION_MARK,
  STOPPED_SINCE,
  type StopFacts,
} from "../packages/body/src/windows-service-stop.ts";
import {
  realComputer,
  typedArgv,
  uninstalled,
  type AccountRead,
  type Computer,
  type From,
  type ProcessRead,
  type RecordRead,
  type Said,
  type TaskRead,
} from "./e2e/uninstall.ts";

const workflow = readFileSync(
  join(dirname(fileURLToPath(import.meta.url)), "..", ".github", "workflows", "install-e2e.yml"),
  "utf8",
);

describe("install-e2e workflow", () => {
  it("runs the isolated install on Windows, Linux, and macOS", () => {
    assert.match(workflow, /windows-latest/);
    // Two Ubuntu releases plus ARM, and Apple Silicon plus Intel macOS.
    assert.match(workflow, /os: \[ubuntu-24\.04, ubuntu-22\.04, ubuntu-24\.04-arm\]/);
    assert.match(workflow, /os: \[macos-15, macos-15-intel\]/);
    assert.match(workflow, /aarch64\) arch="arm64"/);
    assert.equal(/linux-x64/.test(workflow), false, "Linux Node must follow the runner architecture");
    assert.match(workflow, /pull_request/);
    assert.match(workflow, /workflow_dispatch/);
    assert.match(workflow, /timeout-minutes:\s*30/);
    assert.match(workflow, /npm ci/);
    assert.match(workflow, /npm run build:dist/);
    // Elevated install runs from an administrator/root-owned copy of the CLI (R14-9), not the checkout.
    assert.equal(/cli\.js (un)?install/.test(workflow), false, "elevated install must not run the checkout's cli.js");
    assert.match(workflow, /\$prefix = Join-Path \$env:ProgramFiles "verax-cli"/);
    assert.match(workflow, /--prefix \/opt\/verax-cli/);
    const installLines = workflow
      .split(/\r?\n/)
      .filter((line) => /(VERAX_CLI|verax-cli\/bin\/verax) install\b/.test(line));
    assert.ok(installLines.length > 0, "workflow has no install invocation from the administrator-owned copy");
    for (const line of installLines) {
      assert.match(line, /--from-tarballs\b/);
      assert.match(line, /--port 8801\b/);
    }
    assert.match(workflow, /healthz/);
    assert.match(workflow, /icacls \$dir \/inheritance:r \/grant:r "\*S-1-5-32-544:\(OI\)\(CI\)F" "\*S-1-5-18:\(OI\)\(CI\)F"\r?\n/);
    assert.match(workflow, /icacls "\$dir\\\*" \/reset \/T \/C/);
    // The owner of the tarball directory and of its ancestors can rewrite the DACL: keep them administrator-owned.
    assert.match(workflow, /\$dir = Join-Path \$env:ProgramData "verax-ci-tarballs"/);
    assert.match(workflow, /icacls \$dir \/setowner "\*S-1-5-32-544" \/T \/C/);
    assert.equal(/icacls \$dir \/inheritance:r \/grant:r "\*S-1-5-32-544:\(OI\)\(CI\)F" "\*S-1-5-18:\(OI\)\(CI\)F" \/T/.test(workflow), false);
    assert.match(workflow, /veraxprobe/);
    assert.match(workflow, /Start-Process/);
    assert.match(workflow, /record\.private\.pem/);
    assert.match(workflow, /approval-commands\.jsonl/);
    assert.match(workflow, /uninstall/);
    assert.match(workflow, /SUDO_USER/);
    assert.match(workflow, /\/opt\/verax/);
    assert.match(workflow, /\/var\/lib\/verax/);
    assert.match(workflow, /\/Library\/Verax/);
    assert.match(workflow, /verax-svc/);
    assert.equal(workflow.includes("LocalService missing"), false);
    assert.match(workflow, /second run refuses a state dir the probe user pre-created/);
    assert.match(workflow, /\$code -ne 78/);
    assert.match(workflow, /was not created by verax install/);
    assert.match(workflow, /Verax\\state/);
    assert.match(workflow, /\(Get-Acl -LiteralPath "\$env:ProgramData\\Verax"\)\.Sddl/);
    assert.match(workflow, /Write-Host \$rootAcl/);
    assert.match(workflow, /S-1-5-32-545/);
    assert.match(workflow, /S-1-3-0/);
    assert.match(workflow, /S-1-5-11/);
    assert.match(workflow, /Write-Host "::error::ProgramData\\Verax ACL contains \$banned"; exit 1/);
  });

  it("opens the operator door on each platform and enrols through it with a code the administrator asked for", () => {
    const withDoor = workflow.split(/\r?\n/).filter((line) => /install\b.*--operator-door http:\/\/localhost:8788\b/.test(line));
    // One install per platform carries the flag, and the Windows upgrade gives it again because
    // --force does not read it back; the reinstall and the refusal runs stay as they were.
    assert.equal(withDoor.length, 4);
    for (const line of withDoor) {
      assert.match(line, /--from-tarballs\b/);
      assert.match(line, /--port 8801\b/);
    }
    // Shut first, then open: a 200 alone would not show the code was what opened it.
    const probes = [...workflow.matchAll(/operator-door-probe\.ts http:\/\/localhost:8788 (shut|enrol)/g)].map((m) => m[1]);
    assert.deepEqual(probes, ["shut", "enrol", "shut", "enrol", "shut", "enrol"]);
    assert.match(workflow, /\/opt\/verax-cli\/bin\/verax operator enroll --state \/var\/lib\/verax\)/);
    assert.match(workflow, /\/opt\/verax-cli\/bin\/verax operator enroll --state "\/Library\/Application Support\/Verax\/state"\)/);
    assert.match(workflow, /\$env:VERAX_CLI operator enroll --state "\$env:ProgramData\\Verax\\state"/);
    // The account that ran the install's shell does not read what the service wrote.
    assert.match(workflow, /if cat \/var\/lib\/verax\/operator-credentials\.json >\/dev\/null 2>&1; then echo "operator credentials were readable"; exit 1; fi/);
    assert.match(workflow, /if cat "\/Library\/Application Support\/Verax\/state\/operator-credentials\.json" >\/dev\/null 2>&1; then echo "operator credentials were readable"; exit 1; fi/);
    assert.match(workflow, /readFileSync\(state \+ "\\\\operator-credentials\.json"\)\)\) process\.exit\(6\)/);
    assert.equal((workflow.match(/sudo test -s .*operator-credentials\.json/g) ?? []).length, 2);
    assert.match(workflow, /Test-Path -LiteralPath "\$env:ProgramData\\Verax\\state\\operator-credentials\.json"/);
  });

  it("races a probe user against a real Windows install and accepts only a clean win or a named refusal", () => {
    const at = workflow.indexOf("- name: a probe user racing the install cannot plant inside the Verax root\n");
    assert.ok(at > 0, "race step missing");
    const rest = workflow.slice(at);
    const step = rest.slice(0, rest.indexOf("\n      - name: ", 1));
    assert.match(step, /Start-Process .* -Credential \$cred -PassThru/);
    assert.match(step, /VERAX_CLI install --from-tarballs/);
    assert.match(step, /the racer never saw the root; the race did not happen/);
    assert.match(step, /entries owned by veraxprobe under the root/);
    assert.match(step, /appeared in\|was not created by verax install/);
    assert.ok(at < workflow.indexOf("      - name: uninstall\n        if: always()"), "race step must run before the final uninstall");
  });

  it("reports step failures where the job log shows them", () => {
    assert.equal(workflow.includes("Write-Error"), false, "Write-Error does not reach the job log");
    const second = workflow.slice(workflow.indexOf("- name: second run refuses a state dir the probe user pre-created\n"));
    const step = second.slice(0, second.indexOf("\n      - name: ", 1));
    assert.match(step, /Write-Host \$log/);
    assert.match(step, /ok: install refused the pre-created state dir\"\r?\n\s*\$global:LASTEXITCODE = 0\r?\n\s*exit 0/);
  });

  it("prints tarball access evidence on Windows before install and again if that install fails", () => {
    const before = workflow.indexOf("- name: diagnose tarball access\n");
    const install = workflow.indexOf("- name: install, probe, uninstall\n");
    const after = workflow.indexOf("- name: diagnose tarball access on failure\n");
    const second = workflow.indexOf("- name: second run refuses a state dir the probe user pre-created\n");
    assert.ok(before > 0 && before < install, "diagnose step is not before the Windows install");
    assert.ok(install < after && after < second, "failure diagnose step is not between the Windows install and the second run");
    const failure = workflow.slice(after, second);
    assert.match(failure, /if:\s*failure\(\)/);
    for (const chunk of [workflow.slice(before, install), failure]) {
      assert.match(chunk, /whoami \/groups \/fo list/);
      assert.match(chunk, /Mandatory Label/);
      assert.match(chunk, /BUILTIN\\Administrators/);
      assert.match(chunk, /icacls/);
      assert.match(chunk, /Get-Acl/);
      assert.match(chunk, /Format-List Attributes/);
      assert.match(chunk, /\[IO\.File\]::ReadAllBytes/);
      assert.match(chunk, /\$env:VERAX_NODE -e "require\('fs'\)\.readFileSync\(process\.argv\[1\]\);console\.log\('ok'\)"/);
      assert.match(chunk, /Get-MpComputerStatus/);
      assert.match(chunk, /RealTimeProtectionEnabled/);
      assert.match(chunk, /AMRunningMode/);
      assert.match(chunk, /EnableControlledFolderAccess/);
    }
  });

  it("upgrades a service on each platform, from this pull request and from a release", () => {
    const at = ["\n  windows:\n", "\n  linux:\n", "\n  macos:\n"].map((job) => workflow.indexOf(job));
    for (const [i, start] of at.entries()) {
      const job = workflow.slice(start, at[i + 1]);
      const step = job.slice(job.indexOf("- name: upgrade over a kept state"), job.indexOf("      - name: uninstall\n        if: always()"));
      assert.match(step, /tests\/e2e\/service-upgrade\.ts \S+VERAX_TARBALLS/);
      assert.match(step, /\bpr\b/);
      assert.match(step, /\b0\.14\.0\b/);
      assert.match(step, /\b0\.13\.1\b/);
    }
  });

  it("adds a panel install, identity, upgrade flags, and the normal-window measurement on each platform", () => {
    const at = ["\n  windows:\n", "\n  linux:\n", "\n  macos:\n"].map((job) => workflow.indexOf(job));
    for (const [i, start] of at.entries()) {
      const job = workflow.slice(start, at[i + 1] ?? workflow.length);
      const upgrade = job.indexOf("- name: upgrade over a kept state");
      const panel = job.indexOf("tests/e2e/service-panel.ts");
      assert.ok(upgrade > 0 && panel > upgrade, "the panel step must follow the upgrade step");
      assert.match(job, /service-panel\.ts/);
    }
    const windows = workflow.slice(workflow.indexOf("\n  windows:\n"), workflow.indexOf("\n  linux:\n"));
    assert.match(windows, /the normal window is the function with an opener and a terminal given to it/);
    const linux = workflow.slice(workflow.indexOf("\n  linux:\n"), workflow.indexOf("\n  macos:\n"));
    const macos = workflow.slice(workflow.indexOf("\n  macos:\n"));
    assert.match(linux, /verax panel under a virtual terminal/);
    assert.match(macos, /verax panel under a virtual terminal/);
    const script = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "e2e", "service-panel.ts"), "utf8");
    assert.match(script, /askPanelIdentity/);
    assert.match(script, /--panel-port/);
    assert.match(script, /--no-panel/);
    assert.match(script, /SSH_CONNECTION/);
    assert.match(script, /script -qec "\$0 panel" \/dev\/null/);
    assert.match(script, /script -q \/dev\/null "\$0" panel/);
    assert.match(script, /"operator", "enroll", "--panel"/);
    assert.match(script, /panel-window\.ts/);
    // A shut panel is a port that is silent, not only two files that are gone, and the last removal has it open.
    assert.match(script, /function silent[^]+?"127\.0\.0\.1", "::1"/);
    assert.match(script, /ECONNREFUSED/);
    assert.match(script, /"--panel-port", String\(MOVED\)\);\nawait identityHolds\(MOVED\);\n[^]{0,80}\nuninstalled\(\{ from: "running" \}\);\nawait panelShut\(\);/);
    assert.match(script, /run\(\["sh", "-c", line\]\)/);
    const window = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "e2e", "panel-window.ts"), "utf8");
    assert.match(window, /runLocal\("panel"/);
    assert.match(window, /open: async/);
    assert.match(window, /not the full command/);
  });

  it("linux installs again after uninstall and checks healthz", () => {
    const linux = workflow.slice(workflow.indexOf("\n  linux:\n"), workflow.indexOf("\n  macos:\n"));
    const reinstallAt = linux.indexOf("- name: reinstall after uninstall\n");
    assert.ok(reinstallAt > linux.indexOf("verax-cli/bin/verax uninstall"), "reinstall must follow an uninstall");
    const step = linux.slice(reinstallAt, linux.indexOf("\n      - name: ", reinstallAt + 1));
    assert.match(step, /verax-cli\/bin\/verax install --from-tarballs "\$VERAX_TARBALLS" --port 8801/);
    assert.match(step, /curl -fsS http:\/\/127\.0\.0\.1:8801\/healthz/);
    assert.match(step, /verax-cli\/bin\/verax uninstall/);
    assert.equal(step.includes("Write-Error"), false);
    assert.equal(step.includes("Write-Host"), false);
    // The module-directory step runs an install that must be refused; it is not one of the two that succeed.
    const refusalAt = linux.indexOf("- name: a module directory the runner account can change is refused\n");
    assert.ok(refusalAt > 0, "the module-directory refusal step is missing");
    assert.ok(refusalAt < linux.indexOf("- name: install and probe as the invoking user\n"), "the refusal must come before the install");
    const refusal = linux.slice(refusalAt, linux.indexOf("\n      - name: ", refusalAt + 1));
    assert.match(refusal, /test "\$code" = "78"/);
    assert.match(refusal, /grep -F "Module directory \$dir can be changed by your user account"/);
    const installs = linux
      .replace(refusal, "")
      .split(/\r?\n/)
      .filter((line) => line.includes("verax-cli/bin/verax install"));
    assert.equal(installs.length, 2);
  });

  it("runs the macOS jobs on main and on a release pull request, and only there", () => {
    const pack = readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), "..", ".github", "workflows", "pack-smoke.yml"),
      "utf8",
    );
    const full = "github.event_name != 'pull_request' || startsWith(github.head_ref, 'release/')";
    const macos = workflow.slice(workflow.indexOf("\n  macos:\n"));
    assert.ok(macos.includes(`if: \${{ ${full} }}`), "install-e2e runs macOS on every pull request");
    assert.match(pack, /os: \[ubuntu-latest, macos-latest, windows-latest\]/);
    assert.ok(pack.includes(`- os: \${{ (${full}) && 'none' || 'macos-latest' }}`), "pack-smoke runs macOS on every pull request");
  });

  it("installs the macOS Node under /opt/verax-node and forbids /usr/local/lib/verax-node", () => {
    const pack = readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), "..", ".github", "workflows", "pack-smoke.yml"),
      "utf8",
    );
    for (const [name, text] of [
      ["install-e2e.yml", workflow],
      ["pack-smoke.yml", pack],
    ] as const) {
      assert.equal(text.includes("/usr/local/lib/verax-node"), false, name);
    }
    const macos = workflow.slice(workflow.indexOf("\n  macos:\n"));
    assert.match(macos, /sudo mkdir -p \/opt\/verax-node\r?\n/);
    assert.match(macos, /sudo tar -C \/opt\/verax-node -xzf "\/tmp\/\$\{name\}"/);
    assert.match(macos, /sudo chown -R root:wheel \/opt\/verax-node\r?\n/);
    assert.match(macos, /sudo chmod -R go-w \/opt\/verax-node\r?\n/);
    assert.match(macos, /node="\/opt\/verax-node\/node-v\$\{ver\}-darwin-\$\{arch\}\/bin\/node"/);
    const linux = workflow.slice(workflow.indexOf("\n  linux:\n"), workflow.indexOf("\n  macos:\n"));
    assert.match(linux, /\/usr\/local\/lib\/nodejs/);
    assert.equal(linux.includes("/opt/verax-node"), false);
    assert.equal(linux.includes("/usr/local/lib/verax-node"), false);

    const packMac = pack.slice(pack.indexOf("if: runner.os == 'macOS'"));
    const packMacNode = packMac.slice(0, packMac.indexOf("\n      - name:"));
    assert.match(packMacNode, /sudo mkdir -p \/opt\/verax-node\r?\n/);
    assert.match(packMacNode, /sudo tar -C \/opt\/verax-node -xzf "\/tmp\/\$\{name\}"/);
    assert.match(packMacNode, /sudo chown -R root:wheel \/opt\/verax-node\r?\n/);
    assert.match(packMacNode, /sudo chmod -R go-w \/opt\/verax-node\r?\n/);
    assert.match(packMacNode, /node="\/opt\/verax-node\/node-v\$\{ver\}-darwin-\$\{arch\}\/bin\/node"/);
    const packLinux = pack.slice(pack.indexOf("if: runner.os == 'Linux'"), pack.indexOf("if: runner.os == 'macOS'"));
    assert.match(packLinux, /\/usr\/local\/lib\/nodejs/);
    assert.equal(packLinux.includes("/opt/verax-node"), false);
  });
});

const ADMIN = '& "$env:ProgramFiles\\verax-cli\\verax.cmd"';
const SID = "S-1-5-21-9";
const CALLER = "S-1-5-21-1";
const DATE = "133000000000000000";
const DATE2 = "133000000000000001";
const STATE = "C:\\ProgramData\\Verax\\state";
const CODE = "C:\\Program Files\\Verax";
const MARKER = "C:\\ProgramData\\Verax\\install.json";
const TOKEN = `C:\\ProgramData\\Verax\\agent-token\\${CALLER}`;
const CLI = "C:\\Program Files\\verax-cli\\node_modules\\@verax-ai\\body\\dist\\cli.js";

const hexOf = (text: string): string => createHash("sha256").update(text).digest("hex");

const RESTART_TEXT =
  "Nothing has been removed. The service is stopped. Its account verax-svc is disabled and has a new password that is kept nowhere.";
const RESTART_SAVE =
  "Save the line below and restart Windows (Restart, not Shut down). Then sign in with the same account, open PowerShell as administrator and run it.";

function restartErr(keep: boolean, made = false): string {
  const words = [
    RESTART_TEXT,
    ...(made ? ["There was no such account, so one was made for this."] : []),
    ...(keep ? [] : ["After the restart the same line removes Verax, this account included."]),
    RESTART_SAVE,
  ];
  return `${words.join(" ")}\nRun: ${ADMIN} uninstall${keep ? " --keep-state" : ""}\n`;
}

function encodeStop(facts: StopFacts): string {
  return STOP_QUESTION_MARK + Buffer.from(JSON.stringify(facts), "utf8").toString("base64");
}

type AccountLive = { sid: string; passwordLastSet: string; enabled: boolean; description: string };
type RecordLive = {
  owner: string;
  accessList: string | null;
  thisStart: boolean;
  Format: number;
  Sid: string;
  PasswordLastSet: string;
  Complete: number;
};

class Fake implements Computer {
  platform: NodeJS.Platform = "win32";
  accountLive: AccountLive | null = null;
  recordLive: RecordLive | null = null;
  taskLive: { enabled: boolean; running: boolean } | null = null;
  files = new Map<string, string>();
  dirs = new Set<string>();
  processList: ProcessRead[] = [{ name: "powershell", pid: 11, owner: CALLER }];
  processFail = false;
  told: string[] = [];
  clock = 0;
  runs = 0;
  unread = new Set<string>();
  fault: string | null = null;
  stay: ProcessRead | null = null;
  cli = CLI;
  stateDir = STATE;
  codeDir = CODE;
  marker = MARKER;
  tokenDir = TOKEN;

  tell(line: string): void {
    this.told.push(line);
  }
  now(): number {
    return this.clock;
  }
  pause(ms: number): void {
    this.clock += ms;
    if (this.fault !== "process-stays") this.stay = null;
  }
  /** The helper joins names with the separator of the computer that runs the test. */
  private own(path: string): string {
    return this.platform === "win32" ? path.replaceAll("/", "\\") : path;
  }
  present(path: string): boolean {
    path = this.own(path);
    if (this.unread.has("present") || this.unread.has(path)) throw new Error(`${path} was not read`);
    return this.dirs.has(path) || this.files.has(path);
  }
  names(path: string): string[] {
    path = this.own(path);
    if (this.unread.has("names")) throw new Error("names were not read");
    if (!this.present(path)) throw new Error(`${path} was not read`);
    const prefix = path.endsWith("\\") ? path : `${path}\\`;
    const out: string[] = [];
    for (const dir of this.dirs) {
      if (dir.startsWith(prefix)) out.push(dir.slice(prefix.length).replaceAll("\\", "/"));
    }
    for (const file of this.files.keys()) {
      if (file.startsWith(prefix)) out.push(file.slice(prefix.length).replaceAll("\\", "/"));
    }
    return out.sort();
  }
  digest(path: string): string {
    path = this.own(path);
    if (this.unread.has("digest") || this.unread.has(`digest:${path}`)) throw new Error(`${path} was not read`);
    const text = this.files.get(path);
    if (text === undefined) throw new Error(`${path} was not read`);
    return hexOf(text);
  }
  invokingSid(): string {
    if (this.unread.has("sid")) throw new Error("the SID of the caller was not read");
    return CALLER;
  }
  account(): AccountRead {
    if (this.unread.has("account")) throw new Error("the account was not read");
    if (this.fault === "account-empty") return "" as unknown as AccountRead;
    if (!this.accountLive) return { there: false };
    return { there: true, sid: this.accountLive.sid, passwordLastSet: this.accountLive.passwordLastSet, enabled: this.accountLive.enabled };
  }
  record(): RecordRead {
    if (this.unread.has("record")) throw new Error("the registry key was not read");
    if (!this.recordLive) return { there: false };
    const r = this.recordLive;
    return {
      there: true,
      owner: r.owner,
      accessList: r.accessList,
      thisStart: r.thisStart,
      values: {
        Format: { kind: "DWord", data: this.fault === "hand-format" ? 2 : r.Format },
        Sid: { kind: "String", data: this.fault === "hand-sid" ? "S-1-5-21-8" : r.Sid },
        PasswordLastSet: { kind: "String", data: this.fault === "hand-date" ? DATE : r.PasswordLastSet },
        Complete: { kind: "DWord", data: this.fault === "hand-complete" ? 0 : r.Complete },
      },
    };
  }
  task(): TaskRead {
    if (this.unread.has("task")) throw new Error("the task was not read");
    if (!this.taskLive) return { there: false };
    return { there: true, enabled: this.taskLive.enabled, running: this.taskLive.running };
  }
  processes(): ProcessRead[] {
    if (this.processFail || this.unread.has("processes")) throw new Error("the question about the processes could not be asked");
    const list = [...this.processList];
    if (this.stay) list.push(this.stay);
    return list;
  }
  askStop(): { status: number; stdout: string; stderr: string } {
    if (this.unread.has("stop") || this.fault === "stop-empty") return { status: 0, stdout: "", stderr: "" };
    if (this.fault === "stop-json") return { status: 0, stdout: `${STOP_QUESTION_MARK}not-json`, stderr: "" };
    const facts = this.stopFacts();
    if (this.fault === "decide-one") {
      facts.thisStart = true;
      if (facts.account && !("error" in facts.account)) facts.account = { ...facts.account, enabled: true };
    }
    if (this.fault === "decide-quiet") {
      facts.thisStart = false;
      if (facts.account && !("error" in facts.account)) facts.account = { ...facts.account, enabled: false };
    }
    return { status: 0, stdout: `${encodeStop(facts)}\n`, stderr: "" };
  }
  removeThisStart(): void {
    if (this.fault === "v-stays" && this.recordLive) this.recordLive.thisStart = true;
    else if (this.fault === "k-gone") this.recordLive = null;
    else if (this.recordLive) this.recordLive.thisStart = false;
  }
  run(argv: readonly string[]): Said {
    this.runs += 1;
    const keep = argv.includes("--keep-state") || argv.some((word) => word.includes("--keep-state"));
    const powershell = argv[0] === "powershell";
    if (this.platform !== "win32") return { code: 0, stdout: "", stderr: "" };
    if (powershell) return this.quietRun(keep);
    return this.firstRun(keep);
  }

  stopFacts(): StopFacts {
    const account = this.accountLive
      ? { sid: this.accountLive.sid, description: this.accountLive.description, enabled: this.accountLive.enabled, passwordLastSet: this.accountLive.passwordLastSet }
      : null;
    const record = this.recordLive
      ? {
          owner: this.recordLive.owner,
          accessList: this.recordLive.accessList,
          values: {
            Format: { kind: "DWord", data: this.recordLive.Format },
            Sid: { kind: "String", data: this.recordLive.Sid },
            PasswordLastSet: { kind: "String", data: this.recordLive.PasswordLastSet },
            Complete: { kind: "DWord", data: this.recordLive.Complete },
          },
        }
      : null;
    const task = !this.taskLive ? "missing" : this.taskLive.enabled || this.taskLive.running ? "present" : "stopped";
    return { account, record, thisStart: this.recordLive?.thisStart === true, task };
  }

  firstRun(keep: boolean): Said {
    if (this.fault === "first-0") return { code: 0, stdout: "", stderr: "" };
    if (this.fault === "first-1") return { code: 1, stdout: "", stderr: "no\n" };
    if (this.fault === "first-75") return { code: 75, stdout: "", stderr: "busy\n" };
    const facts = this.stopFacts();
    const quiet =
      (!this.accountLive || this.accountLive.description !== STOP_DESCRIPTION) && !this.dirs.has(STATE)
        ? true
        : this.accountLive !== null &&
          !this.accountLive.enabled &&
          this.recordLive !== null &&
          !this.recordLive.thisStart &&
          this.recordLive.Sid === this.accountLive.sid &&
          this.recordLive.PasswordLastSet === this.accountLive.passwordLastSet &&
          (this.taskLive === null || (!this.taskLive.enabled && !this.taskLive.running));
    void facts;
    if (this.fault === "any-0") return { code: 0, stdout: `${STOPPED_SINCE}\n`, stderr: "" };
    if (this.fault === "any-3010") {
      this.stepOne();
      return { code: 3010, stdout: "", stderr: restartErr(keep, false) };
    }
    if (quiet && this.fault !== "force-3010") {
      this.applyQuiet(keep);
      this.afterLast(keep);
      const ours = this.accountLive?.description === STOP_DESCRIPTION || false;
      return { code: 0, stdout: ours ? `${STOPPED_SINCE}\n` : "nothing to remove\n", stderr: "" };
    }
    const made = this.accountLive === null;
    this.stepOne();
    this.afterHalf();
    let stderr = restartErr(keep, made);
    if (this.fault === "no-run") stderr = restartErr(keep, made).replace(/Run: .*\n$/, "");
    if (this.fault === "two-run") stderr = `${restartErr(keep, made)}Run: ${ADMIN} uninstall\n`;
    if (this.fault === "run-not-last") stderr = `Run: ${ADMIN} uninstall${keep ? " --keep-state" : ""}\n${restartErr(keep, made).replace(/Run: .*\n$/, "")}`;
    if (this.fault === "run-options") stderr = `${restartErr(keep, made).replace(/Run: .*\n$/, "")}Run: ${ADMIN} uninstall --force\n`;
    if (this.fault === "run-cli") stderr = `${restartErr(keep, made).replace(/Run: .*\n$/, "")}Run: node ${CLI} uninstall${keep ? " --keep-state" : ""}\n`;
    if (this.fault === "no-restart-text") stderr = `Run: ${ADMIN} uninstall${keep ? " --keep-state" : ""}\n`;
    if (this.fault === "no-new-account") this.accountLive = null;
    return { code: 3010, stdout: "", stderr };
  }

  quietRun(keep: boolean): Said {
    if (this.fault === "last-3010") return { code: 3010, stdout: `${STOPPED_SINCE}\n`, stderr: restartErr(keep) };
    if (this.fault === "last-75") return { code: 75, stdout: "", stderr: "busy\n" };
    if (this.fault === "last-1") return { code: 1, stdout: "", stderr: "no\n" };
    this.applyQuiet(keep);
    this.afterLast(keep);
    const stdout = this.fault === "no-stopped" ? "removed: something\n" : `${STOPPED_SINCE}\nremoved: something\n`;
    return { code: 0, stdout, stderr: "" };
  }

  stepOne(): void {
    if (!this.accountLive) {
      this.accountLive = { sid: SID, passwordLastSet: DATE2, enabled: false, description: STOP_DESCRIPTION };
    } else {
      this.accountLive = { ...this.accountLive, enabled: false, passwordLastSet: this.fault === "old-date" ? this.accountLive.passwordLastSet : DATE2 };
    }
    if (this.fault === "task-gone") this.taskLive = null;
    if (this.fault === "account-enabled") this.accountLive.enabled = true;
    if (this.fault === "account-gone") this.accountLive = null;
    if (this.fault === "other-sid" && this.accountLive) this.accountLive.sid = "S-1-5-21-8";
    if (this.taskLive) this.taskLive = { enabled: this.fault === "task-on", running: this.fault === "task-instance" };
    if (this.fault === "task-on" && this.taskLive) this.taskLive = { enabled: true, running: false };
    const sid = this.accountLive?.sid ?? SID;
    const date = this.accountLive?.passwordLastSet ?? DATE2;
    this.recordLive = {
      owner: STOP_OWNER,
      accessList: STOP_ACCESS_LIST,
      thisStart: this.fault !== "k-without-v",
      Format: 1,
      Sid: sid,
      PasswordLastSet: this.fault === "k-other-date" ? DATE : date,
      Complete: 1,
    };
  }

  afterHalf(): void {
    if (this.fault === "settings-changed") this.files.set(`${STATE}\\verax.env`, "changed\n");
    if (this.fault === "token-gone") this.files.delete(`${TOKEN}\\agent.token`);
    if (this.fault === "process-stays") this.stay = { name: "odd-child.exe", pid: 4242, owner: SID };
    if (this.fault === "owner-unread") this.processList.push({ name: "mystery.exe", pid: 77, owner: null });
  }

  applyQuiet(keep: boolean): void {
    this.taskLive = null;
    this.dropTree(CODE);
    this.dropTree(TOKEN);
    if (!keep) {
      this.dropTree(STATE);
      if (!(this.accountLive && this.accountLive.description !== STOP_DESCRIPTION && !this.files.has(MARKER))) this.accountLive = this.accountLive?.description !== STOP_DESCRIPTION ? this.accountLive : null;
      if (this.accountLive?.description === STOP_DESCRIPTION) this.accountLive = null;
      this.recordLive = null;
    }
    if (this.fault === "leave-account") this.accountLive = { sid: SID, passwordLastSet: DATE2, enabled: false, description: STOP_DESCRIPTION };
    if (this.fault === "leave-task") this.taskLive = { enabled: false, running: false };
    if (this.fault === "leave-k") {
      this.recordLive = { owner: STOP_OWNER, accessList: STOP_ACCESS_LIST, thisStart: false, Format: 1, Sid: SID, PasswordLastSet: DATE2, Complete: 1 };
    }
    if (this.fault === "leave-token") {
      this.dirs.add(TOKEN);
      this.files.set(`${TOKEN}\\agent.token`, "tok\n");
    }
    if (this.fault === "foreign-changed" && this.accountLive) this.accountLive.passwordLastSet = "133000000000000055";
  }

  afterLast(keep: boolean): void {
    if (this.fault === "keep-task" && keep) this.taskLive = { enabled: false, running: false };
    if (this.fault === "keep-state-changed" && keep) this.files.set(`${STATE}\\verax.env`, "other\n");
    if (this.fault === "keep-token" && keep) {
      this.dirs.add(TOKEN);
      this.files.set(`${TOKEN}\\agent.token`, "tok\n");
    }
    if (this.fault === "keep-new-date" && keep && this.accountLive && this.recordLive) {
      this.accountLive.passwordLastSet = "133000000000000099";
      this.recordLive.PasswordLastSet = "133000000000000099";
    }
    if (this.fault === "keep-acl" && keep && this.recordLive) this.recordLive.accessList = "D:P(A;CI;KA;;;SY)";
    if (this.fault === "keep-new-account" && keep) this.accountLive = { sid: SID, passwordLastSet: DATE2, enabled: false, description: STOP_DESCRIPTION };
    if (this.fault === "keep-new-k" && keep) {
      this.recordLive = { owner: STOP_OWNER, accessList: STOP_ACCESS_LIST, thisStart: false, Format: 1, Sid: SID, PasswordLastSet: DATE2, Complete: 1 };
    }
    if (this.fault === "keep-state-gone" && keep) this.dropTree(STATE);
  }

  dropTree(root: string): void {
    this.dirs.delete(root);
    for (const dir of [...this.dirs]) if (dir.startsWith(`${root}\\`)) this.dirs.delete(dir);
    for (const file of [...this.files.keys()]) if (file === root || file.startsWith(`${root}\\`)) this.files.delete(file);
  }

  put(path: string, text: string): void {
    this.files.set(path, text);
    let at = path;
    while (at.includes("\\")) {
      at = at.slice(0, at.lastIndexOf("\\"));
      if (at) this.dirs.add(at);
    }
  }
}

function installed(fake = new Fake()): Fake {
  fake.accountLive = { sid: SID, passwordLastSet: DATE, enabled: true, description: STOP_DESCRIPTION };
  fake.taskLive = { enabled: true, running: true };
  fake.dirs.add(STATE);
  fake.dirs.add(CODE);
  fake.dirs.add(TOKEN);
  fake.put(`${STATE}\\verax.env`, "VERAX_PORT=8801\n");
  fake.put(`${STATE}\\policy.json`, "{}\n");
  fake.put(`${STATE}\\keys\\record.public.pem`, "pub\n");
  fake.put(`${STATE}\\keys\\record.private.pem`, "priv\n");
  fake.put(`${STATE}\\keys\\effect.public.pem`, "epub\n");
  fake.put(`${STATE}\\keys\\effect.private.pem`, "epriv\n");
  fake.put(`${STATE}\\local-issuer\\agent.token`, "state-tok\n");
  fake.put(`${STATE}\\operator-credentials.json`, "{}\n");
  fake.put(`${STATE}\\body.log`, "running\n");
  fake.put(`${CODE}\\cli.js`, "code\n");
  fake.put(MARKER, '{"version":"0.14.1"}\n');
  fake.put(`${TOKEN}\\agent.token`, "tok\n");
  fake.put(`${TOKEN}\\panel.json`, "{}\n");
  return fake;
}

function keptAfterRestart(fake = new Fake()): Fake {
  installed(fake);
  fake.accountLive = { sid: SID, passwordLastSet: DATE2, enabled: false, description: STOP_DESCRIPTION };
  fake.taskLive = null;
  fake.dropTree(CODE);
  fake.dropTree(TOKEN);
  fake.recordLive = { owner: STOP_OWNER, accessList: STOP_ACCESS_LIST, thisStart: false, Format: 1, Sid: SID, PasswordLastSet: DATE2, Complete: 1 };
  return fake;
}

function messageOf(body: () => void): string {
  try {
    body();
    return "";
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

describe("the uninstall helper with a computer that is made up", () => {
  const right: { name: string; make: () => Fake; from: From; keep?: boolean; waitToo?: boolean }[] = [
    { name: "any and a direct 0 with nothing there", make: () => new Fake(), from: "any" },
    { name: "any and a direct 0 with nothing there, --keep-state", make: () => new Fake(), from: "any", keep: true },
    {
      name: "any and a direct 0 with install.json alone",
      make: () => {
        const fake = new Fake();
        fake.put(MARKER, '{"version":"0.14.1"}\n');
        return fake;
      },
      from: "any",
    },
    {
      name: "any and a direct 0 with install.json alone, --keep-state",
      make: () => {
        const fake = new Fake();
        fake.put(MARKER, '{"version":"0.14.1"}\n');
        return fake;
      },
      from: "any",
      keep: true,
    },
    {
      name: "any and a direct 0 with K alone, full",
      make: () => {
        const fake = new Fake();
        fake.recordLive = { owner: STOP_OWNER, accessList: STOP_ACCESS_LIST, thisStart: false, Format: 1, Sid: SID, PasswordLastSet: DATE, Complete: 1 };
        return fake;
      },
      from: "any",
    },
    {
      name: "any and a direct 0 with K alone, --keep-state",
      make: () => {
        const fake = new Fake();
        fake.recordLive = { owner: STOP_OWNER, accessList: STOP_ACCESS_LIST, thisStart: false, Format: 1, Sid: SID, PasswordLastSet: DATE, Complete: 1 };
        return fake;
      },
      from: "any",
      keep: true,
    },
    {
      name: "any and a direct 0 with an account of somebody else alone",
      make: () => {
        const fake = new Fake();
        fake.accountLive = { sid: "S-1-5-21-3", passwordLastSet: DATE, enabled: true, description: "theirs" };
        return fake;
      },
      from: "any",
    },
    {
      name: "any and a direct 0 with an account of somebody else alone, --keep-state",
      make: () => {
        const fake = new Fake();
        fake.accountLive = { sid: "S-1-5-21-3", passwordLastSet: DATE, enabled: true, description: "theirs" };
        return fake;
      },
      from: "any",
      keep: true,
    },
    { name: "any and a direct 0 with a kept state after the restart", make: () => keptAfterRestart(), from: "any" },
    { name: "any and a direct 0 with a kept state after the restart, --keep-state", make: () => keptAfterRestart(), from: "any", keep: true },
    {
      name: "any and 3010 after a killed install",
      make: () => {
        const fake = installed();
        fake.accountLive = { sid: SID, passwordLastSet: DATE2, enabled: false, description: STOP_DESCRIPTION };
        fake.taskLive = { enabled: false, running: false };
        fake.recordLive = null;
        return fake;
      },
      from: "any",
      keep: true,
    },
    { name: "ONE, then 0", make: () => installed(), from: "running" },
    { name: "ONE, then 0, --keep-state", make: () => installed(), from: "running", keep: true },
    { name: "ONE, WAIT, then 0", make: () => installed(), from: "running", keep: true, waitToo: true },
    {
      name: "state-alone",
      make: () => {
        const fake = new Fake();
        fake.dirs.add(STATE);
        return fake;
      },
      from: "state-alone",
    },
    {
      name: "a process whose owner is not read",
      make: () => {
        const fake = installed();
        fake.fault = "owner-unread";
        return fake;
      },
      from: "running",
    },
    {
      name: "Linux",
      make: () => {
        const fake = new Fake();
        fake.platform = "linux";
        return fake;
      },
      from: "any",
    },
  ];

  for (const row of right) {
    it(`right: ${row.name}`, () => {
      const fake = row.make();
      const said = uninstalled({ from: row.from, keep: row.keep, waitToo: row.waitToo }, fake);
      assert.equal(said.last.code, 0, said.last.stderr);
      if (row.name === "a process whose owner is not read") {
        assert.equal(fake.told.some((line) => line.includes("owner not read:") && line.includes("mystery.exe") && line.includes("77")), true, fake.told.join("\n"));
      }
      if (row.name === "any and a direct 0 with K alone, full") assert.equal(fake.recordLive, null);
      if (row.name === "any and a direct 0 with K alone, --keep-state") assert.notEqual(fake.recordLive, null);
      if (row.name.startsWith("any and a direct 0 with an account of somebody else")) {
        assert.equal(fake.accountLive?.sid, "S-1-5-21-3");
      }
      if (row.waitToo) assert.equal(fake.runs, 3);
      else if (row.from === "running" || row.from === "state-alone" || row.name.includes("3010") || row.name.includes("ONE")) assert.equal(said.first.code, 3010);
    });
  }

  const wrong: { name: string; make: () => Fake; from: From; keep?: boolean; waitToo?: boolean; want: RegExp }[] = [
    { name: "0 from running", make: () => Object.assign(installed(), { fault: "first-0" }), from: "running", want: /running ended with 0, not 3010/ },
    { name: "1 from running", make: () => Object.assign(installed(), { fault: "first-1" }), from: "running", want: /running ended with 1, not 3010/ },
    { name: "75 from running", make: () => Object.assign(installed(), { fault: "first-75" }), from: "running", want: /running ended with 75, not 3010/ },
    { name: "any 0 where the question said ONE", make: () => Object.assign(installed(), { fault: "any-0" }), from: "any", want: /any ended with 0 where the question said ONE or WAIT/ },
    {
      name: "any 3010 where the question said QUIET",
      make: () => Object.assign(new Fake(), { fault: "any-3010" }),
      from: "any",
      want: /any ended with 3010 where the question said QUIET/,
    },
    { name: "the account enabled", make: () => Object.assign(installed(), { fault: "account-enabled" }), from: "running", want: /the account is enabled after the first half/ },
    { name: "the account gone", make: () => Object.assign(installed(), { fault: "account-gone" }), from: "running", want: /the account is gone after the first half/ },
    { name: "the account with another SID", make: () => Object.assign(installed(), { fault: "other-sid" }), from: "running", want: /the account has another SID|Sid of K is not that of the live account/ },
    { name: "the account with the old date", make: () => Object.assign(installed(), { fault: "old-date" }), from: "running", want: /the date of the password is the same number/ },
    { name: "the task gone too early", make: () => Object.assign(installed(), { fault: "task-gone" }), from: "running", want: /the task is gone after the first half/ },
    { name: "the task on", make: () => Object.assign(installed(), { fault: "task-on" }), from: "running", want: /the task is on/ },
    { name: "the task off with a running instance", make: () => Object.assign(installed(), { fault: "task-instance" }), from: "running", want: /the task is off and has a running instance/ },
    { name: "decideStop saying ONE", make: () => Object.assign(installed(), { fault: "decide-one" }), from: "running", want: /the product says ONE/ },
    { name: "decideStop saying QUIET", make: () => Object.assign(installed(), { fault: "decide-quiet" }), from: "running", want: /the product says QUIET/ },
    { name: "K without V", make: () => Object.assign(installed(), { fault: "k-without-v" }), from: "running", want: /K without V|the product says/ },
    { name: "K with another date", make: () => Object.assign(installed(), { fault: "k-other-date" }), from: "running", want: /PasswordLastSet of K is not that of the live account|the product says/ },
    { name: "Format is not 1 by hand", make: () => Object.assign(installed(), { fault: "hand-format" }), from: "running", want: /Format is not 1/ },
    { name: "Complete is not 1 by hand", make: () => Object.assign(installed(), { fault: "hand-complete" }), from: "running", want: /Complete is not 1/ },
    { name: "Sid of K is not that of the live account by hand", make: () => Object.assign(installed(), { fault: "hand-sid" }), from: "running", want: /Sid of K is not that of the live account/ },
    { name: "PasswordLastSet of K is not that of the live account by hand", make: () => Object.assign(installed(), { fault: "hand-date" }), from: "running", want: /PasswordLastSet of K is not that of the live account/ },
    { name: "stderr without the text of the restart", make: () => Object.assign(installed(), { fault: "no-restart-text" }), from: "running", want: /stderr does not have the text of the restart/ },
    {
      name: "state-alone without a new account",
      make: () => {
        const fake = new Fake();
        fake.dirs.add(STATE);
        fake.fault = "no-new-account";
        return fake;
      },
      from: "state-alone",
      want: /the account is gone after the first half|the account was not made/,
    },
    { name: "a changed settings file with the same name", make: () => Object.assign(installed(), { fault: "settings-changed" }), from: "running", want: /verax.env is not as before/ },
    { name: "a token file that went", make: () => Object.assign(installed(), { fault: "token-gone" }), from: "running", want: /caller-token|the list of the token directory|was not read|is gone/ },
    { name: "no Run: line", make: () => Object.assign(installed(), { fault: "no-run" }), from: "running", want: /no Run: line/ },
    { name: "two Run: lines", make: () => Object.assign(installed(), { fault: "two-run" }), from: "running", want: /two Run: lines/ },
    { name: "a Run: line that is not the last", make: () => Object.assign(installed(), { fault: "run-not-last" }), from: "running", want: /the Run: line is not the last/ },
    { name: "a Run: line with other options", make: () => Object.assign(installed(), { fault: "run-options" }), from: "running", want: /the Run: line has other options/ },
    { name: "a Run: line with the path of cli.js", make: () => Object.assign(installed(), { fault: "run-cli" }), from: "running", want: /the Run: line has the path of cli.js/ },
    {
      name: "a changed date in the WAIT run",
      make: () => Object.assign(installed(), { fault: "wait-date" }),
      from: "running",
      keep: true,
      waitToo: true,
      want: /the WAIT run changed the date of the password|the WAIT run changed the account/,
    },
    {
      name: "a changed state in the WAIT run",
      make: () => Object.assign(installed(), { fault: "wait-state" }),
      from: "running",
      keep: true,
      waitToo: true,
      want: /the WAIT run: verax.env is not as before|the WAIT run/,
    },
    { name: "a process of the account that stays", make: () => Object.assign(installed(), { fault: "process-stays" }), from: "running", want: /the stand-in for the restart cannot be used here: odd-child.exe 4242/ },
    { name: "the question about the processes that fails as a whole", make: () => Object.assign(installed(), { processFail: true }), from: "running", want: /the question about the processes could not be asked/ },
    { name: "a list of processes without the one who asks", make: () => Object.assign(installed(), { processList: [{ name: "a", pid: 5, owner: null }] }), from: "running", want: /the question about the processes could not be asked/ },
    { name: "an empty list of processes", make: () => Object.assign(installed(), { processList: [] }), from: "running", want: /the question about the processes could not be asked/ },
    { name: "V still there after its removal", make: () => Object.assign(installed(), { fault: "v-stays" }), from: "running", want: /V still there after its removal/ },
    { name: "K gone with V", make: () => Object.assign(installed(), { fault: "k-gone" }), from: "running", want: /K gone with V/ },
    { name: "the run after V 3010", make: () => Object.assign(installed(), { fault: "last-3010" }), from: "running", want: /the run after V ended with 3010/ },
    { name: "the run after V 75", make: () => Object.assign(installed(), { fault: "last-75" }), from: "running", want: /the run after V ended with 75/ },
    { name: "the run after V 1", make: () => Object.assign(installed(), { fault: "last-1" }), from: "running", want: /the run after V ended with 1/ },
    { name: "the stopped line missing on stdout", make: () => Object.assign(installed(), { fault: "no-stopped" }), from: "running", want: /the stopped line is missing on stdout/ },
    { name: "after a full uninstall the account left", make: () => Object.assign(installed(), { fault: "leave-account" }), from: "running", want: /after a full uninstall the account is left/ },
    { name: "after a full uninstall the task left", make: () => Object.assign(installed(), { fault: "leave-task" }), from: "running", want: /after a full uninstall the task is left/ },
    { name: "after a full uninstall K left", make: () => Object.assign(installed(), { fault: "leave-k" }), from: "running", want: /after a full uninstall K is left/ },
    { name: "after a full uninstall the token directory left", make: () => Object.assign(installed(), { fault: "leave-token" }), from: "running", want: /after a full uninstall the token directory of the caller is left/ },
    { name: "after --keep-state the task left", make: () => Object.assign(installed(), { fault: "keep-task" }), from: "running", keep: true, want: /after --keep-state the task is left/ },
    { name: "after --keep-state the state changed", make: () => Object.assign(installed(), { fault: "keep-state-changed" }), from: "running", keep: true, want: /verax.env is not as before/ },
    { name: "after --keep-state the state gone", make: () => Object.assign(installed(), { fault: "keep-state-gone" }), from: "running", keep: true, want: /after --keep-state the state is gone/ },
    {
      name: "a foreign account alone that changed",
      make: () => {
        const fake = new Fake();
        fake.accountLive = { sid: "S-1-5-21-3", passwordLastSet: DATE, enabled: true, description: "theirs" };
        fake.fault = "foreign-changed";
        return fake;
      },
      from: "any",
      want: /an account of somebody else with nothing beside it is not as before/,
    },
    { name: "after --keep-state the token directory of the caller left", make: () => Object.assign(installed(), { fault: "keep-token" }), from: "running", keep: true, want: /after --keep-state the token directory of the caller is left/ },
    { name: "after --keep-state another date in the account and in K alike", make: () => Object.assign(installed(), { fault: "keep-new-date" }), from: "running", keep: true, want: /after --keep-state another date/ },
    { name: "after --keep-state another access list of K", make: () => Object.assign(installed(), { fault: "keep-acl" }), from: "running", keep: true, want: /after --keep-state another access list of K/ },
    {
      name: "after --keep-state an account that was not there before",
      make: () => {
        const fake = new Fake();
        fake.fault = "keep-new-account";
        return fake;
      },
      from: "any",
      keep: true,
      want: /after --keep-state an account is there that was not there before/,
    },
    {
      name: "after --keep-state a K that was not there before",
      make: () => {
        const fake = new Fake();
        fake.fault = "keep-new-k";
        return fake;
      },
      from: "any",
      keep: true,
      want: /after --keep-state a K is there that was not there before/,
    },
    { name: "the account reading fails", make: () => Object.assign(installed(), { unread: new Set(["account"]) }), from: "running", want: /the account was not read/ },
    { name: "the account reading is empty", make: () => Object.assign(installed(), { fault: "account-empty" }), from: "running", want: /the account was not read/ },
    { name: "the registry reading fails", make: () => Object.assign(installed(), { unread: new Set(["record"]) }), from: "running", want: /the registry key was not read/ },
    { name: "the task reading fails", make: () => Object.assign(installed(), { unread: new Set(["task"]) }), from: "running", want: /the task was not read/ },
    { name: "the product question is empty", make: () => Object.assign(installed(), { fault: "stop-empty" }), from: "any", want: /the question of the product was not read/ },
    { name: "the product question is no JSON", make: () => Object.assign(installed(), { fault: "stop-json" }), from: "any", want: /the question of the product was not read/ },
  ];

  for (const row of wrong) {
    it(`wrong: ${row.name}`, () => {
      const fake = row.make();
      if (row.name === "a changed date in the WAIT run") {
        const orig = fake.firstRun.bind(fake);
        fake.firstRun = (keep: boolean) => {
          const said = orig(keep);
          if (fake.runs === 2 && fake.accountLive) fake.accountLive.passwordLastSet = "133000000000000077";
          return said;
        };
      }
      if (row.name === "a changed state in the WAIT run") {
        const orig = fake.firstRun.bind(fake);
        fake.firstRun = (keep: boolean) => {
          const said = orig(keep);
          if (fake.runs === 2) fake.files.set(`${STATE}\\verax.env`, "wait-changed\n");
          return said;
        };
      }
      const text = messageOf(() => uninstalled({ from: row.from, keep: row.keep, waitToo: row.waitToo }, fake));
      assert.notEqual(text, "", `the helper accepted ${row.name}`);
      assert.match(text, row.want, text);
      if (row.name === "a process of the account that stays") assert.equal(fake.recordLive?.thisStart, true);
    });
  }
});

const HERE = dirname(fileURLToPath(import.meta.url));
const LINUX_JOB = "8b66eb0b9a01ee8063d241b4ab8299395b5eb43f42fb49a5d473593116f4f175";
const MACOS_JOB = "2624ae3a1ffbd730ed08d3673a9b614ebea4c73043aeb1bedd1de946d4c41201";
const CALL_RUNNING_KEEP = "node --experimental-strip-types tests/e2e/uninstall.ts running --keep-state";
const CALL_ANY = "node --experimental-strip-types tests/e2e/uninstall.ts any";
const CALL_STATE = "node --experimental-strip-types tests/e2e/uninstall.ts state-alone";
const MSG_KEEP =
  '          if ($LASTEXITCODE -ne 0) { Write-Host "::error::uninstall --keep-state exit $LASTEXITCODE"; exit $LASTEXITCODE }';
const MSG_STEP = '            Write-Host "step: uninstall"';
const MSG_CLEAR = '            Write-Host "step: uninstall and clear leftovers"';

const UPGRADE_PLACES = [
  '{ from: from === "pr" ? "running" : "any" }',
  '{ from: "running", keep: true, waitToo: from === "pr" }',
  '{ from: "any", keep: true }',
  '{ from: "running" }',
];
const PANEL_PLACES = [
  '{ from: "any" }',
  '{ from: "running", keep: true }',
  '{ from: "running", keep: true }',
  '{ from: "running", keep: true }',
  '{ from: "running", keep: true }',
  '{ from: "running", keep: true }',
  '{ from: "running" }',
];
const WORKFLOW_PLACES = ["running --keep-state", "any", "state-alone", "any"];

function jobOf(name: "windows" | "linux" | "macos"): string {
  if (name === "windows") return workflow.slice(workflow.indexOf("\n  windows:\n"), workflow.indexOf("\n  linux:\n"));
  if (name === "linux") return workflow.slice(workflow.indexOf("\n  linux:\n"), workflow.indexOf("\n  macos:\n"));
  return workflow.slice(workflow.indexOf("\n  macos:\n"));
}

function runLinesOf(job: string): string[] {
  const lines = job.split("\n");
  const out: string[] = [];
  let inRun = false;
  let runIndent = 0;
  for (const line of lines) {
    const block = /^(\s*)run:\s*\|\s*$/.exec(line);
    if (block) {
      inRun = true;
      runIndent = block[1]!.length;
      continue;
    }
    const one = /^(\s*)run:\s+\S/.exec(line);
    if (one) {
      out.push(line);
      inRun = false;
      continue;
    }
    if (!inRun) continue;
    if (line.trim() === "") {
      out.push(line);
      continue;
    }
    const indent = /^(\s*)/.exec(line)![1]!.length;
    if (indent <= runIndent) inRun = false;
    else out.push(line);
  }
  return out;
}

function helperPlaces(path: string): string[] {
  const text = readFileSync(path, "utf8");
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "uninstalled") {
      const arg = node.arguments[0];
      found.push(arg ? arg.getText(source).replace(/\s+/g, " ") : "");
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

function uninstallStrings(path: string): string[] {
  const text = readFileSync(path, "utf8");
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const found: string[] = [];
  const allowed = (node: ts.Node): boolean => {
    let at: ts.Node | undefined = node.parent;
    while (at) {
      if (ts.isRegularExpressionLiteral(at)) return true;
      if (ts.isCallExpression(at)) {
        const callee = at.expression;
        if (ts.isIdentifier(callee) && callee.text === "uninstalled") return true;
        if (ts.isIdentifier(callee) && callee.text === "assert") return true;
        if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "assert") return true;
      }
      at = at.parent;
    }
    return false;
  };
  const holds = (node: ts.Node, word: string): void => {
    if (!word.includes("uninstall") || allowed(node)) return;
    let at: ts.Node | undefined = node.parent;
    let where = false;
    while (at) {
      if (ts.isCallExpression(at) || ts.isArrayLiteralExpression(at) || ts.isVariableDeclaration(at) || ts.isPropertyAssignment(at)) {
        where = true;
        break;
      }
      at = at.parent;
    }
    if (where) found.push(word);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(node)) return;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) holds(node, node.text);
    if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) holds(node, node.text);
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

describe("the places of the uninstall helper", () => {
  it("has the four calls of the Windows job, in that order and with those modes", () => {
    const calls = runLinesOf(jobOf("windows"))
      .map((line) => line.trim())
      .filter((line) => line.includes("tests/e2e/uninstall.ts"));
    assert.deepEqual(
      calls,
      [CALL_RUNNING_KEEP, CALL_ANY, CALL_STATE, CALL_ANY],
    );
    assert.deepEqual(
      calls.map((line) => line.slice("node --experimental-strip-types tests/e2e/uninstall.ts ".length)),
      WORKFLOW_PLACES,
    );
  });

  it("has the four calls of the upgrade script and the seven of the panel script", () => {
    assert.deepEqual(helperPlaces(join(HERE, "e2e", "service-upgrade.ts")), UPGRADE_PLACES);
    assert.deepEqual(helperPlaces(join(HERE, "e2e", "service-panel.ts")), PANEL_PLACES);
  });

  it("has no other uninstall in the two scripts", () => {
    assert.deepEqual(uninstallStrings(join(HERE, "e2e", "service-upgrade.ts")), []);
    assert.deepEqual(uninstallStrings(join(HERE, "e2e", "service-panel.ts")), []);
  });

  it("has no other uninstall in the Windows job", () => {
    const lines = runLinesOf(jobOf("windows")).filter((line) => line.includes("uninstall"));
    const allowed = new Set([
      MSG_KEEP,
      MSG_STEP,
      MSG_CLEAR,
      `          ${CALL_RUNNING_KEEP}`,
      `            ${CALL_ANY}`,
      `            ${CALL_STATE}`,
      `          ${CALL_ANY}`,
    ]);
    const seen = { keep: 0, step: 0, clear: 0 };
    for (const line of lines) {
      if (line.trimStart().startsWith("#")) continue;
      if (line === MSG_KEEP) {
        seen.keep += 1;
        continue;
      }
      if (line === MSG_STEP) {
        seen.step += 1;
        continue;
      }
      if (line === MSG_CLEAR) {
        seen.clear += 1;
        continue;
      }
      assert.equal(allowed.has(line), true, line);
    }
    assert.deepEqual(seen, { keep: 1, step: 1, clear: 1 });
  });

  it("reads that there is no account and no K after the refusal of the planted state", () => {
    const step = jobOf("windows");
    const at = step.indexOf('if ($code -ne 78) { Write-Host "::error::install exit $code, want 78"; exit 1 }');
    assert.ok(at > 0, "the refusal of 78");
    const after = step.slice(at, step.indexOf('Write-Host "ok: install refused the pre-created state dir"'));
    assert.match(after, /Get-LocalUser -Name 'verax-svc'/);
    assert.match(after, /ServiceStopped/);
    assert.match(after, /Registry64/);
  });

  it("turns a failed last uninstall into a warning and still ends with 0", () => {
    const at = workflow.indexOf("      - name: uninstall\n        if: always()\n        shell: pwsh\n");
    assert.ok(at > 0, "the last Windows uninstall");
    const step = workflow.slice(at, workflow.indexOf("\n      - name: ", at + 1));
    assert.match(step, /tests\/e2e\/uninstall\.ts any/);
    assert.match(step, /::warning::/);
    assert.match(step, /net user verax-svc \/delete/);
    assert.match(step, /exit 0/);
  });

  it("accepts 3010 at no install of the Windows job", () => {
    assert.equal(jobOf("windows").includes("3010"), false);
  });

  it("keeps the Linux and macOS jobs as the same bytes", () => {
    assert.equal(createHash("sha256").update(jobOf("linux")).digest("hex"), LINUX_JOB);
    assert.equal(createHash("sha256").update(jobOf("macos")).digest("hex"), MACOS_JOB);
  });

  it("says in the head of the helper what removing ThisStart does not show", () => {
    const text = readFileSync(join(HERE, "e2e", "uninstall.ts"), "utf8");
    assert.equal(
      text.startsWith(
        "/**\n * Removing `ThisStart` stands in for the restart in one respect only: it is the one thing that changes the answer of the product from WAIT to QUIET. It ends no process and no session, and it does not show that none of the account is left: only those whose owner could be read were looked at, and the others are named in the output. It starts no task, and says nothing on whether Windows keeps `ServiceStopped` and drops `ThisStart` over a restart, with Fast Startup or without. That is checked on a real machine before a release.\n",
      ),
      true,
    );
  });

  it("keeps the two refusals of the upgrade script at 78", () => {
    const text = readFileSync(join(HERE, "e2e", "service-upgrade.ts"), "utf8");
    const source = ts.createSourceFile("service-upgrade.ts", text, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
    const found: string[] = [];
    const visit = (node: ts.Node): void => {
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        ts.isIdentifier(node.expression.expression) &&
        node.expression.expression.text === "assert" &&
        node.expression.name.text === "equal" &&
        node.arguments[0] &&
        node.arguments[1] &&
        ts.isPropertyAccessExpression(node.arguments[0]) &&
        node.arguments[0].name.text === "status" &&
        ts.isNumericLiteral(node.arguments[1])
      ) {
        const who = node.arguments[0].expression;
        if (ts.isIdentifier(who) && (who.text === "looked" || who.text === "answered")) found.push(`${who.text} ${node.arguments[1].text}`);
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    assert.deepEqual(found, ["looked 78", "answered 78"]);
  });

  it("asks on Windows with this pull request for the words of the standing code directory", () => {
    const text = readFileSync(join(HERE, "e2e", "service-upgrade.ts"), "utf8");
    const source = ts.createSourceFile("service-upgrade.ts", text, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
    let found = "";
    const visit = (node: ts.Node): void => {
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        ts.isIdentifier(node.expression.expression) &&
        node.expression.expression.text === "assert" &&
        node.expression.name.text === "match" &&
        node.arguments[0] &&
        node.arguments[1] &&
        ts.isPropertyAccessExpression(node.arguments[0]) &&
        node.arguments[0].name.text === "text" &&
        ts.isIdentifier(node.arguments[0].expression) &&
        node.arguments[0].expression.text === "looked"
      ) {
        found = node.arguments[1]!.getText(source);
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    assert.match(found, /If its install did not end well, or to install it again:/);
    assert.match(found, /To upgrade:/);
    assert.match(found, /To reinstall:/);
    assert.match(found, /win/);
  });
});

describe("the helper's questions to a real Windows", { skip: process.platform !== "win32" && "needs Windows" }, () => {
  it("hands on the exit code of the line that it runs, each code as it is", () => {
    const dir = mkdtempSync(join(tmpdir(), "verax exit "));
    try {
      const file = join(dir, "ends.cmd");
      for (const code of [0, 1, 75, 3010]) {
        writeFileSync(file, `@exit /b ${code}\r\n`);
        const argv = typedArgv(`& "${file}" one --two`);
        assert.equal(spawnSync(argv[0]!, argv.slice(1)).status, code);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads the list of processes, with this one and its owner, far below the limit of the question", () => {
    const computer = realComputer();
    const start = Date.now();
    const list = computer.processes();
    assert.ok(Date.now() - start < 60_000, `${Date.now() - start} ms`);
    const own = list.find((one) => one.pid === process.pid);
    assert.equal(own?.owner, computer.invokingSid());
  });
});
