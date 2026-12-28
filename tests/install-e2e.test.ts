import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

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
    assert.match(script, /"--panel-port", String\(MOVED\)\);\nawait identityHolds\(MOVED\);\n[^]{0,80}\nveraxOk\("uninstall"\);\nawait panelShut\(\);/);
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
