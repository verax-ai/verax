/**
 * The calls that the simulated Windows knows. Each entry is one form that 0.14.0 was seen to send, written out here
 * so that a change of the product cannot change question and answer together.
 */
import { realpathSync } from "node:fs";
import { win32 } from "node:path";

import type { ExecResult } from "../packages/body/src/install.ts";

const POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const ICACLS = "C:\\Windows\\System32\\icacls.exe";
const FSUTIL = "C:\\Windows\\System32\\fsutil.exe";
const WHOAMI = "C:\\Windows\\System32\\whoami.exe";
const NET = "C:\\Windows\\System32\\net.exe";
const SCHTASKS = "C:\\Windows\\System32\\schtasks.exe";
const NETSTAT = "C:\\Windows\\System32\\NETSTAT.EXE";
const TASKLIST = "C:\\Windows\\System32\\TASKLIST.EXE";
const REG = "C:\\Windows\\System32\\reg.exe";
const NODE = "C:\\Program Files\\nodejs\\node.exe";
const NPM_CLI = "C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js";

/** The SID of the person who types the command. */
export const PERSON = "S-1-5-21-1";

/** What a gap of a call may stand for. */
export type Target =
  | "code"
  | "codeAll"
  | "codeModules"
  | "cli"
  | "dataRoot"
  | "state"
  | "stateAll"
  | "stateAndAbove"
  | "envFile"
  | "logFile"
  | "credentials"
  | "removed"
  | "panelIdentity"
  | "pairing"
  | "installJson"
  | "tmp"
  | "tmpAll"
  | "emptyNpmrc"
  | "emptyGlobalrc"
  | "rightsCfg"
  | "rightsDb"
  | "rightsAfter"
  | "tokens"
  | "tokensAll"
  | "personTokens"
  | "personTokensAll"
  | "agentToken"
  | "panelJson"
  | "parentModule"
  | "parentModules"
  | "service"
  | "anySid"
  | "person"
  | "node"
  | "npmCli"
  | "tarball";

/** The named gaps of the calls, and what each stands for unless an entry says otherwise. */
const GAPS = {
  target: [],
  service: ["service"],
  anySid: ["anySid"],
  person: ["person"],
  parentModules: ["parentModules"],
  node: ["node"],
  npmCli: ["npmCli"],
  codeDir: ["code"],
  state: ["state"],
  cli: ["cli"],
  envFile: ["envFile"],
  logFile: ["logFile"],
  emptyNpmrc: ["emptyNpmrc"],
  emptyGlobalrc: ["emptyGlobalrc"],
  rightsCfg: ["rightsCfg"],
  rightsDb: ["rightsDb"],
  rightsAfter: ["rightsAfter"],
  tarball: ["tarball"],
} as const satisfies Record<string, readonly Target[]>;

export type Gap = keyof typeof GAPS;

/** Who works out the answer of a call. */
export type Owner =
  | "fixed"
  | "sddl"
  | "sddlBatch"
  | "icaclsLook"
  | "scheduler"
  | "register"
  | "start"
  | "accountCreate"
  | "accountUpdate"
  | "accountCreateNow"
  | "accountUpdateNow"
  | "accountRemove"
  | "serviceSid"
  | "serviceSidOrNone"
  | "profile"
  | "parentModulesCreate"
  | "npmInstall"
  | "operatorList"
  | "operatorEnroll"
  | "stopQuestion"
  | "stopRecordRemove"
  | "accountOff"
  | "accountOffNew"
  | "stopRecordWrite"
  | "accountEnable"
  | "machineRoot";

export type Stdin = "none" | "password" | "paths";

export type Call = {
  /** The number of the form in the recorded list. */
  form: number;
  name: string;
  tool: string;
  words: readonly string[];
  stdin: Stdin;
  /** What `<target>` may be in this call. */
  targets?: readonly Target[];
  owner: Owner;
  /** The answer of a fixed call. */
  answer?: Readonly<ExecResult>;
};

const SDDL = [
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "(Get-Acl -LiteralPath '<target>').Sddl",
].join("\n");

const SDDL_BATCH = [
  "$ErrorActionPreference = 'Stop'",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"",
  "$utf8 = New-Object System.Text.UTF8Encoding $false",
  "[Console]::InputEncoding = $utf8",
  "[Console]::OutputEncoding = $utf8",
  "$OutputEncoding = $utf8",
  "$raw = [Console]::In.ReadToEnd()",
  "$paths = @($raw | ConvertFrom-Json | ForEach-Object { $_ })",
  "$result = @{}",
  "foreach ($p in $paths) {",
  "  $key = [string]$p",
  "  try {",
  "    if ([System.IO.Directory]::Exists($key)) {",
  "      $sec = [System.IO.Directory]::GetAccessControl($key)",
  "    } else {",
  "      $sec = [System.IO.File]::GetAccessControl($key)",
  "    }",
  "    $result[$key] = [string]$sec.GetSecurityDescriptorSddlForm('All')",
  "  } catch {",
  "    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }",
  "    $err = @{ error = [string]$e.Message }",
  "    $result[$key] = $err",
  "  }",
  "}",
  "$result | ConvertTo-Json -Compress -Depth 4",
].join("\n");

export const TASK_LOOKUP = [
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"",
  "$c = New-Object -ComObject Schedule.Service; $c.Connect(); try { $t = $c.GetFolder('\\').GetTask('Verax Body'); if ($t.Enabled -or $t.GetInstances(0).Count -gt 0) { [Console]::Out.Write('present') } else { [Console]::Out.Write('stopped') } } catch { if ($_.Exception.HResult -eq -2147024894) { [Console]::Out.Write('missing') } else { throw } }",
].join("\n");

const PARENT_MODULES_CONFIRM = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { foreach ($p in @(<parentModules>)) {",
  "$attr = [IO.File]::GetAttributes($p)",
  "if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw ('refusing: parent module directory ' + $p + ' is outside the install tree and is a reparse point') }",
  "if ([IO.Directory]::GetFileSystemEntries($p).Length -ne 0) { throw ('refusing: parent module directory ' + $p + ' is outside the install tree and is not empty') }",
  "} } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const SERVICE_SID_OR_NONE = [
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "$ErrorActionPreference = 'Stop'; $sid = 'none'; foreach ($user in Get-LocalUser) { if ($user.Name -eq 'verax-svc') { $sid = $user.SID.Value } }; $sid",
].join("\n");

const PROFILE_IMAGE_PATH = [
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Management\"",
  "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\<person>').ProfileImagePath",
].join("\n");

const SERVICE_SID = [
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "(Get-LocalUser -Name 'verax-svc').SID.Value",
].join("\n");

const PARENT_MODULES_CREATE = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"",
  "$sid = '<service>'",
  "$sec = New-Object System.Security.AccessControl.DirectorySecurity",
  "$sec.SetAccessRuleProtection($true, $false)",
  "$admin = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'",
  "$system = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'",
  "$svc = New-Object System.Security.Principal.SecurityIdentifier $sid",
  "$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'",
  "$prop = [System.Security.AccessControl.PropagationFlags]::None",
  "$allow = [System.Security.AccessControl.AccessControlType]::Allow",
  "$full = [System.Security.AccessControl.FileSystemRights]::FullControl",
  "$rx = [System.Security.AccessControl.FileSystemRights]'ReadAndExecute, Synchronize'",
  "$sec.SetOwner($admin)",
  "$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admin, $full, $inherit, $prop, $allow)))",
  "$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, $full, $inherit, $prop, $allow)))",
  "$sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($svc, $rx, $inherit, $prop, $allow)))",
  "foreach ($p in @(<parentModules>)) {",
  "if ([IO.Directory]::Exists($p) -or [IO.File]::Exists($p)) {",
  "[Console]::Out.WriteLine(('VERAX_PARENT_MODULE_EXISTED:' + $p))",
  "continue",
  "}",
  "$staged = $p + '.verax-' + [Guid]::NewGuid().ToString('N')",
  "[void][IO.Directory]::CreateDirectory($staged, $sec)",
  "try {",
  "[IO.Directory]::Move($staged, $p)",
  "$staged = $null",
  "} catch {",
  "if (-not ([IO.Directory]::Exists($p) -or [IO.File]::Exists($p))) { throw }",
  "} finally {",
  "if ($null -ne $staged) { [IO.Directory]::Delete($staged, $false) }",
  "}",
  "if ($null -eq $staged) {",
  "[Console]::Out.WriteLine(('VERAX_PARENT_MODULE_CREATED:' + $p))",
  "} else {",
  "[Console]::Out.WriteLine(('VERAX_PARENT_MODULE_EXISTED:' + $p))",
  "}",
  "} } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const TASK_REGISTER = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\ScheduledTasks\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"; $plain = [Console]::In.ReadLine(); if ([string]::IsNullOrEmpty($plain)) { exit 1 }; $action = New-ScheduledTaskAction -Execute '<node>' -Argument '\"<cli>\" serve --env-file \"<envFile>\" --log-file \"<logFile>\" --clear-stale-lock'; $trigger = New-ScheduledTaskTrigger -AtStartup; $watch = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5); $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; $sid = (Get-LocalUser -Name 'verax-svc').SID.Value; Register-ScheduledTask -TaskName 'Verax Body' -Action $action -Trigger @($trigger, $watch) -User $sid -Password $plain -RunLevel Limited -Settings $settings } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const TASK_START = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\ScheduledTasks\"; Start-ScheduledTask -TaskName 'Verax Body' } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ACCOUNT_CREATE = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Management\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"; $plain = [Console]::In.ReadLine(); if ([string]::IsNullOrEmpty($plain)) { exit 1 }; $sec = ConvertTo-SecureString -String $plain -AsPlainText -Force; $secedit = Join-Path $env:SystemRoot 'System32\\secedit.exe'; $cfg = '<rightsCfg>'; $db = '<rightsDb>'; $after = '<rightsAfter>'; & $secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $raw = [IO.File]::ReadAllText($cfg); $flat = [regex]::Replace($raw, '\\\\[ \\t]*\\r?\\n', ''); $prev = @(); if ($flat -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $prev = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; foreach ($h in $prev) { $n = $h.TrimStart('*').Trim(); if ($n -notmatch '^(?i)S-1-') { try { [void](New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]) } catch { throw ('SeBatchLogonRight holder ' + $n + ' cannot be resolved; nothing was changed') } } }; $sid = (New-LocalUser -Name 'verax-svc' -Password $sec -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'Verax body service account').SID.Value; [Console]::Out.WriteLine(('VERAX_SVC_SID:' + $sid)); Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue; Enable-LocalUser -Name 'verax-svc'; $star = '*' + $sid; $want = [System.Collections.Generic.List[string]]::new(); foreach ($h in $prev) { $want.Add($h) }; if (-not ($want -contains $star)) { $want.Add($star) }; $line = 'SeBatchLogonRight = ' + ($want -join ','); $edited = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature=\"$CHICAGO$\"', 'Revision=1', '[Privilege Rights]', $line, '') -join \"`r`n\"; [IO.File]::WriteAllText($cfg, $edited, [Text.Encoding]::Unicode); & $secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; & $secedit /export /cfg $after /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $gotText = [regex]::Replace([IO.File]::ReadAllText($after), '\\\\[ \\t]*\\r?\\n', ''); $got = @(); if ($gotText -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $got = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; function Normalize-LogonHolders([string]$csv) { foreach ($raw in ($csv -split ',')) { $n = $raw.Trim(); if ($n.Length -eq 0) { continue }; if ($n.StartsWith('*')) { $n = $n.Substring(1).Trim() }; if ($n.Length -eq 0) { continue }; if ($n -notmatch '^(?i)S-1-') { try { $n = (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { } }; $n.ToUpperInvariant() } }; $prevSet = [string[]]@((Normalize-LogonHolders (($prev -join ','))) | Sort-Object -Unique); $wantSet = [string[]]@((Normalize-LogonHolders (($want -join ','))) | Sort-Object -Unique); $gotSet = [string[]]@((Normalize-LogonHolders (($got -join ','))) | Sort-Object -Unique); $added = [string[]]@(); $missing = [string[]]@(); $holderEqual = $false; if ($wantSet.Count -gt 0 -and $gotSet.Count -gt 0) { $cmp = @(Compare-Object -ReferenceObject $wantSet -DifferenceObject $gotSet -SyncWindow 0); $holderEqual = $cmp.Count -eq 0; $added = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject }); $missing = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '<=' } | ForEach-Object { $_.InputObject }) } elseif ($wantSet.Count -eq 0 -and $gotSet.Count -eq 0) { $holderEqual = $true } else { if ($gotSet.Count -gt 0) { $added = $gotSet }; if ($wantSet.Count -gt 0) { $missing = $wantSet } }; [Console]::Error.WriteLine(('added: ' + ($added -join ','))); [Console]::Error.WriteLine(('missing: ' + ($missing -join ','))); if (-not $holderEqual) { [Console]::Error.WriteLine(('previous: ' + ($prevSet -join ','))); [Console]::Error.WriteLine(('expected: ' + ($wantSet -join ','))); [Console]::Error.WriteLine(('after: ' + ($gotSet -join ','))); throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; $beforeOther = @([regex]::Matches($flat, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); $afterOther = @([regex]::Matches($gotText, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); if ($beforeOther.Count -ne $afterOther.Count) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; for ($i = 0; $i -lt $beforeOther.Count; $i++) { if ($beforeOther[$i] -ne $afterOther[$i]) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' } }; [Console]::Out.WriteLine(('SeBatchLogonRight: ' + $gotSet.Count + ' holders, service account added')); Remove-Item $cfg,$db,$after -ErrorAction SilentlyContinue } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ACL_OWNER = [
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "(Get-Acl -LiteralPath '<target>').Owner",
].join("\n");

const ACCOUNT_UPDATE = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Management\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"; $plain = [Console]::In.ReadLine(); if ([string]::IsNullOrEmpty($plain)) { exit 1 }; $sec = ConvertTo-SecureString -String $plain -AsPlainText -Force; $secedit = Join-Path $env:SystemRoot 'System32\\secedit.exe'; $cfg = '<rightsCfg>'; $db = '<rightsDb>'; $after = '<rightsAfter>'; & $secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $raw = [IO.File]::ReadAllText($cfg); $flat = [regex]::Replace($raw, '\\\\[ \\t]*\\r?\\n', ''); $prev = @(); if ($flat -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $prev = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; foreach ($h in $prev) { $n = $h.TrimStart('*').Trim(); if ($n -notmatch '^(?i)S-1-') { try { [void](New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]) } catch { throw ('SeBatchLogonRight holder ' + $n + ' cannot be resolved; nothing was changed') } } }; Set-LocalUser -Name 'verax-svc' -Password $sec; $sid = (Get-LocalUser -Name 'verax-svc').SID.Value; [Console]::Out.WriteLine(('VERAX_SVC_SID:' + $sid)); Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue; Enable-LocalUser -Name 'verax-svc'; $star = '*' + $sid; $want = [System.Collections.Generic.List[string]]::new(); foreach ($h in $prev) { $want.Add($h) }; if (-not ($want -contains $star)) { $want.Add($star) }; $line = 'SeBatchLogonRight = ' + ($want -join ','); $edited = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature=\"$CHICAGO$\"', 'Revision=1', '[Privilege Rights]', $line, '') -join \"`r`n\"; [IO.File]::WriteAllText($cfg, $edited, [Text.Encoding]::Unicode); & $secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; & $secedit /export /cfg $after /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $gotText = [regex]::Replace([IO.File]::ReadAllText($after), '\\\\[ \\t]*\\r?\\n', ''); $got = @(); if ($gotText -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $got = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; function Normalize-LogonHolders([string]$csv) { foreach ($raw in ($csv -split ',')) { $n = $raw.Trim(); if ($n.Length -eq 0) { continue }; if ($n.StartsWith('*')) { $n = $n.Substring(1).Trim() }; if ($n.Length -eq 0) { continue }; if ($n -notmatch '^(?i)S-1-') { try { $n = (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { } }; $n.ToUpperInvariant() } }; $prevSet = [string[]]@((Normalize-LogonHolders (($prev -join ','))) | Sort-Object -Unique); $wantSet = [string[]]@((Normalize-LogonHolders (($want -join ','))) | Sort-Object -Unique); $gotSet = [string[]]@((Normalize-LogonHolders (($got -join ','))) | Sort-Object -Unique); $added = [string[]]@(); $missing = [string[]]@(); $holderEqual = $false; if ($wantSet.Count -gt 0 -and $gotSet.Count -gt 0) { $cmp = @(Compare-Object -ReferenceObject $wantSet -DifferenceObject $gotSet -SyncWindow 0); $holderEqual = $cmp.Count -eq 0; $added = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject }); $missing = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '<=' } | ForEach-Object { $_.InputObject }) } elseif ($wantSet.Count -eq 0 -and $gotSet.Count -eq 0) { $holderEqual = $true } else { if ($gotSet.Count -gt 0) { $added = $gotSet }; if ($wantSet.Count -gt 0) { $missing = $wantSet } }; [Console]::Error.WriteLine(('added: ' + ($added -join ','))); [Console]::Error.WriteLine(('missing: ' + ($missing -join ','))); if (-not $holderEqual) { [Console]::Error.WriteLine(('previous: ' + ($prevSet -join ','))); [Console]::Error.WriteLine(('expected: ' + ($wantSet -join ','))); [Console]::Error.WriteLine(('after: ' + ($gotSet -join ','))); throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; $beforeOther = @([regex]::Matches($flat, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); $afterOther = @([regex]::Matches($gotText, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); if ($beforeOther.Count -ne $afterOther.Count) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; for ($i = 0; $i -lt $beforeOther.Count; $i++) { if ($beforeOther[$i] -ne $afterOther[$i]) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' } }; [Console]::Out.WriteLine(('SeBatchLogonRight: ' + $gotSet.Count + ' holders, service account added')); Remove-Item $cfg,$db,$after -ErrorAction SilentlyContinue } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ACCOUNT_CREATE_NOW = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Management\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"; $plain = [Console]::In.ReadLine(); if ([string]::IsNullOrEmpty($plain)) { exit 1 }; $sec = ConvertTo-SecureString -String $plain -AsPlainText -Force; $secedit = Join-Path $env:SystemRoot 'System32\\secedit.exe'; $cfg = '<rightsCfg>'; $db = '<rightsDb>'; $after = '<rightsAfter>'; & $secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $raw = [IO.File]::ReadAllText($cfg); $flat = [regex]::Replace($raw, '\\\\[ \\t]*\\r?\\n', ''); $prev = @(); if ($flat -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $prev = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; foreach ($h in $prev) { $n = $h.TrimStart('*').Trim(); if ($n -notmatch '^(?i)S-1-') { try { [void](New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]) } catch { throw ('SeBatchLogonRight holder ' + $n + ' cannot be resolved; nothing was changed') } } }; $sid = (New-LocalUser -Name 'verax-svc' -Password $sec -Disabled -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'Verax body service account').SID.Value; [Console]::Out.WriteLine(('VERAX_SVC_SID:' + $sid)); Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue; $star = '*' + $sid; $want = [System.Collections.Generic.List[string]]::new(); foreach ($h in $prev) { $want.Add($h) }; if (-not ($want -contains $star)) { $want.Add($star) }; $line = 'SeBatchLogonRight = ' + ($want -join ','); $edited = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature=\"$CHICAGO$\"', 'Revision=1', '[Privilege Rights]', $line, '') -join \"`r`n\"; [IO.File]::WriteAllText($cfg, $edited, [Text.Encoding]::Unicode); & $secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; & $secedit /export /cfg $after /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $gotText = [regex]::Replace([IO.File]::ReadAllText($after), '\\\\[ \\t]*\\r?\\n', ''); $got = @(); if ($gotText -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $got = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; function Normalize-LogonHolders([string]$csv) { foreach ($raw in ($csv -split ',')) { $n = $raw.Trim(); if ($n.Length -eq 0) { continue }; if ($n.StartsWith('*')) { $n = $n.Substring(1).Trim() }; if ($n.Length -eq 0) { continue }; if ($n -notmatch '^(?i)S-1-') { try { $n = (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { } }; $n.ToUpperInvariant() } }; $prevSet = [string[]]@((Normalize-LogonHolders (($prev -join ','))) | Sort-Object -Unique); $wantSet = [string[]]@((Normalize-LogonHolders (($want -join ','))) | Sort-Object -Unique); $gotSet = [string[]]@((Normalize-LogonHolders (($got -join ','))) | Sort-Object -Unique); $added = [string[]]@(); $missing = [string[]]@(); $holderEqual = $false; if ($wantSet.Count -gt 0 -and $gotSet.Count -gt 0) { $cmp = @(Compare-Object -ReferenceObject $wantSet -DifferenceObject $gotSet -SyncWindow 0); $holderEqual = $cmp.Count -eq 0; $added = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject }); $missing = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '<=' } | ForEach-Object { $_.InputObject }) } elseif ($wantSet.Count -eq 0 -and $gotSet.Count -eq 0) { $holderEqual = $true } else { if ($gotSet.Count -gt 0) { $added = $gotSet }; if ($wantSet.Count -gt 0) { $missing = $wantSet } }; [Console]::Error.WriteLine(('added: ' + ($added -join ','))); [Console]::Error.WriteLine(('missing: ' + ($missing -join ','))); if (-not $holderEqual) { [Console]::Error.WriteLine(('previous: ' + ($prevSet -join ','))); [Console]::Error.WriteLine(('expected: ' + ($wantSet -join ','))); [Console]::Error.WriteLine(('after: ' + ($gotSet -join ','))); throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; $beforeOther = @([regex]::Matches($flat, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); $afterOther = @([regex]::Matches($gotText, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); if ($beforeOther.Count -ne $afterOther.Count) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; for ($i = 0; $i -lt $beforeOther.Count; $i++) { if ($beforeOther[$i] -ne $afterOther[$i]) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' } }; [Console]::Out.WriteLine(('SeBatchLogonRight: ' + $gotSet.Count + ' holders, service account added')); Remove-Item $cfg,$db,$after -ErrorAction SilentlyContinue } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ACCOUNT_UPDATE_NOW = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Management\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"; $plain = [Console]::In.ReadLine(); if ([string]::IsNullOrEmpty($plain)) { exit 1 }; $sec = ConvertTo-SecureString -String $plain -AsPlainText -Force; $secedit = Join-Path $env:SystemRoot 'System32\\secedit.exe'; $cfg = '<rightsCfg>'; $db = '<rightsDb>'; $after = '<rightsAfter>'; & $secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $raw = [IO.File]::ReadAllText($cfg); $flat = [regex]::Replace($raw, '\\\\[ \\t]*\\r?\\n', ''); $prev = @(); if ($flat -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $prev = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; foreach ($h in $prev) { $n = $h.TrimStart('*').Trim(); if ($n -notmatch '^(?i)S-1-') { try { [void](New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]) } catch { throw ('SeBatchLogonRight holder ' + $n + ' cannot be resolved; nothing was changed') } } }; Set-LocalUser -Name 'verax-svc' -Password $sec -Description 'Verax body service account'; $sid = (Get-LocalUser -Name 'verax-svc').SID.Value; [Console]::Out.WriteLine(('VERAX_SVC_SID:' + $sid)); Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue; $star = '*' + $sid; $want = [System.Collections.Generic.List[string]]::new(); foreach ($h in $prev) { $want.Add($h) }; if (-not ($want -contains $star)) { $want.Add($star) }; $line = 'SeBatchLogonRight = ' + ($want -join ','); $edited = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature=\"$CHICAGO$\"', 'Revision=1', '[Privilege Rights]', $line, '') -join \"`r`n\"; [IO.File]::WriteAllText($cfg, $edited, [Text.Encoding]::Unicode); & $secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; & $secedit /export /cfg $after /areas USER_RIGHTS | Out-Null; if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine(\"verax-ps-error: secedit exited $LASTEXITCODE\"); exit $LASTEXITCODE }; $gotText = [regex]::Replace([IO.File]::ReadAllText($after), '\\\\[ \\t]*\\r?\\n', ''); $got = @(); if ($gotText -match 'SeBatchLogonRight\\s*=\\s*([^\\r\\n]*)') { $got = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }) }; function Normalize-LogonHolders([string]$csv) { foreach ($raw in ($csv -split ',')) { $n = $raw.Trim(); if ($n.Length -eq 0) { continue }; if ($n.StartsWith('*')) { $n = $n.Substring(1).Trim() }; if ($n.Length -eq 0) { continue }; if ($n -notmatch '^(?i)S-1-') { try { $n = (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { } }; $n.ToUpperInvariant() } }; $prevSet = [string[]]@((Normalize-LogonHolders (($prev -join ','))) | Sort-Object -Unique); $wantSet = [string[]]@((Normalize-LogonHolders (($want -join ','))) | Sort-Object -Unique); $gotSet = [string[]]@((Normalize-LogonHolders (($got -join ','))) | Sort-Object -Unique); $added = [string[]]@(); $missing = [string[]]@(); $holderEqual = $false; if ($wantSet.Count -gt 0 -and $gotSet.Count -gt 0) { $cmp = @(Compare-Object -ReferenceObject $wantSet -DifferenceObject $gotSet -SyncWindow 0); $holderEqual = $cmp.Count -eq 0; $added = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '=>' } | ForEach-Object { $_.InputObject }); $missing = [string[]]@($cmp | Where-Object { $_.SideIndicator -eq '<=' } | ForEach-Object { $_.InputObject }) } elseif ($wantSet.Count -eq 0 -and $gotSet.Count -eq 0) { $holderEqual = $true } else { if ($gotSet.Count -gt 0) { $added = $gotSet }; if ($wantSet.Count -gt 0) { $missing = $wantSet } }; [Console]::Error.WriteLine(('added: ' + ($added -join ','))); [Console]::Error.WriteLine(('missing: ' + ($missing -join ','))); if (-not $holderEqual) { [Console]::Error.WriteLine(('previous: ' + ($prevSet -join ','))); [Console]::Error.WriteLine(('expected: ' + ($wantSet -join ','))); [Console]::Error.WriteLine(('after: ' + ($gotSet -join ','))); throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; $beforeOther = @([regex]::Matches($flat, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); $afterOther = @([regex]::Matches($gotText, '(?m)^\\s*(Se\\w+)\\s*=\\s*([^\\r\\n]*)') | Where-Object { $_.Groups[1].Value -ne 'SeBatchLogonRight' } | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() + '=' + (($_.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ -ne '' } | Sort-Object -Unique) -join ',') } | Sort-Object); if ($beforeOther.Count -ne $afterOther.Count) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' }; for ($i = 0; $i -lt $beforeOther.Count; $i++) { if ($beforeOther[$i] -ne $afterOther[$i]) { throw 'SeBatchLogonRight is not exactly the previous holders plus the service account' } }; [Console]::Out.WriteLine(('SeBatchLogonRight: ' + $gotSet.Count + ' holders, service account added')); Remove-Item $cfg,$db,$after -ErrorAction SilentlyContinue } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const STOP_QUESTION = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\"",
  "$facts = [ordered]@{ account = $null; record = $null; thisStart = $false; task = $null }",
  "try {",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "$found = $null",
  "foreach ($user in Get-LocalUser) {",
  "if ($user.Name -eq 'verax-svc') {",
  "$set = $null",
  "if ($null -ne $user.PasswordLastSet) { $set = $user.PasswordLastSet.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture) }",
  "$found = [ordered]@{ sid = [string]$user.SID.Value; description = [string]$user.Description; enabled = [bool]$user.Enabled; passwordLastSet = $set }",
  "}",
  "}",
  "$facts['account'] = $found",
  "} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $facts['account'] = [ordered]@{ error = [string]$e.Message } }",
  "$base = $null; $k = $null",
  "try {",
  "$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
  "$k = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped', $false)",
  "if ($null -ne $k) {",
  "$sec = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]'Owner, Access')",
  "$owner = [string]$sec.GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
  "$list = [string]$sec.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)",
  "$have = @($k.GetValueNames())",
  "$values = [ordered]@{}",
  "foreach ($name in @('Format', 'Sid', 'PasswordLastSet', 'Complete')) {",
  "if ($have -contains $name) {",
  "$kind = [string]$k.GetValueKind($name)",
  "$data = $null",
  "if ($kind -eq 'String') { $data = [string]$k.GetValue($name) } elseif ($kind -eq 'DWord') { $data = [int]$k.GetValue($name) }",
  "$values[$name] = [ordered]@{ kind = $kind; data = $data }",
  "} else { $values[$name] = $null }",
  "}",
  "$facts['record'] = [ordered]@{ owner = $owner; accessList = $list; values = $values }",
  "}",
  "} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $facts['record'] = [ordered]@{ error = [string]$e.Message } } finally { if ($null -ne $k) { $k.Close() }; if ($null -ne $base) { $base.Close() } }",
  "$base = $null; $v = $null",
  "try {",
  "$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
  "$v = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped\\ThisStart', $false)",
  "$facts['thisStart'] = ($null -ne $v)",
  "} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $facts['thisStart'] = [ordered]@{ error = [string]$e.Message } } finally { if ($null -ne $v) { $v.Close() }; if ($null -ne $base) { $base.Close() } }",
  "try {",
  "$c = New-Object -ComObject Schedule.Service; $c.Connect(); try { $t = $c.GetFolder('\\').GetTask('Verax Body'); if ($t.Enabled -or $t.GetInstances(0).Count -gt 0) { $facts['task'] = 'present' } else { $facts['task'] = 'stopped' } } catch { if ($_.Exception.HResult -eq -2147024894) { $facts['task'] = 'missing' } else { throw } }",
  "} catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $facts['task'] = [ordered]@{ error = [string]$e.Message } }",
  "$json = ConvertTo-Json -InputObject $facts -Compress -Depth 6",
  "[Console]::Out.WriteLine(('VERAX_STOP_QUESTION:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))) } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const STOP_RECORD_REMOVE = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { $base = $null; $k = $null; $was = 'VERAX_STOP_RECORD_NONE'",
  "try {",
  "$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
  "$k = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped', $true)",
  "if ($null -ne $k) { $was = 'VERAX_STOP_RECORD_WAS'; $k.DeleteValue('Complete', $false); $k.Close(); $k = $null }",
  "$base.DeleteSubKeyTree('SOFTWARE\\Verax\\ServiceStopped\\ThisStart', $false)",
  "$base.DeleteSubKeyTree('SOFTWARE\\Verax\\ServiceStopped', $false)",
  "$k = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped', $false)",
  "if ($null -ne $k) { throw 'The registry key of the stopped service is still there.' }",
  "} finally { if ($null -ne $k) { $k.Close() }; if ($null -ne $base) { $base.Close() } }",
  "$flushBase = $null; $flushed = $null",
  "try {",
  "$flushBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
  "$flushed = $flushBase.OpenSubKey('SOFTWARE', $false)",
  "if ($null -eq $flushed) { throw 'The key SOFTWARE of the registry is not there.' }",
  "$native = [Microsoft.Win32.RegistryKey].Assembly.GetType('Microsoft.Win32.Win32Native')",
  "$flush = $null",
  "if ($null -ne $native) { $flush = $native.GetMethod('RegFlushKey', [Reflection.BindingFlags]'NonPublic, Static') }",
  "if ($null -eq $flush) { throw 'The method RegFlushKey of Microsoft.Win32.Win32Native is not there.' }",
  "$flushedWith = $flush.Invoke($null, [object[]]@($flushed.Handle))",
  "if ($flushedWith -ne 0) { throw ('RegFlushKey gave ' + [string]$flushedWith + '.') }",
  "} finally { if ($null -ne $flushed) { $flushed.Close() }; if ($null -ne $flushBase) { $flushBase.Close() } }",
  "[Console]::Out.WriteLine($was) } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ACCOUNT_OFF = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "$plain = [Console]::In.ReadLine()",
  "if ([string]::IsNullOrEmpty($plain)) { throw 'No password came for the account.' }",
  "$sec = ConvertTo-SecureString -String $plain -AsPlainText -Force",
  "$plain = $null",
  "Disable-LocalUser -Name 'verax-svc'",
  "$user = $null",
  "foreach ($one in Get-LocalUser) { if ($one.Name -eq 'verax-svc') { $user = $one } }",
  "if ($null -eq $user) { throw 'The account is not there.' }",
  "if ($user.Enabled -ne $false) { throw 'The account is not disabled.' }",
  "$sid = [string]$user.SID.Value",
  "Set-LocalUser -Name 'verax-svc' -Password $sec",
  "[Console]::Out.WriteLine(('VERAX_STOP_SID:' + $sid)) } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ACCOUNT_OFF_NEW = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Security\"",
  "Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "$plain = [Console]::In.ReadLine()",
  "if ([string]::IsNullOrEmpty($plain)) { throw 'No password came for the account.' }",
  "$sec = ConvertTo-SecureString -String $plain -AsPlainText -Force",
  "$plain = $null",
  "$sid = (New-LocalUser -Name 'verax-svc' -Password $sec -Disabled -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'Verax body service account').SID.Value",
  "Remove-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid -ErrorAction SilentlyContinue",
  "$user = $null",
  "foreach ($one in Get-LocalUser) { if ($one.Name -eq 'verax-svc') { $user = $one } }",
  "if ($null -eq $user) { throw 'The account is not there.' }",
  "if ($user.Enabled -ne $false) { throw 'The account is not disabled.' }",
  "$sid = [string]$user.SID.Value",
  "[Console]::Out.WriteLine(('VERAX_STOP_SID:' + $sid)) } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const STOP_RECORD_WRITE = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "$user = $null",
  "foreach ($one in Get-LocalUser) { if ($one.Name -eq 'verax-svc') { $user = $one } }",
  "if ($null -eq $user) { throw 'The account is not there.' }",
  "if ($user.Enabled -ne $false) { throw 'The account is not disabled.' }",
  "$sid = [string]$user.SID.Value",
  "if ($sid -cne '<anySid>') { throw 'The account has another SID.' }",
  "if ($null -eq $user.PasswordLastSet) { throw 'The account has no date of its password.' }",
  "$set = $user.PasswordLastSet.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)",
  "$base = $null; $k = $null; $v = $null; $seen = $null",
  "try {",
  "$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
  "$seen = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped', $false)",
  "if ($null -ne $seen) { throw 'The registry key of the stopped service is there already.' }",
  "$owner = 'S-1-5-32-544'",
  "$list = 'D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)'",
  "$sec = [System.Security.AccessControl.RegistrySecurity]::new()",
  "$sec.SetSecurityDescriptorSddlForm(('O:' + $owner + $list), [System.Security.AccessControl.AccessControlSections]'Owner, Access')",
  "$k = $base.CreateSubKey('SOFTWARE\\Verax\\ServiceStopped', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::None, $sec)",
  "$v = $k.CreateSubKey('ThisStart', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile, $sec)",
  "$seen = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped', $false)",
  "if ($null -eq $seen) { throw 'The registry key of the stopped service was not made.' }",
  "$seen.Close(); $seen = $null",
  "$seen = $base.OpenSubKey('SOFTWARE\\Verax\\ServiceStopped\\ThisStart', $false)",
  "if ($null -eq $seen) { throw 'The registry key of this start was not made.' }",
  "$seen.Close(); $seen = $null",
  "$k.SetValue('Format', [int]1, [Microsoft.Win32.RegistryValueKind]::DWord)",
  "$k.SetValue('Sid', [string]$sid, [Microsoft.Win32.RegistryValueKind]::String)",
  "$k.SetValue('PasswordLastSet', [string]$set, [Microsoft.Win32.RegistryValueKind]::String)",
  "$k.SetValue('Complete', [int]1, [Microsoft.Win32.RegistryValueKind]::DWord)",
  "} finally { foreach ($open in @($seen, $v, $k, $base)) { if ($null -ne $open) { $open.Close() } } }",
  "$flushBase = $null; $flushed = $null",
  "try {",
  "$flushBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)",
  "$flushed = $flushBase.OpenSubKey('SOFTWARE', $false)",
  "if ($null -eq $flushed) { throw 'The key SOFTWARE of the registry is not there.' }",
  "$native = [Microsoft.Win32.RegistryKey].Assembly.GetType('Microsoft.Win32.Win32Native')",
  "$flush = $null",
  "if ($null -ne $native) { $flush = $native.GetMethod('RegFlushKey', [Reflection.BindingFlags]'NonPublic, Static') }",
  "if ($null -eq $flush) { throw 'The method RegFlushKey of Microsoft.Win32.Win32Native is not there.' }",
  "$flushedWith = $flush.Invoke($null, [object[]]@($flushed.Handle))",
  "if ($flushedWith -ne 0) { throw ('RegFlushKey gave ' + [string]$flushedWith + '.') }",
  "} finally { if ($null -ne $flushed) { $flushed.Close() }; if ($null -ne $flushBase) { $flushBase.Close() } } } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ACCOUNT_ENABLE = [
  "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version 3; try { Import-Module \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.LocalAccounts\"",
  "Enable-LocalUser -Name 'verax-svc'",
  "$user = $null",
  "foreach ($one in Get-LocalUser) { if ($one.Name -eq 'verax-svc') { $user = $one } }",
  "if ($null -eq $user) { throw 'The account is not there.' }",
  "if ($user.Enabled -ne $true) { throw 'The account is not enabled.' } } catch { [Console]::Error.WriteLine(\"verax-ps-error: $($_.Exception.Message)\"); [Console]::Error.WriteLine($_.Exception.Message); [Console]::Error.WriteLine([string]$_.FullyQualifiedErrorId); exit 1 }",
].join("\n");

const ps = (script: string): string[] => ["-NoProfile", "-NonInteractive", "-Command", script];
const psPlain = (script: string): string[] => ["-NoProfile", "-Command", script];
const grant = (who: string, admin: string, system: string): string[] => ["<target>", "/inheritance:r", "/grant:r", who, "/grant:r", admin, "/grant:r", system];
const npm = (command: string[], ...rest: string[]): string[] => [
  "<npmCli>",
  ...command,
  "--userconfig",
  "<emptyNpmrc>",
  "--globalconfig",
  "<emptyGlobalrc>",
  "--registry",
  "https://registry.npmjs.org/",
  "--ignore-scripts",
  "--no-audit",
  "--no-fund",
  "--no-update-notifier",
  ...rest,
];

const fixed = (form: number, name: string, tool: string, words: string[], answer: ExecResult, targets?: Target[]): Call => ({
  form,
  name,
  tool,
  words,
  stdin: "none",
  ...(targets ? { targets } : {}),
  owner: "fixed",
  answer,
});
const owned = (form: number, name: string, tool: string, words: string[], owner: Owner, more: { stdin?: Stdin; targets?: Target[] } = {}): Call => ({
  form,
  name,
  tool,
  words,
  stdin: more.stdin ?? "none",
  ...(more.targets ? { targets: more.targets } : {}),
  owner,
});
const done = (): ExecResult => ({ status: 0, stdout: "", stderr: "" });

/** Form 38 of the recorded list is form 26 by the short name of its tool, and has no entry of its own. */
export const CALLS: Call[] = [
  owned(1, "sddl", POWERSHELL, ps(SDDL), "sddl", { targets: ["parentModule", "dataRoot"] }),
  fixed(2, "setowner", ICACLS, ["<target>", "/setowner", "*S-1-5-32-544"], done(), ["dataRoot", "tmp", "parentModule"]),
  fixed(3, "grant-service-read", ICACLS, grant("*<service>:(OI)(CI)RX", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"), done(), ["code", "parentModule"]),
  fixed(4, "reset-all", ICACLS, ["<target>", "/reset", "/T", "/C"], done(), ["codeAll", "stateAll", "tmpAll", "tokensAll", "personTokensAll"]),
  fixed(5, "setowner-all", ICACLS, ["<target>", "/setowner", "*S-1-5-32-544", "/T", "/C"], done(), ["code", "state", "installJson", "tokens", "personTokens"]),
  owned(6, "sddl-batch", POWERSHELL, ps(SDDL_BATCH), "sddlBatch", { stdin: "paths" }),
  fixed(7, "reparsepoint", FSUTIL, ["reparsepoint", "query", "<target>"], { status: 1, stdout: "", stderr: "" }, ["dataRoot", "tmp", "state"]),
  fixed(8, "grant-admins", ICACLS, ["<target>", "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "*S-1-5-18:(OI)(CI)F"], done(), ["dataRoot", "tmp", "tokens"]),
  owned(9, "task-lookup", POWERSHELL, ps(TASK_LOOKUP), "scheduler"),
  fixed(10, "whoami", WHOAMI, ["/user"], { status: 0, stdout: "S-1-5-21-1\n", stderr: "" }),
  fixed(11, "parent-modules-confirm", POWERSHELL, ps(PARENT_MODULES_CONFIRM), { status: 0, stdout: "", stderr: "" }),
  owned(12, "service-sid-or-none", POWERSHELL, ps(SERVICE_SID_OR_NONE), "serviceSidOrNone"),
  fixed(13, "grant-person-file", ICACLS, grant("*<person>:(R)", "*S-1-5-32-544:F", "*S-1-5-18:F"), done(), ["agentToken", "panelJson"]),
  owned(14, "profile-image-path", POWERSHELL, psPlain(PROFILE_IMAGE_PATH), "profile"),
  owned(15, "service-sid", POWERSHELL, psPlain(SERVICE_SID), "serviceSid"),
  owned(16, "parent-modules-create", POWERSHELL, ps(PARENT_MODULES_CREATE), "parentModulesCreate"),
  fixed(17, "npm-audit", NODE, npm(["audit", "signatures", "--prefix", "<codeDir>"]), done()),
  owned(18, "npm-install", NODE, npm(["install", "--prefix", "<codeDir>", "--omit=dev"], "@verax-ai/body@0.14.0"), "npmInstall"),
  fixed(19, "grant-state", ICACLS, grant("*<service>:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"), done(), ["state"]),
  fixed(20, "grant-install-json", ICACLS, grant("*<service>:F", "*S-1-5-32-544:F", "*S-1-5-18:F"), done(), ["installJson"]),
  fixed(21, "grant-person-tokens", ICACLS, grant("*<person>:(OI)(CI)RX", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"), done(), ["personTokens"]),
  owned(22, "task-register", POWERSHELL, ps(TASK_REGISTER), "register", { stdin: "password" }),
  owned(23, "task-start", POWERSHELL, ps(TASK_START), "start"),
  owned(24, "account-create", POWERSHELL, ps(ACCOUNT_CREATE), "accountCreate", { stdin: "password" }),
  fixed(25, "acl-owner", POWERSHELL, psPlain(ACL_OWNER), { status: 0, stdout: "S-1-5-21-1\n", stderr: "" }, ["stateAndAbove"]),
  owned(26, "account-delete", NET, ["user", "verax-svc", "/delete"], "accountRemove"),
  owned(27, "task-end", SCHTASKS, ["/End", "/TN", "Verax Body"], "scheduler"),
  owned(28, "task-disable", SCHTASKS, ["/Change", "/TN", "Verax Body", "/DISABLE"], "scheduler"),
  owned(29, "task-delete", SCHTASKS, ["/Delete", "/TN", "Verax Body", "/F"], "scheduler"),
  owned(30, "account-update", POWERSHELL, ps(ACCOUNT_UPDATE), "accountUpdate", { stdin: "password" }),
  owned(31, "operator-list", NODE, ["<cli>", "operator", "list", "--state", "<state>"], "operatorList"),
  fixed(32, "reset", ICACLS, ["<target>", "/reset"], done(), ["state", "dataRoot"]),
  owned(33, "service-sid-noninteractive", POWERSHELL, ps(SERVICE_SID), "serviceSid"),
  fixed(34, "task-query", SCHTASKS, ["/Query", "/TN", "Verax Body", "/V", "/FO", "LIST"], done()),
  fixed(35, "netstat", NETSTAT, ["-ano", "-p", "tcp"], done()),
  fixed(36, "tasklist", TASKLIST, ["/v", "/fi", "USERNAME eq verax-svc"], done()),
  owned(37, "icacls-look", ICACLS, ["<target>"], "icaclsLook", { targets: ["code", "tmp", "codeModules"] }),
  owned(39, "operator-enroll", NODE, ["<cli>", "operator", "enroll", "--panel", "--state", "<state>"], "operatorEnroll"),
  owned(40, "stop-question", POWERSHELL, ps(STOP_QUESTION), "stopQuestion"),
  owned(41, "stop-record-remove", POWERSHELL, ps(STOP_RECORD_REMOVE), "stopRecordRemove"),
  owned(42, "account-off", POWERSHELL, ps(ACCOUNT_OFF), "accountOff", { stdin: "password" }),
  owned(43, "account-off-new", POWERSHELL, ps(ACCOUNT_OFF_NEW), "accountOffNew", { stdin: "password" }),
  owned(44, "stop-record-write", POWERSHELL, ps(STOP_RECORD_WRITE), "stopRecordWrite"),
  owned(45, "account-enable", POWERSHELL, ps(ACCOUNT_ENABLE), "accountEnable"),
  owned(46, "account-create-now", POWERSHELL, ps(ACCOUNT_CREATE_NOW), "accountCreateNow", { stdin: "password" }),
  owned(47, "account-update-now", POWERSHELL, ps(ACCOUNT_UPDATE_NOW), "accountUpdateNow", { stdin: "password" }),
  fixed(48, "grant-install-json-read", ICACLS, grant("*<service>:(R)", "*S-1-5-32-544:F", "*S-1-5-18:F"), done(), ["installJson"]),
  fixed(49, "reparse-credentials", FSUTIL, ["reparsepoint", "query", "<target>"], { status: 1, stdout: "", stderr: "" }, ["credentials"]),
  fixed(50, "reparse-removed", FSUTIL, ["reparsepoint", "query", "<target>"], { status: 1, stdout: "", stderr: "" }, ["removed"]),
  fixed(51, "reparse-env", FSUTIL, ["reparsepoint", "query", "<target>"], { status: 1, stdout: "", stderr: "" }, ["envFile"]),
  fixed(52, "reparse-panel-identity", FSUTIL, ["reparsepoint", "query", "<target>"], { status: 1, stdout: "", stderr: "" }, ["panelIdentity"]),
  fixed(53, "reparse-pairing", FSUTIL, ["reparsepoint", "query", "<target>"], { status: 1, stdout: "", stderr: "" }, ["pairing"]),
  owned(54, "npm-install-tarball", NODE, npm(["install", "--prefix", "<codeDir>", "--omit=dev"], "<tarball>"), "npmInstall"),
  owned(55, "reg-program-files", REG, ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "/v", "ProgramFilesDir", "/reg:64"], "machineRoot"),
  owned(56, "reg-program-data", REG, ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", "/v", "ProgramData", "/reg:64"], "machineRoot"),
  owned(57, "reg-system-root", REG, ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "/v", "SystemRoot", "/reg:64"], "machineRoot"),
];

/** Each script text of the list once. */
export function scriptsOf(calls: readonly Call[] = CALLS): string[] {
  return [...new Set(calls.filter((call) => call.tool === POWERSHELL).map((call) => call.words.at(-1) ?? ""))];
}

const GAP = /<([A-Za-z]+)>/g;

type Piece = { text: string } | { gap: Gap };

function piecesOf(word: string): Piece[] {
  const pieces: Piece[] = [];
  let at = 0;
  for (const found of word.matchAll(GAP)) {
    const gap = found[1] ?? "";
    if (!Object.hasOwn(GAPS, gap)) continue;
    pieces.push({ text: word.slice(at, found.index) }, { gap: gap as Gap });
    at = found.index + found[0].length;
  }
  pieces.push({ text: word.slice(at) });
  return pieces;
}

/** The gaps that a call has, in their order. */
export function gapsOf(call: Call): Gap[] {
  return [...new Set(call.words.flatMap((word) => piecesOf(word).flatMap((piece) => ("gap" in piece ? [piece.gap] : []))))];
}

/** A text of the list with each gap filled. */
export function fill(text: string, values: Partial<Record<Gap, string>>): string {
  return piecesOf(text)
    .map((piece) => {
      if ("text" in piece) return piece.text;
      const value = values[piece.gap];
      if (value === undefined) throw new Error(`no value for <${piece.gap}>`);
      return value;
    })
    .join("");
}

/** A path and every directory above it, up to the root of the disk. */
function ancestry(path: string): string[] {
  const out: string[] = [];
  for (let at = path; ; ) {
    out.push(at);
    const up = win32.dirname(at);
    if (up === at) return out;
    at = up;
  }
}

/** The `node_modules` of `start` and of every directory above it, but for a directory that is itself called so. */
export function moduleDirs(start: string): string[] {
  return ancestry(win32.normalize(start))
    .filter((dir) => win32.basename(dir).toLowerCase() !== "node_modules")
    .map((dir) => win32.join(dir, "node_modules"));
}

/** The parent modules of the code directory. */
export function parentModulesOf(codeDir: string): string[] {
  return moduleDirs(win32.dirname(codeDir));
}

const quoted = (value: string): string => value.replaceAll("'", "''");

/** How the scripts of the parent modules list them. */
export function parentModulesText(dirs: readonly string[]): string {
  return dirs.map((dir) => `'${quoted(dir)}'`).join(", ");
}

function real(path: string): string {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
}

const isAbsolute = (path: string): boolean => /^[A-Za-z]:\\/.test(path) || /^\\\\[^\\]+\\[^\\]+/.test(path);

/** Whether `path` is `dir` or lies below it, by whole names. */
function within(path: string, dir: string): boolean {
  if (path === dir) return true;
  if (!path.startsWith(`${dir}\\`)) return false;
  return path
    .slice(dir.length + 1)
    .split("\\")
    .every((name) => name !== "" && name !== "." && name !== ".." && !name.includes("/"));
}

/** The paths that the SDDL question may ask about. Made once for a machine. */
function sddlPaths(root: string): (path: string) => boolean {
  const data = win32.join(root, "data");
  const files = win32.join(root, "files");
  const code = win32.join(files, "Verax");
  const dataRoot = win32.join(data, "Verax");
  const state = win32.join(dataRoot, "state");
  const packs = win32.join(root, "packs");
  const shown = [
    code,
    state,
    win32.join(data, "Verax"),
    win32.join(data, "Verax", "install.json"),
    NODE,
    NPM_CLI,
    "C:\\Windows\\System32",
    WHOAMI,
    ICACLS,
    SCHTASKS,
    NET,
    FSUTIL,
    POWERSHELL,
    NETSTAT,
    REG,
    data,
    files,
    packs,
  ];
  const ofTheComputer = [win32.join(files, "WindowsPowerShell", "Modules"), ...moduleDirs(win32.dirname(NPM_CLI)), ...parentModulesOf(code)];
  const allowed = new Set<string>();
  for (const path of [...shown, ...ofTheComputer]) {
    for (const dir of ancestry(path)) allowed.add(dir);
  }
  for (const path of [...allowed]) {
    for (const dir of ancestry(real(path))) allowed.add(dir);
  }
  const trees = [...new Set([code, state, packs, real(code), real(state), real(packs)])];
  const packed = (path: string): boolean => {
    for (const base of [dataRoot, real(dataRoot)]) {
      if (!path.startsWith(`${base}\\`)) continue;
      const name = path.slice(base.length + 1).split("\\")[0] ?? "";
      if (/^install-tmp-[0-9a-f]{32}$/i.test(name) && within(path, `${base}\\${name}`)) return true;
    }
    return false;
  };
  return (path) => allowed.has(path) || packed(path) || trees.some((dir) => within(path, dir));
}

const TMP = "<hex>";
const HEX = /^[0-9a-f]{32}$/;
/** Whatever has the form of a SID. */
const ANY_SID = /^S-1-[0-9]+(?:-[0-9]+)+/;

type Bound = Map<string, string>;

/** A call that one entry takes, with what stood in its gaps. */
export type Known = {
  call: Call;
  values: Partial<Record<Gap, string>>;
  /** The password of a call that has one on stdin. */
  password?: string;
  paths?: string[];
};

const shortName = (tool: string): string => win32.basename(tool).toLowerCase().replace(/\.exe$/, "");

/** Finds the entries that take a call on the machine under `root`. */
export function callMatcher(root: string, calls: readonly Call[] = CALLS) {
  const dataRoot = win32.join(root, "data", "Verax");
  const state = win32.join(dataRoot, "state");
  const code = win32.join(root, "files", "Verax");
  const tokens = win32.join(dataRoot, "agent-token");
  const personTokens = win32.join(tokens, PERSON);
  const tmp = win32.join(dataRoot, `install-tmp-${TMP}`);
  const parents = parentModulesOf(code);
  const all = (dir: string): string => `${dir}\\*`;
  const values: Record<Exclude<Target, "service" | "anySid">, string[]> = {
    code: [code],
    codeAll: [all(code)],
    codeModules: [win32.join(code, "node_modules")],
    cli: [win32.join(code, "node_modules", "@verax-ai", "body", "dist", "cli.js")],
    dataRoot: [dataRoot],
    state: [state],
    stateAll: [all(state)],
    stateAndAbove: ancestry(state),
    envFile: [win32.join(state, "verax.env")],
    logFile: [win32.join(state, "body.log")],
    credentials: [win32.join(state, "operator-credentials.json")],
    removed: [win32.join(state, "operator-removed")],
    panelIdentity: [win32.join(state, "panel-identity.pem")],
    pairing: [win32.join(state, "operator-pairing.json")],
    installJson: [win32.join(dataRoot, "install.json")],
    tmp: [tmp],
    tmpAll: [all(tmp)],
    emptyNpmrc: [win32.join(tmp, "empty-npmrc")],
    emptyGlobalrc: [win32.join(tmp, "empty-globalrc")],
    rightsCfg: [win32.join(tmp, "verax-rights.cfg")],
    rightsDb: [win32.join(tmp, "verax-rights.sdb")],
    rightsAfter: [win32.join(tmp, "verax-rights-after.cfg")],
    tarball: [win32.join(tmp, "verax-ai-body-0.14.0.tgz")],
    tokens: [tokens],
    tokensAll: [all(tokens)],
    personTokens: [personTokens],
    personTokensAll: [all(personTokens)],
    agentToken: [win32.join(personTokens, "agent.token")],
    panelJson: [win32.join(personTokens, "panel.json")],
    parentModule: parents,
    parentModules: [parentModulesText(parents)],
    person: [PERSON],
    node: [NODE],
    npmCli: [NPM_CLI],
  };
  const sddlPath = sddlPaths(root);
  const compiled = new WeakMap<Call, Piece[][]>();
  const piecesFor = (call: Call): Piece[][] => {
    let pieces = compiled.get(call);
    if (!pieces) compiled.set(call, (pieces = call.words.map(piecesOf)));
    return pieces;
  };

  const candidates = (call: Call, gap: Gap, service: string): string[] => {
    const targets: readonly Target[] = gap === "target" ? (call.targets ?? []) : GAPS[gap];
    return targets.flatMap((target) => (target === "service" || target === "anySid" ? [service] : values[target]));
  };

  const stdinOf = (call: Call, stdin: string | undefined): Pick<Known, "password" | "paths"> | null => {
    if (call.stdin === "none") return stdin === undefined ? {} : null;
    if (stdin === undefined) return null;
    if (call.stdin === "password") {
      const line = /^([^\r\n]{32})(?:\r?\n)?$/.exec(stdin);
      return line ? { password: line[1]! } : null;
    }
    let paths: unknown;
    try {
      paths = JSON.parse(stdin);
    } catch {
      return null;
    }
    if (!Array.isArray(paths) || paths.length === 0) return null;
    const seen = new Set<string>();
    for (const path of paths as unknown[]) {
      if (typeof path !== "string" || !isAbsolute(path) || seen.has(path) || !sddlPath(path)) return null;
      seen.add(path);
    }
    return { paths: paths as string[] };
  };

  /** Whether `word` fits the pieces from `index` on, binding the gaps. */
  const fits = (call: Call, pieces: Piece[], index: number, word: string, at: number, bound: Bound, service: string, inScript: boolean): boolean => {
    const piece = pieces[index];
    if (piece === undefined) return at === word.length;
    if ("text" in piece) return word.startsWith(piece.text, at) && fits(call, pieces, index + 1, word, at + piece.text.length, bound, service, inScript);
    const { gap } = piece;
    const was = bound.get(gap);
    if (gap === "anySid" && was === undefined) {
      const sid = ANY_SID.exec(word.slice(at, at + 200))?.[0];
      if (sid === undefined) return false;
      bound.set(gap, sid);
      if (fits(call, pieces, index + 1, word, at + sid.length, bound, service, inScript)) return true;
      bound.delete(gap);
      return false;
    }
    for (const candidate of was === undefined ? candidates(call, gap, service) : [was]) {
      const hexAt = candidate.indexOf(TMP);
      let value = candidate;
      let hex: string | undefined;
      if (hexAt >= 0) {
        const before = inScript ? quoted(candidate.slice(0, hexAt)) : candidate.slice(0, hexAt);
        hex = word.slice(at + before.length, at + before.length + 32);
        if (!HEX.test(hex)) continue;
        const same = bound.get(TMP);
        if (same !== undefined && same !== hex) continue;
        value = candidate.replace(TMP, hex);
      }
      const written = inScript && gap !== "parentModules" ? quoted(value) : value;
      if (!word.startsWith(written, at)) continue;
      const newHex = hex !== undefined && !bound.has(TMP);
      if (newHex) bound.set(TMP, hex!);
      bound.set(gap, value);
      if (fits(call, pieces, index + 1, word, at + written.length, bound, service, inScript)) return true;
      if (was === undefined) bound.delete(gap);
      if (newHex) bound.delete(TMP);
    }
    return false;
  };

  const takes = (call: Call, argv: readonly string[], stdin: string | undefined, service: string, byHand: boolean): Known | null => {
    const tool = argv[0] ?? "";
    const sameTool = tool === call.tool || (byHand && tool !== "" && !/[\\/:]/.test(tool) && shortName(tool) === shortName(call.tool));
    if (!sameTool || argv.length !== call.words.length + 1) return null;
    const pieces = piecesFor(call);
    const bound: Bound = new Map();
    for (let i = 0; i < pieces.length; i += 1) {
      const inScript = call.tool === POWERSHELL && i === pieces.length - 1;
      if (!fits(call, pieces[i]!, 0, argv[i + 1]!, 0, bound, service, inScript)) return null;
    }
    const input = stdinOf(call, stdin);
    if (!input) return null;
    bound.delete(TMP);
    return { call, values: Object.fromEntries(bound) as Partial<Record<Gap, string>>, ...input };
  };

  return {
    parents,
    /** Every entry that takes this call. `byHand`: a test's own call, which may name the tool shortly. */
    find: (argv: readonly string[], stdin: string | undefined, service: string, byHand: boolean): Known[] => {
      const found: Known[] = [];
      for (const call of calls) {
        const known = takes(call, argv, stdin, service, byHand);
        if (known) found.push(known);
      }
      return found;
    },
    /** What a gap of `call` may stand for. */
    candidates,
  };
}
