#MISE description="Verify the Windows daemon and confined agent with a same-VM HTTP upstream"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"
#MISE raw_args=true
#MISE tools={bun="latest", python="latest"}

<#
.SYNOPSIS
Runs Windows daemon + agent acceptance on an isolated, disposable runner.

.DESCRIPTION
Run as an already-elevated x64 Windows operator (not LocalSystem). On a clean,
disposable runner, set ARKHAM_VERIFY_DRIVER_PACKAGE to the signed driver
package for the current driver build. On a VM with a stopped test installation,
the task uses the installed package and restores the executable. If an explicit
package is set, it must match the installation. Windows must load that exact
Driver Store image. The task does not change signing policy or reboot.

The HTTP fixture binds a temporary loopback-interface address eligible for
WFP capture. It records what the upstream received before echoing the header.
The task removes the fixture and its address even on failure.

.EXAMPLE
mise run verify:agent
#>

param(
  [ValidateSet('agent', 'full', 'protocols', 'http', 'postgres', 'ssh', 'redis', 'smtp', 'ldap', 'nats', 'amqp', 'talos')]
  [string]$Suite = 'agent'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-verify-upstream.ps1"
. "$PSScriptRoot/../../windows-verify-installation.ps1"
. "$PSScriptRoot/../../windows-containers.ps1"
. "$PSScriptRoot/../../windows-verify-wfp.ps1"
$repo = $env:MISE_CONFIG_ROOT

$operator = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
  if (![Security.Principal.WindowsPrincipal]::new($operator).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator) -or
      $operator.User.IsWellKnown([Security.Principal.WellKnownSidType]::LocalSystemSid)) {
    throw 'verify:agent requires an already-elevated Windows operator account, not LocalSystem.'
  }
  $operatorSid = $operator.User.Value
} finally {
  $operator.Dispose()
}

$package = if (![string]::IsNullOrWhiteSpace($env:ARKHAM_VERIFY_DRIVER_PACKAGE)) {
  (Resolve-Path -LiteralPath $env:ARKHAM_VERIFY_DRIVER_PACKAGE).ProviderPath
}
$ambient = @(Get-ChildItem Env: | Where-Object {
  $_.Name -eq 'GITHUB_TOKEN' -or $_.Name -like 'FNOX_*' -or
    ($_.Name -like 'ARKHAM_*' -and $_.Name -notlike 'ARKHAM_VERIFY_*' -and
      $_.Name -notin 'ARKHAM_TALOS_VERSION', 'ARKHAM_K3S_READY_TIMEOUT')
})
if ($ambient.Count) { throw 'Use a clean runner without ambient Arkham, fnox, or GITHUB_TOKEN overrides.' }

$system = [Environment]::SystemDirectory
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$services = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$hostKey = Join-Path $services 'Arkham'
$driverKey = Join-Path $services 'ArkhamWfp'
$profiles = @([Environment]::GetFolderPath('ApplicationData'), [Environment]::GetFolderPath('LocalApplicationData'),
  (Join-Path $system 'config/systemprofile/AppData/Roaming'), (Join-Path $system 'config/systemprofile/AppData/Local'))
$installed = $null
if (Test-Path -LiteralPath $hostKey) {
  if (!$package) { $package = Join-Path $programFiles 'Arkham' }
  $driverPackage = Get-ArkhamVerifyDriverPackage $package
  $installed = Get-ArkhamVerifyInstallation $driverPackage
} else {
  if (!$package) { throw 'Set ARKHAM_VERIFY_DRIVER_PACKAGE to the signed Windows driver package directory on a clean runner.' }
  $installationPaths = @($driverKey, (Join-Path $programFiles 'Arkham'), (Join-Path $system 'drivers/arkham-wfp.sys'))
  $installationPaths += $profiles | ForEach-Object { Join-Path $_ 'arkham' }
  foreach ($path in $installationPaths) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to touch pre-existing Arkham state: $path" }
  }
  $drivers = & (Join-Path $system 'pnputil.exe') /enum-drivers
  if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate the Windows driver store.' }
  if ($drivers -match '(?i):\s*arkham-wfp\.inf\s*$') { throw 'Arkham is already in the Windows driver store.' }
  $driverPackage = Get-ArkhamVerifyDriverPackage $package
}

$git = (Get-Command git.exe -CommandType Application).Source

$source = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug/arkham.exe').ProviderPath
& "$PSScriptRoot/../../cargo-workspace.ps1" build --workspace --example windows-launch-service
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$workload = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug/examples/windows-launch-service.exe').ProviderPath
$curl = Join-Path $system 'curl.exe'
$sc = Join-Path $system 'sc.exe'
$id = [Guid]::NewGuid().ToString('N')
$stage = Join-Path $programFiles "ArkhamVerify-$id"
$exe = if ($installed) { $installed.Exe } else { Join-Path $stage 'arkham.exe' }
$work = Join-Path ([IO.Path]::GetTempPath()) "arkham-verify-agent-$id"
$workspace = Join-Path $work 'workspace'
$artifacts = (New-Item -ItemType Directory -Path ".agents/skills/verify-arkham/artifacts/agent-windows-$id").FullName
$commands = Join-Path $artifacts 'command.txt'
$emptyInput = Join-Path $work 'stdin.txt'
$stageCreated = $false
$workCreated = $false
$installAttempted = $false
$startedAt = Get-Date
$agent = $root = $child = $failure = $upstream = $context = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
$testFailures = [Collections.Generic.List[string]]::new()
$projects = [Collections.Generic.List[string]]::new()
$real = "fixture-$([Guid]::NewGuid().ToString('N'))"
$curlArgs = @('-q', '--noproxy', '*', '--ipv4', '--silent', '--show-error', '--fail', '--max-time', '8')

function Start-LoggedProcess([string]$File, [string[]]$Argv, [string]$Log, [string]$Directory, [string]$OutputDir) {
  # All arguments here are fixed tokens, native executable paths, base64, or
  # validated fixture data. Start-Process joins the already-quoted arguments.
  $quoted = ($Argv | ForEach-Object { '"{0}"' -f $_ }) -join ' '
  Add-Content -LiteralPath $commands -Value "$Log ($Directory): $File $quoted"
  Start-Process -FilePath $File -ArgumentList $quoted -WorkingDirectory $Directory -NoNewWindow -PassThru `
    -RedirectStandardInput $emptyInput -RedirectStandardOutput (Join-Path $OutputDir "$Log-stdout.txt") `
    -RedirectStandardError (Join-Path $OutputDir "$Log-stderr.txt")
}

function Invoke-LoggedProcess([string]$File, [string[]]$Argv, [string]$Log, [string]$Directory,
    [int]$Seconds = 10, [string]$OutputDir = $artifacts) {
  $proc = Start-LoggedProcess $File $Argv $Log $Directory $OutputDir
  try {
    if (!$proc.WaitForExit($Seconds * 1000)) {
      $proc.Kill() # This command process only, never a service or driver.
      throw "$Log did not exit within $Seconds seconds."
    }
    Set-Content -LiteralPath (Join-Path $artifacts "$Log-exit.txt") -Value $proc.ExitCode
    if ($proc.ExitCode -ne 0) { throw "$Log failed with exit $($proc.ExitCode); see $artifacts." }
  } finally {
    $proc.Dispose()
  }
}

function Assert-OwnedService {
  $image = (Get-ItemProperty -LiteralPath $hostKey -Name ImagePath).ImagePath
  if ($image -ine ('"{0}" daemon service-run' -f $exe) -and $image -ine "$exe daemon service-run") {
    throw 'Arkham SCM image path does not point to this run; refusing to manage the service.'
  }
}

function Save-UpstreamEvidence([string]$Label, [string]$Expected) {
  $received = [IO.File]::ReadAllText($upstream.Seen)
  Set-Content -LiteralPath (Join-Path $artifacts "$Label-upstream-seen.txt") `
    -Value $received.Replace($real, '<fixture-real>') -NoNewline
  if ($received -cne "Bearer $Expected") { throw "The upstream saw the wrong Authorization header for $Label." }
}

try {
  $null = New-Item -ItemType Directory -Path $work
  $workCreated = $true
  $null = New-Item -ItemType File -Path $emptyInput
  $null = New-Item -ItemType Directory -Path $stage
  $stageCreated = $true
  $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
  $systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
  $acl = [Security.AccessControl.DirectorySecurity]::new()
  $acl.SetOwner($admins)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in $admins, $systemSid) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
  }
  Set-Acl -LiteralPath $stage -AclObject $acl
  $upstream = Start-ArkhamVerifyUpstream $stage
  $baseUrl = "http://$($upstream.Endpoint)"
  $requestPath = "/?run=$id"
  $fixtureUrl = "$baseUrl$requestPath"
  $null = New-Item -ItemType Directory -Path (Join-Path $workspace '.config/arkham')
  Invoke-LoggedProcess $git @('init', '-q') 'workspace-init' $workspace
  $projects.Add($workspace)
  $fnox = Join-Path $workspace 'fnox.toml'
  $originalFnox = "[secrets.GITHUB_TOKEN]`n" + "default = `"$real`"`n"
  Set-Content -LiteralPath $fnox -Value $originalFnox -Encoding ascii -NoNewline
  Set-Content -LiteralPath (Join-Path $workspace '.config/arkham/config.toml') -Encoding ascii -Value @"
[rules.github_token]
env = "GITHUB_TOKEN"
allow = ["$baseUrl"]
registry = false
"@

  $hostHash = (Get-FileHash -LiteralPath $source).Hash
  [ordered]@{ 'arkham.exe' = $hostHash; DriverPackage = $driverPackage } |
    ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $artifacts 'staged-build.json')
  if ($installed) {
    Assert-OwnedService
    Set-ArkhamVerifyExecutable $installed $source
  } else {
    foreach ($name in @('arkham.exe') + @($driverPackage.FileHashes.Keys)) {
      $staged = Join-Path $stage $name
      $original = if ($name -eq 'arkham.exe') { $source } else { Join-Path $package $name }
      $hash = if ($name -eq 'arkham.exe') { $hostHash } else { $driverPackage.FileHashes[$name] }
      Copy-Item -LiteralPath $original -Destination $staged
      $fileAcl = Get-Acl -LiteralPath $staged
      $fileAcl.SetOwner($admins)
      Set-Acl -LiteralPath $staged -AclObject $fileAcl
      if ($hash -cne (Get-FileHash -LiteralPath $staged).Hash) {
        throw "The staged $name differs from its input."
      }
    }
    if ((Test-Path -LiteralPath $hostKey) -or (Test-Path -LiteralPath $driverKey)) {
      throw 'Arkham service state appeared during staging; refusing to install.'
    }
    $installAttempted = $true
    Invoke-LoggedProcess $exe @('daemon', 'install') 'daemon-install' $stage 45
    Assert-OwnedService
    if ((Get-Content -LiteralPath (Join-Path $artifacts 'daemon-install-stderr.txt') -Raw) -match 'Restart Windows') {
      throw 'The signed package requires a reboot; this gate does not reboot or alter driver policy.'
    }
  }
  Invoke-LoggedProcess $exe @('daemon', 'start') 'daemon-start' $stage 35
  Invoke-LoggedProcess $exe @('daemon', 'status') 'daemon-running' $stage
  Get-ArkhamVerifyLoadedDriver $driverPackage |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $artifacts 'loaded-driver.json')

  $publicCa = Join-Path $system 'config/systemprofile/AppData/Roaming/arkham/ca.crt'
  $context = [pscustomobject]@{
    Exe = $exe
    Workload = $workload
    Work = $work
    Workspace = $workspace
    Stage = $stage
    Artifacts = $artifacts
    Ip = ([Net.IPEndPoint]::Parse($upstream.Endpoint)).Address.ToString()
    Ca = $publicCa
    DaemonPid = (Get-CimInstance Win32_Service -Filter "Name='Arkham'").ProcessId
    Protocol = if ($Suite -eq 'full') { 'protocols' } else { $Suite }
    Forwarders = [Collections.Generic.List[Diagnostics.Process]]::new()
    Projects = $projects
  }
  if ($Suite -in 'agent', 'full') {
    try {
      Invoke-ArkhamWfpFilesystemChecks $context $upstream
    } catch {
      $testFailures.Add("Live WFP filesystem policy: $_")
    }
  }
  if ($Suite -notin 'agent', 'talos') {
    try {
      . "$repo/integration/windows/protocols.ps1"
      Invoke-ArkhamWindowsProtocols $context
    } catch {
      $testFailures.Add("Docker protocol integration: $_")
    }
  }
  if ($Suite -in 'full', 'talos') {
    try {
      . "$repo/integration/windows/talos.ps1"
      Invoke-ArkhamWindowsTalos $context
    } catch {
      $testFailures.Add("Talos integration: $_")
    }
  }
  if ($Suite -eq 'full') {
    try {
      Invoke-ArkhamWfpKernelChecks $context
      Write-Host 'PASS WFP IPv6 project isolation, off-grant splice, IPv4/IPv6 UDP and QUIC policy.'
    } catch {
      $testFailures.Add("Live WFP policy: $_")
    }
  }

  # More than 256 distinct protected files must not prevent admission.
  $largePolicy = (New-Item -ItemType Directory -Path (Join-Path $workspace '.config/arkham/projection-fixtures')).FullName
  foreach ($number in 1..257) {
    [IO.File]::WriteAllText((Join-Path $largePolicy "$number.txt"), 'fixture')
  }

  # The root waits on a child; only that branch opens the eligible HTTP socket.
  $agentOut = Join-Path $work 'agent-stdout.txt'
  $agentErr = Join-Path $work 'agent-stderr.txt'
  $agent = Start-LoggedProcess $exe @('agent', '--', $workload, '--verify-http-root', $upstream.Endpoint, $requestPath) `
    'agent' $workspace $work
  $ready = [Diagnostics.Stopwatch]::StartNew()
  do {
    if ($agent.HasExited) {
      $detail = (Get-Content -LiteralPath $agentErr -Raw) -replace [regex]::Escape($real), '<fixture-real>'
      throw "arkham agent exited before its workload was ready (exit $($agent.ExitCode)). $detail"
    }
    $output = Get-Content -LiteralPath $agentOut -Raw
    if ($output -match '(?m)^child-ready:(\d+)\r?$') { break }
    Start-Sleep -Milliseconds 100
  } while ($ready.Elapsed.TotalSeconds -lt 20)
  if ($output -notmatch '(?m)^child-ready:(\d+)\r?$') { throw 'The agent descendant did not report ready.' }
  $child = [Diagnostics.Process]::GetProcessById([int]$Matches[1])
  if ($output -notmatch '(?m)^root-pid:(\d+)\r?$') { throw 'The agent root did not report its PID.' }
  $root = [Diagnostics.Process]::GetProcessById([int]$Matches[1])
  # Retain handles to the original processes; PID reuse cannot satisfy the proof.
  $null = $root.Handle
  $null = $child.Handle

  if ($output -notmatch '(?m)^sid:([^\r\n]+)\r?$' -or $Matches[1] -cne $operatorSid) {
    throw 'The workload did not run as the authenticated operator.'
  }
  if ($output -notmatch '(?m)^env:([a-zA-Z0-9_.-]+)\r?$') { throw 'The workload did not report a credential decoy.' }
  $decoy = $Matches[1]
  $stderr = (Get-Content -LiteralPath $agentErr -Raw) ?? ''
  if ($decoy -ceq $real -or $decoy.Length -ne $real.Length -or
      $output.Contains($real) -or $stderr.Contains($real)) {
    throw 'The workload received the real credential or an invalid decoy.'
  }
  if ($output -notmatch '(?ms)^fnox-begin\r?\n\S.*?\r?\nfnox-end\r?$' -or
      [IO.File]::ReadAllText($fnox) -cne $originalFnox) {
    throw 'The agent did not read projected fnox config while the original stayed intact.'
  }
  Save-UpstreamEvidence 'agent' $real
  if ($output -cnotmatch ('(?m)^http:' + [regex]::Escape("upstream saw: Bearer $decoy") + '\r?$')) {
    throw 'The upstream response was not redacted back to the agent decoy.'
  }

  # Same URL and live project decoy, but this curl is not a descendant of the
  # agent. A redirect without a valid project fails closed; one attributed to
  # the live project would substitute the decoy and change the wire record.
  Invoke-LoggedProcess $curl ($curlArgs + @('-H', "Authorization: Bearer $decoy", '--url', $fixtureUrl)) `
    'operator' $workspace -OutputDir $work
  Save-UpstreamEvidence 'operator' $decoy
  if ([IO.File]::ReadAllText((Join-Path $work 'operator-stdout.txt')) -cne "upstream saw: Bearer $decoy") {
    throw 'The non-sandbox caller did not receive its untouched response.'
  }

  # A second wrapper must be able to prepare the same workspace while the
  # first workload is still live, without exposing or replacing its fnox file.
  Invoke-LoggedProcess $exe @('agent', '--', $workload, '--verify-replace') 'agent-replace' $workspace 20 -OutputDir $work
  $replaceOutput = [IO.File]::ReadAllText((Join-Path $work 'agent-replace-stdout.txt'))
  if ($replaceOutput -cnotmatch '(?m)^replacement denied\r?$' -or
      [IO.File]::ReadAllText((Join-Path $workspace 'replacement.toml')) -cne 'replacement' -or
      [IO.File]::ReadAllText($fnox) -cne $originalFnox) {
    throw 'The concurrent agent did not prove that replacing fnox.toml was denied and the original stayed intact.'
  }

  Invoke-LoggedProcess $sc @('queryex', 'Arkham') 'scm-before-stop' $stage
  if ($root.Id -eq $child.Id -or $agent.HasExited -or $root.WaitForExit(0) -or $child.WaitForExit(0)) {
    throw 'The agent process tree was not active immediately before SCM stop.'
  }
  Assert-OwnedService
  Invoke-LoggedProcess $exe @('daemon', 'stop') 'daemon-stop' $stage 35
  Invoke-LoggedProcess $sc @('queryex', 'Arkham') 'scm-after-stop' $stage
  if ((Get-Service -Name Arkham).Status -ne 'Stopped' -or !$root.WaitForExit(3000) -or
      !$child.WaitForExit(3000) -or !$agent.WaitForExit(3000)) {
    throw 'SCM stop did not terminate the active agent root, descendant, and wrapper.'
  }
  foreach ($log in $agentOut, $agentErr) {
    if ([IO.File]::ReadAllText($log).Contains($real)) { throw 'The workload leaked the real credential during shutdown.' }
  }
} catch {
  $failure = $_
} finally {
  if ($installAttempted -or ($installed -and (Test-Path -LiteralPath $installed.Backup))) {
    try {
      foreach ($logName in 'System', 'Microsoft-Windows-CodeIntegrity/Operational') {
        Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = $startedAt } -ErrorAction SilentlyContinue |
          Where-Object { $_.Message -match 'Arkham' } | Select-Object TimeCreated, Id, ProviderName, Message |
          Format-List | Out-String | Add-Content -LiteralPath (Join-Path $artifacts 'windows-events.txt')
      }
    } catch {
      Write-Warning "Cannot capture Windows event diagnostics: $_"
    }
    try {
      if (Test-Path -LiteralPath $hostKey) {
        Assert-OwnedService
        if ((Get-Service -Name Arkham).Status -ne 'Stopped') {
          Invoke-LoggedProcess $exe @('daemon', 'stop') 'cleanup-stop' $stage 35
        }
        if ($installAttempted) { Invoke-LoggedProcess $sc @('delete', 'Arkham') 'cleanup-delete-host' $stage }
      }
    } catch {
      $cleanupErrors.Add("SCM cleanup: $_")
    }
    if ($installAttempted) {
      Write-Host 'Discard the clean runner after this gate; the signed driver and daemon-generated profile state are not removed.'
    }
  }
  if ($installed) {
    try { Restore-ArkhamVerifyExecutable $installed }
    catch { $cleanupErrors.Add("Executable restoration: $_") }
  }
  if ($context) {
    try { Stop-ArkhamVerifyForwarders $context }
    catch { $cleanupErrors.Add("Container port forwarding cleanup: $_") }
  }
  if ($upstream) {
    try { Stop-ArkhamVerifyUpstream $upstream }
    catch { $cleanupErrors.Add("Upstream cleanup: $_") }
  }
  try {
    if ($agent) {
      if (!$agent.WaitForExit(3000)) {
        $agent.Kill() # The task-owned wrapper only; never do this in the proof.
        if (!$agent.WaitForExit(3000)) { throw 'The task-owned agent wrapper did not exit.' }
      }
      Set-Content -LiteralPath (Join-Path $artifacts 'agent-exit.txt') -Value $agent.ExitCode
    }
    if ($workCreated) {
      # The native operator keys its persistent decoys by the canonical UTF-16
      # workspace path. Remove only the records of this run's disposable projects.
      $state = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'arkham/windows-agent'
      foreach ($project in $projects) {
        $canonical = '\\?\' + [IO.Path]::GetFullPath($project)
        $digest = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($canonical))
        $projectId = [BitConverter]::ToUInt64($digest, 0)
        foreach ($path in (Join-Path $state "sandboxes/$projectId"), (Join-Path $state "$projectId.lock")) {
          if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
        }
      }
      foreach ($name in 'agent-stdout.txt', 'agent-stderr.txt', 'agent-replace-stdout.txt', 'agent-replace-stderr.txt',
          'operator-stdout.txt', 'operator-stderr.txt', 'projection-holder-stdout.txt', 'projection-holder-stderr.txt',
          'project-original-denied-stdout.txt', 'project-original-denied-stderr.txt',
          'project-empty-policy-denied-stdout.txt', 'project-empty-policy-denied-stderr.txt') {
        $path = Join-Path $work $name
        if (Test-Path -LiteralPath $path) {
          Set-Content -LiteralPath (Join-Path $artifacts $name) -NoNewline `
            -Value ([IO.File]::ReadAllText($path).Replace($real, '<fixture-real>'))
        }
      }
      Remove-Item -LiteralPath $work -Recurse -Force
    }
  } catch {
    $cleanupErrors.Add("Agent evidence or workspace cleanup: $_")
  } finally {
    foreach ($proc in $agent, $root, $child) { if ($proc) { $proc.Dispose() } }
  }
  if ($stageCreated -and !$cleanupErrors.Count) {
    try { Remove-Item -LiteralPath $stage -Recurse -Force }
    catch { $cleanupErrors.Add("Stage cleanup: $_") }
  }
}

if ($failure -or $testFailures.Count -or $cleanupErrors.Count) {
  $details = @($failure) + $testFailures.ToArray() + $cleanupErrors.ToArray() | Where-Object { $_ }
  $details | Out-String | Set-Content -LiteralPath (Join-Path $artifacts 'failure.txt')
  throw "Windows agent acceptance failed: $($details -join '; ') See $artifacts."
}
'PASS: current signed driver loaded from the Driver Store, denied fnox replacement, decoy-only descendant, real upstream substitution, response redaction, operator bypass, and SCM tree shutdown.' |
  Set-Content -LiteralPath (Join-Path $artifacts 'SUMMARY.txt')
Write-Host "PASS Windows agent ($Suite). Evidence: $artifacts"
