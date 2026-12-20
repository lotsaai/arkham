# Invoked by the native Windows verify:* Mise tasks.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Invoke-ArkhamVerify([string]$Feature, [scriptblock]$Proof) {
  $root = $env:MISE_CONFIG_ROOT
  $verify = Join-Path $root 'integration/verify'
  $arkham = (Resolve-Path -LiteralPath (Join-Path $root 'target/windows/x86_64-pc-windows-msvc/debug/arkham.exe')).ProviderPath
  $runId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N')
  $scratch = Join-Path ([IO.Path]::GetTempPath()) "arkham-verify-$runId"
  $work = Join-Path $scratch 'work'
  $isolatedHome = Join-Path $scratch 'home'
  $artifacts = Join-Path $root ".agents/skills/verify-arkham/artifacts/$Feature-$runId"
  $processes = [Collections.Generic.List[Diagnostics.Process]]::new()
  $cleanupErrors = [Collections.Generic.List[string]]::new()
  New-Item -ItemType Directory -Path $artifacts | Out-Null
  try {
    New-Item -ItemType Directory -Path $work, "$isolatedHome/.config", "$isolatedHome/roaming", "$isolatedHome/local" | Out-Null
    [IO.File]::WriteAllText((Join-Path $scratch 'config.toml'), '')
    & $Proof
  } finally {
    foreach ($process in $processes) {
      try { Stop-VerifyProcess $process } catch { $cleanupErrors.Add($_.ToString()) }
      finally { $process.Dispose() }
    }
    try { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop }
    catch { $cleanupErrors.Add($_.ToString()) }
    foreach ($failure in $cleanupErrors) { Write-Warning "verify cleanup: $failure" }
  }
  if ($cleanupErrors.Count) { throw "verify cleanup failed; see $artifacts" }
  Set-Content -LiteralPath (Join-Path $artifacts 'SUMMARY.txt') -Value "feature: $Feature", 'result: PASS'
  Write-Host "PASS ${Feature}: $artifacts"
}

function Assert-Verify([string]$Description, [bool]$Condition) {
  if (!$Condition) { throw "proof fail: $Description; see $artifacts" }
}

function Stop-VerifyProcess([Diagnostics.Process]$Process) {
  if (!$Process.HasExited) {
    $Process.Kill()
    if (!$Process.WaitForExit(5000)) { throw "Process $($Process.Id) did not stop." }
  }
}

function Start-VerifyProcess([string]$File, [string[]]$Argv, [string]$Stdout, [string]$Stderr,
    [string]$LogLevel = 'warn', [hashtable]$Overrides = @{}) {
  # All arguments supplied here are fixed tokens or fixture strings without embedded quotes.
  $quoted = ($Argv | ForEach-Object { '"{0}"' -f $_ }) -join ' '
  if ($File -eq $arkham) {
    $overrides = @{
      HOME = $isolatedHome; USERPROFILE = $isolatedHome; XDG_CONFIG_HOME = "$isolatedHome/.config"
      APPDATA = "$isolatedHome/roaming"; LOCALAPPDATA = "$isolatedHome/local"; RUST_LOG = $LogLevel
      ARKHAM_CONFIG = "$scratch/config.toml"; ARKHAM_STATE_DIR = "$scratch/state"
      FNOX_CONFIG_DIR = "$isolatedHome/.config/fnox"; GIT_CONFIG_GLOBAL = "$scratch/gitconfig"
      KUBECONFIG = "$scratch/no-kubeconfig"; TALOSCONFIG = "$scratch/no-talosconfig"
    }
  }
  $saved = @{}
  try {
    foreach ($name in $overrides.Keys) {
      $saved[$name] = [Environment]::GetEnvironmentVariable($name)
      [Environment]::SetEnvironmentVariable($name, $overrides[$name])
    }
    Start-Process -FilePath $File -ArgumentList $quoted -WorkingDirectory $work -NoNewWindow -PassThru `
      -RedirectStandardOutput (Join-Path $artifacts $Stdout) -RedirectStandardError (Join-Path $artifacts $Stderr)
  } finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
  }
}

function Invoke-VerifyProcess([string]$File, [string[]]$Argv, [string]$Stdout, [string]$Stderr, [string]$ExitFile) {
  $process = Start-VerifyProcess $File $Argv $Stdout $Stderr
  try {
    if (!$process.WaitForExit(15000)) { throw "verify fail: $File timed out; see $artifacts" }
    Set-Content -LiteralPath (Join-Path $artifacts $ExitFile) -Value $process.ExitCode
    $process.ExitCode
  } finally {
    try { Stop-VerifyProcess $process } finally { $process.Dispose() }
  }
}

function Copy-VerifyFixture([string]$Fixture) {
  Get-ChildItem -LiteralPath (Join-Path $verify "fixtures/$Fixture") -Force |
    Copy-Item -Destination $work -Recurse -Force
}

function Read-VerifyText([string]$Path) {
  [IO.File]::ReadAllText($Path).TrimEnd("`n", "`r")
}

function Read-VerifyArtifact([string]$Name) {
  Read-VerifyText (Join-Path $artifacts $Name)
}

function Invoke-VerifyCli([string[]]$Argv) {
  Set-Content -LiteralPath (Join-Path $artifacts 'command.txt') -Value ('arkham ' + ($Argv -join ' '))
  $code = Invoke-VerifyProcess $arkham $Argv 'stdout.txt' 'stderr.txt' 'exit.txt'
  Get-ChildItem -LiteralPath $work -Force -File -Recurse |
    ForEach-Object { [IO.Path]::GetRelativePath($work, $_.FullName) } |
    Sort-Object | Set-Content -LiteralPath (Join-Path $artifacts 'workspace-files.txt')
  $code
}

function Test-VerifyOwnerOnly([string]$Path) {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try {
    $acl = Get-Acl -LiteralPath $Path
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $dacl = $descriptor.DiscretionaryAcl
    $dacl -and $acl.AreAccessRulesProtected -and $descriptor.Owner.Equals($identity.User) -and $dacl.Count -eq 1 -and
      $dacl[0].AceType -eq [Security.AccessControl.AceType]::AccessAllowed -and $dacl[0].AceFlags -eq 0 -and
      $dacl[0].AccessMask -eq [int][Security.AccessControl.FileSystemRights]::FullControl -and
      $dacl[0].SecurityIdentifier.Equals($identity.User)
  } finally { $identity.Dispose() }
}
