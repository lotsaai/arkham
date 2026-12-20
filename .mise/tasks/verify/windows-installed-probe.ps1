#MISE description="Verify a fresh launcher build against the installed test-signed Windows driver"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"
#MISE raw_args=true

param([Parameter(Mandatory)][string]$PackageDirectory)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-verify-installation.ps1"
$build = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug/arkham.exe').ProviderPath
& "$PSScriptRoot/../../cargo-workspace.ps1" build --workspace --example windows-launch-service
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$fixture = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug/examples/windows-launch-service.exe').ProviderPath
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$driverPackage = Get-ArkhamVerifyDriverPackage (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
$installation = Get-ArkhamVerifyInstallation $driverPackage
$exe = $installation.Exe
$artifacts = (New-Item -ItemType Directory -Path ".agents/skills/verify-arkham/artifacts/installed-probe-windows-$([guid]::NewGuid().ToString('N'))").FullName
$began = Get-Date
$work = $wrapper = $root = $child = $null
try {
  [ordered]@{ 'arkham.exe' = (Get-FileHash -LiteralPath $build).Hash; DriverPackage = $driverPackage } |
    ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $artifacts 'staged-build.json')
  Set-ArkhamVerifyExecutable $installation $build
  & $exe daemon start
  if ($LASTEXITCODE -ne 0) { throw "Arkham daemon start exited $LASTEXITCODE." }
  & $exe daemon status
  if ($LASTEXITCODE -ne 0) { throw "Arkham daemon status exited $LASTEXITCODE." }
  if ((Get-Service Arkham).Status -ne 'Running') { throw 'The installed daemon did not reach Running.' }
  $driver = & $sc query ArkhamWfp
  if ($LASTEXITCODE -ne 0 -or -not ($driver -match '\bRUNNING\b')) { throw 'The installed ArkhamWfp driver did not reach Running.' }
  $driver
  Get-ArkhamVerifyLoadedDriver $driverPackage |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $artifacts 'loaded-driver.json')
  Write-Host "Driver provenance evidence: $artifacts"
  $work = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) `
    "arkham-live-$([guid]::NewGuid().ToString('N'))")).FullName
  [IO.File]::WriteAllText((Join-Path $work 'verify-cwd.txt'), 'workspace marker')
  Push-Location -LiteralPath $work
  try {
    $marker = & $exe agent -- (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') /D /C 'type verify-cwd.txt && exit 77'
    if ($LASTEXITCODE -ne 77 -or $marker -cne 'workspace marker') {
      throw "The workload did not start in its workspace and forward exit code 77 (got $LASTEXITCODE)."
    }
    Write-Host 'Installed daemon preserved the workload working directory and returned exit code 77.'
  } finally { Pop-Location }

  $fixtureValue = "fixture-$([guid]::NewGuid().ToString('N'))"
  $original = "[secrets.GITHUB_TOKEN]`ndefault = `"$fixtureValue`"`n"
  $fnox = Join-Path $work 'fnox.toml'
  [IO.File]::WriteAllText($fnox, $original)
  $projectConfig = (New-Item -ItemType Directory -Path (Join-Path $work '.config/arkham') -Force).FullName
  & git.exe -C $work init -q
  if ($LASTEXITCODE -ne 0) { throw 'The test workspace could not be initialized.' }
  [IO.File]::WriteAllText((Join-Path $projectConfig 'config.toml'), @'
[rules.github_token]
env = "GITHUB_TOKEN"
allow = ["https://api.github.com"]
'@)
  $wrapper = Start-Process -FilePath $exe -ArgumentList @('agent', '--', ('"{0}"' -f $fixture),
    '--installed-workload') -WorkingDirectory $work -NoNewWindow -PassThru `
    -RedirectStandardOutput (Join-Path $work 'stdout.txt') -RedirectStandardError (Join-Path $work 'stderr.txt')
  $outputFile = Join-Path $work 'stdout.txt'
  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  do {
    $output = Get-Content -LiteralPath $outputFile -Raw
    if ($output -match '(?m)^tree:(?<root>\d+):(?<child>\d+)\r?$') {
      $rootId = [int]$Matches.root
      $childId = [int]$Matches.child
      break
    }
  } while (!$wrapper.WaitForExit(50) -and [DateTime]::UtcNow -lt $deadline)
  $decoyFile = Join-Path $work 'decoy.txt'
  if (Test-Path -LiteralPath $decoyFile) {
    $decoy = [IO.File]::ReadAllText($decoyFile)
    $projected = [IO.File]::ReadAllText((Join-Path $work 'projected.txt'))
    if ($decoy -ceq $fixtureValue -or $decoy.Length -ne $fixtureValue.Length -or
        !$projected.Trim() -or $projected.Contains($fixtureValue) -or [IO.File]::ReadAllText($fnox) -cne $original) {
      throw 'The workload received the original credential or changed the host fnox file.'
    }
    Write-Host 'The workload read the credential decoy, wrote an ordinary workspace file, and could not replace fnox.toml.'
  }
  if (!$rootId -or !$childId) {
    $status = if ($wrapper.HasExited) { $wrapper.ExitCode } else { 'still running' }
    $detail = Get-Content -LiteralPath (Join-Path $work 'stderr.txt') -Raw
    $files = (Get-ChildItem -LiteralPath $work -Name) -join ', '
    throw "Agent did not report its live process tree (status $status; fixture files: $files): $detail"
  }
  $null = Get-Item -LiteralPath $decoyFile
  $root = [Diagnostics.Process]::GetProcessById($rootId)
  $child = [Diagnostics.Process]::GetProcessById($childId)
  $null = $root.Handle
  $null = $child.Handle
  if ($root.Id -eq $child.Id -or $root.HasExited -or $child.HasExited -or $wrapper.HasExited) {
    throw 'The workload and its descendant were not both alive before daemon shutdown.'
  }
  & $exe daemon stop
  if ($LASTEXITCODE -ne 0) { throw "Arkham daemon stop exited $LASTEXITCODE." }
  if ((Get-Service Arkham).Status -ne 'Stopped' -or !$root.WaitForExit(3000) -or !$child.WaitForExit(3000) -or
      !$wrapper.WaitForExit(3000)) {
    throw 'SCM stop failed to terminate the live workload, its descendant, and the wrapper.'
  }
  Write-Host 'Stopping the installed daemon terminated the workload, its descendant with captured output, and the wrapper.'
} catch {
  foreach ($logName in 'System', 'Microsoft-Windows-CodeIntegrity/Operational') {
    Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = $began } -ErrorAction SilentlyContinue |
      Where-Object { $_.Message -match 'Arkham' } | Select-Object TimeCreated, Id, Message | Format-List
  }
  throw
} finally {
  try {
    if ((Get-Service Arkham).Status -ne 'Stopped') {
      & $exe daemon stop
      if ($LASTEXITCODE -ne 0) { throw "Arkham daemon stop exited $LASTEXITCODE." }
    }
    if ($wrapper -and !$wrapper.WaitForExit(3000)) {
      $wrapper.Kill()
      if (!$wrapper.WaitForExit(3000)) { throw 'The task-owned wrapper did not exit.' }
    }
    Restore-ArkhamVerifyExecutable $installation
  } finally {
    foreach ($process in $wrapper, $root, $child) { if ($process) { $process.Dispose() } }
    if ($work) { Remove-Item -LiteralPath $work -Recurse -Force }
  }
}
