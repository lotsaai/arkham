#MISE description="Verify Windows restricted launch and job shutdown in a temporary service (no driver)"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
  $isElevated = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
} finally {
  $identity.Dispose()
}
if (!$isElevated) {
  throw 'The Windows launcher smoke test requires an already-elevated runner.'
}
& "$PSScriptRoot/../../cargo-workspace.ps1" build --workspace --example windows-launch-service
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$source = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug/examples/windows-launch-service.exe').ProviderPath
$hash = (Get-FileHash -LiteralPath $source).Hash
$name = "ArkhamLauncherSmoke$([guid]::NewGuid().ToString('N'))"
$directory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name
$report = Join-Path $directory 'result.txt'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$registered = $false
$created = $false
try {
  $null = New-Item -ItemType Directory -Path $directory
  $created = $true
  $exe = Join-Path $directory 'fixture.exe'
  Copy-Item -LiteralPath $source -Destination $exe
  if ((Get-FileHash -LiteralPath $exe).Hash -ne $hash) { throw 'The launcher fixture changed while staging it.' }
  $image = '"{0}" {1} "{2}" {3}' -f $exe, $name, $report, $PID
  New-Service -Name $name -BinaryPathName $image -StartupType Manual | Out-Null
  $registered = $true
  $started = & $sc start $name | Out-String
  if ($LASTEXITCODE -ne 0) { throw $started }

  $deadline = [Diagnostics.Stopwatch]::StartNew()
  while (!(Test-Path -LiteralPath $report) -and $deadline.Elapsed.TotalSeconds -lt 20) { Start-Sleep -Milliseconds 100 }
  if (!(Test-Path -LiteralPath $report)) { throw 'The launcher fixture did not publish a result.' }
  $result = Get-Content -LiteralPath $report -Raw
  if (!$result.StartsWith('PASS:', [StringComparison]::Ordinal)) { throw $result }
  Write-Host $result
} finally {
  try {
    if ($registered) {
      try {
        & $sc stop $name | Out-Null
        $controller = [System.ServiceProcess.ServiceController]::new($name)
        try { $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(5)) }
        finally { $controller.Dispose() }
      } finally {
        & $sc delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'The launcher fixture service could not be deleted.' }
      }
    }
  } finally {
    if ($created) {
      Remove-Item -LiteralPath $directory -Recurse -Force
    }
  }
}
if ((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $directory)) {
  throw "The launcher smoke fixture did not clean up: $name"
}
