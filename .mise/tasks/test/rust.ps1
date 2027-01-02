#MISE description="Run the native Windows Rust and plugin integration tests"
#MISE depends=["build:plugins"]
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$env:ARKHAM_PLUGIN_FIXTURES = (Resolve-Path -LiteralPath 'target/plugins').Path
# Bound simultaneous MSVC links and TLS provider initializations on Windows VMs.
$env:CARGO_BUILD_JOBS ??= '2'
$env:NEXTEST_TEST_THREADS ??= '4'

# quint-connect searches for quint.cmd on Windows. Invoke Node by absolute path
# because Nextest's DLL search paths can exceed cmd.exe's PATH limit.
$env:ARKHAM_QUINT_NODE = & mise.exe which node.exe
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$quintRoot = & mise.exe where npm:@informalsystems/quint
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$package = Join-Path $quintRoot 'node_modules/@informalsystems/quint'
$manifest = Get-Content -LiteralPath (Join-Path $package 'package.json') -Raw | ConvertFrom-Json
$env:ARKHAM_QUINT_CLI = (Resolve-Path -LiteralPath (Join-Path $package $manifest.bin.quint)).Path

$quint = [IO.Directory]::CreateTempSubdirectory('arkham-quint-')
try {
  Set-Content -LiteralPath (Join-Path $quint.FullName 'quint.cmd') -Encoding ascii -Value @(
    '@echo off'
    '"%ARKHAM_QUINT_NODE%" "%ARKHAM_QUINT_CLI%" %* 2>>"%~dp0stderr.log"'
    'exit /b %errorlevel%'
  )
  $env:Path = "$($quint.FullName);$env:Path"
  & "$PSScriptRoot/../../cargo-workspace.ps1" nextest --cargo-quiet --status-level=slow @args
  $status = $LASTEXITCODE
  $diagnostics = Join-Path $quint.FullName 'stderr.log'
  if ($status -ne 0 -and (Test-Path -LiteralPath $diagnostics)) {
    Get-Content -LiteralPath $diagnostics | Write-Host
  }
  exit $status
} finally {
  Remove-Item -LiteralPath $quint.FullName -Recurse -Force
}
