#MISE description="Verify native Windows driver artifacts and daemon CLI without loading the driver"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$root = 'target/windows/x86_64-pc-windows-msvc/debug'
$exe = (Resolve-Path -LiteralPath "$root/arkham.exe").Path
$driver = (Resolve-Path -LiteralPath "$root/arkham-wfp.sys").Path

$reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($driver))
try {
  $reader.BaseStream.Position = 0x3C
  $pe = $reader.ReadInt32()
  $reader.BaseStream.Position = $pe
  if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {
    throw 'Arkham WFP is not an x64 PE image'
  }
  $reader.BaseStream.Position = $pe + 0x18 + 0x44
  if ($reader.ReadUInt16() -ne 1) { throw 'Arkham WFP is not a native driver image' }
} finally {
  $reader.Dispose()
}

function Assert-Arkham {
  param([string[]]$Argv, [int]$ExitCode, [string]$Expected)
  $ErrorActionPreference = 'Continue'
  $PSNativeCommandUseErrorActionPreference = $false
  $output = & $exe @Argv 2>&1 | Out-String
  if ($LASTEXITCODE -ne $ExitCode -or $output -notmatch $Expected) {
    throw "Unexpected result from arkham $($Argv -join ' '): exit $LASTEXITCODE`n$output"
  }
}

Assert-Arkham @('daemon', 'run', '--help') 0 '--background'
Assert-Arkham @('serve', '--proxy-backend', 'wfp') 2 'invalid value'
Assert-Arkham @('serve', '--wfp-pid', '1') 2 'unexpected argument'
Assert-Arkham @('daemon', 'service-run') 1 'must be started by SCM'
Assert-Arkham @('agent', '--', 'cmd.exe', '/C', 'exit', '77') 1 '(?m)no host daemon is running\r?$'
# Use a test altitude only to verify the unsigned catalog, never to install it.
$package = "target/windows/driver-package-smoke-$([guid]::NewGuid().ToString('N'))"
try {
  & "$PSScriptRoot/../../windows-driver-package.ps1" -Image $driver -PackageDirectory $package `
    -Altitude '139999.918271' -DriverVersion '1.0.0.0'
  if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath "$package/arkham-wfp.cat" -PathType Leaf)) {
    throw 'Windows driver catalog generation failed.'
  }
} finally {
  if (Test-Path -LiteralPath $package) { Remove-Item -LiteralPath $package -Recurse -Force }
}

Write-Host 'Windows daemon CLI, native image, and unsigned driver catalog checks passed; nothing was installed or loaded.'
