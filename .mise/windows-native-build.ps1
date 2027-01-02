param([switch]$Release)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# Consume the installed Windows Kits. Builds do not install or load anything.
. "$PSScriptRoot/windows-kit.ps1"
$kit = Get-ArkhamWindowsKit
$targetTriple = 'x86_64-pc-windows-msvc'
$profile = 'debug'
$hostArgs = @()
if ($Release) {
  $profile = 'release'
  $hostArgs += '--release'
} else {
  $hostArgs += '--workspace', '--example', 'prepare-session', '--example', 'windows-protocol-ssh'
}
& "$PSScriptRoot/cargo-workspace.ps1" build @hostArgs --bin arkham @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Only the driver needs this override. Setting it during the userspace build
# invalidates native dependencies when alternating between build and check.
$env:WDKContentRoot = $kit.Root
$env:WindowsSDKVersion = $kit.Version
Write-Host "Building with installed Windows SDK and WDK $($kit.Version)"
$driverTarget = 'target/windows/driver'
& cargo.exe build --locked --profile wfp-driver --target $targetTriple --target-dir $driverTarget --manifest-path crates/arkham-wfp-driver/Cargo.toml
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Copy-Item -LiteralPath "$driverTarget/$targetTriple/wfp-driver/arkham_wfp.dll" `
  -Destination "target/windows/$targetTriple/$profile/arkham-wfp.sys"
