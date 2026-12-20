param([string]$CargoCommand)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# Rama expects Debug/Release library subdirectories on MSVC. Use a
# multi-config generator without MSBuild's NASM task factory.
$env:CMAKE_GENERATOR_x86_64_pc_windows_msvc = 'Ninja Multi-Config'
# MSVC supplies its C++ runtime; do not inherit a Unix runtime name.
$env:BORING_BSSL_RUST_CPPLIB = $null

$selection = @()
if ($CargoCommand -ne 'build') {
  $selection = @('--workspace', '--exclude', 'arkham-ebpf', '--exclude', 'arkham-ebpf-programs')
}
$lintArgs = @()
if ($CargoCommand -eq 'clippy') {
  $lintArgs = @('--', '-D', 'warnings')
}
& cargo.exe $CargoCommand --locked --target x86_64-pc-windows-msvc --target-dir target/windows @selection @args @lintArgs
exit $LASTEXITCODE
