param([string]$CargoCommand)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# Rama expects Debug/Release library subdirectories on MSVC. Use a
# multi-config generator without MSBuild's NASM task factory.
$env:CMAKE_GENERATOR_x86_64_pc_windows_msvc = 'Ninja Multi-Config'
# MSVC supplies its C++ runtime; do not inherit a Unix runtime name.
$env:BORING_BSSL_RUST_CPPLIB = $null

$selection = @()
if ($CargoCommand -ne 'build' -or $args -contains '--workspace') {
  $selection = @('--workspace', '--exclude', 'arkham-ebpf', '--exclude', 'arkham-ebpf-programs',
    '--exclude', 'arkham-wfp-driver', '--exclude', 'arkham-wdk-sys')
  $args = @($args | Where-Object { $_ -ne '--workspace' })
}
$lintArgs = @()
if ($CargoCommand -eq 'clippy') {
  $lintArgs = @('--', '-D', 'warnings')
}
$tool = 'cargo.exe'
$invocation = @($CargoCommand)
if ($CargoCommand -eq 'nextest') {
  # Cargo's subcommand dispatch changes PATH before Nextest launches the tests.
  $tool = 'cargo-nextest.exe'
  $invocation += 'run'
}

& $tool @invocation --locked --target x86_64-pc-windows-msvc --target-dir target/windows @selection @args @lintArgs
exit $LASTEXITCODE
