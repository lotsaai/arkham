#MISE description="Build the native Windows x64 executable (Release)"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/../../cargo-workspace.ps1" build --release --bin arkham @args
exit $LASTEXITCODE
