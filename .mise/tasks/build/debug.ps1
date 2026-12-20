#MISE description="Build the native Windows x64 executable (Debug)"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/../../cargo-workspace.ps1" build --bin arkham @args
exit $LASTEXITCODE
