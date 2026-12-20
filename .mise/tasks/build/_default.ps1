#MISE description="Build the native Windows x64 executable (Release)"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/release.ps1" @args
exit $LASTEXITCODE
