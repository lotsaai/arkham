#MISE description="Build the native Windows executable (Debug) and driver"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/../../windows-native-build.ps1" @args
exit $LASTEXITCODE
