#MISE description="Build the native Windows executable and driver (Release)"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/../../windows-native-build.ps1" -Release @args
exit $LASTEXITCODE
