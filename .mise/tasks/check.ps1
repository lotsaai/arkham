#MISE description="Run the native Windows linters and format checks"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
& hk.exe run check --all @args
exit $LASTEXITCODE
