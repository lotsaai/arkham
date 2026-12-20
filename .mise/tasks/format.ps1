#MISE description="Run the native Windows linters and formatters"
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
& hk.exe run fix --quiet --all @args
exit $LASTEXITCODE
