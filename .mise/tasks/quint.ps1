#MISE description="Run Quint with the given arguments on native Windows"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
& quint.cmd @args
exit $LASTEXITCODE
