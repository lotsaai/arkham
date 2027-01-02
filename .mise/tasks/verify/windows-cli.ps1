#MISE description="Verify the Windows CLI and HTTP/HTTPS swaps without a driver or containers"
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

& mise.exe run --continue-on-error --jobs 1 verify:fake ':::' verify:schemes ':::' verify:ca ':::' verify:rules `
  ':::' verify:config ':::' verify:registry ':::' verify:http-swap ':::' verify:https-swap
exit $LASTEXITCODE
