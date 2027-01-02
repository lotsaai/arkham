#MISE description="Run the Windows Redis and Redis TLS scenarios through WFP"
#MISE dir="{{config_root}}"

. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'redis'))
