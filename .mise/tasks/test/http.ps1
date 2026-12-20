#MISE description="Run the Windows HTTP, HTTPS, TCP and OAuth2 scenarios through WFP"
#MISE dir="{{config_root}}"

. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'http'))
