#MISE description="Run all Windows native protocol scenarios through one WFP daemon fixture"
#MISE dir="{{config_root}}"

. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'protocols'))
