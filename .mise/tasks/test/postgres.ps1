#MISE description="Run the Windows PostgreSQL scenarios through WFP"
#MISE dir="{{config_root}}"

. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'postgres'))
