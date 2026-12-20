#MISE description="Run the Windows NATS password, Nkey, JWT and discovery scenarios through WFP"
#MISE dir="{{config_root}}"

. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'nats'))
