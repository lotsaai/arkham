#MISE description="Run the Windows AMQP 0-9-1 and 1.0 scenarios through WFP"
#MISE dir="{{config_root}}"

. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'amqp'))
