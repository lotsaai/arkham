#MISE description="Run the Windows LDAP, LDAPS, StartTLS and mTLS scenarios through WFP"
#MISE dir="{{config_root}}"

. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'ldap'))
