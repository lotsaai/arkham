#MISE description="Test the live Windows WFP backend, including all container-backed protocols and Talos"
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-verification.ps1"
exit (Invoke-ArkhamVerificationTask @('verify:agent', 'full'))
