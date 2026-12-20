#MISE description="Verify tutorial steps 1-6: HTTP swap on a grant hit, decoy kept off-grant"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/swap.ps1"
Invoke-ArkhamVerify http-swap {
  $values = Get-VerifySwapValues
  $granted = Start-VerifyUpstream 'granted'
  $offGrant = Start-VerifyUpstream 'off-grant'
  $url = "http://127.0.0.1:$($granted.Port)"
  Write-VerifySwapConfig $values.Real $url
  $proxy = Start-VerifyProxy

  Assert-Verify 'granted curl exits 0' ((Invoke-VerifyCurl $proxy $url $values.Decoy 'client') -eq 0)
  $seen = Read-VerifyUpstream $granted 'upstream-seen.txt'
  Assert-Verify 'upstream got the real value' ($seen -ceq "Bearer $($values.Real)")
  Assert-Verify 'client got the decoy back' ((Read-VerifyArtifact 'client-body.txt') -ceq "upstream saw: Bearer $($values.Decoy)")

  $offUrl = "http://127.0.0.1:$($offGrant.Port)"
  Assert-Verify 'off-grant curl exits 0' ((Invoke-VerifyCurl $proxy $offUrl $values.Decoy 'off-grant') -eq 0)
  $seen = Read-VerifyUpstream $offGrant 'off-upstream-seen.txt'
  Assert-Verify 'off-grant upstream got the decoy' ($seen -ceq "Bearer $($values.Decoy)")
}
