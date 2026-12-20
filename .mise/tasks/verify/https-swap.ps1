#MISE description="Verify tutorial step 7 offline: CA trust gates the HTTPS swap"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/swap.ps1"
Invoke-ArkhamVerify https-swap {
  $values = Get-VerifySwapValues
  $upstream = Start-VerifyUpstream 'tls' (New-VerifyUpstreamCertificate)
  $url = "https://localhost:$($upstream.Port)"
  Write-VerifySwapConfig $values.Real $url -Tls
  Assert-Verify 'ca exits 0' ((Invoke-VerifyProcess $arkham @('ca', '--config', 'arkham.toml') 'ca-stdout.pem' 'ca-stderr.txt' 'ca-exit.txt') -eq 0)
  $proxy = Start-VerifyProxy

  Assert-Verify 'untrusted client refused (curl 60)' ((Invoke-VerifyCurl $proxy $url $values.Decoy 'untrusted') -eq 60)
  Assert-Verify 'upstream still running after trust refusal' (!$upstream.Process.HasExited)
  $untouched = !(Test-Path -LiteralPath $upstream.Seen)
  $observation = if ($untouched) { 'no request recorded' } else { 'request recorded' }
  Set-Content -LiteralPath (Join-Path $artifacts 'untrusted-upstream.txt') -Value $observation
  Assert-Verify 'upstream untouched while untrusted' $untouched

  Assert-Verify 'trusted curl exits 0' ((Invoke-VerifyCurl $proxy $url $values.Decoy 'client' -Trusted) -eq 0)
  $seen = Read-VerifyUpstream $upstream 'upstream-seen.txt'
  Assert-Verify 'upstream got the real value' ($seen -ceq "Bearer $($values.Real)")
  Assert-Verify 'client got the decoy back' ((Read-VerifyArtifact 'client-body.txt') -ceq "upstream saw: Bearer $($values.Decoy)")
}
