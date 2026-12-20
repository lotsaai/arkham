#MISE description="Verify arkham ca writes ca.pem, ca.crt, ca.key and prints only the certificate"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/lib.ps1"
Invoke-ArkhamVerify ca {
  Copy-VerifyFixture ca
  Assert-Verify 'ca exits 0' ((Invoke-VerifyCli @('ca', '--config', 'arkham.toml')) -eq 0)
  foreach ($name in 'ca.pem', 'ca.key') {
    $path = Join-Path $work $name
    Assert-Verify "$name written" (Test-Path -LiteralPath $path -PathType Leaf)
    (Get-Acl -LiteralPath $path).Sddl | Set-Content -LiteralPath (Join-Path $artifacts "$name.sddl")
    Assert-Verify "$name has a protected owner-only DACL" (Test-VerifyOwnerOnly $path)
  }
  Assert-Verify 'ca.crt written' (Test-Path -LiteralPath (Join-Path $work 'ca.crt') -PathType Leaf)
  $stdout = Read-VerifyArtifact 'stdout.txt'
  Assert-Verify 'stdout is the certificate' ($stdout -cmatch 'BEGIN CERTIFICATE')
  Assert-Verify 'stdout carries no key' ($stdout -cnotmatch 'PRIVATE KEY')
}
