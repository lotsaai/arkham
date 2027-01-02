#MISE description="Verify arkham config prints the reference config"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/lib.ps1"
Invoke-ArkhamVerify config {
  Assert-Verify 'config exits 0' ((Invoke-VerifyCli @('config')) -eq 0)
  $stdout = Read-VerifyArtifact 'stdout.txt'
  Assert-Verify 'proxy section' (($stdout -split '\r?\n') -ccontains '[proxy]')
  Assert-Verify 'listen default' ($stdout -cmatch '#listen = "127\.0\.0\.1:8080"')
}
