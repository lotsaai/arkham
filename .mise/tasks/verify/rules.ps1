#MISE description="Verify arkham rules derives registry-known fnox names and lists uncovered ones"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/lib.ps1"
Invoke-ArkhamVerify rules {
  Copy-VerifyFixture rules
  Assert-Verify 'rules exits 0' ((Invoke-VerifyCli @('rules')) -eq 0)
  $stdout = Read-VerifyArtifact 'stdout.txt'
  $lines = $stdout -split '\r?\n'
  Assert-Verify 'derived rule' ($lines -ccontains '[rules.github_token]')
  Assert-Verify 'derived env' ($lines -ccontains 'env = "GITHUB_TOKEN"')
  Assert-Verify 'uncovered name listed' ($lines -ccontains '# UNKNOWN_THING')
  Assert-Verify 'no value printed' ($stdout -cnotmatch 'fixture-not-a-secret')
}
