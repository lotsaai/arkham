#MISE description="Verify arkham fake: stable, distinct, --pattern"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/lib.ps1"
Invoke-ArkhamVerify fake {
  Assert-Verify 'fake exits 0' ((Invoke-VerifyCli @('fake', 'DEMO_TOKEN')) -eq 0)
  $first = Read-VerifyArtifact 'stdout.txt'
  $null = Invoke-VerifyCli @('fake', 'DEMO_TOKEN')
  Assert-Verify 'same name, same decoy' ((Read-VerifyArtifact 'stdout.txt') -ceq $first)
  $null = Invoke-VerifyCli @('fake', 'OTHER_TOKEN')
  Assert-Verify 'different name, different decoy' ((Read-VerifyArtifact 'stdout.txt') -cne $first)
  $null = Invoke-VerifyCli @('fake', 'DEMO_TOKEN', '--pattern', 'ghp_{hex:36}')
  Assert-Verify '--pattern shape' ((Read-VerifyArtifact 'stdout.txt') -cmatch '(?m)^ghp_[0-9a-f]{36}\r?$')
}
