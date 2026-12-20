#MISE description="Verify arkham schemes lists every served scheme"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/lib.ps1"
Invoke-ArkhamVerify schemes {
  Assert-Verify 'schemes exits 0' ((Invoke-VerifyCli @('schemes')) -eq 0)
  $listed = (Read-VerifyArtifact 'stdout.txt') -split '\r?\n'
  foreach ($scheme in 'http', 'https', 'tcp', 'postgres', 'redis', 'rediss', 'ldap', 'ldaps', 'ssh', 'smtp', 'smtps', 'nats', 'amqp', 'amqps') {
    Assert-Verify "scheme $scheme listed" ($listed -ccontains $scheme)
  }
}
