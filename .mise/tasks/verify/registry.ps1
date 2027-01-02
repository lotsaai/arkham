#MISE description="Verify arkham registry from-oidc and from-openapi write fnox leases and arkham rules"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

. "$env:MISE_CONFIG_ROOT/integration/verify/lib.ps1"
Invoke-ArkhamVerify registry {
  Copy-VerifyFixture registry
  New-Item -ItemType Directory -Path (Join-Path $work '.git') | Out-Null
  $fnox = Join-Path $work 'fnox.toml'
  $config = Join-Path $work '.config/arkham/config.toml'
  $oidc = @('registry', 'from-oidc', 'oidc.json', 'example', 'EXAMPLE_TOKEN', '--client-id', 'agent')

  Assert-Verify 'from-oidc exits 0' ((Invoke-VerifyCli $oidc) -eq 0)
  $lease = (Read-VerifyText $fnox) -split '\r?\n'
  Assert-Verify 'oidc lease' ($lease -ccontains '[leases.example]')
  Assert-Verify 'oidc lease type' ($lease -ccontains 'type = "oauth2-client-credentials"')
  Assert-Verify 'oidc token_url' ($lease -ccontains 'token_url = "https://id.example/token"')
  Assert-Verify 'oidc client_id' ($lease -ccontains 'client_id = "agent"')
  Copy-Item -LiteralPath $fnox -Destination (Join-Path $artifacts 'oidc-fnox.toml')

  Assert-Verify 'from-openapi exits 0' ((Invoke-VerifyCli @('registry', 'from-openapi', 'openapi.json', 'example', 'EXAMPLE_TOKEN', '--client-id', 'agent')) -eq 0)
  $lease = (Read-VerifyText $fnox) -split '\r?\n'
  $rule = (Read-VerifyText $config) -split '\r?\n'
  Assert-Verify 'openapi client-credentials lease' ($lease -ccontains '[leases.machine]')
  Assert-Verify 'openapi token_url' ($lease -ccontains 'token_url = "https://api.example/oauth/token"')
  Assert-Verify 'openapi authorization-code rule' ($rule -ccontains '[rules.user]')
  Assert-Verify 'rule flow' ($rule -ccontains 'flow = "authorization_code"')
  Assert-Verify 'rule client_id' ($rule -ccontains 'client_id = "agent"')
  $output = (Read-VerifyArtifact 'stdout.txt') + "`n" + (Read-VerifyArtifact 'stderr.txt')
  Assert-Verify 'openIdConnect reported skipped' ($output -cmatch 'skipped security scheme')
  Copy-Item -LiteralPath $fnox -Destination (Join-Path $artifacts 'openapi-fnox.toml')
  Copy-Item -LiteralPath $config -Destination (Join-Path $artifacts 'openapi-arkham.toml')

  Assert-Verify 'existing lease refused' ((Invoke-VerifyCli $oidc) -ne 0)
  Assert-Verify 'refusal names the lease' ((Read-VerifyArtifact 'stderr.txt') -cmatch 'lease .example. already exists')
}
