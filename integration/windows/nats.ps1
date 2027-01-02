function New-ArkhamWindowsNatsFixture([string]$Private) {
  $nsc = (Get-Command nsc.exe -CommandType Application -TotalCount 1).Source
  $store = (New-Item -ItemType Directory -Path (Join-Path $Private 'nsc')).FullName
  $servers = (New-Item -ItemType Directory -Path (Join-Path $Private 'nats')).FullName
  function Invoke-FixtureNsc([string[]]$Arguments) {
    $r = Invoke-ArkhamProtocolNative $nsc (@('--all-dirs', $store) + $Arguments) $Private 30
    if ($r.Code -ne 0) { throw "Could not prepare the NATS fixture (nsc $($Arguments[0]), exit $($r.Code))." }
    $r.Out.Trim()
  }
  function Read-FixtureSeed([string]$Account, [string]$Name) {
    $text = [IO.File]::ReadAllText((Join-Path $store "creds/arkham-demo/$Account/$Name.creds"))
    $seed = [regex]::Match($text, '(?m)^SU[A-Z2-7]+\r?$').Value.Trim()
    if (!$seed) { throw "nsc did not generate a user seed for $Account/$Name." }
    $seed
  }

  $null = Invoke-FixtureNsc @('add', 'operator', '--name', 'arkham-demo')
  foreach ($account in 'demo', 'untrusted') { $null = Invoke-FixtureNsc @('add', 'account', '--name', $account) }
  foreach ($user in 'jwt-real', 'jwt-fake', 'jwt-foreign', 'nkey-real', 'nkey-fake', 'nkey-foreign') {
    $account = if ($user -in 'jwt-fake', 'jwt-foreign') { 'untrusted' } else { 'demo' }
    $argList = @('add', 'user', '--name', $user, '--account', $account)
    if ($user -in 'jwt-real', 'jwt-fake') { $argList += @('--allow-pubsub', '>') }
    $null = Invoke-FixtureNsc $argList
  }
  $account = (Invoke-FixtureNsc @('describe', 'account', '--name', 'demo', '--field', 'sub')).Trim('"')
  $untrusted = (Invoke-FixtureNsc @('describe', 'account', '--name', 'untrusted', '--field', 'sub')).Trim('"')
  if ($account -ceq $untrusted -or !$account -or !$untrusted) { throw 'NATS JWT positive and negative issuers are not distinct.' }
  $operator = Invoke-FixtureNsc @('describe', 'operator', '--name', 'arkham-demo', '--raw')
  $accountJwt = Invoke-FixtureNsc @('describe', 'account', '--name', 'demo', '--raw')
  $realJwt = Invoke-FixtureNsc @('describe', 'user', '--account', 'demo', '--name', 'jwt-real', '--raw')
  $fakeJwt = Invoke-FixtureNsc @('describe', 'user', '--account', 'untrusted', '--name', 'jwt-fake', '--raw')
  $foreignJwt = Invoke-FixtureNsc @('describe', 'user', '--account', 'untrusted', '--name', 'jwt-foreign', '--raw')
  foreach ($jwt in $operator, $accountJwt, $realJwt, $fakeJwt, $foreignJwt) {
    if ($jwt -cnotmatch '^[\w-]+\.[\w-]+\.[\w-]+$') { throw 'nsc returned malformed JWT fixture material.' }
  }
  $realIssuer = (Invoke-FixtureNsc @('describe', 'user', '--account', 'demo', '--name', 'jwt-real', '--field', 'iss')).Trim('"')
  $fakeIssuer = (Invoke-FixtureNsc @('describe', 'user', '--account', 'untrusted', '--name', 'jwt-fake', '--field', 'iss')).Trim('"')
  if ($realIssuer -cne $account -or $fakeIssuer -cne $untrusted) { throw 'The NATS user JWTs were signed by the wrong fixture accounts.' }
  $public = (Invoke-FixtureNsc @('describe', 'user', '--account', 'demo', '--name', 'nkey-real', '--field', 'sub')).Trim('"')
  if ($public -cnotmatch '^U[A-Z2-7]+$') { throw 'nsc returned an invalid NATS public user key.' }

  Set-Content -LiteralPath (Join-Path $servers 'operator.jwt') -Value $operator -Encoding ascii
  Set-Content -LiteralPath (Join-Path $servers 'server.conf') -Encoding ascii -Value @"
port: 4222
http_port: 8222
tls {
  cert_file: /certs/nats.crt
  key_file: /certs/nats.key
}
authorization {
  users: [
    { user: agent, password: arkham_real_nats_pass }
    { nkey: $public }
  ]
}
cluster {
  no_advertise: true
}
"@
  Set-Content -LiteralPath (Join-Path $servers 'jwt.conf') -Encoding ascii -Value @"
port: 4223
http_port: 8222
tls {
  cert_file: /certs/nats.crt
  key_file: /certs/nats.key
}
operator: /certs/nats/operator.jwt
resolver: MEMORY
resolver_preload: {
  ${account}: "$accountJwt"
}
cluster {
  no_advertise: true
}
"@

  @{
    Dir = $servers
    RealNkey = Read-FixtureSeed demo nkey-real
    FakeNkey = Read-FixtureSeed demo nkey-fake
    ForeignNkey = Read-FixtureSeed demo nkey-foreign
    RealJwtSeed = Read-FixtureSeed demo jwt-real
    FakeJwtSeed = Read-FixtureSeed untrusted jwt-fake
    ForeignJwtSeed = Read-FixtureSeed untrusted jwt-foreign
    RealJwt = $realJwt
    FakeJwt = $fakeJwt
    ForeignJwt = $foreignJwt
  }
}

function Get-FixtureDigest([string]$Text) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}

function Initialize-ArkhamWindowsNatsDiscovery($Nats, [string]$Endpoint, [string]$Ca, [string]$Root) {
  $contextDirectory = (New-Item -ItemType Directory -Path (Join-Path $Root 'context')).FullName
  $pinDirectory = (New-Item -ItemType Directory -Path (Join-Path $Root 'decoy')).FullName
  $context = Join-Path $contextDirectory 'discovered.json'
  $seed = Join-Path $Root 'user.nk'
  Set-Content -LiteralPath $seed -Value $Nats.RealNkey -Encoding ascii
  Set-Content -LiteralPath (Join-Path $Root 'context.txt') -Value 'discovered' -Encoding ascii
  @{ url = "tls://$Endpoint"; nkey = '~/.config/nats/user.nk'; ca = $Ca } |
    ConvertTo-Json | Set-Content -LiteralPath $context -Encoding utf8
  # Windows pins file IDs instead of mounting a directory. The guest CA
  # path assigned by the adapter therefore needs an existing destination.
  $label = (Get-FixtureDigest "nats`u{001f}$context`u{001f}discovered").Substring(0, 32)
  $null = New-Item -ItemType File -Path (Join-Path $pinDirectory "nats-$label.guest-ca.pem")
}
