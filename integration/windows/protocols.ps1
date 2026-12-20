. "$PSScriptRoot/nats.ps1"

$script:ArkhamProtocolMatrix = [ordered]@{
  http = @{ Services = @('api'); Rules = @('demo', 'oidc'); Secrets = @('GH_TOKEN', 'OIDC_CLIENT_SECRET', 'OAUTH2_CLIENT_SECRET'); Guest = @('GH_TOKEN', 'OIDC_CLIENT_SECRET'); Schemes = @('http', 'https', 'tcp') }
  postgres = @{ Services = @('db'); Rules = @('db'); Secrets = @('DATABASE_URL'); Guest = @('DATABASE_URL'); Schemes = @('postgres') }
  ssh = @{ Services = @('sshd'); Rules = @('ssh'); Secrets = @(); Guest = @(); Schemes = @('ssh') }
  redis = @{ Services = @('redis'); Rules = @('redis_plain', 'redis_tls'); Secrets = @('REDIS_URL', 'REDIS_TLS_URL'); Guest = @('REDIS_URL', 'REDIS_TLS_URL'); Schemes = @('redis', 'rediss') }
  smtp = @{ Services = @('mail'); Rules = @('smtp', 'smtps'); Secrets = @('SMTP_URL', 'SMTPS_URL'); Guest = @('SMTP_URL', 'SMTPS_URL'); Schemes = @('smtp', 'smtps') }
  ldap = @{ Services = @('ldap'); Rules = @('ldap_plain', 'ldap_tls', 'ldap_upstream_tls', 'ldap_mtls'); Secrets = @('LDAP_URL', 'LDAP_TLS_URL', 'LDAP_UPSTREAM_TLS_URL', 'LDAP_MTLS_URL'); Guest = @('LDAP_URL', 'LDAP_TLS_URL', 'LDAP_UPSTREAM_TLS_URL', 'LDAP_MTLS_URL'); Schemes = @('ldap', 'ldaps') }
  nats = @{ Services = @('nats', 'nats-jwt'); Rules = @('nats', 'nats_nkey', 'nats_jwt'); Secrets = @('NATS_URL', 'NATS_NKEY_URL', 'NATS_JWT_URL'); Guest = @('NATS_URL', 'NATS_NKEY_URL', 'NATS_JWT_URL'); Schemes = @('nats', 'tls') }
  amqp = @{ Services = @('amqp', 'amqp-witness'); Rules = @('amqp_plain', 'amqp_tls'); Secrets = @('AMQP_URL', 'AMQP_TLS_URL'); Guest = @('AMQP_URL', 'AMQP_TLS_URL'); Schemes = @('amqp', 'amqps') }
}

function Invoke-ArkhamProtocolNative([string]$File, [string[]]$Arguments, [string]$Directory, [int]$Seconds) {
  $start = [Diagnostics.ProcessStartInfo]::new($File)
  $start.WorkingDirectory = $Directory
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardInput = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  foreach ($arg in $Arguments) { $start.ArgumentList.Add($arg) }
  foreach ($name in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY') { $null = $start.Environment.Remove($name) }
  $process = [Diagnostics.Process]::Start($start)
  try {
    $process.StandardInput.Close()
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    $timedOut = !$process.WaitForExit($Seconds * 1000)
    if ($timedOut) {
      $process.Kill($true)
      if (!$process.WaitForExit(3000)) { throw "$(Split-Path -Leaf $File) did not terminate." }
    }
    if (![Threading.Tasks.Task]::WaitAll(@($out, $err), 3000)) {
      throw "$(Split-Path -Leaf $File) did not close its output pipes."
    }
    $status = if ($timedOut) { 124 } else { $process.ExitCode }
    $detail = if ($timedOut) { "`n$(Split-Path -Leaf $File) exceeded ${Seconds}s." } else { '' }
    @{ Code = $status; Out = $out.GetAwaiter().GetResult(); Err = $err.GetAwaiter().GetResult() + $detail }
  } finally { $process.Dispose() }
}

function ConvertTo-ProtocolTomlPath([string]$Path) {
  # TOML basic strings and native Windows accept forward-slash paths.
  $Path.Replace('\', '/') | ConvertTo-Json -Compress
}

function Set-ProtocolEndpoints([string]$Text, $Endpoints) {
  foreach ($key in $Endpoints.Keys) {
    $Text = $Text.Replace($key, $Endpoints[$key])
  }
  $Text
}

function Start-ArkhamProtocolFixtures([string[]]$Up, [string[]]$Down, [string]$Log) {
  for ($attempt = 1; $attempt -le 3; $attempt++) {
    Add-Content -LiteralPath $Log -Value "Compose startup attempt $attempt"
    $addressConflict = $false
    try {
      Invoke-ArkhamContainer $Up 2>&1 | ForEach-Object { [string]$_ } |
        Tee-Object -FilePath $Log -Append | ForEach-Object {
          if ($_ -cmatch 'rootlessport listen tcp 127\.0\.0\.1:\d+: bind: address already in use') {
            $addressConflict = $true
          }
          Write-Host $_
        }
      return
    } catch {
      if (!$addressConflict -or $attempt -eq 3) { throw }
      # Podman chooses the port at create time but binds it at start time.
      # Recreate these disposable fixtures to request new ports, not to rerun tests.
      Write-Warning 'A dynamically allocated Podman port was taken before startup; recreating the fixture project.'
      Invoke-ArkhamContainer $Down | Out-Host
    }
  }
}

function Invoke-ArkhamWindowsProtocols($Context) {
  $repo = (Resolve-Path -LiteralPath "$PSScriptRoot/../..").ProviderPath
  $matrix = $script:ArkhamProtocolMatrix
  $names = if ($Context.Protocol -in 'full', 'protocols') { @($matrix.Keys) } else { @($Context.Protocol) }
  foreach ($name in $names) {
    if (!$matrix.Contains($name)) { throw "Unknown Windows protocol suite: $name." }
  }
  $root = (New-Item -ItemType Directory -Path (Join-Path $Context.Work 'protocols')).FullName
  $private = (New-Item -ItemType Directory -Path (Join-Path $Context.Stage 'protocols')).FullName
  $client = (New-Item -ItemType Directory -Path (Join-Path $root 'client')).FullName
  $results = if ($names -contains 'amqp') { Join-Path $root 'amqp/results' } else { Join-Path $root 'results' }
  $null = New-Item -ItemType Directory -Path $results -Force
  $bun = (Get-Command bun.exe -CommandType Application -TotalCount 1).Source
  $source = Join-Path $repo 'integration/client'
  foreach ($leaf in 'package.json', 'lib.ts') {
    Copy-Item -LiteralPath (Join-Path $source $leaf) -Destination $client
  }
  foreach ($name in $names | Where-Object { $_ -ne 'ssh' }) {
    $clientSource = if ($name -in 'postgres', 'smtp') { $PSScriptRoot } else { $source }
    Copy-Item -LiteralPath (Join-Path $clientSource "$name.ts") -Destination $client
  }
  $dispatcher = Join-Path $client 'windows-client.ts'
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'client.ts') -Destination $dispatcher
  $r = Invoke-ArkhamProtocolNative $bun @('install', '--ignore-scripts') $client 120
  if ($r.Code -ne 0) { throw "Could not install the protocol clients in the fixture workspace. $($r.Err)" }
  $schemes = Invoke-ArkhamProtocolNative $Context.Exe @('schemes') $root 10
  if ($schemes.Code -ne 0) { throw 'Could not enumerate Arkham protocol schemes.' }
  $claims = @($matrix.Values | ForEach-Object { $_.Schemes })
  $unsupported = @($schemes.Out.Trim() -split '\r?\n' | Where-Object { $_ -cnotin $claims })
  if ($unsupported.Count) { throw "No Windows protocol scenario covers: $($unsupported -join ', ')." }

  # All Compose services are interpolated even when only one is selected.
  # Provision the same NATS credentials as the POSIX matrix without running
  # a shell on the host. The guest is never given this private directory.
  $nats = New-ArkhamWindowsNatsFixture $private
  $envFile = Join-Path $private 'compose.env'
  $envBody = [IO.File]::ReadAllText((Join-Path $repo 'integration/.env.example'))
  $envBody = $envBody -replace '(?m)^ARKHAM_NATS_(?:NKEY|JWT)_REAL=.*\r?\n', ''
  $envBody += @"

ARKHAM_FIXTURE_IP=$($Context.Ip)
ARKHAM_NATS_SERVER_CONFIG='$([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $nats.Dir 'server.conf'))))'
ARKHAM_NATS_JWT_CONFIG='$([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $nats.Dir 'jwt.conf'))))'
ARKHAM_NATS_OPERATOR_JWT='$([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $nats.Dir 'operator.jwt'))))'
ARKHAM_INTEGRATION_RESULTS_DIR='$($results.Replace('\', '/'))'
ARKHAM_NATS_NKEY_REAL='tls://nkey:$($nats.RealNkey)@nats:4222?sslrootcert=/certs/ca.crt'
ARKHAM_NATS_JWT_REAL='tls://creds:$($nats.RealJwtSeed):$($nats.RealJwt)@nats-jwt:4223?sslrootcert=/certs/ca.crt'
NATS_NKEY_URL='nats://nkey:$($nats.FakeNkey)@nats:4222'
NATS_JWT_URL='nats://creds:$($nats.FakeJwtSeed):$($nats.FakeJwt)@nats-jwt:4223'
NATS_NKEY_FOREIGN='$($nats.ForeignNkey)'
NATS_JWT_FOREIGN_SEED='$($nats.ForeignJwtSeed)'
NATS_JWT_FOREIGN_JWT='$($nats.ForeignJwt)'
NATS_DISCOVERY_HOME=/opt/nats-discovery
"@
  Set-Content -LiteralPath $envFile -Value $envBody -Encoding utf8
  $project = 'arkham-win-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
  $compose = @('compose', '--project-name', $project, '--env-file', $envFile, '-f',
    (Join-Path $repo 'integration/compose.yaml'), '-f', (Join-Path $PSScriptRoot 'compose.yaml'))
  $down = $compose + @('down', '--volumes', '--remove-orphans', '--timeout', '3')
  $discovery = $configParent = $null
  $fixtureLive = $false
  try {
    if ($names -contains 'nats') {
      $operatorHome = [Environment]::GetFolderPath('UserProfile')
      $discoveryPath = Join-Path $operatorHome '.config/nats'
      if (Test-Path -LiteralPath $discoveryPath) { throw 'Refusing to modify pre-existing NATS configuration.' }
      $parent = Split-Path -Parent $discoveryPath
      if (!(Test-Path -LiteralPath $parent)) { $configParent = (New-Item -ItemType Directory -Path $parent).FullName }
      $discovery = (New-Item -ItemType Directory -Path $discoveryPath).FullName
    }
    $services = @($names | ForEach-Object { $matrix[$_].Services })
    $fixtureLive = $true
    $up = $compose + @('up', '--detach', '--build', '--wait', '--wait-timeout', '600') + $services
    Start-ArkhamProtocolFixtures $up $down (Join-Path $Context.Artifacts 'protocol-compose-startup.log')
    $certs = (Invoke-ArkhamContainer ($compose + @('ps', '--all', '--quiet', 'certs')) | Select-Object -First 1).Trim()
    $upstreamCa = Join-Path $root 'upstream-ca.crt'
    $fnoxFile = Join-Path $private 'fnox.toml'
    Invoke-ArkhamContainer @('cp', "${certs}:/certs/ca.crt", $upstreamCa) | Out-Null
    Invoke-ArkhamContainer @('cp', "${certs}:/arkham-config/fnox.toml", $fnoxFile) | Out-Null

    $bindings = @{
      api = @(8000, 8443, 9000, 9444); db = @(5432); sshd = @(22); redis = @(6379, 6380); mail = @(587, 465)
      ldap = @(3389, 3636); nats = @(4222); 'nats-jwt' = @(4223); amqp = @(5671, 5672, 5673)
    }
    $ports = @{}
    $backend = @{}
    $endpoints = @{}
    $amqpCapture = Join-Path $private 'amqp-splice-capture.txt'
    foreach ($service in $services) {
      foreach ($port in $bindings[$service]) {
        $published = Invoke-ArkhamContainer ($compose + @('port', $service, "$port"))
        if ($published -cnotmatch '^127\.0\.0\.1:(?<port>\d+)$') {
          throw "Container endpoint $service/$port is not published on Windows IPv4 loopback."
        }
        $backend[$port] = [int]$Matches.port
        $ports[$port] = if ($service -eq 'amqp' -and $port -eq 5673) {
          Start-ArkhamVerifyForwarder $Context $backend[$port] -Witness $amqpCapture
        } else {
          Start-ArkhamVerifyForwarder $Context $backend[$port]
        }
        $endpoints["${service}:$port"] = "$($Context.Ip):$($ports[$port])"
      }
    }
    if ($names -contains 'ldap') {
      foreach ($port in 3390, 3391) {
        $ports[$port] = Start-ArkhamVerifyForwarder $Context $backend[3389]
        $endpoints["ldap:$port"] = "$($Context.Ip):$($ports[$port])"
      }
    }
    if ($names -contains 'http') { $endpoints['10.202.0.20:9000'] = $endpoints['api:9000'] }
    if ($names -contains 'ssh') { $endpoints['10.202.0.40:22'] = $endpoints['sshd:22'] }

    $template = [IO.File]::ReadAllText((Join-Path $repo 'integration/arkham.toml'))
    $template = $template.Replace('SU_FAKE_USER_SEED', $nats.FakeNkey).Replace('SU_FAKE_JWT_SEED', $nats.FakeJwtSeed).Replace('FAKE_USER_JWT', $nats.FakeJwt)
    $rules = @(Set-ProtocolEndpoints $template $endpoints) -split '(?m)(?=^\[)'
    $fnox = Set-ProtocolEndpoints ([IO.File]::ReadAllText($fnoxFile)) $endpoints
    $fnox = $fnox.Replace('sslrootcert=/certs/ca.crt', ('sslrootcert=' + [Uri]::EscapeDataString($upstreamCa)))
    $fnoxTables = $fnox -split '(?m)(?=^\[)'
    $coverage = [Collections.Generic.List[string]]::new()
    function Invoke-WindowsProtocolSuite([string]$name) {
      $suite = $matrix[$name]
      $workspace = (New-Item -ItemType Directory -Path (Join-Path $root $name) -Force).FullName
      # Workspace discovery recognizes the directory marker without invoking git.
      $null = New-Item -ItemType Directory -Path (Join-Path $workspace '.git')
      $Context.Projects.Add($workspace)
      $configDir = (New-Item -ItemType Directory -Path (Join-Path $workspace '.config/arkham')).FullName
      $config = ($rules | Where-Object { $_ -match '^\[rules\.([^\.\]]+)' -and $Matches[1] -in $suite.Rules }) -join "`n"
      $config = $config.Replace('"/certs/ca.crt"', (ConvertTo-ProtocolTomlPath $upstreamCa))
      $secrets = @($fnoxTables | Where-Object { $_ -match '^\[providers\.plain\]' -or ($_ -match '^\[secrets\.([^\]]+)\]' -and $Matches[1] -in $suite.Secrets) })
      $covered = Join-Path $workspace 'covered.json'
      $guest = @{ ARKHAM_COVERED = $covered }
      switch ($name) {
        http {
          $issuerHost = "127.0.0.1:$($backend[8000])"
          $guest.PROTOCOL_ISSUER = "http://$($endpoints['api:8000'])"
          $guest.PROTOCOL_ISSUER_HOST = $issuerHost
          $guest.PROTOCOL_HTTP_API = $guest.PROTOCOL_ISSUER
          $guest.PROTOCOL_HTTPS_API = "https://$($endpoints['api:8443'])"
          $guest.PROTOCOL_TCP_API = "tcp://$($endpoints['api:9000'])"
          $guest.PROTOCOL_SPLICE_API = "tls://$($endpoints['api:9444'])"
          $config = "[proxy]`nroot_certs = [$(ConvertTo-ProtocolTomlPath $upstreamCa)]`n`n$config"
          $config = $config.Replace("allow = [`"$($guest.PROTOCOL_HTTPS_API)`"]",
            "allow = [`"$($guest.PROTOCOL_HTTPS_API)`", `"http://$issuerHost`", `"$($guest.PROTOCOL_ISSUER)`"]")
          $lease = $fnoxTables | Where-Object { $_ -match '^\[leases\.oidc\]' }
          $secrets += $lease.Replace("$($guest.PROTOCOL_HTTPS_API)/token", "http://$issuerHost/token")
        }
        ssh {
          $identity = Join-Path $private 'ssh-identity'
          $public = Join-Path $root 'ssh-decoy.pub'
          $ssh = (Resolve-Path -LiteralPath "$repo/target/windows/x86_64-pc-windows-msvc/debug/examples/windows-protocol-ssh.exe").ProviderPath
          $decoy = Join-Path $workspace 'ssh-decoy'
          $upstreamKeys = Join-Path $workspace 'upstream-hosts.pub'
          $knownHosts = Join-Path $workspace 'known_hosts'
          Invoke-ArkhamContainer @('cp', "${certs}:/certs/ssh/identity", $identity) | Out-Null
          Invoke-ArkhamContainer @('cp', "${certs}:/certs/ssh/decoy.pub", $public) | Out-Null
          Invoke-ArkhamContainer @('cp', "${certs}:/certs/ssh/decoy", $decoy) | Out-Null
          Invoke-ArkhamContainer ($compose + @('exec', '-T', 'sshd', 'cat', '/etc/ssh/ssh_host_ed25519_key.pub')) |
            Set-Content -LiteralPath $upstreamKeys -Encoding ascii
          $config = $config.Replace('"/certs/ssh/identity"', (ConvertTo-ProtocolTomlPath $identity))
          $config = $config.Replace('"/certs/ssh/decoy.pub"', (ConvertTo-ProtocolTomlPath $public))
        }
        smtp {
          Invoke-ArkhamContainer ($compose + @('up', '--no-deps', '--exit-code-from', 'smtp-direct', 'smtp-direct')) | Out-Host
          $direct = Join-Path $results 'smtp-direct.txt'
          $evidence = Get-Content -LiteralPath $direct -Raw
          if (!$evidence.Contains('decoy refused 587') -or !$evidence.Contains('decoy refused 465')) {
            throw 'The SMTP upstream did not refuse the direct decoy on both ports.'
          }
          Copy-Item -LiteralPath $direct -Destination (Join-Path $Context.Artifacts 'smtp-direct.txt')
          $guest.PROTOCOL_SMTP_DIRECT = $direct
        }
        ldap {
          $guest.PROTOCOL_LDAP_GUEST_CERT = (New-Item -ItemType File -Path (Join-Path $workspace 'ldap-guest.crt')).FullName
          $guest.PROTOCOL_LDAP_GUEST_KEY = (New-Item -ItemType File -Path (Join-Path $workspace 'ldap-guest.key')).FullName
          $mtls = 'guest_tls_mode = "mtls"'
          $config = $config.Replace($mtls, (@($mtls,
            "guest_cert = $(ConvertTo-ProtocolTomlPath $guest.PROTOCOL_LDAP_GUEST_CERT)",
            "guest_key = $(ConvertTo-ProtocolTomlPath $guest.PROTOCOL_LDAP_GUEST_KEY)") -join "`n"))
        }
        nats {
          Initialize-ArkhamWindowsNatsDiscovery $nats $endpoints['nats:4222'] $upstreamCa $discovery
          $guest.NATS_DISCOVERED = '1'
          $guest.PROTOCOL_NATS_CONFIG = Join-Path $workspace 'tool-contexts'
          $guest.PROTOCOL_NATS_DISCOVERY_ROOT = $discovery
          $guest.PROTOCOL_NATS_DISCOVERY_DIGEST = Get-FixtureDigest $nats.RealNkey
          $guest.NATS_NKEY_FOREIGN = $nats.ForeignNkey
          $guest.NATS_JWT_FOREIGN_SEED = $nats.ForeignJwtSeed
          $guest.NATS_JWT_FOREIGN_JWT = $nats.ForeignJwt
        }
        amqp {
          $guest.AMQP_SPLICE_PORT = [string]$ports[5673]
          $guest.AMQP_SPLICE_DIR = Join-Path $results 'amqp-splice'
        }
      }
      Set-Content -LiteralPath (Join-Path $configDir 'config.toml') -Value $config -Encoding utf8
      Set-Content -LiteralPath (Join-Path $workspace 'fnox.toml') -Value ($secrets -join "`n") -Encoding utf8
      if ($name -eq 'ssh') {
        $endpoint = "$($Context.Ip):$($ports[22])"
        $r = Invoke-ArkhamProtocolNative $Context.Exe @('agent', '--', $ssh, $endpoint, $decoy, $upstreamKeys, $knownHosts) $workspace 24
      } else {
        $manifest = Join-Path $workspace 'fixtures.json'
        @{ environment = $guest; required = $suite.Guest } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifest -Encoding utf8
        $r = Invoke-ArkhamProtocolNative $Context.Exe @('agent', '--', $bun, $dispatcher, $name, $manifest) $workspace 110
      }
      $leak = $false
      $forbidden = @($nats.RealNkey, $nats.RealJwt, $nats.RealJwtSeed)
      if ($name -eq 'http' -and $envBody -match '(?m)^OIDC_ACCESS_TOKEN=([^\r\n]+)') { $forbidden += $Matches[1] }
      $forbidden += [regex]::Matches(($secrets -join "`n"), '(?m)^value = "([^"]+)"') | ForEach-Object {
        $value = $_.Groups[1].Value
        if ($value -match '^\w+://[^:]+:(?<password>[^@]+)@') { [Uri]::UnescapeDataString($Matches.password) } else { $value }
      }
      foreach ($real in $forbidden | Select-Object -Unique) {
        if ($r.Out.Contains($real) -or $r.Err.Contains($real)) {
          $leak = $true
          $r.Out = $r.Out.Replace($real, '<fixture-real>')
          $r.Err = $r.Err.Replace($real, '<fixture-real>')
        }
      }
      Set-Content -LiteralPath (Join-Path $Context.Artifacts "protocol-$name-stdout.txt") -Value $r.Out
      Set-Content -LiteralPath (Join-Path $Context.Artifacts "protocol-$name-stderr.txt") -Value $r.Err
      Set-Content -LiteralPath (Join-Path $Context.Artifacts "protocol-$name-exit.txt") -Value $r.Code
      if ($leak) { throw "The confined $name client saw a real fixture credential." }
      if ($r.Code -ne 0) { throw "The confined $name client exited $($r.Code); see $($Context.Artifacts)." }
      if ($name -eq 'ssh') {
        if ($r.Out -cnotmatch '(?m)^ssh-ok\r?$') { throw 'The confined SSH client did not prove the decoy and pinned reconnect.' }
        Copy-Item -LiteralPath $knownHosts -Destination (Join-Path $Context.Artifacts 'ssh-known-hosts.txt')
        Set-Content -LiteralPath $covered -Value '["ssh"]' -Encoding utf8
      }
      if ($name -eq 'amqp') {
        $captures = @(Get-Content -LiteralPath $amqpCapture | Sort-Object -Unique)
        if ($captures.Count -lt 2) { throw 'WFP did not capture both grantless AMQP conversations.' }
        Copy-Item -LiteralPath $amqpCapture -Destination $Context.Artifacts
      }
      $passed = @(Get-Content -LiteralPath $covered -Raw | ConvertFrom-Json)
      foreach ($scheme in $suite.Schemes) {
        if ($scheme -cnotin $passed) { throw "The Windows $name client did not cover scheme $scheme." }
      }
      Copy-Item -LiteralPath $covered -Destination (Join-Path $Context.Artifacts "protocol-$name-covered.json")
      $coverage.AddRange([string[]]$passed)
      Write-Host "=== test:$name (Windows WFP) passed ==="
    }
    $failures = [Collections.Generic.List[string]]::new()
    foreach ($name in $names) {
      try {
        Invoke-WindowsProtocolSuite $name
      } catch {
        $failures.Add("${name}: $_")
      } finally {
        if ($name -eq 'nats' -and $discovery) {
          Remove-Item -LiteralPath $discovery -Recurse -Force
          $discovery = $null
        }
      }
    }
    $coverage | Sort-Object -Unique | Set-Content -LiteralPath (Join-Path $Context.Artifacts 'protocol-schemes.txt')
    if ($failures.Count) { throw ($failures -join "`n") }
  } catch {
    if ($fixtureLive) {
      try {
        Invoke-ArkhamContainer ($compose + @('logs', '--no-color')) |
          Set-Content -LiteralPath (Join-Path $Context.Artifacts 'protocol-compose.log')
      } catch { Write-Warning "Could not save protocol fixture diagnostics: $_" }
    }
    throw
  } finally {
    try {
      if ($fixtureLive) {
        Invoke-ArkhamContainer $down | Out-Host
      }
    } finally {
      if ($discovery) { Remove-Item -LiteralPath $discovery -Recurse -Force }
      if ($configParent -and !(Get-ChildItem -LiteralPath $configParent -Force)) { Remove-Item -LiteralPath $configParent }
    }
  }
}
