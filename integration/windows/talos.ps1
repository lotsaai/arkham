function Invoke-ArkhamTalosProcess {
  param([string]$File, [string[]]$Arguments, [string]$Directory, [string]$Log, [int]$Seconds = 90)

  # Start-Process joins ArgumentList; the fixture arguments contain no literal quotes.
  $quoted = ($Arguments | ForEach-Object { '"{0}"' -f $_ }) -join ' '
  $process = Start-Process -FilePath $File -ArgumentList $quoted -WorkingDirectory $Directory `
    -NoNewWindow -PassThru -RedirectStandardOutput "$Log.out" -RedirectStandardError "$Log.err"
  try {
    if (!$process.WaitForExit($Seconds * 1000)) {
      $process.Kill($true)
      $process.WaitForExit()
      return $null
    }
    return $process.ExitCode
  } finally { $process.Dispose() }
}

function Invoke-ArkhamTalosRequired {
  param([string]$File, [string[]]$Arguments, [string]$Directory, [string]$Log, [int]$Seconds = 90)
  $status = Invoke-ArkhamTalosProcess $File $Arguments $Directory $Log $Seconds
  if ($null -eq $status -or $status -ne 0) { throw "$([IO.Path]::GetFileName($File)) failed or timed out; see $Log.out and $Log.err." }
}

function Start-ArkhamTalosNode {
  param($Context, [string]$Talos, [string]$Name, [string]$Address, [string]$Subnet, [string]$Image,
    [string]$Run, [string]$Scratch, $Containers, $Networks)

  $directory = (New-Item -ItemType Directory -Path (Join-Path $Scratch $Name)).FullName
  $config = Join-Path $directory 'talosconfig'
  $artifact = Join-Path $Context.Artifacts "talos-$Name"
  $patch = Join-Path $directory 'san.json'
  $san = @{ machine = @{ certSANs = @([string]$Context.Ip) } } | ConvertTo-Json -Depth 5 -Compress
  [IO.File]::WriteAllText($patch, $san)
  Invoke-ArkhamTalosRequired $Talos @('gen', 'config', $Name, "https://${Address}:6443", '--output', $directory,
    '--output-types=controlplane,talosconfig', '--with-docs=false', '--with-examples=false', '--with-cluster-discovery=false',
    '--config-patch-control-plane', "@$patch") $directory "$artifact-generate"

  # Match Talos's Docker provisioner: a privileged container with the
  # generated machine config in USERDATA and disposable runtime storage.
  $envFile = Join-Path $directory 'machine.env'
  $userData = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $directory 'controlplane.yaml')))
  [IO.File]::WriteAllText($envFile, "PLATFORM=container`nTALOSSKU=1CPU-2048RAM`nUSERDATA=$userData`n")
  $node = "arkham-talos-$Name-$Run"
  $network = "$node-net"
  Invoke-ArkhamPrivilegedContainer @('network', 'create', '--subnet', $Subnet, $network) | Out-Null
  $Networks.Add($network)
  try {
    Invoke-ArkhamPrivilegedContainer @('create', '--name', $node, '--hostname', $node, '--network', $network, '--ip', $Address,
      '--privileged', '--security-opt=seccomp=unconfined', '--cpus=1', '--memory=2g', '--read-only',
      '--tmpfs=/run', '--tmpfs=/system', '--tmpfs=/tmp', '-v', '/var', '-v', '/system/state', '-v', '/opt',
      '--env-file', $envFile, '-p', '127.0.0.1::50000', $Image) | Out-Null
    $Containers.Add($node)
  } finally { Remove-Item -LiteralPath $envFile -Force }
  Invoke-ArkhamPrivilegedContainer @('start', $node) | Out-Null
  $binding = Invoke-ArkhamPrivilegedContainer @('port', $node, '50000/tcp')
  if ($binding -notmatch '^127\.0\.0\.1:(?<port>\d+)$') { throw "Unexpected Talos published port: $binding" }
  $port = Start-ArkhamVerifyForwarder $Context ([int]$Matches.port)
  $endpoint = "$($Context.Ip):$port"
  Invoke-ArkhamTalosRequired $Talos @('--talosconfig', $config, 'config', 'endpoint', $endpoint) $directory "$artifact-endpoint"
  Invoke-ArkhamTalosRequired $Talos @('--talosconfig', $config, 'config', 'node', $Address) $directory "$artifact-node"

  $deadline = [DateTime]::UtcNow.AddSeconds(180)
  do {
    $status = Invoke-ArkhamTalosProcess $Talos @('--talosconfig', $config, 'version') $directory "$artifact-direct" 10
    if ($null -ne $status -and $status -eq 0) { break }
    if ([DateTime]::UtcNow -ge $deadline) { throw "Talos $Name did not serve the native client; see $artifact-direct.err." }
    Start-Sleep -Seconds 2
  } while ($true)
  if ([IO.File]::ReadAllText("$artifact-direct.out") -notmatch "(?m)^\s*NODE:\s+$([regex]::Escape($Address))\s*$") {
    throw "The real Talos $Name config did not reach node $Address."
  }
  Invoke-ArkhamTalosRequired $Talos @('--talosconfig', $config, 'bootstrap') $directory "$artifact-bootstrap"
  [pscustomobject]@{ Name = $Name; Config = $config; Address = $Address; Endpoint = $endpoint }
}

function Invoke-ArkhamWindowsTalos($Context) {
  $run = [guid]::NewGuid().ToString('N').Substring(0, 10)
  $scratch = (New-Item -ItemType Directory -Path (Join-Path $Context.Work "talos-$run")).FullName
  $containers = [Collections.Generic.List[string]]::new()
  $networks = [Collections.Generic.List[string]]::new()
  $saved = @{}
  $passed = $false
  try {
    # The same published endpoint must work with real credentials outside
    # the job and with decoys only inside it; never use an ambient proxy.
    foreach ($key in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'GRPC_PROXY_EXP') {
      $saved[$key] = [Environment]::GetEnvironmentVariable($key)
      [Environment]::SetEnvironmentVariable($key, $null)
    }
    $version = if ($env:ARKHAM_TALOS_VERSION) { $env:ARKHAM_TALOS_VERSION } else { 'v1.14.4' }
    $image = "ghcr.io/siderolabs/talos:$version"
    $baseUrl = "https://github.com/siderolabs/talos/releases/download/$version"
    $binary = 'talosctl-windows-amd64.exe'
    $talos = Join-Path $scratch $binary
    $checksum = Join-Path $scratch 'sha256sum.txt'
    Invoke-WebRequest -Uri "$baseUrl/$binary" -OutFile $talos
    Invoke-WebRequest -Uri "$baseUrl/sha256sum.txt" -OutFile $checksum
    $entry = [regex]::Matches([IO.File]::ReadAllText($checksum), "(?m)^([a-fA-F0-9]{64})\s+\*?$([regex]::Escape($binary))\r?$")
    if ($entry.Count -ne 1 -or (Get-FileHash -LiteralPath $talos -Algorithm SHA256).Hash -ne $entry[0].Groups[1].Value) {
      throw 'The native Talos client did not match its release checksum.'
    }

    $prod = Start-ArkhamTalosNode $Context $talos 'prod' '172.31.10.2' '172.31.10.0/24' $image $run $scratch $containers $networks
    $staging = Start-ArkhamTalosNode $Context $talos 'staging' '172.31.11.2' '172.31.11.0/24' $image $run $scratch $containers $networks
    $ws = (New-Item -ItemType Directory -Path (Join-Path $scratch 'workspace')).FullName
    $project = (New-Item -ItemType Directory -Path "$ws/.config/arkham" -Force).FullName
    & git.exe -C $ws init -q
    if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the Talos fixture workspace.' }
    $Context.Projects.Add($ws)
    $merged = Join-Path $ws 'talosconfig'
    Copy-Item -LiteralPath $prod.Config -Destination $merged
    $artifact = Join-Path $Context.Artifacts 'talos'
    Invoke-ArkhamTalosRequired $talos @('--talosconfig', $merged, 'config', 'merge', $staging.Config) $ws "$artifact-merge"
    Invoke-ArkhamTalosRequired $talos @('--talosconfig', $merged, 'config', 'context', $prod.Name) $ws "$artifact-primary"
    $original = [IO.File]::ReadAllText($merged)
    [IO.File]::WriteAllText((Join-Path $project 'config.toml'), @"
[[workspace.file_rewrite]]
source = 'talosconfig'
dest = '$merged'
format = 'talos'
"@)

    # Read the exact projected config from a confined process, then use its
    # bytes in the unconfined negative control against the very same endpoint.
    $inspect = Join-Path $scratch 'projected'
    $projected = Join-Path $ws 'projected.yaml'
    Invoke-ArkhamTalosRequired $Context.Exe @('agent', '--', $Context.Workload, '--verify-copy',
      'talosconfig', 'projected.yaml') $ws $inspect
    $decoy = [IO.File]::ReadAllText($projected)
    if ($decoy -notmatch '(?m)^context:\s+prod\s*$') { throw 'The Talos decoy did not preserve the active primary context.' }
    foreach ($node in $prod, $staging) {
      if (!$decoy.Contains($node.Endpoint) -or !$decoy.Contains($node.Address) -or
          $decoy -notmatch "(?m)^\s+$($node.Name):\s*$") { throw "The projected Talos config lost $($node.Name)." }
    }
    $credentials = [regex]::Matches($original, '(?m)^\s*(?:ca|crt|key):\s*["'']?([A-Za-z0-9+/=]{41,})')
    if ($credentials.Count -ne 6) { throw 'The real Talos config did not contain both complete client identities.' }
    foreach ($credential in $credentials) {
      if ($decoy.Contains($credential.Groups[1].Value)) { throw 'The projected Talos config retained real client material.' }
    }
    $rejected = Invoke-ArkhamTalosProcess $talos @('--talosconfig', $projected, '--context', $prod.Name, 'version') `
      $scratch "$artifact-decoy-direct" 20
    if ($null -eq $rejected -or $rejected -eq 0 -or
        [IO.File]::ReadAllText("$artifact-decoy-direct.err") -notmatch '(?i)x509|tls:|authentication handshake') {
      throw 'The primary Talos decoy did not fail with a TLS authentication error outside WFP.'
    }

    $explicitLog = "$artifact-wfp-explicit"
    Invoke-ArkhamTalosRequired $Context.Exe @('agent', '--', $talos, '--talosconfig', $merged,
      '--context', $prod.Name, 'version') $ws $explicitLog

    # Switch in a writable copy inside one confined job. The following native
    # client chooses its node and endpoint from that copy, without overrides.
    $switchedLog = "$artifact-wfp-switched"
    Invoke-ArkhamTalosRequired $Context.Exe @('agent', '--', $Context.Workload, '--verify-talos-switch',
      $talos, $staging.Name) $ws $switchedLog
    foreach ($proof in @(@($explicitLog, $prod), @($switchedLog, $staging))) {
      if ([IO.File]::ReadAllText("$($proof[0]).out") -notmatch "(?m)^\s*NODE:\s+$([regex]::Escape($proof[1].Address))\s*$") {
        throw "WFP Talos proof did not reach $($proof[1].Address); see $($proof[0]).out."
      }
    }
    if ([IO.File]::ReadAllText($merged) -cne $original) { throw 'Switching the Talos context altered the real config.' }
    $passed = $true
    Write-Host 'talosctl substitution proven: explicit prod and switched staging through WFP'
  } finally {
    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
    $cleanup = [Collections.Generic.List[string]]::new()
    foreach ($node in $containers) {
      if (!$passed) {
        try { Invoke-ArkhamPrivilegedContainer @('logs', '--tail', '100', $node) | Set-Content -LiteralPath "$($Context.Artifacts)/$node.log" }
        catch { Write-Warning $_ }
      }
      # Match the Talos Docker provisioner: let machined stop its nested
      # runtimes and unmount files before forcibly removing the node.
      try { Invoke-ArkhamPrivilegedContainer @('stop', '--time', '30', $node) | Out-Null }
      catch { Write-Warning "Talos node $node did not stop cleanly: $_" }
      try { Invoke-ArkhamPrivilegedContainer @('rm', '-fv', $node) | Out-Null }
      catch { $cleanup.Add($_.ToString()) }
    }
    foreach ($network in $networks) {
      try { Invoke-ArkhamPrivilegedContainer @('network', 'rm', $network) | Out-Null }
      catch { $cleanup.Add($_.ToString()) }
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
    if ($cleanup.Count) { throw "Could not clean up Talos fixtures: $($cleanup -join '; ')" }
  }
}
