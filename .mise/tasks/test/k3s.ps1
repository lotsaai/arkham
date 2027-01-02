#MISE description="Prove native Windows kubeconfig substitution against k3s (cert, bearer, exec, multi-context)"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-containers.ps1"

$kubectl = (Get-Command kubectl.exe -CommandType Application -TotalCount 1).Source
$k3d = (Get-Command k3d.exe -CommandType Application -TotalCount 1).Source
$bin = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug').ProviderPath
$arkham = Join-Path $bin 'arkham.exe'
$prepare = (Resolve-Path -LiteralPath "$bin/examples/prepare-session.exe").ProviderPath
$versions = (& $k3d version | Out-String)
if ($LASTEXITCODE -ne 0 -or $versions -notmatch '(?m)^k3s version\s+(v[^\s]+)') {
  throw 'Could not read the k3s image version from native k3d.'
}
$image = "docker.io/rancher/k3s:$($Matches[1])"
$readySeconds = 600
if ($env:ARKHAM_K3S_READY_TIMEOUT -and
    (![int]::TryParse($env:ARKHAM_K3S_READY_TIMEOUT, [ref]$readySeconds) -or $readySeconds -lt 1)) {
  throw 'ARKHAM_K3S_READY_TIMEOUT must be a positive number of seconds.'
}

function Invoke-Kube([string]$Config, [string[]]$Arguments) {
  & $kubectl --kubeconfig $Config @Arguments
  if ($LASTEXITCODE -ne 0) { throw "kubectl $($Arguments[0]) failed (exit $LASTEXITCODE); see $scratch." }
}

function Wait-Kube([string]$Stage, [string[]]$Arguments) {
  $log = Join-Path $scratch "$Stage.log"
  do {
    & $kubectl --kubeconfig $cert @Arguments --request-timeout=5s *> $log
    if ($LASTEXITCODE -eq 0) { return }
    Start-Sleep -Seconds 2
  } while ([DateTime]::UtcNow -lt $readyDeadline)
  throw "k3s $Stage was not ready within ${readySeconds}s; see $log."
}

function Test-KubeLeg([string]$Name, [string]$Source, [string[]]$Contexts, [switch]$Discovered) {
  $ws = (New-Item -ItemType Directory -Path "$scratch/ws-$Name").FullName
  $config = (New-Item -ItemType Directory -Path "$ws/.config/arkham" -Force).FullName
  $state = Join-Path $scratch "state-$Name"
  & git.exe -C $ws init -q
  if ($LASTEXITCODE -ne 0) { throw "Could not initialize the $Name fixture workspace." }
  $workspace = if ($Discovered) { '[workspace]' } else {
    # TOML literal strings keep the Windows path's backslashes verbatim.
    "[[workspace.file_rewrite]]`nsource = '$Source'`ndest = '{home}/.kube/config'`nformat = 'kubeconfig'"
  }
  [IO.File]::WriteAllText("$config/config.toml", "$workspace`n")
  $env:KUBECONFIG = $Source
  $env:ARKHAM_STATE_DIR = $state
  Push-Location -LiteralPath $ws
  try {
    & $prepare $ws $state $env:ARKHAM_CA_FILE
    if ($LASTEXITCODE -ne 0) { throw "Could not prepare kubeconfig $Name (exit $LASTEXITCODE)." }
  } finally { Pop-Location }
  $decoyName = if ($Discovered) { 'kube-config' } else { '00-*' }
  $decoys = @(Get-ChildItem -LiteralPath "$state/files" -Filter $decoyName -File)
  if ($decoys.Count -ne 1 -or !(Test-Path -LiteralPath "$state/sandboxes/0/projects/0/decoys.toml")) {
    throw "No unique kubeconfig decoy and grant were generated for $Name."
  }
  $decoy = $decoys[0].FullName
  if ([IO.File]::ReadAllText($decoy) -match '(?m)^\s*(client-certificate-data|client-key-data|exec|auth-provider):') {
    throw "The $Name guest kubeconfig retained host authentication."
  }

  foreach ($ctx in $Contexts) {
    Invoke-Kube $Source @('--context', $ctx, 'get', 'nodes', '--request-timeout=30s')
  }
  $direct = @('--context', $Contexts[0], 'get', 'nodes', '--request-timeout=30s')
  & $kubectl --kubeconfig $decoy @direct *> "$scratch/$Name-decoy-direct.log"
  if ($LASTEXITCODE -eq 0) { throw "The $Name kubeconfig decoy worked without Arkham." }

  $stdout = Join-Path $scratch "$Name-serve.stdout.log"
  $stderr = Join-Path $scratch "$Name-serve.stderr.log"
  $proxy = Start-Process -FilePath $arkham -ArgumentList 'serve' -WorkingDirectory $ws `
    -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  try {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
      $log = (Get-Content -LiteralPath $stdout, $stderr -Raw) -join "`n"
      if ($log -match 'serving[^\r\n]*listen:\s*127\.0\.0\.1:(?<port>\d+)') { break }
      if ($proxy.WaitForExit(100) -or [DateTime]::UtcNow -ge $deadline) {
        throw "Arkham did not report serving for $Name; see $stdout and $stderr."
      }
    } while ($true)
    $proxyUrl = "http://127.0.0.1:$($Matches.port)"
    $proxied = Join-Path $scratch "$Name-proxied.yaml"
    Copy-Item -LiteralPath $decoy -Destination $proxied
    Invoke-Kube $proxied @('config', 'set-cluster', $cluster, "--proxy-url=$proxyUrl") | Out-Null
    foreach ($ctx in $Contexts) {
      Invoke-Kube $proxied @('config', 'use-context', $ctx) | Out-Null
      Invoke-Kube $proxied @('get', 'nodes', '--request-timeout=30s')
    }
  } finally {
    if (!$proxy.HasExited) { $proxy.Kill(); $proxy.WaitForExit() }
    $proxy.Dispose()
  }
}

$run = [guid]::NewGuid().ToString('N')
$scratch = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "arkham-k3s-$run")).FullName
$container = "arkham-k3s-$run"
$cert = Join-Path $scratch 'cert.yaml'
$saved = @{}
$envKeys = @('ARKHAM_CONFIG', 'ARKHAM_CA_FILE', 'ARKHAM_LISTEN', 'ARKHAM_STATE_DIR', 'KUBECONFIG', 'TALOSCONFIG',
  'FNOX_CONFIG_DIR', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'RUST_LOG')
$started = $passed = $false
try {
  foreach ($key in $envKeys) {
    $saved[$key] = [Environment]::GetEnvironmentVariable($key)
    [Environment]::SetEnvironmentVariable($key, $null)
  }
  $env:ARKHAM_CONFIG = "$scratch/global.toml"
  $env:ARKHAM_CA_FILE = "$scratch/ca.pem"
  $env:ARKHAM_LISTEN = '127.0.0.1:0'
  $env:TALOSCONFIG = "$scratch/no-talosconfig"
  $env:RUST_LOG = 'info'
  $env:FNOX_CONFIG_DIR = (New-Item -ItemType Directory -Path "$scratch/fnox").FullName
  $env:GIT_CONFIG_GLOBAL = "$scratch/gitconfig"
  $env:GIT_CONFIG_SYSTEM = "$scratch/gitconfig"
  [IO.File]::WriteAllText($env:GIT_CONFIG_GLOBAL, '')
  [IO.File]::WriteAllText($env:ARKHAM_CONFIG, "[workspace]`n")

  Invoke-ArkhamPrivilegedContainer @('create', '--name', $container, '--privileged', '-p', '127.0.0.1::6443',
    $image, 'server', '--tls-san=127.0.0.1', '--disable=traefik', '--write-kubeconfig-mode=600') | Out-Null
  $started = $true
  Invoke-ArkhamPrivilegedContainer @('start', $container) | Out-Null
  $binding = Invoke-ArkhamPrivilegedContainer @('port', $container, '6443/tcp')
  if ($binding -notmatch '^127\.0\.0\.1:(?<port>\d+)$') { throw "Unexpected k3s published port: $binding" }
  $server = "https://127.0.0.1:$($Matches.port)"
  $readyDeadline = [DateTime]::UtcNow.AddSeconds($readySeconds)
  for (;;) {
    try {
      $configLines = Invoke-ArkhamPrivilegedContainer @('exec', $container, 'cat', '/etc/rancher/k3s/k3s.yaml')
      break
    } catch {
      if ([DateTime]::UtcNow -ge $readyDeadline) { throw }
      Start-Sleep -Seconds 2
    }
  }
  [IO.File]::WriteAllLines($cert, [string[]]$configLines)
  $kube = Invoke-Kube $cert @('config', 'view', '--minify', '-o', 'json') | Out-String | ConvertFrom-Json
  $cluster = $kube.clusters[0].name
  $user = $kube.users[0].name
  $primary = $kube.'current-context'
  Invoke-Kube $cert @('config', 'set-cluster', $cluster, "--server=$server") | Out-Null
  Wait-Kube 'apiserver' @('get', '--raw=/readyz')
  # The API can be ready before kubelet registers the node.
  Wait-Kube 'node' @('wait', '--for=condition=Ready', 'nodes', '--all', '--timeout=5s')
  Wait-Kube 'coredns' @('wait', '--for=condition=Ready', 'pod', '-n', 'kube-system', '-l', 'k8s-app=kube-dns', '--timeout=5s')

  foreach ($name in 'arkham-test', 'arkham-b') {
    Invoke-Kube $cert @('create', 'serviceaccount', $name) | Out-Null
    Invoke-Kube $cert @('create', 'clusterrolebinding', $name, '--clusterrole=cluster-admin', "--serviceaccount=default:$name") | Out-Null
  }
  $token = Invoke-Kube $cert @('create', 'token', 'arkham-test', '--duration=3600s')
  $tokenB = Invoke-Kube $cert @('create', 'token', 'arkham-b', '--duration=3600s')
  $bearer = Join-Path $scratch 'bearer.yaml'
  $exec = Join-Path $scratch 'exec.yaml'
  $multi = Join-Path $scratch 'multi.yaml'
  Copy-Item -LiteralPath $cert -Destination $bearer
  Copy-Item -LiteralPath $cert -Destination $exec
  foreach ($path in $bearer, $exec) {
    foreach ($field in 'client-certificate-data', 'client-key-data') {
      Invoke-Kube $path @('config', 'unset', "users.$user.$field") | Out-Null
    }
  }
  Invoke-Kube $bearer @('config', 'set-credentials', $user, "--token=$token") | Out-Null
  Copy-Item -LiteralPath $bearer -Destination $multi
  Invoke-Kube $multi @('config', 'set-credentials', 'arkham-b', "--token=$tokenB") | Out-Null
  Invoke-Kube $multi @('config', 'set-context', 'arkham-b', "--cluster=$cluster", '--user=arkham-b') | Out-Null
  $shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe'
  $pluginData = Join-Path $scratch 'exec-credential.json'
  $credential = @{ apiVersion = 'client.authentication.k8s.io/v1'; kind = 'ExecCredential'; status = @{ token = $token } } | ConvertTo-Json -Compress
  [IO.File]::WriteAllText($pluginData, $credential)
  $plugin = "[Console]::WriteLine([IO.File]::ReadAllText('$($pluginData.Replace("'", "''"))'))"
  $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plugin))
  Invoke-Kube $exec @('config', 'set-credentials', $user, "--exec-command=$shell", '--exec-api-version=client.authentication.k8s.io/v1',
    '--exec-interactive-mode=Never', '--exec-arg=-NoProfile', '--exec-arg=-NonInteractive',
    '--exec-arg=-EncodedCommand', "--exec-arg=$encoded") | Out-Null

  Test-KubeLeg 'cert' $cert @($primary)
  Test-KubeLeg 'bearer' $bearer @($primary)
  Test-KubeLeg 'exec' $exec @($primary)
  Test-KubeLeg 'multi' $multi @($primary, 'arkham-b') -Discovered
  $passed = $true
  Write-Host 'k3s substitution proven: bearer, cert, exec, multi-context'
} finally {
  foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
  try {
    if ($started) {
      try {
        if (!$passed) {
          try { Invoke-ArkhamPrivilegedContainer @('logs', '--tail', '800', $container) | Write-Host }
          catch { Write-Warning $_ }
        }
      } finally { Invoke-ArkhamPrivilegedContainer @('rm', '-fv', $container) | Out-Null }
    }
  } finally {
    if ($passed) { Remove-Item -LiteralPath $scratch -Recurse -Force }
    else {
      Get-ChildItem -LiteralPath $scratch | Where-Object { $_.PSIsContainer -or $_.Extension -ne '.log' } |
        Remove-Item -Recurse -Force
      Write-Host "k3s diagnostics: $scratch"
    }
  }
}
