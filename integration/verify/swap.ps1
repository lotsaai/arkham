. "$PSScriptRoot/lib.ps1"

function New-VerifyUpstreamCertificate {
  # Generate a fresh localhost certificate without installing it in a trust store.
  $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
  try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
      'CN=localhost', $key, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $san.AddDnsName('localhost')
    $request.CertificateExtensions.Add($san.Build())
    $request.CertificateExtensions.Add(
      [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $now = [DateTimeOffset]::UtcNow
    $certificate = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(1))
    try {
      $certPath = Join-Path $work 'upstream.crt'
      $keyPath = Join-Path $work 'upstream.key'
      [IO.File]::WriteAllText($certPath, $certificate.ExportCertificatePem() + "`n")
      [IO.File]::WriteAllText($keyPath, $key.ExportPkcs8PrivateKeyPem() + "`n")
      @{ Certificate = $certPath; Key = $keyPath }
    } finally { $certificate.Dispose() }
  } finally { $key.Dispose() }
}

function Start-VerifyUpstream([string]$Role, [hashtable]$Tls) {
  $python = (Get-Command python.exe -CommandType Application -TotalCount 1).Source
  $seen = Join-Path $work "$Role-seen.txt"
  $log = "$Role-upstream.log"
  $environment = @{
    SEEN_PATH = $seen; UPSTREAM_HOST = '127.0.0.1'; UPSTREAM_PORT = '0'
    CERT = $Tls.Certificate; KEY = $Tls.Key
  }
  $process = Start-VerifyProcess $python @('-I', '-u', (Join-Path $verify 'upstream.py')) $log "$Role-upstream-stderr.log" -Overrides $environment
  $processes.Add($process)

  $timer = [Diagnostics.Stopwatch]::StartNew()
  do {
    if ($process.HasExited) { throw "verify fail: upstream $Role exited with $($process.ExitCode); see $artifacts" }
    $text = Get-Content -LiteralPath (Join-Path $artifacts $log) -Raw
    if ($text -cmatch '(?m)^upstream ready ([1-9]\d*)\r?$') {
      return @{ Process = $process; Port = [int]$Matches[1]; Seen = $seen }
    }
    Start-Sleep -Milliseconds 100
  } while ($timer.Elapsed.TotalSeconds -lt 10)
  throw "verify fail: upstream $Role was not ready; see $artifacts"
}

function Start-VerifyProxy {
  $process = Start-VerifyProcess $arkham @('serve', '--config', 'arkham.toml') 'proxy.log' 'proxy-stderr.log' 'info'
  $processes.Add($process)
  $timer = [Diagnostics.Stopwatch]::StartNew()
  do {
    foreach ($log in 'proxy.log', 'proxy-stderr.log') {
      $text = Get-Content -LiteralPath (Join-Path $artifacts $log) -Raw
      if ($text -cmatch '(?m)serving.*listen:\s*127\.0\.0\.1:(\d+)') {
        return "http://127.0.0.1:$($Matches[1])"
      }
    }
    if ($process.HasExited) { throw "verify fail: proxy exited with $($process.ExitCode); see $artifacts" }
    Start-Sleep -Milliseconds 100
  } while ($timer.Elapsed.TotalSeconds -lt 5)
  throw "verify fail: proxy was not ready; see $artifacts"
}

function Write-VerifySwapConfig([string]$Value, [string]$Url, [switch]$Tls) {
  $config = @"
[proxy]
listen = "127.0.0.1:0"
ca_file = "ca.pem"

[rules.demo]
env = "DEMO_TOKEN"
value = "$Value"
allow = ["$Url"]
"@
  if ($Tls) {
    $config += "`n`n[rules.demo.tls.`"$Url`"]`nroot_cert = `"upstream.crt`""
  }
  Set-Content -LiteralPath (Join-Path $work 'arkham.toml') -Value $config
}

function Invoke-VerifyCurl([string]$Proxy, [string]$Url, [string]$Decoy, [string]$Tag, [switch]$Trusted) {
  $curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'
  $argv = @('-q', '-sS', '--max-time', '5', '--noproxy', '', '-x', $Proxy, "$Url/", '-H', "Authorization: Bearer $Decoy")
  if ($Url.StartsWith('https:')) { $argv += '--ssl-no-revoke' } # Offline, ephemeral roots have no revocation service.
  if ($Trusted) { $argv += @('--cacert', 'ca.crt') }
  Invoke-VerifyProcess $curl $argv "$Tag-body.txt" "$Tag-stderr.txt" "$Tag-exit.txt"
}

function Read-VerifyUpstream([hashtable]$Upstream, [string]$Artifact) {
  $seen = [IO.File]::ReadAllText($Upstream.Seen)
  Set-Content -LiteralPath (Join-Path $artifacts $Artifact) -Value $seen -NoNewline
  $seen
}

function Get-VerifySwapValues {
  Assert-Verify 'fake exits 0' ((Invoke-VerifyCli @('fake', 'DEMO_TOKEN')) -eq 0)
  $decoy = Read-VerifyArtifact 'stdout.txt'
  @{ Decoy = $decoy; Real = 'real-secret-'.PadRight($decoy.Length, 'x').Substring(0, $decoy.Length) }
}
