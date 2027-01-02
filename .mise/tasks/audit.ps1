#MISE description="Audit dependencies and reject stale advisory ignores"
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$ignored = & taplo.exe get --file-path .cargo/audit.toml --output-format json advisories.ignore
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$ignored = $ignored | ConvertFrom-Json
$lockFile = Join-Path (Get-Location) 'Cargo.lock'
& cargo.exe audit --file $lockFile
$auditStatus = $LASTEXITCODE

# cargo-audit omits ignored advisories from JSON. Use an empty local ignore list for the rescan.
$auditDir = Join-Path (Get-Location) "target/audit.$([Guid]::NewGuid())"
try {
  New-Item -ItemType Directory -Path "$auditDir/.cargo" -Force | Out-Null
  Set-Content -LiteralPath "$auditDir/.cargo/audit.toml" -Encoding Ascii -Value @('[advisories]', 'ignore = []')
  Push-Location -LiteralPath $auditDir
  try {
    $json = & cargo.exe audit --file $lockFile --json --no-fetch --no-yanked
    if ($LASTEXITCODE -gt 1) { exit $LASTEXITCODE }
  } finally {
    Pop-Location
  }

  $report = $json | ConvertFrom-Json
  if ($report.settings.ignore.Count -ne 0) { throw 'Unfiltered audit contains ignores' }
  $matched = @($report.vulnerabilities.list.advisory.id)
  foreach ($category in $report.warnings.PSObject.Properties) {
    $matched += @($category.Value.advisory.id)
  }
  $stale = @($ignored | Where-Object { $_ -cnotin $matched } | Sort-Object -Unique)
  if ($stale.Count -ne 0) {
    [Console]::Error.WriteLine("Stale audit ignores (remove from .cargo/audit.toml): $($stale -join ', ')")
    exit 1
  }
} finally {
  if (Test-Path -LiteralPath $auditDir) { Remove-Item -LiteralPath $auditDir -Recurse -Force }
}
exit $auditStatus
