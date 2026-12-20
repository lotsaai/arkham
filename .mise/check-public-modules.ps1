$ErrorActionPreference = 'Stop'
$failed = $false
foreach ($path in $args) {
  $previous = ''
  $lineNumber = 0
  foreach ($line in Get-Content -LiteralPath $path) {
    $lineNumber++
    if ($line -cmatch '^\s*pub mod ' -and $previous -cnotmatch '^\s*//([^/!]|$)') {
      Write-Output "${path}:${lineNumber}: pub mod without a justification comment"
      $failed = $true
    }
    $previous = $line
  }
}
if ($failed) { exit 1 }
