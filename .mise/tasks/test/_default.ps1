#MISE description="Run models, Rust tests, and all Windows integration tests"
#MISE dir="{{config_root}}"
#MISE raw_args=true

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-verification.ps1"

# Keep TLC's JVM and the Rust build out of the same Windows commit budget.
$failed = [Collections.Generic.List[string]]::new()
foreach ($task in 'test:rust', 'test:wfp', 'test:k3s', 'test:specs') {
  try {
    $invocation = switch ($task) {
      'test:rust' { @($task) + $args }
      'test:specs' { @('--force', $task) }
      default { @($task) }
    }
    if ((Invoke-ArkhamVerificationTask $invocation) -ne 0) { $failed.Add($task) }
  } catch {
    Write-Warning "${task}: $_"
    $failed.Add($task)
  }
}
if ($failed.Count) { throw "Windows tests failed: $($failed -join ', ')" }
