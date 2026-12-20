#MISE description="Run the full native Windows verification suite, including Linux container fixtures"
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-verification.ps1"

$failed = [Collections.Generic.List[string]]::new()
foreach ($task in 'check', 'test', 'verify:windows-daemon', 'verify:windows-launcher', 'verify:windows-cli') {
  try {
    $invocation = if ($task -eq 'test') { @('--force', $task) } else { @($task) }
    if ((Invoke-ArkhamVerificationTask $invocation) -ne 0) { $failed.Add($task) }
  } catch {
    Write-Warning "${task}: $_"
    $failed.Add($task)
  }
}
if ($failed.Count) { throw "Windows verification failed: $($failed -join ', ')" }
