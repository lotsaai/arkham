# Mise and its native Rust tools emit UTF-8 even when stdout is captured.
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)

function Assert-ArkhamSilentElevation {
  $policy = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name ConsentPromptBehaviorAdmin
  $whoami = Join-Path ([Environment]::SystemDirectory) 'whoami.exe'
  $groups = & $whoami /groups /fo csv /nh
  if ($LASTEXITCODE -ne 0 -or $policy -ne 0 -or !($groups -match '(?<![\d-])S-1-5-32-544(?![\d-])')) {
    throw 'Windows verification requires an elevated operator or a Windows administrator whose UAC policy already permits silent elevation. No elevation prompt was requested.'
  }
}

function ConvertTo-ArkhamPowerShellLiteral([string]$Value) {
  "'$($Value.Replace("'", "''"))'"
}

function ConvertTo-ArkhamOptionalEnv([string]$Value) {
  if ($Value -eq '') { return '$null' }
  ConvertTo-ArkhamPowerShellLiteral $Value
}

function Invoke-ArkhamVerificationTask([string[]]$TaskArgs) {
  $privileged = $TaskArgs[0] -in 'test:rust', 'verify:windows-launcher', 'verify:agent'
  $mise = (Get-Command mise.exe -CommandType Application -TotalCount 1).Source
  if (!$privileged) {
    & $mise run @TaskArgs | Out-Host
    return $LASTEXITCODE
  }

  $operator = [Security.Principal.WindowsIdentity]::GetCurrent()
  try {
    if ($operator.IsSystem) { throw 'Windows verification must run as the operator, not LocalSystem.' }
    $elevated = [Security.Principal.WindowsPrincipal]::new($operator).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)
  } finally {
    $operator.Dispose()
  }
  if ($elevated) {
    & $mise run @TaskArgs | Out-Host
    return $LASTEXITCODE
  }

  Assert-ArkhamSilentElevation
  $log = [IO.Path]::GetTempFileName()
  $process = $reader = $null
  try {
    $argv = ($TaskArgs | ForEach-Object { ConvertTo-ArkhamPowerShellLiteral $_ }) -join ' '
    $command = @"
[Console]::OutputEncoding = [Text.UTF8Encoding]::new(`$false)
`$env:ARKHAM_VERIFY_DRIVER_PACKAGE = $(ConvertTo-ArkhamOptionalEnv $env:ARKHAM_VERIFY_DRIVER_PACKAGE)
`$env:CARGO_BUILD_JOBS = $(ConvertTo-ArkhamOptionalEnv $env:CARGO_BUILD_JOBS)
& $(ConvertTo-ArkhamPowerShellLiteral $mise) run $argv *> $(ConvertTo-ArkhamPowerShellLiteral $log)
exit `$LASTEXITCODE
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    Write-Host "Running $($TaskArgs[0]) with administrator privileges."
    $process = Start-Process -FilePath (Join-Path $PSHOME 'pwsh.exe') -Verb RunAs -WindowStyle Hidden `
      -WorkingDirectory (Get-Location).ProviderPath -ArgumentList '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded `
      -PassThru
    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $reader = [IO.StreamReader]::new([IO.File]::Open($log, 'Open', 'Read', $share))
    do {
      $finished = $process.WaitForExit(200)
      $text = $reader.ReadToEnd()
      if ($text) { Write-Host -NoNewline $text }
    } until ($finished)
    $process.ExitCode
  } finally {
    if ($reader) { $reader.Dispose() }
    if ($process) { $process.Dispose() }
    Remove-Item -LiteralPath $log
  }
}
