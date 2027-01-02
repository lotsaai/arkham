# Windows host commands always run through a native container CLI. The Linux
# engine runs only the upstream fixture containers, not Arkham or its clients.
function Get-ArkhamContainerCommand([switch]$Privileged) {
  $kind = if ($Privileged) { 'privileged' } else { 'compose' }
  if (!$script:ArkhamContainerCommands) { $script:ArkhamContainerCommands = @{} }
  if ($script:ArkhamContainerCommands.ContainsKey($kind)) { return $script:ArkhamContainerCommands[$kind] }

  $prefix = @()
  $engine = Get-Command docker.exe -CommandType Application -TotalCount 1 -ErrorAction SilentlyContinue
  if (!$engine) {
    $engine = Get-Command podman.exe -CommandType Application -TotalCount 1 -ErrorAction SilentlyContinue
    if (!$engine) { throw 'Windows container integration tests require a native Docker or Podman CLI and a Linux container engine.' }
    $machines = & $engine.Source machine list --format json
    if ($LASTEXITCODE -ne 0) { throw 'Could not list Podman machines.' }
    $machine = @($machines | ConvertFrom-Json | Where-Object Default)
    if ($machine.Count -eq 1 -and !$machine[0].Running -and !$machine[0].Starting) {
      & $engine.Source machine start $machine[0].Name | Out-Host
      if ($LASTEXITCODE -ne 0) { throw 'Could not start the existing Podman machine for Linux fixture containers.' }
    }
    # The native CLI can select the existing root connection without changing
    # the machine default. Compose uses the default Windows API pipe instead.
    if ($Privileged -and $machine.Count -eq 1) {
      $prefix = @('--connection', "$($machine[0].Name)-root")
    }
  }

  $server = & $engine.Source @prefix version --format '{{.Server.Os}}'
  if ($LASTEXITCODE -ne 0 -or $server -cne 'linux') {
    throw 'Windows container integration tests require a reachable Linux container engine.'
  }
  $script:ArkhamContainerCommands[$kind] = @{ File = $engine.Source; Prefix = $prefix }
  $script:ArkhamContainerCommands[$kind]
}

function Invoke-ArkhamContainer([string[]]$Arguments, [switch]$Privileged) {
  $command = Get-ArkhamContainerCommand -Privileged:$Privileged
  $prefix = $command.Prefix
  & $command.File @prefix @Arguments
  if ($LASTEXITCODE -ne 0) { throw "Container command '$($Arguments[0])' exited with code $LASTEXITCODE." }
}

function Invoke-ArkhamPrivilegedContainer([string[]]$Arguments) {
  Invoke-ArkhamContainer $Arguments -Privileged
}
