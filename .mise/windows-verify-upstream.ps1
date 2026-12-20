function Start-ArkhamVerifyUpstream([string]$Work, [switch]$IPv6) {
  # Deprecated 6to4 addresses confined to Windows' loopback interface. They
  # exercise WFP's public-address path without an external route.
  $family, $loop, $ip, $bits, $onLink = if ($IPv6) { 'IPv6', '::1', '2002:c058:63fe::1', 128, '::' }
    else { 'IPv4', '127.0.0.1', '192.88.99.254', 32, '0.0.0.0' }
  $loopback = Get-NetIPAddress -AddressFamily $family -IPAddress $loop -PolicyStore ActiveStore
  $interface = Get-NetIPInterface -AddressFamily $family -InterfaceIndex $loopback.InterfaceIndex
  if ($interface.Dhcp -ne 'Disabled' -or
      (Get-NetIPAddress -AddressFamily $family -IPAddress $ip -ErrorAction SilentlyContinue) -or
      (Get-NetRoute -AddressFamily $family -DestinationPrefix "$ip/$bits" -ErrorAction SilentlyContinue)) {
    throw 'The Windows upstream fixture requires an unused address on the non-DHCP loopback interface.'
  }
  $python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
  $seen = Join-Path $Work 'upstream-seen.txt'
  $address = $process = $diagnostics = $null
  try {
    $address = New-NetIPAddress -IPAddress $ip -PrefixLength $bits -InterfaceIndex $loopback.InterfaceIndex `
      -PolicyStore ActiveStore -SkipAsSource $true
    $route = Find-NetRoute -RemoteIPAddress $ip | Where-Object { $_.DestinationPrefix }
    if ($route.DestinationPrefix -ne "$ip/$bits" -or $route.InterfaceIndex -ne $loopback.InterfaceIndex -or
        $route.NextHop -cne $onLink) {
      throw 'The fixture address does not resolve to the local-only Windows loopback route.'
    }
    $start = [Diagnostics.ProcessStartInfo]::new($python)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.ArgumentList.Add('-I')
    $start.ArgumentList.Add((Resolve-Path -LiteralPath 'integration/verify/upstream.py').ProviderPath)
    $start.Environment['UPSTREAM_HOST'] = $ip
    $start.Environment['UPSTREAM_PORT'] = '0'
    $start.Environment['SEEN_PATH'] = $seen
    foreach ($name in 'CERT', 'KEY') { $null = $start.Environment.Remove($name) }
    $process = [Diagnostics.Process]::Start($start)
    $diagnostics = $process.StandardError.ReadToEndAsync()
    $ready = $process.StandardOutput.ReadLineAsync()
    if (!$ready.Wait(8000) -or $ready.Result -notmatch '^upstream ready (?<port>[0-9]+)$') {
      if ($process.HasExited) { throw "The local HTTP fixture exited: $($diagnostics.Result)" }
      throw 'The local HTTP fixture did not announce its port.'
    }
    [pscustomobject]@{
      Endpoint = [Net.IPEndPoint]::new([Net.IPAddress]::Parse($ip), [int]$Matches.port).ToString()
      Seen = $seen
      Address = $address
      Process = $process
    }
  } catch {
    Stop-ArkhamVerifyUpstream ([pscustomobject]@{ Address = $address; Process = $process })
    throw
  }
}

function Start-ArkhamVerifyForwarder($Context, [int]$BackendPort, [int]$GuestPort = 0, [string]$Witness) {
  $python = (Get-Command python.exe -CommandType Application -TotalCount 1).Source
  $start = [Diagnostics.ProcessStartInfo]::new($python)
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  foreach ($argument in '-I', (Resolve-Path -LiteralPath 'integration/verify/forward.py').Path,
      $Context.Ip, "$GuestPort", "$BackendPort") {
    $start.ArgumentList.Add($argument)
  }
  if ($PSBoundParameters.ContainsKey('Witness')) {
    if (![IO.Path]::IsPathFullyQualified($Witness) -or $Context.DaemonPid -le 0) {
      throw 'The forwarder witness requires an absolute file path and a running daemon PID.'
    }
    $start.ArgumentList.Add([string]$Context.DaemonPid)
    $start.ArgumentList.Add($Witness)
  }
  $process = [Diagnostics.Process]::Start($start)
  $Context.Forwarders.Add($process)
  $errors = $process.StandardError.ReadToEndAsync()
  $ready = $process.StandardOutput.ReadLineAsync()
  if (!$ready.Wait(8000) -or $ready.Result -notmatch '^[1-9][0-9]*$') {
    if ($process.HasExited) { throw "Fixture forwarding to port $BackendPort failed: $($errors.Result)" }
    throw "Fixture forwarding to port $BackendPort did not announce a port."
  }
  [int]$ready.Result
}

function Stop-ArkhamVerifyForwarders($Context) {
  $failures = foreach ($process in $Context.Forwarders) {
    try {
      if (!$process.HasExited) { $process.Kill() }
      if (!$process.WaitForExit(3000)) { throw "Fixture forwarder $($process.Id) did not exit." }
    } catch {
      $_
    } finally {
      $process.Dispose()
    }
  }
  if ($failures) { throw ($failures -join '; ') }
}

function Stop-ArkhamVerifyUpstream($Upstream) {
  try {
    if ($Upstream.Process) {
      try {
        if (!$Upstream.Process.HasExited) { $Upstream.Process.Kill() }
        if (!$Upstream.Process.WaitForExit(3000)) { throw 'The local upstream fixture did not exit.' }
      } finally { $Upstream.Process.Dispose() }
    }
  } finally {
    if ($Upstream.Address) { Remove-NetIPAddress -InputObject $Upstream.Address -Confirm:$false }
  }
}
