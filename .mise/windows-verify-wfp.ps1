function Invoke-ArkhamWfpHttp($Context, [string]$Endpoint, [string]$Label, [string]$Token, [bool]$Granted) {
  $work = $Context.Work
  $project = Join-Path $work $Label
  $null = New-Item -ItemType Directory -Path (Join-Path $project '.config/arkham')
  Invoke-LoggedProcess $git @('init', '-q') "$Label-init" $project
  $Context.Projects.Add($project)
  Set-Content -LiteralPath (Join-Path $project 'fnox.toml') -Encoding ascii -Value @"
[secrets.GITHUB_TOKEN]
default = "$Token"
"@
  $allow = if ($Granted) { $Endpoint } else { '127.0.0.1:1' }
  Set-Content -LiteralPath (Join-Path $project '.config/arkham/config.toml') -Encoding ascii -Value @"
[rules.github_token]
env = "GITHUB_TOKEN"
allow = ["http://$allow"]
registry = false
"@
  Invoke-LoggedProcess $exe @('agent', '--', $workload, '--verify-http', $Endpoint, "/$Label") $Label $project 20 -OutputDir $Work
  $output = [IO.File]::ReadAllText((Join-Path $Work "$Label-stdout.txt"))
  if ($output -notmatch '(?m)^env:([a-zA-Z0-9_.-]+)\r?$') { throw "${Label}: workload did not report a decoy." }
  $decoy = $Matches[1]
  if ($decoy.Length -ne $Token.Length -or $output.Contains($Token) -or
      $output -cnotmatch ('(?m)^http:' + [regex]::Escape("upstream saw: Bearer $decoy") + '\r?$')) {
    throw "${Label}: workload did not receive the redacted or unmodified response."
  }
  $expected = if ($Granted) { $Token } else { $decoy }
  $seen = [IO.File]::ReadAllText($wfpUpstream.Seen)
  if ($seen -cne "Bearer $expected") { throw "${Label}: upstream received the wrong header." }
  $seen.Replace($Token, '<fixture-real>') | Set-Content -LiteralPath (Join-Path $artifacts "$Label-upstream-seen.txt")
}

function Invoke-ArkhamWfpUdp([Net.IPAddress]$Address, [string]$Label) {
  $server = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($Address, 443))
  $client = [Net.Sockets.UdpClient]::new($Address.AddressFamily)
  try {
    $target = [Net.IPEndPoint]::new($Address, 443)
    $operatorProbe = [Text.Encoding]::ASCII.GetBytes('operator-udp-probe')
    $null = $client.Send($operatorProbe, $operatorProbe.Length, $target)
    $receive = $server.ReceiveAsync()
    if (!$receive.Wait(3000) -or [Text.Encoding]::ASCII.GetString($receive.Result.Buffer) -cne 'operator-udp-probe') {
      throw "${Label}: the operator could not send to the UDP fixture."
    }
    $receive = $server.ReceiveAsync()
    Invoke-LoggedProcess $exe @('agent', '--', $workload, '--verify-udp', $target.ToString(), '--blocked') $Label $workspace
    if ($receive.Wait(100)) { throw "${Label}: a confined UDP/443 packet reached the public-address fixture." }
  } finally {
    $server.Dispose()
    $client.Dispose()
  }
}

function Invoke-ArkhamWfpUdpSplice([Net.IPAddress]$Address, [string]$Label) {
  $server = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($Address, 0))
  $process = $null
  try {
    $receive = $server.ReceiveAsync()
    $target = $server.Client.LocalEndPoint.ToString()
    $process = Start-LoggedProcess $exe @('agent', '--', $workload, '--verify-udp', $target, '--echo') $Label $workspace $artifacts
    if (!$receive.Wait(5000)) { throw "${Label}: the confined datagram did not reach the non-QUIC port." }
    $received = $receive.Result
    if ([Text.Encoding]::ASCII.GetString($received.Buffer) -cne 'arkham-wfp-probe') {
      throw "${Label}: upstream received unexpected UDP bytes."
    }
    $null = $server.Send($received.Buffer, $received.Buffer.Length, $received.RemoteEndPoint)
    if (!$process.WaitForExit(3000) -or $process.ExitCode -ne 0) {
      throw "${Label}: the guest did not receive the unchanged datagram."
    }
  } finally {
    if ($process) {
      if (!$process.HasExited) { $process.Kill() }
      $process.Dispose()
    }
    $server.Dispose()
  }
}

function Mount-ArkhamWfpFixtureVolume($Context, [string]$Image) {
  $diskpartInput = Join-Path $Context.Stage 'volume-create.txt'
  if (Test-Path -LiteralPath $Image) { throw 'The disposable VHD already exists.' }
  Set-Content -LiteralPath $diskpartInput -Encoding ascii -Value "create vdisk file=`"$Image`" maximum=64 type=expandable"
  Invoke-LoggedProcess (Join-Path $system 'diskpart.exe') @('/s', $diskpartInput) 'volume-create' $Context.Stage
  $disks = @(Mount-DiskImage -ImagePath $Image -NoDriveLetter -PassThru | Get-Disk)
  if ($disks.Count -ne 1 -or $disks[0].IsBoot -or $disks[0].IsSystem -or $disks[0].PartitionStyle -ne 'RAW') {
    throw 'The mounted disposable VHD did not expose exactly one new blank disk.'
  }
  $disk = $disks[0]
  Initialize-Disk -InputObject $disk -PartitionStyle MBR
  $partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
  $volume = Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'ArkhamWfpTest' -Confirm:$false
  if (!$volume.DriveLetter) { throw 'The disposable NTFS volume has no drive letter.' }
  $filter = & (Join-Path $system 'fltmc.exe') instances -v "$($volume.DriveLetter):"
  if ($LASTEXITCODE -ne 0 -or !($filter -match '^\s*ArkhamWfp\s')) {
    throw 'The disposable NTFS volume has no Arkham minifilter instance.'
  }
}

function Invoke-ArkhamWfpFilesystemChecks($Context, $Upstream) {
  $ownerProject = Join-Path $Context.Work 'projection-owner'
  $readerProject = Join-Path $Context.Work 'projection-reader'
  $config = Join-Path $ownerProject '.config/arkham'
  $readerConfig = Join-Path $readerProject '.config/arkham'
  $null = New-Item -ItemType Directory -Path $config, $readerProject
  foreach ($project in $ownerProject, $readerProject) {
    Invoke-LoggedProcess $git @('init', '-q') "$(Split-Path -Leaf $project)-init" $project
    $Context.Projects.Add($project)
  }
  $protected = Join-Path $config 'fixture.txt'
  $linked = Join-Path $config 'linked-fixture.txt'
  $readerProtected = Join-Path $readerConfig 'reader-protected.txt'
  $alias = Join-Path $Context.Work 'protected-alias.txt'
  $ordinary = Join-Path $ownerProject 'ordinary.txt'
  $finish = Join-Path $Context.Work 'projection-finish'
  $image = Join-Path $Context.Stage 'unrelated-volume.vhd'
  [IO.File]::WriteAllText($protected, 'protected fixture')
  [IO.File]::WriteAllText($linked, 'linked fixture')
  $null = New-Item -ItemType HardLink -Path $alias -Target $linked
  [IO.File]::WriteAllText($ordinary, 'ordinary fixture')
  Set-Content -LiteralPath (Join-Path $ownerProject 'fnox.toml') -Encoding ascii -Value @"
[secrets.GITHUB_TOKEN]
default = "$real"
"@
  Set-Content -LiteralPath (Join-Path $config 'config.toml') -Encoding ascii -Value @"
[rules.github_token]
env = "GITHUB_TOKEN"
allow = ["http://$($Upstream.Endpoint)"]
registry = false
"@
  $holder = $null
  try {
    Mount-ArkhamWfpFixtureVolume $Context $image
    $holder = Start-LoggedProcess $exe @('agent', '--', $workload, '--verify-http-after', $finish, $Upstream.Endpoint, '/volume-detach', $protected) `
      'projection-holder' $ownerProject $Context.Work
    $output = Join-Path $Context.Work 'projection-holder-stdout.txt'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ((Get-Content -LiteralPath $output -Raw) -cnotmatch '(?m)^ready\r?$') {
      if ($holder.HasExited -or $clock.Elapsed.TotalSeconds -ge 20) {
        throw 'The owner of the protected fixture did not start.'
      }
      Start-Sleep -Milliseconds 50
    }
    $failures = [Collections.Generic.List[string]]::new()
    try {
      Invoke-LoggedProcess $exe @('agent', '--', $workload, '--verify-protected-open', $ordinary, $protected, $linked, $alias) `
        'project-empty-policy-denied' $readerProject 20 -OutputDir $Context.Work
    } catch {
      $failures.Add("Reader without its own configuration: $_")
    }
    $null = New-Item -ItemType Directory -Path $readerConfig
    [IO.File]::WriteAllText($readerProtected, 'reader fixture')
    try {
      Invoke-LoggedProcess $exe @('agent', '--', $workload, '--verify-protected-open', $ordinary, $readerProtected, $protected, $linked, $alias) `
        'project-original-denied' $readerProject 20 -OutputDir $Context.Work
    } catch {
      $failures.Add("Reader with its own configuration: $_")
    }
    if ($holder.HasExited -or [IO.File]::ReadAllText($protected) -cne 'protected fixture') {
      throw 'The owning workload stopped or the operator could not read its original fixture.'
    }
    if ($failures.Count -eq 0) {
      Write-Host 'PASS cross-workspace original and hard-link denial, with or without local rules; ordinary and operator reads intact.'
    }
    Dismount-DiskImage -ImagePath $image | Out-Null
    [IO.File]::WriteAllText($finish, '')
    if (!$holder.WaitForExit(15000) -or $holder.ExitCode -ne 0) {
      throw 'The running environment did not survive the unrelated volume detach.'
    }
    $response = [IO.File]::ReadAllText($output)
    if ($response -cnotmatch '(?m)^env:([a-zA-Z0-9_.-]+)\r?$') {
      throw 'The running environment did not report a credential decoy after the detach.'
    }
    $decoy = $Matches[1]
    if ($decoy -ceq $real -or [IO.File]::ReadAllText($Upstream.Seen) -cne "Bearer $real" -or
        $response -cnotmatch ('(?m)^http:' + [regex]::Escape("upstream saw: Bearer $decoy") + '\r?$')) {
      throw 'The running environment did not substitute and redact its connection after the unrelated volume detach.'
    }
    Write-Host 'PASS live WFP substitution after detaching an unrelated NTFS volume.'
    if ($failures.Count) {
      throw ($failures -join '; ')
    }
  } finally {
    try {
      if ($holder) {
        if (!$holder.HasExited) {
          [IO.File]::WriteAllText($finish, '')
          if (!$holder.WaitForExit(5000)) { $holder.Kill() }
        }
        $holder.Dispose()
      }
    } finally {
      if (Test-Path -LiteralPath $image) {
        if ((Get-DiskImage -ImagePath $image).Attached) {
          Dismount-DiskImage -ImagePath $image | Out-Null
        }
        Remove-Item -LiteralPath $image
      }
    }
  }
}

function Invoke-ArkhamWfpKernelChecks($Context) {
  $directory = (New-Item -ItemType Directory -Path (Join-Path $Context.Stage 'ipv6')).FullName
  $wfpUpstream = Start-ArkhamVerifyUpstream $directory -IPv6
  try {
    # Both projects dial the same eligible destination; each upstream request
    # must carry only that project's real token, never the other project's.
    $second = "fixture-$([Guid]::NewGuid().ToString('N'))"
    Invoke-ArkhamWfpHttp $Context $wfpUpstream.Endpoint 'ipv6-project-a' $real $true
    Invoke-ArkhamWfpHttp $Context $wfpUpstream.Endpoint 'ipv6-project-b' $second $true
    Invoke-ArkhamWfpHttp $Context $wfpUpstream.Endpoint 'ipv6-off-grant' $second $false
    $ipv6 = [Net.IPEndPoint]::Parse($wfpUpstream.Endpoint).Address
    $ipv4 = [Net.IPAddress]::Parse($Context.Ip)
    Invoke-ArkhamWfpUdpSplice $ipv6 'ipv6-udp'
    Invoke-ArkhamWfpUdpSplice $ipv4 'ipv4-udp'
    Invoke-ArkhamWfpUdp $ipv6 'ipv6-quic-block'
    Invoke-ArkhamWfpUdp $ipv4 'ipv4-quic-block'
  } finally {
    Stop-ArkhamVerifyUpstream $wfpUpstream
  }
}
