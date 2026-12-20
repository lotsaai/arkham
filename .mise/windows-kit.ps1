function Get-ArkhamWindowsKit {
  $installedRoots = 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots'
  if (!(Test-Path -LiteralPath $installedRoots)) {
    throw 'Install matching Windows SDK and WDK releases before building Arkham for Windows.'
  }

  $root = Get-ItemPropertyValue -LiteralPath $installedRoots -Name 'KitsRoot10'
  $version = Get-ChildItem -LiteralPath (Join-Path $root 'Include') -Directory |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
    Sort-Object { [version]$_.Name } -Descending |
    Where-Object {
      (Test-Path -LiteralPath "$($_.FullName)/shared/ntdef.h" -PathType Leaf) -and
      (Test-Path -LiteralPath "$($_.FullName)/km/fwpsk.h" -PathType Leaf) -and
      (Test-Path -LiteralPath "$root/Lib/$($_.Name)/km/x64/fwpkclnt.lib" -PathType Leaf)
    } |
    Select-Object -First 1 -ExpandProperty Name
  if ($null -eq $version) {
    throw "No matching x64 Windows SDK and WDK found in '$root'."
  }
  [pscustomobject]@{ Root = $root; Version = $version }
}
