#MISE description="Install a specific test-signed Arkham package from an already-elevated Windows session"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"
#MISE raw_args=true

param(
  [Parameter(Mandatory)][string]$PackageDirectory,
  [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{40}$')][string]$Thumbprint
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-verify-installation.ps1"
$user = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
  if ($user.IsSystem -or ![Security.Principal.WindowsPrincipal]::new($user).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Test installation requires an already-elevated Windows administrator.'
  }
} finally { $user.Dispose() }

$systemDirectory = [Environment]::SystemDirectory
$driverStore = & (Join-Path $systemDirectory 'pnputil.exe') /enum-drivers
if ($LASTEXITCODE -ne 0) { throw 'Could not enumerate the Windows driver store.' }
$destination = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Arkham'
if ((Test-Path -LiteralPath $destination) -or (Get-Service -Name Arkham -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\ArkhamWfp') -or
    ($driverStore -match '(?i):\s*arkham-wfp\.inf\s*$')) {
  throw 'An Arkham installation already exists; refusing to overwrite it.'
}

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$driverPackage = Get-ArkhamVerifyDriverPackage $package
$catalog = Join-Path $package 'arkham-wfp.cat'
$certificate = Join-Path $package 'arkham-driver-test.cer'
$cert = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($certificate)
try {
  if ($cert.Thumbprint -ine $Thumbprint -or $cert.Subject -cne 'CN=Arkham Driver Test' -or $cert.HasPrivateKey) {
    throw 'The package certificate is not the requested Arkham driver test certificate.'
  }
  if ($driverPackage.CatalogSignerThumbprint -ine $Thumbprint) {
    throw 'The package catalog is not signed by the requested certificate.'
  }
} finally { $cert.Dispose() }

$exe = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug/arkham.exe').Path
$driver = Join-Path $package 'arkham-wfp.sys'
$inf = Join-Path $package 'arkham-wfp.inf'
$files = @($exe, $driver, $inf, $catalog)
foreach ($path in $files) {
  if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Installation input not found: $path" }
}

$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$imported = [System.Collections.Generic.List[string]]::new()
try {
  foreach ($store in 'Root', 'TrustedPublisher') {
    $location = "Cert:\LocalMachine\$store"
    $entry = Join-Path $location $Thumbprint
    if (!(Test-Path -LiteralPath $entry)) {
      $null = Import-Certificate -FilePath $certificate -CertStoreLocation $location
      $imported.Add($entry)
    }
  }
  if ((Get-AuthenticodeSignature -LiteralPath $catalog).Status -ne 'Valid') {
    throw 'Windows did not accept the catalog signature after importing the test certificate.'
  }

  $null = New-Item -ItemType Directory -Path $destination
  $acl = [Security.AccessControl.DirectorySecurity]::new()
  $acl.SetOwner($admins)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in $admins, $system, $users) {
    $rights = if ($sid -eq $users) { 'ReadAndExecute' } else { 'FullControl' }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      $sid, $rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
  }
  Set-Acl -LiteralPath $destination -AclObject $acl
  foreach ($path in $files) {
    $name = [IO.Path]::GetFileName($path)
    $installed = Join-Path $destination $name
    $expectedHash = if ($path -eq $exe) { (Get-FileHash -LiteralPath $exe).Hash } else { $driverPackage.FileHashes[$name] }
    Copy-Item -LiteralPath $path -Destination $installed
    $fileAcl = Get-Acl -LiteralPath $installed
    $fileAcl.SetOwner($admins)
    Set-Acl -LiteralPath $installed -AclObject $fileAcl
    if ($expectedHash -cne (Get-FileHash -LiteralPath $installed).Hash) {
      throw "Installed file does not match its source: $installed"
    }
  }

  & (Join-Path $destination 'arkham.exe') daemon install
  if ($LASTEXITCODE -ne 0) { throw "Arkham installer failed (exit $LASTEXITCODE)." }
  $hostService = Get-Service -Name Arkham
  & (Join-Path $systemDirectory 'sc.exe') query ArkhamWfp
  if ($LASTEXITCODE -ne 0) { throw 'SCM did not report the installed Arkham WFP driver.' }
  Write-Host "Arkham installed at $destination. SCM: $($hostService.Name)=$($hostService.Status)."
} finally {
  # SetupAPI and the installer needed trust while installing. Do not leave a
  # local test root or publisher trusted across other work on the machine.
  foreach ($entry in $imported) { Remove-Item -LiteralPath $entry }
}
