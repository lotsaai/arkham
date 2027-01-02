#MISE description="Create a test-signed Windows driver package without installing it or trusting the certificate"
#MISE depends=["build:debug"]
#MISE dir="{{config_root}}"
#MISE raw_args=true

param([Parameter(Mandatory)][string]$PackageDirectory)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/../../windows-kit.ps1"
. "$PSScriptRoot/../../windows-verify-installation.ps1"
$kit = Get-ArkhamWindowsKit
$signtool = Join-Path $kit.Root "bin/$($kit.Version)/x64/signtool.exe"
if (!(Test-Path -LiteralPath $signtool -PathType Leaf)) {
  throw "SignTool is missing from Windows Kit $($kit.Version)."
}
if (Test-Path -LiteralPath $PackageDirectory) {
  throw 'The test package output directory must not already exist.'
}

# Create the key in memory and export it only to a temporary password-protected
# file for SignTool. The test machine receives only the public certificate.
$source = (Resolve-Path -LiteralPath 'target/windows/x86_64-pc-windows-msvc/debug/arkham-wfp.sys').Path
$scratch = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "arkham-sign-$([guid]::NewGuid().ToString('N'))")).FullName
$key = $cert = $null
try {
  $key = [Security.Cryptography.RSA]::Create(2048)
  $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=Arkham Driver Test', $key, [Security.Cryptography.HashAlgorithmName]::SHA256,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1)
  $purposes = [Security.Cryptography.OidCollection]::new()
  $null = $purposes.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3')) # Code signing.
  $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($purposes, $false))
  $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
    [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
  $now = [DateTimeOffset]::UtcNow
  $cert = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(7))
  $exportNonce = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
  $pfx = Join-Path $scratch 'arkham-driver-test.pfx'
  $pfxBytes = $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $exportNonce)
  try { [IO.File]::WriteAllBytes($pfx, $pfxBytes) }
  finally { [Array]::Clear($pfxBytes) }

  # Embed the signature before generating the catalog from the signed image.
  $image = Join-Path $scratch 'arkham-wfp.sys'
  Copy-Item -LiteralPath $source -Destination $image
  & $signtool sign /fd SHA256 /f $pfx /p $exportNonce $image
  if ($LASTEXITCODE -ne 0) { throw 'Signing the Arkham test driver image failed.' }
  # Plug and Play reuses a staged package when its INF is byte-identical.
  # Give each test signing run a newer DriverVer, even on the same day.
  $serial = [uint64]$now.ToUnixTimeMilliseconds()
  $version = '1.{0}.{1}.{2}' -f ($serial -shr 32), (($serial -shr 16) -band 0xffff), ($serial -band 0xffff)
  & "$PSScriptRoot/../../windows-driver-package.ps1" -Image $image -PackageDirectory $PackageDirectory `
    -Altitude '139999.918271' -DriverVersion $version
  if ($LASTEXITCODE -ne 0) { throw 'Catalog generation failed for the signed Arkham test driver.' }

  $package = (Resolve-Path -LiteralPath $PackageDirectory).Path
  $catalog = Join-Path $package 'arkham-wfp.cat'
  & $signtool sign /fd SHA256 /f $pfx /p $exportNonce $catalog
  if ($LASTEXITCODE -ne 0) { throw 'Signing the Arkham test driver catalog failed.' }

  $provenance = Get-ArkhamVerifyDriverPackage $package
  if ($provenance.CatalogSignerThumbprint -cne $cert.Thumbprint) {
    throw 'The driver catalog was not signed by the generated test certificate.'
  }
  $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $package 'arkham-wfp.sys')
  if ($signature.SignerCertificate.Thumbprint -cne $cert.Thumbprint -or $signature.Status -eq 'HashMismatch') {
    throw 'The driver image does not have the expected embedded test signature.'
  }
  [IO.File]::WriteAllBytes((Join-Path $package 'arkham-driver-test.cer'),
    $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
  Write-Host "Test-signed driver and public certificate: $package"
  Write-Host 'No certificate trust or installation settings were changed.'
} finally {
  if ($null -ne $cert) { $cert.Dispose() }
  if ($null -ne $key) { $key.Dispose() }
  Remove-Item -LiteralPath $scratch -Recurse -Force
}
