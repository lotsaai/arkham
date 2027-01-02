param(
  [Parameter(Mandatory)][string]$Image,
  [Parameter(Mandatory)][string]$PackageDirectory,
  [Parameter(Mandatory)][ValidatePattern('^13\d{4}(\.\d+)?$')][string]$Altitude,
  [Parameter(Mandatory)][ValidatePattern('^\d{1,5}(\.\d{1,5}){3}$')][string]$DriverVersion
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. "$PSScriptRoot/windows-kit.ps1"
$kit = Get-ArkhamWindowsKit
$inf2cat = Join-Path $kit.Root "bin/$($kit.Version)/x86/Inf2Cat.exe"
if (!(Test-Path -LiteralPath $inf2cat -PathType Leaf)) {
  throw "Inf2Cat is missing from Windows Kit $($kit.Version)."
}

# The release engineer supplies Arkham's allocated altitude. A test package
# may instead use a private test altitude; neither is an operator setting.
$source = (Resolve-Path -LiteralPath $Image).Path
if (Test-Path -LiteralPath $PackageDirectory) {
  throw 'The package output directory must not already exist.'
}
$stage = (New-Item -ItemType Directory -Path $PackageDirectory).FullName
Copy-Item -LiteralPath $source -Destination (Join-Path $stage 'arkham-wfp.sys')
$template = Get-Content -LiteralPath "$PSScriptRoot/../crates/arkham-wfp-driver/arkham-wfp.inx" -Raw
$date = [DateTime]::UtcNow.ToString('MM/dd/yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
$manifest = $template.Replace('$Altitude$', $Altitude).Replace('$DriverVer$', "$date,$DriverVersion")
Set-Content -LiteralPath (Join-Path $stage 'arkham-wfp.inf') -Value $manifest -Encoding ascii -NoNewline

& $inf2cat "/driver:$stage" /os:10_VB_X64,ServerFE_X64,10_CO_X64,10_NI_X64,10_GE_X64,Server2025_X64
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Driver package staged for signing at '$stage'. Nothing was installed."
