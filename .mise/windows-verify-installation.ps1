function Initialize-ArkhamDriverVerification {
  if ('ArkhamDriverVerification' -as [type]) { return }
  Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class ArkhamDriverVerification
{
  public static string[] MatchDriverBuild(string buildPath, string candidatePath)
  {
    byte[] build = File.ReadAllBytes(buildPath);
    byte[] candidate = File.ReadAllBytes(candidatePath);
    using var buildStream = new MemoryStream(build, false);
    using var candidateStream = new MemoryStream(candidate, false);
    var unsigned = new PEHeaders(buildStream);
    var signed = new PEHeaders(candidateStream);
    if (unsigned.CoffHeader.Machine != Machine.Amd64 || unsigned.PEHeader?.Magic != PEMagic.PE32Plus ||
        unsigned.PEHeader.Subsystem != Subsystem.Native ||
        signed.PEHeaderStartOffset != unsigned.PEHeaderStartOffset || signed.PEHeader?.Magic != PEMagic.PE32Plus)
      throw new InvalidDataException("Expected matching native x64 driver PE headers.");

    // Authenticode signing may rewrite the checksum and certificate directory
    // entry, then append up to seven zero alignment bytes and the certificate table.
    var buildCertificate = unsigned.PEHeader.CertificateTableDirectory;
    if (buildCertificate.RelativeVirtualAddress != 0 || buildCertificate.Size != 0)
      throw new InvalidDataException("The current driver build must be unsigned.");
    var certificate = signed.PEHeader.CertificateTableDirectory;
    int imageEnd = candidate.Length;
    if (certificate.RelativeVirtualAddress != 0 || certificate.Size != 0)
    {
      imageEnd = certificate.RelativeVirtualAddress; // File offset, not an RVA.
      long alignedBuildLength = (build.LongLength + 7) & ~7L;
      if (imageEnd != alignedBuildLength || certificate.Size < 8 ||
          (long)imageEnd + certificate.Size != candidate.LongLength)
        throw new InvalidDataException("The candidate certificate table does not follow the original PE image.");
      for (int i = build.Length; i < imageEnd; i++)
        if (candidate[i] != 0)
          throw new InvalidDataException("The candidate contains nonzero Authenticode alignment bytes.");
    }
    else if (imageEnd != build.Length)
      throw new InvalidDataException("The catalog-signed candidate length differs from the current driver build.");

    int checksum = unsigned.PEHeaderStartOffset + 0x40;
    int securityDirectory = unsigned.PEHeaderStartOffset + 0x70 + 4 * 8; // PE32+ directory entry 4.
    if (!build.AsSpan(0, checksum).SequenceEqual(candidate.AsSpan(0, checksum)) ||
        !build.AsSpan(checksum + 4, securityDirectory - checksum - 4)
          .SequenceEqual(candidate.AsSpan(checksum + 4, securityDirectory - checksum - 4)) ||
        !build.AsSpan(securityDirectory + 8).SequenceEqual(candidate.AsSpan(securityDirectory + 8, build.Length - securityDirectory - 8)))
      throw new InvalidDataException("The signed candidate is not the current driver build. Create a new driver package.");

    return new[] { Convert.ToHexString(SHA256.HashData(build)), Convert.ToHexString(SHA256.HashData(candidate)) };
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct Luid
  {
    public uint LowPart;
    public int HighPart;
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct TokenPrivilege
  {
    public uint Count;
    public Luid Luid;
    public uint Attributes;
  }

  [DllImport("kernel32.dll", ExactSpelling = true)]
  private static extern IntPtr GetCurrentProcess();

  [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
  private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

  [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
  private static extern bool LookupPrivilegeValueW(string system, string name, out Luid luid);

  [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
  private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
    ref TokenPrivilege next, int bufferLength, out TokenPrivilege previous, out int returnLength);

  [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
  private static extern bool K32EnumDeviceDrivers([Out] IntPtr[] images, int bytes, out int requiredBytes);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
  private static extern int K32GetDeviceDriverBaseNameW(IntPtr image, StringBuilder path, int capacity);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
  private static extern int K32GetDeviceDriverFileNameW(IntPtr image, StringBuilder path, int capacity);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
  private static extern int GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, int capacity, uint flags);

  [DllImport("setupapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
  private static extern bool SetupGetInfPublishedNameW(string driverStoreInf, StringBuilder path,
    int capacity, IntPtr requiredSize);

  public static string GetLoadedModulePath(string basename)
  {
    // Windows 11 24H2 returns null image bases unless SeDebugPrivilege is
    // enabled. Use the operator's existing privilege only for this query.
    const uint TokenAdjustPrivilegesAndQuery = 0x0020 | 0x0008;
    if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivilegesAndQuery, out var token))
      throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed.");
    using (token)
    {
      if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out var luid))
        throw new Win32Exception(Marshal.GetLastWin32Error(), "LookupPrivilegeValueW failed.");
      var enable = new TokenPrivilege { Count = 1, Luid = luid, Attributes = 2 }; // SE_PRIVILEGE_ENABLED
      int size = Marshal.SizeOf<TokenPrivilege>();
      if (!AdjustTokenPrivileges(token, false, ref enable, size, out var previous, out _) ||
          Marshal.GetLastWin32Error() != 0)
        throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot enable SeDebugPrivilege for the loaded driver query.");
      try
      {
        return FindLoadedModulePath(basename);
      }
      finally
      {
        if (previous.Count != 0 &&
            (!AdjustTokenPrivileges(token, false, ref previous, size, out _, out _) || Marshal.GetLastWin32Error() != 0))
          throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot restore SeDebugPrivilege.");
      }
    }
  }

  private static string FindLoadedModulePath(string basename)
  {
    var images = new IntPtr[512];
    int required;
    while (true)
    {
      int bytes = checked(images.Length * IntPtr.Size);
      if (!K32EnumDeviceDrivers(images, bytes, out required))
        throw new Win32Exception(Marshal.GetLastWin32Error(), "EnumDeviceDrivers failed.");
      if (required <= bytes)
        break;
      images = new IntPtr[required / IntPtr.Size];
    }

    IntPtr match = IntPtr.Zero;
    var name = new StringBuilder(260);
    for (int i = 0; i < required / IntPtr.Size; i++)
    {
      if (images[i] == IntPtr.Zero)
        throw new InvalidOperationException("Windows did not disclose loaded driver image bases.");
      int length = K32GetDeviceDriverBaseNameW(images[i], name, name.Capacity);
      if (length == 0)
        throw new Win32Exception(Marshal.GetLastWin32Error(), "GetDeviceDriverBaseNameW failed.");
      if (length >= name.Capacity - 1)
        throw new InvalidOperationException("A loaded driver base name was truncated.");
      if (!basename.Equals(name.ToString(), StringComparison.OrdinalIgnoreCase))
        continue;
      if (match != IntPtr.Zero)
        throw new InvalidOperationException("More than one loaded driver is named " + basename + ".");
      match = images[i];
    }
    if (match == IntPtr.Zero)
      throw new InvalidOperationException("Windows has not loaded " + basename + ".");

    var path = new StringBuilder(32768);
    int pathLength = K32GetDeviceDriverFileNameW(match, path, path.Capacity);
    if (pathLength == 0)
      throw new Win32Exception(Marshal.GetLastWin32Error(), "GetDeviceDriverFileNameW failed.");
    if (pathLength >= path.Capacity - 1)
      throw new InvalidOperationException("The loaded driver path was truncated.");
    return path.ToString();
  }

  public static string GetFinalPath(SafeFileHandle file)
  {
    var path = new StringBuilder(32768);
    int length = GetFinalPathNameByHandleW(file, path, path.Capacity, 0);
    if (length == 0)
      throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW failed for the loaded driver.");
    if (length >= path.Capacity)
      throw new InvalidOperationException("The resolved loaded driver path was truncated.");
    return path.ToString().Substring(4); // VOLUME_NAME_DOS returns a \\?\ path.
  }

  public static string GetPublishedInf(string driverStoreInf)
  {
    var path = new StringBuilder(260);
    if (!SetupGetInfPublishedNameW(driverStoreInf, path, path.Capacity, IntPtr.Zero))
      throw new Win32Exception(Marshal.GetLastWin32Error(), "The loaded driver INF is not a published Windows package.");
    return path.ToString();
  }
}
'@
}

function Get-ArkhamVerifyDriverPackage([string]$Directory) {
  $unsigned = (Resolve-Path -LiteralPath "$PSScriptRoot/../target/windows/x86_64-pc-windows-msvc/debug/arkham-wfp.sys").ProviderPath
  $driver = Join-Path $Directory 'arkham-wfp.sys'
  $inf = Join-Path $Directory 'arkham-wfp.inf'
  $catalogPath = Join-Path $Directory 'arkham-wfp.cat'
  Initialize-ArkhamDriverVerification
  $unsignedHash, $signedHash = [ArkhamDriverVerification]::MatchDriverBuild($unsigned, $driver)

  $catalogBytes = [IO.File]::ReadAllBytes($catalogPath)
  $catalog = [Security.Cryptography.Pkcs.SignedCms]::new()
  $catalog.Decode($catalogBytes)
  $catalog.CheckSignature($true)
  if ($catalog.SignerInfos.Count -ne 1) { throw 'The driver catalog must have one signer.' }
  $signer = $catalog.SignerInfos[0].Certificate
  [pscustomobject]@{
    Directory = $Directory
    UnsignedDriver = $unsigned
    UnsignedDriverSha256 = $unsignedHash
    FileHashes = [ordered]@{
      'arkham-wfp.sys' = $signedHash
      'arkham-wfp.inf' = (Get-FileHash -LiteralPath $inf).Hash
      'arkham-wfp.cat' = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($catalogBytes))
    }
    CatalogSigner = $signer.Subject
    CatalogSignerThumbprint = $signer.Thumbprint
  }
}

function Get-ArkhamVerifyLoadedDriver($DriverPackage) {
  $module = [ArkhamDriverVerification]::GetLoadedModulePath('arkham-wfp.sys')
  $system = [Environment]::SystemDirectory
  $path = switch -Regex ($module) {
    '^\\SystemRoot\\' { Join-Path (Split-Path -Parent $system) $module.Substring(12); break }
    '^\\Device\\' { '\\?\GLOBALROOT' + $module; break }
    '^\\\?\?\\' { '\\?\' + $module.Substring(4); break }
    '^[A-Z]:\\' { $module; break }
    default { throw "Windows returned an unsupported loaded driver path: $module" }
  }

  # Hash the backing image in the Windows-managed Driver Store, where staged
  # package files are not modified in place. Use the module path from Windows,
  # not the configured SCM path or a copy beside arkham.exe.
  $image = [IO.File]::OpenRead($path)
  try {
    $resolved = [ArkhamDriverVerification]::GetFinalPath($image.SafeFileHandle)
    $store = (Join-Path $system 'DriverStore\FileRepository') + '\'
    if (!$resolved.StartsWith($store, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($resolved) -ine 'arkham-wfp.sys') {
      throw "Windows loaded ArkhamWfp outside the Driver Store: $resolved"
    }
    $hash = (Get-FileHash -InputStream $image).Hash
  } finally { $image.Dispose() }

  $directory = Split-Path -Parent $resolved
  $publishedInf = [ArkhamDriverVerification]::GetPublishedInf((Join-Path $directory 'arkham-wfp.inf'))
  if ($hash -cne $DriverPackage.FileHashes['arkham-wfp.sys']) {
    throw "Loaded Driver Store image $resolved has SHA-256 $hash, not the current signed candidate ($($DriverPackage.FileHashes['arkham-wfp.sys']))."
  }
  foreach ($name in 'arkham-wfp.inf', 'arkham-wfp.cat') {
    if ((Get-FileHash -LiteralPath (Join-Path $directory $name)).Hash -cne $DriverPackage.FileHashes[$name]) {
      throw "The loaded Driver Store package differs from the signed candidate: $directory\$name"
    }
  }
  [pscustomobject]@{
    KernelModulePath = $module
    DriverStoreImage = $resolved
    PublishedInf = $publishedInf
    SignedImageSha256 = $hash
    VerifiedAtUtc = [DateTimeOffset]::UtcNow
  }
}

function Get-ArkhamVerifyInstallation($DriverPackage) {
  $directory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Arkham'
  $exe = Join-Path $directory 'arkham.exe'
  if ((Get-Service Arkham).Status -ne 'Stopped') { throw 'The installed Arkham service must be stopped before verification.' }
  $image = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Arkham' -Name ImagePath
  if ($image -ine ('"{0}" daemon service-run' -f $exe) -and $image -ine "$exe daemon service-run") {
    throw 'The Arkham service does not point to the installed test executable.'
  }
  foreach ($path in $directory, $exe) {
    if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
      throw "Refusing to replace a test executable at a reparse point: $path"
    }
  }
  if ($DriverPackage.Directory -ine $directory) {
    foreach ($file in $DriverPackage.FileHashes.Keys) {
      if ($DriverPackage.FileHashes[$file] -cne (Get-FileHash -LiteralPath (Join-Path $directory $file)).Hash) {
        throw "Installed driver package differs from the selected test artifact: $file"
      }
    }
  }
  if ($DriverPackage.CatalogSigner -cne 'CN=Arkham Driver Test') {
    throw 'Refusing to replace the executable of a non-test installation.'
  }
  $id = [guid]::NewGuid().ToString('N')
  [pscustomobject]@{
    Directory = $directory
    Exe = $exe
    Candidate = Join-Path $directory "arkham-$id.candidate"
    Backup = Join-Path $directory "arkham-$id.backup"
  }
}

function Set-ArkhamVerifyExecutable($Installation, [string]$Build) {
  [IO.File]::Copy($Build, $Installation.Candidate)
  Set-Acl -LiteralPath $Installation.Candidate -AclObject (Get-Acl -LiteralPath $Installation.Exe)
  [IO.File]::Replace($Installation.Candidate, $Installation.Exe, $Installation.Backup)
  if ((Get-FileHash -LiteralPath $Installation.Exe).Hash -cne (Get-FileHash -LiteralPath $Build).Hash) {
    throw 'The installed executable does not match the current build.'
  }
}

function Restore-ArkhamVerifyExecutable($Installation) {
  if ((Get-Service Arkham).Status -ne 'Stopped') { throw 'Cannot restore the installed executable while the service is running.' }
  if (Test-Path -LiteralPath $Installation.Backup) {
    [IO.File]::Replace($Installation.Backup, $Installation.Exe, [NullString]::Value)
  }
  if (Test-Path -LiteralPath $Installation.Candidate) {
    Remove-Item -LiteralPath $Installation.Candidate
  }
}
