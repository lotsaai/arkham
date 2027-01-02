//! Windows capability SIDs and write-restricted primary tokens.

mod object_access;

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
use std::ptr::{null, null_mut};
use std::slice;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::{
  CopySid, CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, DeriveCapabilitySidsFromName, DuplicateTokenEx,
  GetTokenInformation, IsWellKnownSid, LUA_TOKEN, PSID, SECURITY_MAX_SID_SIZE, SID, SID_AND_ATTRIBUTES, SecurityImpersonation,
  SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL,
  TOKEN_QUERY, TOKEN_USER, TokenIntegrityLevel, TokenPrimary, TokenUser, WRITE_RESTRICTED, WinLocalSystemSid, WinLowLabelSid,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_INTEGRITY;

use super::session;
use crate::{Error, Result};

const SID_WORDS: usize = SECURITY_MAX_SID_SIZE as usize / size_of::<u32>();

/// A Windows restricting SID that can be granted on a writable sandbox path.
#[derive(Debug)]
pub struct WindowsCapability([u32; SID_WORDS]);

impl WindowsCapability {
  /// Derive an NT-authority SID from a Windows capability name.
  ///
  /// Use a stable, canonical workspace identity for workspace access and a
  /// separate fresh identity for private session storage.
  ///
  /// # Errors
  ///
  /// Returns an error if the name is invalid or Windows cannot derive its SID.
  pub fn derive(name: &str) -> Result<Self> {
    if name.is_empty() || name.contains('\0') {
      return Err(Error::DeriveCapability(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid capability name",
      )));
    }
    let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut groups = null_mut();
    let mut group_count = 0;
    let mut capabilities = null_mut();
    let mut capability_count = 0;
    // SAFETY: The name is null terminated and each output points to writable storage.
    let derived = unsafe {
      DeriveCapabilitySidsFromName(
        name.as_ptr(),
        &raw mut groups,
        &raw mut group_count,
        &raw mut capabilities,
        &raw mut capability_count,
      )
    };
    if derived == 0 {
      return Err(Error::DeriveCapability(io::Error::last_os_error()));
    }
    let groups = SidList {
      sids: groups,
      count: group_count,
    };
    let _app_container_sids = SidList {
      sids: capabilities,
      count: capability_count,
    };
    // Application-authority capabilities are AppContainer identities. Use
    // the derived NT-authority group for an ordinary restricted token.
    let [sid] = groups.entries() else {
      return Err(Error::DeriveCapability(io::Error::new(
        io::ErrorKind::InvalidData,
        "expected one capability SID",
      )));
    };

    let mut bytes = [0; SID_WORDS];
    // SAFETY: The source is live in the Windows allocation and the destination
    // has the documented maximum SID size with DWORD alignment.
    if unsafe { CopySid(SECURITY_MAX_SID_SIZE, bytes.as_mut_ptr().cast(), *sid) } == 0 {
      return Err(Error::DeriveCapability(io::Error::last_os_error()));
    }
    Ok(Self(bytes))
  }

  pub(super) fn as_sid(&self) -> PSID {
    self.0.as_ptr().cast_mut().cast()
  }
}

struct SidList {
  sids: *mut PSID,
  count: u32,
}

impl SidList {
  fn entries(&self) -> &[PSID] {
    if self.sids.is_null() {
      return &[];
    }
    // SAFETY: A non-null allocation is sized by the count returned by Windows.
    unsafe { slice::from_raw_parts(self.sids, self.count as usize) }
  }
}

impl Drop for SidList {
  fn drop(&mut self) {
    for &sid in self.entries() {
      // SAFETY: DeriveCapabilitySidsFromName transfers each SID to the caller.
      unsafe { LocalFree(sid) };
    }
    // SAFETY: The array is either null or a separate LocalFree allocation.
    unsafe { LocalFree(self.sids.cast()) };
  }
}

/// A low-integrity Windows token with only the specified write capabilities.
#[derive(Debug)]
pub struct WindowsRestrictedToken(OwnedHandle);

impl WindowsRestrictedToken {
  /// Restrict writes but keep the account's ordinary read checks.
  ///
  /// `private` is required even for a read-only workspace: only those launches
  /// with a workspace write grant supply a workspace capability in `writes`.
  ///
  /// # Errors
  ///
  /// Returns an error unless Windows applies the restrictions and low integrity.
  /// Moving the token to the launcher's session also requires `SeTcbPrivilege`.
  pub fn new(primary: BorrowedHandle<'_>, private: &WindowsCapability, writes: &[WindowsCapability]) -> Result<Self> {
    let mut user = UserSid::default();
    user.query(primary)?;
    // SAFETY: TokenUser wrote the SID into the live local buffer below.
    if unsafe { IsWellKnownSid(user.sid(), WinLocalSystemSid) } != 0 {
      return Err(Error::RestrictToken(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the service account cannot be used for a workload",
      )));
    }

    let launcher_session = session::current()?;
    let move_session = session::of_token(primary)? != launcher_session;
    let primary = duplicate_primary(primary, move_session)?;

    let restrictions: Vec<_> = std::iter::once(private)
      .chain(writes)
      .map(|capability| SID_AND_ATTRIBUTES {
        Sid: capability.as_sid(),
        Attributes: 0,
      })
      .collect();
    let count = u32::try_from(restrictions.len()).map_err(|source| Error::RestrictToken(io::Error::other(source)))?;
    let mut token = null_mut();

    // SAFETY: The input token and all capability SIDs are live for the call.
    // Windows duplicates them and returns an independent token handle.
    let created = unsafe {
      CreateRestrictedToken(
        primary.as_raw_handle(),
        DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED,
        0,
        null(),
        0,
        null(),
        count,
        restrictions.as_ptr(),
        &raw mut token,
      )
    };
    if created == 0 {
      return Err(Error::RestrictToken(io::Error::last_os_error()));
    }
    // SAFETY: Windows transferred ownership of the new token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    set_low_integrity(token.as_handle())?;
    object_access::grant(token.as_handle(), &user, private)?;
    if move_session {
      session::assign(token.as_handle(), launcher_session)?;
    }
    Ok(Self(token))
  }
}

fn duplicate_primary(token: BorrowedHandle<'_>, move_session: bool) -> Result<OwnedHandle> {
  let mut raw = null_mut();
  let mut access = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
  if move_session {
    access |= TOKEN_ADJUST_SESSIONID;
  }
  // SAFETY: The borrowed operator token remains live; Windows writes an
  // independent, non-inheritable primary token handle into the output slot.
  let duplicated = unsafe {
    DuplicateTokenEx(
      token.as_raw_handle(),
      access,
      null(),
      SecurityImpersonation,
      TokenPrimary,
      &raw mut raw,
    )
  };
  if duplicated == 0 {
    return Err(Error::RestrictToken(io::Error::last_os_error()));
  }
  // SAFETY: The successful duplication transferred ownership of the handle.
  Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

#[derive(Default)]
#[repr(C)]
pub(super) struct UserSid {
  user: TOKEN_USER,
  storage: [u32; SID_WORDS],
}

impl UserSid {
  /// Fill the inline SID buffer without moving it afterwards.
  pub(super) fn query(&mut self, token: BorrowedHandle<'_>) -> Result<()> {
    let capacity = u32::try_from(size_of_val(self)).map_err(|source| Error::RestrictToken(io::Error::other(source)))?;
    let mut size = 0;
    // SAFETY: The prefix is TOKEN_USER and the aligned inline storage fits any Windows SID.
    if unsafe {
      GetTokenInformation(
        token.as_raw_handle(),
        TokenUser,
        std::ptr::from_mut(self).cast(),
        capacity,
        &raw mut size,
      )
    } == 0
    {
      return Err(Error::RestrictToken(io::Error::last_os_error()));
    }
    Ok(())
  }

  pub(super) fn sid(&self) -> PSID {
    self.user.User.Sid
  }
}

impl AsHandle for WindowsRestrictedToken {
  fn as_handle(&self) -> BorrowedHandle<'_> {
    self.0.as_handle()
  }
}

#[repr(C)]
struct IntegrityLabel {
  info: TOKEN_MANDATORY_LABEL,
  sid: SID,
}

fn set_low_integrity(token: BorrowedHandle<'_>) -> Result<()> {
  let mut data = IntegrityLabel {
    info: TOKEN_MANDATORY_LABEL::default(),
    sid: SID::default(),
  };
  let mut sid_len = u32::try_from(size_of::<SID>()).map_err(|source| Error::RestrictToken(io::Error::other(source)))?;
  // SAFETY: The well-known low label has one subauthority and fits in SID.
  if unsafe { CreateWellKnownSid(WinLowLabelSid, null_mut(), (&raw mut data.sid).cast(), &raw mut sid_len) } == 0 {
    return Err(Error::SetTokenIntegrity(io::Error::last_os_error()));
  }
  data.info.Label.Sid = (&raw mut data.sid).cast();
  data.info.Label.Attributes = u32::try_from(SE_GROUP_INTEGRITY).map_err(|source| Error::RestrictToken(io::Error::other(source)))?;

  // Include storage for both the header and the inline SID in the FFI buffer.
  let label_size =
    u32::try_from(size_of::<TOKEN_MANDATORY_LABEL>()).map_err(|source| Error::SetTokenIntegrity(io::Error::other(source)))?;
  let size = label_size
    .checked_add(sid_len)
    .ok_or_else(|| Error::SetTokenIntegrity(io::Error::new(io::ErrorKind::InvalidData, "integrity label is too large")))?;
  // SAFETY: The record starts with a TOKEN_MANDATORY_LABEL and points to its live inline SID.
  if unsafe { SetTokenInformation(token.as_raw_handle(), TokenIntegrityLevel, (&raw const data).cast(), size) } == 0 {
    return Err(Error::SetTokenIntegrity(io::Error::last_os_error()));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

  use super::*;
  use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
  };
  use windows_sys::Win32::Security::{AccessCheck, DuplicateToken, GENERIC_MAPPING, PRIVILEGE_SET, SecurityIdentification};
  use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_DATA, FILE_WRITE_DATA,
  };

  struct Local<T>(*mut T);

  impl<T> Drop for Local<T> {
    fn drop(&mut self) {
      // SAFETY: The pointer is null or owns a Windows LocalFree allocation.
      unsafe { LocalFree(self.0.cast()) };
    }
  }

  fn user_token() -> OwnedHandle {
    let mut raw = null_mut();
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle and raw is writable.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut raw) };
    assert_ne!(opened, 0, "{}", io::Error::last_os_error());
    // SAFETY: OpenProcessToken succeeded and returned a new handle.
    unsafe { OwnedHandle::from_raw_handle(raw) }
  }

  fn sid_string(capability: &WindowsCapability) -> String {
    let mut wide = Local(null_mut());
    // SAFETY: The capability is a valid SID and wide is an output pointer.
    assert_ne!(unsafe { ConvertSidToStringSidW(capability.as_sid(), &raw mut wide.0) }, 0);
    let mut end = 0;
    // SAFETY: Windows returned a live, null-terminated UTF-16 string.
    unsafe {
      while *wide.0.add(end) != 0 {
        end += 1;
      }
      String::from_utf16(slice::from_raw_parts(wide.0, end)).unwrap()
    }
  }

  fn access(token: BorrowedHandle<'_>, sddl: &str, desired: u32) -> bool {
    let wide: Vec<_> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = Local(null_mut());
    // SAFETY: The SDDL is terminated and descriptor owns the resulting allocation.
    let converted =
      unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &raw mut descriptor.0, null_mut()) };
    assert_ne!(converted, 0);

    let mut impersonation = null_mut();
    // SAFETY: The token is live and Windows writes an owned handle on success.
    let duplicated = unsafe { DuplicateToken(token.as_raw_handle(), SecurityIdentification, &raw mut impersonation) };
    assert_ne!(duplicated, 0);
    // SAFETY: The preceding call succeeded and transferred ownership.
    let impersonation = unsafe { OwnedHandle::from_raw_handle(impersonation) };

    let mut privileges = PRIVILEGE_SET::default();
    let mut len = u32::try_from(size_of_val(&privileges)).unwrap();
    let mapping = GENERIC_MAPPING {
      GenericRead: FILE_GENERIC_READ,
      GenericWrite: FILE_GENERIC_WRITE,
      GenericExecute: FILE_GENERIC_EXECUTE,
      GenericAll: FILE_ALL_ACCESS,
    };
    let mut granted = 0;
    let mut allowed = 0;
    // SAFETY: The descriptor, impersonation token and mapping are live. Each
    // result points to storage of the size provided to Windows.
    let checked = unsafe {
      AccessCheck(
        descriptor.0,
        impersonation.as_raw_handle(),
        desired,
        &raw const mapping,
        &raw mut privileges,
        &raw mut len,
        &raw mut granted,
        &raw mut allowed,
      )
    };
    assert_ne!(checked, 0, "{}", io::Error::last_os_error());
    allowed != 0
  }

  #[test]
  fn the_token_keeps_ambient_reads_but_cannot_write_without_its_capability() {
    let user = user_token();
    let private = WindowsCapability::derive("Arkham-Test-Private").unwrap();
    let workspace = WindowsCapability::derive("Arkham-Test-Workspace").unwrap();
    let workspace_acl = format!("O:SYG:SYD:P(A;;0x3;;;AU)(A;;0x2;;;{})S:(ML;;NW;;;LW)", sid_string(&workspace));
    let ambient_acl = "O:SYG:SYD:P(A;;0x3;;;AU)S:(ML;;NW;;;LW)";
    let readonly = WindowsRestrictedToken::new(user.as_handle(), &private, &[]).unwrap();
    let writable = WindowsRestrictedToken::new(user.as_handle(), &private, &[workspace]).unwrap();

    assert!(access(readonly.as_handle(), ambient_acl, FILE_READ_DATA));
    assert!(!access(readonly.as_handle(), &workspace_acl, FILE_WRITE_DATA));
    assert!(!access(writable.as_handle(), ambient_acl, FILE_WRITE_DATA));
    assert!(access(writable.as_handle(), &workspace_acl, FILE_WRITE_DATA));
  }

  #[test]
  fn the_token_does_not_keep_the_callers_integrity_level() {
    let user = user_token();
    let private = WindowsCapability::derive("Arkham-Test-Integrity").unwrap();
    let restricted = WindowsRestrictedToken::new(user.as_handle(), &private, &[]).unwrap();
    let mut buffer = [0usize; 24];
    let mut written = 0;
    // SAFETY: The aligned, writable buffer is sized for the label and inline SID.
    let info = unsafe {
      GetTokenInformation(
        restricted.as_handle().as_raw_handle(),
        TokenIntegrityLevel,
        buffer.as_mut_ptr().cast(),
        u32::try_from(size_of_val(&buffer)).unwrap(),
        &raw mut written,
      )
    };
    assert_ne!(info, 0, "{}", io::Error::last_os_error());
    assert!(usize::try_from(written).unwrap() >= size_of::<TOKEN_MANDATORY_LABEL>());
    // SAFETY: A successful token query initialized the label and its pointed-to SID.
    let is_low = unsafe { IsWellKnownSid((*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid, WinLowLabelSid) };
    assert_ne!(is_low, 0);
    assert_eq!(session::of_token(restricted.as_handle()).unwrap(), session::current().unwrap());
  }
}
