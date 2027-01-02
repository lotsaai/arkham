//! Keep objects created by a restricted token accessible to that session.

use std::io;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_ALL, LocalFree};
use windows_sys::Win32::Security::Authorization::{EXPLICIT_ACCESS_W, GRANT_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID};
use windows_sys::Win32::Security::{ACL, GetTokenInformation, PSID, SetTokenInformation, TOKEN_DEFAULT_DACL, TokenDefaultDacl};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

use super::{UserSid, WindowsCapability};
use crate::{Error, Result};

pub(super) fn grant(token: BorrowedHandle<'_>, user: &UserSid, private: &WindowsCapability) -> Result<()> {
  let mut previous = token_dacl(token)?;
  // SAFETY: token_dacl returns aligned storage containing the initialized
  // TOKEN_DEFAULT_DACL and the ACL to which it points.
  let old = unsafe { previous.as_mut_ptr().cast::<TOKEN_DEFAULT_DACL>().read() };
  let new = merge(old, [user.sid(), private.as_sid()])?;
  let info = TOKEN_DEFAULT_DACL { DefaultDacl: new.0 };
  let size = u32::try_from(size_of_val(&info)).map_err(|source| Error::TokenObjectAccess(io::Error::other(source)))?;
  // SAFETY: The restricted token is live and writable. Windows copies the ACL
  // during SetTokenInformation; both the structure and ACL remain live until it returns.
  if unsafe { SetTokenInformation(token.as_raw_handle(), TokenDefaultDacl, (&raw const info).cast(), size) } == 0 {
    return Err(Error::TokenObjectAccess(io::Error::last_os_error()));
  }
  Ok(())
}

fn token_dacl(token: BorrowedHandle<'_>) -> Result<Vec<usize>> {
  let mut size = 0;
  // SAFETY: A null output buffer with length zero requests the required size.
  unsafe { GetTokenInformation(token.as_raw_handle(), TokenDefaultDacl, null_mut(), 0, &raw mut size) };
  let status = io::Error::last_os_error();
  if status.raw_os_error().map(i32::cast_unsigned) != Some(ERROR_INSUFFICIENT_BUFFER) {
    return Err(Error::TokenObjectAccess(status));
  }
  let mut storage = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
  // SAFETY: `storage` is aligned and large enough for the exact length reported by Windows.
  if unsafe {
    GetTokenInformation(
      token.as_raw_handle(),
      TokenDefaultDacl,
      storage.as_mut_ptr().cast(),
      size,
      &raw mut size,
    )
  } == 0
  {
    return Err(Error::TokenObjectAccess(io::Error::last_os_error()));
  }
  if (size as usize) < size_of::<TOKEN_DEFAULT_DACL>() {
    return Err(Error::TokenObjectAccess(io::ErrorKind::InvalidData.into()));
  }
  Ok(storage)
}

fn merge(old: TOKEN_DEFAULT_DACL, trustees: [PSID; 2]) -> Result<LocalAcl> {
  if old.DefaultDacl.is_null() {
    return Err(Error::TokenObjectAccess(io::Error::new(
      io::ErrorKind::InvalidData,
      "the operator token has no default DACL",
    )));
  }
  // The operator SID satisfies the ordinary access check; the session SID
  // satisfies the restricting check. Apply both only to newly created objects.
  let entries = trustees.map(|sid| {
    let mut entry = EXPLICIT_ACCESS_W {
      grfAccessPermissions: GENERIC_ALL | FILE_ALL_ACCESS,
      grfAccessMode: GRANT_ACCESS,
      ..Default::default()
    };
    entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    entry.Trustee.ptstrName = sid.cast();
    entry
  });
  let mut acl = LocalAcl(null_mut());
  // SAFETY: Both SIDs and the token's queried DACL stay live throughout the call.
  let status = unsafe { SetEntriesInAclW(2, entries.as_ptr(), old.DefaultDacl, &raw mut acl.0) };
  if status != ERROR_SUCCESS {
    return Err(Error::TokenObjectAccess(io::Error::from_raw_os_error(status.cast_signed())));
  }
  Ok(acl)
}

struct LocalAcl(*mut ACL);

impl Drop for LocalAcl {
  fn drop(&mut self) {
    // SAFETY: The pointer is null or comes from SetEntriesInAclW.
    unsafe { LocalFree(self.0.cast()) };
  }
}
