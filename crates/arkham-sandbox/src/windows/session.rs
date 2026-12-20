//! Thread-local Windows identities and session assignment for restricted launches.

use std::io;
use std::marker::PhantomData;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_NO_TOKEN, ERROR_SUCCESS};
use windows_sys::Win32::Security::{
  AdjustTokenPrivileges, GetTokenInformation, ImpersonateLoggedOnUser, ImpersonateSelf, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
  RevertToSelf, SE_PRIVILEGE_ENABLED, SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
  TokenSessionId,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows_sys::w;

use crate::{Error, Result};

const DWORD_BYTES: u32 = 4;

pub(super) fn current() -> Result<u32> {
  let mut session = 0;
  // SAFETY: The process ID is our own and session is a writable DWORD.
  if unsafe { ProcessIdToSessionId(std::process::id(), &raw mut session) } == 0 {
    return Err(Error::SetTokenSession(io::Error::last_os_error()));
  }
  Ok(session)
}

pub(super) fn of_token(token: BorrowedHandle<'_>) -> Result<u32> {
  let mut session = 0u32;
  let mut size = 0;
  // SAFETY: TokenSessionId writes one DWORD to the provided buffer.
  if unsafe {
    GetTokenInformation(
      token.as_raw_handle(),
      TokenSessionId,
      (&raw mut session).cast(),
      DWORD_BYTES,
      &raw mut size,
    )
  } == 0
  {
    return Err(Error::SetTokenSession(io::Error::last_os_error()));
  }
  Ok(session)
}

pub(super) fn assign(token: BorrowedHandle<'_>, session: u32) -> Result<()> {
  let _privilege = Impersonation::for_session_assignment().map_err(Error::SetTokenSession)?;
  // SAFETY: The caller supplied a token open for session adjustment, and the
  // thread alone holds SeTcbPrivilege. Windows copies the session DWORD.
  if unsafe { SetTokenInformation(token.as_raw_handle(), TokenSessionId, (&raw const session).cast(), DWORD_BYTES) } == 0 {
    return Err(Error::SetTokenSession(io::Error::last_os_error()));
  }
  Ok(())
}

pub(super) struct Impersonation(PhantomData<*mut ()>);

impl Impersonation {
  pub(super) fn for_user(token: BorrowedHandle<'_>) -> io::Result<Self> {
    Self::require_process_identity()?;
    // SAFETY: The caller holds a live token for the target user, and the
    // thread has no existing identity that would be overwritten.
    if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(Self(PhantomData))
  }

  fn for_session_assignment() -> io::Result<Self> {
    Self::require_process_identity()?;
    // SAFETY: This thread has no prior impersonation token. Windows derives an
    // independent token from the process's own identity, not the operator's.
    if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
      return Err(io::Error::last_os_error());
    }
    let guard = Self(PhantomData);
    let token = thread_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    Self::enable_tcb(&token)?;
    Ok(guard)
  }

  fn require_process_identity() -> io::Result<()> {
    match thread_token(TOKEN_QUERY) {
      Err(error) if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_TOKEN) => Ok(()),
      Err(error) => Err(error),
      Ok(_) => Err(io::Error::new(io::ErrorKind::PermissionDenied, "launcher is already impersonating")),
    }
  }

  fn enable_tcb(token: &OwnedHandle) -> io::Result<()> {
    let mut privilege = LUID_AND_ATTRIBUTES {
      Attributes: SE_PRIVILEGE_ENABLED,
      ..Default::default()
    };
    // SAFETY: The privilege name is null terminated and the LUID is writable.
    if unsafe { LookupPrivilegeValueW(null(), w!("SeTcbPrivilege"), &raw mut privilege.Luid) } == 0 {
      return Err(io::Error::last_os_error());
    }
    let privileges = TOKEN_PRIVILEGES {
      PrivilegeCount: 1,
      Privileges: [privilege],
    };
    // SAFETY: The private thread token is open for privilege adjustment. The
    // privileges record contains the one entry that Windows reads.
    let adjusted = unsafe { AdjustTokenPrivileges(token.as_raw_handle(), 0, &raw const privileges, 0, null_mut(), null_mut()) };
    let status = io::Error::last_os_error();
    if adjusted == 0 || status.raw_os_error().map(i32::cast_unsigned) != Some(ERROR_SUCCESS) {
      return Err(status);
    }
    Ok(())
  }
}

fn thread_token(access: u32) -> io::Result<OwnedHandle> {
  let mut token = null_mut();
  // SAFETY: The thread pseudo-handle and output slot are valid.
  if unsafe { OpenThreadToken(GetCurrentThread(), access, 1, &raw mut token) } == 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: The successful call transferred ownership of a real token handle.
  Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

impl Drop for Impersonation {
  fn drop(&mut self) {
    // SAFETY: The guard never leaves the synchronous thread that impersonated.
    if unsafe { RevertToSelf() } == 0 {
      std::process::abort();
    }
  }
}

#[cfg(test)]
mod tests {
  use std::os::windows::io::AsHandle as _;

  use windows_sys::Win32::Security::{IsTokenRestricted, TOKEN_DUPLICATE};
  use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

  use super::*;
  use crate::{WindowsCapability, WindowsRestrictedToken};

  #[test]
  fn failed_session_assignment_leaves_no_impersonation() {
    let mut token = null_mut();
    // SAFETY: The process pseudo-handle and token output slot are valid.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    assert_ne!(opened, 0, "{}", io::Error::last_os_error());
    // SAFETY: OpenProcessToken transferred ownership on success.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    let request = assign(token.as_handle(), current().unwrap());
    assert!(matches!(request, Err(Error::SetTokenSession(_))));
    Impersonation::require_process_identity().unwrap();
  }

  #[test]
  fn the_workload_identity_cannot_replace_an_existing_thread_impersonation() {
    let mut raw = null_mut();
    // SAFETY: The current process pseudo-handle and output slot are valid.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut raw) };
    assert_ne!(opened, 0, "{}", io::Error::last_os_error());
    // SAFETY: OpenProcessToken transferred ownership on success.
    let primary = unsafe { OwnedHandle::from_raw_handle(raw) };
    let capability = WindowsCapability::derive("Arkham-Test-Scoped-Launch").unwrap();
    let restricted = WindowsRestrictedToken::new(primary.as_handle(), &capability, &[]).unwrap();

    let scope = Impersonation::for_user(restricted.as_handle()).unwrap();
    let nested = Impersonation::for_user(primary.as_handle());
    assert!(matches!(nested, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
    let effective = thread_token(TOKEN_QUERY).unwrap();
    // SAFETY: The thread token is live and open for query.
    assert_ne!(unsafe { IsTokenRestricted(effective.as_raw_handle()) }, 0);
    drop(scope);
    Impersonation::require_process_identity().unwrap();
  }
}
