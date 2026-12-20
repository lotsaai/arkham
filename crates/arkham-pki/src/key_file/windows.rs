use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{self, null_mut};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
  ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAccessAllowedAce, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
  GetSecurityDescriptorControl, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, OWNER_SECURITY_INFORMATION,
  PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
  SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
  CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
  FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// A SID has two header DWORDs and at most 15 subauthority DWORDs.
const MAX_SID_WORDS: usize = 2 + 15;
const ACL_WORDS: usize = (size_of::<ACL>() + offset_of!(ACCESS_ALLOWED_ACE, SidStart)) / size_of::<u32>() + MAX_SID_WORDS;

#[repr(C)]
struct TokenUserBuffer {
  user: TOKEN_USER,
  sid_storage: [u32; MAX_SID_WORDS],
}

fn with_current_user<T>(use_user: impl FnOnce(&TokenUserBuffer) -> io::Result<T>) -> io::Result<T> {
  let mut token = null_mut();
  // SAFETY: GetCurrentProcess returns a valid pseudo-handle and token is a writable output slot.
  if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: OpenProcessToken succeeded and transferred this token handle to the caller.
  let token = unsafe { OwnedHandle::from_raw_handle(token) };
  let mut buffer = TokenUserBuffer {
    user: TOKEN_USER::default(),
    sid_storage: [0; MAX_SID_WORDS],
  };
  let len = u32::try_from(size_of::<TokenUserBuffer>()).map_err(io::Error::other)?;
  let mut returned = 0;
  // SAFETY: buffer is aligned and writable for len bytes and the token is open for TOKEN_QUERY.
  if unsafe {
    GetTokenInformation(
      token.as_raw_handle(),
      TokenUser,
      ptr::from_mut(&mut buffer).cast(),
      len,
      &raw mut returned,
    )
  } == 0
  {
    return Err(io::Error::last_os_error());
  }
  use_user(&buffer)
}

pub(super) fn create_new(path: &Path) -> io::Result<File> {
  let path = resolve_key_path(path)?;
  with_current_user(|user| create_for_user(&path, user))
}

pub(super) fn write_private_key(path: &Path, contents: &[u8]) -> io::Result<()> {
  let path = resolve_key_path(path)?;
  with_current_user(|user| {
    if let Ok(mut file) = OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)
      && matches!(has_owner_dacl(&file, user), Ok(true))
    {
      let mut existing = vec![0; contents.len()];
      if file.read_exact(&mut existing).is_ok() && existing == contents && matches!(file.read(&mut [0]), Ok(0)) {
        return Ok(());
      }
    }

    // A permissive old file can still have readers with open handles. Do not
    // truncate or change its DACL: write to a protected sibling and rename it.
    let mut temp = tempfile::Builder::new().make_in(key_parent(&path), |name| create_for_user(name, user))?;
    temp.write_all(contents)?;
    temp.as_file().sync_all()?;
    temp.persist(&path).map_err(|err| err.error)?;
    Ok(())
  })
}

fn key_parent(path: &Path) -> &Path {
  path
    .parent()
    .filter(|parent| !parent.as_os_str().is_empty())
    .unwrap_or_else(|| Path::new("."))
}

fn resolve_key_path(path: &Path) -> io::Result<PathBuf> {
  let name = path
    .file_name()
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "private key path has no file name"))?;
  // Canonicalizing only the parent also supplies a verbatim Win32 path for long names.
  Ok(fs::canonicalize(key_parent(path))?.join(name))
}

fn create_for_user(path: &Path, user: &TokenUserBuffer) -> io::Result<File> {
  let mut path_wide: Vec<_> = path.as_os_str().encode_wide().collect();
  if path_wide.contains(&0) {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, "private key path contains a NUL"));
  }
  path_wide.push(0);

  let mut acl = [0_u32; ACL_WORDS];
  let acl_size = u32::try_from(size_of_val(&acl)).map_err(io::Error::other)?;
  let acl = acl.as_mut_ptr().cast::<ACL>();
  let mut descriptor = SECURITY_DESCRIPTOR::default();
  let descriptor = ptr::from_mut(&mut descriptor).cast();
  let sid = user.user.User.Sid;
  // SAFETY: acl is aligned and sized for one maximum-length SID. descriptor is
  // aligned writable storage, and sid points into the live token-user buffer.
  if unsafe {
    InitializeAcl(acl, acl_size, ACL_REVISION) == 0
      || AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid) == 0
      || InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) == 0
      || SetSecurityDescriptorOwner(descriptor, sid, 0) == 0
      || SetSecurityDescriptorDacl(descriptor, 1, acl, 0) == 0
      || SetSecurityDescriptorControl(descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
  } {
    return Err(io::Error::last_os_error());
  }

  let attrs = SECURITY_ATTRIBUTES {
    nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
    lpSecurityDescriptor: descriptor,
    bInheritHandle: 0,
  };
  // SAFETY: path_wide is NUL-terminated, and attrs, the descriptor, the ACL,
  // and the SID are all initialized and live throughout this call.
  let handle = unsafe {
    CreateFileW(
      path_wide.as_ptr(),
      GENERIC_WRITE,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      &raw const attrs,
      CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      null_mut(),
    )
  };
  if handle == INVALID_HANDLE_VALUE {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: CreateFileW returned an owned file handle on success.
  let file = unsafe { File::from_raw_handle(handle) };
  // Some file systems ignore creation ACLs. Never write until the actual
  // file handle reports the requested owner-only, non-inherited ACL.
  if !has_owner_dacl(&file, user)? {
    return Err(io::Error::new(
      io::ErrorKind::PermissionDenied,
      "file system did not apply the private key DACL",
    ));
  }
  Ok(file)
}

struct LocalDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for LocalDescriptor {
  fn drop(&mut self) {
    // SAFETY: this descriptor was allocated by GetSecurityInfo for the caller.
    unsafe { LocalFree(self.0) };
  }
}

fn has_owner_dacl(file: &File, user: &TokenUserBuffer) -> io::Result<bool> {
  let mut descriptor = null_mut();
  let mut owner = null_mut();
  let mut acl = null_mut();
  // SAFETY: file is live and the requested descriptor, owner and DACL output slots are writable.
  let status = unsafe {
    GetSecurityInfo(
      file.as_raw_handle(),
      SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      &raw mut owner,
      null_mut(),
      &raw mut acl,
      null_mut(),
      &raw mut descriptor,
    )
  };
  if status != ERROR_SUCCESS {
    return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(status.to_ne_bytes())));
  }
  let descriptor = LocalDescriptor(descriptor);
  let mut control = 0;
  let mut revision = 0;
  // SAFETY: descriptor is the live result of GetSecurityInfo; both outputs are writable.
  if unsafe { GetSecurityDescriptorControl(descriptor.0, &raw mut control, &raw mut revision) } == 0 {
    return Err(io::Error::last_os_error());
  }
  if control & SE_DACL_PROTECTED == 0 || acl.is_null() || owner.is_null() {
    return Ok(false);
  }
  let sid = user.user.User.Sid;
  // SAFETY: the non-null ACL and owner are part of the live descriptor, and sid is live in user.
  if unsafe { (*acl).AceCount != 1 || EqualSid(owner, sid) == 0 } {
    return Ok(false);
  }
  let mut ace = null_mut();
  // SAFETY: the ACL contains an entry at index zero and ace is a writable output slot.
  if unsafe { GetAce(acl, 0, &raw mut ace) } == 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: GetAce located a valid ACE within the live descriptor; every ACE starts with ACE_HEADER.
  let header = unsafe { ace.cast::<ACE_HEADER>().read() };
  if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE || header.AceFlags != 0 {
    return Ok(false);
  }
  let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
  // SAFETY: an access-allowed ACE contains the mask and a variable-length SID starting at SidStart.
  Ok(unsafe { (*ace).Mask == FILE_ALL_ACCESS && EqualSid(ptr::addr_of_mut!((*ace).SidStart).cast(), sid) != 0 })
}

#[cfg(test)]
pub(super) fn assert_owner_only(path: &Path) {
  let file = File::open(path).unwrap();
  let is_private = with_current_user(|user| has_owner_dacl(&file, user)).unwrap();
  assert!(is_private, "expected a protected owner-only DACL on {}", path.display());
}
