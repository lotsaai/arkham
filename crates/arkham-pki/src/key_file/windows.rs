use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull, null_mut};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
  ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation, AddAccessAllowedAce,
  DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl, GetSidLengthRequired, GetTokenInformation,
  InitializeAcl, InitializeSecurityDescriptor, IsValidAcl, IsValidSid, OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED,
  SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SID, SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
  TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
  CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
  FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

// A SID has two header DWORDs and at most 15 subauthority DWORDs.
const MAX_SID_WORDS: usize = 2 + 15;
const SID_OFFSET: usize = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
const SID_HEADER: usize = offset_of!(SID, SubAuthority);
const ACL_WORDS: usize = (size_of::<ACL>() + SID_OFFSET) / size_of::<u32>() + MAX_SID_WORDS;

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

struct LocalDescriptor {
  raw: NonNull<c_void>,
  owner: Option<NonNull<c_void>>,
  dacl: Option<NonNull<ACL>>,
}

impl LocalDescriptor {
  fn read(file: &File) -> io::Result<Self> {
    let mut raw = null_mut();
    let mut owner = null_mut();
    let mut dacl = null_mut();
    // SAFETY: the file is live and the descriptor, owner and DACL output slots are writable.
    let status = unsafe {
      GetSecurityInfo(
        file.as_raw_handle(),
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &raw mut owner,
        null_mut(),
        &raw mut dacl,
        null_mut(),
        &raw mut raw,
      )
    };
    if status != ERROR_SUCCESS {
      return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(status.to_ne_bytes())));
    }
    let raw = NonNull::new(raw).ok_or_else(|| invalid("file security descriptor is missing"))?;
    // The owner and DACL borrow from the one allocation owned by raw.
    Ok(Self {
      raw,
      owner: NonNull::new(owner),
      dacl: NonNull::new(dacl),
    })
  }

  fn has_owner_dacl(&self, user: &TokenUserBuffer) -> io::Result<bool> {
    let (Some(owner), Some(dacl)) = (self.owner, self.dacl) else {
      return Ok(false);
    };
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: self owns the live descriptor and both outputs are writable.
    if unsafe { GetSecurityDescriptorControl(self.raw.as_ptr(), &raw mut control, &raw mut revision) } == 0 {
      return Err(io::Error::last_os_error());
    }
    if control & SE_DACL_PROTECTED == 0 {
      return Ok(false);
    }

    let sid = user.user.User.Sid;
    // SAFETY: the owner SID is live in self and the token SID is live in user.
    if unsafe { EqualSid(owner.as_ptr(), sid) } == 0 {
      return Ok(false);
    }
    if !dacl.addr().get().is_multiple_of(align_of::<u32>()) {
      return Err(invalid("file DACL is misaligned"));
    }
    // SAFETY: The descriptor owns this live, DWORD-aligned DACL.
    if unsafe { IsValidAcl(dacl.as_ptr()) } == 0 {
      return Err(invalid("invalid file DACL"));
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    let info_size = u32::try_from(size_of_val(&info)).map_err(io::Error::other)?;
    // SAFETY: dacl is a live, DWORD-aligned ACL and info is writable for info_size bytes.
    if unsafe { GetAclInformation(dacl.as_ptr(), (&raw mut info).cast(), info_size, AclSizeInformation) } == 0 {
      return Err(io::Error::last_os_error());
    }
    if info.AceCount != 1 {
      return Ok(false);
    }

    let mut ace = null_mut();
    // SAFETY: the live DACL contains one ACE and the output slot is writable.
    if unsafe { GetAce(dacl.as_ptr(), 0, &raw mut ace) } == 0 {
      return Err(io::Error::last_os_error());
    }
    if ace.is_null() || !ace.cast::<u32>().is_aligned() {
      return Err(invalid("file DACL returned a missing or misaligned ACE"));
    }
    let acl_size = usize::try_from(info.AclBytesInUse).map_err(io::Error::other)?;
    // SAFETY: self owns the validated DACL, whose initialized extent is AclBytesInUse.
    let acl = unsafe { std::slice::from_raw_parts(dacl.as_ptr().cast::<u8>(), acl_size) };
    let ace = ace
      .addr()
      .checked_sub(acl.as_ptr().addr())
      .filter(|&offset| offset >= size_of::<ACL>())
      .and_then(|offset| acl.get(offset..))
      .ok_or_else(|| invalid("file ACE header lies outside the DACL"))?;
    let &[kind, flags, size_lo, size_hi] = ace
      .first_chunk::<{ size_of::<ACE_HEADER>() }>()
      .ok_or_else(|| invalid("file ACE header lies outside the DACL"))?;
    let size = usize::from(u16::from_le_bytes([size_lo, size_hi]));
    let ace = ace
      .get(..size)
      .filter(|_| size >= size_of::<ACE_HEADER>() && size.is_multiple_of(size_of::<u32>()))
      .ok_or_else(|| invalid("file ACE has an invalid size"))?;
    if u32::from(kind) != ACCESS_ALLOWED_ACE_TYPE || flags != 0 {
      return Ok(false);
    }
    let sid_bytes = ace
      .get(SID_OFFSET..)
      .filter(|bytes| bytes.len() >= SID_HEADER)
      .ok_or_else(|| invalid("file ACE does not contain a SID header"))?;
    let &count = sid_bytes
      .get(offset_of!(SID, SubAuthorityCount))
      .ok_or_else(|| invalid("file ACE does not contain a SID header"))?;
    // SAFETY: GetSidLengthRequired takes a count by value and reads no SID memory.
    let sid_size = unsafe { GetSidLengthRequired(count) } as usize;
    if sid_size > sid_bytes.len() {
      return Err(invalid("file ACE contains a truncated SID"));
    }
    let ace_sid: PSID = sid_bytes.as_ptr().cast_mut().cast();
    // SAFETY: the complete, DWORD-aligned SID lies within the live ACE.
    if unsafe { IsValidSid(ace_sid) } == 0 {
      return Err(invalid("file ACE contains an invalid SID"));
    }

    let mask = ace
      .get(offset_of!(ACCESS_ALLOWED_ACE, Mask)..SID_OFFSET)
      .and_then(<[u8]>::first_chunk)
      .ok_or_else(|| invalid("file ACE does not contain an access mask"))?;
    let mask = u32::from_le_bytes(*mask);
    // SAFETY: both SIDs are valid and are live in the descriptor and token buffer, respectively.
    Ok(mask == FILE_ALL_ACCESS && unsafe { EqualSid(ace_sid, sid) } != 0)
  }
}

impl Drop for LocalDescriptor {
  fn drop(&mut self) {
    // SAFETY: this descriptor was allocated by GetSecurityInfo for the caller.
    unsafe { LocalFree(self.raw.as_ptr()) };
  }
}

fn has_owner_dacl(file: &File, user: &TokenUserBuffer) -> io::Result<bool> {
  LocalDescriptor::read(file)?.has_owner_dacl(user)
}

fn invalid(message: &'static str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
pub(super) fn assert_owner_only(path: &Path) {
  let file = File::open(path).unwrap();
  let is_private = with_current_user(|user| has_owner_dacl(&file, user)).unwrap();
  assert!(is_private, "expected a protected owner-only DACL on {}", path.display());
}
