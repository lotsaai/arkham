//! Discretionary grants and mandatory labels on operator-opened handles.

use std::ffi::c_void;
use std::io;
use std::marker::PhantomData;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
use std::ptr::{NonNull, null_mut};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
  ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AccessCheck, AddAccessAllowedAceEx, AddAce, AddMandatoryAce, CONTAINER_INHERIT_ACE,
  CreateWellKnownSid, DACL_SECURITY_INFORMATION, DuplicateToken, EqualSid, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, GetAce,
  INHERITED_ACE, InitializeAcl, IsValidAcl, IsValidSid, LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
  PRIVILEGE_SET, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE, SecurityIdentification,
  WinCreatorOwnerRightsSid, WinLowLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::{
  FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, READ_CONTROL,
};
use windows_sys::Win32::System::SystemServices::{
  ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, SYSTEM_MANDATORY_LABEL_ACE_TYPE, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
};

use super::{UserSid, WindowsCapability};

const INHERIT: u32 = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
const WRITE: u32 = FILE_GENERIC_WRITE | FILE_DELETE_CHILD;
const ADDED_ACE_SIZE: usize = size_of::<ACCESS_ALLOWED_ACE>() + SECURITY_MAX_SID_SIZE as usize;

pub(super) fn prepare_workspace(handle: BorrowedHandle<'_>, capability: &WindowsCapability) -> io::Result<()> {
  let previous = Descriptor::read(handle)?;
  let owner_rights = Sid::known(WinCreatorOwnerRightsSid)?;
  let source = previous.dacl()?;
  let mut inherited_at = None;
  let mut has_grant = false;
  let mut has_owner = false;
  for index in 0..source.count() {
    let ace = source.ace(index)?;
    let flags = u32::from(ace.header().AceFlags);
    let mask = ace.mask();
    let sid = ace.sid();
    if flags & INHERITED_ACE != 0 {
      if ace.kind() == ACCESS_DENIED_ACE_TYPE {
        return Err(invalid("workspace inherits a denial that the explicit grant could override"));
      }
      inherited_at.get_or_insert(index);
    } else if inherited_at.is_some() {
      return Err(invalid("workspace DACL has explicit entries after inherited entries"));
    }
    if !matches!(ace.kind(), ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE) {
      return Err(invalid("unsupported workspace DACL entry"));
    }
    if same_sid(sid, capability.as_sid()) {
      if has_grant || ace.kind() != ACCESS_ALLOWED_ACE_TYPE || flags != INHERIT || mask != WRITE {
        return Err(invalid("workspace already has a conflicting capability entry"));
      }
      has_grant = true;
    }
    if same_sid(sid, owner_rights.as_ptr()) && flags == INHERIT && ace.kind() == ACCESS_ALLOWED_ACE_TYPE && mask == READ_CONTROL {
      has_owner = true;
    }
  }
  let label = checked_label(handle)?;
  if has_grant && has_owner {
    if label.is_some() {
      apply(handle, None, label, 0)?;
    }
  } else {
    let insert = inherited_at.unwrap_or(source.count());
    let mut acl = Acl::new(source.size() + 2 * ADDED_ACE_SIZE)?;
    for index in 0..insert {
      acl.copy(source.ace(index)?)?;
    }
    append_workspace(&mut acl, capability, &owner_rights, has_grant, has_owner)?;
    for index in insert..source.count() {
      acl.copy(source.ace(index)?)?;
    }
    apply(handle, Some(&mut acl), label, DACL_SECURITY_INFORMATION)?;
  }
  Ok(())
}

fn append_workspace(acl: &mut Acl, capability: &WindowsCapability, owner_rights: &Sid, has_grant: bool, has_owner: bool) -> io::Result<()> {
  if !has_grant {
    acl.allow(INHERIT, WRITE, capability.as_sid())?;
  }
  if !has_owner {
    // An OWNER RIGHTS ACE suppresses the owner's implicit WRITE_DAC. It is
    // inherited even by objects the operator or the restricted guest creates.
    acl.allow(INHERIT, READ_CONTROL, owner_rights.as_ptr())?;
  }
  Ok(())
}

pub(super) fn set_private(handle: BorrowedHandle<'_>, operator: &UserSid, capability: Option<&WindowsCapability>) -> io::Result<()> {
  let previous = Descriptor::read(handle)?;
  let owner_rights = Sid::known(WinCreatorOwnerRightsSid)?;
  let source = previous.dacl()?;
  for index in 0..source.count() {
    if source.ace(index)?.kind() != ACCESS_ALLOWED_ACE_TYPE {
      return Err(invalid("private directory has a denial or unsupported DACL entry"));
    }
  }
  let mut acl = Acl::new(size_of::<ACL>() + 3 * ADDED_ACE_SIZE)?;
  acl.allow(INHERIT, FILE_ALL_ACCESS, operator.sid())?;
  acl.allow(INHERIT, READ_CONTROL, owner_rights.as_ptr())?;
  let label = if let Some(capability) = capability {
    acl.allow(INHERIT, WRITE, capability.as_sid())?;
    checked_label(handle)?
  } else {
    None
  };
  apply(
    handle,
    Some(&mut acl),
    label,
    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
  )
}

pub(super) fn has_low_label(descriptor: &Descriptor) -> io::Result<bool> {
  label_matches(descriptor, &Sid::known(WinLowLabelSid)?)
}

fn label_matches(descriptor: &Descriptor, low: &Sid) -> io::Result<bool> {
  if let Some(labels) = descriptor.sacl()? {
    if labels.count() > 1 {
      return Err(invalid("directory has more than one mandatory label"));
    }
    if labels.count() == 1 {
      let label = labels.ace(0)?;
      if label.kind() != SYSTEM_MANDATORY_LABEL_ACE_TYPE || label.mask() != SYSTEM_MANDATORY_LABEL_NO_WRITE_UP {
        return Err(invalid("directory has an unsupported mandatory label policy"));
      }
      return Ok(same_sid(label.sid(), low.as_ptr()) && u32::from(label.header().AceFlags) == INHERIT);
    }
  }
  Ok(false)
}

fn checked_label(handle: BorrowedHandle<'_>) -> io::Result<Option<Acl>> {
  let low = Sid::known(WinLowLabelSid)?;
  if label_matches(&Descriptor::query(handle, LABEL_SECURITY_INFORMATION)?, &low)? {
    return Ok(None);
  }
  let mut labels = Acl::new(size_of::<ACL>() + ADDED_ACE_SIZE)?;
  // SAFETY: The ACL is initialized and has space for the live, valid label SID.
  if unsafe {
    AddMandatoryAce(
      labels.ptr(),
      ACL_REVISION,
      INHERIT,
      SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
      low.as_ptr(),
    )
  } == 0
  {
    return Err(io::Error::last_os_error());
  }
  Ok(Some(labels))
}

fn apply(handle: BorrowedHandle<'_>, dacl: Option<&mut Acl>, mut label: Option<Acl>, mut info: u32) -> io::Result<()> {
  let dacl = dacl.map_or(null_mut(), Acl::ptr);
  let sacl = label.as_mut().map_or(null_mut(), Acl::ptr);
  if !sacl.is_null() {
    info |= LABEL_SECURITY_INFORMATION;
  }
  // SAFETY: The handle and ACLs remain live throughout the call. No owner,
  // group or unrelated audit information is modified.
  let status = unsafe { SetSecurityInfo(handle.as_raw_handle(), SE_FILE_OBJECT, info, null_mut(), null_mut(), dacl, sacl) };
  status_result(status)
}

pub(super) struct Descriptor {
  raw: PSECURITY_DESCRIPTOR,
  dacl: *mut ACL,
  sacl: *mut ACL,
}

impl Descriptor {
  pub(super) fn read(handle: BorrowedHandle<'_>) -> io::Result<Self> {
    Self::query(
      handle,
      OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
    )
  }

  fn query(handle: BorrowedHandle<'_>, info: u32) -> io::Result<Self> {
    let mut result = Self {
      raw: null_mut(),
      dacl: null_mut(),
      sacl: null_mut(),
    };
    let dacl = if info & DACL_SECURITY_INFORMATION == 0 {
      null_mut()
    } else {
      &raw mut result.dacl
    };
    let sacl = if info & LABEL_SECURITY_INFORMATION == 0 {
      null_mut()
    } else {
      &raw mut result.sacl
    };
    // SAFETY: The output slots are writable. Returned pointers borrow from the
    // single LocalFree allocation in raw.
    let status = unsafe {
      GetSecurityInfo(
        handle.as_raw_handle(),
        SE_FILE_OBJECT,
        info,
        null_mut(),
        null_mut(),
        dacl,
        sacl,
        &raw mut result.raw,
      )
    };
    status_result(status)?;
    Ok(result)
  }

  fn dacl(&self) -> io::Result<AclRef<'_>> {
    let dacl = NonNull::new(self.dacl).ok_or_else(|| invalid("directory has a null DACL"))?;
    AclRef::new(self, dacl)
  }

  fn sacl(&self) -> io::Result<Option<AclRef<'_>>> {
    NonNull::new(self.sacl).map(|sacl| AclRef::new(self, sacl)).transpose()
  }
}

impl Drop for Descriptor {
  fn drop(&mut self) {
    // SAFETY: GetSecurityInfo transfers one allocation which includes its ACLs.
    unsafe { LocalFree(self.raw) };
  }
}

struct Acl(Vec<u32>);

impl Acl {
  fn new(bytes: usize) -> io::Result<Self> {
    let mut acl = Self(vec![0; bytes.div_ceil(size_of::<u32>())]);
    let len = u32::try_from(acl.0.len() * size_of::<u32>()).map_err(io::Error::other)?;
    // SAFETY: The buffer is aligned and provides len bytes of writable storage.
    if unsafe { InitializeAcl(acl.ptr(), len, ACL_REVISION) } == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(acl)
  }

  fn ptr(&mut self) -> *mut ACL {
    self.0.as_mut_ptr().cast()
  }

  fn allow(&mut self, flags: u32, mask: u32, sid: PSID) -> io::Result<()> {
    if sid.is_null() {
      return Err(invalid("directory ACL entry has no SID"));
    }
    // SAFETY: The initialized ACL and the SID owned by the caller are live.
    if unsafe { AddAccessAllowedAceEx(self.ptr(), ACL_REVISION, flags, mask, sid) } == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(())
  }

  fn copy(&mut self, ace: Ace<'_>) -> io::Result<()> {
    // SAFETY: The initialized ACL and the complete ACE from GetAce are live.
    if unsafe { AddAce(self.ptr(), ACL_REVISION, u32::MAX, ace.raw.cast(), u32::from(ace.header().AceSize)) } == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(())
  }
}

struct AclRef<'a> {
  raw: NonNull<ACL>,
  borrow: PhantomData<&'a Descriptor>,
}

impl<'a> AclRef<'a> {
  fn new(_descriptor: &'a Descriptor, raw: NonNull<ACL>) -> io::Result<Self> {
    // SAFETY: The borrowed descriptor owns the allocation containing this ACL.
    if unsafe { IsValidAcl(raw.as_ptr()) } == 0 {
      return Err(invalid("invalid directory ACL"));
    }
    Ok(Self { raw, borrow: PhantomData })
  }

  fn count(&self) -> u32 {
    // SAFETY: The validated ACL header remains live in the descriptor.
    unsafe { self.raw.as_ref().AceCount.into() }
  }

  fn size(&self) -> usize {
    // SAFETY: The validated ACL header remains live in the descriptor.
    unsafe { self.raw.as_ref().AclSize.into() }
  }

  fn ace(&self, index: u32) -> io::Result<Ace<'_>> {
    let mut raw = null_mut::<c_void>();
    // SAFETY: The descriptor and output slot are live; GetAce checks the index.
    if unsafe { GetAce(self.raw.as_ptr(), index, &raw mut raw) } == 0 {
      return Err(io::Error::last_os_error());
    }
    let ace = Ace { raw, borrow: PhantomData };
    let header = ace.header();
    if !matches!(
      u32::from(header.AceType),
      ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE | SYSTEM_MANDATORY_LABEL_ACE_TYPE
    ) || usize::from(header.AceSize) < SID_OFFSET + SID_HEADER
    {
      return Err(invalid("directory contains an unsupported ACL entry"));
    }
    // SAFETY: The SID header is within the validated ACE; its second byte
    // gives the length of the SID's trailing array of DWORD subauthorities.
    let subauthority_count = unsafe { ace.sid().cast::<u8>().add(1).read() };
    if usize::from(header.AceSize) < SID_OFFSET + SID_HEADER + usize::from(subauthority_count) * size_of::<u32>() {
      return Err(invalid("directory contains a truncated SID"));
    }
    // SAFETY: The full SID is contained in this ACE.
    if unsafe { IsValidSid(ace.sid()) } == 0 {
      return Err(invalid("directory contains an invalid SID"));
    }
    Ok(ace)
  }
}

const SID_OFFSET: usize = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
const SID_HEADER: usize = 8;

#[derive(Clone, Copy)]
struct Ace<'a> {
  raw: *const c_void,
  borrow: PhantomData<&'a ACL>,
}

impl Ace<'_> {
  fn header(self) -> ACE_HEADER {
    // SAFETY: GetAce returned an aligned ACE owned by the borrowed ACL.
    unsafe { self.raw.cast::<ACE_HEADER>().read() }
  }

  fn kind(self) -> u32 {
    self.header().AceType.into()
  }

  fn mask(self) -> u32 {
    // SAFETY: All supported ACE variants have this layout up to the SID.
    unsafe { (*self.raw.cast::<ACCESS_ALLOWED_ACE>()).Mask }
  }

  fn sid(self) -> PSID {
    // SAFETY: All supported ACE variants store their SID at the same offset.
    unsafe { self.raw.cast::<u8>().add(SID_OFFSET).cast_mut().cast() }
  }
}

struct Sid([u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()]);

impl Sid {
  fn known(kind: i32) -> io::Result<Self> {
    let mut sid = Self([0; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()]);
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: The output is DWORD-aligned and has the documented maximum size.
    if unsafe { CreateWellKnownSid(kind, null_mut(), sid.0.as_mut_ptr().cast(), &raw mut size) } == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(sid)
  }

  fn as_ptr(&self) -> PSID {
    self.0.as_ptr().cast_mut().cast()
  }
}

fn same_sid(left: PSID, right: PSID) -> bool {
  // SAFETY: Both pointers reference live SIDs from Windows ACL or SID APIs.
  unsafe { EqualSid(left, right) != 0 }
}

pub(super) struct FileAccess(OwnedHandle);

impl FileAccess {
  pub(super) fn new(token: BorrowedHandle<'_>) -> io::Result<Self> {
    let mut raw = null_mut();
    // SAFETY: AccessCheck needs an impersonation token. The input token and
    // output slot are live; success transfers an owned token handle.
    if unsafe { DuplicateToken(token.as_raw_handle(), SecurityIdentification, &raw mut raw) } == 0 {
      return Err(io::Error::last_os_error());
    }
    // SAFETY: DuplicateToken returned a valid handle on success.
    Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
  }

  pub(super) fn allows(&self, descriptor: &Descriptor, desired: u32) -> io::Result<bool> {
    let mapping = GENERIC_MAPPING {
      GenericRead: FILE_GENERIC_READ,
      GenericWrite: FILE_GENERIC_WRITE,
      GenericExecute: FILE_GENERIC_EXECUTE,
      GenericAll: FILE_ALL_ACCESS,
    };
    let mut privileges = PRIVILEGE_SET::default();
    let mut len = u32::try_from(size_of_val(&privileges)).map_err(io::Error::other)?;
    let mut granted = 0;
    let mut access = 0;
    // SAFETY: The descriptor, token and mapping are live; the output buffers
    // hold the requested access status and the one possible privilege.
    if unsafe {
      AccessCheck(
        descriptor.raw,
        self.0.as_raw_handle(),
        desired,
        &raw const mapping,
        &raw mut privileges,
        &raw mut len,
        &raw mut granted,
        &raw mut access,
      )
    } == 0
    {
      return Err(io::Error::last_os_error());
    }
    Ok(access != 0)
  }
}

fn status_result(status: u32) -> io::Result<()> {
  if status == ERROR_SUCCESS {
    Ok(())
  } else {
    Err(io::Error::from_raw_os_error(status.cast_signed()))
  }
}

fn invalid(message: &'static str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, message)
}
