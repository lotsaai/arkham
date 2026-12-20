//! Handle-based workspace and private-temp grants for write-restricted tokens.

mod acl;
#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null_mut;

use windows_sys::Win32::Security::{IsWellKnownSid, WinLocalSystemSid};
use windows_sys::Win32::Storage::FileSystem::{
  DELETE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DELETE_CHILD,
  FILE_ID_INFO, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileAttributeTagInfo, FileIdInfo, GetFileInformationByHandleEx,
  GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, VOLUME_NAME_DOS, VOLUME_NAME_GUID, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoCreateGuid;

use super::session::Impersonation;
use super::token::UserSid;
use super::{WindowsCapability, WindowsRestrictedToken};
use crate::Result;

/// A standing write capability attached to one local workspace directory.
#[derive(Debug)]
pub struct WindowsWorkspaceWrite {
  directory: Directory,
  capability: WindowsCapability,
}

impl WindowsWorkspaceWrite {
  /// Prepare a standing workspace grant using handles opened under operator authority.
  ///
  /// Use validated absolute native directories. Open both handles without delete
  /// sharing or `MAXIMUM_ALLOWED`, with `FILE_READ_ATTRIBUTES | READ_CONTROL`
  /// and, for the root, `WRITE_DAC | WRITE_OWNER`. Do not inherit these handles
  /// into a guest. `operator` must be the authenticated operator token; ACL
  /// inheritance is applied while impersonating that identity.
  ///
  /// # Errors
  ///
  /// Fails if the handles are not for a local directory and its direct parent,
  /// the ACL cannot be extended without overriding a denial, or setting security fails.
  pub fn prepare(operator: BorrowedHandle<'_>, root: OwnedHandle, parent: OwnedHandle) -> Result<Self> {
    let _operator = impersonate_operator(operator, &mut UserSid::default())?;
    let (directory, volume) = Directory::new(root, parent)?;
    let mut info = MaybeUninit::<FILE_ID_INFO>::uninit();
    Directory::query(directory.root.as_handle(), FileIdInfo, &mut info)?;
    // SAFETY: The successful FileIdInfo call initialized the FILE_ID_INFO.
    let info = unsafe { info.assume_init() };
    let id = u128::from_be_bytes(info.FileId.Identifier);
    let capability = WindowsCapability::derive(&format!("Arkham-Workspace-{volume}-{id:032x}"))?;
    acl::prepare_workspace(directory.root.as_handle(), &capability)?;
    Ok(Self { directory, capability })
  }

  /// Compare the already-canonical native workspace path against the pinned directory handle.
  ///
  /// # Errors
  ///
  /// Fails if Windows cannot query the directory's current native name.
  pub fn matches_path(&self, path: &Path) -> Result<bool> {
    Ok(self.directory.matches_path(path)?)
  }
}

/// A revocable grant on an exclusively created session temp directory.
#[derive(Debug)]
pub struct WindowsPrivateTemp {
  directory: Directory,
  capability: WindowsCapability,
  access: TempAccess,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TempAccess {
  ReadOnly,
  Write,
}

impl WindowsPrivateTemp {
  /// Grant writes on a newly created, empty session directory.
  ///
  /// The operator must create a fresh randomly named directory outside every
  /// enrolled workspace and supply its handles with the access and sharing
  /// documented by [`WindowsWorkspaceWrite::prepare`]. ACL changes run while
  /// impersonating the authenticated operator.
  ///
  /// # Errors
  ///
  /// Fails if a directory or its parent cannot be identified or secured.
  pub fn prepare(operator: BorrowedHandle<'_>, root: OwnedHandle, parent: OwnedHandle) -> Result<Self> {
    Self::prepare_with(operator, root, parent, TempAccess::Write)
  }

  /// Prepare a private identity without granting writes on the session directory.
  ///
  /// The directory and handle requirements are the same as for [`Self::prepare`].
  ///
  /// # Errors
  ///
  /// Fails if a directory or its parent cannot be identified or secured.
  pub fn prepare_read_only(operator: BorrowedHandle<'_>, root: OwnedHandle, parent: OwnedHandle) -> Result<Self> {
    Self::prepare_with(operator, root, parent, TempAccess::ReadOnly)
  }

  fn prepare_with(operator: BorrowedHandle<'_>, root: OwnedHandle, parent: OwnedHandle, access: TempAccess) -> Result<Self> {
    let mut user = UserSid::default();
    let _operator = impersonate_operator(operator, &mut user)?;
    let (directory, _) = Directory::new(root, parent)?;
    let mut id = windows_sys::core::GUID::default();
    // SAFETY: The output slot is a writable GUID.
    let status = unsafe { CoCreateGuid(&raw mut id) };
    if status < 0 {
      return Err(io::Error::from_raw_os_error(status).into());
    }
    let tail = u64::from_be_bytes(id.data4);
    let capability = WindowsCapability::derive(&format!("Arkham-Temp-{:08x}{:04x}{:04x}{tail:016x}", id.data1, id.data2, id.data3))?;
    acl::set_private(
      directory.root.as_handle(),
      &user,
      (access == TempAccess::Write).then_some(&capability),
    )?;
    Ok(Self {
      directory,
      capability,
      access,
    })
  }

  /// Query the absolute DOS path of the pinned temp directory for the workload environment.
  ///
  /// # Errors
  ///
  /// Fails if Windows cannot name this pinned directory on a DOS volume.
  pub fn path(&self) -> Result<PathBuf> {
    Ok(Directory::name(self.directory.root.as_handle(), VOLUME_NAME_DOS)?)
  }

  /// Remove the session grant after terminating the entire job.
  ///
  /// Call before removing the directory, with the original authenticated
  /// operator token. Dropping the handle alone does not change the ACL.
  ///
  /// # Errors
  ///
  /// Fails if Windows cannot remove the grant from the directory ACL.
  pub fn revoke(self, operator: BorrowedHandle<'_>) -> Result<()> {
    if self.access == TempAccess::Write {
      let mut user = UserSid::default();
      let _operator = impersonate_operator(operator, &mut user)?;
      acl::set_private(self.directory.root.as_handle(), &user, None)?;
    }
    Ok(())
  }
}

/// Filesystem grants from operator preparation, retained for a restricted launch.
#[derive(Debug)]
pub struct WindowsWritePolicy {
  workspace: Option<WindowsWorkspaceWrite>,
  temp: WindowsPrivateTemp,
}

impl WindowsWritePolicy {
  /// Combine private temp with the standing workspace grant, if one is enlisted.
  ///
  /// Workspace-write always uses writable temp. Home sessions do not enlist a
  /// workspace, so their only writable directory is private temp. Read-only
  /// sessions supply read-only temp and no workspace grant.
  ///
  /// # Errors
  ///
  /// Fails if a workspace write grant is paired with read-only temp.
  pub fn new(workspace: Option<WindowsWorkspaceWrite>, temp: WindowsPrivateTemp) -> Result<Self> {
    if workspace.is_some() && temp.access != TempAccess::Write {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, "mismatched workspace and private-temp write grants").into());
    }
    Ok(Self { workspace, temp })
  }

  /// Create the low-integrity workload token and check both directory boundaries.
  ///
  /// This only uses supplied handles. It does not open or mutate caller paths.
  /// The full-access profile does not use this write-restricted token policy.
  ///
  /// # Errors
  ///
  /// Fails if token construction fails or the ACLs cannot enforce the intended writes.
  pub fn restricted_token(&self, primary: BorrowedHandle<'_>) -> Result<WindowsRestrictedToken> {
    let workspace = self.workspace.as_ref().map(|workspace| &workspace.capability);
    let token = WindowsRestrictedToken::new(primary, self.private_capability(), workspace.map_or(&[], std::slice::from_ref))?;
    let check = acl::FileAccess::new(token.as_handle())?;
    self.temp.directory.verify(&check, self.temp.access)?;
    if let Some(workspace) = &self.workspace {
      workspace.directory.verify(&check, TempAccess::Write)?;
    }
    Ok(token)
  }

  /// Return the private SID also used to secure session-local Windows objects.
  #[must_use]
  pub fn private_capability(&self) -> &WindowsCapability {
    &self.temp.capability
  }

  /// Return the temp grant for explicit operator-side teardown.
  #[must_use]
  pub fn into_private_temp(self) -> WindowsPrivateTemp {
    self.temp
  }
}

fn impersonate_operator(token: BorrowedHandle<'_>, user: &mut UserSid) -> Result<Impersonation> {
  user.query(token)?;
  // SAFETY: UserSid holds the SID returned from the live operator token.
  if unsafe { IsWellKnownSid(user.sid(), WinLocalSystemSid) } != 0 {
    return Err(
      io::Error::new(
        io::ErrorKind::PermissionDenied,
        "service identity cannot prepare workload directories",
      )
      .into(),
    );
  }
  Ok(Impersonation::for_user(token)?)
}

#[derive(Debug)]
struct Directory {
  root: OwnedHandle,
  parent: OwnedHandle,
}

impl Directory {
  fn new(root: OwnedHandle, parent: OwnedHandle) -> io::Result<(Self, String)> {
    let directory = Self { root, parent };
    directory.require_ntfs()?;
    let root_name = Self::name(directory.root.as_handle(), VOLUME_NAME_GUID)?;
    let parent_name = Self::name(directory.parent.as_handle(), VOLUME_NAME_GUID)?;
    if root_name.parent() != Some(parent_name.as_path()) {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected the directory's direct parent",
      ));
    }
    let Some(Component::Prefix(prefix)) = root_name.components().next() else {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a native local volume"));
    };
    let Prefix::Verbatim(volume) = prefix.kind() else {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected a native local volume GUID"));
    };
    Ok((directory, volume.to_string_lossy().into_owned()))
  }

  fn require_ntfs(&self) -> io::Result<()> {
    let mut name = [0u16; 5];
    // SAFETY: Only the five-character filesystem-name output is requested.
    if unsafe {
      GetVolumeInformationByHandleW(
        self.root.as_raw_handle(),
        null_mut(),
        0,
        null_mut(),
        null_mut(),
        null_mut(),
        name.as_mut_ptr(),
        5,
      )
    } == 0
    {
      return Err(io::Error::last_os_error());
    }
    if name != [u16::from(b'N'), u16::from(b'T'), u16::from(b'F'), u16::from(b'S'), 0] {
      return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sandbox writes require a local NTFS directory",
      ));
    }
    Ok(())
  }

  fn matches_path(&self, path: &Path) -> io::Result<bool> {
    let volume_flag = match path.components().next() {
      Some(Component::Prefix(prefix)) => match prefix.kind() {
        Prefix::VerbatimDisk(_) => VOLUME_NAME_DOS,
        Prefix::Verbatim(_) => VOLUME_NAME_GUID,
        _ => return Ok(false),
      },
      _ => return Ok(false),
    };
    let name = Self::name(self.root.as_handle(), volume_flag)?;
    // Folding a canonical directory component can identify a different NTFS
    // object when case sensitivity is enabled on an ancestor.
    Ok(name.as_os_str() == path.as_os_str())
  }

  fn name(handle: BorrowedHandle<'_>, volume_flag: u32) -> io::Result<PathBuf> {
    let mut attrs = MaybeUninit::<FILE_ATTRIBUTE_TAG_INFO>::uninit();
    Self::query(handle, FileAttributeTagInfo, &mut attrs)?;
    // SAFETY: The successful FileAttributeTagInfo call initialized the C record.
    let attrs = unsafe { attrs.assume_init() };
    if attrs.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != FILE_ATTRIBUTE_DIRECTORY {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected a directory without a reparse tag",
      ));
    }
    // SAFETY: A null buffer and zero length query the required buffer size.
    let len = unsafe { GetFinalPathNameByHandleW(handle.as_raw_handle(), null_mut(), 0, volume_flag) };
    if len == 0 {
      return Err(io::Error::last_os_error());
    }
    let mut name = vec![0; len as usize];
    // SAFETY: The buffer contains len writable UTF-16 code units.
    let used = unsafe { GetFinalPathNameByHandleW(handle.as_raw_handle(), name.as_mut_ptr(), len, volume_flag) };
    let name = match used {
      0 => return Err(io::Error::last_os_error()),
      used if used < len => name.get(..used as usize),
      _ => None,
    };
    let name = name.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "directory name changed during preparation"))?;
    Ok(PathBuf::from(OsString::from_wide(name)))
  }

  fn query<T>(handle: BorrowedHandle<'_>, class: i32, result: &mut MaybeUninit<T>) -> io::Result<()> {
    let len = u32::try_from(size_of::<T>()).map_err(io::Error::other)?;
    // SAFETY: The buffer is writable, aligned and sized exactly as specified.
    if unsafe { GetFileInformationByHandleEx(handle.as_raw_handle(), class, result.as_mut_ptr().cast(), len) } == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(())
  }

  fn verify(&self, check: &acl::FileAccess, access: TempAccess) -> io::Result<()> {
    const DATA_WRITES: [u32; 5] = [
      FILE_WRITE_DATA,
      FILE_ADD_SUBDIRECTORY,
      FILE_WRITE_ATTRIBUTES,
      FILE_WRITE_EA,
      FILE_DELETE_CHILD,
    ];
    let root = acl::Descriptor::read(self.root.as_handle())?;
    let parent = acl::Descriptor::read(self.parent.as_handle())?;
    // DELETE on the object and FILE_DELETE_CHILD on the parent are independent
    // ways for NTFS to grant deletion. Do not rewrite or rely on the parent label.
    if check.allows(&root, WRITE_DAC)?
      || check.allows(&root, WRITE_OWNER)?
      || check.allows(&root, DELETE)?
      || check.allows(&parent, FILE_DELETE_CHILD)?
    {
      return Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "directory ACL cannot enforce restricted writes",
      ));
    }
    match access {
      TempAccess::Write => {
        let data_writes = DATA_WRITES.into_iter().fold(0, |mask, right| mask | right);
        if !acl::has_low_label(&root)? {
          return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory lacks the required low mandatory integrity label",
          ));
        }
        if !check.allows(&root, data_writes)? {
          return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory ACL does not grant the required writes",
          ));
        }
      }
      TempAccess::ReadOnly => {
        for right in DATA_WRITES {
          if check.allows(&root, right)? {
            return Err(io::Error::new(
              io::ErrorKind::PermissionDenied,
              "read-only temp directory allows restricted writes",
            ));
          }
        }
      }
    }
    Ok(())
  }
}
