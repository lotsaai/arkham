use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
  FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
  WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{Impersonation, WindowsPrivateTemp, WindowsWorkspaceWrite, WindowsWritePolicy};

fn caller() -> OwnedHandle {
  let mut token = null_mut();
  // SAFETY: The process pseudo-handle and output slot are live.
  let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut token) };
  assert_ne!(opened, 0);
  // SAFETY: OpenProcessToken succeeded and transferred a token handle.
  unsafe { OwnedHandle::from_raw_handle(token) }
}

fn directory(path: &Path, access: u32) -> OwnedHandle {
  OpenOptions::new()
    .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | access)
    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
    .open(path)
    .unwrap()
    .into()
}

fn workspace(operator: &OwnedHandle, root: &Path, parent: &Path) -> WindowsWorkspaceWrite {
  WindowsWorkspaceWrite::prepare(operator.as_handle(), directory(root, WRITE_DAC | WRITE_OWNER), directory(parent, 0)).unwrap()
}

fn private(operator: &OwnedHandle, root: &Path, parent: &Path) -> WindowsPrivateTemp {
  WindowsPrivateTemp::prepare(operator.as_handle(), directory(root, WRITE_DAC | WRITE_OWNER), directory(parent, 0)).unwrap()
}

fn denied(result: std::io::Result<impl std::fmt::Debug>) {
  assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn the_workspace_and_each_live_temp_grant_authorize_different_writes() {
  let fixture = tempfile::tempdir().unwrap();
  let parent = fixture.path();
  let project = parent.join("project");
  let first = parent.join("first-session");
  let second = parent.join("second-session");
  let ambient = parent.join("ambient.txt");
  for path in [&project, &first, &second] {
    fs::create_dir(path).unwrap();
  }
  let existing = project.join("existing.txt");
  let created = project.join("created.txt");
  fs::write(&existing, b"original").unwrap();
  fs::write(&ambient, b"operator only").unwrap();
  let operator = caller();
  let standing = workspace(&operator, &project, parent);
  let first_policy = WindowsWritePolicy::new(Some(standing), private(&operator, &first, parent)).unwrap();
  let second_temp = private(&operator, &second, parent);
  assert_eq!(second_temp.path().unwrap(), second.canonicalize().unwrap());
  let second_policy = WindowsWritePolicy::new(None, second_temp).unwrap();
  let first_token = first_policy.restricted_token(operator.as_handle()).unwrap();
  let second_token = second_policy.restricted_token(operator.as_handle()).unwrap();

  let guest = Impersonation::for_user(first_token.as_handle()).unwrap();
  fs::write(&existing, b"changed").unwrap();
  fs::write(&created, b"new").unwrap();
  fs::write(first.join("session.txt"), b"allowed").unwrap();
  for file in [&existing, &created] {
    denied(OpenOptions::new().access_mode(WRITE_DAC).open(file));
    denied(OpenOptions::new().access_mode(WRITE_OWNER).open(file));
  }
  denied(File::create(second.join("foreign.txt")));
  denied(fs::remove_file(&ambient));
  assert_eq!(fs::read(&ambient).unwrap(), b"operator only");
  drop(guest);

  let guest = Impersonation::for_user(second_token.as_handle()).unwrap();
  denied(File::create(first.join("foreign.txt")));
  denied(File::create(project.join("second-workspace-edit.txt")));
  fs::write(second.join("session.txt"), b"allowed").unwrap();
  drop(guest);

  first_policy.into_private_temp().revoke(operator.as_handle()).unwrap();
  let guest = Impersonation::for_user(first_token.as_handle()).unwrap();
  denied(File::create(first.join("revoked.txt")));
  denied(File::create(first.join("session.txt")));
  drop(guest);
  second_policy.into_private_temp().revoke(operator.as_handle()).unwrap();
}

#[test]
fn read_only_preserves_ambient_reads_without_workspace_or_temp_writes() {
  let fixture = tempfile::tempdir().unwrap();
  let parent = fixture.path();
  let project = parent.join("project");
  let temp = parent.join("read-only-temp");
  fs::create_dir(&project).unwrap();
  fs::create_dir(&temp).unwrap();
  let existing = project.join("existing.txt");
  fs::write(&existing, b"ambient").unwrap();
  let operator = caller();
  let _standing = workspace(&operator, &project, parent);
  let private = WindowsPrivateTemp::prepare_read_only(
    operator.as_handle(),
    directory(&temp, WRITE_DAC | WRITE_OWNER),
    directory(parent, 0),
  )
  .unwrap();
  let policy = WindowsWritePolicy::new(None, private).unwrap();
  let token = policy.restricted_token(operator.as_handle()).unwrap();

  let guest = Impersonation::for_user(token.as_handle()).unwrap();
  assert_eq!(fs::read(&existing).unwrap(), b"ambient");
  denied(fs::write(&existing, b"changed"));
  denied(File::create(project.join("new.txt")));
  denied(File::create(temp.join("temp.txt")));
  drop(guest);

  policy.into_private_temp().revoke(operator.as_handle()).unwrap();
}

#[test]
fn a_grant_cannot_bypass_root_deletion_through_its_parent() {
  let fixture = tempfile::tempdir().unwrap();
  let parent = fixture.path();
  let project = parent.join("project");
  let misplaced_temp = project.join("misplaced-session");
  fs::create_dir_all(&misplaced_temp).unwrap();
  let operator = caller();
  let standing = workspace(&operator, &project, parent);
  let policy = WindowsWritePolicy::new(Some(standing), private(&operator, &misplaced_temp, &project)).unwrap();

  let error = policy.restricted_token(operator.as_handle()).unwrap_err();
  assert!(matches!(error, crate::Error::Io(error) if error.kind() == std::io::ErrorKind::PermissionDenied));
  policy.into_private_temp().revoke(operator.as_handle()).unwrap();
}
