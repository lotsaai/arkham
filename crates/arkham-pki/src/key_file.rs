#[cfg(unix)]
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

#[cfg(windows)]
mod windows;

#[cfg(unix)]
fn create_new(path: &Path) -> io::Result<File> {
  OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

#[cfg(windows)]
use windows::create_new;

pub(super) fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
  let mut file = create_new(path)?;
  file.write_all(contents)?;
  file.sync_all()
}

/// Write private key material to `path`, creating new files with owner-only access.
///
/// On Windows, an existing file is either already owner-only and unchanged or is
/// replaced by a new protected file; its old access controls are never reused.
///
/// # Errors
///
/// Returns an I/O error if the file cannot be written or the Windows file system
/// does not honor the protected access control list.
pub fn write_private_key(path: &Path, contents: &[u8]) -> io::Result<()> {
  #[cfg(unix)]
  {
    open_private_for_write(path)?.write_all(contents)
  }
  #[cfg(windows)]
  {
    windows::write_private_key(path, contents)
  }
}

#[cfg(unix)]
fn open_private_for_write(path: &Path) -> io::Result<File> {
  OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)
}

pub(super) fn sync_split_key(path: &Path, contents: &[u8]) -> io::Result<()> {
  #[cfg(unix)]
  {
    if !fs::read(path).is_ok_and(|existing| existing == contents) {
      let mut file = open_private_for_write(path)?;
      file.set_permissions(Permissions::from_mode(0o600))?;
      file.write_all(contents)?;
      file.sync_all()?;
    }
    Ok(())
  }
  #[cfg(windows)]
  {
    write_private_key(path, contents)
  }
}

#[cfg(all(test, unix))]
pub(super) fn assert_owner_only(path: &Path) {
  let mode = fs::metadata(path).unwrap().permissions().mode();
  assert_eq!(mode & 0o077, 0, "key mode was {mode:o}: {}", path.display());
}

#[cfg(all(test, windows))]
pub(super) fn assert_owner_only(path: &Path) {
  windows::assert_owner_only(path);
}
