//! The decoy table of one sandbox: every piece of decoy material the
//! sandbox holds, generated on first use and kept, so every consumer and
//! every start of the daemon reads the same decoy for a secret.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::fs::{OpenOptions, metadata, remove_file, rename};
use std::fs::{create_dir_all, read_to_string};
#[cfg(unix)]
use std::io::Write as _;
use std::io::{Error as IoError, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use rand::random;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::config::{DEFAULT_PATTERN, fit_template, render_template};

/// Name to decoy material: decoy strings by env name, and the decoy keys,
/// seeds and guest client pairs the adapters name. The agent holds every
/// entry, so the table is not secret and lives in a plain file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Decoys(BTreeMap<String, String>);

impl Decoys {
  /// The table stored at `path`; an empty table when no file exists yet.
  pub(crate) fn read(path: &Path) -> Result<Self, Error> {
    match read_to_string(path) {
      Ok(text) => toml::from_str(&text).map_err(|source| Error::ParseFile {
        path: path.to_path_buf(),
        source: Box::new(source),
      }),
      Err(err) if err.kind() == ErrorKind::NotFound => Ok(Self::default()),
      Err(source) => Err(Error::ReadFile {
        path: path.to_path_buf(),
        source,
      }),
    }
  }

  /// Store the table at `path`, replacing the file in one rename.
  pub(crate) fn write(&self, path: &Path) -> Result<(), Error> {
    let text = toml::to_string(self).map_err(|source| Error::RenderDecoys { source })?;
    write_atomic(path, text.as_bytes()).map_err(|source| Error::WriteFile {
      path: path.to_path_buf(),
      source,
    })
  }

  /// The entry stored under `name`, if any.
  #[must_use]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.0.get(name).map(String::as_str)
  }

  /// The decoy for `env`: the stored one when its length is `len` (any
  /// length when `len` is `None`), else a fresh random one rendered from
  /// `template` at `len`, stored and returned. A length change means the
  /// real value was replaced, which is a new secret with a new decoy.
  pub fn decoy(&mut self, env: &str, template: &str, len: Option<usize>) -> String {
    if let Some(stored) = self.0.get(env)
      && len.is_none_or(|len| stored.len() == len)
    {
      return stored.clone();
    }
    let fresh = random_decoy(template, len);
    self.0.insert(env.to_string(), fresh.clone());
    fresh
  }

  /// The entry stored under `name`, or the one `generate` makes, stored and
  /// returned: an adapter's decoy key, seed or other material, kept so
  /// preparing the sandbox again hands it the same bytes.
  ///
  /// # Errors
  ///
  /// Returns `generate`'s error.
  pub fn material<E>(&mut self, name: &str, generate: impl FnOnce() -> Result<String, E>) -> Result<String, E> {
    if let Some(stored) = self.0.get(name) {
      return Ok(stored.clone());
    }
    let fresh = generate()?;
    self.0.insert(name.to_string(), fresh.clone());
    Ok(fresh)
  }

  /// The certificate and key stored for `name`, or the pair `generate`
  /// makes, stored and returned: a guest client identity, kept as one
  /// unit so the two halves always belong together.
  ///
  /// # Errors
  ///
  /// Returns `generate`'s error.
  pub fn pair<E>(&mut self, name: &str, generate: impl FnOnce() -> Result<(String, String), E>) -> Result<(String, String), E> {
    let (cert_name, key_name) = (format!("{name}.cert"), format!("{name}.key"));
    if let (Some(cert), Some(key)) = (self.0.get(&cert_name), self.0.get(&key_name)) {
      return Ok((cert.clone(), key.clone()));
    }
    let (cert, key) = generate()?;
    self.0.insert(cert_name, cert.clone());
    self.0.insert(key_name, key.clone());
    Ok((cert, key))
  }

  /// Store `decoy` for `env`: a credential that is another secret's real
  /// value carries that secret's decoy under its own name too.
  pub fn share(&mut self, env: &str, decoy: &str) {
    self.0.insert(env.to_string(), decoy.to_string());
  }
}

/// A random decoy rendered from `template` (the default pattern when empty),
/// its last encoded segment resized so the decoy is `len` bytes long. A
/// template that cannot reach `len` renders as hex of it.
#[must_use]
pub fn random_decoy(template: &str, len: Option<usize>) -> String {
  let template = if template.is_empty() { DEFAULT_PATTERN } else { template };
  let seed = hex::encode(random::<[u8; 32]>());
  let shaped = render_template(template, &seed);
  let Some(len) = len.filter(|len| *len != 0 && *len != shaped.len()) else {
    return shaped;
  };
  let fitted = fit_template(template, shaped.len(), len).unwrap_or_else(|| format!("{{hex:{len}}}"));
  render_template(&fitted, &seed)
}

/// Write `bytes` to a temporary file beside `path`, then atomically publish it.
/// The directory is created when missing, and an existing file keeps its permissions.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), IoError> {
  if let Some(dir) = path.parent() {
    create_dir_all(dir)?;
  }
  write_temp(path, bytes)
}

#[cfg(windows)]
fn write_temp(path: &Path, bytes: &[u8]) -> Result<(), IoError> {
  windows::write_temp(path, bytes, true)
}

/// Replace a config read from disk without recreating it if it disappears.
#[cfg(windows)]
pub(crate) fn replace_config_atomic(path: &Path, bytes: &[u8]) -> Result<(), IoError> {
  windows::write_temp(path, bytes, false)
}

#[cfg(unix)]
fn write_temp(path: &Path, bytes: &[u8]) -> Result<(), IoError> {
  let mut name = OsString::from(".");
  name.push(path.file_name().ok_or_else(|| IoError::from(ErrorKind::InvalidInput))?);
  name.push(".tmp");
  let temp = path.with_file_name(name);
  let mode = match metadata(path) {
    Ok(existing) => existing.permissions().mode(),
    Err(err) if err.kind() == ErrorKind::NotFound => 0o666,
    Err(err) => return Err(err),
  };
  // Created with the final mode, so content never sits in a wider file; a
  // temporary left by an interrupted write would keep its own mode.
  match remove_file(&temp) {
    Ok(()) => {}
    Err(err) if err.kind() == ErrorKind::NotFound => {}
    Err(err) => return Err(err),
  }
  let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&temp)?;
  file.write_all(bytes)?;
  file.sync_all()?;
  rename(&temp, path)
}

#[cfg(windows)]
mod windows {
  use std::ffi::{OsStr, c_void};
  use std::fs::{File, OpenOptions, canonicalize, remove_file, symlink_metadata};
  use std::io::{self, Write as _};
  use std::os::windows::ffi::OsStrExt as _;
  use std::os::windows::fs::MetadataExt as _;
  use std::os::windows::io::FromRawHandle as _;
  use std::path::Path;
  use std::ptr::{null, null_mut};

  use rand::random;
  use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
  use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
  use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
  use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, MoveFileExW, ReplaceFileW,
  };

  pub(super) fn write_temp(path: &Path, bytes: &[u8], create: bool) -> io::Result<()> {
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let parent = path
      .parent()
      .filter(|dir| !dir.as_os_str().is_empty())
      .unwrap_or_else(|| Path::new("."));
    // Canonicalizing the parent gives the Win32 calls absolute, long-path-safe names.
    let dir = canonicalize(parent)?;
    let path = dir.join(name);
    let replacing = match symlink_metadata(&path) {
      Ok(existing) if existing.is_file() && existing.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => true,
      Ok(_) => return Err(io::ErrorKind::InvalidInput.into()),
      Err(err) if create && err.kind() == io::ErrorKind::NotFound => false,
      Err(err) => return Err(err),
    };
    let temp = dir.join(format!(".arkham-{:032x}.tmp", random::<u128>()));
    let dest = WideString::new(path.as_os_str())?;
    let source = WideString::new(temp.as_os_str())?;
    let file = if replacing {
      // Approvals can copy inline secrets. Give the staging file a protected
      // DACL granting access only to its owner (OW), not inherited access.
      create_with_dacl(&source, "D:P(A;;FA;;;OW)")?
    } else {
      OpenOptions::new().write(true).create_new(true).open(&temp)?
    };

    let result = commit(file, bytes, &source, &dest, replacing);
    if result.is_err() {
      // Preserve the write/replace error even if cleaning up also fails.
      let _cleanup = remove_file(&temp);
    }
    result
  }

  fn commit(mut file: File, bytes: &[u8], source: &WideString, dest: &WideString, replacing: bool) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    let published = if replacing {
      // Zero flags require successful DACL and metadata preservation.
      // SAFETY: Both paths are NUL-terminated, and no backup or reserved arguments are used.
      unsafe { ReplaceFileW(dest.as_ptr(), source.as_ptr(), null(), 0, null(), null()) }
    } else {
      // SAFETY: Both paths are NUL-terminated. No overwrite flag: a racing creation keeps its DACL.
      unsafe { MoveFileExW(source.as_ptr(), dest.as_ptr(), 0) }
    };
    if published == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(())
  }

  struct WideString(Vec<u16>);

  impl WideString {
    fn new(value: &OsStr) -> io::Result<Self> {
      let mut wide: Vec<u16> = value.encode_wide().collect();
      if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
      }
      wide.push(0);
      Ok(Self(wide))
    }

    fn as_ptr(&self) -> *const u16 {
      self.0.as_ptr()
    }
  }

  struct LocalAllocation<T>(*mut T);

  impl<T> Drop for LocalAllocation<T> {
    fn drop(&mut self) {
      // SAFETY: The pointer is null or was allocated by Win32 for release with LocalFree.
      unsafe { LocalFree(self.0.cast()) };
    }
  }

  fn create_with_dacl(path: &WideString, dacl: &str) -> io::Result<File> {
    let sddl = WideString::new(OsStr::new(dacl))?;
    let mut descriptor = LocalAllocation::<c_void>(null_mut());
    // SAFETY: SDDL is NUL-terminated and the output pointer is writable.
    let converted =
      unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &raw mut descriptor.0, null_mut()) };
    if converted == 0 {
      return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
      nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
      lpSecurityDescriptor: descriptor.0,
      bInheritHandle: 0,
    };
    // SAFETY: The path is NUL-terminated and attributes borrows a live security descriptor.
    let handle = unsafe {
      CreateFileW(
        path.as_ptr(),
        GENERIC_WRITE,
        0,
        &raw const attributes,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL,
        null_mut(),
      )
    };
    if handle == INVALID_HANDLE_VALUE {
      return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW succeeded and transferred a uniquely owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
  }

  #[cfg(test)]
  mod tests {
    use std::fs::read_to_string;
    use std::os::windows::io::AsRawHandle as _;
    use std::slice;

    use tempfile::tempdir;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{
      ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    use super::super::{replace_config_atomic, write_atomic};
    use super::*;

    fn dacl(path: &Path) -> String {
      let file = File::open(path).unwrap();
      let mut descriptor = LocalAllocation::<c_void>(null_mut());
      // SAFETY: The file handle is live and only the security descriptor output is requested.
      let status = unsafe {
        GetSecurityInfo(
          file.as_raw_handle(),
          SE_FILE_OBJECT,
          DACL_SECURITY_INFORMATION,
          null_mut(),
          null_mut(),
          null_mut(),
          null_mut(),
          &raw mut descriptor.0,
        )
      };
      assert_eq!(status, ERROR_SUCCESS);
      let mut text = LocalAllocation::<u16>(null_mut());
      let mut len = 0;
      // SAFETY: The descriptor is live and both output pointers are writable.
      let status = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
          descriptor.0,
          SDDL_REVISION_1,
          DACL_SECURITY_INFORMATION,
          &raw mut text.0,
          &raw mut len,
        )
      };
      assert_ne!(status, 0);
      // SAFETY: Win32 reports the length of the allocated string, including its terminator.
      let units = unsafe { slice::from_raw_parts(text.0, usize::try_from(len).unwrap()) };
      let sddl = String::from_utf16(units.strip_suffix(&[0]).unwrap()).unwrap();
      let (control, aces) = sddl.split_once('(').unwrap();
      // ReplaceFileW may mark that auto-inheritance has been processed.
      // Keep comparing the protection flag and every ACE, including its inheritance flags.
      format!("{}({aces}", control.replace("AI", ""))
    }

    #[test]
    fn a_replaced_file_keeps_its_dacl() {
      let dir = tempdir().unwrap();
      let path = canonicalize(dir.path()).unwrap().join("config.toml");
      let mut original = create_with_dacl(&WideString::new(path.as_os_str()).unwrap(), "D:P(A;;FA;;;OW)(A;;FR;;;WD)").unwrap();
      original.write_all(b"first").unwrap();
      drop(original);

      let before = dacl(&path);
      write_atomic(&path, b"second").unwrap();

      assert_eq!(dacl(&path), before);
      assert_eq!(read_to_string(&path).unwrap(), "second");
    }

    #[test]
    fn replacing_a_removed_config_does_not_publish_its_old_contents() {
      let dir = tempdir().unwrap();
      let path = dir.path().join("config.toml");
      let err = replace_config_atomic(&path, b"old config").unwrap_err();
      assert_eq!(err.kind(), io::ErrorKind::NotFound);
      assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }
  }
}

#[cfg(test)]
mod tests {
  use std::convert::Infallible;

  use pretty_assertions::assert_eq;
  use tempfile::tempdir;

  use super::*;

  #[test]
  fn one_table_returns_one_decoy_per_name() {
    let mut decoys = Decoys::default();
    let first = decoys.decoy("GH_TOKEN", "ghp_{hex:40}", None);
    assert!(first.starts_with("ghp_"), "{first}");
    assert_eq!(first.len(), 44);
    assert_eq!(decoys.decoy("GH_TOKEN", "ghp_{hex:40}", None), first);
    assert_eq!(decoys.decoy("GH_TOKEN", "ghp_{hex:40}", Some(44)), first);
    assert_ne!(decoys.decoy("GH_OTHER", "ghp_{hex:40}", None), first);
  }

  #[test]
  fn two_tables_give_one_name_different_decoys() {
    let one = Decoys::default().decoy("GH_TOKEN", "ghp_{hex:40}", None);
    let two = Decoys::default().decoy("GH_TOKEN", "ghp_{hex:40}", None);
    assert_ne!(one, two);
  }

  #[test]
  fn a_length_change_gives_a_fresh_decoy_of_the_new_length() {
    let mut decoys = Decoys::default();
    let first = decoys.decoy("SERVICE_KEY", "sk-live-{hex:8}", Some(20));
    assert_eq!(first.len(), 20);
    let second = decoys.decoy("SERVICE_KEY", "sk-live-{hex:8}", Some(24));
    assert_eq!(second.len(), 24);
    assert!(second.starts_with("sk-live-"), "{second}");
    assert_eq!(decoys.get("SERVICE_KEY"), Some(second.as_str()));
  }

  #[test]
  fn read_and_write_keep_every_entry() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("decoys.toml");
    assert!(Decoys::read(&path).unwrap().get("GH_TOKEN").is_none());
    let mut decoys = Decoys::default();
    let first = decoys.decoy("GH_TOKEN", "ghp_{hex:40}", Some(44));
    let key = decoys.material("ssh-key", || Ok::<_, Infallible>("KEY".to_string())).unwrap();
    let pair = decoys
      .pair("guest", || Ok::<_, Infallible>(("CERT".to_string(), "PRIVATE".to_string())))
      .unwrap();
    decoys.write(&path).unwrap();
    let mut back = Decoys::read(&path).unwrap();
    assert_eq!(back.decoy("GH_TOKEN", "ghp_{hex:40}", Some(44)), first);
    let never = || -> Result<String, &str> { Err("generated again") };
    assert_eq!(back.material("ssh-key", never).unwrap(), key);
    let never_pair = || -> Result<(String, String), &str> { Err("generated again") };
    assert_eq!(back.pair("guest", never_pair).unwrap(), pair);
  }

  #[cfg(unix)]
  #[test]
  fn a_replaced_file_keeps_its_permission_bits() {
    use std::fs::{Permissions, set_permissions};
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.toml");
    write_atomic(&path, b"first").unwrap();
    set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    write_atomic(&path, b"second").unwrap();
    assert_eq!(metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(read_to_string(&path).unwrap(), "second");
  }
}
