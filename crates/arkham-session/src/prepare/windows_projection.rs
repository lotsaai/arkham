//! Convert operator-owned launch paths to the minifilter's exact-file rules.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::windows::io::AsRawHandle as _;
use std::path::{Component, Path, PathBuf, Prefix};

use arkham_launch_plan::{Bind, LaunchPlan};
use arkham_paths::Mount;
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Storage::FileSystem::{
  FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_NAME_NORMALIZED,
  FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_TYPE_DISK, FileIdInfo, GetFileInformationByHandleEx, GetFileType,
  GetFinalPathNameByHandleW, SECURITY_ANONYMOUS, SYNCHRONIZE, VOLUME_NAME_NT,
};

use crate::{Error, Result};

/// An exact-file policy entry owned by the operator's launch preparation.
#[derive(Debug)]
pub enum PinnedWindowsFile {
  /// Deny access to the original, including access by an unlisted alias.
  Deny {
    /// Read-only handle to the protected file.
    original: File,
  },
  /// Redirect read opens of the registered original name to the pinned decoy.
  Project {
    /// Read-only handle to the original at its registered name.
    original: File,
    /// Read-only handle to the previously prepared decoy bytes.
    forged: File,
  },
}

/// Pin the exact files the Windows minifilter needs from a prepared launch plan.
///
/// Call in the authenticated operator context, not as the service account.
/// Hold the returned handles until the driver has staged the policy. The
/// driver also protects the original file IDs when accessed by unlisted aliases.
///
/// # Errors
///
/// Returns an error if a required file cannot be pinned, a bind needs a directory
/// mount or an absent original, or the plan has conflicting names or file IDs.
/// Protected directory entries are resolved to their existing files; the driver
/// does not support a recursive directory rule or a virtual file name.
pub fn pin_windows_projection(plan: &LaunchPlan) -> Result<Vec<PinnedWindowsFile>> {
  let mut rules = Vec::new();
  for bind in &plan.binds {
    pin_bind(&mut rules, bind)?;
  }

  let mut visited = HashSet::new();
  let mut pending: Vec<_> = plan.protected.iter().map(|path| Cow::Borrowed(path.as_path())).collect();
  while let Some(path) = pending.pop() {
    let original = Pinned::open(&path, Follow::Target)?;
    if original.directory {
      if visited.insert(original.id) {
        for child in fs::read_dir(&path).map_err(|source| access_error(&path, source))? {
          let child = child.map_err(|source| access_error(&path, source))?;
          pending.push(Cow::Owned(child.path()));
        }
      }
    } else {
      insert(&mut rules, &path, original, None)?;
    }
  }

  Ok(rules.into_iter().map(Rule::into_entry).collect())
}

/// Select additional material files whose identities are not already protected.
///
/// The minifilter denies unlisted aliases of every original, including a
/// projected original. Retain one handle per uncovered identity, without
/// resolving or reopening a path.
///
/// # Errors
///
/// Returns an error if an opened file does not have a queryable stable ID.
pub fn uncovered_windows_material<'a>(originals: impl IntoIterator<Item = &'a File>, material: Vec<File>) -> Result<Vec<File>> {
  if material.is_empty() {
    return Ok(material);
  }
  let mut covered = originals.into_iter().map(identity).collect::<io::Result<HashSet<_>>>()?;
  material
    .into_iter()
    .filter_map(|file| match identity(&file) {
      Ok(id) if covered.insert(id) => Some(Ok(file)),
      Ok(_) => None,
      Err(error) => Some(Err(error.into())),
    })
    .collect()
}

pub(super) fn push_mounts<'a>(binds: &mut Vec<Bind>, mounts: impl IntoIterator<Item = &'a Mount>, force_read_only: bool) {
  binds.extend(mounts.into_iter().map(|mount| Bind {
    source: mount.host.clone(),
    dest: mount.container.clone(),
    read_only: force_read_only || mount.ro,
  }));
}

pub(super) fn native_path(path: &Path) -> bool {
  let mut parts = path.components();
  path.is_absolute()
    && matches!(parts.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    && !parts.any(|part| part.as_os_str().encode_wide().any(|code| code == u16::from(b':')))
}

fn pin_bind(rules: &mut Vec<Rule>, bind: &Bind) -> Result<()> {
  let original = Pinned::open(&bind.dest, Follow::Target)?;
  let forged = Pinned::open(&bind.source, Follow::Exact)?;
  let same_name = names_equal(&original, &forged)?;
  if original.id == forged.id && same_name && !bind.read_only {
    // A writable identity mount already has its requested meaning on the host.
    return Ok(());
  }
  if original.directory || forged.directory {
    return Err(invalid(&bind.dest, "Windows filesystem projection cannot mount a directory"));
  }
  if original.id == forged.id || same_name {
    return Err(invalid(&bind.dest, "Windows projection requires a distinct decoy file"));
  }
  insert(rules, &bind.dest, original, Some(forged))
}

struct Rule {
  original: Pinned,
  forged: Option<Pinned>,
}

impl Rule {
  fn into_entry(self) -> PinnedWindowsFile {
    match self.forged {
      Some(forged) => PinnedWindowsFile::Project {
        original: self.original.file,
        forged: forged.file,
      },
      None => PinnedWindowsFile::Deny {
        original: self.original.file,
      },
    }
  }
}

fn insert(rules: &mut Vec<Rule>, path: &Path, original: Pinned, forged: Option<Pinned>) -> Result<()> {
  for rule in rules.iter_mut() {
    if names_equal(&rule.original, &original)? {
      if original.id != rule.original.id || matches!((&rule.forged, &forged), (Some(old), Some(new)) if old.id != new.id) {
        return Err(Error::BindConflict { dest: path.to_path_buf() });
      }
      // A protected config mask takes precedence over a bind at the same name.
      if forged.is_none() {
        rule.forged = None;
      }
      return Ok(());
    }
    if let Some(old) = &rule.forged
      && (old.id == original.id || names_equal(old, &original)?)
    {
      return Err(invalid(path, "a Windows projection decoy is also a protected original"));
    }
    if let Some(new) = &forged
      && (new.id == rule.original.id || names_equal(new, &rule.original)?)
    {
      return Err(invalid(path, "a Windows projection decoy is also a protected original"));
    }
    if let (Some(old), Some(new)) = (&rule.forged, &forged)
      && old.id != new.id
      && names_equal(old, new)?
    {
      return Err(invalid(path, "two Windows projection decoys have the same driver name"));
    }
  }
  rules.push(Rule { original, forged });
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Identity {
  volume: u64,
  file: [u8; 16],
}

struct Pinned {
  file: File,
  id: Identity,
  name: Vec<u16>,
  directory: bool,
}

#[derive(Clone, Copy)]
enum Follow {
  Target,
  Exact,
}

impl Pinned {
  fn open(path: &Path, follow: Follow) -> Result<Self> {
    if !native_path(path) {
      return Err(invalid(
        path,
        "Windows projection requires a drive-absolute path to an unnamed file stream",
      ));
    }
    // Directory handles are only used to enumerate protected files or to
    // distinguish a mount from an exact-file projection.
    let flags = FILE_FLAG_BACKUP_SEMANTICS
      | match follow {
        Follow::Target => 0,
        Follow::Exact => FILE_FLAG_OPEN_REPARSE_POINT,
      };
    let normalized;
    let open_path = if matches!(path.as_os_str().as_encoded_bytes().last(), Some(b'/' | b'\\')) && path.parent().is_some() {
      normalized = path.components().collect::<PathBuf>();
      &normalized
    } else {
      path
    };
    let file = OpenOptions::new()
      .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
      .share_mode(FILE_SHARE_READ)
      .custom_flags(flags)
      .security_qos_flags(SECURITY_ANONYMOUS)
      .open(open_path)
      .map_err(|source| access_error(path, source))?;
    // SAFETY: The owned file keeps this borrowed handle valid for the query.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
      return Err(invalid(path, "Windows projection requires a disk file"));
    }
    let meta = file.metadata().map_err(|source| access_error(path, source))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !(meta.is_file() || meta.is_dir()) {
      return Err(invalid(path, "Windows projection requires a regular file or directory"));
    }
    let id = identity(&file).map_err(|source| access_error(path, source))?;
    let name = native_name(&file).map_err(|source| access_error(path, source))?;
    Ok(Self {
      file,
      id,
      name,
      directory: meta.is_dir(),
    })
  }
}

fn identity(file: &File) -> io::Result<Identity> {
  let mut info = MaybeUninit::<FILE_ID_INFO>::uninit();
  let size = u32::try_from(size_of::<FILE_ID_INFO>()).map_err(io::Error::other)?;
  // SAFETY: The borrowed handle is live and the aligned buffer holds a FILE_ID_INFO.
  if unsafe { GetFileInformationByHandleEx(file.as_raw_handle(), FileIdInfo, info.as_mut_ptr().cast(), size) } == 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: The successful query initialized the FILE_ID_INFO.
  let info = unsafe { info.assume_init() };
  if info.FileId.Identifier == [0; 16] {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "Windows projection requires a stable file ID",
    ));
  }
  Ok(Identity {
    volume: info.VolumeSerialNumber,
    file: info.FileId.Identifier,
  })
}

fn native_name(file: &File) -> io::Result<Vec<u16>> {
  // The driver accepts normalized NT names of at most 4096 bytes, excluding NUL.
  const CAPACITY: u32 = 2049;
  let mut name = [0u16; CAPACITY as usize];
  // SAFETY: The handle is live and the writable buffer has the declared UTF-16 capacity.
  let units = unsafe {
    GetFinalPathNameByHandleW(
      file.as_raw_handle(),
      name.as_mut_ptr(),
      CAPACITY,
      FILE_NAME_NORMALIZED | VOLUME_NAME_NT,
    )
  };
  if units == 0 {
    return Err(io::Error::last_os_error());
  }
  if units >= CAPACITY {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "Windows projection file name exceeds the driver limit",
    ));
  }
  let name = name
    .get(..units as usize)
    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
  if name.contains(&u16::from(b':')) {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "Windows projection requires an unnamed file stream",
    ));
  }
  Ok(name.to_vec())
}

fn names_equal(left: &Pinned, right: &Pinned) -> io::Result<bool> {
  let left_len = i32::try_from(left.name.len()).map_err(io::Error::other)?;
  let right_len = i32::try_from(right.name.len()).map_err(io::Error::other)?;
  // SAFETY: Both UTF-16 buffers are live and the lengths count their initialized units.
  let order = unsafe { CompareStringOrdinal(left.name.as_ptr(), left_len, right.name.as_ptr(), right_len, 1) };
  if order == 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(order == CSTR_EQUAL)
}

fn invalid(path: &Path, reason: &'static str) -> Error {
  access_error(path, io::Error::new(io::ErrorKind::InvalidInput, reason))
}

fn access_error(path: &Path, source: io::Error) -> Error {
  Error::ReadFile {
    path: path.to_path_buf(),
    source,
  }
}

#[cfg(test)]
mod tests {
  use std::io::Read as _;

  use arkham_config::WriteProfile;
  use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

  use super::*;

  fn plan(root: &Path) -> LaunchPlan {
    LaunchPlan {
      profile: WriteProfile::WorkspaceWrite,
      workspace: root.to_path_buf(),
      binds: Vec::new(),
      protected: Vec::new(),
      ca_host: root.join("public.pem"),
      ca_dest: root.join("public.pem"),
      requests: root.join("requests"),
      env: Vec::new(),
      workdir: root.to_path_buf(),
      shell: "cmd.exe".into(),
    }
  }

  fn bind(source: PathBuf, dest: PathBuf) -> Bind {
    Bind {
      source,
      dest,
      read_only: true,
    }
  }

  fn assert_write_is_blocked(path: &Path) {
    let error = OpenOptions::new().write(true).open(path).unwrap_err();
    assert_eq!(error.raw_os_error().map(i32::cast_unsigned), Some(ERROR_SHARING_VIOLATION));
  }

  #[test]
  fn windows_projection_pins_the_prepared_bytes_and_hard_link_names() {
    let root = tempfile::tempdir().unwrap();
    let mut plan = plan(root.path());
    let original = root.path().join("real.toml");
    let alias = root.path().join("alias.toml");
    let forged = root.path().join("decoy.toml");
    fs::write(&original, b"operator settings").unwrap();
    fs::write(&forged, b"decoy settings").unwrap();
    fs::hard_link(&original, &alias).unwrap();
    plan.binds.push(bind(forged.clone(), original.clone()));
    plan.binds.push(bind(forged.clone(), alias.clone()));
    // The Win32 and verbatim spellings of one file are one rule, unlike hard links.
    plan.binds.push(bind(forged.clone(), original.canonicalize().unwrap()));

    let files = pin_windows_projection(&plan).unwrap();
    let [
      PinnedWindowsFile::Project { forged: first, .. },
      PinnedWindowsFile::Project { forged: second, .. },
    ] = files.as_slice()
    else {
      panic!("expected one projection per distinct original name: {files:?}");
    };
    for mut file in [first, second] {
      let mut bytes = Vec::new();
      file.read_to_end(&mut bytes).unwrap();
      assert_eq!(bytes, b"decoy settings");
    }
    for path in [&original, &alias, &forged] {
      assert_write_is_blocked(path);
    }
    assert!(File::open(&original).is_ok(), "other readers must remain allowed");
    drop(files);
    fs::write(&alias, b"operator edits").unwrap();
    assert_eq!(fs::read(original).unwrap(), b"operator edits");
  }

  #[test]
  fn material_denials_include_uncovered_file_ids_without_repeating_aliases() {
    let root = tempfile::tempdir().unwrap();
    let existing = root.path().join("existing");
    let covered_alias = root.path().join("covered-alias");
    let key = root.path().join("key");
    let key_alias = root.path().join("key-alias");
    fs::write(&existing, b"covered").unwrap();
    fs::write(&key, b"uncovered").unwrap();
    fs::hard_link(&existing, &covered_alias).unwrap();
    fs::hard_link(&key, &key_alias).unwrap();

    let existing = File::open(existing).unwrap();
    let material = [covered_alias, key, key_alias]
      .into_iter()
      .map(|path| File::open(path).unwrap())
      .collect();
    let mut added = uncovered_windows_material([&existing], material).unwrap();
    let [file] = added.as_mut_slice() else {
      panic!("expected one denial for the uncovered identity");
    };
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).unwrap();
    assert_eq!(contents, b"uncovered");
  }

  #[test]
  fn windows_projection_masks_existing_files_below_a_protected_directory() {
    let root = tempfile::tempdir().unwrap();
    let mut plan = plan(root.path());
    let private = root.path().join("private");
    let nested = private.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let original = nested.join("settings.toml");
    let alias = root.path().join("outside-alias.toml");
    let decoy = root.path().join("fake.toml");
    fs::write(&original, b"operator settings").unwrap();
    fs::write(&decoy, b"decoy settings").unwrap();
    fs::hard_link(&original, &alias).unwrap();
    plan.protected.push(private);
    plan.binds.push(bind(decoy, original));

    let files = pin_windows_projection(&plan).unwrap();
    let [PinnedWindowsFile::Deny { .. }] = files.as_slice() else {
      panic!("expected exactly the protected file to be denied: {files:?}");
    };
    assert_write_is_blocked(&alias);
  }

  #[test]
  fn windows_projection_rejects_missing_originals_and_unsupported_tool_mounts() {
    let root = tempfile::tempdir().unwrap();
    let mut plan = plan(root.path());
    let forged = root.path().join("decoy.toml");
    fs::write(&forged, b"decoy settings").unwrap();
    let missing = root.path().join("missing.toml");
    plan.binds.push(bind(forged.clone(), missing.clone()));
    assert!(matches!(
      pin_windows_projection(&plan),
      Err(Error::ReadFile { path, source }) if path == missing && source.kind() == io::ErrorKind::NotFound
    ));
    plan.binds.clear();
    plan.protected.push(missing.clone());
    assert!(matches!(
      pin_windows_projection(&plan),
      Err(Error::ReadFile { path, source }) if path == missing && source.kind() == io::ErrorKind::NotFound
    ));
    plan.protected.clear();

    let tool = root.path().join("tool-home");
    fs::create_dir(&tool).unwrap();
    let profile = root.path().join("tool-profile");
    fs::create_dir(&profile).unwrap();
    push_mounts(
      &mut plan.binds,
      [Mount {
        host: profile,
        container: tool.clone(),
        ro: false,
      }]
      .iter(),
      false,
    );
    assert!(matches!(
      pin_windows_projection(&plan),
      Err(Error::ReadFile { path, source }) if path == tool && source.kind() == io::ErrorKind::InvalidInput
    ));

    let root_relative = PathBuf::from("/tool-config.toml");
    plan.binds.clear();
    push_mounts(
      &mut plan.binds,
      [Mount {
        host: forged,
        container: root_relative.clone(),
        ro: true,
      }]
      .iter(),
      false,
    );
    assert!(matches!(
      pin_windows_projection(&plan),
      Err(Error::ReadFile { path, source }) if path == root_relative && source.kind() == io::ErrorKind::InvalidInput
    ));
  }

  #[test]
  fn windows_projection_refuses_to_use_an_original_alias_as_a_decoy() {
    let root = tempfile::tempdir().unwrap();
    let mut plan = plan(root.path());
    let original = root.path().join("original.toml");
    let alias = root.path().join("alias.toml");
    let other = root.path().join("other.toml");
    fs::write(&original, b"operator settings").unwrap();
    fs::write(&other, b"other settings").unwrap();
    fs::hard_link(&original, &alias).unwrap();
    plan.binds.push(bind(alias, other));
    plan.protected.push(original.clone());

    assert!(matches!(
      pin_windows_projection(&plan),
      Err(Error::ReadFile { path, source }) if path == original && source.kind() == io::ErrorKind::InvalidInput
    ));
  }
}
