use std::fs::Metadata;
use std::io;
use std::path::Path;

/// A filesystem object's identity, shared by all of its hard links.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FileIdentity {
  volume: u64,
  #[cfg(unix)]
  inode: u64,
  #[cfg(windows)]
  id: [u8; 16],
}

impl FileIdentity {
  /// The device or volume that owns this object.
  #[must_use]
  pub fn volume(self) -> u64 {
    self.volume
  }

  /// Read the identity of a file or directory, following symbolic links.
  ///
  /// # Errors
  /// Returns an I/O error if the path or its identity cannot be read.
  pub fn at(path: &Path) -> io::Result<Self> {
    #[cfg(unix)]
    {
      Ok(Self::from_metadata(&std::fs::metadata(path)?))
    }
    #[cfg(windows)]
    {
      Self::from_handle(&open_for_attributes(path, 0)?)
    }
  }

  /// Read the identity and metadata of the same object, following symbolic links.
  ///
  /// # Errors
  /// Returns an I/O error if the path, metadata or identity cannot be read.
  pub fn with_metadata(path: &Path) -> io::Result<(Self, Metadata)> {
    #[cfg(unix)]
    {
      let metadata = std::fs::metadata(path)?;
      Ok((Self::from_metadata(&metadata), metadata))
    }
    #[cfg(windows)]
    {
      let file = open_for_attributes(path, 0)?;
      Ok((Self::from_handle(&file)?, file.metadata()?))
    }
  }

  /// Look up a possible existing target, following symbolic links.
  ///
  /// Missing targets are normal for this lookup. On Unix an unreadable metadata
  /// lookup also returns `None`, as in the projection walk.
  ///
  /// # Errors
  /// On Windows, returns other I/O errors rather than treating an unknown ID as absent.
  pub fn probe(path: &Path) -> io::Result<Option<Self>> {
    probe(Self::at(path))
  }

  /// Inspect a tree entry without following a final symbolic link or junction.
  ///
  /// Returns `None` for links or missing entries. On Unix an unreadable metadata
  /// lookup also returns `None`, as in the projection walk.
  ///
  /// # Errors
  /// On Windows, returns other I/O errors rather than treating an unknown ID as absent.
  pub fn walk_entry(path: &Path) -> io::Result<Option<(Self, Metadata)>> {
    #[cfg(unix)]
    {
      let Some(metadata) = probe(std::fs::symlink_metadata(path))? else {
        return Ok(None);
      };
      Ok((!metadata.is_symlink()).then(|| (Self::from_metadata(&metadata), metadata)))
    }
    #[cfg(windows)]
    {
      use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

      let Some(file) = probe(open_for_attributes(path, FILE_FLAG_OPEN_REPARSE_POINT))? else {
        return Ok(None);
      };
      let metadata = file.metadata()?;
      if metadata.is_symlink() {
        return Ok(None);
      }
      Ok(Some((Self::from_handle(&file)?, metadata)))
    }
  }

  #[cfg(unix)]
  fn from_metadata(metadata: &Metadata) -> Self {
    use std::os::unix::fs::MetadataExt as _;

    Self {
      volume: metadata.dev(),
      inode: metadata.ino(),
    }
  }

  #[cfg(windows)]
  fn from_handle(file: &std::fs::File) -> io::Result<Self> {
    use std::mem::MaybeUninit;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx};

    let mut info = MaybeUninit::<FILE_ID_INFO>::uninit();
    let size = u32::try_from(size_of::<FILE_ID_INFO>()).map_err(io::Error::other)?;
    // SAFETY: `file` owns a live handle and `info` is a writable, aligned buffer of the required size.
    if unsafe { GetFileInformationByHandleEx(file.as_raw_handle(), FileIdInfo, info.as_mut_ptr().cast(), size) } == 0 {
      return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful FileIdInfo query initializes the FILE_ID_INFO fields.
    let info = unsafe { info.assume_init() };
    Ok(Self {
      volume: info.VolumeSerialNumber,
      id: info.FileId.Identifier,
    })
  }
}

fn probe<T>(lookup: io::Result<T>) -> io::Result<Option<T>> {
  match lookup {
    Ok(value) => Ok(Some(value)),
    Err(source) if cfg!(unix) || matches!(source.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(None),
    Err(source) => Err(source),
  }
}

#[cfg(windows)]
fn open_for_attributes(path: &Path, flags: u32) -> io::Result<std::fs::File> {
  use std::os::windows::fs::OpenOptionsExt as _;
  use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, SECURITY_IDENTIFICATION};

  std::fs::OpenOptions::new()
    .access_mode(FILE_READ_ATTRIBUTES)
    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | flags)
    .security_qos_flags(SECURITY_IDENTIFICATION)
    .open(path)
}
