//! Linux session cgroup authority.

use crate::Error;
use crate::identity::parse_starttime;
use std::fs::{File, OpenOptions, create_dir, metadata, read_dir, remove_dir};
use std::io::{Error as IoError, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// Directory under the daemon's cgroup that holds session cgroups.
const HOST: &str = "arkham-host";

/// A sandbox cgroup and the project leaf a wrapper will join.
#[derive(Debug)]
pub struct SessionSlot {
  /// Directory containing the sandbox's project cgroups.
  pub sandbox_path: PathBuf,
  /// Inode of the sandbox directory.
  pub sandbox_id: u64,
  /// Leaf directory the wrapper joins.
  pub project_path: PathBuf,
  /// Inode of the project directory, used for capture attribution.
  pub project_id: u64,
  pidfd: PidFd,
  pid: u32,
  starttime: u64,
}

/// Create sandbox and project cgroups for the authenticated control peer.
///
/// # Errors
///
/// Returns an error when the peer has exited or the cgroup cannot be created.
pub fn session_cgroup(pid: u32, starttime: u64) -> Result<SessionSlot, Error> {
  let pidfd = PidFd::open(pid)?;
  if !identity_holds(&pidfd, pid, starttime)? {
    return Err(Error::SessionReused);
  }
  let sandbox_path = host_dir()?.join(format!("{pid}-{starttime}"));
  let project_path = sandbox_path.join("project");
  let sandbox_id = create_cgroup(&sandbox_path)?;
  let project_id = match create_cgroup(&project_path) {
    Ok(id) => id,
    Err(err) => {
      let _ = remove_dir(&sandbox_path);
      return Err(err);
    }
  };
  Ok(SessionSlot {
    sandbox_path,
    sandbox_id,
    project_path,
    project_id,
    pidfd,
    pid,
    starttime,
  })
}

fn create_cgroup(path: &Path) -> Result<u64, Error> {
  create_dir(path).map_err(|source| session_cgroup_io(path, source))?;
  match metadata(path) {
    Ok(meta) => Ok(meta.ino()),
    Err(source) => {
      let _ = remove_dir(path);
      Err(session_cgroup_io(path, source))
    }
  }
}

impl SessionSlot {
  /// Add a leaf for one discovered project.
  ///
  /// # Errors
  ///
  /// Returns an error when the leaf cannot be created.
  pub fn add_project(&self, index: usize) -> Result<(u64, PathBuf), Error> {
    let path = self.sandbox_path.join(format!("project-{index}"));
    let id = create_cgroup(&path)?;
    Ok((id, path))
  }

  /// Authenticate a peer joining an existing sandbox's project leaf.
  ///
  /// # Errors
  ///
  /// Returns an error when the peer has exited or the cgroup cannot be read.
  pub fn join(pid: u32, starttime: u64, sandbox_path: PathBuf, project_path: PathBuf) -> Result<Self, Error> {
    let pidfd = PidFd::open(pid)?;
    if !identity_holds(&pidfd, pid, starttime)? {
      return Err(Error::SessionReused);
    }
    let id = |path: &Path| {
      metadata(path)
        .map(|meta| meta.ino())
        .map_err(|source| session_cgroup_io(path, source))
    };
    Ok(Self {
      sandbox_id: id(&sandbox_path)?,
      project_id: id(&project_path)?,
      sandbox_path,
      project_path,
      pidfd,
      pid,
      starttime,
    })
  }

  /// Keep watching the authenticated peer after activation.
  #[must_use]
  pub fn into_wrapper(self) -> Wrapper {
    Wrapper { pidfd: self.pidfd }
  }

  /// Confirm the original peer placed itself in its project's cgroup.
  ///
  /// # Errors
  ///
  /// Returns an error if the peer exited or its identity or placement changed.
  pub fn confirm(&self) -> Result<(), Error> {
    if identity_holds(&self.pidfd, self.pid, self.starttime)?
      && placement_holds(self.pid, self.starttime, &self.project_path)?
      && identity_holds(&self.pidfd, self.pid, self.starttime)?
    {
      Ok(())
    } else {
      Err(Error::SessionReused)
    }
  }
}

/// Stable handle used to authenticate the peer during activation.
#[derive(Debug)]
struct PidFd(i32);

impl PidFd {
  fn open(pid: u32) -> Result<Self, Error> {
    let Ok(target) = libc::pid_t::try_from(pid) else {
      return Err(Error::SessionReused);
    };
    // SAFETY: pidfd_open accepts a process id and a zero flags word.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, target, 0u32) };
    if fd < 0 {
      let err = std::io::Error::last_os_error();
      return if err.raw_os_error() == Some(libc::ESRCH) {
        Err(Error::SessionReused)
      } else {
        Err(err.into())
      };
    }
    let Ok(fd) = i32::try_from(fd) else {
      return Err(Error::SessionReused);
    };
    Ok(Self(fd))
  }

  fn alive(&self) -> Result<bool, Error> {
    let mut poll = libc::pollfd {
      fd: self.0,
      events: libc::POLLIN,
      revents: 0,
    };
    // SAFETY: poll points to one initialized record and does not retain the pointer.
    let ready = unsafe { libc::poll(&raw mut poll, 1, 0) };
    if ready < 0 {
      return Err(IoError::last_os_error().into());
    }
    Ok(ready == 0)
  }
}

impl Drop for PidFd {
  fn drop(&mut self) {
    if self.0 >= 0 {
      // SAFETY: the descriptor came from pidfd_open and is closed once.
      unsafe { libc::close(self.0) };
    }
  }
}

impl AsRawFd for PidFd {
  fn as_raw_fd(&self) -> RawFd {
    self.0
  }
}

impl AsFd for PidFd {
  fn as_fd(&self) -> BorrowedFd<'_> {
    // SAFETY: the descriptor stays open until this handle drops, which
    // outlives every borrow of it.
    unsafe { BorrowedFd::borrow_raw(self.0) }
  }
}

/// A running session wrapper, held by a pidfd so its id cannot name another
/// process while it is held.
#[derive(Debug)]
pub struct Wrapper {
  pidfd: PidFd,
}

impl Wrapper {
  /// The wrapper `pid` when it still runs with `starttime`; `None` when it
  /// exited or the id names another process now.
  ///
  /// # Errors
  ///
  /// Returns an error when the pidfd cannot be opened or `/proc` cannot be
  /// read.
  pub fn find(pid: u32, starttime: u64) -> Result<Option<Self>, Error> {
    let pidfd = match PidFd::open(pid) {
      Ok(pidfd) => pidfd,
      Err(Error::SessionReused) => return Ok(None),
      Err(err) => return Err(err),
    };
    Ok(identity_holds(&pidfd, pid, starttime)?.then_some(Self { pidfd }))
  }

  /// Wait until the wrapper exits: its pidfd turns readable then.
  ///
  /// # Errors
  ///
  /// Returns an error when the pidfd cannot be watched.
  pub async fn exited(self) -> Result<(), Error> {
    // SAFETY: the AsyncFd owns the pidfd, so the descriptor stays open while
    // it is registered, and the AsyncFd deregisters it before closing it.
    let pidfd = unsafe { AsyncFd::register_with_interest(self.pidfd, Interest::READABLE) }.map_err(IoError::from)?;
    let _ready = pidfd.readable().await?;
    Ok(())
  }
}

fn identity_holds(pidfd: &PidFd, pid: u32, starttime: u64) -> Result<bool, Error> {
  match read_starttime(pid) {
    Ok(found) if found == starttime => pidfd.alive(),
    Ok(_) | Err(Error::NoStarttime { .. }) => Ok(false),
    Err(Error::Io(source)) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
    Err(err) => Err(err),
  }
}

pub(crate) fn session_cgroup_io(path: &Path, source: std::io::Error) -> Error {
  Error::SessionCgroup {
    path: path.to_path_buf(),
    source,
  }
}

fn placement_holds(pid: u32, starttime: u64, session: &Path) -> Result<bool, Error> {
  if read_starttime(pid)? != starttime {
    return Ok(false);
  }
  let cgroup = read_cgroup(pid)?;
  let actual = Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/'));
  let actual = std::fs::metadata(actual)?;
  let expected = std::fs::metadata(session)?;
  Ok(actual.dev() == expected.dev() && actual.ino() == expected.ino())
}

/// Directory sessions are created under. Capture attaches here.
///
/// When this process's cgroup is not writable, the user's systemd manager
/// first moves the process into a scope delegated to it.
///
/// # Errors
///
/// Returns an error when this process's cgroup cannot be read, delegation
/// fails, or the directory cannot be created.
pub async fn host_cgroup() -> Result<PathBuf, Error> {
  match host_dir() {
    Err(Error::SessionCgroup { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
      crate::systemd::delegate_self().await?;
      host_dir()
    }
    result => result,
  }
}

fn host_dir() -> Result<PathBuf, Error> {
  let rel = read_cgroup(std::process::id())?;
  let parent = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/')).join(HOST);
  std::fs::create_dir_all(&parent).map_err(|source| session_cgroup_io(&parent, source))?;
  Ok(parent)
}

/// Pause or resume one sandbox, including all its project leaves.
///
/// # Errors
///
/// Returns an error when the kernel does not accept the freezer request.
pub fn set_sandbox_frozen(sandbox: &Path, frozen: bool) -> Result<(), Error> {
  let path = sandbox.join("cgroup.freeze");
  std::fs::write(&path, if frozen { "1" } else { "0" }).map_err(|source| session_cgroup_io(&path, source))
}

/// Pause the sandboxes of the calling systemd unit without freezing new sandboxes.
///
/// # Errors
///
/// Returns an error if the unit cgroup cannot be read or any sandbox cannot be frozen.
pub fn freeze_unit_sandboxes() -> Result<(), Error> {
  let rel = read_cgroup(std::process::id())?;
  let own = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
  let unit = if own.ends_with(".control") {
    own.parent().unwrap_or(&own)
  } else {
    &own
  };
  let host = unit.join(HOST);
  let entries = match read_dir(&host) {
    Ok(entries) => entries,
    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
    Err(source) => return Err(session_cgroup_io(&host, source)),
  };
  let mut result = Ok(());
  for entry in entries {
    let frozen = entry
      .and_then(|entry| Ok((entry.path(), entry.file_type()?)))
      .map_err(|source| session_cgroup_io(&host, source))
      .and_then(|(path, kind)| if kind.is_dir() { set_sandbox_frozen(&path, true) } else { Ok(()) });
    result = result.and(frozen);
  }
  result
}

/// Move this process into its project cgroup. When the cgroup it leaves is
/// not writable, the user's systemd manager moves it into the daemon's unit.
///
/// # Errors
///
/// Returns an error when neither the direct move nor the systemd move succeeds.
pub async fn join_session(session: &Path) -> Result<(), Error> {
  let source = match std::fs::write(session.join("cgroup.procs"), "0") {
    Ok(()) => return Ok(()),
    Err(source) if source.kind() == ErrorKind::PermissionDenied => source,
    Err(source) => return Err(session_cgroup_io(session, source)),
  };
  let Some((unit, subcgroup)) = session_unit(session) else {
    return Err(session_cgroup_io(session, source));
  };
  crate::systemd::attach_self(unit, &subcgroup).await
}

/// Open the `cgroup.procs` this process returns to when its session ends:
/// its current cgroup, or the daemon's unit cgroup when the current one is
/// not writable.
///
/// # Errors
///
/// Returns an error when neither cgroup can be opened for writing.
pub fn session_exit(session: &Path) -> Result<File, Error> {
  let current = Path::new("/sys/fs/cgroup").join(read_cgroup(std::process::id())?.trim_start_matches('/'));
  match open_procs(&current) {
    Ok(file) => Ok(file),
    Err(source) if source.kind() == ErrorKind::PermissionDenied => {
      let Some((unit, _)) = session_unit_path(session) else {
        return Err(session_cgroup_io(&current, source));
      };
      open_procs(unit).map_err(|source| session_cgroup_io(unit, source))
    }
    Err(source) => Err(session_cgroup_io(&current, source)),
  }
}

fn open_procs(cgroup: &Path) -> std::io::Result<File> {
  OpenOptions::new().write(true).open(cgroup.join("cgroup.procs"))
}

/// Unit name and unit-relative cgroup for `<unit>/arkham-host/<sandbox>/<project>`.
fn session_unit(project: &Path) -> Option<(&str, String)> {
  let (unit, relative) = session_unit_path(project)?;
  Some((unit.file_name()?.to_str()?, format!("/{}", relative.to_str()?)))
}

fn session_unit_path(project: &Path) -> Option<(&Path, &Path)> {
  let host = project.parent()?.parent()?;
  if host.file_name()? != HOST {
    return None;
  }
  let unit = host.parent()?;
  Some((unit, project.strip_prefix(unit).ok()?))
}

/// Kill remaining sandbox members and remove the project leaves and sandbox cgroup.
///
/// # Errors
///
/// Returns an error if the cgroup cannot be killed or removed.
pub async fn release_session(sandbox: &Path) -> Result<(), Error> {
  match remove_dir(sandbox) {
    Ok(()) => return Ok(()),
    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
    Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {}
    Err(source) => return Err(session_cgroup_io(sandbox, source)),
  }
  std::fs::write(sandbox.join("cgroup.kill"), "1").map_err(|source| session_cgroup_io(sandbox, source))?;
  let entries = read_dir(sandbox).map_err(|source| session_cgroup_io(sandbox, source))?;
  for entry in entries {
    let entry = entry.map_err(|source| session_cgroup_io(sandbox, source))?;
    if entry.file_type().map_err(|source| session_cgroup_io(sandbox, source))?.is_dir() {
      remove_cgroup(&entry.path()).await?;
    }
  }
  remove_cgroup(sandbox).await
}

async fn remove_cgroup(path: &Path) -> Result<(), Error> {
  loop {
    match remove_dir(path) {
      Ok(()) => return Ok(()),
      Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
      Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
      }
      Err(source) => return Err(session_cgroup_io(path, source)),
    }
  }
}

/// `starttime` for `pid`.
///
/// # Errors
///
/// Returns an error when `/proc/<pid>/stat` cannot be read or parsed.
pub fn read_starttime(pid: u32) -> Result<u64, Error> {
  let text = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
  parse_starttime(&text).ok_or(Error::NoStarttime { pid })
}

/// Relative cgroup path from the `0::` line.
///
/// # Errors
///
/// Returns an error when the file cannot be read or has no cgroup v2 line.
pub fn read_cgroup(pid: u32) -> Result<String, Error> {
  let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
  text
    .lines()
    .find_map(|line| line.strip_prefix("0::"))
    .map(str::to_string)
    .ok_or(Error::NoCgroup { pid })
}

#[cfg(test)]
mod tests {
  use std::path::Path;

  use super::session_unit;

  #[test]
  fn a_session_path_names_its_unit_and_subcgroup() {
    let session = Path::new("/sys/fs/cgroup/user.slice/user@1000.service/app.slice/arkham.service/arkham-host/12-99/project");
    assert_eq!(
      session_unit(session),
      Some(("arkham.service", "/arkham-host/12-99/project".to_string()))
    );
  }

  #[test]
  fn a_path_outside_the_host_directory_has_no_unit() {
    assert_eq!(session_unit(Path::new("/sys/fs/cgroup/arkham.service/other/12-99/project")), None);
  }
}
