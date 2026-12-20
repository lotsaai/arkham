//! Host confinement and process lifetime.

#[cfg(target_os = "linux")]
mod cgroup;
mod error;
mod identity;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod plan;
#[cfg(target_os = "linux")]
mod systemd;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use cgroup::{
  SessionSlot, Wrapper, freeze_unit_sandboxes, host_cgroup, join_session, read_cgroup, read_starttime, release_session, session_cgroup,
  session_exit, set_sandbox_frozen,
};
pub use error::Error;
pub use identity::{cgroup_is_confined, parse_starttime, peer_uid_allowed};
#[cfg(target_os = "linux")]
pub use linux::{landlock_exec, spawn};
#[cfg(target_os = "linux")]
pub use plan::bwrap_argv;
#[cfg(windows)]
pub use windows::{
  WindowsAgentStdio, WindowsCapability, WindowsDesktop, WindowsJob, WindowsPrivateTemp, WindowsProcessWait, WindowsRestrictedToken,
  WindowsRunningProcess, WindowsSuspendedProcess, WindowsWorkspaceWrite, WindowsWritePolicy,
};

/// Result of sandbox enforcement.
pub type Result<T> = std::result::Result<T, Error>;
