//! Errors from confinement and process execution.

use std::path::PathBuf;
#[cfg(target_os = "linux")]
use zbus::Error as BusError;

/// A confinement or process execution failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// A configuration failure.
  #[error(transparent)]
  Config(Box<arkham_config::Error>),
  /// An I/O failure.
  #[error(transparent)]
  Io(#[from] std::io::Error),
  /// The daemon could not create a Windows job.
  #[cfg(windows)]
  #[error("creating the sandbox job")]
  CreateJob(#[source] std::io::Error),
  /// The Windows job could not be configured to terminate on close.
  #[cfg(windows)]
  #[error("configuring sandbox job limits")]
  ConfigureJob(#[source] std::io::Error),
  /// The sandbox process could not be assigned to its Windows job.
  #[cfg(windows)]
  #[error("assigning the sandbox process to its job")]
  AssignJob(#[source] std::io::Error),
  /// A Windows sandbox capability could not be derived.
  #[cfg(windows)]
  #[error("deriving a sandbox capability")]
  DeriveCapability(#[source] std::io::Error),
  /// Windows could not create and restrict the agent's token.
  #[cfg(windows)]
  #[error("restricting the sandbox token")]
  RestrictToken(#[source] std::io::Error),
  /// The restricted token could not be set to allow access to its own objects.
  #[cfg(windows)]
  #[error("setting the sandbox token's default object access")]
  TokenObjectAccess(#[source] std::io::Error),
  /// The Windows sandbox token could not be lowered to low integrity.
  #[cfg(windows)]
  #[error("setting sandbox token integrity")]
  SetTokenIntegrity(#[source] std::io::Error),
  /// The restricted token could not be moved to the service's Windows session.
  #[cfg(windows)]
  #[error("assigning the sandbox token to the launcher's Windows session")]
  SetTokenSession(#[source] std::io::Error),
  /// The sandbox's separate Windows desktop could not be created.
  #[cfg(windows)]
  #[error("creating the sandbox desktop")]
  CreateDesktop(#[source] std::io::Error),
  /// The new sandbox window station could not be created or selected.
  #[cfg(windows)]
  #[error("creating the sandbox window station")]
  CreateWindowStation(#[source] std::io::Error),
  /// The launcher could not return to its original window station.
  #[cfg(windows)]
  #[error("restoring the operator's window station")]
  RestoreWindowStation(#[source] std::io::Error),
  /// The restricted workload could not be created suspended.
  #[cfg(windows)]
  #[error("creating the suspended sandbox process")]
  StartAgent(#[source] std::io::Error),
  /// Windows could not start the admitted process's initial thread.
  #[cfg(windows)]
  #[error("resuming the sandbox process")]
  ResumeAgent(#[source] std::io::Error),
  /// Windows could not wait for the root process or read its exit code.
  #[cfg(windows)]
  #[error("waiting for the Windows sandbox process")]
  WaitAgent(#[source] std::io::Error),
  /// The session process identity changed.
  #[error("session identity changed before the cgroup was confirmed")]
  SessionReused,
  /// A session cgroup operation failed.
  #[error("session cgroup {}: {source}", path.display())]
  SessionCgroup {
    /// Cgroup directory.
    path: PathBuf,
    /// Underlying failure.
    #[source]
    source: std::io::Error,
  },
  /// Process start time is unavailable.
  #[error("process {pid} has no start time")]
  NoStarttime {
    /// Process ID.
    pid: u32,
  },
  /// Process cgroup is unavailable.
  #[error("process {pid} has no cgroup")]
  NoCgroup {
    /// Process ID.
    pid: u32,
  },
  /// The session temporary directory is unavailable.
  #[error("session tmp is not a private directory")]
  SessionTmp {
    /// Underlying failure.
    #[source]
    source: std::io::Error,
  },
  /// The plan cannot be decoded.
  #[error("control message is not valid")]
  ControlMessage {
    /// Underlying decoding failure.
    #[source]
    source: serde_json::Error,
  },
  /// The plan or command is missing.
  #[error("control message exceeds 1 MiB or ended early")]
  ControlLimit,
  /// Landlock cannot open a permitted path.
  #[cfg(target_os = "linux")]
  #[error("landlock path {path}", path = path.display())]
  LandlockPath {
    /// Path that could not be opened.
    path: PathBuf,
    /// Underlying failure.
    #[source]
    source: landlock::PathFdError,
  },
  /// Landlock rejected the ruleset.
  #[cfg(target_os = "linux")]
  #[error("landlock restriction failed")]
  Landlock {
    /// Underlying failure.
    #[source]
    source: landlock::RulesetError,
  },
  /// Landlock did not fully enforce the ruleset.
  #[cfg(target_os = "linux")]
  #[error("landlock did not enforce the profile")]
  LandlockIncomplete,
  /// The user's systemd manager could not be reached or refused a request.
  #[cfg(target_os = "linux")]
  #[error("systemd user manager: {source}")]
  SystemdBus {
    /// Underlying failure.
    #[source]
    source: BusError,
  },
  /// The systemd job that delegates a cgroup did not finish as `done`.
  #[cfg(target_os = "linux")]
  #[error("systemd job for {unit} ended with {result}")]
  SystemdJob {
    /// Transient unit name.
    unit: String,
    /// Job result reported by systemd.
    result: String,
  },
  /// The bus closed before the systemd job reported its result.
  #[cfg(target_os = "linux")]
  #[error("systemd job for {unit} never reported a result")]
  SystemdJobLost {
    /// Transient unit name.
    unit: String,
  },
}

impl From<arkham_config::Error> for Error {
  fn from(source: arkham_config::Error) -> Self {
    Self::Config(Box::new(source))
  }
}

impl Error {
  /// Return a safe error for the registration peer.
  #[must_use]
  pub fn registration_detail(&self) -> String {
    match self {
      Self::SessionReused | Self::SessionCgroup { .. } | Self::NoStarttime { .. } | Self::NoCgroup { .. } | Self::SessionTmp { .. } => {
        self.to_string()
      }
      Self::Config(_) => "configuration could not be read".to_string(),
      Self::Io(_) => "session files could not be prepared".to_string(),
      #[cfg(windows)]
      Self::CreateJob(_) | Self::ConfigureJob(_) | Self::AssignJob(_) => "the Windows sandbox job could not be enforced".to_string(),
      #[cfg(windows)]
      Self::DeriveCapability(_)
      | Self::RestrictToken(_)
      | Self::TokenObjectAccess(_)
      | Self::SetTokenIntegrity(_)
      | Self::SetTokenSession(_) => "the Windows sandbox token could not be enforced".to_string(),
      #[cfg(windows)]
      Self::CreateDesktop(_)
      | Self::CreateWindowStation(_)
      | Self::RestoreWindowStation(_)
      | Self::StartAgent(_)
      | Self::ResumeAgent(_) => "the Windows sandbox process could not be started".to_string(),
      #[cfg(windows)]
      Self::WaitAgent(_) => "the Windows sandbox process exit could not be observed".to_string(),
      Self::ControlMessage { .. } | Self::ControlLimit => "registration failed".to_string(),
      #[cfg(target_os = "linux")]
      Self::LandlockPath { .. } | Self::Landlock { .. } | Self::LandlockIncomplete => "landlock did not enforce the profile".to_string(),
      #[cfg(target_os = "linux")]
      Self::SystemdBus { .. } | Self::SystemdJob { .. } | Self::SystemdJobLost { .. } => self.to_string(),
    }
  }
}
