//! Launch a confined host agent.

use std::ffi::OsString;
use std::path::PathBuf;

use arkham_config::WriteProfile;
#[cfg(not(windows))]
use arkham_config::{Cli, CliCommand};
use clap::Args;

#[cfg(not(windows))]
use crate::Error;

/// Arguments for the `agent` command.
#[derive(Args, Debug, Clone)]
pub struct AgentArgs {
  /// Workspace directory; defaults to the current directory.
  pub workspace: Option<PathBuf>,
  /// Command to run instead of the configured shell, after `--`.
  #[arg(last = true)]
  pub command: Vec<OsString>,
  /// Filesystem write profile for the host backend.
  #[arg(long, value_enum, default_value_t = WriteProfile::WorkspaceWrite)]
  pub write_profile: WriteProfile,
}

#[cfg(not(windows))]
impl CliCommand for AgentArgs {
  type Error = Error;

  #[cfg(target_os = "linux")]
  async fn run(self, _cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    crate::linux::agent(self.write_profile, self.workspace.as_deref(), &self.command).await
  }

  #[cfg(not(any(target_os = "linux", windows)))]
  fn run(self, _cli: &Cli, _arkham_version: &str) -> impl Future<Output = Result<(), Self::Error>> + Send {
    std::future::ready(Err(Error::HostLinuxOnly))
  }
}
