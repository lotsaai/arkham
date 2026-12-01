//! Foreground daemon entrypoint and systemd user-service commands.

#[cfg(target_os = "linux")]
mod systemd;

use arkham_config::{Cli, CliCommand};
use clap::{Args, Subcommand};

/// Arguments for daemon execution and user-service management.
#[derive(Args, Debug, Clone)]
#[command(arg_required_else_help = true)]
pub struct DaemonArgs {
  /// Select foreground execution or a service-management command.
  #[command(subcommand)]
  command: DaemonCommand,
}

#[derive(Subcommand, Debug, Clone, Copy)]
enum DaemonCommand {
  /// Run the host daemon, optionally through the installed user service.
  Run {
    /// Start the installed systemd user service instead of running in the foreground.
    #[arg(long)]
    background: bool,
  },
  /// Print a systemd user unit using this executable's absolute path.
  Unit,
  /// Write the user unit and reload systemd without enabling or starting it.
  Install,
  /// Start the installed user service.
  Start,
  /// Stop the user service and pause its agent sessions.
  Stop,
  /// Restart the user service and resume its agent sessions.
  Restart,
  /// Show the service status; inactive services return systemctl's exit code.
  Status,
  /// Enable the installed service at user-manager startup.
  Enable,
  /// Disable automatic startup without stopping the running service.
  Disable,
  /// Follow service logs in the user journal.
  Logs,
  /// Pause sandboxes after the systemd service stops.
  #[command(hide = true)]
  Freeze,
}

impl CliCommand for DaemonArgs {
  type Error = eyre::Report;

  #[cfg(target_os = "linux")]
  async fn run(self, _cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    match self.command {
      DaemonCommand::Run { background: false } => crate::host::run().await,
      DaemonCommand::Run { background: true } | DaemonCommand::Start => systemd::UserService::systemctl("start").await,
      DaemonCommand::Unit => systemd::UserService::print_unit(),
      DaemonCommand::Install => systemd::UserService::install().await,
      DaemonCommand::Stop => systemd::UserService::systemctl("stop").await,
      DaemonCommand::Restart => systemd::UserService::systemctl("restart").await,
      DaemonCommand::Status => systemd::UserService::systemctl("status").await,
      DaemonCommand::Enable => systemd::UserService::systemctl("enable").await,
      DaemonCommand::Disable => systemd::UserService::systemctl("disable").await,
      DaemonCommand::Logs => systemd::UserService::logs().await,
      DaemonCommand::Freeze => arkham_sandbox::freeze_unit_sandboxes().map_err(Into::into),
    }
  }

  #[cfg(not(target_os = "linux"))]
  fn run(self, _cli: &Cli, arkham_version: &str) -> impl Future<Output = Result<(), Self::Error>> + Send {
    let _ = self.command;
    std::future::ready(Err(eyre::eyre!(
      "the host daemon runs on Linux, not this arkham {arkham_version} build"
    )))
  }
}
