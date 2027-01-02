//! Foreground daemon entrypoint and native service management.

#[cfg(target_os = "linux")]
mod systemd;
#[cfg(windows)]
mod windows;

use arkham_config::{Cli, CliCommand};
use clap::{Args, Subcommand};

/// Arguments for daemon execution and service management.
#[derive(Args, Debug, Clone)]
#[command(arg_required_else_help = true)]
pub struct DaemonArgs {
  /// Select foreground execution or a service-management command.
  #[command(subcommand)]
  command: DaemonCommand,
}

#[derive(Subcommand, Debug, Clone, Copy)]
enum DaemonCommand {
  /// Run the host daemon, optionally through the installed service.
  #[cfg_attr(
    windows,
    command(
      long_about = "Start the installed Arkham service with --background. Foreground execution requires a LocalSystem console and the Arkham WFP driver already loaded."
    )
  )]
  Run {
    /// Start the installed service instead of running in the foreground.
    #[arg(long)]
    background: bool,
  },
  /// Print a systemd user unit using this executable's absolute path.
  #[cfg(target_os = "linux")]
  Unit,
  /// Install the service without enabling or starting it.
  #[cfg_attr(
    windows,
    command(
      long_about = "Install Arkham and its signed minifilter package from an administrator-protected installation directory. Run this command from an elevated terminal. Neither service is started."
    )
  )]
  Install,
  /// Start the installed service.
  Start,
  /// Stop the installed service.
  Stop,
  /// Restart the installed service.
  Restart,
  /// Show whether the installed service is running.
  Status,
  /// Enable automatic startup without starting the service.
  Enable,
  /// Disable automatic startup without stopping the running service.
  Disable,
  /// Follow service logs in the user journal.
  #[cfg(target_os = "linux")]
  Logs,
  /// Pause sandboxes after the systemd service stops.
  #[cfg(target_os = "linux")]
  #[command(hide = true)]
  Freeze,
  /// Dispatch the Windows service through SCM.
  #[cfg(windows)]
  #[command(name = windows::SERVICE_SUBCOMMAND, hide = true)]
  ServiceRun,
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

  #[cfg(windows)]
  async fn run(self, _cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    windows::run(self.command).await
  }

  #[cfg(not(any(target_os = "linux", windows)))]
  fn run(self, _cli: &Cli, arkham_version: &str) -> impl Future<Output = Result<(), Self::Error>> + Send {
    let _ = self.command;
    std::future::ready(Err(eyre::eyre!(
      "the host daemon runs on Linux and Windows, not this arkham {arkham_version} build"
    )))
  }
}
