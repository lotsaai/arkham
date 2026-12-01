//! `arkham request` inside a sandbox, and `arkham approve` on the host.
//!
//! The agent can only ask: its request is a file in its project's requests
//! directory. The operator applies it to arkham's config, which the agent
//! never sees, and the daemon prepares the affected projects again.

#[cfg(target_os = "linux")]
use std::fs::remove_file;
use std::net::IpAddr;
use std::path::Path;

use arkham_config::{Cli, CliCommand, ResolveRequest};
#[cfg(target_os = "linux")]
use arkham_config::{ProxyCfg, SandboxStore, global_config_path, project_target};
use arkham_launch_plan::REQUESTS_DEST;
#[cfg(target_os = "linux")]
use arkham_launch_plan::is_private_session;
#[cfg(target_os = "linux")]
use arkham_session_protocol::{
  ControlRequest, Error as ProtocolError, RegisterResponse, ReloadScope, connect_daemon, decode_response, encode_request, read_line,
  write_line,
};
use clap::{Args, Subcommand, ValueEnum};
#[cfg(target_os = "linux")]
use confique::Config as _;
use eyre::Report;
#[cfg(target_os = "linux")]
use eyre::WrapErr as _;

/// Arguments for [`Command::Request`](crate::Command::Request).
#[derive(Args, Debug, Clone)]
pub struct RequestArgs {
  /// What to ask the operator for.
  #[command(subcommand)]
  kind: RequestKind,
}

#[derive(Subcommand, Debug, Clone)]
enum RequestKind {
  /// Ask for a hostname to resolve to these addresses for arkham's own
  /// upstream dials.
  Resolve {
    /// Hostname to resolve.
    name: String,
    /// Addresses it should resolve to.
    addresses: Vec<IpAddr>,
    /// Why, in one line the operator reads.
    #[arg(long, default_value = "")]
    reason: String,
  },
}

impl CliCommand for RequestArgs {
  type Error = Report;
  /// Writes the request into the sandbox's requests directory and prints
  /// its id.
  ///
  /// # Errors
  ///
  /// Returns an error when the request fails its checks, the command does
  /// not run inside an arkham sandbox, or the sandbox already holds the
  /// most pending requests it may.
  fn run(self, _cli: &Cli, _arkham_version: &str) -> impl Future<Output = Result<(), Self::Error>> + Send {
    std::future::ready(submit(self.kind))
  }
}

fn submit(kind: RequestKind) -> eyre::Result<()> {
  let RequestKind::Resolve { name, addresses, reason } = kind;
  let request = ResolveRequest::new(&name, addresses, &reason)?;
  let id = request.submit(Path::new(REQUESTS_DEST))?;
  println!(
    "request {id} is pending: resolve {} to {}",
    request.name(),
    joined(request.addresses())
  );
  println!("the operator approves it on the host with `arkham approve`");
  Ok(())
}

/// Where an approval writes.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum ApproveScope {
  /// The requesting sandbox's project config.
  Project,
  /// The global config, for every project.
  Global,
}

/// Arguments for [`Command::Approve`](crate::Command::Approve).
#[derive(Args, Debug, Clone)]
pub struct ApproveArgs {
  /// Request to approve or reject, `<sandbox>/<request>` as the listing
  /// prints it. Without it, every pending request is listed.
  id: Option<String>,
  /// Config the approval writes.
  #[arg(long, value_enum, default_value_t = ApproveScope::Project)]
  scope: ApproveScope,
  /// Remove the request without applying it.
  #[arg(long, requires = "id", conflicts_with = "scope")]
  reject: bool,
}

impl CliCommand for ApproveArgs {
  type Error = Report;

  /// Lists pending requests, or approves or rejects one.
  ///
  /// # Errors
  ///
  /// Returns an error when the store cannot be read, the id names no
  /// request, the request is invalid, the config cannot be written, or the
  /// daemon does not reload the sandboxes after the config was written.
  #[cfg(target_os = "linux")]
  async fn run(self, _cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    // The daemon's own store: its state directory comes from the environment alone.
    let proxy = ProxyCfg::builder().env().load().wrap_err("reading the state directory")?;
    let store = SandboxStore::open(&proxy)?;
    match self.id {
      None => list(&store),
      Some(id) => approve(&store, &id, self.scope, self.reject).await,
    }
  }

  #[cfg(not(target_os = "linux"))]
  fn run(self, _cli: &Cli, arkham_version: &str) -> impl Future<Output = Result<(), Self::Error>> + Send {
    let _ = (self.id, self.scope, self.reject);
    std::future::ready(Err(eyre::eyre!("sandboxes run on Linux, not this arkham {arkham_version} build")))
  }
}

#[cfg(target_os = "linux")]
fn list(store: &SandboxStore) -> eyre::Result<()> {
  let mut any = false;
  for id in store.sandbox_ids()? {
    let sandbox = store.sandbox(id);
    for project_id in sandbox.project_ids()? {
      let project = sandbox.project(project_id);
      let pending = project.pending()?;
      if pending.is_empty() {
        continue;
      }
      any = true;
      match (sandbox.record()?, project.record()?) {
        (Some(sandbox_record), Some(project_record)) => {
          let profile = sandbox_record
            .profile
            .to_possible_value()
            .map_or_default(|value| value.get_name().to_string());
          println!("sandbox {id}: {} ({profile})", project_record.root.display());
        }
        _ => println!("sandbox {id}: no record"),
      }
      for entry in pending {
        match entry.request {
          Ok(request) => {
            println!("  {id}/{}  resolve {} to {}", entry.id, request.name(), joined(request.addresses()));
            if !request.reason().is_empty() {
              println!("    reason: {}", request.reason());
            }
          }
          Err(fault) => println!("  {id}/{}  invalid: {fault}", entry.id),
        }
      }
    }
  }
  if !any {
    println!("no pending requests");
  }
  Ok(())
}

#[cfg(target_os = "linux")]
async fn approve(store: &SandboxStore, id: &str, scope: ApproveScope, reject: bool) -> eyre::Result<()> {
  let (sandbox_id, request_id) = id
    .split_once('/')
    .and_then(|(sandbox, request)| Some((sandbox.parse::<u64>().ok()?, request)))
    .ok_or_else(|| eyre::eyre!("`{id}` is not a request id; ids look like <sandbox>/<request>"))?;
  let sandbox = store.sandbox(sandbox_id);
  let mut found = None;
  for project_id in sandbox.project_ids()? {
    let project = sandbox.project(project_id);
    if let Some(entry) = project.pending()?.into_iter().find(|entry| entry.id == request_id)
      && found.replace((project, entry)).is_some()
    {
      eyre::bail!("request {id} is ambiguous across projects");
    }
  }
  let Some((project, entry)) = found else {
    eyre::bail!("no pending request {id}; `arkham approve` lists them");
  };
  if reject {
    remove_file(&entry.path).wrap_err_with(|| format!("removing request {id}"))?;
    println!("rejected {id}");
    return Ok(());
  }
  let request = entry
    .request
    .map_err(|fault| eyre::eyre!("request {id} is invalid and cannot be approved: {fault}"))?;
  let record = project
    .record()?
    .ok_or_else(|| eyre::eyre!("sandbox {sandbox_id} has no record, so its project is unknown"))?;
  let (target, reload) = match scope {
    ApproveScope::Project if is_private_session(&record.root) => {
      eyre::bail!("sandbox {sandbox_id} runs a private session with no project; approve with --scope global")
    }
    ApproveScope::Project => (project_target(&record.root), ReloadScope::Project { root: record.root }),
    ApproveScope::Global => (
      global_config_path().ok_or_else(|| eyre::eyre!("no global config path: set ARKHAM_CONFIG"))?,
      ReloadScope::Global,
    ),
  };
  let previous = request.apply(&target)?;
  println!(
    "wrote [proxy.resolve] \"{}\" = [{}] to {}",
    request.name(),
    joined(request.addresses()),
    target.display()
  );
  if let Some(previous) = previous {
    println!("replaced {previous}");
  }
  remove_file(&entry.path).wrap_err_with(|| format!("removing request {id}"))?;
  match send_reload(ControlRequest::Reload { scope: reload }).await {
    Ok(RegisterResponse::Reloaded { sandboxes }) => {
      println!("reloaded {sandboxes} sandboxes");
      Ok(())
    }
    Ok(RegisterResponse::Rejected { error }) => Err(not_reloaded(&target, &error)),
    Ok(RegisterResponse::Join { .. } | RegisterResponse::Ready { .. }) => Err(not_reloaded(&target, "unexpected daemon answer")),
    Err(err) => Err(not_reloaded(&target, &err.to_string())),
  }
}

#[cfg(target_os = "linux")]
async fn send_reload(request: ControlRequest) -> Result<RegisterResponse, ProtocolError> {
  let mut stream = connect_daemon().await?;
  write_line(&mut stream, &encode_request(&request)?).await?;
  decode_response(&read_line(&mut stream).await?)
}

#[cfg(target_os = "linux")]
fn not_reloaded(target: &Path, why: &str) -> Report {
  eyre::eyre!(
    "the entry was written to {}, but the running sandboxes did not reload: {why}",
    target.display()
  )
}

fn joined(addresses: &[IpAddr]) -> String {
  addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}
