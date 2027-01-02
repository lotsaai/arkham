//! `arkham`: grant-scoped MITM proxy.
//!
//! Terminates client TLS with per-domain leaf certificates, swaps
//! format-valid decoy fakes for real secret values only on URI-grant
//! match, and redacts real values back to fakes on responses. Everything
//! else splices through byte-identical.

mod commands;
mod daemon;
mod escalation;
#[cfg(target_os = "linux")]
mod host;
#[cfg(windows)]
mod windows_host;

use std::env::{current_dir, temp_dir};
use std::fs::remove_dir_all;
use std::io::{ErrorKind, IsTerminal as _, stderr};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;

use arkham_amqp::Amqp;
use arkham_config::{Cli, CliCommand, ProxyBackend, SandboxStore};
use arkham_fnox::FnoxSource;
use arkham_ldap::Ldap;
use arkham_nats::Nats;
use arkham_postgres::Postgres;
use arkham_proxy::ProxyState;
use arkham_redis::Redis;
use arkham_session::{Registration, prepare_process};
use arkham_smtp::Smtp;
use arkham_ssh::Ssh;
use arkham_transport::Protocol;
use clap::{Parser, Subcommand};

use arkham_agent::AgentArgs;
use commands::{CaArgs, ConfigArgs, FakeArgs, RegistryArgs, RulesArgs, SchemesArgs, ServeArgs};
use daemon::DaemonArgs;
use escalation::{ApproveArgs, RequestArgs};

#[derive(Parser, Debug)]
#[command(name = "arkham", about = "grant-scoped MITM proxy", version)]
struct ArkhamCli {
  /// Global flags: the highest-precedence config layer.
  #[command(flatten)]
  globals: Cli,
  /// Subcommand; absent means `serve`.
  #[command(subcommand)]
  command: Option<Command>,
}

#[derive(Subcommand, Debug, Clone)]
enum Command {
  /// Serve the proxy: the explicit listener, plus transparent capture when
  /// `--proxy-backend` selects one.
  Serve(Box<ServeArgs>),
  /// Print the deterministic fake for an env var name.
  Fake(FakeArgs),
  /// Print each supported URL scheme, one per line.
  Schemes(SchemesArgs),
  /// Generate (or load) the CA, print its certificate PEM to stdout, and write
  /// the certificate and the key beside the CA file as `ca.crt` and `ca.key`.
  ///
  /// The printed PEM is the trust anchor to install into workload
  /// containers; the private key stays in the CA file and in `ca.key`.
  Ca(CaArgs),
  /// Print what this workspace's proxy substitutes (fnox ∩ registry): derived
  /// rules, names still needing a host, and uncovered fnox declarations.
  Rules(RulesArgs),
  /// Print a reference config: every setting, its default, and the doc
  /// comment explaining it. Load errors surface first, so this doubles as a
  /// config check. Secrets never appear: the template is derived from the
  /// config schema, never from values.
  Config(ConfigArgs),
  /// Curate an `oauth2` registry fragment from a discovery or `OpenAPI`
  /// document. Reads a local file; prints TOML to stdout. Never touches
  /// the bundled registry or runtime config.
  Registry(RegistryArgs),
  /// Run an agent inside the host confinement environment.
  Agent(AgentArgs),
  /// Run the host daemon: one proxy, the project registry, and the control socket.
  Daemon(DaemonArgs),
  /// Inside a sandbox: ask the operator for a change only they can make,
  /// such as where a granted hostname resolves.
  Request(RequestArgs),
  /// List the requests agents made, or approve or reject one.
  Approve(ApproveArgs),
}

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Protocol crates this binary serves. The scheme a rule's connection string
/// states picks one; `ssh` serves the `ssh://` grants config resolved.
const PROTOCOLS: &[&dyn Protocol] = &[&Amqp, &Ldap, &Nats, &Postgres, &Redis, &Smtp, &Ssh];

/// Schemes the protocol crates claim.
fn claimed_schemes() -> Vec<&'static str> {
  PROTOCOLS.iter().flat_map(|protocol| protocol.schemes().iter().copied()).collect()
}

/// Resolve the CA file path: config `ca_file` if set, else `/certs/ca.pem`
/// when the generated stack mounted it there, else the default
/// `<config-dir>/arkham/ca.pem`.
fn ca_path(proxy: &arkham_config::ProxyCfg) -> eyre::Result<PathBuf> {
  if let Some(path) = proxy.ca_file.clone() {
    return Ok(path);
  }
  let mounted = Path::new("/certs/ca.pem");
  if mounted.is_file() {
    return Ok(mounted.to_path_buf());
  }
  arkham_config::user_config_file(Path::new("arkham").join("ca.pem")).ok_or_else(|| eyre::eyre!("unable to resolve user config directory"))
}

fn main() -> eyre::Result<()> {
  if std::env::args().nth(1).as_deref() == Some("--landlock-exec") {
    #[cfg(target_os = "linux")]
    {
      if let Err(err) = run_landlock_exec(&std::env::args_os().collect::<Vec<_>>()) {
        eprintln!("{}", err.registration_detail());
        std::process::exit(1);
      }
      return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    {
      eyre::bail!("the landlock launcher runs on Linux");
    }
  }
  runtime_main()
}

#[cfg(target_os = "linux")]
fn run_landlock_exec(args: &[std::ffi::OsString]) -> Result<(), arkham_sandbox::Error> {
  let mut args = args.iter();
  let mut plan = None;
  let mut command = Vec::new();
  while let Some(arg) = args.next() {
    if arg == "--landlock-exec" {
      plan = args.next();
    } else if arg == "--" {
      command.extend(args.cloned());
      break;
    }
  }
  let plan = plan.ok_or(arkham_sandbox::Error::ControlLimit)?;
  arkham_sandbox::landlock_exec(Path::new(plan), &command)
}

#[tokio::main]
async fn runtime_main() -> eyre::Result<()> {
  arkham_pki::install_crypto_provider();
  tracing_subscriber::fmt()
    .pretty()
    .with_ansi(stderr().is_terminal())
    .with_line_number(true)
    .with_thread_names(true)
    .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
    .init();
  let ArkhamCli { globals: cli, command } = ArkhamCli::parse();
  let command = command.unwrap_or_else(|| Command::Serve(Box::default()));
  let arkham_version = env!("CARGO_PKG_VERSION");
  match command {
    Command::Serve(args) => args.run(&cli, arkham_version).await?,
    Command::Fake(args) => args.run(&cli, arkham_version).await?,
    Command::Schemes(args) => args.run(&cli, arkham_version).await?,
    Command::Ca(args) => args.run(&cli, arkham_version).await?,
    Command::Rules(args) => args.run(&cli, arkham_version).await?,
    Command::Config(args) => args.run(&cli, arkham_version).await?,
    Command::Registry(args) => args.run(&cli, arkham_version).await?,
    #[cfg(not(windows))]
    Command::Agent(args) => args.run(&cli, arkham_version).await?,
    #[cfg(windows)]
    Command::Agent(args) => windows_host::agent(args).await?,
    Command::Daemon(args) => args.run(&cli, arkham_version).await?,
    Command::Request(args) => args.run(&cli, arkham_version).await?,
    Command::Approve(args) => args.run(&cli, arkham_version).await?,
  }
  Ok(())
}

/// The registry the value-resolving commands run with: the bundled table,
/// the global `rules.d`, then the workspace's own when one encloses the
/// working directory.
fn generation_registry() -> eyre::Result<arkham_config::Registry> {
  Ok(arkham_config::Registry::load_union(
    arkham_config::rules_dir().as_deref(),
    arkham_config::cwd_project_rules_dir().as_deref(),
  )?)
}

fn validate_capture_args(args: &ServeArgs) -> eyre::Result<()> {
  match args.proxy_backend {
    ProxyBackend::Ebpf if !cfg!(target_os = "linux") => eyre::bail!("--proxy-backend ebpf is only supported on Linux"),
    ProxyBackend::Ebpf if args.ebpf_cgroup.is_none() => eyre::bail!("--ebpf-cgroup is required for --proxy-backend ebpf"),
    _ => Ok(()),
  }
}

/// `arkham serve`: bind the explicit listener, the Unix-socket PROXY
/// handoff on Unix, and the selected capture backend.
async fn serve(cli: &Cli, args: ServeArgs) -> eyre::Result<()> {
  validate_capture_args(&args)?;
  let (config, workspace) = arkham_config::load(cli, Some(&args.proxy))?;
  #[cfg(windows)]
  if config.proxy.handoff_socket.is_some() || config.proxy.handoff_uid.is_some() {
    eyre::bail!("the authenticated Unix-socket handoff is only supported on Unix");
  }
  let root = match &workspace {
    Some(ws) => ws.root().to_path_buf(),
    None => current_dir()?,
  };
  // fnox is the value source and the rule catalog; every credential
  // resolves from it, age-encrypted secrets included, never from the
  // environment that started this process.
  if let Some(source) = FnoxSource::open_from(&root)? {
    for name in arkham_fnox::export_provider_env(&source).await {
      tracing::debug!(name, "provider credential taken from fnox");
    }
  }
  // Serve prepares its own sandbox the way the daemon prepares one, with
  // the CA it signs with, so the decoys clients hold stay the same across
  // restarts.
  let ca = arkham_pki::load_or_generate(&ca_path(&config.proxy)?)?;
  let Registration { resolved, leases } = prepare_serve_registration(&root, config, &ca).await?;
  if let Some(ws) = &workspace {
    tracing::info!(
      root = %ws.root().display(),
      kind = ?ws.kind(),
      ecosystems = %ws.ecosystem_label(),
      "workspace"
    );
  } else {
    tracing::debug!("no workspace root, global config only");
  }
  let listen_addr = resolved.proxy.listen;
  #[cfg(unix)]
  let (handoff_path, handoff_uid) = resolve_handoff_endpoint(&resolved.proxy)?;
  let grant_count = resolved.grants.len() + resolved.connections.len();
  let state = Arc::new(ProxyState::new(resolved, &ca, PROTOCOLS)?.with_leases(leases).await?);
  // Bind before capture side effects.
  let listener = arkham_proxy::bind_explicit(listen_addr).await?;
  let listen_addr = listener.local_addr()?;
  #[cfg(unix)]
  let handoff = bind_handoff_listener(&handoff_path, handoff_uid).await?;
  if !listen_addr.ip().is_loopback() {
    tracing::warn!(listen = %listen_addr, "listening on a non-loopback address: anyone reaching this port can trigger real-secret substitution");
  }
  let run_proxy = |state| async move {
    #[cfg(unix)]
    {
      tracing::info!(
        listen = %listen_addr,
        handoff = %handoff_path.display(),
        uid = handoff_uid,
        grants = grant_count,
        "serving"
      );
      tokio::join!(
        arkham_proxy::serve(listener, Arc::clone(&state)),
        arkham_proxy::serve_handoff(handoff, state),
      );
    }
    #[cfg(windows)]
    {
      tracing::info!(listen = %listen_addr, grants = grant_count, "serving");
      arkham_proxy::serve(listener, state).await;
    }
  };
  #[cfg(target_os = "linux")]
  if args.proxy_backend == ProxyBackend::Ebpf {
    let cgroup = args
      .ebpf_cgroup
      .clone()
      .ok_or_else(|| eyre::eyre!("--ebpf-cgroup is required for --proxy-backend ebpf"))?;
    let capture = std::sync::Arc::clone(&state);
    let bypass = args.ebpf_bypass.clone();
    let bypass_file = args.ebpf_bypass_file.clone();
    return with_ready_capture(run_proxy(state), "eBPF", |ready| async move {
      arkham_ebpf::run_ebpf(capture, cgroup, bypass, bypass_file, Some(ready))
        .await
        .map_err(eyre::Report::from)
    })
    .await;
  }
  run_proxy(state).await;
  Ok(())
}

async fn prepare_serve_registration(
  root: &Path,
  config: arkham_config::AppConfig,
  ca: &arkham_pki::CertAuthority,
) -> eyre::Result<Registration> {
  let project = SandboxStore::open(&config.proxy)?.process_project()?;
  // Decoy twins only matter inside a sandbox; serve holds its grants in
  // memory and drops the twins once preparation wrote them.
  let scratch = temp_dir().join(format!("arkham-serve-{}", process::id()));
  let prepared = Box::pin(prepare_process(root, config, &scratch, &project, ca, &claimed_schemes())).await;
  if let Err(err) = remove_dir_all(&scratch)
    && err.kind() != ErrorKind::NotFound
  {
    return Err(err.into());
  }
  Ok(prepared?)
}

#[cfg(unix)]
fn resolve_handoff_endpoint(proxy: &arkham_config::ProxyCfg) -> eyre::Result<(PathBuf, u32)> {
  let path = proxy
    .handoff_socket
    .clone()
    .or_else(|| arkham_config::user_config_file(Path::new("arkham").join("handoff.sock")))
    .ok_or_else(|| eyre::eyre!("unable to resolve handoff socket path"))?;
  let uid = proxy.handoff_uid.unwrap_or_else(|| rustix::process::getuid().as_raw());
  Ok((path, uid))
}

#[cfg(unix)]
async fn bind_handoff_listener(path: &Path, uid: u32) -> eyre::Result<arkham_proxy::HandoffListener> {
  if let Some(parent) = path.parent() {
    std::fs::create_dir_all(parent)?;
  }
  Ok(arkham_proxy::bind_handoff(path, uid).await?)
}

#[cfg(target_os = "linux")]
async fn with_ready_capture<S, C>(
  service: S,
  name: &'static str,
  capture: impl FnOnce(tokio::sync::oneshot::Sender<()>) -> C,
) -> eyre::Result<()>
where
  S: Future<Output = ()>,
  C: Future<Output = eyre::Result<()>> + Send + 'static,
{
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
  with_capture(
    async move {
      if ready_rx.await.is_err() {
        // with_capture reports the backend's actual startup error.
        return std::future::pending().await;
      }
      service.await;
      Ok(())
    },
    name,
    capture(ready_tx),
    async { tokio::signal::ctrl_c().await.map_err(Into::into) },
  )
  .await
}

/// Serve the explicit listener while a capture backend runs beside it, failing
/// closed.
///
/// Capture was explicitly requested, so a backend that dies ends the process
/// instead of silently degrading to explicit-proxy only. The signal handler
/// lives here, at process level, never inside the capture task: aborting the
/// task is what runs its teardown, and every backend has host state to unwind.
#[cfg(any(target_os = "linux", windows))]
async fn with_capture<F, S, Q>(service: S, name: &'static str, capture: F, shutdown: Q) -> eyre::Result<()>
where
  F: Future<Output = eyre::Result<()>> + Send + 'static,
  S: Future<Output = eyre::Result<()>>,
  Q: Future<Output = eyre::Result<()>>,
{
  let mut handle = tokio::spawn(capture);
  tokio::select! {
    biased;
    capture_result = &mut handle => match capture_result {
      Ok(inner) => inner.map_err(|err| eyre::eyre!("{name} capture failed: {err:?}")),
      Err(err) => Err(eyre::eyre!("{name} task failed: {err}")),
    },
    result = service => {
      handle.abort();
      let _ = handle.await;
      result
    },
    result = shutdown => {
      handle.abort();
      let _ = handle.await;
      result
    }
  }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
  use arkham_config::{Cli, ProxyBackend};

  use super::{ServeArgs, serve};

  #[tokio::test]
  async fn ebpf_without_a_cgroup_is_rejected() {
    let cli = Cli { config: None };
    let args = ServeArgs {
      proxy_backend: ProxyBackend::Ebpf,
      ..Default::default()
    };
    let err = tokio::time::timeout(std::time::Duration::from_secs(5), serve(&cli, args))
      .await
      .expect("ebpf without a cgroup served the explicit listener")
      .unwrap_err();
    assert_eq!(err.to_string(), "--ebpf-cgroup is required for --proxy-backend ebpf");
  }
}

#[cfg(all(test, unix))]
mod serve_handoff_tests {
  use std::os::unix::fs::PermissionsExt as _;
  use std::path::{Path, PathBuf};
  use std::time::Duration;

  use arkham_config::Cli;
  use arkham_test_support::IsolatedHome;
  use test_context::test_context;
  use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
  use tokio::net::{TcpListener, UnixStream};

  use super::{ServeArgs, serve};

  fn write_serve_config(work: &Path, listen: &str) -> PathBuf {
    let path = work.join("arkham.toml");
    let ca = work.join("ca.pem");
    let state = work.join("state");
    let (ca, state) = (ca.display(), state.display());
    std::fs::write(
      &path,
      format!("[proxy]\nlisten = \"{listen}\"\nca_file = \"{ca}\"\nstate_dir = \"{state}\"\n"),
    )
    .unwrap();
    path
  }

  /// `IsolatedHome` already keeps HOME and the XDG directories off the operator's
  /// real config; this clears the remaining overlay env and names the socket.
  fn isolate_serve_env(handoff: &Path) {
    // SAFETY: test-only mutation, serialized by `IsolatedHome`.
    unsafe {
      std::env::remove_var("ARKHAM_LISTEN");
      std::env::remove_var("ARKHAM_CA_FILE");
      std::env::remove_var("ARKHAM_STATE_DIR");
      std::env::set_var("ARKHAM_HANDOFF_SOCKET", handoff);
      std::env::remove_var("ARKHAM_HANDOFF_UID");
    }
  }

  async fn wait_for_handoff_socket(path: &Path, serve_task: &tokio::task::JoinHandle<eyre::Result<()>>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
      if path.exists() {
        return;
      }
      assert!(
        !serve_task.is_finished(),
        "serve exited before binding the handoff socket at {}",
        path.display()
      );
      assert!(
        tokio::time::Instant::now() < deadline,
        "handoff socket was not bound at {}",
        path.display()
      );
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
  }

  /// `arkham serve` must expose the Unix-socket PROXY handoff the Network
  /// Extension connects to, not only the explicit TCP listener.
  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn serve_binds_the_configured_handoff_socket_and_relays_proxy_v1(_ctx: &mut IsolatedHome) {
    arkham_pki::install_crypto_provider();
    let work = tempfile::tempdir().unwrap();
    let handoff = work.path().join("handoff.sock");
    let config = write_serve_config(work.path(), "127.0.0.1:0");

    isolate_serve_env(&handoff);

    let cli = Cli { config: Some(config) };
    let serve_task = tokio::spawn(async move { serve(&cli, ServeArgs::default()).await });

    wait_for_handoff_socket(&handoff, &serve_task).await;
    assert!(!serve_task.is_finished(), "serve exited after binding the handoff socket");

    let mode = std::fs::metadata(&handoff).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "handoff socket must be mode 0600");

    let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub_port = stub.local_addr().unwrap().port();
    let stub_task = tokio::spawn(async move {
      let (mut conn, _) = tokio::time::timeout(Duration::from_secs(5), stub.accept())
        .await
        .expect("stub accept timed out")
        .unwrap();
      let mut got = vec![0u8; 4];
      conn.read_exact(&mut got).await.unwrap();
      assert_eq!(&got, b"ping");
      conn.write_all(b"pong").await.unwrap();
    });

    let mut client = UnixStream::connect(&handoff).await.expect("connect to serve handoff socket");
    let header = format!("PROXY TCP4 203.0.113.9 127.0.0.1 9 {stub_port}\r\n");
    client.write_all(header.as_bytes()).await.unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut reply = vec![0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
      .await
      .expect("handoff reply timed out")
      .unwrap();
    assert_eq!(&reply, b"pong");
    stub_task.await.unwrap();

    serve_task.abort();
  }
}
