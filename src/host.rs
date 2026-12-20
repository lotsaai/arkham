//! Host daemon: one proxy, a project registry, and the control socket.
//!
//! Real secrets stay in this process. The wrapper receives a plan of decoys
//! and bind paths, and only then starts the agent.

use std::fmt::Debug;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal::unix::{SignalKind, signal};

use arkham_config::{ProxyCfg, ResolvedConfig, require_loopback_listen};
use arkham_launch_plan::LaunchPlan;
use arkham_pki::load_or_generate;
use arkham_proxy::{ProxyState, bind_explicit, serve};
use arkham_sandbox::Error as SandboxError;
use arkham_sandbox::{SessionSlot, cgroup_is_confined, host_cgroup, peer_uid_allowed, read_cgroup, read_starttime};
use arkham_session::Error as SessionError;
use arkham_session_protocol::{
  ControlRequest, RegisterResponse, ReloadScope, decode_request, encode_response, ensure_socket_dir, read_line, write_line,
};
use confique::Config as _;
use eyre::WrapErr as _;
use rustix::process::getuid;
use tokio::net::{UnixListener, UnixStream};

use crate::PROTOCOLS;

mod sandboxes;
mod watch;

use sandboxes::HostSandboxes;
use watch::FnoxWatch;

/// Run the host daemon until the process is stopped.
///
/// # Errors
///
/// Returns an error when a listener, CA or capture backend cannot start.
/// Capture failure stops the daemon rather than leaving sessions uncaptured.
pub async fn run() -> eyre::Result<()> {
  let mut interrupt = signal(SignalKind::interrupt())?;
  let mut terminate = signal(SignalKind::terminate())?;
  let proxy = ProxyCfg::builder().env().load().wrap_err("reading the listen address")?;
  require_loopback_listen(proxy.listen)?;
  let socket_path = ensure_socket_dir()?;
  if socket_path.exists() {
    match UnixStream::connect(&socket_path).await {
      Ok(_) => eyre::bail!("host daemon is already running"),
      Err(_) => std::fs::remove_file(&socket_path)?,
    }
  }
  let listener = UnixListener::bind(&socket_path)?;
  std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
  let ca_file = crate::ca_path(&proxy)?;
  let ca = Arc::new(load_or_generate(&ca_file)?);
  let state = Arc::new(ProxyState::new(
    ResolvedConfig {
      proxy: proxy.clone(),
      grants: Vec::new(),
      connections: Vec::new(),
      plugins: Vec::new(),
    },
    &ca,
    PROTOCOLS,
  )?);
  let host = Arc::new(HostSandboxes::new(Arc::clone(&state), ca, ca_file));
  let watch = Arc::new(FnoxWatch::start(Arc::clone(&host))?);
  let restored = host.restore(&watch).await?;
  let explicit = bind_explicit(proxy.listen).await?;
  let listen_addr = explicit.local_addr()?;
  let cgroup = host_cgroup().await?;
  let restored = restored.into_iter().filter(|path| !path.starts_with(&cgroup)).collect();
  let capture_state = Arc::clone(&state);
  let stopping = Arc::clone(&host);
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
  crate::with_capture(
    async move {
      if ready_rx.await.is_err() {
        // The capture task owns startup errors; with_capture reports its result.
        return std::future::pending().await;
      }
      host.capture_started().await?;
      tracing::info!(listen = %listen_addr, socket = %socket_path.display(), "host daemon ready");
      eprintln!("daemon: ready");
      tokio::select! {
        () = serve(explicit, Arc::clone(&state)) => Ok(()),
        result = accept_loop(listener, host, watch) => result,
      }
    },
    "eBPF",
    async move {
      arkham_ebpf::run_host_capture(capture_state, cgroup, restored, ready_tx)
        .await
        .map_err(eyre::Report::from)
    },
    async move {
      tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
      }
      stopping.freeze().await
    },
  )
  .await
}

async fn accept_loop(listener: UnixListener, host: Arc<HostSandboxes>, watch: Arc<FnoxWatch>) -> eyre::Result<()> {
  loop {
    let (stream, _) = listener.accept().await?;
    let host = Arc::clone(&host);
    let watch = Arc::clone(&watch);
    tokio::spawn(async move {
      if let Err(err) = one_client(stream, &host, &watch).await {
        tracing::debug!(%err, "session ended");
      }
    });
  }
}

async fn one_client(mut stream: UnixStream, host: &HostSandboxes, watch: &FnoxWatch) -> eyre::Result<()> {
  let cred = stream.peer_cred()?;
  let daemon_uid = getuid().as_raw();
  if !peer_uid_allowed(cred.uid(), daemon_uid) {
    reject(&mut stream, "control client is not the daemon user").await?;
    return Ok(());
  }
  let Some(pid) = cred.pid() else {
    reject(&mut stream, "control peer has no pid").await?;
    return Ok(());
  };
  let Ok(pid) = u32::try_from(pid) else {
    reject(&mut stream, "control peer has no pid").await?;
    return Ok(());
  };
  if pid == 0 {
    reject(&mut stream, "control peer has no pid").await?;
    return Ok(());
  }
  let started = match read_starttime(pid) {
    Ok(value) => value,
    Err(err) => {
      reject_logged(&mut stream, &err, &err.registration_detail()).await?;
      return Ok(());
    }
  };
  let cgroup = match read_cgroup(pid) {
    Ok(path) => path,
    Err(err) => {
      reject_logged(&mut stream, &err, &err.registration_detail()).await?;
      return Ok(());
    }
  };
  if cgroup_is_confined(&cgroup) {
    reject(&mut stream, "a confined process cannot register").await?;
    return Ok(());
  }
  let line = read_line(&mut stream).await?;
  let request = match decode_request(&line)? {
    ControlRequest::Register(request) => request,
    ControlRequest::Reload { scope } => return answer_reload(&mut stream, host, &scope).await,
  };
  let (slot, plan) = match Box::pin(host.admit(request, pid, started, watch)).await {
    Ok(admission) => admission,
    Err(err) => {
      let detail = if let Some(err) = err.downcast_ref::<SandboxError>() {
        err.registration_detail()
      } else if let Some(err) = err.downcast_ref::<SessionError>() {
        err.registration_detail()
      } else {
        "session files could not be prepared".to_string()
      };
      reject_logged(&mut stream, &err, &detail).await?;
      return Ok(());
    }
  };
  let id = slot.sandbox_id;
  let activated = activate_session(&mut stream, &slot, plan).await;
  if activated.is_ok() {
    slot.into_wrapper().exited().await?;
  }
  host.depart(id, pid, started).await?;
  activated
}

async fn answer_reload(stream: &mut UnixStream, host: &HostSandboxes, scope: &ReloadScope) -> eyre::Result<()> {
  let reloaded = host.reload(scope).await;
  if !reloaded.failed.is_empty() {
    return reject(
      stream,
      format!("{} sandboxes could not be reloaded; see the daemon log", reloaded.failed.len()),
    )
    .await;
  }
  let response = RegisterResponse::Reloaded {
    sandboxes: reloaded.sandboxes,
  };
  write_line(stream, &encode_response(&response)?).await?;
  Ok(())
}

async fn activate_session(stream: &mut UnixStream, slot: &SessionSlot, plan: LaunchPlan) -> eyre::Result<()> {
  let response = RegisterResponse::Join {
    cgroup: slot.project_path.clone(),
  };
  let bytes = encode_response(&response)?;
  write_line(stream, &bytes).await?;
  if read_line(stream).await? != b"activate" {
    eyre::bail!("invalid session activation");
  }
  if let Err(err) = slot.confirm() {
    reject_logged(stream, &err, &err.registration_detail()).await?;
    return Err(err.into());
  }
  let response = RegisterResponse::Ready { plan: Box::new(plan) };
  write_line(stream, &encode_response(&response)?).await?;
  Ok(())
}

async fn reject_logged(stream: &mut UnixStream, err: &impl Debug, detail: &str) -> eyre::Result<()> {
  reject(stream, logged(err, detail)).await
}

/// Log a registration failure and return the safe `detail` for the wrapper.
fn logged(err: &impl Debug, detail: &str) -> String {
  tracing::error!(error = ?err, "registration failed");
  detail.to_string()
}

async fn reject(stream: &mut UnixStream, detail: impl Into<String>) -> eyre::Result<()> {
  let response = RegisterResponse::Rejected { error: detail.into() };
  let bytes = encode_response(&response)?;
  write_line(stream, &bytes).await?;
  Ok(())
}

fn session_dir() -> eyre::Result<PathBuf> {
  let sock = ensure_socket_dir()?;
  let Some(parent) = sock.parent() else {
    eyre::bail!("daemon socket has no directory");
  };
  Ok(parent.join("sessions"))
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;
  use std::os::unix::fs::PermissionsExt as _;
  use std::os::unix::net::UnixStream as StdUnixStream;
  use std::path::PathBuf;
  use std::sync::Arc;

  use arkham_config::{ProxyCfg, ResolvedConfig};
  use arkham_pki::CertAuthority;
  use arkham_proxy::ProxyState;
  use arkham_test_support::IsolatedHome;
  use pretty_assertions::assert_eq;
  use tempfile::TempDir;
  use test_context::test_context;
  use tokio::io::AsyncWriteExt as _;
  use tokio::net::UnixStream;

  use super::{FnoxWatch, HostSandboxes, host_cgroup, one_client};
  use crate::PROTOCOLS;

  pub(super) struct RestoreEnv {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
  }

  impl RestoreEnv {
    fn set(key: &'static str, value: &std::path::Path) -> Self {
      let previous = std::env::var_os(key);
      // SAFETY: the guard restores the previous value before the test returns,
      // and every test that sets it holds `IsolatedHome`'s environment lock.
      unsafe { std::env::set_var(key, value) };
      Self { key, previous }
    }
  }

  impl Drop for RestoreEnv {
    fn drop(&mut self) {
      // SAFETY: pairs with the set in `RestoreEnv::set`.
      unsafe {
        match self.previous.take() {
          Some(value) => std::env::set_var(self.key, value),
          None => std::env::remove_var(self.key),
        }
      }
    }
  }

  pub(super) fn proxy_state(state_dir: PathBuf, ca: &CertAuthority) -> ProxyState {
    ProxyState::new(
      ResolvedConfig {
        proxy: ProxyCfg {
          listen: "127.0.0.1:0".parse().unwrap(),
          handoff_socket: None,
          handoff_uid: None,
          ca_file: None,
          state_dir: Some(state_dir),
          ssh_host_key: None,
          ssh_known_hosts: None,
          root_certs: Vec::new(),
          handshake_timeout_secs: 10,
          resolve: BTreeMap::new(),
        },
        grants: Vec::new(),
        connections: Vec::new(),
        plugins: Vec::new(),
      },
      ca,
      PROTOCOLS,
    )
    .unwrap()
  }

  /// A private `XDG_RUNTIME_DIR`, for the daemon's scratch directories.
  pub(super) fn runtime_dir() -> (TempDir, RestoreEnv) {
    let runtime = tempfile::tempdir().unwrap();
    std::fs::set_permissions(runtime.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let env = RestoreEnv::set("XDG_RUNTIME_DIR", runtime.path());
    (runtime, env)
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn a_failed_register_write_drops_the_session(_ctx: &mut IsolatedHome) {
    host_cgroup().await.unwrap();
    let (runtime, _env) = runtime_dir();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("fnox.toml"), "# workspace\n").unwrap();
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let state = Arc::new(proxy_state(runtime.path().join("state"), &ca));
    let host = Arc::new(HostSandboxes::new(Arc::clone(&state), ca, root.path().join("missing-ca")));
    host.capture_started().await.unwrap();
    let watch = FnoxWatch::start(Arc::clone(&host)).unwrap();
    let (server, mut client) = std_pair();
    let cwd = root.path().display().to_string();
    let line = format!("{{\"type\":\"register\",\"cwd\":\"{cwd}\",\"profile\":\"workspace-write\",\"env\":{{}}}}\n");
    client.write_all(line.as_bytes()).await.unwrap();
    drop(client);
    let err = one_client(server, &host, &watch).await.unwrap_err();
    let text = format!("{err:?}");
    assert!(text.to_ascii_lowercase().contains("broken pipe"), "{text}");
    let marker = format!("{}-", std::process::id());
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    assert!(!cgroup.contains(&marker), "client stayed in the session cgroup: {cgroup}");
    let parent = host_cgroup().await.unwrap();
    let leaked = std::fs::read_dir(&parent)
      .unwrap()
      .flatten()
      .any(|entry| entry.file_name().to_string_lossy().starts_with(&marker));
    assert!(!leaked, "session cgroup directory still exists under {}", parent.display());
    assert_eq!(
      state.store().sandbox_ids().unwrap(),
      Vec::<u64>::new(),
      "the sandbox's store entry was left behind"
    );
    let sessions = runtime.path().join("arkham").join("sessions");
    if sessions.exists() {
      let names: Vec<_> = std::fs::read_dir(&sessions)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
      assert!(names.is_empty(), "scratch left behind: {names:?}");
    }
  }

  fn std_pair() -> (UnixStream, UnixStream) {
    let (server, client) = StdUnixStream::pair().unwrap();
    server.set_nonblocking(true).unwrap();
    client.set_nonblocking(true).unwrap();
    let server = UnixStream::from_std(server).unwrap();
    let client = UnixStream::from_std(client).unwrap();
    (server, client)
  }
}
