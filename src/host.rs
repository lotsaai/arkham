//! Host daemon: one proxy, a project registry, and the control socket.
//!
//! Real secrets stay in this process. The wrapper receives a plan of decoys
//! and bind paths, and only then starts the agent.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use arkham_config::config::ProxyCfg;
use arkham_config::grants::ResolvedConfig;
use arkham_config::require_loopback_listen;
use arkham_launch_plan::{LaunchPlan, PRIVATE_SESSION_ROOT};
use arkham_pki::ca::{CertAuthority, load_or_generate};
use arkham_proxy::{ProxyState, bind_explicit, serve};
use arkham_sandbox::{cgroup_is_confined, host_cgroup, peer_uid_allowed, read_cgroup, read_starttime, release_session, session_cgroup};
use arkham_session::{CaPaths, prepare_session};
use arkham_session_protocol::{RegisterResponse, decode_request, encode_response, ensure_socket_dir, read_line, write_line};
use arkham_workspace::project_root;
use confique::Config as _;
use eyre::WrapErr as _;
use rustix::process::getuid;
use tokio::io::AsyncReadExt as _;
use tokio::net::{UnixListener, UnixStream};

use crate::{PROTOCOLS, claimed_schemes};

/// Run the host daemon until the process is stopped.
///
/// # Errors
///
/// Returns an error when a listener, CA or capture backend cannot start.
/// Capture failure stops the daemon rather than leaving sessions uncaptured.
pub async fn run(version: &str) -> eyre::Result<()> {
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
  let registered = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
  let explicit = bind_explicit(proxy.listen).await?;
  let listen_addr = explicit.local_addr()?;
  let cgroup = host_cgroup().await?;
  let capture_state = Arc::clone(&state);
  let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
  crate::with_capture(
    async move {
      if ready_rx.await.is_err() {
        // The capture task owns startup errors; with_capture reports its result.
        return std::future::pending().await;
      }
      tracing::info!(listen = %listen_addr, socket = %socket_path.display(), "host daemon ready");
      eprintln!("daemon: ready");
      tokio::select! {
        () = serve(explicit, Arc::clone(&state)) => Ok(()),
        result = accept_loop(listener, state, ca, ca_file, registered, version) => result,
      }
    },
    "eBPF",
    async move {
      arkham_ebpf::run_ebpf(capture_state, cgroup, Vec::new(), None, Some(ready_tx))
        .await
        .map_err(eyre::Report::from)
    },
  )
  .await
}

async fn accept_loop(
  listener: UnixListener,
  state: Arc<ProxyState>,
  ca: Arc<CertAuthority>,
  ca_file: PathBuf,
  registered: Arc<Mutex<Vec<PathBuf>>>,
  version: &str,
) -> eyre::Result<()> {
  let version = version.to_string();
  loop {
    let (stream, _) = listener.accept().await?;
    let state = Arc::clone(&state);
    let ca = Arc::clone(&ca);
    let ca_file = ca_file.clone();
    let registered = Arc::clone(&registered);
    let version = version.clone();
    tokio::spawn(async move {
      if let Err(err) = one_client(stream, &state, &ca, &ca_file, &registered, &version).await {
        tracing::debug!(%err, "session ended");
      }
    });
  }
}

async fn one_client(
  mut stream: UnixStream,
  state: &ProxyState,
  ca: &CertAuthority,
  ca_file: &Path,
  registered: &Mutex<Vec<PathBuf>>,
  version: &str,
) -> eyre::Result<()> {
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
  let request = decode_request(&line)?;
  let roots = registered.lock().unwrap_or_else(PoisonError::into_inner).clone();
  let Some(root) = project_root(&request.cwd, &roots) else {
    reject(&mut stream, "no project").await?;
    return Ok(());
  };
  let scratch = session_dir()?.join(format!("{pid}-{started}"));
  std::fs::create_dir_all(&scratch)?;
  let cert = scratch.join("ca.pem");
  if let Err(err) = std::fs::write(&cert, ca.cert_pem()) {
    let _ = std::fs::remove_dir_all(&scratch);
    return Err(err.into());
  }
  let prepared = match prepare_session(
    &root,
    &scratch,
    request.profile,
    CaPaths {
      cert: &cert,
      source: ca_file,
    },
    version,
    &request.env,
    &claimed_schemes(),
  )
  .await
  {
    Ok(prepared) => prepared,
    Err(err) => {
      let _ = std::fs::remove_dir_all(&scratch);
      reject_logged(&mut stream, &err, &err.registration_detail()).await?;
      return Ok(());
    }
  };
  let slot = match session_cgroup(pid, started) {
    Ok(slot) => slot,
    Err(err) => {
      let _ = std::fs::remove_dir_all(&scratch);
      reject_logged(&mut stream, &err, &err.registration_detail()).await?;
      return Ok(());
    }
  };
  if let Err(err) = state.register_project(slot.id, prepared.resolved, ca) {
    release_session(&slot.path).await?;
    let _ = std::fs::remove_dir_all(&scratch);
    reject_logged(&mut stream, &err, err.registration_detail()).await?;
    return Ok(());
  }
  // The private session directory is a tmpfs, not a project later sessions should inherit.
  if root.as_path() != Path::new(PRIVATE_SESSION_ROOT) {
    registered.lock().unwrap_or_else(PoisonError::into_inner).push(root.clone());
  }
  let result = activate_session(&mut stream, &slot, prepared.plan).await;
  drop_registration(state, slot.id, &slot.path, &root, &scratch, registered).await?;
  result?;
  Ok(())
}

async fn activate_session(stream: &mut UnixStream, slot: &arkham_sandbox::SessionSlot, plan: LaunchPlan) -> eyre::Result<()> {
  let response = RegisterResponse::Join { cgroup: slot.path.clone() };
  let bytes = encode_response(&response)?;
  write_line(stream, &bytes).await?;
  if read_line(stream).await? != b"activate" {
    eyre::bail!("invalid session activation");
  }
  if let Err(err) = slot.confirm() {
    reject_logged(stream, &err, &err.registration_detail()).await?;
    return Err(err.into());
  }
  let response = RegisterResponse::Ready { plan };
  write_line(stream, &encode_response(&response)?).await?;
  let mut byte = [0u8; 1];
  while matches!(stream.read(&mut byte).await, Ok(n) if n > 0) {}
  Ok(())
}

async fn drop_registration(
  state: &ProxyState,
  cgroup_id: u64,
  session: &std::path::Path,
  root: &std::path::Path,
  scratch: &std::path::Path,
  registered: &Mutex<Vec<PathBuf>>,
) -> eyre::Result<()> {
  release_session(session).await.map_err(|err| {
    tracing::error!(%err, "session cleanup failed; capture remains registered");
    err
  })?;
  state.unregister_project(cgroup_id);
  {
    let mut roots = registered.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(position) = roots.iter().position(|path| path == root) {
      roots.remove(position);
    }
  }
  let _ = std::fs::remove_dir_all(scratch);
  Ok(())
}

async fn reject_logged(stream: &mut UnixStream, err: &impl std::fmt::Debug, detail: &str) -> eyre::Result<()> {
  tracing::error!(error = ?err, "registration failed");
  reject(stream, detail).await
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
  use std::os::unix::fs::PermissionsExt as _;
  use std::os::unix::net::UnixStream as StdUnixStream;
  use std::sync::{Mutex, PoisonError};

  use arkham_config::config::ProxyCfg;
  use arkham_config::grants::ResolvedConfig;
  use arkham_pki::ca::CertAuthority;
  use arkham_proxy::ProxyState;
  use tokio::io::AsyncWriteExt as _;
  use tokio::net::UnixStream;

  use super::{host_cgroup, one_client};
  use crate::PROTOCOLS;

  struct RestoreEnv {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
  }

  impl RestoreEnv {
    fn set(key: &'static str, value: &std::path::Path) -> Self {
      let previous = std::env::var_os(key);
      // SAFETY: the guard restores the previous value before the test returns,
      // and this binary's other tests do not read the variable.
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

  #[tokio::test]
  async fn a_failed_register_write_drops_the_session() {
    host_cgroup().await.unwrap();
    let runtime = tempfile::tempdir().unwrap();
    std::fs::set_permissions(runtime.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let _env = RestoreEnv::set("XDG_RUNTIME_DIR", runtime.path());
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("fnox.toml"), "# workspace\n").unwrap();
    let ca = CertAuthority::generate().unwrap();
    let state = ProxyState::new(
      ResolvedConfig {
        proxy: ProxyCfg {
          listen: "127.0.0.1:0".parse().unwrap(),
          handoff_socket: None,
          handoff_uid: None,
          ca_file: None,
          ssh_host_key: None,
          ssh_known_hosts: None,
          root_certs: Vec::new(),
          handshake_timeout_secs: 10,
        },
        grants: Vec::new(),
        connections: Vec::new(),
        plugins: Vec::new(),
      },
      &ca,
      PROTOCOLS,
    )
    .unwrap();
    let registered = Mutex::new(Vec::new());
    let (server, mut client) = std_pair();
    let cwd = root.path().display().to_string();
    let line = format!("{{\"cwd\":\"{cwd}\",\"profile\":\"workspace-write\",\"env\":{{}}}}\n");
    client.write_all(line.as_bytes()).await.unwrap();
    drop(client);
    let err = one_client(server, &state, &ca, &root.path().join("missing-ca"), &registered, "test")
      .await
      .unwrap_err();
    let text = format!("{err:?}");
    assert!(text.to_ascii_lowercase().contains("broken pipe"), "{text}");
    assert!(registered.lock().unwrap_or_else(PoisonError::into_inner).is_empty(), "{text}");
    let marker = format!("{}-", std::process::id());
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    assert!(!cgroup.contains(&marker), "client stayed in the session cgroup: {cgroup}");
    let parent = host_cgroup().await.unwrap();
    let leaked = std::fs::read_dir(&parent)
      .unwrap()
      .flatten()
      .any(|entry| entry.file_name().to_string_lossy().starts_with(&marker));
    assert!(!leaked, "session cgroup directory still exists under {}", parent.display());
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
