//! Operator-side Windows admission and workload I/O.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, PipeReader, Read as _, Write};
use std::mem;
use std::num::NonZeroU64;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::mpsc as sync;
use std::thread;

use arkham_agent::AgentArgs;
use arkham_config::{MaterialAccess, ResolvedConfig, SandboxStore, WriteProfile, encode_grant_snapshot_with};
use arkham_fnox::{LeaseOwner, LeaseReply, LeaseRequest};
use arkham_pki::ClientCertificateIssuer;
use arkham_proxy::ProjectAssets;
use arkham_session::{CaKeySource, PinnedWindowsFile, SessionCa, pin_windows_projection, prepare_session};
use arkham_session_protocol::{
  WindowsAdmissionHello, WindowsAdmissionReply, WindowsBuilderRequest, WindowsClientIdentity, WindowsLaunchRequest,
  WindowsProjectionHandles, WindowsReadyAck, WindowsStdio, WindowsStdioHandles, connect_windows_daemon, read_windows_message, write_line,
  write_windows_message, write_windows_payload,
};
use eyre::{WrapErr as _, bail, eyre};
use secrecy::ExposeSecret as _;
use secrecy::zeroize::Zeroizing;
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Storage::FileSystem::{
  FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
  FILE_TYPE_DISK, GetFileType, READ_CONTROL, SECURITY_ANONYMOUS, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};

use super::{DirectoryHandles, HostReply, MaterialReply, PreparedProject};

/// Prepare and supervise a workload through the authenticated daemon.
pub(super) async fn agent(args: AgentArgs) -> eyre::Result<()> {
  let status = run(args).await?;
  std::process::exit(i32::from_ne_bytes(status.to_ne_bytes()));
}

async fn run(args: AgentArgs) -> eyre::Result<u32> {
  let mut stream = connect_windows_daemon()?;
  let cwd = match args.workspace {
    Some(path) => path,
    None => env::current_dir()?,
  };
  let cwd = cwd.canonicalize().wrap_err("resolving the Windows working directory")?;
  let root = arkham_workspace::project_root(&cwd, &[]).ok_or_else(|| eyre!("cannot determine the Windows project root"))?;
  let profile = args.write_profile;
  let hello = WindowsAdmissionHello { cwd, profile };
  let mut interrupted = std::pin::pin!(tokio::signal::ctrl_c());
  let admission = tokio::select! {
    biased;
    signal = &mut interrupted => {
      signal?;
      return Ok(130);
    }
    result = admit(&mut stream, hello, root, args.command) => result?,
  };
  // SAFETY: The authenticated daemon just transferred these distinct pipe ends
  // into this process; we take ownership exactly once.
  let stdio = unsafe { WindowsStdio::take_handles(admission.stdio)? };
  let (stdout, stderr) = forward_stdio(stdio)?;
  let result = tokio::select! {
    biased;
    signal = &mut interrupted => signal.map(|()| 130).map_err(Into::into),
    result = async {
      write_windows_message(&mut stream, &WindowsReadyAck::StdioReady).await?;
      wait_for_exit(&mut stream, |request| admission.project.resolve_lease(request)).await
    } => result,
  };
  // EOF on the control pipe is the daemon's cancellation signal. Never wait
  // for the operator's stdin thread, which may be blocked in a console read.
  drop(stream);
  let (stdout, stderr) = tokio::join!(stdout, stderr);
  drop(admission.project);
  for output in [stdout, stderr] {
    if let Err(error) = output.map_err(io::Error::other).and_then(|result| result) {
      tracing::debug!(kind = ?error.kind(), "Windows workload output forwarding failed");
    }
  }
  result
}

struct Admission {
  stdio: WindowsStdioHandles,
  project: OperatorProject,
}

struct OperatorProject {
  _scratch: TempDir,
  root: PathBuf,
  leases: Option<LeaseOwner>,
}

struct Prepared {
  project: OperatorProject,
  launch: WindowsLaunchRequest,
  grants: Zeroizing<Vec<u8>>,
  assets: Zeroizing<Vec<u8>>,
  settings: PreparedProject,
  workspace: Option<DirectoryPair>,
  temp: DirectoryPair,
  projection: Vec<PinnedWindowsFile>,
  material: Vec<File>,
}

async fn admit(
  stream: &mut NamedPipeClient,
  hello: WindowsAdmissionHello,
  root: PathBuf,
  command: Vec<OsString>,
) -> eyre::Result<Admission> {
  write_line(stream, &serde_json::to_vec(&hello)?).await?;
  let ca_pem = match read_windows_message(stream).await? {
    WindowsAdmissionReply::Prepare { ca_pem } => ca_pem,
    WindowsAdmissionReply::Rejected { error } => bail!("Windows admission rejected: {error}"),
    _ => bail!("unexpected Windows admission reply during preparation"),
  };
  let (sender, mut requests) = mpsc::channel(1);
  let runtime = Handle::current();
  let issuer = PipeIssuer { ca_pem, sender };
  let mut prepare = tokio::task::spawn_blocking(move || prepare(&runtime, hello, root, command, &issuer));
  let Prepared {
    project,
    launch,
    grants,
    assets,
    settings,
    workspace,
    temp,
    projection,
    mut material,
  } = loop {
    tokio::select! {
      result = &mut prepare => break result??,
      Some(request) = requests.recv() => {
        write_windows_message(stream, &WindowsBuilderRequest::ClientIdentity { name: request.name }).await?;
        let identity = read_windows_message::<WindowsClientIdentity>(stream).await?;
        // If preparation already failed, it no longer needs the identity.
        let _ = request.reply.send(identity);
      }
    }
  };
  write_windows_message(stream, &WindowsBuilderRequest::Commit).await?;
  write_windows_message(stream, &launch).await?;
  write_windows_message(stream, &settings).await?;
  write_windows_payload(stream, &grants).await?;
  write_windows_payload(stream, &assets).await?;
  drop((grants, assets));
  loop {
    match read_windows_message(stream).await? {
      HostReply::Admission(WindowsAdmissionReply::Ready { stdio }) => {
        drop((workspace, temp, projection, material));
        return Ok(Admission { stdio, project });
      }
      HostReply::Admission(WindowsAdmissionReply::Rejected { error }) => bail!("Windows admission rejected: {error}"),
      HostReply::Admission(_) | HostReply::Lease(_) => bail!("unexpected Windows admission reply before launch"),
      HostReply::Material(path) => material.extend(project.send_material(stream, path).await?),
    }
  }
}

async fn wait_for_exit<F: Future<Output = Option<LeaseReply>>>(
  stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
  mut resolve_lease: impl FnMut(LeaseRequest) -> F,
) -> eyre::Result<u32> {
  let (mut reader, mut writer) = tokio::io::split(stream);
  let mut reply = read_windows_message(&mut reader).await?;
  loop {
    let request = match reply {
      HostReply::Admission(WindowsAdmissionReply::Exited { status }) => return Ok(status),
      HostReply::Admission(WindowsAdmissionReply::Rejected { error }) => bail!("Windows session failed: {error}"),
      HostReply::Admission(_) | HostReply::Material(_) => bail!("unexpected Windows control reply after launch"),
      HostReply::Lease(request) => request,
    };
    // Workload exit can arrive during a provider call. Keep reading while the
    // request runs, and keep the same read if the provider replies first.
    let mut incoming = std::pin::pin!(read_windows_message(&mut reader));
    reply = tokio::select! {
      biased;
      message = &mut incoming => message?,
      sent = async {
        let lease = resolve_lease(request).await;
        write_windows_message(&mut writer, &lease).await
      } => match incoming.await {
        // The daemon may have sent the exit status and disconnected while
        // we were writing the provider reply.
        Ok(reply @ HostReply::Admission(_)) => reply,
        next => {
          sent?;
          next?
        }
      },
    };
  }
}

#[derive(Debug)]
struct PipeIssuer {
  ca_pem: Vec<u8>,
  sender: mpsc::Sender<IdentityRequest>,
}

struct IdentityRequest {
  name: String,
  reply: sync::SyncSender<WindowsClientIdentity>,
}

impl ClientCertificateIssuer for PipeIssuer {
  fn certificate_pem(&self) -> &[u8] {
    &self.ca_pem
  }

  fn issue_client(&self, name: &str) -> Result<(String, String), arkham_pki::Error> {
    let (reply, response) = sync::sync_channel(1);
    // The preparation future is polled by Handle::block_on on a dedicated
    // blocking worker; the async admission task owns the other end.
    self
      .sender
      .try_send(IdentityRequest {
        name: name.to_owned(),
        reply,
      })
      .map_err(|source| io::Error::new(io::ErrorKind::BrokenPipe, source))?;
    let identity = response
      .recv()
      .map_err(|source| io::Error::new(io::ErrorKind::BrokenPipe, source))?;
    Ok((identity.certificate, identity.private_key.expose_secret().to_owned()))
  }
}

fn prepare(
  runtime: &Handle,
  hello: WindowsAdmissionHello,
  root: PathBuf,
  command: Vec<OsString>,
  issuer: &PipeIssuer,
) -> eyre::Result<Prepared> {
  let WindowsAdmissionHello { cwd, profile } = hello;
  let private = arkham_launch_plan::is_private_session(&root);
  // Decoy tables are mutable state, not Roaming config that live projections pin.
  let state = dirs::data_local_dir()
    .ok_or_else(|| eyre!("cannot locate local Windows operator state"))?
    .join("arkham")
    .join("windows-agent");
  fs::create_dir_all(&state)?;
  let state = state.canonicalize()?;
  let scratch = session_scratch(&root, &state)?;
  let temp_path = tempfile::Builder::new()
    .prefix("temp-")
    .tempdir_in(scratch.path())?
    .keep()
    .canonicalize()?;
  let temp = DirectoryPair::open(&temp_path)?;
  let workspace = if profile == WriteProfile::WorkspaceWrite && !private {
    Some(DirectoryPair::open(&root)?)
  } else {
    None
  };
  let environment = env::vars_os()
    .map(|(key, value)| {
      let (Ok(key), Ok(value)) = (key.into_string(), value.into_string()) else {
        bail!("non-Unicode Windows environment entry");
      };
      Ok((key, value))
    })
    .collect::<eyre::Result<_>>()?;
  let ca_path = scratch.path().join("ca.pem");
  fs::write(&ca_path, issuer.certificate_pem())?;
  let ca = SessionCa {
    authority: issuer,
    cert: &ca_path,
    source: CaKeySource::DaemonOnly,
  };

  let (entry, lock) = project_entry(&state, &root)?;
  let mut prepared = runtime.block_on(prepare_session(
    &root,
    scratch.path(),
    &entry,
    profile,
    ca,
    &environment,
    &crate::claimed_schemes(),
  ))?;
  drop(lock);

  let material_root = if private {
    prepared.plan.workspace.clone_from(&temp_path);
    mem::replace(&mut prepared.plan.workdir, temp_path)
  } else {
    prepared.plan.workdir = cwd;
    root
  };
  let mut args = command.into_iter();
  let executable = args.next();
  let executable = resolve_executable(
    executable.as_deref().unwrap_or_else(|| OsStr::new(&prepared.plan.shell)),
    &prepared.plan.workdir,
  )?;
  let projection = pin_windows_projection(&prepared.plan)?;
  let projection_handles = projection.iter().map(projection_handles).collect::<io::Result<_>>()?;
  let ProjectMaterial {
    grants,
    assets,
    files: material,
  } = read_project_material(&material_root, &mut prepared.resolved)?;
  let leases = prepared.leases.map(arkham_fnox::Leases::into_owner).transpose()?;
  let settings = PreparedProject {
    handshake_timeout_secs: prepared.resolved.proxy.handshake_timeout_secs,
    resolve: prepared.resolved.proxy.resolve,
    leases: leases.as_ref().map(|owner| owner.metadata().to_vec()),
    workspace: workspace.as_ref().map(DirectoryPair::handles).transpose()?,
    temp: temp.handles()?,
    material_files: material.iter().map(handle_number).collect::<io::Result<_>>()?,
  };
  let launch = WindowsLaunchRequest {
    executable,
    args: args.collect(),
    plan: Box::new(prepared.plan),
    projection: projection_handles,
  };
  let project = OperatorProject {
    _scratch: scratch,
    root: material_root,
    leases,
  };
  Ok(Prepared {
    project,
    launch,
    grants,
    assets,
    settings,
    workspace,
    temp,
    projection,
    material,
  })
}

struct ProjectMaterial {
  grants: Zeroizing<Vec<u8>>,
  assets: Zeroizing<Vec<u8>>,
  files: Vec<File>,
}

fn read_project_material(root: &Path, resolved: &mut ResolvedConfig) -> eyre::Result<ProjectMaterial> {
  for path in &mut resolved.proxy.root_certs {
    *path = material_path(root, mem::take(path))?;
  }
  for plugin in &mut resolved.plugins {
    plugin.path = material_path(root, mem::take(&mut plugin.path))?;
  }
  let mut files = Vec::new();
  let mut reader = |path: &Path, access| match access {
    MaterialAccess::Public => fs::read(path),
    MaterialAccess::Private => {
      let (file, mut bytes) = read_material(path)?;
      files.push(file);
      Ok(mem::take(&mut *bytes))
    }
  };
  let grants = Zeroizing::new(encode_grant_snapshot_with(&resolved.grants, &resolved.connections, &mut reader)?);
  let assets = Zeroizing::new(ProjectAssets::read_with(resolved, reader)?.encode()?);
  Ok(ProjectMaterial { grants, assets, files })
}

fn project_entry(state: &Path, root: &Path) -> eyre::Result<(arkham_config::ProjectEntry, File)> {
  let mut key = Sha256::new();
  for unit in root.as_os_str().encode_wide() {
    key.update(unit.to_le_bytes());
  }
  let digest = key.finalize();
  let id = digest
    .first_chunk::<8>()
    .copied()
    .map(u64::from_le_bytes)
    .ok_or_else(|| eyre!("invalid Windows workspace digest"))?;
  let lock = OpenOptions::new()
    .read(true)
    .write(true)
    .create(true)
    .truncate(false)
    .open(state.join(format!("{id}.lock")))?;
  lock.lock()?;
  let sandbox = SandboxStore::at(state).sandbox(id);
  sandbox.create()?;
  let entry = sandbox.project(id);
  entry.create()?;
  Ok((entry, lock))
}

fn session_scratch(root: &Path, state: &Path) -> eyre::Result<TempDir> {
  let temp = env::temp_dir().canonicalize()?;
  for parent in [temp.as_path(), state] {
    if !is_inside(parent, root)? {
      return Ok(tempfile::Builder::new().prefix("arkham-").tempdir_in(parent)?);
    }
  }
  bail!("no operator temp directory outside the Windows workspace")
}

fn is_inside(path: &Path, root: &Path) -> io::Result<bool> {
  let root: Vec<_> = root.as_os_str().encode_wide().collect();
  let root_len = i32::try_from(root.len()).map_err(io::Error::other)?;
  for ancestor in path.ancestors() {
    let candidate: Vec<_> = ancestor.as_os_str().encode_wide().collect();
    let len = i32::try_from(candidate.len()).map_err(io::Error::other)?;
    if len == 0 || len != root_len {
      continue;
    }
    // SAFETY: Both pointers name live UTF-16 buffers of the specified lengths.
    match unsafe { CompareStringOrdinal(root.as_ptr(), root_len, candidate.as_ptr(), len, 1) } {
      0 => return Err(io::Error::last_os_error()),
      CSTR_EQUAL => return Ok(true),
      _ => {}
    }
  }
  Ok(false)
}

struct DirectoryPair {
  root: File,
  parent: File,
}

impl DirectoryPair {
  fn open(path: &Path) -> eyre::Result<Self> {
    fn open(path: &Path, access: u32) -> eyre::Result<File> {
      OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .wrap_err_with(|| format!("pinning Windows directory {}", path.display()))
    }
    let parent = path
      .parent()
      .ok_or_else(|| eyre!("Windows writable root must have a direct parent: {}", path.display()))?;
    let parent = open(parent, 0)?;
    let root = open(path, WRITE_DAC | WRITE_OWNER)?;
    Ok(Self { root, parent })
  }

  fn handles(&self) -> io::Result<DirectoryHandles> {
    Ok(DirectoryHandles {
      root: handle_number(&self.root)?,
      parent: handle_number(&self.parent)?,
    })
  }
}

fn handle_number(file: &File) -> io::Result<NonZeroU64> {
  let value = u64::try_from(file.as_raw_handle() as usize).map_err(io::Error::other)?;
  NonZeroU64::new(value).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid Windows file handle"))
}

fn projection_handles(projection: &PinnedWindowsFile) -> io::Result<WindowsProjectionHandles> {
  match projection {
    PinnedWindowsFile::Deny { original } => Ok(WindowsProjectionHandles::Deny {
      original: handle_number(original)?,
    }),
    PinnedWindowsFile::Project { original, forged } => Ok(WindowsProjectionHandles::Project {
      original: handle_number(original)?,
      forged: handle_number(forged)?,
    }),
  }
}

fn native_drive_path(path: &Path) -> bool {
  path.is_absolute()
    && matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
}

fn resolve_executable(command: &OsStr, cwd: &Path) -> eyre::Result<PathBuf> {
  fn executable(path: &Path) -> io::Result<PathBuf> {
    let path = path.canonicalize()?;
    if !native_drive_path(&path) || !path.is_file() {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected a native Windows executable file",
      ));
    }
    Ok(path)
  }
  let path = Path::new(command);
  if native_drive_path(path) {
    return executable(path).wrap_err_with(|| format!("resolving Windows executable {}", path.display()));
  }
  if path.is_absolute() || path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
    bail!("Windows executable must use a local absolute drive path or an unqualified name");
  }
  match (path.components().next(), path.components().count()) {
    (Some(Component::Normal(name)), 1) if name == command => {}
    (None, _) => bail!("Windows executable name is empty"),
    _ => return executable(&cwd.join(path)).wrap_err_with(|| format!("resolving Windows executable {}", path.display())),
  }
  let mut name = path.to_path_buf();
  if name.extension().is_none() {
    name.set_extension("exe");
  }
  let search = env::var_os("PATH");
  let system_root = env::var_os("SystemRoot").map(PathBuf::from).filter(|path| native_drive_path(path));
  for dir in search
    .iter()
    .flat_map(env::split_paths)
    .filter(|path| native_drive_path(path))
    .chain(system_root.iter().map(|root| root.join("System32")))
    .chain(system_root.iter().cloned())
  {
    let candidate = dir.join(&name);
    match executable(&candidate) {
      Ok(path) => return Ok(path),
      Err(error) if error.kind() == io::ErrorKind::NotFound => {}
      Err(error) => return Err(error).wrap_err_with(|| format!("resolving Windows executable {}", candidate.display())),
    }
  }
  bail!("Windows executable not found: {}", name.display())
}

impl OperatorProject {
  async fn send_material(&self, stream: &mut NamedPipeClient, path: PathBuf) -> eyre::Result<Option<File>> {
    let result = match material_path(&self.root, path) {
      Ok(path) => tokio::task::spawn_blocking(move || read_material(&path)).await?,
      Err(error) => Err(error),
    };
    match result {
      Ok((file, bytes)) => {
        let handle = handle_number(&file)?;
        write_windows_message(stream, &MaterialReply::Opened { handle }).await?;
        write_windows_payload(stream, &bytes).await?;
        Ok(Some(file))
      }
      Err(error) => {
        tracing::debug!(kind = ?error.kind(), "operator could not supply Windows project material");
        write_windows_message(stream, &MaterialReply::Unavailable).await?;
        Ok(None)
      }
    }
  }

  async fn resolve_lease(&self, request: LeaseRequest) -> Option<LeaseReply> {
    let owner = self.leases.as_ref()?;
    if let Ok(reply) = owner.execute(request).await {
      Some(reply)
    } else {
      tracing::debug!("operator could not fulfill Windows project lease request");
      None
    }
  }
}

fn material_path(root: &Path, path: PathBuf) -> io::Result<PathBuf> {
  match path.components().next() {
    Some(Component::Prefix(prefix))
      if path.is_absolute()
        && matches!(
          prefix.kind(),
          Prefix::Disk(_) | Prefix::VerbatimDisk(_) | Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _)
        ) =>
    {
      Ok(path)
    }
    Some(Component::Prefix(_) | Component::RootDir) => Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "ambiguous Windows project material path",
    )),
    Some(Component::Normal(name)) if name == "~" => {
      let home = dirs::home_dir().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "operator home is unavailable"))?;
      let relative = path.strip_prefix("~").map_err(io::Error::other)?;
      Ok(home.join(relative))
    }
    _ => Ok(root.join(path)),
  }
}

fn read_material(path: &Path) -> io::Result<(File, Zeroizing<Vec<u8>>)> {
  let mut file = OpenOptions::new()
    .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
    .share_mode(FILE_SHARE_READ)
    .security_qos_flags(SECURITY_ANONYMOUS)
    .open(path)?;
  let metadata = file.metadata()?;
  // SAFETY: The file owns the live handle for the duration of GetFileType.
  if !metadata.is_file() || unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "expected a Windows project material file",
    ));
  }
  // The Windows control protocol carries lengths as a DWORD.
  let size = u32::try_from(metadata.len()).map_err(io::Error::other)? as usize;
  let mut bytes = Zeroizing::new(Vec::new());
  bytes.try_reserve_exact(size).map_err(io::Error::other)?;
  bytes.resize(size, 0);
  file.read_exact(&mut bytes)?;
  let mut extra = Zeroizing::new([0]);
  if file.read(&mut *extra)? != 0 {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "Windows project material changed while being read",
    ));
  }
  Ok((file, bytes))
}

type Output = oneshot::Receiver<io::Result<()>>;

fn forward_stdio(stdio: WindowsStdio) -> io::Result<(Output, Output)> {
  let WindowsStdio { mut input, output, error } = stdio;
  let stdout = forward_output("arkham-stdout", output, io::stdout())?;
  let stderr = forward_output("arkham-stderr", error, io::stderr())?;
  let input_pump = thread::Builder::new().name("arkham-stdin".into()).spawn(move || {
    // Closing our pipe on EOF also delivers EOF to the workload.
    if let Err(error) = io::copy(&mut io::stdin().lock(), &mut input)
      && error.kind() != io::ErrorKind::BrokenPipe
    {
      tracing::debug!(kind = ?error.kind(), "Windows workload stdin forwarding failed");
    }
  })?;
  // Detach: the console need not produce EOF before the workload exits.
  drop(input_pump);
  Ok((stdout, stderr))
}

fn forward_output(name: &str, mut pipe: PipeReader, mut output: impl Write + Send + 'static) -> io::Result<Output> {
  let (done, result) = oneshot::channel();
  let pump = thread::Builder::new().name(name.into()).spawn(move || {
    let status = io::copy(&mut pipe, &mut output).and_then(|_| output.flush());
    let _ = done.send(status);
  })?;
  drop(pump);
  Ok(result)
}

#[cfg(test)]
mod tests {
  use std::future::pending;
  use std::time::Duration;

  use super::*;

  #[test]
  fn material_file_keeps_the_supplied_bytes_fixed_through_hard_links() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let alias = root.path().join("alias");
    fs::write(&source, b"operator bytes").unwrap();
    fs::hard_link(&source, &alias).unwrap();

    let (file, bytes) = read_material(&source).unwrap();
    assert_eq!(bytes.as_slice(), b"operator bytes");
    let error = OpenOptions::new().write(true).open(&alias).unwrap_err();
    assert_eq!(
      error.raw_os_error().map(i32::cast_unsigned),
      Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION),
    );
    drop(file);
    fs::write(&alias, b"updated").unwrap();
    assert_eq!(fs::read(&source).unwrap(), b"updated");
  }

  #[tokio::test]
  async fn workload_exit_does_not_wait_for_a_pending_provider() {
    let (mut host, mut operator) = tokio::io::duplex(512);
    let (started, provider_pending) = oneshot::channel();
    let mut started = Some(started);
    let operator = wait_for_exit(&mut operator, |_| {
      started.take().unwrap().send(()).unwrap();
      pending()
    });
    let host = async {
      let request = LeaseRequest::Read { key: "example".into() };
      write_windows_message(&mut host, &HostReply::Lease(request)).await.unwrap();
      provider_pending.await.unwrap();
      write_windows_message(&mut host, &HostReply::Admission(WindowsAdmissionReply::Exited { status: 77 }))
        .await
        .unwrap();
    };

    let (exit, ()) = tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(operator, host) })
      .await
      .unwrap();
    assert_eq!(exit.unwrap(), 77);
  }
}
