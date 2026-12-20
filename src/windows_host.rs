//! Windows daemon: own capture for the lifetime reported to SCM.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::os::windows::io::{AsHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use arkham_config::{
  Held, MaterialAccess, OperatorMaterialReader, ProjectEntry, ProxyCfg, ResolvedConfig, SandboxStore, WriteProfile, decode_grant_snapshot,
};
use arkham_fnox::{Lease, LeaseReply, LeaseRequest, Leases};
use arkham_launch_plan::LaunchPlan;
use arkham_pki::{CertAuthority, ClientCertificateIssuer as _};
use arkham_proxy::{ProjectAssets, ProxyState, serve_wfp_stream};
use arkham_sandbox::{WindowsDesktop, WindowsJob, WindowsPrivateTemp, WindowsRestrictedToken, WindowsWorkspaceWrite, WindowsWritePolicy};
use arkham_session::uncovered_windows_material;
use arkham_session_protocol::{
  WindowsAdmissionReply, WindowsClientIdentity, WindowsControlListener, WindowsControlPipe, WindowsPeer, WindowsPinnedLaunch,
  WindowsProjectionFiles, accept_windows_launch, read_windows_message, read_windows_payload, write_windows_message,
};
use arkham_wfp::{Capture, ProtectedFile};
use confique::Config as _;
use eyre::{WrapErr as _, bail, eyre};
use secrecy::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet, block_in_place, spawn_blocking};

mod operator;

pub(super) async fn agent(args: arkham_agent::AgentArgs) -> eyre::Result<()> {
  operator::agent(args).await
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryHandles {
  root: NonZeroU64,
  parent: NonZeroU64,
}

impl DirectoryHandles {
  fn pin(self, peer: &WindowsPeer) -> eyre::Result<(OwnedHandle, OwnedHandle)> {
    Ok((peer.pin_directory(self.root)?, peer.pin_directory(self.parent)?))
  }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedProject {
  handshake_timeout_secs: u64,
  resolve: BTreeMap<String, Vec<IpAddr>>,
  leases: Option<Vec<Lease>>,
  workspace: Option<DirectoryHandles>,
  temp: DirectoryHandles,
  material_files: Vec<NonZeroU64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum MaterialReply {
  Opened { handle: NonZeroU64 },
  Unavailable,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum HostReply {
  Admission(WindowsAdmissionReply),
  Material(PathBuf),
  Lease(LeaseRequest),
}

pub(super) async fn run(shutdown: impl Future<Output = ()> + Send, ready: impl FnOnce() -> eyre::Result<()> + Send) -> eyre::Result<()> {
  let capture = Arc::new(Capture::start().await?);
  let listener = WindowsControlListener::bind()?;
  let proxy = ProxyCfg::builder().load().wrap_err("loading Windows host defaults")?;
  let ca_file = arkham_config::user_config_file(PathBuf::from("arkham").join("ca.pem"))
    .ok_or_else(|| eyre!("unable to resolve the daemon's config directory"))?;
  let ca = arkham_pki::load_or_generate(&ca_file)?;
  let store = SandboxStore::open(&proxy)?;
  let state = Arc::new(ProxyState::new(
    ResolvedConfig {
      proxy: proxy.clone(),
      grants: Vec::new(),
      connections: Vec::new(),
      plugins: Vec::new(),
    },
    &ca,
    crate::PROTOCOLS,
  )?);

  let host = Arc::new(Host {
    capture: Arc::clone(&capture),
    state: Arc::clone(&state),
    ca,
    proxy,
    store,
    next_tag: Mutex::new(1),
  });
  crate::with_capture(
    async move {
      ready()?;
      tracing::info!("Windows capture and admission ready");
      host.serve(listener).await
    },
    "WFP",
    async move {
      capture
        .serve(move |connection| {
          let state = Arc::clone(&state);
          let (stream, project, destination) = connection.into_parts();
          async move { serve_wfp_stream(stream, &state, project, destination).await.map_err(Into::into) }
        })
        .await
        .map_err(Into::into)
    },
    async move {
      shutdown.await;
      Ok(())
    },
  )
  .await
}

struct Host {
  capture: Arc<Capture>,
  state: Arc<ProxyState>,
  ca: CertAuthority,
  proxy: ProxyCfg,
  store: SandboxStore,
  next_tag: Mutex<u64>,
}

impl Host {
  async fn serve(self: Arc<Self>, mut listener: WindowsControlListener) -> eyre::Result<()> {
    let mut sessions = JoinSet::new();
    loop {
      tokio::select! {
        result = sessions.join_next(), if !sessions.is_empty() => {
          if let Some(Err(error)) = result {
            return Err(error.into());
          }
        }
        pending = listener.accept_pending() => {
          let pending = pending?;
          let host = Arc::clone(&self);
          sessions.spawn(async move {
            match pending.authenticate().await {
              Ok((pipe, peer)) => host.admit(pipe, peer).await,
              Err(error) => tracing::debug!(error = %error, "Windows control peer rejected"),
            }
          });
        }
      }
    }
  }

  async fn admit(&self, pipe: WindowsControlPipe, peer: WindowsPeer) {
    let pipe = Arc::new(tokio::sync::Mutex::new(pipe));
    let result = self.session(&pipe, Arc::new(peer)).await;
    if let Err(error) = result {
      tracing::warn!(error = %error, "Windows admission ended");
      let mut stream = pipe.lock().await;
      let _ = write_windows_message(
        &mut *stream,
        &HostReply::Admission(WindowsAdmissionReply::Rejected { error: error.to_string() }),
      )
      .await;
    }
  }

  async fn session(&self, pipe: &Arc<tokio::sync::Mutex<WindowsControlPipe>>, peer: Arc<WindowsPeer>) -> eyre::Result<()> {
    let mut snapshot = Zeroizing::new(Vec::new());
    let (mut launch, project, assets) = {
      let mut stream = pipe.lock().await;
      let launch = accept_windows_launch(&mut stream, &peer, self.ca.certificate_pem().to_vec(), |name| {
        let (certificate, private_key) = self.ca.issue_client(name).map_err(io::Error::other)?;
        Ok(WindowsClientIdentity {
          certificate,
          private_key: private_key.into(),
        })
      })
      .await?;
      let project: PreparedProject = read_windows_message(&mut *stream).await?;
      read_windows_payload(&mut *stream, &mut snapshot).await?;
      let mut assets = Zeroizing::new(Vec::new());
      read_windows_payload(&mut *stream, &mut assets).await?;
      (launch, project, ProjectAssets::decode(&assets)?)
    };

    let PreparedProject {
      handshake_timeout_secs,
      resolve,
      leases,
      workspace,
      temp,
      material_files,
    } = project;
    let mut material = material_files
      .into_iter()
      .map(|handle| peer.pin_projection_file(handle))
      .collect::<arkham_session_protocol::Result<Vec<_>>>()?;
    let (token, desktop, mut temp) = prepare_policy(&mut launch.plan, Arc::clone(&peer), workspace, temp)?;

    let (tag, registration) = self.project_entry()?;
    let (calls, leases) = lease_channel(leases);
    let mut config = self.proxy.clone();
    config.handshake_timeout_secs = handshake_timeout_secs;
    config.resolve = resolve;

    material.extend(self.publish(pipe, peer, &snapshot, &registration, PublishProject { config, assets, leases })?);
    drop(snapshot);
    let WindowsPinnedLaunch {
      executable,
      args,
      plan,
      mut projection,
      ..
    } = launch;
    let originals = projection.iter().map(|file| match file {
      WindowsProjectionFiles::Deny { original } | WindowsProjectionFiles::Project { original, .. } => original,
    });
    let material = uncovered_windows_material(originals, material)?;
    projection.extend(material.into_iter().map(|original| WindowsProjectionFiles::Deny { original }));
    let args: Vec<_> = args.iter().map(OsString::as_os_str).collect();
    let (suspended, stdio) = token.suspend(&executable, &args, &plan, desktop, WindowsJob::new()?)?;
    let files: Vec<_> = projection
      .iter()
      .map(|file| match file {
        WindowsProjectionFiles::Deny { original } => ProtectedFile::Deny { original },
        WindowsProjectionFiles::Project { original, forged } => ProtectedFile::Project { original, forged },
      })
      .collect();
    block_in_place(|| self.capture.register(suspended.as_handle(), tag, &files))?;
    drop(files);
    drop(projection);
    let wrapper_stdio = temp.peer.duplicate_stdio(&stdio.input, &stdio.output, &stdio.error)?;
    // Keeping a daemon copy of the stdin writer would prevent workload EOF.
    drop(stdio);
    let mut stream = pipe.lock().await;
    write_windows_message(
      &mut *stream,
      &HostReply::Admission(WindowsAdmissionReply::Ready { stdio: wrapper_stdio }),
    )
    .await?;
    stream.wait_for_ready_ack().await?;
    let running = suspended.resume()?;
    let waiter = running.waiter()?;
    let exit = spawn_blocking(move || waiter.wait());
    let result = supervise(&mut stream, exit, calls).await;

    drop(running);
    drop(registration);
    temp.revoke()?;
    let status = result?;
    write_windows_message(&mut *stream, &HostReply::Admission(WindowsAdmissionReply::Exited { status })).await?;
    Ok(())
  }

  fn project_entry(&self) -> eyre::Result<(NonZeroU64, Registration<'_>)> {
    let tag = {
      let mut next = self.next_tag.lock().unwrap_or_else(PoisonError::into_inner);
      let persisted = self.store.project_ids()?;
      while persisted.binary_search(&*next).is_ok() {
        *next = next.checked_add(1).ok_or_else(|| eyre!("Windows project tags exhausted"))?;
      }
      let tag = NonZeroU64::new(*next).ok_or_else(|| eyre!("invalid Windows project tag"))?;
      *next = next.checked_add(1).ok_or_else(|| eyre!("Windows project tags exhausted"))?;
      tag
    };
    let sandbox = self.store.sandbox(tag.get());
    sandbox.create()?;
    let registration = Registration {
      state: &self.state,
      store: &self.store,
      entry: sandbox.project(tag.get()),
    };
    registration.entry.create()?;
    Ok((tag, registration))
  }

  fn publish(
    &self,
    pipe: &Arc<tokio::sync::Mutex<WindowsControlPipe>>,
    peer: Arc<WindowsPeer>,
    snapshot: &[u8],
    registration: &Registration<'_>,
    project: PublishProject,
  ) -> eyre::Result<Vec<File>> {
    let reads = Arc::new(Mutex::new(MaterialReads {
      project: registration.entry.id(),
      pipe: Arc::clone(pipe),
      peer,
      cache: HashMap::new(),
    }));
    let reader = {
      // The published snapshot must not keep the control pipe or resource handles alive.
      let reads = Arc::downgrade(&reads);
      OperatorMaterialReader::new(move |path, access| {
        let reads = reads.upgrade().ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let mut reads = reads.lock().unwrap_or_else(PoisonError::into_inner);
        reads.read(path, access)
      })
    };
    let (grants, connections) = decode_grant_snapshot(snapshot, &crate::claimed_schemes(), &reader)?;
    let PublishProject { config, assets, leases } = project;
    let resolved = ResolvedConfig {
      proxy: config,
      grants,
      connections,
      plugins: Vec::new(),
    };
    block_in_place(|| {
      self
        .state
        .register_held_project(&registration.entry, resolved, assets, leases, &self.ca)
    })?;
    let mut reads = reads.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(
      mem::take(&mut reads.cache)
        .into_values()
        .filter_map(|material| (material.access == MaterialAccess::Private).then_some(material.file))
        .collect(),
    )
  }
}

fn prepare_policy(
  plan: &mut LaunchPlan,
  peer: Arc<WindowsPeer>,
  workspace: Option<DirectoryHandles>,
  temp: DirectoryHandles,
) -> eyre::Result<(WindowsRestrictedToken, WindowsDesktop, RevocableTemp)> {
  let workspace = match (plan.profile, workspace) {
    (WriteProfile::WorkspaceWrite, Some(directory)) => {
      let (root, parent) = directory.pin(&peer)?;
      let workspace = WindowsWorkspaceWrite::prepare(peer.primary_token(), root, parent)?;
      if !workspace.matches_path(&plan.workspace)? {
        bail!("the Windows workspace does not identify the pinned directory");
      }
      Some(workspace)
    }
    (WriteProfile::ReadOnly | WriteProfile::WorkspaceWrite, None) => None,
    (WriteProfile::DangerFullAccess, _) => bail!("Windows cannot safely launch the danger-full-access profile"),
    (WriteProfile::ReadOnly, Some(_)) => bail!("a read-only Windows project cannot supply a workspace grant"),
  };
  let private_workspace = plan.profile == WriteProfile::WorkspaceWrite && workspace.is_none();
  let (root, parent) = temp.pin(&peer)?;
  let temp = if plan.profile == WriteProfile::ReadOnly {
    WindowsPrivateTemp::prepare_read_only(peer.primary_token(), root, parent)?
  } else {
    WindowsPrivateTemp::prepare(peer.primary_token(), root, parent)?
  };
  let temp_path = match session_temp_path(plan, private_workspace, &temp) {
    Ok(path) => path,
    Err(error) => {
      temp.revoke(peer.primary_token())?;
      return Err(error);
    }
  };
  plan
    .env
    .retain(|(name, _)| !name.eq_ignore_ascii_case("TMP") && !name.eq_ignore_ascii_case("TEMP"));
  plan.env.extend([("TMP".into(), temp_path.clone()), ("TEMP".into(), temp_path)]);
  let policy = WindowsWritePolicy::new(workspace, temp)?;
  let prepared = policy.restricted_token(peer.primary_token()).and_then(|token| {
    let desktop = WindowsDesktop::new(&token, policy.private_capability())?;
    Ok((token, desktop))
  });
  let temp = RevocableTemp {
    grant: Some(policy.into_private_temp()),
    peer,
  };
  let (token, desktop) = prepared?;
  Ok((token, desktop, temp))
}

fn session_temp_path(plan: &LaunchPlan, private_workspace: bool, temp: &WindowsPrivateTemp) -> eyre::Result<String> {
  let path = temp.path()?;
  if private_workspace && (plan.workspace != path || plan.workdir != path) {
    bail!("Windows workspace-write requires a workspace grant or a private session root");
  }
  let Ok(path) = path.into_os_string().into_string() else {
    bail!("the Windows session temp directory is not Unicode");
  };
  Ok(path)
}

async fn supervise(
  stream: &mut WindowsControlPipe,
  mut exit: JoinHandle<arkham_sandbox::Result<u32>>,
  mut calls: mpsc::Receiver<LeaseCall>,
) -> eyre::Result<u32> {
  loop {
    tokio::select! {
      status = &mut exit => return Ok(status??),
      unexpected = stream.read_u8() => {
        unexpected?;
        bail!("unexpected control message after Windows admission");
      }
      Some(LeaseCall { request, reply }) = calls.recv() => {
        write_windows_message(stream, &HostReply::Lease(request)).await?;
        let result = tokio::select! {
          status = &mut exit => return Ok(status??),
          result = read_windows_message::<Option<LeaseReply>>(stream) => result,
        }?;
        let _ = reply.send(result.ok_or(arkham_fnox::Error::OperatorLeaseFailed));
      }
    }
  }
}

struct PublishProject {
  config: ProxyCfg,
  assets: ProjectAssets,
  leases: Option<Leases>,
}

struct Registration<'a> {
  state: &'a ProxyState,
  store: &'a SandboxStore,
  entry: ProjectEntry,
}

impl Drop for Registration<'_> {
  fn drop(&mut self) {
    if let Err(error) = self.state.unregister_project(&self.entry) {
      tracing::error!(%error, "unregistering Windows proxy project");
    }
    if let Err(error) = self.store.sandbox(self.entry.sandbox_id()).remove() {
      tracing::error!(%error, "cleaning Windows sandbox state");
    }
  }
}

struct RevocableTemp {
  grant: Option<WindowsPrivateTemp>,
  peer: Arc<WindowsPeer>,
}

impl RevocableTemp {
  fn revoke(&mut self) -> eyre::Result<()> {
    if let Some(grant) = self.grant.take() {
      grant.revoke(self.peer.primary_token())?;
    }
    Ok(())
  }
}

impl Drop for RevocableTemp {
  fn drop(&mut self) {
    if let Err(error) = self.revoke() {
      tracing::error!(%error, "revoking Windows session temp access");
    }
  }
}

struct MaterialReads {
  project: u64,
  pipe: Arc<tokio::sync::Mutex<WindowsControlPipe>>,
  peer: Arc<WindowsPeer>,
  cache: HashMap<PathBuf, PinnedMaterial>,
}

struct PinnedMaterial {
  bytes: Held,
  file: File,
  access: MaterialAccess,
}

impl MaterialReads {
  fn read(&mut self, path: &Path, access: MaterialAccess) -> io::Result<Held> {
    if let Some(material) = self.cache.get_mut(path) {
      // A certificate and key may share a file. Protect the same object without rereading it.
      if access == MaterialAccess::Private {
        material.access = access;
      }
      return Ok(material.bytes.clone());
    }
    let path = path.to_path_buf();
    let (file, bytes) = tokio::runtime::Handle::current().block_on(async {
      let mut stream = self.pipe.lock().await;
      write_windows_message(&mut *stream, &HostReply::Material(path.clone()))
        .await
        .map_err(io::Error::other)?;
      let MaterialReply::Opened { handle } = read_windows_message(&mut *stream).await.map_err(io::Error::other)? else {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
      };
      let file = self.peer.pin_projection_file(handle).map_err(io::Error::other)?;
      let mut bytes = Zeroizing::new(Vec::new());
      read_windows_payload(&mut *stream, &mut bytes).await.map_err(io::Error::other)?;
      Ok((file, mem::take(&mut *bytes)))
    })?;
    let bytes = Held::new(format!("windows-project-{}-{}", self.project, self.cache.len()), bytes);
    self.cache.insert(
      path,
      PinnedMaterial {
        bytes: bytes.clone(),
        file,
        access,
      },
    );
    Ok(bytes)
  }
}

struct LeaseCall {
  request: LeaseRequest,
  reply: oneshot::Sender<Result<LeaseReply, arkham_fnox::Error>>,
}

fn lease_channel(metadata: Option<Vec<Lease>>) -> (mpsc::Receiver<LeaseCall>, Option<Leases>) {
  let (send, receive) = mpsc::channel(1);
  let leases = metadata.map(|metadata| {
    Leases::delegated(metadata, move |request| {
      let send = send.clone();
      async move {
        let (reply, result) = oneshot::channel();
        send
          .send(LeaseCall { request, reply })
          .await
          .map_err(|_undelivered| arkham_fnox::Error::OperatorDisconnected)?;
        result.await.map_err(|_cancelled| arkham_fnox::Error::OperatorDisconnected)?
      }
    })
  });
  (receive, leases)
}
