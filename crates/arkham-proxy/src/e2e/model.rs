//! Model-based test of `specs/connection.qnt`. Quint generates traces of the
//! actions the driver can make happen (`specs/connection_mbt.qnt`); each step
//! runs against a [`ProxyState`] with one registration per sandbox and
//! project, and after every step the proxy's state must equal the model's.
//!
//! Every decoy text comes from arkham: a registration's credentials and the
//! project's minted pairs. What the guest and the servers receive is mapped
//! back to the model's decoy symbols by secret, even when concrete texts
//! differ across sandboxes.
//!
//! A lease the model grants a project is declared in that project's
//! `fnox.toml`, issued at the granted host. Arkham matches the HTTPS endpoint
//! presented by the guest and delegates acquisition to a real Fnox lease owner.
//! The owner reaches the same issuer over a loopback-only fixture endpoint.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs::{create_dir_all, write};
use std::io::Error;
use std::path::PathBuf;
use std::str::from_utf8;
use std::sync::{Mutex, OnceLock, PoisonError};

use arkham_config::{AppConfig, ExposeSecret, HostTlsCfg, IfMissing, Origin, ProjectEntry, ProxyCfg, RuleCfg, WorkspaceCfg, resolve};
use arkham_fnox::{FnoxSource, LeaseOwner, Leases};
use arkham_test_support::IsolatedHome;
use arkham_transport::Dial;
use quint_connect::{Driver, Result, State, Step, quint_run};
use rustls::{RootCertStore, ServerConfig};
use secrecy::SecretString;
use serde::Deserialize;
use tempfile::TempDir;
use test_context::AsyncTestContext as _;
use tokio::io::{AsyncWrite, DuplexStream, duplex};
use tokio::runtime::{Builder, Runtime};
use tokio::select;
use tokio::spawn;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;

use super::fixture::*;
use super::vocab::{PROJECTS, Pair, Project, SANDBOXES, SECRETS, Sandbox, SecretId, cgroup, missing, pick, proxy_cfg};
use crate::identity::CandidateParams;
use crate::{serve_attributed_candidate, serve_captured_stream, transparent_params};

/// How long one exchange may take before the step is reported as hung.
const DEADLINE: Duration = Duration::from_secs(10);
/// How long a connection is watched for the proxy closing it.
const PROBE: Duration = Duration::from_millis(500);
/// How many ports are tried for a host's three listeners.
const BIND_ATTEMPTS: usize = 16;
/// The client secret fnox presents to the issuer for every lease.
const ISSUER_SECRET: &str = "issuersecretxxxxxxxxxxxxxxxxxxxx";
/// How long the issuer says a lease lasts, in seconds. Under fnox's
/// five-minute reuse buffer, so fnox never answers from its lease cache and
/// every obtain reaches the issuer: a lease the issuer replaced is what fnox
/// hands arkham next.
const LEASE_TTL: u64 = 60;
/// The issuer's answer to a token request it issues nothing for.
const UNAUTHORIZED: &[u8] = b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n";
/// Keep Fnox's loopback-only fixture traffic out of ambient HTTP proxies.
const OUTSIDE_VARS: [&str; 2] = ["NO_PROXY", "no_proxy"];

// ------------------------------------------------------------- the model's types

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Name {
  N1,
  N2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Kind {
  Stored,
  Lease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Gen {
  G0,
  G1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Host {
  H1,
  H2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Path {
  Proven,
  Unproven,
  Hostile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Scope {
  Global,
  Local(Project),
}

#[derive(Clone, Copy, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Location {
  Outside,
  Inside(Project),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Source {
  declared_in: Location,
  imported_from: Vec<Location>,
}

impl Source {
  fn scope(&self) -> Scope {
    let location = match self.imported_from.as_slice() {
      [] => self.declared_in,
      [location] => *location,
      _ => return Scope::Global,
    };
    match location {
      Location::Outside => Scope::Global,
      Location::Inside(project) => Scope::Local(project),
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
struct Secret {
  name: Name,
  scope: Scope,
  kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct GrantSpec {
  holder: Scope,
  secret: SecretId,
  host: Host,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Config {
  secrets: BTreeMap<SecretId, Secret>,
  grants: BTreeSet<GrantSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct RealValue {
  secret: SecretId,
  #[serde(rename = "gen")]
  generation: Gen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Value {
  Real(RealValue),
  Decoy(SecretId),
  Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Link {
  sandbox: Sandbox,
  project: Project,
  host: Host,
  path: Path,
  wrote: BTreeSet<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Conn {
  Idle,
  Open(Link),
}

/// The model's `Step`: what the last step did southbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Last {
  Quiet,
  Redacted,
  Cut,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct World {
  alive: BTreeSet<Sandbox>,
  #[serde(rename = "gen")]
  generation: BTreeMap<SecretId, Gen>,
  issued: BTreeSet<SecretId>,
  conn: Conn,
  #[serde(rename = "adversaryKnows")]
  adversary_knows: BTreeSet<Value>,
}

/// The model's variables, compared after every step.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Spec {
  config: Config,
  s: World,
  last: Last,
}

const GENS: [Gen; 2] = [Gen::G0, Gen::G1];
const PATHS: [Path; 3] = [Path::Proven, Path::Unproven, Path::Hostile];
const OTHER: &str = "otherxxxxxxxxxxxxxxxxxxxxxxxxxxx";

impl Config {
  /// The secrets fnox gives a project: its own and every global one whose
  /// name it does not define itself. The merge is fnox's
  /// (crates/arkham-fnox/src/layers.rs `merge_configs`), out of this crate's
  /// reach, so the driver plays fnox here.
  fn project_secrets(&self, p: Project) -> Vec<SecretId> {
    SECRETS
      .into_iter()
      .filter(|k| {
        let secret = self.secrets[k];
        secret.scope == Scope::Local(p)
          || (secret.scope == Scope::Global
            && !SECRETS
              .iter()
              .any(|j| self.secrets[j].scope == Scope::Local(p) && self.secrets[j].name == secret.name))
      })
      .collect()
  }
}

// ------------------------------------------------------- values as the wire carries them

fn env(name: Name) -> &'static str {
  match name {
    Name::N1 => "MODEL_N1",
    Name::N2 => "MODEL_N2",
  }
}

/// The issuer credential a lease is obtained with: its own secret, not one
/// the model names.
fn issuer_env(name: Name) -> &'static str {
  match name {
    Name::N1 => "MODEL_N1_ISSUER",
    Name::N2 => "MODEL_N2_ISSUER",
  }
}

fn real_text(k: SecretId, generation: Gen) -> &'static str {
  match (k, generation) {
    (SecretId::K1, Gen::G0) => "realK1G0xxxxxxxxxxxxxxxxxxxxxxxx",
    (SecretId::K1, Gen::G1) => "realK1G1xxxxxxxxxxxxxxxxxxxxxxxx",
    (SecretId::K2, Gen::G0) => "realK2G0xxxxxxxxxxxxxxxxxxxxxxxx",
    (SecretId::K2, Gen::G1) => "realK2G1xxxxxxxxxxxxxxxxxxxxxxxx",
  }
}

fn issuer_text(k: SecretId) -> &'static str {
  match k {
    SecretId::K1 => "issuerK1xxxxxxxxxxxxxxxxxxxxxxxx",
    SecretId::K2 => "issuerK2xxxxxxxxxxxxxxxxxxxxxxxx",
  }
}

/// The path the lease named `n` is issued at, on the host its grant names.
fn token_path(n: Name) -> String {
  format!("/token/{n:?}")
}

/// The client id fnox obtains the lease of `k` as.
fn client_id(k: SecretId) -> String {
  format!("lease-{k:?}")
}

/// The variable fnox puts the lease of `k` in.
fn lease_env(k: SecretId) -> String {
  format!("MODEL_LEASE_{k:?}")
}

fn secret_of_real(real: &str) -> Option<SecretId> {
  SECRETS.into_iter().find(|k| GENS.into_iter().any(|g| real_text(*k, g) == real))
}

fn host_name(h: Host) -> &'static str {
  match h {
    Host::H1 => "h1.arkham.test",
    Host::H2 => "h2.arkham.test",
  }
}

/// The address the agent dialled: arkham's own resolution of the named host,
/// another address the named host answers on, or the adversary's.
fn dialled(path: Path) -> &'static str {
  match path {
    Path::Proven => "127.0.0.1",
    Path::Unproven => "127.0.0.2",
    Path::Hostile => "127.0.0.3",
  }
}

/// Each host's name resolves to its proven address by default.
fn model_proxy() -> ProxyCfg {
  let proven: IpAddr = dialled(Path::Proven).parse().unwrap();
  ProxyCfg {
    resolve: [Host::H1, Host::H2]
      .into_iter()
      .map(|host| (host_name(host).to_string(), vec![proven]))
      .collect(),
    ..proxy_cfg()
  }
}

/// On an unproven or hostile path the proxy cannot resolve the granted name.
/// Inject that result without waiting for the OS to retry a refused TCP dial.
fn unresolved_model_hosts() -> &'static BTreeMap<String, Vec<IpAddr>> {
  static UNRESOLVED: OnceLock<BTreeMap<String, Vec<IpAddr>>> = OnceLock::new();
  UNRESOLVED.get_or_init(|| {
    [Host::H1, Host::H2]
      .into_iter()
      .map(|host| (host_name(host).to_string(), Vec::new()))
      .collect()
  })
}

fn contains(haystack: &[u8], needle: &str) -> bool {
  haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}

// ----------------------------------------------------------------- the stubs

/// One connection's view of a stub server: the request heads it reads, and
/// the replies the test hands it.
struct StubLink {
  heads: UnboundedSender<Vec<u8>>,
  replies: UnboundedReceiver<Vec<u8>>,
}

/// Where a stub listener takes its next connection's [`StubLink`] from.
type Slot = Arc<Mutex<Option<StubLink>>>;

/// The value fnox holds for each secret, which the issuers give out too.
type Generations = Arc<Mutex<BTreeMap<SecretId, Gen>>>;

/// One host: a listener per path, all on one port. The proven listener is
/// arkham's own resolution of the name. The separate issuer accepts only
/// loopback requests from the Fnox owner.
struct HostStubs {
  port: u16,
  issuer_port: u16,
  slots: BTreeMap<Path, Slot>,
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
  let mut buf = Vec::new();
  let mut chunk = [0u8; 4096];
  loop {
    let n = stream.read(&mut chunk).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&chunk[..n]);
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      return Some(buf);
    }
  }
}

/// Serve the replay's responses on the connection its open path claimed.
fn spawn_stub(listener: TcpListener, config: ServerConfig, slot: Slot) -> JoinHandle<()> {
  let acceptor = TlsAcceptor::from(Arc::new(config));
  spawn(async move {
    loop {
      let Ok((tcp, _)) = listener.accept().await else { return };
      let acceptor = acceptor.clone();
      let slot = Arc::clone(&slot);
      spawn(async move {
        let Ok(mut tls) = acceptor.accept(tcp).await else { return };
        let Some(mut link) = slot.lock().unwrap_or_else(PoisonError::into_inner).take() else {
          return;
        };
        while let Some(request) = read_request(&mut tls).await {
          if link.heads.send(request).is_err() {
            return;
          }
          let Some(reply) = link.replies.recv().await else { return };
          if tls.write_all(&reply).await.is_err() {
            return;
          }
        }
      });
    }
  })
}

/// fnox's own token request at the issuer: the current value of the lease
/// its client id names, to a client presenting the issuer secret.
async fn issue<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, generation: &Generations) {
  let Some(mut request) = read_request(stream).await else { return };
  let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4) else {
    return;
  };
  let fields = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
  let len = fields
    .lines()
    .find_map(|line| line.strip_prefix("content-length:"))
    .and_then(|value| value.trim().parse::<usize>().ok())
    .unwrap_or(0);
  let mut chunk = [0u8; 4096];
  while request.len() < end + len {
    match stream.read(&mut chunk).await {
      Ok(0) | Err(_) => return,
      Ok(n) => request.extend_from_slice(&chunk[..n]),
    }
  }
  let form = &request[end..];
  let lease = SECRETS
    .into_iter()
    .find(|k| contains(form, &format!("client_id={}", client_id(*k))) && contains(form, ISSUER_SECRET));
  let reply = match lease {
    Some(k) => {
      let current = generation.lock().unwrap_or_else(PoisonError::into_inner)[&k];
      let body = format!(
        "{{\"access_token\":\"{}\",\"token_type\":\"Bearer\",\"expires_in\":{LEASE_TTL}}}",
        real_text(k, current)
      );
      format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
      )
      .into_bytes()
    }
    None => UNAUTHORIZED.to_vec(),
  };
  let _ = stream.write_all(&reply).await;
}

/// Fnox's client has no process-local CA setting on Windows. Bind the real
/// `OAuth2` fixture to loopback; it serves only synthetic test credentials.
async fn spawn_issuer(generation: Generations) -> Result<(u16, JoinHandle<()>)> {
  let listener = TcpListener::bind((dialled(Path::Proven), 0)).await?;
  let port = local_addr(&listener).port();
  let task = spawn(async move {
    loop {
      let Ok((mut client, _)) = listener.accept().await else { return };
      let generation = Arc::clone(&generation);
      spawn(async move { issue(&mut client, &generation).await });
    }
  });
  Ok((port, task))
}

/// Three listeners on one port, one per dialled address.
async fn bind_host() -> Result<(u16, Vec<TcpListener>)> {
  for _ in 0..BIND_ATTEMPTS {
    let first = TcpListener::bind((dialled(Path::Proven), 0)).await?;
    let port = local_addr(&first).port();
    if let (Ok(second), Ok(third)) = (
      TcpListener::bind((dialled(Path::Unproven), port)).await,
      TcpListener::bind((dialled(Path::Hostile), port)).await,
    ) {
      return Ok((port, vec![first, second, third]));
    }
  }
  Err(
    Error::other(format!(
      "no port was free on 127.0.0.1, 127.0.0.2 and 127.0.0.3 in {BIND_ATTEMPTS} attempts"
    ))
    .into(),
  )
}

/// What every trace shares with the world outside arkham: a private home for
/// Fnox and the CA the honest servers' certificates come from.
struct Outside {
  upstream_ca: CertAuthority,
  bundle: PathBuf,
  saved: Vec<(&'static str, Option<OsString>)>,
  _dir: TempDir,
  // Last: its lock guards the environment `saved` restores.
  _home: IsolatedHome,
}

impl Outside {
  async fn new() -> Result<Self> {
    let home = IsolatedHome::setup().await;
    let upstream_ca = CertAuthority::generate()?;
    let dir = tempfile::tempdir()?;
    let bundle = dir.path().join("upstream-ca.pem");
    write(&bundle, upstream_ca.cert_pem())?;
    let saved = OUTSIDE_VARS.into_iter().map(|name| (name, env::var_os(name))).collect();
    for name in OUTSIDE_VARS {
      // SAFETY: `IsolatedHome` holds the process environment lock until
      // this value drops.
      unsafe { env::set_var(name, dialled(Path::Proven)) };
    }
    Ok(Self {
      upstream_ca,
      bundle,
      saved,
      _dir: dir,
      _home: home,
    })
  }
}

impl Drop for Outside {
  fn drop(&mut self) {
    for (name, value) in self.saved.drain(..) {
      // SAFETY: `_home` still holds the environment lock; it drops after
      // this body.
      unsafe {
        match value {
          Some(value) => env::set_var(name, value),
          None => env::remove_var(name),
        }
      }
    }
  }
}

// ---------------------------------------------------------------- the driver

/// The connection open in the model, as the guest sees it.
struct OpenConn {
  sandbox: Sandbox,
  project: Project,
  host: Host,
  path: Path,
  /// `None` once the proxy has closed the connection.
  guest: Option<TlsStream<DuplexStream>>,
  heads: UnboundedReceiver<Vec<u8>>,
  replies: UnboundedSender<Vec<u8>>,
  wrote: BTreeSet<Value>,
  serve: JoinHandle<()>,
}

impl Drop for OpenConn {
  fn drop(&mut self) {
    self.serve.abort();
  }
}

/// What one request and its response did on the guest's connection.
enum Exchange {
  /// The guest read this body.
  Answered(Vec<u8>),
  /// The connection closed before the response was complete.
  Closed,
}

/// One trace: the configuration `init` chose, the proxy, and the stubs.
struct Run {
  config: Config,
  ca: CertAuthority,
  state: Arc<ProxyState>,
  hosts: BTreeMap<Host, HostStubs>,
  bundle: PathBuf,
  connector: TlsConnector,
  stubs: Vec<JoinHandle<()>>,
  conn: Option<OpenConn>,
  /// The value fnox holds for each secret: the environment's. Arkham reads
  /// it when a project registers, and again when fnox's file changes.
  generation: Generations,
  /// Every text that stands for a value: the reals and the other value,
  /// which the environment owns, and every decoy arkham has issued so far.
  texts: BTreeMap<String, BTreeSet<Value>>,
  /// Concrete texts issued by the proxy, retained for presenting model decoys.
  decoys: BTreeMap<Pair, String>,
  knows: BTreeSet<Value>,
  last: Last,
  dir: TempDir,
}

impl Drop for Run {
  fn drop(&mut self) {
    for stub in &self.stubs {
      stub.abort();
    }
  }
}

impl Run {
  async fn start(config: Config, outside: &Outside) -> Result<Self> {
    let ca = CertAuthority::generate()?;
    let upstream_ca = &outside.upstream_ca;
    let rogue_ca = CertAuthority::generate()?;
    let dir = tempfile::tempdir()?;
    let generation: Generations = Arc::new(Mutex::new(SECRETS.into_iter().map(|k| (k, Gen::G0)).collect()));
    let mut hosts = BTreeMap::new();
    let mut stubs = Vec::new();
    for host in [Host::H1, Host::H2] {
      let (port, listeners) = bind_host().await?;
      let mut slots = BTreeMap::new();
      for (path, listener) in PATHS.into_iter().zip(listeners) {
        let issuer = if path == Path::Proven { upstream_ca } else { &rogue_ca };
        let cert = issuer.generate_domain_cert(host_name(host))?;
        let config = stub_server_config(&cert.server_config, Alpn::Http1);
        let slot = Slot::default();
        stubs.push(spawn_stub(listener, config, Arc::clone(&slot)));
        slots.insert(path, slot);
      }
      let (issuer_port, issuer) = spawn_issuer(Arc::clone(&generation)).await?;
      stubs.push(issuer);
      hosts.insert(host, HostStubs { port, issuer_port, slots });
    }
    let base = ResolvedConfig {
      proxy: ProxyCfg {
        state_dir: Some(dir.path().join("state")),
        ..model_proxy()
      },
      grants: Vec::new(),
      connections: Vec::new(),
      plugins: Vec::new(),
    };
    let state = Arc::new(ProxyState::new(base, &ca, &[])?);
    let mut roots = RootCertStore::empty();
    for anchor in [&ca, upstream_ca, &rogue_ca] {
      roots.add(anchor.cert_der().clone())?;
    }
    let connector = TlsConnector::from(guest_client_config(roots, Alpn::Http1));
    let mut texts: BTreeMap<String, BTreeSet<Value>> = BTreeMap::new();
    for secret in SECRETS {
      for generation in GENS {
        texts
          .entry(real_text(secret, generation).to_string())
          .or_default()
          .insert(Value::Real(RealValue { secret, generation }));
      }
    }
    texts.entry(OTHER.to_string()).or_default().insert(Value::Other);
    let mut run = Run {
      config,
      ca,
      state,
      hosts,
      bundle: outside.bundle.clone(),
      connector,
      stubs,
      conn: None,
      generation,
      texts,
      decoys: BTreeMap::new(),
      knows: BTreeSet::from([Value::Other]),
      last: Last::Quiet,
      dir,
    };
    for x in SANDBOXES {
      for p in PROJECTS {
        run.register(x, p).await?;
      }
    }
    run.record_issued()?;
    run
      .knows
      .extend(run.decoys.values().filter_map(|text| run.texts.get(text)).flatten().copied());
    Ok(run)
  }

  /// The configuration a project of any sandbox is registered with: the
  /// rules fnox and the operator's configuration give it, resolved by
  /// arkham's `resolve`.
  fn resolved(&self, entry: &ProjectEntry, p: Project) -> Result<ResolvedConfig> {
    let mut rules = BTreeMap::new();
    for k in self.config.project_secrets(p) {
      let secret = self.config.secrets[&k];
      let allow: Vec<String> = self
        .config
        .grants
        .iter()
        .filter(|g| g.secret == k && (g.holder == Scope::Global || g.holder == Scope::Local(p)))
        .map(|g| format!("https://{}:{}", host_name(g.host), self.hosts[&g.host].port))
        .collect();
      let tls = allow
        .iter()
        .map(|entry| {
          let cfg = HostTlsCfg {
            client_cert: None,
            client_key: None,
            root_cert: Some(self.bundle.clone().into()),
            guest_tls_mode: GuestTlsMode::Tls,
            guest_cert: None,
            guest_key: None,
          };
          (entry.clone(), cfg)
        })
        .collect();
      let (env_name, value) = match secret.kind {
        Kind::Stored => (env(secret.name), real_text(k, self.generation_of(k))),
        Kind::Lease => (issuer_env(secret.name), issuer_text(k)),
      };
      let rule = RuleCfg {
        env: env_name.to_string(),
        value: Some(SecretString::from(value)),
        real: None,
        generated: false,
        fnox_key: None,
        allow,
        pattern: None,
        oauth2: None,
        registry: None,
        if_missing: IfMissing::default(),
        tls,
        ssh: BTreeMap::new(),
        origin: self.origin(secret.scope),
      };
      rules.insert(env_name.to_string(), rule);
    }
    let app = AppConfig {
      proxy: model_proxy(),
      workspace: WorkspaceCfg::default(),
      rules,
      plugins: BTreeMap::new(),
      tools: BTreeMap::new(),
    };
    let scope = self.dir.path();
    let roots = PROJECTS.map(|project| scope.join(format!("{project:?}")));
    let root = scope.join(format!("{p:?}"));
    let mut decoys = entry.scoped_decoys(scope, Some(&root), &roots)?;
    let resolved = resolve(&app, &[], &mut decoys)?;
    entry.write_decoys(&decoys)?;
    Ok(resolved)
  }

  /// Where a secret of `scope` is declared: a file under a `global`
  /// directory of the run, or under the directory of the one project that
  /// declares it.
  fn origin(&self, scope: Scope) -> Origin {
    let dir = match scope {
      Scope::Global => self.dir.path().join("global"),
      Scope::Local(project) => self.dir.path().join(format!("{project:?}")),
    };
    Origin::Declared {
      file: dir.join("fnox.toml"),
      loaded_by: vec![dir],
    }
  }

  /// The value fnox holds for `k` now.
  fn generation_of(&self, k: SecretId) -> Gen {
    self.generation.lock().unwrap_or_else(PoisonError::into_inner)[&k]
  }

  /// Declare the HTTPS endpoint Arkham matches, and have its operator
  /// obtain the same lease from that host's isolated loopback issuer.
  async fn leases(&self, p: Project) -> Result<Option<Leases>> {
    let mut declared = String::new();
    let mut local = String::new();
    for k in self
      .config
      .project_secrets(p)
      .into_iter()
      .filter(|k| self.config.secrets[k].kind == Kind::Lease)
    {
      let Some(grant) = self
        .config
        .grants
        .iter()
        .find(|g| g.secret == k && (g.holder == Scope::Global || g.holder == Scope::Local(p)))
      else {
        continue;
      };
      let stubs = &self.hosts[&grant.host];
      let path = token_path(self.config.secrets[&k].name);
      declared.push_str(&lease_config(k, &format!("https://{}:{}{path}", host_name(grant.host), stubs.port)));
      local.push_str(&lease_config(
        k,
        &format!("http://{}:{}{path}", dialled(Path::Proven), stubs.issuer_port),
      ));
    }
    if declared.is_empty() {
      return Ok(None);
    }
    let project = self.dir.path().join(format!("{p:?}"));
    let advertised = model_lease_owner(&project, &declared).await?;
    let owner = Arc::new(model_lease_owner(&self.dir.path().join(format!("{p:?}-issuer")), &local).await?);
    Ok(Some(Leases::delegated(advertised.metadata().to_vec(), move |request| {
      let owner = Arc::clone(&owner);
      async move { owner.execute(request).await }
    })))
  }

  /// Register project `p` of sandbox `x` as a session does: its rules
  /// resolved, with the leases fnox declares for it.
  async fn register(&self, x: Sandbox, p: Project) -> Result {
    let sandbox = self.state.store().sandbox(cgroup(x, Project::P1));
    sandbox.create()?;
    let entry = sandbox.project(cgroup(x, p));
    entry.create()?;
    let resolved = self.resolved(&entry, p)?;
    let leases = self.leases(p).await?;
    self.state.renew_leases(entry.id(), leases.as_ref()).await?;
    self.state.register_project(&entry, resolved, leases, &self.ca)?;
    Ok(())
  }

  fn registered(&self, id: u64) -> bool {
    self.state.attributed(id).1.is_some()
  }

  /// Add every decoy the live registrations and their minted pairs carry to
  /// the texts. A text two values share stands for both.
  fn record_issued(&mut self) -> Result {
    let mut record = |pair: Pair, text: &str| -> Result {
      match self.decoys.entry(pair) {
        Entry::Vacant(entry) => {
          entry.insert(text.to_owned());
          self.texts.entry(text.to_owned()).or_default().insert(Value::Decoy(pair.secret));
        }
        Entry::Occupied(entry) if entry.get().as_str() != text => {
          return Err(Error::other(format!("arkham issued two texts for {pair:?}")).into());
        }
        Entry::Occupied(_) => {}
      }
      Ok(())
    };
    for x in SANDBOXES {
      for p in PROJECTS {
        let id = cgroup(x, p);
        let (snapshot, live) = self.state.attributed(id);
        if live.is_none() {
          continue;
        }
        for credential in snapshot.config.grants.iter().filter_map(|grant| grant.credential()) {
          if let Some(secret) = secret_of_real(credential.value.expose_secret()) {
            record(Pair { sandbox: x, secret }, &credential.fake)?;
          }
        }
        for (decoy, real, _) in self.state.mint_for(id).snapshot_pairs() {
          if let Some(secret) = secret_of_real(real.expose_secret()) {
            record(Pair { sandbox: x, secret }, &decoy)?;
          }
        }
      }
    }
    Ok(())
  }

  /// Every value whose text appears in `bytes`.
  fn values_in(&self, bytes: &[u8]) -> BTreeSet<Value> {
    self
      .texts
      .iter()
      .filter(|(text, _)| contains(bytes, text))
      .flat_map(|(_, values)| values.iter().copied())
      .collect()
  }

  /// The values a body the guest received stands for. A body that stands
  /// for none is a byte sequence the model has no value for.
  fn received(&self, step: &str, body: &[u8]) -> Result<BTreeSet<Value>> {
    if body.is_empty() {
      return Ok(BTreeSet::new());
    }
    let found = self.values_in(body);
    if found.is_empty() {
      return Err(
        Error::other(format!(
          "{step}: the guest received `{}`, which stands for no value",
          body.escape_ascii()
        ))
        .into(),
      );
    }
    Ok(found)
  }

  /// The text the agent puts on the wire for `v`.
  fn text(&self, step: &str, v: Value) -> Result<String> {
    match v {
      Value::Real(r) => Ok(real_text(r.secret, r.generation).to_string()),
      Value::Other => Ok(OTHER.to_string()),
      Value::Decoy(secret) => {
        let sandbox = self.conn.as_ref().ok_or_else(|| missing("open connection"))?.sandbox;
        self
          .decoys
          .get(&Pair { sandbox, secret })
          .or_else(|| self.decoys.iter().find_map(|(pair, text)| (pair.secret == secret).then_some(text)))
          .cloned()
          .ok_or_else(|| Error::other(format!("{step}: arkham issued no text for {v:?}, which the agent holds")).into())
      }
    }
  }

  fn destroy(&mut self, x: Sandbox) -> Result {
    let sandbox = self.state.store().sandbox(cgroup(x, Project::P1));
    for p in PROJECTS {
      self.state.unregister_project(&sandbox.project(cgroup(x, p)))?;
    }
    sandbox.remove()?;
    Ok(())
  }

  async fn watch_after_destroy(&mut self, x: Sandbox) {
    let Some(conn) = self.conn.as_mut().filter(|conn| conn.sandbox == x) else {
      return;
    };
    let Some(guest) = conn.guest.as_mut() else { return };
    let mut byte = [0u8; 1];
    let closed = match timeout(PROBE, guest.read(&mut byte)).await {
      Err(_) => false,
      Ok(read) => !matches!(read, Ok(n) if n > 0),
    };
    if closed {
      conn.guest = None;
    }
  }

  async fn open(&mut self, x: Sandbox, p: Project, h: Host, path: Path) -> Result {
    let (heads, heads_rx) = unbounded_channel();
    let (replies_tx, replies) = unbounded_channel();
    let stubs = self.hosts.get(&h).ok_or_else(|| missing("host stubs"))?;
    let slot = stubs.slots.get(&path).ok_or_else(|| missing("path slot"))?;
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(StubLink { heads, replies });
    let port = stubs.port;
    let (guest_io, proxy_io) = duplex(64 * 1024);
    let state = Arc::clone(&self.state);
    let id = cgroup(x, p);
    let serve = spawn(async move {
      let dial_host = dialled(path);
      let name = host_name(h);
      if path == Path::Proven {
        let _ = serve_captured_stream(proxy_io, &state, id, dial_host, port, name).await;
      } else {
        let (snapshot, live) = state.attributed(id);
        let params = CandidateParams {
          dial: Dial::new(None, unresolved_model_hosts()),
          cgroup_id: id,
          live: live.as_ref(),
          ..transparent_params(&state, &snapshot, dial_host, port, name)
        };
        let _ = serve_attributed_candidate(proxy_io, &snapshot, params).await;
      }
    });
    let server_name = ServerName::try_from(host_name(h).to_string()).unwrap();
    let guest = match timeout(DEADLINE, self.connector.connect(server_name, guest_io)).await {
      Ok(Ok(tls)) => Some(tls),
      Ok(Err(_)) | Err(_) => None,
    };
    self.conn = Some(OpenConn {
      sandbox: x,
      project: p,
      host: h,
      path,
      guest,
      heads: heads_rx,
      replies: replies_tx,
      wrote: BTreeSet::new(),
      serve,
    });
    Ok(())
  }

  /// Send one request on the open connection; the stub answers with what
  /// `reply` makes of the head it read. What the server received is recorded
  /// as the model records it.
  async fn exchange(&mut self, request: String, reply: impl FnOnce(&[u8]) -> Vec<u8>) -> Result<Exchange> {
    let conn = self.conn.as_mut().ok_or_else(|| missing("open connection"))?;
    let Some(guest) = conn.guest.as_mut() else {
      return Ok(Exchange::Closed);
    };
    if guest.write_all(request.as_bytes()).await.is_err() {
      conn.guest = None;
      return Ok(Exchange::Closed);
    }
    let Ok(Some(head)) = timeout(DEADLINE, conn.heads.recv()).await else {
      conn.guest = None;
      return Ok(Exchange::Closed);
    };
    let answer = reply(&head);
    if conn.replies.send(answer).is_err() {
      conn.guest = None;
      return Ok(Exchange::Closed);
    }
    let received = read_response(guest).await?;
    self.record_issued()?;
    let found = self.values_in(&head);
    let conn = self.conn.as_mut().ok_or_else(|| missing("open connection"))?;
    if conn.path == Path::Hostile {
      self.knows.extend(found);
    } else {
      conn.wrote.extend(found.into_iter().filter(|v| matches!(v, Value::Real(_))));
    }
    if let Some(body) = received {
      Ok(Exchange::Answered(body))
    } else {
      conn.guest = None;
      Ok(Exchange::Closed)
    }
  }

  async fn present(&mut self, v: Value) -> Result {
    let step = format!("present({v:?})");
    let host = host_name(self.conn.as_ref().ok_or_else(|| missing("open connection"))?.host);
    let text = self.text(&step, v)?;
    let request = format!("GET /present HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {text}\r\n\r\n");
    if let Exchange::Answered(body) = self.exchange(request, |_| b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()).await? {
      let found = self.received(&step, &body)?;
      self.knows.extend(found);
    }
    Ok(())
  }

  async fn respond(&mut self, v: Value) -> Result {
    let step = format!("respond({v:?})");
    let host = host_name(self.conn.as_ref().ok_or_else(|| missing("open connection"))?.host);
    let text = self.text(&step, v)?;
    let request = format!("GET /respond HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let body = text.clone();
    let exchange = self
      .exchange(request, move |_| {
        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
      })
      .await?;
    self.last = match exchange {
      Exchange::Answered(received) => {
        let found = self.received(&step, &received)?;
        self.knows.extend(found);
        if received == text.as_bytes() {
          Last::Quiet
        } else if from_utf8(&received)
          .ok()
          .and_then(|text| self.texts.get(text))
          .is_some_and(|values| values.iter().any(|value| matches!(value, Value::Decoy(_))))
        {
          Last::Redacted
        } else {
          return Err(
            Error::other(format!(
              "{step}: the guest received `{}`, which is neither what the server sent nor a decoy arkham issued",
              received.escape_ascii()
            ))
            .into(),
          );
        }
      }
      Exchange::Closed => Last::Cut,
    };
    Ok(())
  }

  /// The agent asks the host for the lease named `n`. Arkham answers a lease
  /// the project declares itself; any other request reaches the host, which
  /// issues nothing for it.
  async fn request_lease(&mut self, n: Name) -> Result {
    enum Leased {
      Answered(Result<Option<Vec<u8>>>),
      Forwarded(Option<Vec<u8>>),
    }
    let step = format!("requestLease({n:?})");
    let (forwarded, received) = {
      let conn = self.conn.as_mut().ok_or_else(|| missing("open connection"))?;
      let host = host_name(conn.host);
      let form = "grant_type=client_credentials";
      let request = format!(
        "POST {} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        token_path(n),
        form.len()
      );
      let Some(guest) = conn.guest.as_mut() else {
        return Ok(());
      };
      if guest.write_all(request.as_bytes()).await.is_err() {
        conn.guest = None;
        return Ok(());
      }
      let leased = select! {
        received = read_response(guest) => Leased::Answered(received),
        request = conn.heads.recv() => Leased::Forwarded(request),
      };
      match leased {
        Leased::Answered(received) => (None, received?),
        Leased::Forwarded(Some(request)) => {
          let received = if conn.replies.send(UNAUTHORIZED.to_vec()).is_ok() {
            read_response(guest).await?
          } else {
            None
          };
          (Some(request), received)
        }
        Leased::Forwarded(None) => (None, None),
      }
    };
    self.record_issued()?;
    if let Some(request) = forwarded {
      let found = self.values_in(&request);
      let conn = self.conn.as_mut().ok_or_else(|| missing("open connection"))?;
      if conn.path == Path::Hostile {
        self.knows.extend(found);
      } else {
        conn.wrote.extend(found.into_iter().filter(|v| matches!(v, Value::Real(_))));
      }
    }
    match received {
      Some(body) => {
        let found = self.received(&step, &body)?;
        self.knows.extend(found);
      }
      None => {
        if let Some(conn) = self.conn.as_mut() {
          conn.guest = None;
        }
      }
    }
    Ok(())
  }

  /// fnox replaces the secret's value: the issuer and the honest servers
  /// hold the new one from now on, and the daemon, seeing fnox's file
  /// change, prepares every live registration again (src/host/watch.rs).
  async fn replace(&mut self, k: SecretId) -> Result {
    self.generation.lock().unwrap_or_else(PoisonError::into_inner).insert(k, Gen::G1);
    for x in SANDBOXES {
      for p in PROJECTS {
        if self.registered(cgroup(x, p)) {
          self.register(x, p).await?;
        }
      }
    }
    self.record_issued()
  }

  fn spec(&self) -> Spec {
    let mut alive = BTreeSet::new();
    let mut issued = BTreeSet::new();
    for sandbox in SANDBOXES {
      for p in PROJECTS {
        let id = cgroup(sandbox, p);
        if !self.registered(id) {
          continue;
        }
        alive.insert(sandbox);
        for (_, real, _) in self.state.mint_for(id).snapshot_pairs() {
          if let Some(secret) = secret_of_real(real.expose_secret()) {
            issued.insert(secret);
          }
        }
      }
    }
    // A lease arkham obtained exists until it expires, whether or not the
    // project that obtained it is still registered.
    for real in self.state.projects.retired_values() {
      if let Some(secret) = secret_of_real(real.expose_secret()) {
        issued.insert(secret);
      }
    }
    let conn = match &self.conn {
      Some(open) if open.guest.is_some() => Conn::Open(Link {
        sandbox: open.sandbox,
        project: open.project,
        host: open.host,
        path: open.path,
        wrote: open.wrote.clone(),
      }),
      _ => Conn::Idle,
    };
    Spec {
      config: self.config.clone(),
      s: World {
        alive,
        generation: self.generation.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        issued,
        conn,
        adversary_knows: self.knows.clone(),
      },
      last: self.last,
    }
  }
}

/// Read one response; `None` when the connection closes before it is
/// complete.
async fn read_response(stream: &mut TlsStream<DuplexStream>) -> Result<Option<Vec<u8>>> {
  let mut buf = Vec::new();
  let mut chunk = [0u8; 4096];
  let head_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    match timeout(DEADLINE, stream.read(&mut chunk)).await {
      Err(_) => return Err(Error::other("no response head before the deadline").into()),
      Ok(Ok(0) | Err(_)) => return Ok(None),
      Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
    }
  };
  let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
  let len = head
    .lines()
    .find_map(|line| line.strip_prefix("content-length:"))
    .and_then(|value| value.trim().parse::<usize>().ok())
    .unwrap_or(0);
  while buf.len() < head_end + len {
    match timeout(DEADLINE, stream.read(&mut chunk)).await {
      Err(_) => return Err(Error::other("no response body before the deadline").into()),
      Ok(Ok(0) | Err(_)) => return Ok(None),
      Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
    }
  }
  Ok(Some(buf[head_end..head_end + len].to_vec()))
}

fn lease_config(k: SecretId, url: &str) -> String {
  format!(
    "\n[leases.{id}]\ntype = \"oauth2-client-credentials\"\ntoken_url = \"{url}\"\nclient_id = \"{id}\"\nenv_var = \"{}\"\nauth_method = \"post\"\n",
    lease_env(k),
    id = client_id(k),
  )
}

async fn model_lease_owner(project: &std::path::Path, declarations: &str) -> Result<LeaseOwner> {
  create_dir_all(project)?;
  write(
    project.join("fnox.toml"),
    format!("[secrets]\nOAUTH2_CLIENT_SECRET = {{ default = \"{ISSUER_SECRET}\" }}\n{declarations}"),
  )?;
  let fnox = FnoxSource::open_from(project)?.ok_or_else(|| missing("fnox config"))?;
  Ok(fnox.lease_owner(project).await?)
}

fn init_config(step: &Step) -> Result<Config> {
  let name2: Name = pick(step, "name2")?;
  let source1: Source = pick(step, "source1")?;
  let source2: Source = pick(step, "source2")?;
  let kind1: Kind = pick(step, "kind1")?;
  let kind2: Kind = pick(step, "kind2")?;
  let grants1: BTreeSet<GrantSpec> = pick(step, "grants1")?;
  let grants2: BTreeSet<GrantSpec> = pick(step, "grants2")?;
  let secrets = BTreeMap::from([
    (
      SecretId::K1,
      Secret {
        name: Name::N1,
        scope: source1.scope(),
        kind: kind1,
      },
    ),
    (
      SecretId::K2,
      Secret {
        name: name2,
        scope: source2.scope(),
        kind: kind2,
      },
    ),
  ]);
  Ok(Config {
    secrets,
    grants: grants1.union(&grants2).copied().collect(),
  })
}

struct Replay {
  runtime: Runtime,
  run: Option<Run>,
  /// Set up at the first `init`, after quint generated the traces: quint runs
  /// in this process's environment and must not see the private home.
  outside: Option<Outside>,
}

impl Replay {
  fn new() -> Self {
    install_crypto_provider();
    Self {
      runtime: Builder::new_multi_thread().enable_all().build().unwrap(),
      run: None,
      outside: None,
    }
  }
}

impl State<Replay> for Spec {
  fn from_driver(driver: &Replay) -> Result<Self> {
    let run = driver.run.as_ref().ok_or_else(|| missing("init"))?;
    Ok(run.spec())
  }
}

impl Driver for Replay {
  type State = Spec;

  // `switch!` expands to `anyhow::bail!`, which would make anyhow a direct
  // dependency of this crate, so the actions are matched by hand.
  fn step(&mut self, step: &Step) -> Result {
    let Self { runtime, run, outside } = self;
    if step.action_taken == "init" {
      *run = None;
      let outside = match outside {
        Some(outside) => outside,
        None => outside.insert(runtime.block_on(Outside::new())?),
      };
      *run = Some(runtime.block_on(Run::start(init_config(step)?, outside))?);
      return Ok(());
    }
    let run = run.as_mut().ok_or_else(|| missing("init"))?;
    run.last = Last::Quiet;
    match step.action_taken.as_str() {
      "destroy" => {
        let x = pick(step, "x")?;
        run.destroy(x)?;
        runtime.block_on(run.watch_after_destroy(x));
      }
      "replace" => runtime.block_on(run.replace(pick(step, "k")?))?,
      "open" => runtime.block_on(run.open(pick(step, "x")?, pick(step, "p")?, pick(step, "h")?, pick(step, "path")?))?,
      "present" => runtime.block_on(run.present(pick(step, "v")?))?,
      "respond" => runtime.block_on(run.respond(pick(step, "v")?))?,
      "requestLease" => runtime.block_on(run.request_lease(pick(step, "n")?))?,
      "close" => run.conn = None,
      action => return Err(Error::other(format!("connection_mbt has no action {action}")).into()),
    }
    Ok(())
  }
}

#[quint_run(
  spec = "../../specs/connection_mbt.qnt",
  main = "connection_mbt",
  step = "implemented",
  max_samples = 1000,
  max_steps = 30,
  seed = "0x61726b68"
)]
fn proxy_follows_the_model_of_a_connection() -> impl Driver {
  Replay::new()
}
