//! Explicit proxy core: CONNECT, forward-form HTTP, and the TLS intercept relay.

use std::collections::HashMap;
use std::fmt::Debug;
use std::net::SocketAddr;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;
use std::time::Duration;

use rama::Service;
use rama::crypto::pki_types::CertificateDer;
use rama::error::BoxError;
use rama::graceful::WeakScope;
use rama::net::address::SocketAddress;
use rama::net::socket::SocketOptions;
use rama::net::socket::opts::Domain;
pub use rama::tcp::server::TcpListener as RamaTcpListener;
use rama::tcp::stream::TcpStream as RamaTcpStream;
use rama::tls::boring::core::x509::store::{X509Store, X509StoreBuilder};
use rama::tls::boring::proxy::TlsMitmEgressServerAuth;
use rama::tls::boring::proxy::TlsMitmRelay;
use rama::tls::boring::proxy::cert_issuer::{CachedBoringMitmCertIssuer, InMemoryBoringMitmCertIssuer};
use rama::tls::client::ServerVerifyMode;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::identity::{CandidateParams, expect};
use crate::snapshot::Live;
use crate::transports::PairCtx;
use crate::transports::{MAX_HEAD, http_pair};
use arkham_config::{Grant, Material, ResolvedConfig, SandboxStore};
use arkham_fnox::Leases;
use arkham_pki::CertAuthority;
#[cfg(any(windows, test))]
pub use arkham_plugin::HeldPlugin;
#[cfg(windows)]
use arkham_transport::RedirectRecords;
use arkham_transport::{Dial, MintBucket, MintStore, Protocol, TlsCache, relay_guarded};

#[cfg(test)]
mod cleartext_guard;
mod connection;
#[cfg(test)]
mod e2e;
mod error;
#[cfg(unix)]
mod handoff;
mod identity;
mod minted;
mod projects;
mod snapshot;
mod transports;

use transports::{HttpTransport, HttpsTransport};
use transports::{TcpTransport, UnscopedTransport};
/// One HTTPS MITM relay shape: cached in-memory leaf issuer.
type HttpsRelay = TlsMitmRelay<CachedBoringMitmCertIssuer<InMemoryBoringMitmCertIssuer>>;

pub use connection::TrustAnchorsError;
pub use error::Error;
#[cfg(unix)]
pub use handoff::{HandoffListener, bind_handoff, serve_handoff};
#[cfg(any(windows, test))]
pub use projects::ProjectAssets;
pub use snapshot::Snapshot;

/// Shared proxy state: live config snapshot, boring MITM relays, and the
/// issuance burst guard.
///
/// Config is write-once (no reload path), so a plain `Arc` — no lock, no
/// swap. Leaf issuance runs inside the boring relay's cached issuer, and the
/// [`MintBucket`] bounds remote-triggered issuance per MITM arm entry.
/// Entries naming `root_cert` get their own relay extending the global
/// egress trust with that bundle; everything else shares `relay`.
pub struct ProxyState {
  config: Arc<Snapshot>,
  relay: HttpsRelay,
  extra_relays: HashMap<Material, HttpsRelay>,
  /// Relay for identities no scope covers: no real value goes upstream.
  unscoped_relay: HttpsRelay,
  mtls_trust: X509Store,
  http: HttpTransport,
  https: HttpsTransport,
  tcp: TcpTransport,
  unscoped: UnscopedTransport,
  mint: MintBucket,
  /// Runtime token-mint store. Clones share the pair map.
  mint_store: MintStore,
  /// Leases the process config's fnox source declares.
  leases: Option<Arc<Leases>>,
  fwmark: Option<u32>,
  /// Guest leaves and upstream trust anchors, shared with protocol crates.
  tls: TlsCache,
  /// Protocol crates, each claiming its schemes.
  protocols: &'static [&'static dyn Protocol],
  plugins: Arc<arkham_plugin::Registry>,
  /// Host-backend projects, keyed by cgroup id. Empty for a compose proxy.
  projects: Arc<projects::Projects>,
  /// Where every registered sandbox is kept across restarts.
  store: SandboxStore,
}

impl std::fmt::Debug for ProxyState {
  /// `ResolvedConfig` derives `Debug`, and `Grant`'s `value` is a
  /// `SecretString` that renders as `SecretBox<str>`, so real secrets never
  /// reach a log line through here.
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ProxyState")
      .field("config", &self.config)
      .field("fwmark", &self.fwmark)
      .field("plugins", &self.plugins)
      .finish_non_exhaustive()
  }
}

/// One MITM relay on `ca`'s leaves: webpki egress trust extended with `extra`
fn https_relay(ca: &CertAuthority, extra: &[CertificateDer<'static>]) -> Result<HttpsRelay, Error> {
  let (crt, key) = ca.boring_pair()?;
  let mut egress = TlsMitmEgressServerAuth::new()
    .with_server_verify(ServerVerifyMode::Auto)
    .with_webpki_roots();
  if !extra.is_empty() {
    egress = egress
      .try_with_extra_server_trust_anchors(extra.iter().cloned())
      .map_err(|err| Error::EgressTrustAnchors { source: err })?;
  }
  Ok(TlsMitmRelay::new_cached_in_memory(crt, key).with_egress_server_auth(egress))
}

/// The relay for destinations no scope covers. No real value goes upstream
/// there, so the upstream certificate is not checked, as the guest's own
/// verification would have decided without arkham.
fn unscoped_relay(ca: &CertAuthority) -> Result<HttpsRelay, Error> {
  let (crt, key) = ca.boring_pair()?;
  Ok(TlsMitmRelay::new_cached_in_memory(crt, key))
}

/// Distinct `root_cert` bundles named by endpoint rules, first-seen order.
fn entry_anchors(resolved: &ResolvedConfig) -> Vec<Material> {
  let mut seen = Vec::new();
  for grant in &resolved.grants {
    let Grant::Token { allow, .. } = grant else { continue };
    for scope in allow {
      if let Some(bundle) = &scope.root_cert
        && !seen.contains(bundle)
      {
        seen.push(bundle.clone());
      }
    }
  }
  seen
}

impl ProxyState {
  /// Build state from resolved config, the CA, and the protocol crates that
  /// parse its connection-string rules. The boring pair comes from
  /// [`CertAuthority::boring_pair`]; egress trust is webpki, extended globally
  /// by `root_certs` bundles and per entry by `root_cert` bundles. The arkham
  /// CA signs guest-facing leaves only. Verification is always on: this proxy
  /// swaps real secrets upstream, so a network attacker with an untrusted
  /// cert must fail closed.
  ///
  /// The sandboxes the store holds come back as pending projects: the
  /// process snapshot, no leases, each with its own liveness, until the
  /// daemon registers or drops them.
  ///
  /// # Errors
  ///
  /// Returns an error when a protocol crate rejects a rule or none claims its
  /// scheme, when the CA pair fails to convert to boring types, when the
  /// egress trust policy rejects its anchors, when a trust bundle cannot be
  /// read, when the CA cannot be read back for leaf minting, when a
  /// configured plugin cannot be loaded, or when the state directory does
  /// not resolve or the sandbox store cannot be listed.
  pub fn new(resolved: ResolvedConfig, ca: &CertAuthority, protocols: &'static [&'static dyn Protocol]) -> Result<Self, Error> {
    let store = SandboxStore::open(&resolved.proxy).map_err(|source| Error::StateDir(Box::new(source)))?;
    let snapshot = Snapshot::new(resolved, protocols)?;
    let projects::BuiltAssets {
      plugins,
      relay,
      extra_relays,
    } = projects::BuiltAssets::from_files(&snapshot.config, ca)?;
    // Trust for the `mtls` guest leg: the same CA that mints the leaves.
    // Per-connection policies built from it demand a guest certificate.
    let (crt, _) = ca.boring_pair()?;
    let mut trust = X509StoreBuilder::new().map_err(|source| Error::MtlsTrustStore { source: source.into() })?;
    trust
      .add_cert(&crt)
      .map_err(|source| Error::MtlsTrustAnchor { source: source.into() })?;
    let mtls_trust = trust.build();
    let tls = TlsCache::new(ca)?;
    let config = Arc::new(snapshot);
    let projects = Arc::new(projects::Projects::pending(&store, &config, &plugins, &relay, &extra_relays)?);
    Ok(Self {
      config,
      relay,
      extra_relays,
      unscoped_relay: unscoped_relay(ca)?,
      mtls_trust,
      http: HttpTransport,
      https: HttpsTransport,
      tcp: TcpTransport,
      unscoped: UnscopedTransport,
      mint: MintBucket::new(),
      mint_store: MintStore::default(),
      leases: None,
      fwmark: None,
      tls,
      protocols,
      plugins,
      projects,
      store,
    })
  }

  #[cfg(target_os = "linux")]
  /// Mark upstream sockets so the capture backend's policy routing bypasses
  /// them (`tun` and `tproxy` alike).
  #[must_use]
  pub fn with_fwmark(mut self, mark: u32) -> Self {
    self.fwmark = Some(mark);
    self
  }

  /// Restore the process project's issued decoys and serve its declared leases.
  ///
  /// # Errors
  ///
  /// Returns an error if the process project's minted state cannot be read or written.
  pub async fn with_leases(mut self, leases: Option<Leases>) -> Result<Self, Error> {
    let entry = self.store.process_project().map_err(|source| Error::Store(Box::new(source)))?;
    self.mint_store = minted::restore(&entry, leases.as_ref()).await?;
    self.leases = leases.map(Arc::new);
    Ok(self)
  }

  /// Load the current config snapshot.
  #[must_use]
  pub fn snapshot(&self) -> Arc<Snapshot> {
    Arc::clone(&self.config)
  }

  /// `SO_MARK` for upstream sockets (`None` = unmarked).
  #[must_use]
  pub fn fwmark(&self) -> Option<u32> {
    self.fwmark
  }
}

/// Box an error for a rama service error, preserving its debug chain.
pub(crate) fn into_box_error(err: &impl Debug) -> BoxError {
  BoxError::from(format!("{err:?}"))
}
/// Serve the explicit listener until the serving future is cancelled. Accept errors
/// are logged by the listener loop and never end the process.
pub async fn serve(listener: RamaTcpListener, state: Arc<ProxyState>) {
  listener.serve(ExplicitService { state }).await;
}

/// Bind the explicit listener with rama socket options: plain TCP socket for
/// the configured address, bound and listening, ready to serve. Backlog
/// matches `std` (128).
///
/// # Errors
///
/// Returns an error when the socket cannot be built, bound, or marked
/// listening.
pub async fn bind_explicit(addr: SocketAddr) -> Result<RamaTcpListener, Error> {
  let domain = if addr.is_ipv4() { Domain::IPv4 } else { Domain::IPv6 };
  let socket = SocketOptions {
    address: Some(SocketAddress::from(addr)),
    #[cfg(windows)]
    exclusive_address_use: Some(true),
    ..SocketOptions::default_tcp()
  }
  .try_build_socket(domain)
  .map_err(|err| Error::ListenSocket { source: err.into() })?;
  socket.listen(128).map_err(|err| Error::Listen { source: err.into() })?;
  RamaTcpListener::bind_socket(socket, WeakScope::detached())
    .await
    .map_err(|err| Error::Bind { source: err })
}

/// Explicit ingress service: HTTP head dispatch (CONNECT vs forward).
/// Per-connection failures close quietly with a debug log.
#[derive(Debug, Clone)]
struct ExplicitService {
  state: Arc<ProxyState>,
}

impl Service<RamaTcpStream> for ExplicitService {
  type Output = ();
  type Error = std::convert::Infallible;

  async fn serve(&self, input: RamaTcpStream) -> Result<Self::Output, Self::Error> {
    let client = TcpStream::from(input);
    let peer = client.peer_addr().ok();
    if let Err(err) = dispatch(client, &self.state).await {
      tracing::debug!(?peer, ?err, "connection failed");
    }
    Ok(())
  }
}

async fn dispatch(mut client: TcpStream, state: &ProxyState) -> Result<(), Error> {
  let snapshot = state.snapshot();
  let head = read_head(&mut client, Duration::from_secs(snapshot.config.proxy.handshake_timeout_secs)).await?;
  let (method, target) = {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(&head)?.is_complete() {
      return Ok(()); // over cap without a full head: close, no response
    }
    let Some(line) = request.method.zip(request.path) else {
      return Ok(()); // malformed request line: close, no response
    };
    line
  };
  if method.eq_ignore_ascii_case("connect") {
    let Some((host, port)) = parse_authority(target, None) else {
      return Ok(());
    };
    let tail = head_tail(&head).to_vec();
    client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
    serve_connect_stream(client, state, &snapshot, &host, port, &tail).await
  } else {
    forward_arm(client, &head, target, state, &snapshot.config).await
  }
}
/// Bytes after the HTTP head boundary, if any (pipelined client data).
fn head_tail(head: &[u8]) -> &[u8] {
  head.windows(4).position(|w| w == b"\r\n\r\n").map_or(&[], |pos| &head[pos + 4..])
}

/// Serve a post-200 CONNECT stream: peek TLS vs plain, resolve the identity
/// from the CONNECT authority (enforced against the SNI), then
/// MITM / splice / machines as appropriate. `initial` replays pipelined
/// bytes read past the CONNECT head.
///
/// # Errors
///
/// Returns an error when peeking fails, or when the upstream dial fails.
/// SNI mismatch and empty input close quietly (`Ok(())`), never errors.
pub async fn serve_connect_stream<G>(
  guest: G,
  state: &ProxyState,
  snapshot: &Snapshot,
  host: &str,
  port: u16,
  initial: &[u8],
) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  expect(&snapshot.config.grants, &snapshot.routes, Some(host), port)
    .serve(
      guest,
      CandidateParams {
        state,
        snapshot: &snapshot.config,
        dial: Dial::new(state.fwmark, &snapshot.config.proxy.resolve),
        dial_host: host,
        port,
        host: Some(host),
        raw_host: host,
        initial,
        cgroup_id: 0,
        live: None,
      },
    )
    .await
}

/// Serve a transparently captured stream: peek TLS vs
/// plain, resolve the identity from the SNI or the HTTP `Host` head,
/// then MITM / splice / machines as appropriate. `dial_host` is the upstream
/// TCP target, `raw_host` the hostname for tcp:// grant matching.
///
/// # Errors
///
/// Returns an error when peeking fails, or when the upstream dial fails.
/// Empty input closes quietly (`Ok(())`), never errors.
pub async fn serve_transparent_stream<G>(
  guest: G,
  state: &ProxyState,
  snapshot: &Snapshot,
  dial_host: &str,
  port: u16,
  raw_host: &str,
) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let params = transparent_params(state, snapshot, dial_host, port, raw_host);
  serve_transparent_candidate(guest, snapshot, params).await
}

/// Serve a WFP redirect with the registration named by its kernel context.
///
/// # Errors
///
/// Returns an error if the project is not registered, the socket has no WFP
/// redirect records, or the transparent relay fails.
#[cfg(windows)]
pub async fn serve_wfp_stream<G>(guest: G, state: &ProxyState, project: std::num::NonZeroU64, original: SocketAddr) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + AsRawSocket + Unpin + Send + 'static,
{
  let (snapshot, live) = state.wfp_project(project).ok_or(Error::UnknownWfpProject)?;
  let records = RedirectRecords::query(&guest)?;
  let host = original.ip().to_string();
  let mut params = transparent_params(state, &snapshot, &host, original.port(), &host);
  params.cgroup_id = project.get();
  params.live = Some(&live);
  params.dial = params.dial.with_redirect_records(&records);
  serve_attributed_candidate(guest, &snapshot, params).await
}

fn transparent_params<'a>(
  state: &'a ProxyState,
  snapshot: &'a Snapshot,
  dial_host: &'a str,
  port: u16,
  raw_host: &'a str,
) -> CandidateParams<'a> {
  CandidateParams {
    state,
    snapshot: &snapshot.config,
    dial: Dial::new(state.fwmark, &snapshot.config.proxy.resolve),
    dial_host,
    port,
    host: None,
    raw_host,
    initial: &[],
    cgroup_id: 0,
    live: None,
  }
}

async fn serve_transparent_candidate<G>(guest: G, snapshot: &Snapshot, params: CandidateParams<'_>) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  expect(&snapshot.config.grants, &snapshot.routes, None, params.port)
    .serve(guest, params)
    .await
}

/// Serve a captured stream attributed to `cgroup_id`.
///
/// The project's secret set is selected before the arm is chosen. An unknown
/// id uses the process snapshot, which a host daemon leaves empty so the
/// flow splices. The connection follows its project's reloads and ends when
/// the project is unregistered.
///
/// # Errors
///
/// Returns an error when peeking fails, or when the upstream dial fails.
/// Empty input closes quietly (`Ok(())`).
pub async fn serve_captured_stream<G>(
  guest: G,
  state: &ProxyState,
  cgroup_id: u64,
  dial_host: &str,
  port: u16,
  raw_host: &str,
) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let (snapshot, live) = state.attributed(cgroup_id);
  let params = CandidateParams {
    cgroup_id,
    live: live.as_ref(),
    ..transparent_params(state, &snapshot, dial_host, port, raw_host)
  };
  serve_attributed_candidate(guest, &snapshot, params).await
}

async fn serve_attributed_candidate<G>(guest: G, snapshot: &Snapshot, params: CandidateParams<'_>) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let live = params.live.cloned();
  let served = serve_transparent_candidate(guest, snapshot, params);
  let Some(mut ended) = live else {
    return served.await;
  };
  // Unregistering the project drops its pairs and ends its connections.
  tokio::select! {
    result = served => result,
    () = unregistered(&mut ended) => Ok(()),
  }
}

/// Resolves once the project behind `live` is unregistered; a reload only
/// replaces its value.
async fn unregistered(live: &mut Live) {
  while live.changed().await.is_ok() {}
}

async fn forward_arm(client: TcpStream, head: &[u8], target: &str, state: &ProxyState, snapshot: &ResolvedConfig) -> Result<(), Error> {
  let remainder = target.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &target[7..]);
  let Some(remainder) = remainder else {
    return Ok(()); // origin-form / unknown scheme: close
  };
  let authority = remainder.split('/').next().unwrap_or("");
  let Some((host, port)) = parse_authority(authority, Some(80)) else {
    return Ok(());
  };
  let upstream = Dial::new(state.fwmark, &snapshot.proxy.resolve).connect(&host, port).await?;
  let ctx = PairCtx {
    grants: &snapshot.grants,
    host: &host,
    port,
    plugins: state.plugins_for(0),
    mint: Some(state.mint_for(0)),
    known: state.known(0),
    leases: state.leases_for(0),
    live: None,
  };
  let (mut downstream_machine, mut upstream_machine) = http_pair(&ctx);
  relay_guarded(client, upstream, &mut downstream_machine, &mut upstream_machine, head, &[]).await?;
  Ok(())
}

/// Read until the end of the HTTP head (`\r\n\r\n`) or `MAX_HEAD` bytes.
/// Returns whatever was read; caller checks completeness. Bounded by the
/// handshake timeout: this runs pre-auth on unauthenticated client bytes.
async fn read_head(stream: &mut TcpStream, budget: Duration) -> Result<Vec<u8>, Error> {
  tokio::time::timeout(budget, read_head_inner(stream))
    .await
    .map_err(|_elapsed| Error::HeadTimeout)?
}

async fn read_head_inner(stream: &mut TcpStream) -> Result<Vec<u8>, Error> {
  let mut buf = Vec::new();
  let mut chunk = [0u8; 8192];
  loop {
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
      break;
    }
    buf.extend_from_slice(&chunk[..n]);
    if buf.len() > MAX_HEAD {
      break;
    }
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      break;
    }
  }
  Ok(buf)
}

/// Parse `host:port` authority via the `url` crate (dummy `http` scheme for
/// structure; the scheme itself is meaningless here). `default_port` fills
/// a missing port; without one the port is required. Returns `(host, port)`.
/// Unbracketed IPv6, userinfo, and paths are rejected — callers close
/// quietly on `None`.
fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
  if authority.contains(['/', '?', '#', '@']) {
    return None;
  }
  let url = url::Url::parse(&format!("http://{authority}")).ok()?;
  let host = match url.host()? {
    url::Host::Domain(domain) => domain.to_string(),
    url::Host::Ipv4(addr) => addr.to_string(),
    url::Host::Ipv6(addr) => addr.to_string(),
  };
  let port = url.port().or(default_port)?;
  Some((host, port))
}

#[cfg(test)]
mod bind_explicit_tests {
  use super::*;

  #[tokio::test]
  async fn bind_explicit_accepts_the_compose_wildcard() {
    bind_explicit("0.0.0.0:0".parse().unwrap()).await.unwrap();
  }

  #[tokio::test]
  async fn bind_explicit_accepts_loopback() {
    bind_explicit("127.0.0.1:0".parse().unwrap()).await.unwrap();
    bind_explicit("[::1]:0".parse().unwrap()).await.unwrap();
  }
}
