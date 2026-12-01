use std::collections::BTreeMap;

use arkham_config::ProxyCfg;
pub(super) use std::net::{IpAddr, SocketAddr};
pub(super) use std::sync::Arc;
pub(super) use std::time::Duration;
use tempfile::tempdir;

pub(super) use arkham_config::{Credential, EndpointScope, Grant, GuestTlsMode, ResolvedConfig, Scheme};
pub(super) use arkham_config::{PluginDirection, ResolvedPlugin};
pub(super) use arkham_pki::{CertAuthority, install_crypto_provider};
pub(super) use rustls::pki_types::ServerName;
pub(super) use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
pub(super) use tokio::net::{TcpListener, TcpStream};
pub(super) use tokio_rustls::{TlsAcceptor, TlsConnector};

pub(super) use super::super::{ProxyState, bind_explicit, parse_authority, serve, serve_transparent_stream};
pub(super) use crate::transports::Http;
pub(super) use arkham_transport::relay_guarded;
pub(super) use arkham_transport::{Direction, Rewritten, Wire};

/// Test helper: bound address of a listener.
pub(super) fn local_addr(listener: &TcpListener) -> SocketAddr {
  listener.local_addr().expect("listener has an address")
}

/// Three-byte H2 frame-length prefix (big-endian, capped at 24 bits).
pub(super) fn h2_len(len: usize) -> [u8; 3] {
  u32::try_from(len).expect("frame length fits 24 bits").to_be_bytes()[1..4]
    .try_into()
    .expect("three bytes")
}

pub(super) fn test_state() -> Arc<ProxyState> {
  test_state_with(Vec::new(), &CertAuthority::generate().unwrap())
}

pub(super) fn test_state_with(grants: Vec<Grant>, ca: &CertAuthority) -> Arc<ProxyState> {
  test_state_with_plugins(grants, Vec::new(), ca)
}

pub(super) fn test_state_with_plugins(grants: Vec<Grant>, plugins: Vec<ResolvedPlugin>, ca: &CertAuthority) -> Arc<ProxyState> {
  test_state_with_budget(grants, plugins, ca, 10, BTreeMap::new())
}

/// [`test_state_with`] where `name` resolves to loopback, so arkham's own
/// dial of a name no DNS knows reaches the local stub.
pub(super) fn test_state_resolving(grants: Vec<Grant>, ca: &CertAuthority, name: &str) -> Arc<ProxyState> {
  let resolve = BTreeMap::from([(name.to_string(), vec![IpAddr::from([127, 0, 0, 1])])]);
  test_state_with_budget(grants, Vec::new(), ca, 10, resolve)
}

/// [`test_state_with_plugins`] with an explicit handshake budget and
/// resolution overrides, for the tests that pin timeout behavior.
pub(super) fn test_state_with_budget(
  grants: Vec<Grant>,
  plugins: Vec<ResolvedPlugin>,
  ca: &CertAuthority,
  handshake_timeout_secs: u64,
  resolve: BTreeMap<String, Vec<IpAddr>>,
) -> Arc<ProxyState> {
  install_crypto_provider();
  // These states register no project, so their state directory is only read.
  let state_dir = tempdir().unwrap();
  Arc::new(
    ProxyState::new(
      ResolvedConfig {
        proxy: ProxyCfg {
          listen: "127.0.0.1:0".parse().unwrap(),
          handoff_socket: None,
          handoff_uid: None,
          ca_file: None,
          state_dir: Some(state_dir.path().to_path_buf()),
          ssh_host_key: None,
          ssh_known_hosts: None,
          root_certs: Vec::new(),
          handshake_timeout_secs,
          resolve,
        },
        grants,
        connections: Vec::new(),
        plugins,
      },
      ca,
      &[],
    )
    .unwrap(),
  )
}

pub(super) async fn run_proxy_with(state: Arc<ProxyState>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
  let listener = bind_explicit("127.0.0.1:0".parse().unwrap()).await.unwrap();
  let addr = listener.local_addr().unwrap();
  let handle = tokio::spawn(async move {
    serve(listener, state).await;
  });
  (addr, handle)
}

pub(super) async fn run_proxy() -> (SocketAddr, tokio::task::JoinHandle<()>) {
  run_proxy_with(test_state()).await
}

/// Read until the HTTP head is complete, then return all bytes read so far.
pub(super) async fn read_head_from<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
  let mut buf = Vec::new();
  let mut chunk = [0u8; 4096];
  loop {
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
      .await
      .unwrap()
      .unwrap();
    assert!(n > 0, "unexpected EOF waiting for head");
    buf.extend_from_slice(&chunk[..n]);
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      return buf;
    }
  }
}

pub(super) struct MitmFixture {
  pub(super) proxy_addr: SocketAddr,
  pub(super) proxy: tokio::task::JoinHandle<()>,
  pub(super) stub: TcpListener,
  pub(super) stub_port: u16,
  pub(super) stub_acceptor: TlsAcceptor,
  pub(super) connector: TlsConnector,
}

/// ALPN a fixture's TLS pair negotiates: what a real client offers and a real
/// server selects. The pump frames an HTTPS scope by this and by nothing
/// else, so [`Alpn::None`] models a protocol that is not HTTP.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Alpn {
  /// `http/1.1`, the ordinary HTTPS negotiation.
  Http1,
  /// `h2`.
  H2,
  /// No protocol agreed.
  None,
}

impl Alpn {
  fn protocols(self) -> Vec<Vec<u8>> {
    match self {
      Alpn::Http1 => vec![b"http/1.1".to_vec()],
      Alpn::H2 => vec![b"h2".to_vec()],
      Alpn::None => Vec::new(),
    }
  }
}

/// Stub server config that selects `alpn`, like a real HTTPS server.
pub(super) fn stub_server_config(base: &rustls::ServerConfig, alpn: Alpn) -> rustls::ServerConfig {
  let mut config = base.clone();
  config.alpn_protocols = alpn.protocols();
  config
}

/// Guest client config that offers `alpn`, like a real HTTPS client.
pub(super) fn guest_client_config(roots: rustls::RootCertStore, alpn: Alpn) -> Arc<rustls::ClientConfig> {
  let mut config = rustls::ClientConfig::builder_with_provider(arkham_pki::crypto_provider())
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
  config.alpn_protocols = alpn.protocols();
  Arc::new(config)
}

/// Proxy + TLS stub presenting a arkham-signed localhost cert; client
/// connector trusts the arkham CA. Grants built with the stub port.
pub(super) async fn mitm_fixture(make_grants: impl Fn(u16) -> Vec<Grant>) -> MitmFixture {
  mitm_fixture_alpn(make_grants, |_| Vec::new(), Alpn::Http1).await
}

/// [`mitm_fixture`] negotiating `h2`.
pub(super) async fn mitm_fixture_h2(make_grants: impl Fn(u16) -> Vec<Grant>) -> MitmFixture {
  mitm_fixture_alpn(make_grants, |_| Vec::new(), Alpn::H2).await
}

/// [`mitm_fixture`] with no ALPN agreed at all.
pub(super) async fn mitm_fixture_no_alpn(make_grants: impl Fn(u16) -> Vec<Grant>) -> MitmFixture {
  mitm_fixture_alpn(make_grants, |_| Vec::new(), Alpn::None).await
}

/// [`mitm_fixture`] plus plugin fixtures built with the stub port.
pub(super) async fn mitm_fixture_with_plugins(
  make_grants: impl Fn(u16) -> Vec<Grant>,
  make_plugins: impl Fn(u16) -> Vec<ResolvedPlugin>,
) -> MitmFixture {
  mitm_fixture_alpn(make_grants, make_plugins, Alpn::Http1).await
}

/// [`mitm_fixture_with_plugins`] negotiating `h2`.
pub(super) async fn mitm_fixture_with_plugins_h2(
  make_grants: impl Fn(u16) -> Vec<Grant>,
  make_plugins: impl Fn(u16) -> Vec<ResolvedPlugin>,
) -> MitmFixture {
  mitm_fixture_alpn(make_grants, make_plugins, Alpn::H2).await
}

/// Fixture body shared by the flavors above.
pub(super) async fn mitm_fixture_alpn(
  make_grants: impl Fn(u16) -> Vec<Grant>,
  make_plugins: impl Fn(u16) -> Vec<ResolvedPlugin>,
  alpn: Alpn,
) -> MitmFixture {
  install_crypto_provider();
  let ca = CertAuthority::generate().unwrap();
  let ca_der = ca.cert_der().clone();
  let stub_cert = ca.generate_domain_cert("localhost").unwrap();
  let stub_acceptor = TlsAcceptor::from(Arc::new(stub_server_config(&stub_cert.server_config, alpn)));
  let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let stub_port = local_addr(&stub).port();
  let mut grants = make_grants(stub_port);
  // Egress trusts webpki plus per-entry bundles only: fixture scopes ride
  // the arkham bundle explicitly, exactly like production rules must.
  let bundle_dir = tempfile::tempdir().unwrap();
  let bundle = bundle_dir.path().join("arkham-ca.pem");
  std::fs::write(&bundle, ca.cert_pem()).unwrap();
  for grant in &mut grants {
    let Grant::Token { allow, .. } = grant else { continue };
    for scope in allow {
      if scope.scheme == Scheme::Https && scope.root_cert.is_none() {
        scope.root_cert = Some(bundle.clone().into());
      }
    }
  }
  let plugins = make_plugins(stub_port);
  let (proxy_addr, proxy) = run_proxy_with(test_state_with_plugins(grants, plugins, &ca)).await;
  let mut roots = rustls::RootCertStore::empty();
  roots.add(ca_der).unwrap();
  let connector = TlsConnector::from(guest_client_config(roots, alpn));
  MitmFixture {
    proxy_addr,
    proxy,
    stub,
    stub_port,
    stub_acceptor,
    connector,
  }
}

pub(super) fn localhost_grant(port: u16, fake: &str, value: &str) -> Vec<Grant> {
  vec![Grant::Token {
    credential: Credential {
      label: "t".into(),
      fake: fake.into(),
      value: secrecy::SecretString::from(value.to_string()),
    },
    allow: vec![EndpointScope {
      scheme: Scheme::Https,
      host: "localhost".parse().unwrap(),
      port,
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls: arkham_config::GuestTlsMode::Tls,
    }],
    pattern: None,
    oauth2: None,
  }]
}

/// CONNECT through the proxy and complete a client TLS handshake.
pub(super) async fn mitm_client_tls(
  proxy_addr: SocketAddr,
  stub_port: u16,
  connector: &TlsConnector,
) -> tokio_rustls::client::TlsStream<TcpStream> {
  let mut client = TcpStream::connect(proxy_addr).await.unwrap();
  client
    .write_all(format!("CONNECT localhost:{stub_port} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
    .await
    .unwrap();
  let mut head = vec![0u8; 19];
  tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut head))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(&head, b"HTTP/1.1 200 OK\r\n\r\n");
  let server_name = ServerName::try_from("localhost".to_string()).unwrap();
  tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, client))
    .await
    .unwrap()
    .unwrap()
}

/// Read a full Content-Length body given head bytes already read.
pub(super) async fn read_body<S: AsyncRead + Unpin>(tls: &mut S, head_bytes: &[u8], len: usize) -> Vec<u8> {
  let head_end = head_bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
  let mut body = Vec::from(&head_bytes[head_end..]);
  while body.len() < len {
    let mut chunk = vec![0u8; len - body.len()];
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk))
      .await
      .unwrap()
      .unwrap();
    assert!(n > 0, "unexpected EOF waiting for body");
    body.extend_from_slice(&chunk[..n]);
  }
  body
}
