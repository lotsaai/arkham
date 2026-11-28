//! Guest AUTH and PING go through the `redis` crate on cleartext, TLS, and a
//! no-SNI `ClientHello`, through the whole proxy. The guest holds the decoy.
//! The in-process stub records the upstream AUTH.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arkham_config::config::{AppConfig, IfMissing, ProxyCfg, RuleCfg, WorkspaceCfg};
use arkham_config::grants::resolve;
use arkham_pki::ca::{CertAuthority, install_crypto_provider};
use arkham_proxy::{ProxyState, bind_explicit, serve, serve_connect_stream, serve_transparent_stream};
use arkham_redis::Redis;
use arkham_transport::Protocol as _;
use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands as _, AsyncConnectionConfig, RedisConnectionInfo, cmd};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::PROTOCOLS;

const FAKE: &str = "arkham_fake_redis_pass"; // betterleaks:allow
const VALUE: &str = "arkham_real_redis_pass_01"; // betterleaks:allow

/// One connection-string rule labelled `t` with env `DATABASE_URL`: the
/// stated fake string plus the secret-source real string.
fn cfg_with_db(fake: &str, real: &str) -> AppConfig {
  let mut rules = BTreeMap::new();
  rules.insert(
    "t".to_string(),
    RuleCfg {
      env: "DATABASE_URL".into(),
      value: Some(SecretString::from(fake)),
      real: Some(SecretString::from(real)),
      generated: false,
      fnox_key: None,
      allow: vec![],
      pattern: None,
      registry: None,
      oauth2: None,
      tls: BTreeMap::new(),
      ssh: BTreeMap::new(),
      if_missing: IfMissing::default(),
    },
  );
  AppConfig {
    proxy: ProxyCfg {
      listen: "127.0.0.1:8080".parse().unwrap(),
      handoff_socket: None,
      handoff_uid: None,
      ca_file: None,
      root_certs: Vec::new(),
      handshake_timeout_secs: 10,
      ssh_host_key: None,
      ssh_known_hosts: None,
    },
    workspace: WorkspaceCfg::default(),
    rules,
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  }
}

/// Proxy state for one redis rule, resolved and parsed exactly as serve does.
fn state_with(fake: &str, real: &str, ca: &CertAuthority) -> Arc<ProxyState> {
  install_crypto_provider();
  let resolved = resolve(&cfg_with_db(fake, real), Redis.schemes()).unwrap();
  Arc::new(ProxyState::new(resolved, ca, PROTOCOLS).unwrap())
}

/// Serve the explicit listener on an ephemeral port.
async fn run_proxy_with(state: Arc<ProxyState>) -> (SocketAddr, JoinHandle<()>) {
  let listener = bind_explicit("127.0.0.1:0".parse().unwrap()).await.unwrap();
  let addr = listener.local_addr().unwrap();
  let handle = tokio::spawn(async move { serve(listener, state).await });
  (addr, handle)
}

/// Serve one redis connection: AUTH then PING, recording every byte.
async fn serve_redis<S>(mut conn: S, seen: Arc<Mutex<Vec<u8>>>)
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let expected = cmd("AUTH").arg(VALUE).get_packed_command();
  let mut buf = vec![0u8; expected.len()];
  conn.read_exact(&mut buf).await.unwrap();
  *seen.lock().unwrap_or_else(PoisonError::into_inner) = buf.clone();
  assert_eq!(buf, expected, "upstream must see the real, reframed AUTH");
  conn.write_all(b"+OK\r\n").await.unwrap();
  let ping = cmd("PING").get_packed_command();
  let mut got = vec![0u8; ping.len()];
  conn.read_exact(&mut got).await.unwrap();
  assert_eq!(got, ping);
  conn.write_all(b"+PONG\r\n").await.unwrap();
}

async fn connect_through_proxy(proxy_addr: SocketAddr, stub_port: u16) -> TcpStream {
  let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
  stream
    .write_all(format!("CONNECT localhost:{stub_port} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
    .await
    .unwrap();
  let mut head = [0u8; 19];
  stream.read_exact(&mut head).await.unwrap();
  assert_eq!(&head, b"HTTP/1.1 200 OK\r\n\r\n");
  stream
}

/// AUTH with the decoy, then PING, on a stream the test already connected.
async fn authed_ping<S>(stream: S) -> String
where
  S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  let info = RedisConnectionInfo::default().set_password(FAKE).set_skip_set_lib_name();
  let (mut conn, driver) = MultiplexedConnection::new_with_config(&info, stream, AsyncConnectionConfig::new())
    .await
    .unwrap();
  let driver = tokio::spawn(driver);
  let pong: String = conn.ping().await.unwrap();
  driver.abort();
  pong
}

fn recorded(seen: &Mutex<Vec<u8>>) -> Vec<u8> {
  seen.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Guest client config trusting the arkham CA.
fn trusting(ca: &CertAuthority) -> ClientConfig {
  let mut roots = RootCertStore::empty();
  roots.add(ca.cert_der().clone()).unwrap();
  ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
}

#[tokio::test]
async fn redis_auth_swaps_over_cleartext() {
  let ca = CertAuthority::generate().unwrap();
  let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let stub_port = stub.local_addr().unwrap().port();
  let state = state_with(
    &format!("redis://app:{FAKE}@localhost:{stub_port}/0"),
    &format!("redis://app:{VALUE}@localhost:{stub_port}/0"),
    &ca,
  );
  let (proxy_addr, proxy) = run_proxy_with(state).await;
  let seen: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
  let stub_seen = Arc::clone(&seen);
  let stub_task = tokio::spawn(async move {
    let (conn, _) = stub.accept().await.unwrap();
    serve_redis(conn, stub_seen).await;
  });

  let stream = connect_through_proxy(proxy_addr, stub_port).await;
  assert_eq!(authed_ping(stream).await, "PONG");
  let _ = timeout(Duration::from_secs(10), stub_task).await;
  assert_eq!(
    recorded(&seen),
    cmd("AUTH").arg(VALUE).get_packed_command(),
    "the stub recorded the reframed real AUTH"
  );
  proxy.abort();
}

#[tokio::test]
async fn redis_auth_swaps_over_tls_both_legs() {
  install_crypto_provider();
  let ca = CertAuthority::generate().unwrap();
  let stub_cert = ca.generate_domain_cert("localhost").unwrap();
  let acceptor = TlsAcceptor::from(Arc::new((*stub_cert.server_config).clone()));
  let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let stub_port = stub.local_addr().unwrap().port();
  // A rediss string verifies against its own anchor, never the platform
  // store: the bundle is the arkham CA, exactly what the stub presents.
  let bundle_dir = tempfile::tempdir().unwrap();
  let bundle = bundle_dir.path().join("ca.pem");
  fs::write(&bundle, ca.cert_pem()).unwrap();
  let state = state_with(
    &format!("rediss://app:{FAKE}@localhost:{stub_port}/0"),
    &format!("rediss://app:{VALUE}@localhost:{stub_port}/0?sslrootcert={}", bundle.display()),
    &ca,
  );
  let (proxy_addr, proxy) = run_proxy_with(state).await;

  let seen: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
  let stub_seen = Arc::clone(&seen);
  let stub_task = tokio::spawn(async move {
    let (conn, _) = stub.accept().await.unwrap();
    let tls = acceptor.accept(conn).await.unwrap();
    serve_redis(tls, stub_seen).await;
  });

  let stream = connect_through_proxy(proxy_addr, stub_port).await;
  let name = ServerName::try_from("localhost".to_string()).unwrap();
  let tls = TlsConnector::from(Arc::new(trusting(&ca))).connect(name, stream).await.unwrap();
  assert_eq!(authed_ping(tls).await, "PONG");
  let _ = timeout(Duration::from_secs(10), stub_task).await;
  assert_eq!(recorded(&seen), cmd("AUTH").arg(VALUE).get_packed_command());
  proxy.abort();
}

#[tokio::test]
async fn redis_tls_without_sni_mints_for_the_grant_host() {
  install_crypto_provider();
  let ca = CertAuthority::generate().unwrap();
  let stub_cert = ca.generate_domain_cert("localhost").unwrap();
  let acceptor = TlsAcceptor::from(Arc::new((*stub_cert.server_config).clone()));
  let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let stub_port = stub.local_addr().unwrap().port();
  let bundle_dir = tempfile::tempdir().unwrap();
  let bundle = bundle_dir.path().join("ca.pem");
  fs::write(&bundle, ca.cert_pem()).unwrap();
  let state = state_with(
    &format!("rediss://app:{FAKE}@localhost:{stub_port}/0"),
    &format!("rediss://app:{VALUE}@localhost:{stub_port}/0?sslrootcert={}", bundle.display()),
    &ca,
  );
  let snapshot = state.snapshot();

  let seen: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
  let stub_seen = Arc::clone(&seen);
  let stub_task = tokio::spawn(async move {
    let (conn, _) = stub.accept().await.unwrap();
    let tls = acceptor.accept(conn).await.unwrap();
    serve_redis(tls, stub_seen).await;
  });

  let (guest, client_end) = duplex(64 * 1024);
  let serve = tokio::spawn({
    let state = Arc::clone(&state);
    let snapshot = Arc::clone(&snapshot);
    async move { serve_transparent_stream(guest, &state, snapshot.as_ref(), "127.0.0.1", stub_port, "127.0.0.1").await }
  });

  let mut config = trusting(&ca);
  // The redis crate builds its own rustls ClientConfig (no enable_sni knob)
  // and verifies the dialed host, so it cannot send a no-SNI ClientHello that
  // still checks the grant host.
  config.enable_sni = false;
  let name = ServerName::try_from("localhost".to_string()).unwrap();
  let tls = timeout(
    Duration::from_secs(10),
    TlsConnector::from(Arc::new(config)).connect(name, client_end),
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(authed_ping(tls).await, "PONG");
  let _ = timeout(Duration::from_secs(10), stub_task).await;
  assert_eq!(recorded(&seen), cmd("AUTH").arg(VALUE).get_packed_command());
  serve.await.unwrap().unwrap();
}

#[tokio::test]
async fn cleartext_redis_tls_record_still_dials() {
  let ca = CertAuthority::generate().unwrap();
  let spy = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = spy.local_addr().unwrap().port();
  let dialed = Arc::new(AtomicBool::new(false));
  let seen = Arc::clone(&dialed);
  let spy_task = tokio::spawn(async move {
    if timeout(Duration::from_secs(2), spy.accept()).await.is_ok() {
      seen.store(true, Ordering::Relaxed);
    }
  });
  let state = state_with(
    &format!("redis://app:{FAKE}@localhost:{port}/0"),
    &format!("redis://app:{VALUE}@localhost:{port}/0"),
    &ca,
  );
  let snapshot = state.snapshot();
  let (guest, _peer) = duplex(64);
  serve_connect_stream(guest, &state, &snapshot, "localhost", port, &[0x16, 0x03, 0x01])
    .await
    .expect("cleartext redis with a tls record still serves");
  let _ = timeout(Duration::from_secs(2), spy_task).await;
  assert!(dialed.load(Ordering::Relaxed), "cleartext redis tls record did not dial");
}

#[test]
fn a_malformed_rule_fails_the_proxy_naming_its_label() {
  install_crypto_provider();
  let ca = CertAuthority::generate().unwrap();
  let resolved = resolve(
    &cfg_with_db("redis://app@localhost:6379/0", &format!("redis://app:{VALUE}@localhost:6379/0")),
    Redis.schemes(),
  )
  .unwrap();
  let err = ProxyState::new(resolved, &ca, PROTOCOLS).unwrap_err().to_string();
  assert_eq!(
    err,
    "rule `t`: fake connection string: the password is required — a string with no credential maps nothing"
  );
  assert!(!err.contains(VALUE), "{err}");
}
