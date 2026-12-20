//! Guest AUTH and PING go through the `redis` crate on cleartext, TLS, and a
//! no-SNI `ClientHello`, through the whole proxy. The guest holds the decoy.
//! The in-process stub records the upstream AUTH.

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arkham_config::{SandboxDecoys, resolve};
use arkham_pki::{CertAuthority, install_crypto_provider};
use arkham_proxy::{ProxyState, serve_connect_stream, serve_transparent_stream};
use arkham_redis::Redis;
use arkham_transport::Protocol as _;
use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands as _, AsyncConnectionConfig, RedisConnectionInfo, cmd};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, duplex};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::PROTOCOLS;
use crate::support::{cfg_with_db, connect_through_proxy, run_proxy_with, state_with, trusting};

const FAKE: &str = "arkham_fake_redis_pass"; // betterleaks:allow
const VALUE: &str = "arkham_real_redis_pass_01"; // betterleaks:allow

/// Serve one redis connection: AUTH then PING, recording every byte.
async fn serve_redis<S>(mut conn: S, seen: Arc<Mutex<Vec<u8>>>)
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let expected = cmd("AUTH").arg(VALUE).get_packed_command();
  let mut buf = vec![0u8; expected.len()];
  conn.read_exact(&mut buf).await.unwrap();
  seen.lock().unwrap_or_else(PoisonError::into_inner).clone_from(&buf);
  assert_eq!(buf, expected, "upstream must see the real, reframed AUTH");
  conn.write_all(b"+OK\r\n").await.unwrap();
  let ping = cmd("PING").get_packed_command();
  let mut got = vec![0u8; ping.len()];
  conn.read_exact(&mut got).await.unwrap();
  assert_eq!(got, ping);
  conn.write_all(b"+PONG\r\n").await.unwrap();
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

#[tokio::test]
async fn redis_auth_swaps_over_cleartext() {
  let ca = CertAuthority::generate().unwrap();
  let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let stub_port = stub.local_addr().unwrap().port();
  let state = state_with(
    &cfg_with_db(
      &format!("redis://app:{FAKE}@localhost:{stub_port}/0"),
      &format!("redis://app:{VALUE}@localhost:{stub_port}/0"),
    ),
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
    &cfg_with_db(
      &format!("rediss://app:{FAKE}@localhost:{stub_port}/0"),
      &format!("rediss://app:{VALUE}@localhost:{stub_port}/0?sslrootcert={}", bundle.display()),
    ),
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
    &cfg_with_db(
      &format!("rediss://app:{FAKE}@localhost:{stub_port}/0"),
      &format!("rediss://app:{VALUE}@localhost:{stub_port}/0?sslrootcert={}", bundle.display()),
    ),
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
  let addr = spy.local_addr().unwrap();
  let port = addr.port();
  let dialed = Arc::new(AtomicBool::new(false));
  let seen = Arc::clone(&dialed);
  let spy_task = tokio::spawn(async move {
    if timeout(Duration::from_secs(2), spy.accept()).await.is_ok() {
      seen.store(true, Ordering::Relaxed);
    }
  });
  let mut cfg = cfg_with_db(
    &format!("redis://app:{FAKE}@localhost:{port}/0"),
    &format!("redis://app:{VALUE}@localhost:{port}/0"),
  );
  cfg.proxy.resolve.insert("localhost".into(), vec![addr.ip()]);
  let state = state_with(&cfg, &ca);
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
  let state_dir = tempfile::tempdir().unwrap();
  let mut resolved = resolve(
    &cfg_with_db("redis://app@localhost:6379/0", &format!("redis://app:{VALUE}@localhost:6379/0")),
    Redis.schemes(),
    &mut SandboxDecoys::new("/fixture".into()),
  )
  .unwrap();
  resolved.proxy.state_dir = Some(state_dir.path().to_path_buf());
  let err = ProxyState::new(resolved, &ca, PROTOCOLS).unwrap_err().to_string();
  assert_eq!(
    err,
    "rule `t`: fake connection string: the password is required — a string with no credential maps nothing"
  );
  assert!(!err.contains(VALUE), "{err}");
}
