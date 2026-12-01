//! Fixtures for the end-to-end tests: one connection-string rule, the proxy
//! state serving [`crate::PROTOCOLS`], the explicit listener, and a CONNECT
//! tunnel through it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::from_utf8;
use std::sync::Arc;

use arkham_config::{AppConfig, GuestTlsMode, HostTlsCfg, IfMissing, Origin, ProxyCfg, RuleCfg, SandboxDecoys, WorkspaceCfg, resolve};
use arkham_pki::{CertAuthority, install_crypto_provider};
use arkham_proxy::{ProxyState, bind_explicit, serve};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::{ClientConfig, RootCertStore};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::PROTOCOLS;

/// One connection-string rule labelled `t` with env `DATABASE_URL`: the
/// stated fake string plus the secret-source real string.
pub(crate) fn cfg_with_db(fake: &str, real: &str) -> AppConfig {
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
      origin: Origin::Declared {
        file: PathBuf::from("/fixture/arkham.toml"),
        loaded_by: vec![PathBuf::from("/fixture")],
      },
    },
  );
  AppConfig {
    proxy: ProxyCfg {
      listen: "127.0.0.1:8080".parse().unwrap(),
      handoff_socket: None,
      handoff_uid: None,
      ca_file: None,
      state_dir: None,
      root_certs: Vec::new(),
      handshake_timeout_secs: 10,
      resolve: BTreeMap::new(),
      ssh_host_key: None,
      ssh_known_hosts: None,
    },
    workspace: WorkspaceCfg::default(),
    rules,
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  }
}

/// The rule's `tls` row keyed by its env: `guest_tls_mode = "mtls"`.
pub(crate) fn with_guest_mtls(mut cfg: AppConfig) -> AppConfig {
  cfg.rules.get_mut("t").unwrap().tls.insert(
    "DATABASE_URL".into(),
    HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls_mode: GuestTlsMode::Mtls,
      guest_cert: None,
      guest_key: None,
    },
  );
  cfg
}

/// Proxy state for `cfg`, resolved and parsed exactly as serve does. It
/// registers no project, so its state directory is only read.
pub(crate) fn state_with(cfg: &AppConfig, ca: &CertAuthority) -> Arc<ProxyState> {
  install_crypto_provider();
  let claimed: Vec<&str> = PROTOCOLS.iter().flat_map(|protocol| protocol.schemes().iter().copied()).collect();
  let mut resolved = resolve(cfg, &claimed, &mut SandboxDecoys::new("/fixture".into())).unwrap();
  let state_dir = tempfile::tempdir().unwrap();
  resolved.proxy.state_dir = Some(state_dir.path().to_path_buf());
  Arc::new(ProxyState::new(resolved, ca, PROTOCOLS).unwrap())
}

/// Serve the explicit listener on an ephemeral port.
pub(crate) async fn run_proxy_with(state: Arc<ProxyState>) -> (SocketAddr, JoinHandle<()>) {
  let listener = bind_explicit("127.0.0.1:0".parse().unwrap()).await.unwrap();
  let addr = listener.local_addr().unwrap();
  let handle = tokio::spawn(async move { serve(listener, state).await });
  (addr, handle)
}

/// CONNECT `localhost:stub_port` through the explicit listener.
pub(crate) async fn connect_through_proxy(proxy_addr: SocketAddr, stub_port: u16) -> TcpStream {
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

/// Guest client config trusting the arkham CA.
pub(crate) fn trusting(ca: &CertAuthority) -> ClientConfig {
  let mut roots = RootCertStore::empty();
  roots.add(ca.cert_der().clone()).unwrap();
  ClientConfig::builder_with_provider(arkham_pki::crypto_provider())
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth()
}

/// PEM-armor one DER blob.
pub(crate) fn pem(label: &str, der: &[u8]) -> String {
  let body = STANDARD.encode(der);
  let lines: Vec<&str> = body.as_bytes().chunks(64).map(|line| from_utf8(line).unwrap()).collect();
  format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}
