//! What docs/engineering/requirements.md demands of a connection, one
//! behaviour per test, where a model replay stops at its first divergence.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use arkham_config::{
  AppConfig, FlowKind, HostTlsCfg, IfMissing, MintedRecord, MintedSource, OAuthFlow, Origin, ProxyCfg, RuleCfg, SandboxDecoys,
  WorkspaceCfg, resolve,
};
use arkham_fnox::{FnoxSource, Leases};
use arkham_test_support::IsolatedHome;
use rustls::RootCertStore;
use secrecy::{ExposeSecret as _, SecretString};
use tempfile::{TempDir, tempdir};
use test_context::test_context;
use tokio::io::duplex;
use tokio::spawn;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::timeout;

use super::fixture::*;
use super::vocab::proxy_cfg;
use crate::serve_captured_stream;

/// How long a test waits for something that must not happen.
const WAIT: Duration = Duration::from_secs(3);
/// How long one exchange may take.
const DEADLINE: Duration = Duration::from_secs(10);

const REAL_ONE: &str = "realvalue-one-0123456789abcdef";
const REAL_TWO: &str = "realvalue-two-0123456789abcdef";
const ISSUER_REAL: &str = "issuer-real-0123456789abcdef";
const LEASE_REAL: &str = "lease-real-0123456789abcdef";
/// A granted name no resolver answers (RFC 6761).
const UNRESOLVABLE: &str = "granted.invalid";

/// The certificate authorities of one test: arkham's, the upstream's (which
/// a rule trusts through a bundle), and one nobody trusts upstream.
struct World {
  ca: CertAuthority,
  upstream: CertAuthority,
  rogue: CertAuthority,
  bundle: PathBuf,
  dir: TempDir,
}

impl World {
  fn new() -> Self {
    install_crypto_provider();
    let dir = tempdir().unwrap();
    let upstream = CertAuthority::generate().unwrap();
    let bundle = dir.path().join("upstream-ca.pem");
    fs::write(&bundle, upstream.cert_pem()).unwrap();
    Self {
      ca: CertAuthority::generate().unwrap(),
      upstream,
      rogue: CertAuthority::generate().unwrap(),
      bundle,
      dir,
    }
  }

  /// A guest that trusts arkham's authority and `also`.
  fn guest(&self, also: &[&CertAuthority]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(self.ca.cert_der().clone()).unwrap();
    for anchor in also {
      roots.add(anchor.cert_der().clone()).unwrap();
    }
    TlsConnector::from(guest_client_config(roots, Alpn::Http1))
  }

  /// The rule a session gives a secret granted toward `localhost:port`.
  fn rule(&self, env: &str, value: &str, port: u16) -> RuleCfg {
    self.rule_at("localhost", env, value, port)
  }

  /// [`World::rule`] granted toward `host:port`.
  fn rule_at(&self, host: &str, env: &str, value: &str, port: u16) -> RuleCfg {
    let entry = format!("https://{host}:{port}");
    let cfg = HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: Some(self.bundle.clone().into()),
      guest_tls_mode: GuestTlsMode::Tls,
      guest_cert: None,
      guest_key: None,
    };
    RuleCfg {
      env: env.to_string(),
      value: Some(SecretString::from(value)),
      real: None,
      generated: false,
      fnox_key: None,
      allow: vec![entry.clone()],
      pattern: None,
      oauth2: None,
      registry: None,
      if_missing: IfMissing::default(),
      tls: [(entry, cfg)].into_iter().collect(),
      ssh: BTreeMap::new(),
      origin: Origin::Declared {
        file: self.dir.path().join("arkham.toml"),
        loaded_by: vec![self.dir.path().to_path_buf()],
      },
    }
  }

  /// A daemon's state with each configuration registered under its cgroup.
  /// Every state of one world keeps its registrations in one directory, as
  /// one daemon's restarts do.
  fn state(&self, registrations: Vec<(u64, ResolvedConfig)>) -> Arc<ProxyState> {
    self.state_leasing(registrations.into_iter().map(|(id, resolved)| (id, resolved, None)).collect())
  }

  /// [`World::state`] with the leases each project declares.
  fn state_leasing(&self, registrations: Vec<(u64, ResolvedConfig, Option<Leases>)>) -> Arc<ProxyState> {
    let base = ResolvedConfig {
      proxy: ProxyCfg {
        state_dir: Some(self.dir.path().join("state")),
        ..proxy_cfg()
      },
      grants: Vec::new(),
      connections: Vec::new(),
      plugins: Vec::new(),
    };
    let state = ProxyState::new(base, &self.ca, &[]).unwrap();
    for (id, resolved, leases) in registrations {
      let sandbox = state.store().sandbox(id);
      sandbox.create().unwrap();
      let project = sandbox.project(id);
      project.create().unwrap();
      state.register_project(&project, resolved, leases, &self.ca).unwrap();
    }
    Arc::new(state)
  }
}

/// A project's configuration as arkham's `resolve` builds it from its rules.
fn resolved(rules: Vec<RuleCfg>) -> ResolvedConfig {
  let app = AppConfig {
    proxy: proxy_cfg(),
    workspace: WorkspaceCfg::default(),
    rules: rules.into_iter().map(|rule| (rule.env.clone(), rule)).collect(),
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  };
  resolve(&app, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap()
}

/// The decoy the registration under `id` carries for the rule `label`.
fn decoy(state: &ProxyState, id: u64, label: &str) -> String {
  let (snapshot, _) = state.attributed(id);
  snapshot
    .config
    .grants
    .iter()
    .filter_map(Grant::credential)
    .find(|credential| credential.label == label)
    .map(|credential| credential.fake.clone())
    .expect("the registration carries the credential")
}

fn holds(bytes: &[u8], text: &str) -> bool {
  bytes.windows(text.len()).any(|window| window == text.as_bytes())
}

fn reply(body: &str) -> Vec<u8> {
  format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn token_reply(token: &str) -> Vec<u8> {
  let body = format!("{{\"access_token\":\"{token}\",\"token_type\":\"Bearer\"}}");
  format!(
    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

/// The `access_token` a token response carries.
fn access_token(response: &[u8]) -> String {
  let text = String::from_utf8_lossy(response);
  let start = text
    .find("\"access_token\":\"")
    .unwrap_or_else(|| panic!("no access_token in {}", response.escape_ascii()));
  text[start + 16..].split('"').next().unwrap_or_default().to_string()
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

/// One request with its whole `Content-Length` body.
async fn read_whole_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
  let mut buf = read_request(stream).await?;
  let end = buf.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
  let len = content_length(&buf[..end]);
  let mut chunk = [0u8; 4096];
  while buf.len() < end + len {
    let n = stream.read(&mut chunk).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&chunk[..n]);
  }
  Some(buf)
}

/// The `Content-Length` a head declares, zero when it declares none.
fn content_length(head: &[u8]) -> usize {
  String::from_utf8_lossy(head)
    .to_ascii_lowercase()
    .lines()
    .find_map(|line| line.strip_prefix("content-length:").map(|value| value.trim().to_string()))
    .and_then(|value| value.parse::<usize>().ok())
    .unwrap_or(0)
}

/// A cleartext HTTP server on 127.0.0.1. It sends every whole request it
/// reads on the channel and answers it with `answer`.
async fn plain_stub(answer: Vec<u8>) -> (u16, UnboundedReceiver<Vec<u8>>) {
  let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
  let bound = local_addr(&listener).port();
  let (requests, received) = unbounded_channel();
  spawn(async move {
    while let Ok((mut tcp, _)) = listener.accept().await {
      let requests = requests.clone();
      let answer = answer.clone();
      spawn(async move {
        while let Some(request) = read_whole_request(&mut tcp).await {
          if requests.send(request).is_err() || tcp.write_all(&answer).await.is_err() {
            return;
          }
        }
      });
    }
  });
  (bound, received)
}

/// A TLS server on `ip:port` (any port for 0) with a certificate for
/// `localhost` from `issuer`. It sends every request it reads on the channel
/// and answers it with `answer`.
async fn stub(ip: &str, port: u16, issuer: &CertAuthority, answer: Vec<u8>) -> (u16, UnboundedReceiver<Vec<u8>>) {
  stub_for("localhost", ip, port, issuer, answer).await
}

/// [`stub`] with a certificate for `name`.
async fn stub_for(name: &str, ip: &str, port: u16, issuer: &CertAuthority, answer: Vec<u8>) -> (u16, UnboundedReceiver<Vec<u8>>) {
  let cert = issuer.generate_domain_cert(name).unwrap();
  let acceptor = TlsAcceptor::from(Arc::new(stub_server_config(&cert.server_config, Alpn::Http1)));
  let listener = TcpListener::bind((ip, port)).await.unwrap();
  let bound = local_addr(&listener).port();
  let (requests, received) = unbounded_channel();
  spawn(async move {
    while let Ok((tcp, _)) = listener.accept().await {
      let acceptor = acceptor.clone();
      let requests = requests.clone();
      let answer = answer.clone();
      spawn(async move {
        let Ok(mut tls) = acceptor.accept(tcp).await else { return };
        while let Some(request) = read_request(&mut tls).await {
          if requests.send(request).is_err() || tls.write_all(&answer).await.is_err() {
            return;
          }
        }
      });
    }
  });
  (bound, received)
}

/// The next request a stub read, if one arrives in time.
async fn next(requests: &mut UnboundedReceiver<Vec<u8>>) -> Option<Vec<u8>> {
  timeout(WAIT, requests.recv()).await.ok().flatten()
}

/// What the guest read: the response head and its body, or what arrived
/// before the connection closed.
async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
  let mut buf = Vec::new();
  let mut chunk = [0u8; 4096];
  loop {
    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      let len = String::from_utf8_lossy(&buf[..end])
        .to_ascii_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("content-length:").map(|value| value.trim().to_string()))
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
      if buf.len() >= end + 4 + len {
        return buf;
      }
    }
    match timeout(DEADLINE, stream.read(&mut chunk)).await {
      Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
      _ => return buf,
    }
  }
}

/// The agent of cgroup `id` dials `dial:port` for `localhost`, as capture
/// delivers it, and sends `request`. `None` when its handshake fails.
async fn exchange(state: &Arc<ProxyState>, id: u64, dial: &str, port: u16, guest: &TlsConnector, request: &str) -> Option<Vec<u8>> {
  exchange_as(state, id, "localhost", dial, port, guest, request).await
}

/// [`exchange`] for the server name `name`.
async fn exchange_as(
  state: &Arc<ProxyState>,
  id: u64,
  name: &str,
  dial: &str,
  port: u16,
  guest: &TlsConnector,
  request: &str,
) -> Option<Vec<u8>> {
  let (guest_io, proxy_io) = duplex(64 * 1024);
  let served = Arc::clone(state);
  let dial = dial.to_string();
  let raw_host = name.to_string();
  let task = spawn(async move {
    let _ = serve_captured_stream(proxy_io, &served, id, &dial, port, &raw_host).await;
  });
  let name = ServerName::try_from(name.to_string()).unwrap();
  let Ok(Ok(mut tls)) = timeout(DEADLINE, guest.connect(name, guest_io)).await else {
    task.abort();
    return None;
  };
  let got = match tls.write_all(request.as_bytes()).await {
    Ok(()) => Some(read_response(&mut tls).await),
    Err(_) => None,
  };
  task.abort();
  got
}

/// The agent of cgroup `id` dials `127.0.0.1:port` in cleartext, as capture
/// delivers it, and sends `request`.
async fn exchange_plain(state: &Arc<ProxyState>, id: u64, port: u16, request: &str) -> Option<Vec<u8>> {
  let (mut guest_io, proxy_io) = duplex(64 * 1024);
  let served = Arc::clone(state);
  let task = spawn(async move {
    let _ = serve_captured_stream(proxy_io, &served, id, "127.0.0.1", port, "127.0.0.1").await;
  });
  let got = match guest_io.write_all(request.as_bytes()).await {
    Ok(()) => Some(read_response(&mut guest_io).await),
    Err(_) => None,
  };
  task.abort();
  got
}

/// The rule a session gives a secret granted toward `http://127.0.0.1:port`.
fn plain_rule(env: &str, value: &str, port: u16) -> RuleCfg {
  RuleCfg {
    env: env.to_string(),
    value: Some(SecretString::from(value)),
    real: None,
    generated: false,
    fnox_key: None,
    allow: vec![format!("http://127.0.0.1:{port}")],
    pattern: None,
    oauth2: None,
    registry: None,
    if_missing: IfMissing::default(),
    tls: BTreeMap::new(),
    ssh: BTreeMap::new(),
    origin: Origin::Declared {
      file: PathBuf::from("/fixture/arkham.toml"),
      loaded_by: vec![PathBuf::from("/fixture")],
    },
  }
}

fn bearer(path: &str, token: &str) -> String {
  format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n")
}

const PLAIN: &str = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

#[tokio::test]
async fn upstream_that_fails_verification_fails_the_agents_handshake() {
  let world = World::new();
  let (port, mut requests) = stub("127.0.0.1", 0, &world.rogue, reply("")).await;
  let state = world.state(vec![(11, resolved(vec![world.rule("ONE", REAL_ONE, port)]))]);
  let fake = decoy(&state, 11, "ONE");
  let guest = world.guest(&[&world.rogue]);
  let response = exchange(&state, 11, "127.0.0.1", port, &guest, &bearer("/", &fake)).await;
  let request = next(&mut requests).await;
  assert!(
    request.is_none(),
    "the server whose certificate fails verification received {:?}",
    request.map(|got| got.escape_ascii().to_string())
  );
  assert!(
    response.is_none(),
    "the agent's handshake completed against an upstream that failed verification: {:?}",
    response.map(|got| got.escape_ascii().to_string())
  );
}

#[tokio::test]
async fn real_value_goes_to_arkhams_resolution_not_the_dialled_address() {
  let world = World::new();
  let (port, _honest) = stub("127.0.0.1", 0, &world.upstream, reply("")).await;
  let (_, mut dialled) = stub("127.0.0.2", port, &world.upstream, reply("")).await;
  let state = world.state(vec![(11, resolved(vec![world.rule("ONE", REAL_ONE, port)]))]);
  let fake = decoy(&state, 11, "ONE");
  let guest = world.guest(&[]);
  let _ = exchange(&state, 11, "127.0.0.2", port, &guest, &bearer("/", &fake)).await;
  let request = next(&mut dialled).await;
  assert!(
    !request.as_deref().is_some_and(|got| holds(got, REAL_ONE)),
    "the address the agent dialled received the real value"
  );
}

#[tokio::test]
async fn ungranted_tls_response_is_redacted() {
  let world = World::new();
  let (port, _requests) = stub("127.0.0.1", 0, &world.upstream, reply(REAL_ONE)).await;
  let state = world.state(vec![(11, resolved(vec![world.rule("ONE", REAL_ONE, 1)]))]);
  let guest = world.guest(&[&world.upstream]);
  let response = exchange(&state, 11, "127.0.0.1", port, &guest, PLAIN).await.unwrap_or_default();
  assert!(
    !holds(&response, REAL_ONE),
    "the agent received the real value from a host no grant names: {}",
    response.escape_ascii()
  );
}

#[tokio::test]
async fn real_of_a_secret_granted_to_another_host_is_redacted() {
  let world = World::new();
  let (port, _requests) = stub("127.0.0.1", 0, &world.upstream, reply(REAL_TWO)).await;
  let rules = vec![world.rule("ONE", REAL_ONE, port), world.rule("TWO", REAL_TWO, 1)];
  let state = world.state(vec![(11, resolved(rules))]);
  let fake_two = decoy(&state, 11, "TWO");
  let guest = world.guest(&[]);
  let response = exchange(&state, 11, "127.0.0.1", port, &guest, PLAIN).await.unwrap_or_default();
  assert!(
    !holds(&response, REAL_TWO) && holds(&response, &fake_two),
    "the agent did not receive the decoy in place of the real value: {}",
    response.escape_ascii()
  );
}

#[tokio::test]
async fn real_of_a_secret_with_no_hosts_is_redacted() {
  let world = World::new();
  let (port, _requests) = stub("127.0.0.1", 0, &world.upstream, reply(REAL_TWO)).await;
  let mut hostless = world.rule("TWO", REAL_TWO, 1);
  hostless.allow.clear();
  hostless.tls.clear();
  let state = world.state(vec![(11, resolved(vec![world.rule("ONE", REAL_ONE, port), hostless]))]);
  let fake_two = decoy(&state, 11, "TWO");
  let guest = world.guest(&[]);
  let response = exchange(&state, 11, "127.0.0.1", port, &guest, PLAIN).await.unwrap_or_default();
  assert!(
    !holds(&response, REAL_TWO) && holds(&response, &fake_two),
    "the agent did not receive the decoy in place of a hostless secret's real value: {}",
    response.escape_ascii()
  );
}

#[tokio::test]
async fn managed_real_with_no_pair_in_the_project_never_reaches_the_agent() {
  let world = World::new();
  let (port, _requests) = stub("127.0.0.1", 0, &world.upstream, reply(REAL_TWO)).await;
  let state = world.state(vec![
    (11, resolved(vec![world.rule("ONE", REAL_ONE, port)])),
    (12, resolved(vec![world.rule("TWO", REAL_TWO, 1)])),
  ]);
  let guest = world.guest(&[]);
  let response = exchange(&state, 11, "127.0.0.1", port, &guest, PLAIN).await.unwrap_or_default();
  let fake_two = decoy(&state, 12, "TWO");
  assert!(
    !holds(&response, REAL_TWO) && holds(&response, &fake_two),
    "the agent did not receive the other project's decoy in place of its real value: {}",
    response.escape_ascii()
  );
}

#[tokio::test]
async fn decoy_from_one_sandbox_is_not_honoured_in_another() {
  let world = World::new();
  let (port, mut requests) = stub("127.0.0.1", 0, &world.upstream, reply("")).await;
  let rules = || vec![world.rule("ONE", REAL_ONE, port)];
  let state = world.state(vec![(11, resolved(rules())), (21, resolved(rules()))]);
  let first_sandbox = decoy(&state, 11, "ONE");
  let guest = world.guest(&[]);
  let _ = exchange(&state, 21, "127.0.0.1", port, &guest, &bearer("/", &first_sandbox)).await;
  let request = next(&mut requests).await;
  assert!(
    !request.as_deref().is_some_and(|got| holds(got, REAL_ONE)),
    "a decoy issued in one sandbox was honoured in another"
  );
}

/// The leases a project declares in its `fnox.toml`: one client-credentials
/// lease issued at `http://127.0.0.1:{issuer}/token`. The project directory
/// lives as long as the leases do.
async fn issuer_leases(issuer: u16) -> (TempDir, Leases) {
  let project = tempdir().unwrap();
  fs::write(
    project.path().join("fnox.toml"),
    format!(
      "[secrets]\nOAUTH2_CLIENT_SECRET = {{ default = \"{ISSUER_REAL}\" }}\n\n[leases.issuer]\ntype = \"oauth2-client-credentials\"\ntoken_url = \"http://127.0.0.1:{issuer}/token\"\nclient_id = \"agent\"\nenv_var = \"ISSUER_TOKEN\"\nauth_method = \"post\"\n"
    ),
  )
  .unwrap();
  let fnox = FnoxSource::open_from(project.path())
    .unwrap()
    .expect("the project has a fnox config");
  let leases = fnox.leases(project.path()).await.unwrap();
  (project, leases)
}

/// The agent's token request for the issuer lease, with the decoy client
/// secret `fake`.
fn token_request(issuer: u16, fake: &str) -> String {
  let form = format!("grant_type=client_credentials&client_id=agent&client_secret={fake}");
  format!(
    "POST /token HTTP/1.1\r\nHost: 127.0.0.1:{issuer}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
    form.len()
  )
}

#[test_context(IsolatedHome)]
#[tokio::test]
async fn minted_lease_value_is_written_only_toward_the_lease_host(_home: &mut IsolatedHome) {
  let world = World::new();
  let (issuer, _issued) = plain_stub(token_reply(LEASE_REAL)).await;
  let (other, mut requests) = plain_stub(reply("")).await;
  let (_project, leases) = issuer_leases(issuer).await;
  let rules = vec![plain_rule("ISSUER", ISSUER_REAL, issuer), plain_rule("TWO", REAL_TWO, other)];
  let state = world.state_leasing(vec![(11, resolved(rules), Some(leases))]);
  let token = exchange_plain(&state, 11, issuer, &token_request(issuer, &decoy(&state, 11, "ISSUER")))
    .await
    .expect("the token request completes");
  let lease = access_token(&token);
  let _ = exchange_plain(
    &state,
    11,
    other,
    &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{other}\r\nAuthorization: Bearer {lease}\r\n\r\n"),
  )
  .await;
  let request = next(&mut requests).await.expect("the other granted host receives the request");
  assert!(
    holds(&request, &lease),
    "the lease's decoy was rewritten toward a host its grant does not name: {}",
    request.escape_ascii()
  );
}

#[tokio::test]
async fn a_retired_lease_cuts_another_projects_response() {
  use arkham_transport::LeaseSource;

  let world = World::new();
  let (port, mut requests) = plain_stub(reply(LEASE_REAL)).await;
  let state = world.state(vec![
    (11, resolved(vec![plain_rule("ISSUER", ISSUER_REAL, port)])),
    (12, resolved(vec![plain_rule("TWO", REAL_TWO, port)])),
  ]);
  let lease = LeaseSource {
    lease: "issuer".into(),
    field: "ISSUER_TOKEN".into(),
  };
  state.mint_for(11).mint_leased("ISSUER", lease, LEASE_REAL, 60).unwrap();
  state.unregister_project(&state.store().sandbox(11).project(11)).unwrap();

  let (mut guest, proxy) = duplex(64 * 1024);
  let served = Arc::clone(&state);
  let task = spawn(async move { serve_captured_stream(proxy, &served, 12, "127.0.0.1", port, "127.0.0.1").await });
  let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
  guest.write_all(request.as_bytes()).await.unwrap();
  assert!(next(&mut requests).await.is_some(), "the upstream must receive the request");
  let mut response = Vec::new();
  timeout(WAIT, guest.read_to_end(&mut response))
    .await
    .expect("the proxy closes the flow")
    .unwrap();
  assert!(response.is_empty() || response.ends_with(b"\r\n\r\n"));
  task.await.unwrap().unwrap();
}

#[test_context(IsolatedHome)]
#[tokio::test]
async fn lease_obtained_in_one_project_is_not_honoured_in_another_project(_home: &mut IsolatedHome) {
  let world = World::new();
  let (issuer, mut requests) = plain_stub(token_reply(LEASE_REAL)).await;
  let (_first, first) = issuer_leases(issuer).await;
  let (_second, second) = issuer_leases(issuer).await;
  let rules = || vec![plain_rule("ISSUER", ISSUER_REAL, issuer)];
  let state = world.state_leasing(vec![(11, resolved(rules()), Some(first)), (12, resolved(rules()), Some(second))]);
  let token = exchange_plain(&state, 11, issuer, &token_request(issuer, &decoy(&state, 11, "ISSUER")))
    .await
    .expect("the token request completes");
  let lease = access_token(&token);
  while let Ok(Some(_)) = timeout(Duration::from_millis(100), requests.recv()).await {}
  let _ = exchange_plain(
    &state,
    12,
    issuer,
    &format!("GET /use HTTP/1.1\r\nHost: 127.0.0.1:{issuer}\r\nAuthorization: Bearer {lease}\r\n\r\n"),
  )
  .await;
  let request = next(&mut requests).await.expect("the granted host receives the request");
  assert!(
    holds(&request, &lease) && !holds(&request, LEASE_REAL),
    "another project's lease was honoured: {}",
    request.escape_ascii()
  );
}

#[tokio::test]
async fn granted_host_arkham_cannot_resolve_is_forwarded_unchanged() {
  let world = World::new();
  let (port, mut requests) = stub_for(UNRESOLVABLE, "127.0.0.1", 0, &world.upstream, reply("")).await;
  let state = world.state(vec![(11, resolved(vec![world.rule_at(UNRESOLVABLE, "ONE", REAL_ONE, port)]))]);
  let fake = decoy(&state, 11, "ONE");
  let guest = world.guest(&[]);
  let _ = exchange_as(&state, 11, UNRESOLVABLE, "127.0.0.1", port, &guest, &bearer("/", &fake)).await;
  let request = next(&mut requests).await;
  assert!(
    request.as_deref().is_some_and(|got| holds(got, &fake) && !holds(got, REAL_ONE)),
    "the dialled server did not receive the request unchanged, decoy and all: {:?}",
    request.map(|got| got.escape_ascii().to_string())
  );
}

#[test_context(IsolatedHome)]
#[tokio::test]
async fn token_request_for_a_declared_lease_is_answered_with_a_decoy(_home: &mut IsolatedHome) {
  let world = World::new();
  let (issuer, mut requests) = plain_stub(token_reply(LEASE_REAL)).await;
  let (_project, leases) = issuer_leases(issuer).await;
  let state = world.state_leasing(vec![(11, resolved(vec![plain_rule("ISSUER", ISSUER_REAL, issuer)]), Some(leases))]);
  let fake = decoy(&state, 11, "ISSUER");
  let token = exchange_plain(&state, 11, issuer, &token_request(issuer, &fake))
    .await
    .expect("the token request completes");
  let lease = access_token(&token);
  assert!(
    lease != LEASE_REAL && !holds(&token, LEASE_REAL),
    "the agent received the issued value: {}",
    token.escape_ascii()
  );
  let obtained = next(&mut requests).await.expect("fnox obtains the lease from the issuer");
  assert!(
    holds(&obtained, ISSUER_REAL) && !holds(&obtained, &fake),
    "the issuer did not receive fnox's own request: {}",
    obtained.escape_ascii()
  );
  let forwarded = next(&mut requests).await;
  assert!(
    forwarded.is_none(),
    "the agent's token request went upstream: {:?}",
    forwarded.map(|got| got.escape_ascii().to_string())
  );
  let _ = exchange_plain(
    &state,
    11,
    issuer,
    &format!("GET /use HTTP/1.1\r\nHost: 127.0.0.1:{issuer}\r\nAuthorization: Bearer {lease}\r\n\r\n"),
  )
  .await;
  let used = next(&mut requests).await.expect("the granted host receives the request");
  assert!(
    holds(&used, LEASE_REAL),
    "the lease's decoy was not rewritten toward its host: {}",
    used.escape_ascii()
  );
}

#[test_context(IsolatedHome)]
#[tokio::test]
async fn agent_refresh_gets_decoys_and_the_rotated_refresh_token_is_kept_in_fnox(_home: &mut IsolatedHome) {
  const REFRESH_ONE: &str = "refresh-one-0123456789abcdef";
  const REFRESH_TWO: &str = "refresh-two-0123456789abcdef";
  const ACCESS_REAL: &str = "access-real-0123456789abcdef";
  let world = World::new();
  let body = format!("{{\"access_token\":\"{ACCESS_REAL}\",\"token_type\":\"Bearer\",\"refresh_token\":\"{REFRESH_TWO}\"}}");
  let reply = format!(
    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
    body.len()
  );
  let (issuer, mut requests) = plain_stub(reply.into_bytes()).await;
  let project = tempdir().unwrap();
  let fnox_file = project.path().join("fnox.toml");
  fs::write(
    &fnox_file,
    format!(
      "[providers.plain]\ntype = \"plain\"\n\n[secrets]\nISSUER_REFRESH = {{ provider = \"plain\", value = \"{REFRESH_ONE}\" }}\nISSUER_ACCESS = {{ provider = \"plain\", value = \"previous-access\" }}\n"
    ),
  )
  .unwrap();
  let fnox = FnoxSource::open_from(project.path())
    .unwrap()
    .expect("the project has a fnox config");
  let handle = fnox.leases(project.path()).await.unwrap();
  let mut rule = plain_rule("ISSUER_REFRESH", REFRESH_ONE, issuer);
  rule.oauth2 = Some(refresh_flow(issuer));
  let state = world.state_leasing(vec![(11, resolved(vec![rule]), Some(handle))]);
  let decoy = decoy(&state, 11, "ISSUER_REFRESH");
  let refresh = |token: &str| {
    let form = format!("grant_type=refresh_token&client_id=agent&refresh_token={token}");
    format!(
      "POST /token HTTP/1.1\r\nHost: 127.0.0.1:{issuer}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
      form.len()
    )
  };
  let token = exchange_plain(&state, 11, issuer, &refresh(&decoy))
    .await
    .expect("the refresh completes");
  let sent = next(&mut requests).await.expect("the issuer receives the agent's refresh");
  assert!(
    holds(&sent, REFRESH_ONE) && !holds(&sent, &decoy),
    "the issuer did not receive the real refresh token: {}",
    sent.escape_ascii()
  );
  assert!(
    !holds(&token, ACCESS_REAL) && !holds(&token, REFRESH_TWO),
    "the agent received an issued value: {}",
    token.escape_ascii()
  );
  assert!(
    holds(&token, &format!("\"refresh_token\":\"{decoy}\"")),
    "the rotated refresh token did not keep the decoy the agent holds: {}",
    token.escape_ascii()
  );
  let refreshed = FnoxSource::open_from(project.path())
    .unwrap()
    .unwrap()
    .leases(project.path())
    .await
    .unwrap();
  assert_eq!(
    refreshed.stored_secret("ISSUER_REFRESH").await.unwrap().unwrap().expose_secret(),
    REFRESH_TWO
  );
  assert_eq!(
    refreshed.stored_secret("ISSUER_ACCESS").await.unwrap().unwrap().expose_secret(),
    ACCESS_REAL
  );
  let _ = exchange_plain(&state, 11, issuer, &refresh(&decoy)).await;
  let sent = next(&mut requests).await.expect("the issuer receives the second refresh");
  assert!(
    holds(&sent, REFRESH_TWO),
    "the decoy did not swap to the rotated refresh token: {}",
    sent.escape_ascii()
  );
}

#[test_context(IsolatedHome)]
#[tokio::test]
async fn token_request_whose_refresh_token_cannot_be_kept_never_reaches_the_issuer(_home: &mut IsolatedHome) {
  const REFRESH_ONE: &str = "refresh-one-0123456789abcdef";
  let world = World::new();
  let (issuer, mut requests) = plain_stub(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}".to_vec()).await;
  let project = tempdir().unwrap();
  let values = project.path().join("secrets.env");
  fs::write(&values, format!("ISSUER_REFRESH={REFRESH_ONE}\n")).unwrap();
  fs::write(
    project.path().join("fnox.toml"),
    "[providers.file]\ntype = \"plain\"\nfile = \"secrets.env\"\nformat = \"env\"\n\n[secrets]\nISSUER_REFRESH = { provider = \"file\", value = \"ISSUER_REFRESH\" }\n",
  )
  .unwrap();
  let fnox = FnoxSource::open_from(project.path())
    .unwrap()
    .expect("the project has a fnox config");
  let handle = fnox.leases(project.path()).await.unwrap();
  assert_eq!(
    handle.stored_secret("ISSUER_REFRESH").await.unwrap().unwrap().expose_secret(),
    REFRESH_ONE
  );
  let mut rule = plain_rule("ISSUER_REFRESH", REFRESH_ONE, issuer);
  rule.oauth2 = Some(refresh_flow(issuer));
  let state = world.state_leasing(vec![(11, resolved(vec![rule]), Some(handle))]);
  let decoy = decoy(&state, 11, "ISSUER_REFRESH");
  let form = format!("grant_type=refresh_token&client_id=agent&refresh_token={decoy}");
  let request = format!(
    "POST /token HTTP/1.1\r\nHost: 127.0.0.1:{issuer}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
    form.len()
  );
  let _ = exchange_plain(&state, 11, issuer, &request).await;
  let forwarded = next(&mut requests).await;
  assert!(
    forwarded.is_none(),
    "a refresh went to the issuer though its rotated token could not be kept: {:?}",
    forwarded.map(|got| got.escape_ascii().to_string())
  );
}

#[test_context(IsolatedHome)]
#[tokio::test]
async fn access_token_for_a_grant_with_no_access_key_is_refused(_home: &mut IsolatedHome) {
  let world = World::new();
  let (issuer, mut requests) = plain_stub(token_reply(LEASE_REAL)).await;
  let mut flow = refresh_flow(issuer);
  flow.rotates_refresh = false;
  flow.access_key = None;
  let mut rule = plain_rule("ISSUER", ISSUER_REAL, issuer);
  rule.oauth2 = Some(flow);
  let state = world.state(vec![(11, resolved(vec![rule]))]);
  let fake = decoy(&state, 11, "ISSUER");
  let response = exchange_plain(&state, 11, issuer, &token_request(issuer, &fake)).await;
  assert!(next(&mut requests).await.is_some(), "the issuer returned a token");
  assert!(response.is_none_or(|bytes| bytes.is_empty()), "no token response reaches the agent");
}

#[test_context(IsolatedHome)]
#[tokio::test]
async fn restart_resolves_minted_pairs_from_fnox_and_drops_dead_decoys(_home: &mut IsolatedHome) {
  let world = World::new();
  let (issuer, mut requests) = plain_stub(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}".to_vec()).await;
  let state = world.state(Vec::new());
  let entry = state.store().sandbox(11).project(11);
  entry.create().unwrap();
  let kept = MintedRecord {
    decoy: "kept-decoy-token".into(),
    label: "ISSUER".into(),
    source: MintedSource::Secret {
      key: "ISSUER_ACCESS".into(),
    },
  };
  let dead = MintedRecord {
    decoy: "dead-decoy-token".into(),
    label: "ISSUER".into(),
    source: MintedSource::Secret { key: "UNDECLARED".into() },
  };
  entry.write_minted(vec![kept.clone(), dead.clone()]).unwrap();
  drop(state);
  fs::write(
    world.dir.path().join("fnox.toml"),
    format!("[providers.plain]\ntype = \"plain\"\n\n[secrets]\nISSUER_ACCESS = {{ provider = \"plain\", value = \"{LEASE_REAL}\" }}\n"),
  )
  .unwrap();
  let leases = FnoxSource::open_from(world.dir.path())
    .unwrap()
    .unwrap()
    .leases(world.dir.path())
    .await
    .unwrap();
  let state = world.state(Vec::new());
  state
    .replace_projects(
      [(
        entry.clone(),
        resolved(vec![plain_rule("ISSUER", ISSUER_REAL, issuer)]),
        Some(leases),
      )],
      &world.ca,
    )
    .await
    .unwrap();
  assert_eq!(entry.minted().unwrap(), vec![kept.clone()]);
  for (decoy, upstream) in [(&kept.decoy, LEASE_REAL), (&dead.decoy, dead.decoy.as_str())] {
    let request = format!("GET /use HTTP/1.1\r\nHost: 127.0.0.1:{issuer}\r\nAuthorization: Bearer {decoy}\r\n\r\n");
    exchange_plain(&state, 11, issuer, &request).await.expect("request completes");
    let seen = next(&mut requests).await.expect("upstream receives request");
    assert!(holds(&seen, &format!("Bearer {upstream}")), "unexpected authentication at upstream");
  }
}

/// A rotating refresh flow whose token endpoint is the stub at `issuer`.
fn refresh_flow(issuer: u16) -> OAuthFlow {
  OAuthFlow {
    flow: FlowKind::Refresh,
    token_url: format!("http://127.0.0.1:{issuer}/token"),
    authorize_url: None,
    refresh_url: None,
    rotates_refresh: true,
    token_fields: Vec::new(),
    client_id: Some("agent".into()),
    client_secret: None,
    access_key: Some("ISSUER_ACCESS".into()),
    refresh_key: Some("ISSUER_REFRESH".into()),
    env: None,
  }
}

#[test]
fn registration_survives_the_daemon_restarting() {
  let world = World::new();
  let before = world.state(vec![(11, resolved(vec![world.rule("ONE", REAL_ONE, 1)]))]);
  drop(before);
  let after = world.state(Vec::new());
  assert!(
    after.attributed(11).1.is_some(),
    "a daemon that came back holds no registration of a sandbox that was running"
  );
}
