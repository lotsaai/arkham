//! Kubeconfig adapter for `file_rewrite`: a kubectl config file is a
//! differently structured form of the same information a rule holds, so the
//! adapter derives the grant from the file instead of asking the operator to
//! state it twice. Every derivable context maps. A non-current context that
//! cannot be derived is skipped. The file is the secret source, so a kube
//! entry stating `envs` is an error rather than a second source.
//!
//! Detection is structural: a YAML mapping with `kind: Config` and a
//! `clusters:` table takes the adapter path, everything else keeps the raw
//! byte-swap. The decoy twin keeps the server (transparent capture makes the
//! destination the identity) and swaps the trust and identity: arkham's CA
//! and a distinct decoy bearer per granted user. The guest presents no
//! client certificate.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::path::Path;

use arkham_config::{Decoys, EndpointScope, GuestTlsMode, HostPat, Origin, RewriteFormat, RuleCfg, SandboxDecoys, Scheme};
#[cfg(test)]
use arkham_pki::CertAuthority;
use arkham_pki::ClientCertificateIssuer;
use arkham_tool_config::context_label;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Request, Uri};
use kube_client::client::{AuthError, ConfigExt};
use kube_client::config::{AuthInfo, Kubeconfig};
use secrecy::{ExposeSecret, SecretString};
use serde_norway::{Mapping, Value, from_str};
use tower::{ServiceBuilder, ServiceExt};

use arkham_tool_config::{Decoy, DerivedRule, Error as ToolError, RewriteAdapted, decode, held_client_tls, origin, render_decoy};

/// Context tag of one kube user: bearer and client certificate.
pub const USER_TAG: &str = "kube-user";

/// Context tag of one kube cluster: CA blob.
const CLUSTER_TAG: &str = "kube-cluster";

/// Kubernetes configuration adaptation failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// Shared adapter failure.
  #[error(transparent)]
  Shared(#[from] arkham_tool_config::Error),
  /// Invalid YAML document.
  #[error("file rewrite `{}`: does not parse as YAML: {source}", file.display())]
  RewriteYaml {
    /// Rewrite source.
    file: std::path::PathBuf,
    /// Underlying parse failure.
    #[source]
    source: serde_norway::Error,
  },
}

/// Result of Kubernetes configuration adaptation.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
  /// Safe summary for the agent wrapper.
  #[must_use]
  pub fn registration_summary(&self) -> &'static str {
    match self {
      Self::Shared(source) => source.registration_summary(),
      Self::RewriteYaml { .. } => "configuration could not be read",
    }
  }
}

/// Map a kubeconfig onto its derived rules and decoy twin. Returns `None`
/// when the document is not a kubeconfig after all, leaving the caller on
/// the raw path. A credential whose value is a managed secret's real value
/// in the same scope carries that secret's decoy; any
/// other gets the decoy `decoys` holds for its own name.
///
/// # Errors
///
/// Returns an error when the document does not parse, names no usable
/// current context, states a non-HTTPS server, or carries no substitutable
/// credential.
pub async fn adapt(
  source: &Path,
  content: &[u8],
  ca: &dyn ClientCertificateIssuer,
  decoys: &mut SandboxDecoys,
  managed: &BTreeMap<&str, &Decoy>,
) -> Result<Option<RewriteAdapted>> {
  let text = String::from_utf8_lossy(content);
  let Some(config) = read_doc(source, &text)? else {
    return Ok(None);
  };
  let opened = open_all(&config, source).await?;
  let users = subjects(source, USER_TAG, opened.iter().map(|item| item.user.as_str()))?;
  let clusters = subjects(source, CLUSTER_TAG, opened.iter().map(|item| item.cluster.as_str()))?;
  let origin = origin(source)?;
  let table = decoys.table(&origin).map_err(|source| ToolError::Origin(Box::new(source)))?;
  let tokens = user_decoys(&opened, &users, table, managed);
  let rules = render(source, &origin, &opened, &users, &clusters)?;
  let decoy = decoy_doc(&text, source, ca, &tokens, table)?;
  Ok(Some(RewriteAdapted {
    rules,
    decoy,
    decoy_files: Vec::new(),
  }))
}

type ClientPair = (Vec<u8>, Vec<u8>);

struct Opened {
  user: String,
  cluster: String,
  server: String,
  token: Option<String>,
  pair: Option<ClientPair>,
  ca: Option<Vec<u8>>,
}

fn read_doc(file: &Path, text: &str) -> Result<Option<Kubeconfig>> {
  let doc: Kubeconfig = from_str(text).map_err(|source| Error::RewriteYaml {
    file: file.to_path_buf(),
    source,
  })?;
  if doc.kind.as_deref() != Some("Config") {
    return Ok(None);
  }
  Ok(Some(doc))
}

async fn open_all(config: &Kubeconfig, file: &Path) -> Result<Vec<Opened>> {
  let current = config
    .current_context
    .as_deref()
    .filter(|name| !name.is_empty())
    .ok_or_else(|| invalid(file, "missing `current-context`"))?;
  if !config.contexts.iter().any(|entry| entry.name == current) {
    return Err(invalid(file, format!("unknown context `{current}`")));
  }
  let mut opened = Vec::new();
  for entry in &config.contexts {
    match open_one(entry, config, file).await {
      Ok(item) => opened.push(item),
      Err(err) if entry.name == current => return Err(err),
      Err(err) => tracing::warn!(context = %entry.name, %err, "kube context skipped"),
    }
  }
  Ok(opened)
}

async fn open_one(entry: &kube_client::config::NamedContext, config: &Kubeconfig, file: &Path) -> Result<Opened> {
  let Some(spec) = &entry.context else {
    return Err(invalid(file, format!("context `{}` names no `cluster` or no `user`", entry.name)));
  };
  let Some(user_name) = spec.user.as_deref().filter(|user| !user.is_empty()) else {
    return Err(invalid(file, format!("context `{}` names no `cluster` or no `user`", entry.name)));
  };
  if spec.cluster.is_empty() {
    return Err(invalid(file, format!("context `{}` names no `cluster` or no `user`", entry.name)));
  }
  let Some(cluster) = config.clusters.iter().find(|item| item.name == spec.cluster) else {
    return Err(invalid(file, format!("unknown cluster `{}`", spec.cluster)));
  };
  let Some(body) = &cluster.cluster else {
    return Err(invalid(file, format!("cluster `{}` states no `server`", cluster.name)));
  };
  let Some(server) = body.server.as_deref().filter(|server| !server.is_empty()) else {
    return Err(invalid(file, format!("cluster `{}` states no `server`", cluster.name)));
  };
  let scope = server_scope(file, server)?;
  if !matches!(scope.host, HostPat::Exact(_)) {
    return Err(invalid(file, format!("server `{server}` is not an exact host")));
  }
  let Some(named) = config.auth_infos.iter().find(|item| item.name == user_name) else {
    return Err(invalid(file, format!("unknown user `{user_name}`")));
  };
  let fallback = AuthInfo::default();
  let auth = named.auth_info.as_ref().unwrap_or(&fallback);
  if auth.client_certificate.is_some() || auth.client_key.is_some() || auth.token_file.is_some() || body.certificate_authority.is_some() {
    return Err(invalid(
      file,
      "uses file references; inline them first: `kubectl config view --flatten --minify`",
    ));
  }
  let (token, pair) = credential(auth, file, user_name).await?;
  let ca = decode(
    file,
    RewriteFormat::Kubeconfig,
    body.certificate_authority_data.as_deref(),
    "certificate-authority-data",
  )?;
  Ok(Opened {
    user: user_name.to_owned(),
    cluster: cluster.name.clone(),
    server: server.to_owned(),
    token,
    pair,
    ca,
  })
}

fn server_scope(file: &Path, server: &str) -> Result<EndpointScope> {
  let scope: EndpointScope = server
    .parse()
    .map_err(|detail| invalid(file, format!("server `{server}` is not an allow entry: {detail}")))?;
  if scope.scheme != Scheme::Https {
    return Err(invalid(
      file,
      format!("server `{server}` is plain HTTP: the API server is TLS-only"),
    ));
  }
  Ok(scope)
}

async fn credential(auth: &AuthInfo, file: &Path, user: &str) -> Result<(Option<String>, Option<ClientPair>)> {
  let token = auth
    .token
    .as_ref()
    .map(ExposeSecret::expose_secret)
    .filter(|token| !token.is_empty())
    .map(str::to_owned);
  let cert = decode(
    file,
    RewriteFormat::Kubeconfig,
    auth.client_certificate_data.as_deref(),
    "client-certificate-data",
  )?;
  let key = decode(
    file,
    RewriteFormat::Kubeconfig,
    auth.client_key_data.as_ref().map(ExposeSecret::expose_secret),
    "client-key-data",
  )?;
  let pair = match (cert, key) {
    (None, None) => None,
    (Some(cert), Some(key)) => Some((cert, key)),
    _ => return Err(invalid(file, format!("user `{user}` carries half of the client pair"))),
  };
  if token.is_none() && pair.is_none() && (auth.exec.is_some() || auth.auth_provider.is_some()) {
    return Ok((Some(plugin_bearer(auth, file).await?), None));
  }
  if token.is_none() && pair.is_none() {
    return Err(invalid(
      file,
      format!("user `{user}` carries neither `token` nor a client pair: nothing to substitute"),
    ));
  }
  Ok((token, pair))
}

async fn plugin_bearer(auth: &AuthInfo, file: &Path) -> Result<String> {
  let mut config = kube_client::Config::new(Uri::from_static("https://kubernetes.default.svc"));
  config.auth_info = auth.clone();
  let layer = ConfigExt::auth_layer(&config).map_err(|source| invalid(file, plugin_failure(auth, &source)))?;
  let Some(layer) = layer else {
    let detail = if auth.exec.is_some() {
      "exec credential plugin returned a client certificate"
    } else {
      "auth-provider did not produce a bearer token"
    };
    return Err(invalid(file, detail));
  };
  let service = ServiceBuilder::new().layer(layer).service(tower::service_fn(echo_authorization));
  let header = match service.oneshot(Request::new(kube_client::client::Body::empty())).await {
    Ok(response) => response.into_body(),
    Err(err) => return Err(invalid(file, plugin_failure(auth, err.as_ref()))),
  };
  let Some(header) = header else {
    return Err(invalid(file, "credential plugin produced no Authorization header"));
  };
  let Some(token) = header.strip_prefix("Bearer ") else {
    return Err(invalid(file, "credential plugin produced no bearer token"));
  };
  if token.is_empty() {
    return Err(invalid(file, "credential plugin produced no bearer token"));
  }
  Ok(token.to_owned())
}

/// The kube-client error is dropped because its `Display` includes plugin stdout and stderr.
fn plugin_failure(auth: &AuthInfo, err: &(dyn StdError + 'static)) -> String {
  let kind = if auth.auth_provider.is_some() { "auth-provider" } else { "exec" };
  match auth_class(err) {
    Some(class) => format!("credential plugin failed: {kind} {class}"),
    None => format!("credential plugin failed: {kind}"),
  }
}

fn auth_class(err: &(dyn StdError + 'static)) -> Option<String> {
  if let Some(auth) = err.downcast_ref::<AuthError>() {
    return Some(classify_auth(auth));
  }
  if let Some(kube_client::Error::Auth(auth)) = err.downcast_ref::<kube_client::Error>() {
    return Some(classify_auth(auth));
  }
  err.source().and_then(auth_class)
}

fn classify_auth(err: &AuthError) -> String {
  match err {
    AuthError::AuthExecRun { out, .. } => match out.status.code() {
      Some(code) => format!("exited {code}"),
      None => "exited without a status code".to_owned(),
    },
    AuthError::AuthExecParse(_) | AuthError::ParseTokenKey(_) => "output was not valid JSON".to_owned(),
    AuthError::AuthExecStart(_) => "could not start".to_owned(),
    AuthError::MissingCommand => "missing command".to_owned(),
    AuthError::ExecPluginFailed => "response had no status".to_owned(),
    AuthError::AuthExec(_) => "rejected".to_owned(),
    AuthError::ExecMissingClusterInfo => "missing cluster info".to_owned(),
    AuthError::MalformedTokenExpirationDate(_) => "malformed token expiration".to_owned(),
    AuthError::UnrefreshableTokenResponse => "non-refreshable token".to_owned(),
    AuthError::InvalidBasicAuth(_) => "invalid basic auth".to_owned(),
    AuthError::InvalidBearerToken(_) => "invalid bearer token".to_owned(),
    AuthError::AuthExecSerialize(_) => "could not serialize input".to_owned(),
    AuthError::ReadTokenFile(_, _) => "could not read token file".to_owned(),
    AuthError::NoValidNativeRootCA(_) => "no valid native root CA".to_owned(),
  }
}

async fn echo_authorization(
  request: Request<kube_client::client::Body>,
) -> std::result::Result<http::Response<Option<String>>, tower::BoxError> {
  let header = request
    .headers()
    .get(http::header::AUTHORIZATION)
    .and_then(|value| value.to_str().ok())
    .map(str::to_owned);
  Ok(http::Response::new(header))
}

/// One kube user or cluster and its grant label.
struct Subject {
  name: String,
  label: String,
}

impl Subject {
  fn env(&self) -> String {
    self.label.replace('-', "_").to_ascii_uppercase()
  }
}

fn subjects<'a>(file: &Path, tag: &str, names: impl Iterator<Item = &'a str>) -> Result<Vec<Subject>> {
  let mut seen = BTreeSet::new();
  names
    .filter(|name| seen.insert(*name))
    .map(|name| {
      Ok(Subject {
        name: name.to_string(),
        label: context_label(file, tag, name)?,
      })
    })
    .collect()
}

/// The decoy bearer of each granted user: the managed secret's decoy when
/// the user's credential is that secret, else its own from the table. A
/// shared decoy is stored under the user's name too, so the grant the
/// fragment resolves to carries it.
fn user_decoys(opened: &[Opened], users: &[Subject], decoys: &mut Decoys, managed: &BTreeMap<&str, &Decoy>) -> BTreeMap<String, String> {
  let mut tokens = BTreeMap::new();
  for id in users {
    let Some(first) = opened.iter().find(|item| item.user == id.name) else {
      continue;
    };
    let real = grant_value(first);
    let token = match managed.get(real.as_str()) {
      Some(decoy) if decoys.get(&decoy.env) == Some(decoy.value.as_str()) => {
        decoys.share(&id.env(), &decoy.value);
        decoy.value.clone()
      }
      _ => decoys.decoy(&id.env(), "", Some(real.len())),
    };
    tokens.insert(id.name.clone(), token);
  }
  tokens
}

fn grant_value(item: &Opened) -> String {
  if let Some(token) = &item.token {
    return token.clone();
  }
  let pem = item.pair.as_ref().map_or_default(|(cert, _)| cert.as_slice());
  single_line(&String::from_utf8_lossy(pem))
}

fn single_line(value: &str) -> String {
  value
    .chars()
    .filter(|ch| {
      let code = u32::from(*ch);
      code == 0x09 || (0x20..0x7f).contains(&code) || code >= 0x80
    })
    .collect::<String>()
    .trim()
    .to_owned()
}

/// One derived rule per user, holding its real token or client pair and
/// each cluster's CA in memory.
fn render(file: &Path, origin: &Origin, opened: &[Opened], users: &[Subject], clusters: &[Subject]) -> Result<Vec<(String, RuleCfg)>> {
  let mut rules = Vec::new();
  for id in users {
    let peers: Vec<&Opened> = opened.iter().filter(|item| item.user == id.name).collect();
    let Some(first) = peers.first() else {
      continue;
    };
    let mut base = held_client_tls(&id.label, first.pair.clone(), None);
    base.guest_tls_mode = GuestTlsMode::Tls;
    let mut allow = Vec::new();
    let mut tls = BTreeMap::new();
    for peer in &peers {
      if allow.iter().any(|url| url == &peer.server) {
        continue;
      }
      let Some(cluster_id) = clusters.iter().find(|cluster| cluster.name == peer.cluster) else {
        return Err(invalid(file, format!("cluster `{}` has no identity", peer.cluster)));
      };
      let mut entry = base.clone();
      entry.root_cert = held_client_tls(&cluster_id.label, None, peer.ca.clone()).root_cert;
      allow.push(peer.server.clone());
      tls.insert(peer.server.clone(), entry);
    }
    let rule = DerivedRule {
      env: id.env(),
      registry: false,
      allow,
      value: Some(SecretString::from(grant_value(first))),
      real: None,
      generated: false,
      if_missing: None,
      tls,
      ssh: BTreeMap::new(),
      origin: origin.clone(),
    };
    rules.push((id.label.clone(), rule.into()));
  }
  Ok(rules)
}

/// Edits the source YAML in place so unmodeled fields round-trip. An existing
/// `certificate-authority-data` becomes arkham's CA. A granted user gets a decoy
/// bearer; an ungranted token or password gets a placeholder from `table`.
fn decoy_doc(
  text: &str,
  source: &Path,
  ca: &dyn ClientCertificateIssuer,
  decoys: &BTreeMap<String, String>,
  table: &mut Decoys,
) -> Result<String> {
  let mut root: Value = from_str(text).map_err(|err| Error::RewriteYaml {
    file: source.to_path_buf(),
    source: err,
  })?;
  let guest_ca = Value::String(STANDARD.encode(ca.certificate_pem()));
  for cluster in entries_mut(&mut root, "clusters") {
    let Some(inner) = cluster
      .get_mut(Value::String("cluster".to_string()))
      .and_then(Value::as_mapping_mut)
    else {
      continue;
    };
    let ca_data = Value::String("certificate-authority-data".to_string());
    if inner.contains_key(&ca_data) {
      inner.insert(ca_data, guest_ca.clone());
    }
    inner.remove(Value::String("certificate-authority".to_string()));
  }
  for user in entries_mut(&mut root, "users") {
    let name = user
      .get(Value::String("name".to_string()))
      .and_then(Value::as_str)
      .unwrap_or_default()
      .to_string();
    let Some(inner) = user.get_mut(Value::String("user".to_string())).and_then(Value::as_mapping_mut) else {
      continue;
    };
    let user_env = name.to_uppercase().replace(['-', '.'], "_");
    // One placeholder per field, fitted to the length of the value it hides.
    let mut placeholder = |inner: &Mapping, field: &str| {
      let len = inner.get(Value::String(field.to_string())).and_then(Value::as_str).map(str::len);
      table.decoy(
        &format!("KUBE_{user_env}_{}", field.to_uppercase()),
        "",
        len.filter(|len| *len != 0),
      )
    };
    if let Some(decoy) = decoys.get(&name) {
      inner.insert(Value::String("token".to_string()), Value::String(decoy.clone()));
    } else if inner.contains_key(Value::String("token".to_string())) {
      let token = placeholder(inner, "token");
      inner.insert(Value::String("token".to_string()), Value::String(token));
    }
    inner.remove(Value::String("client-certificate-data".to_string()));
    inner.remove(Value::String("client-key-data".to_string()));
    inner.remove(Value::String("client-certificate".to_string()));
    inner.remove(Value::String("client-key".to_string()));
    inner.remove(Value::String("tokenFile".to_string()));
    inner.remove(Value::String("auth-provider".to_string()));
    if inner.contains_key(Value::String("password".to_string())) {
      let password = placeholder(inner, "password");
      inner.insert(Value::String("password".to_string()), Value::String(password));
    }
    inner.remove(Value::String("exec".to_string()));
  }
  Ok(render_decoy(&root)?)
}

/// The `key` list of `root` as mutable mappings; entries that are not
/// mappings contribute nothing.
fn entries_mut<'a>(root: &'a mut Value, key: &str) -> Vec<&'a mut Mapping> {
  root
    .as_mapping_mut()
    .and_then(|map| map.get_mut(Value::String(key.to_string())))
    .and_then(Value::as_sequence_mut)
    .map_or_else(Vec::new, |seq| seq.iter_mut().filter_map(Value::as_mapping_mut).collect())
}

fn invalid(file: &Path, detail: impl Into<String>) -> Error {
  arkham_tool_config::Error::RewriteInvalid {
    file: file.to_path_buf(),
    format: RewriteFormat::Kubeconfig,
    detail: detail.into(),
  }
  .into()
}

#[cfg(test)]
mod tests {
  use std::fs;
  #[cfg(unix)]
  use std::os::unix::fs::PermissionsExt as _;
  use std::sync::{Arc, Mutex};

  use super::*;
  use arkham_config::Material;

  const BEARER_DOC: &str = r"apiVersion: v1
kind: Config
current-context: k3s-local
contexts:
- name: k3s-local
  context: {cluster: k3s, user: admin}
clusters:
- name: k3s
  cluster: {server: https://10.0.0.1:6443, certificate-authority-data: Q0E=}
users:
- name: admin
  user: {token: k3s-token, client-certificate-data: Q0VSVA==, client-key-data: S0VZ}
";

  const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/kubeconfig");

  fn test_ca() -> CertAuthority {
    CertAuthority::generate().unwrap()
  }

  async fn adapt_doc(doc: &str) -> RewriteAdapted {
    adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect("adapt parses")
    .expect("bearer doc is a kubeconfig")
  }

  fn rules_of(adapted: &RewriteAdapted) -> BTreeMap<String, RuleCfg> {
    adapted.rules.iter().cloned().collect()
  }

  /// Whether `material` is held in memory under a name ending in `suffix`.
  fn held(material: Option<&Material>, suffix: &str) -> bool {
    matches!(material, Some(Material::Held(held)) if held.name().ends_with(suffix))
  }

  fn user_id(name: &str) -> Subject {
    Subject {
      name: name.to_string(),
      label: context_label(Path::new(SOURCE), USER_TAG, name).unwrap(),
    }
  }

  #[tokio::test]
  async fn foreign_content_is_not_a_kubeconfig() {
    let npmrc = "//registry.npmjs.org/:_authToken=secret";
    let err = adapt(
      Path::new(SOURCE),
      npmrc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect_err("plain text fails closed");
    assert!(err.to_string().contains("does not parse as YAML"), "{err}");
  }

  #[tokio::test]
  async fn label_comes_from_the_user_identity() {
    let label = user_id("admin").label;
    let adapted = adapt_doc(BEARER_DOC).await;
    assert!(rules_of(&adapted).contains_key(&label), "{:?}", adapted.rules);
  }

  #[tokio::test]
  async fn the_rule_holds_the_grant_in_memory() {
    let adapted = adapt_doc(BEARER_DOC).await;
    let rules = rules_of(&adapted);
    let rule = rules.get(&user_id("admin").label).expect("rule present");
    assert_eq!(rule.env, user_id("admin").env());
    assert_eq!(rule.allow, vec!["https://10.0.0.1:6443".to_string()]);
    assert_eq!(rule.registry, Some(false));
    assert!(rule.value.is_some(), "bearer token is the inline real value");
    let tls = rule.tls.get("https://10.0.0.1:6443").expect("tls keyed by the allow entry");
    assert!(held(tls.client_cert.as_ref(), ".client.crt"));
    assert!(held(tls.client_key.as_ref(), ".client.key"));
    assert!(held(tls.root_cert.as_ref(), ".ca.crt"));
    assert_eq!(tls.guest_tls_mode, GuestTlsMode::Tls);
    assert!(tls.guest_cert.is_none(), "the guest presents no client certificate");
  }

  #[tokio::test]
  async fn decoy_keeps_the_server_and_swaps_trust_identity_and_token() {
    let adapted = adapt_doc(BEARER_DOC).await;
    assert!(adapted.decoy.contains("server: https://10.0.0.1:6443"), "{}", adapted.decoy);
    assert!(
      !adapted.decoy.contains("k3s-token"),
      "no real credential survives: {}",
      adapted.decoy
    );
    assert!(!adapted.decoy.contains("Q0E="), "no real CA survives: {}", adapted.decoy);
    assert!(!adapted.decoy.contains("Q0VSVA=="), "no real pair survives: {}", adapted.decoy);
    assert!(adapted.decoy.contains("token: "), "decoy token present: {}", adapted.decoy);
    assert!(
      !adapted.decoy.contains("client-certificate-data:"),
      "guest carries no client certificate: {}",
      adapted.decoy
    );
    assert!(!adapted.decoy.contains("exec:"), "guest carries no exec plugin: {}", adapted.decoy);
    assert!(
      !adapted.decoy.contains("auth-provider:"),
      "guest carries no auth-provider: {}",
      adapted.decoy
    );
  }

  #[tokio::test]
  async fn decoy_round_trips_spec_fields_and_all_entries() {
    let doc = "apiVersion: v1
kind: Config
preferences: {colors: true}
current-context: k3s-local
contexts:
- name: k3s-local
  context: {cluster: k3s, user: admin, namespace: platform}
- name: staging
  context: {cluster: stg, user: stg-user, namespace: stg-ns}
clusters:
- name: k3s
  cluster: {server: https://10.0.0.1:6443, certificate-authority-data: Q0E=, tls-server-name: api.internal, insecure-skip-tls-verify: false}
- name: stg
  cluster: {server: https://10.1.0.1:6443, certificate-authority-data: Q1RFU1Q=}
users:
- name: admin
  user: {token: k3s-admin-token, client-certificate-data: Q0VSVA==, client-key-data: S0VZ, username: ivan, as: platform-sa}
- name: stg-user
  user: {token: stg-real-token}
";
    let adapted = adapt_doc(doc).await;
    let decoy = &adapted.decoy;
    assert!(decoy.contains("namespace: platform"), "{decoy}");
    assert!(decoy.contains("namespace: stg-ns"), "{decoy}");
    assert!(decoy.contains("tls-server-name: api.internal"), "{decoy}");
    assert!(decoy.contains("insecure-skip-tls-verify: false"), "{decoy}");
    assert!(decoy.contains("preferences"), "{decoy}");
    assert!(decoy.contains("server: https://10.1.0.1:6443"), "{decoy}");
    assert!(decoy.contains("username: ivan"), "{decoy}");
    assert!(decoy.contains("as: platform-sa"), "{decoy}");
    assert!(!decoy.contains("k3s-admin-token"), "no real token survives: {decoy}");
    assert!(!decoy.contains("stg-real-token"), "no real token survives in any user: {decoy}");
    assert!(
      !decoy.contains("Q0E=") && !decoy.contains("Q1RFU1Q="),
      "no real CA survives in any cluster: {decoy}"
    );
    assert!(!decoy.contains("Q0VSVA=="), "no real pair survives: {decoy}");
    assert_eq!(decoy.matches("token: ").count(), 2, "each user keeps a decoy token: {decoy}");
    assert!(
      !decoy.contains("client-certificate-data:"),
      "guest carries no client certificate: {decoy}"
    );
    assert!(!decoy.contains("exec:"), "{decoy}");
    assert!(!decoy.contains("auth-provider:"), "{decoy}");
    let rules = rules_of(&adapted);
    assert_eq!(rules.len(), 2, "each granted user is its own rule");
    for rule in rules.values() {
      for tls in rule.tls.values() {
        assert_eq!(tls.guest_tls_mode, GuestTlsMode::Tls);
        assert!(tls.guest_cert.is_none());
      }
    }
    let parsed: Value = from_str(decoy).unwrap();
    let tokens: Vec<&str> = parsed["users"]
      .as_sequence()
      .unwrap()
      .iter()
      .map(|user| user["user"]["token"].as_str().unwrap())
      .collect();
    assert_eq!(tokens.len(), 2);
    assert_ne!(tokens[0], tokens[1], "granted users do not share a decoy bearer");
  }

  #[tokio::test]
  async fn token_and_pair_users_both_take_plain_tls() {
    // Only unmasked fixture text is touched here, so the bearer value never
    // appears in this test.
    let token_doc = BEARER_DOC.replace(", client-certificate-data: Q0VSVA==, client-key-data: S0VZ", "");
    let token_rules = rules_of(&adapt_doc(&token_doc).await);
    let token_rule = token_rules.get(&user_id("admin").label).expect("rule present");
    let token_tls = token_rule.tls.get("https://10.0.0.1:6443").expect("tls keyed by the allow entry");
    assert_eq!(
      token_tls.guest_tls_mode,
      GuestTlsMode::Tls,
      "no client pair, so the proxy must not ask the guest for a client certificate"
    );
    let marker = "user: {";
    let fields_at = BEARER_DOC.find(marker).expect("user line") + marker.len();
    let pair_at = BEARER_DOC[fields_at..].find(", client-certificate-data").expect("pair fields") + fields_at + 2;
    let mut pair_doc = BEARER_DOC.to_string();
    pair_doc.replace_range(fields_at..pair_at, "");
    let pair_rules = rules_of(&adapt_doc(&pair_doc).await);
    let pair_rule = pair_rules.get(&user_id("admin").label).expect("rule present");
    let pair_tls = pair_rule.tls.get("https://10.0.0.1:6443").expect("tls keyed by the allow entry");
    assert_eq!(
      pair_tls.guest_tls_mode,
      GuestTlsMode::Tls,
      "pair users present a decoy bearer, not a client certificate"
    );
    assert!(pair_tls.client_cert.is_some(), "the host grant keeps the client certificate");
    assert!(pair_tls.guest_cert.is_none());
  }

  #[tokio::test]
  async fn cert_only_user_maps_to_an_identity_grant() {
    let doc = BEARER_DOC.replace(
      "user: {token: k3s-token, client-certificate-data: Q0VSVA==, client-key-data: S0VZ}",
      "user: {client-certificate-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUIKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=, client-key-data: S0VZ}",
    );
    let adapted = adapt_doc(&doc).await;
    assert!(
      adapted.decoy.contains("token: "),
      "cert users still get a decoy bearer: {}",
      adapted.decoy
    );
    assert!(!adapted.decoy.contains("client-certificate-data:"), "{}", adapted.decoy);
    let rules = rules_of(&adapted);
    let value = rules[&user_id("admin").label]
      .value
      .as_ref()
      .expect("identity grant still resolves");
    let text = value.expose_secret();
    assert!(!text.contains('\n') && !text.contains('\r'), "{text}");
    assert!(text.contains("BEGIN CERTIFICATE"), "{text}");
  }

  #[tokio::test]
  async fn file_refs_are_an_error() {
    let doc = BEARER_DOC.replace("certificate-authority-data: Q0E=", "certificate-authority: ca.crt");
    let err = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect_err("file refs fail closed");
    assert!(err.to_string().contains("inline them first"), "{err}");
  }

  fn exec_plugin(dir: &Path, unix: &str, windows: &str) -> String {
    let (name, script) = if cfg!(windows) {
      ("exec-plugin.cmd", windows)
    } else {
      ("exec-plugin.sh", unix)
    };
    let plugin = dir.join(name);
    fs::write(&plugin, script).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    format!("'{}'", plugin.to_string_lossy().replace('\'', "''"))
  }

  #[tokio::test(flavor = "multi_thread")]
  async fn exec_plugin_token_lands_in_the_host_grant() {
    let dir = tempfile::tempdir().unwrap();
    let reply = r#"{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"plugin-token"}}"#;
    let command = exec_plugin(
      dir.path(),
      &format!("#!/bin/sh\nprintf '%s\\n' '{reply}'\n"),
      &format!("@echo off\r\necho {reply}\r\n"),
    );
    let doc = format!(
      "apiVersion: v1\nkind: Config\ncurrent-context: k3s-local\ncontexts:\n- name: k3s-local\n  context: {{cluster: k3s, user: admin}}\nclusters:\n- name: k3s\n  cluster: {{server: https://10.0.0.1:6443}}\nusers:\n- name: admin\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: {command}\n      interactiveMode: Never\n",
    );
    let adapted = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .unwrap()
    .unwrap();
    let rules = rules_of(&adapted);
    let value = rules[&user_id("admin").label].value.as_ref().unwrap();
    assert_eq!(value.expose_secret(), "plugin-token");
    assert!(!adapted.decoy.contains("plugin-token"), "{}", adapted.decoy);
    assert!(adapted.decoy.contains("token: "), "{}", adapted.decoy);
    assert!(!adapted.decoy.contains("exec:"), "{}", adapted.decoy);
    assert_eq!(
      rules[&user_id("admin").label].tls.values().next().unwrap().guest_tls_mode,
      GuestTlsMode::Tls
    );
  }

  #[tokio::test(flavor = "multi_thread")]
  async fn exec_plugin_client_cert_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let reply = r#"{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"clientCertificateData":"Y2VydA==","clientKeyData":"a2V5"}}"#;
    let command = exec_plugin(
      dir.path(),
      &format!("#!/bin/sh\nprintf '%s\\n' '{reply}'\n"),
      &format!("@echo off\r\necho {reply}\r\n"),
    );
    let doc = format!(
      "apiVersion: v1\nkind: Config\ncurrent-context: k3s-local\ncontexts:\n- name: k3s-local\n  context: {{cluster: k3s, user: admin}}\nclusters:\n- name: k3s\n  cluster: {{server: https://10.0.0.1:6443}}\nusers:\n- name: admin\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: {command}\n      interactiveMode: Never\n",
    );
    let err = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("client certificate"), "{err}");
  }

  #[tokio::test(flavor = "current_thread")]
  async fn failed_exec_plugin_keeps_output_out_of_errors_and_logs() {
    const SECRET: &str = "arkham-fake-plugin-secret-9f3c";
    let dir = tempfile::tempdir().unwrap();
    let command = exec_plugin(
      dir.path(),
      include_str!("../fixtures/exec-plugin-fail.sh"),
      &format!("@echo off\r\necho {SECRET}\r\necho {SECRET} 1>&2\r\nexit /b 1\r\n"),
    );
    let doc = format!(
      "apiVersion: v1\nkind: Config\ncurrent-context: current\ncontexts:\n- name: skipped\n  context: {{cluster: skipped, user: skipped-user}}\n- name: current\n  context: {{cluster: current, user: current-user}}\nclusters:\n- name: skipped\n  cluster: {{server: https://10.0.0.2:6443}}\n- name: current\n  cluster: {{server: https://10.0.0.1:6443}}\nusers:\n- name: skipped-user\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: {command}\n      interactiveMode: Never\n- name: current-user\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: {command}\n      interactiveMode: Never\n",
    );
    let buf = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
      .with_writer(LogBuf(Arc::clone(&buf)))
      .with_ansi(false)
      .with_max_level(tracing::Level::WARN)
      .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let err = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect_err("failing exec plugin");
    drop(guard);
    let logged = String::from_utf8(std::mem::take(&mut *buf.lock().unwrap())).unwrap();
    assert!(logged.contains("skipped"), "skipped context was not logged: {logged}");
    let display = err.to_string();
    let debug = format!("{err:?}");
    let mut leaks = Vec::new();
    if display.contains(SECRET) {
      leaks.push("display");
    }
    if debug.contains(SECRET) {
      leaks.push("debug");
    }
    if logged.contains(SECRET) {
      leaks.push("logs");
    }
    assert!(
      leaks.is_empty(),
      "secret leaked via {leaks:?}\ndisplay={display}\ndebug={debug}\nlogs={logged}"
    );
    let classification = "credential plugin failed: exec exited 1";
    assert!(display.contains(classification), "{display}");
    assert!(logged.contains(classification), "{logged}");
  }

  #[tokio::test(flavor = "multi_thread")]
  async fn auth_provider_token_lands_in_the_host_grant() {
    let doc = BEARER_DOC.replace(
      "user: {token: k3s-token, client-certificate-data: Q0VSVA==, client-key-data: S0VZ}",
      "user: {auth-provider: {name: oidc, config: {id-token: provider-token}}}",
    );
    let adapted = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .unwrap()
    .unwrap();
    let rules = rules_of(&adapted);
    let value = rules[&user_id("admin").label].value.as_ref().unwrap();
    assert_eq!(value.expose_secret(), "provider-token");
    assert!(!adapted.decoy.contains("provider-token"), "{}", adapted.decoy);
    assert!(!adapted.decoy.contains("auth-provider:"), "{}", adapted.decoy);
    assert!(adapted.decoy.contains("token: "), "{}", adapted.decoy);
  }

  #[tokio::test]
  async fn unknown_context_is_an_error() {
    let doc = BEARER_DOC.replace("current-context: k3s-local", "current-context: nope");
    let err = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect_err("unknown context fails closed");
    assert!(err.to_string().contains("unknown context"), "{err}");
  }

  #[tokio::test]
  async fn half_pair_is_an_error() {
    let doc = BEARER_DOC.replace(
      "user: {token: k3s-token, client-certificate-data: Q0VSVA==, client-key-data: S0VZ}",
      "user: {token: k3s-token, client-certificate-data: Q0VSVA==}",
    );
    let err = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect_err("half pair fails closed");
    assert!(err.to_string().contains("half of the client pair"), "{err}");
  }

  #[tokio::test]
  async fn plain_http_server_is_an_error() {
    let doc = BEARER_DOC.replace("https://10.0.0.1:6443", "http://10.0.0.1:8080");
    let err = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect_err("plain HTTP fails closed");
    assert!(err.to_string().contains("plain HTTP"), "{err}");
  }

  #[tokio::test]
  async fn credentialless_user_is_an_error() {
    let doc = BEARER_DOC.replace(
      "user: {token: k3s-token, client-certificate-data: Q0VSVA==, client-key-data: S0VZ}",
      "user: {}",
    );
    let err = adapt(
      Path::new(SOURCE),
      doc.as_bytes(),
      &test_ca(),
      &mut SandboxDecoys::new("/fixture".into()),
      &BTreeMap::new(),
    )
    .await
    .expect_err("nothing to swap fails closed");
    assert!(err.to_string().contains("nothing to substitute"), "{err}");
  }

  #[tokio::test]
  async fn one_user_two_contexts_is_one_grant() {
    let doc = "apiVersion: v1
kind: Config
current-context: a
contexts:
- name: a
  context: {cluster: a, user: admin}
- name: b
  context: {cluster: b, user: admin}
clusters:
- name: a
  cluster: {server: https://10.0.0.1:6443}
- name: b
  cluster: {server: https://10.1.0.1:6443}
users:
- name: admin
  user: {token: k3s-token}
";
    let rules = rules_of(&adapt_doc(doc).await);
    assert_eq!(rules.len(), 1);
    let mut allow = rules[&user_id("admin").label].allow.clone();
    allow.sort();
    assert_eq!(
      allow,
      vec!["https://10.0.0.1:6443".to_string(), "https://10.1.0.1:6443".to_string()]
    );
  }

  #[tokio::test]
  async fn inactive_context_failure_is_skipped() {
    let doc = BEARER_DOC.replace("clusters:", "- name: gone\n  context: {cluster: missing, user: ghost}\nclusters:");
    let adapted = adapt_doc(&doc).await;
    let rules = rules_of(&adapted);
    assert_eq!(rules.len(), 1);
    assert!(rules.contains_key(&user_id("admin").label));
  }

  #[derive(Clone)]
  struct LogBuf(Arc<Mutex<Vec<u8>>>);

  impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
      self.clone()
    }
  }
}
