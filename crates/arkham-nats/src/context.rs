//! NATS CLI context adapter: every context under `~/.config/nats/context`
//! is rewritten for the guest. Each credential key is replaced with its
//! decoy, the CA becomes arkham's, and a client pair becomes a decoy pair
//! the arkham CA signs. A context that cannot be rewritten fails closed with
//! the file named.
//!
//! A symlink is not canonicalized: the read follows it, and the decoy
//! mounts at the path the context named. `guest_tls_mode` is not derived.
//! The context describes the upstream dial, and the guest leg's mode stays
//! on the rule `tls` table.
//!
//! async-nats 0.50 keeps `parse_jwt_and_key_from_creds` private; the banner
//! regex below is that crate's `USER_CONFIG_RE`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::result::Result as StdResult;
use std::sync::LazyLock;

use arkham_config::{Decoys, IfMissing, SandboxDecoys};
use arkham_paths::{normalize, path_under_home};
use arkham_pki::{CertAuthority, client_pair_pem};
use arkham_tool_config::{DecoyFile, DerivedRule, Error as ToolError, RewriteAdapted, context_label, origin};
use regex::{Error as RegexError, Regex};
use secrecy::SecretString;
use serde_json::{Map, Value};
use url::{Host, Url};

use crate::config::{NatsPlain, NatsScope, NatsSeed, check_user_jwt};
use crate::{Error, Result};

/// Prefix used for NATS-owned decoy files and decoy table entries.
pub const BLOB_PREFIX_NATS: &str = "nats-";

/// The credentials-file regex from async-nats 0.50 `auth_utils`.
static USER_CONFIG_RE: LazyLock<StdResult<Regex, RegexError>> =
  LazyLock::new(|| Regex::new(r"\s*(?:(?:[-]{3,}.*[-]{3,}\r?\n)([\w\-.=]+)(?:\r?\n[-]{3,}.*[-]{3,}\r?\n))"));

fn user_config_re() -> Result<&'static Regex> {
  USER_CONFIG_RE
    .as_ref()
    .map_err(|source| Error::CredentialsRegex { source: source.clone() })
}

/// One rewritten context, ready for the ambient pass.
#[derive(Debug)]
pub struct AdaptedNats {
  /// The grant rules and the decoy files.
  pub adapted: RewriteAdapted,
  /// Container path of the decoy context JSON.
  pub context_dest: String,
  /// File name the decoy context is written under.
  pub twin_name: String,
}

/// Decoy credential file mounted for the guest.
struct GuestCred {
  /// Path written into the decoy context. `~` is the guest home.
  written: String,
  /// Absolute container path.
  container: String,
  /// Decoy file bytes.
  bytes: String,
}

/// The context's one credential and where its file lives.
struct FoundCred {
  real: NatsPlain,
  source: Option<PathBuf>,
  /// `user_jwt` and `user_seed` stated in the context itself.
  inline: bool,
}

/// Rewrite every context under `root`. `context.txt` rides along on the
/// first context unchanged: the selection names no secret. Every decoy,
/// guest client pair included, comes from the sandbox's decoy table
/// `decoys`, so preparing the sandbox again gives the same files.
///
/// # Errors
///
/// Returns an error naming the file when a context cannot be read or
/// rewritten, or when a decoy cannot be minted.
pub fn adapt(root: &Path, home: &str, host_home: &Path, ca: &CertAuthority, decoys: &mut SandboxDecoys) -> Result<Vec<AdaptedNats>> {
  let dir = root.join("context");
  if !dir.is_dir() {
    return Ok(Vec::new());
  }
  let mut paths = Vec::new();
  for entry in fs::read_dir(&dir).map_err(|err| invalid(&dir, format!("context dir: {err}")))? {
    let path = entry.map_err(|err| invalid(&dir, format!("context dir: {err}")))?.path();
    if path.extension().is_some_and(|ext| ext == "json") {
      paths.push(path);
    }
  }
  paths.sort();
  let mut out = Vec::with_capacity(paths.len());
  for path in paths {
    out.push(map_context(&path, home, host_home, root, ca, decoys)?);
  }
  let selected = root.join("context.txt");
  if let Some(first) = out.first_mut()
    && selected.is_file()
  {
    let bytes = fs::read(&selected).map_err(|err| invalid(&selected, format!("read: {err}")))?;
    first.adapted.decoy_files.push(DecoyFile {
      name: format!("{BLOB_PREFIX_NATS}context-txt"),
      bytes,
      container: format!("{home}/.config/nats/context.txt"),
    });
  }
  Ok(out)
}

fn invalid(file: &Path, detail: impl Into<String>) -> Error {
  Error::Shared(ToolError::SourceInvalid {
    file: file.to_path_buf(),
    detail: detail.into(),
  })
}

fn text<'a>(doc: &'a Map<String, Value>, key: &str) -> &'a str {
  doc.get(key).and_then(Value::as_str).unwrap_or("")
}

fn map_context(
  path: &Path,
  home: &str,
  host_home: &Path,
  root: &Path,
  ca: &CertAuthority,
  decoys: &mut SandboxDecoys,
) -> Result<AdaptedNats> {
  let name = path
    .file_stem()
    .and_then(|stem| stem.to_str())
    .ok_or_else(|| invalid(path, "the context name is not utf-8"))?;
  let body = fs::read_to_string(path).map_err(|err| invalid(path, format!("read: {err}")))?;
  let value: Value = serde_json::from_str(&body).map_err(|err| invalid(path, format!("context json: {err}")))?;
  let doc = value.as_object().ok_or_else(|| invalid(path, "the context is not a json object"))?;
  let servers = servers(path, text(doc, "url"))?;
  let found = found_cred(path, doc, host_home, root)?;
  let label = context_label(path, "nats", name)?;
  let tls_first = matches!(doc.get("tls_first"), Some(Value::Bool(true)));
  let tls_stated = ["cert", "key", "ca"].iter().any(|key| !text(doc, key).is_empty());
  let mut query: Vec<(String, String)> = Vec::new();
  if tls_first {
    query.push(("handshake_first".to_string(), "true".to_string()));
  }
  for (param, file) in tls_files(path, doc, host_home, root)? {
    query.push((param.to_string(), file));
  }
  let mut decoy = doc.clone();
  let urls: Vec<String> = servers.iter().map(public_url).collect();
  decoy.insert("url".to_string(), Value::String(urls.join(",")));
  let origin = origin(path)?;
  let table = decoys.table(&origin).map_err(|source| ToolError::Origin(Box::new(source)))?;
  let mut decoy_files = guest_tls(doc, &mut decoy, &label, home, ca, table)?;
  let mut rules = Vec::new();
  if let Some(found) = found {
    let env = label.to_uppercase().replace('-', "_");
    let (fake_auth, guest) = wire_auth(&found, &env, host_home, home, &label, table)?;
    rewrite_auth(&mut decoy, &fake_auth, guest.as_ref(), found.inline);
    if let Some(guest) = guest {
      decoy_files.push(DecoyFile {
        name: format!("{BLOB_PREFIX_NATS}{label}.credential"),
        bytes: guest.bytes.into_bytes(),
        container: guest.container,
      });
    }
    let query_ref: Vec<(&str, &str)> = query.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect();
    for (at, server) in servers.iter().enumerate() {
      let rule = if at == 0 { label.clone() } else { format!("{label}-{at}") };
      let real_tls = server.scheme() == "tls" || tls_first || tls_stated;
      let fake = auth_url(server, server.scheme(), &fake_auth, &[]).ok_or_else(|| invalid(path, "a server url has no host"))?;
      let real_scheme = if real_tls { "tls" } else { "nats" };
      let real = auth_url(server, real_scheme, &found.real, &query_ref).ok_or_else(|| invalid(path, "a server url has no host"))?;
      NatsScope::from_strings(&fake, &real).map_err(|err| invalid(path, format!("connection strings: {err}")))?;
      let derived = DerivedRule {
        env: rule.to_uppercase().replace('-', "_"),
        registry: false,
        allow: Vec::new(),
        value: Some(SecretString::from(fake)),
        real: Some(SecretString::from(real)),
        generated: true,
        if_missing: Some(IfMissing::Ignore),
        tls: BTreeMap::new(),
        ssh: BTreeMap::new(),
        origin: origin.clone(),
      };
      rules.push((rule, derived.into()));
    }
  }
  let decoy = serde_json::to_string_pretty(&decoy).map_err(|err| invalid(path, format!("context json: {err}")))?;
  Ok(AdaptedNats {
    context_dest: format!("{home}/.config/nats/context/{name}.json"),
    twin_name: format!("{BLOB_PREFIX_NATS}context-{label}"),
    adapted: RewriteAdapted { rules, decoy, decoy_files },
  })
}

/// The guest side of `ca`, `cert`, and `key`: arkham's CA, and a client
/// pair that CA signs, kept in the sandbox's decoy table, each mounted and
/// named in the decoy context.
fn guest_tls(
  doc: &Map<String, Value>,
  decoy: &mut Map<String, Value>,
  label: &str,
  home: &str,
  ca: &CertAuthority,
  decoys: &mut Decoys,
) -> Result<Vec<DecoyFile>> {
  let mut files = Vec::new();
  let mut mount = |key: &str, suffix: &str, bytes: Vec<u8>| {
    let (written, container) = decoy_path(home, &format!("{label}.{suffix}"));
    decoy.insert(key.to_string(), Value::String(written));
    files.push(DecoyFile {
      name: format!("{BLOB_PREFIX_NATS}{label}.{suffix}"),
      bytes,
      container,
    });
  };
  if !text(doc, "ca").is_empty() {
    mount("ca", "guest-ca.pem", ca.cert_pem());
  }
  if !text(doc, "cert").is_empty() {
    let name = format!("{BLOB_PREFIX_NATS}{label}");
    let (cert, key) = decoys.pair(&name, || client_pair_pem(ca, &name))?;
    mount("cert", "guest-cert.pem", cert.into_bytes());
    mount("key", "guest-key.pem", key.into_bytes());
  }
  Ok(files)
}

/// Replace the credential keys with the decoy of the same kind.
fn rewrite_auth(decoy: &mut Map<String, Value>, fake: &NatsPlain, guest: Option<&GuestCred>, inline: bool) {
  let auth = fake.context_auth(guest.map(|guest| guest.written.as_str()));
  let mut set = |key: &str, value: String| {
    decoy.insert(key.to_string(), Value::String(value));
  };
  match fake {
    NatsPlain::UserPass { .. } => {
      set("user", auth.user);
      set("password", auth.password);
    }
    NatsPlain::Token(_) => set("token", auth.token),
    NatsPlain::Nkey(_) => set("nkey", auth.nkey),
    NatsPlain::Creds { seed, jwt } if inline => {
      set("user_jwt", jwt.clone());
      set("user_seed", seed.clone());
    }
    NatsPlain::Creds { .. } => set("creds", auth.creds),
  }
}

fn wire_auth(
  found: &FoundCred,
  env: &str,
  host_home: &Path,
  home: &str,
  label: &str,
  decoys: &mut Decoys,
) -> Result<(NatsPlain, Option<GuestCred>)> {
  let prepared = found.real.prepare(env, decoys).map_err(|_source| Error::Decoy)?;
  let guest = prepared.file.filter(|_| !found.inline).map(|file| {
    let (written, container) = guest_file(found.source.as_deref(), host_home, home, &format!("{label}.{}", file.suffix));
    GuestCred {
      written,
      container,
      bytes: file.body,
    }
  });
  Ok((prepared.decoy, guest))
}

/// The context's credential. `None` when it states none. More than one
/// kind, or a kind whose material cannot be read, fails.
fn found_cred(path: &Path, doc: &Map<String, Value>, host_home: &Path, root: &Path) -> Result<Option<FoundCred>> {
  let user = text(doc, "user");
  let password = text(doc, "password");
  let token = text(doc, "token");
  let creds = text(doc, "creds");
  let nkey = text(doc, "nkey");
  let user_jwt = text(doc, "user_jwt");
  let user_seed = text(doc, "user_seed");
  let kinds = [
    !user.is_empty() || !password.is_empty(),
    !token.is_empty(),
    !creds.is_empty(),
    !nkey.is_empty(),
    !user_jwt.is_empty() || !user_seed.is_empty(),
  ];
  match kinds.iter().filter(|stated| **stated).count() {
    0 => return Ok(None),
    1 => {}
    _ => return Err(invalid(path, "the context states more than one credential")),
  }
  let found = |real, source, inline| Ok(Some(FoundCred { real, source, inline }));
  if !user.is_empty() {
    return found(
      NatsPlain::UserPass {
        user: user.to_string(),
        pass: password.to_string(),
      },
      None,
      false,
    );
  }
  if !password.is_empty() {
    return Err(invalid(path, "a password needs a user"));
  }
  if !token.is_empty() {
    return found(NatsPlain::Token(token.to_string()), None, false);
  }
  if !creds.is_empty() {
    let (seed, jwt) = load_creds(path, creds, host_home, root)?;
    return found(NatsPlain::Creds { seed, jwt }, resolve_path(creds, host_home, root), false);
  }
  if !nkey.is_empty() {
    let file = resolve_path(nkey, host_home, root).ok_or_else(|| invalid(path, "`nkey` names no readable file"))?;
    let seed = nkey_file(&file).ok_or_else(|| invalid(path, "the `nkey` file does not hold one user seed"))?;
    return found(NatsPlain::Nkey(seed), Some(file), false);
  }
  if user_jwt.is_empty() || user_seed.is_empty() {
    return Err(invalid(path, "`user_jwt` and `user_seed` come together"));
  }
  let seed = load_user_seed(user_seed, host_home, root).ok_or_else(|| invalid(path, "`user_seed` is not a user seed"))?;
  let jwt = load_jwt(user_jwt, host_home, root)?.ok_or_else(|| invalid(path, "`user_jwt` is not one user jwt"))?;
  let parsed = NatsSeed::from_seed(&SecretString::from(seed.clone())).map_err(|_source| invalid(path, "`user_seed` is not a user seed"))?;
  check_user_jwt(&jwt, &parsed.public).map_err(|_source| invalid(path, "`user_jwt` does not match `user_seed`"))?;
  found(NatsPlain::Creds { seed, jwt }, None, true)
}

fn load_creds(path: &Path, raw: &str, host_home: &Path, root: &Path) -> Result<(String, String)> {
  let unreadable = || invalid(path, "the `creds` file does not hold a user jwt and seed");
  let file = resolve_path(raw, host_home, root).ok_or_else(|| invalid(path, "`creds` names no readable file"))?;
  let text = fs::read_to_string(file).map_err(|_source| unreadable())?;
  let mut found = user_config_re()?.captures_iter(&text);
  let jwt = found.next().and_then(|capture| capture.get(1)).ok_or_else(unreadable)?;
  let seed = found.next().and_then(|capture| capture.get(1)).ok_or_else(unreadable)?;
  let jwt = jwt.as_str().to_string();
  let seed = seed.as_str().to_string();
  let parsed = NatsSeed::from_seed(&SecretString::from(seed.clone())).map_err(|_source| unreadable())?;
  check_user_jwt(&jwt, &parsed.public).map_err(|_source| unreadable())?;
  Ok((seed, jwt))
}

fn nkey_file(path: &Path) -> Option<String> {
  let text = fs::read_to_string(path).ok()?;
  let seed = text.trim();
  NatsSeed::from_seed(&SecretString::from(seed.to_string())).ok()?;
  Some(seed.to_string())
}

fn load_user_seed(raw: &str, host_home: &Path, root: &Path) -> Option<String> {
  if NatsSeed::from_seed(&SecretString::from(raw.to_string())).is_ok() {
    return Some(raw.to_string());
  }
  let path = resolve_path(raw, host_home, root)?;
  nkey_file(&path)
}

/// Go `natscontext` passes this literal to `nats.UserJWTAndSeed`.
fn load_jwt(raw: &str, host_home: &Path, root: &Path) -> Result<Option<String>> {
  let text = if let Some(path) = resolve_path(raw, host_home, root) {
    let Ok(text) = fs::read_to_string(path) else { return Ok(None) };
    text
  } else {
    raw.to_string()
  };
  if let Some(jwt) = user_config_re()?.captures_iter(&text).next().and_then(|cap| cap.get(1)) {
    return Ok(Some(jwt.as_str().to_string()));
  }
  let line = text.trim();
  if line.is_empty() || line.contains('\n') {
    Ok(None)
  } else {
    Ok(Some(line.to_string()))
  }
}

fn resolve_path(raw: &str, host_home: &Path, root: &Path) -> Option<PathBuf> {
  if raw.is_empty() || (raw.contains("://") && !raw.starts_with("file://")) {
    return None;
  }
  let path = if let Some(rest) = raw.strip_prefix("file://") {
    let abs = rest.strip_prefix('/')?;
    PathBuf::from(format!("/{abs}"))
  } else if let Some(rest) = raw.strip_prefix("~/") {
    host_home.join(rest)
  } else if raw == "~" {
    host_home.to_path_buf()
  } else {
    let path = PathBuf::from(raw);
    if path.is_absolute() { path } else { root.join(path) }
  };
  path.is_file().then_some(path)
}

/// Every server the context's `url` lists, `nats://localhost:4222` when it
/// names none.
fn servers(path: &Path, raw: &str) -> Result<Vec<Url>> {
  let raw = if raw.is_empty() { "nats://localhost:4222" } else { raw };
  let servers = raw
    .split(',')
    .map(str::trim)
    .filter(|part| !part.is_empty())
    .map(|part| {
      let url = Url::parse(part).map_err(|err| invalid(path, format!("server url: {err}")))?;
      if url.scheme() != "nats" && url.scheme() != "tls" {
        return Err(invalid(
          path,
          format!("server url scheme `{}` is not nats:// or tls://", url.scheme()),
        ));
      }
      if url.host_str().is_none() {
        return Err(invalid(path, "a server url has no host"));
      }
      Ok(url)
    })
    .collect::<Result<Vec<_>>>()?;
  if servers.is_empty() {
    return Err(invalid(path, "the context names no server url"));
  }
  Ok(servers)
}

fn auth_url(base: &Url, scheme: &str, auth: &NatsPlain, query: &[(&str, &str)]) -> Option<String> {
  let host = match base.host()? {
    Host::Domain(host) => host.to_string(),
    Host::Ipv4(addr) => addr.to_string(),
    Host::Ipv6(addr) => addr.to_string(),
  };
  Some(auth.connection_string(scheme, &host, base.port(), query))
}

fn public_url(url: &Url) -> String {
  let host = match url.host() {
    Some(Host::Ipv6(addr)) => format!("[{addr}]"),
    Some(_) => url.host_str().unwrap_or("localhost").to_string(),
    None => "localhost".to_string(),
  };
  match url.port() {
    Some(port) => format!("{}://{host}:{port}", url.scheme()),
    None => format!("{}://{host}", url.scheme()),
  }
}

/// The operator's own `cert`, `key`, and `ca` files, each with the query
/// parameter that names it on the real string. The daemon reads them where
/// the operator keeps them; nothing is copied.
fn tls_files(path: &Path, doc: &Map<String, Value>, host_home: &Path, root: &Path) -> Result<Vec<(&'static str, String)>> {
  if text(doc, "cert").is_empty() != text(doc, "key").is_empty() {
    return Err(invalid(path, "`cert` and `key` come together"));
  }
  let mut out = Vec::new();
  for (key, param) in [("cert", "sslcert"), ("key", "sslkey"), ("ca", "sslrootcert")] {
    let raw = text(doc, key);
    if raw.is_empty() {
      continue;
    }
    let file = resolve_path(raw, host_home, root).ok_or_else(|| invalid(path, format!("`{key}` names no readable file")))?;
    fs::metadata(&file).map_err(|err| invalid(path, format!("`{key}`: {err}")))?;
    out.push((param, file.to_string_lossy().into_owned()));
  }
  Ok(out)
}

/// Written path (`~` is the guest home) and container path of a decoy file
/// under `~/.config/nats/decoy`.
fn decoy_path(home: &str, file: &str) -> (String, String) {
  (format!("~/.config/nats/decoy/{file}"), format!("{home}/.config/nats/decoy/{file}"))
}

fn guest_file(source: Option<&Path>, host_home: &Path, home: &str, fallback: &str) -> (String, String) {
  let fallback_pair = decoy_path(home, fallback);
  let Some(path) = source else {
    return fallback_pair;
  };
  if path.components().any(|component| matches!(component, Component::ParentDir)) {
    return fallback_pair;
  }
  let Some(rel) = path_under_home(&normalize(path), host_home) else {
    return fallback_pair;
  };
  (format!("~/{rel}"), format!("{home}/{rel}"))
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeSet;
  use std::error::Error as StdError;
  #[cfg(unix)]
  use std::os::unix::fs::symlink as symlink_file;
  #[cfg(windows)]
  use std::os::windows::fs::symlink_file;

  use arkham_config::RuleCfg;
  use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
  use pretty_assertions::assert_eq;
  use secrecy::ExposeSecret as _;
  use tempfile::tempdir;

  use super::*;

  const JWT_BEGIN: &str = "-----BEGIN NATS USER JWT-----";
  const JWT_END: &str = "------END NATS USER JWT------";
  const SEED_BEGIN: &str = "-----BEGIN USER NKEY SEED-----";
  const SEED_END: &str = "------END USER NKEY SEED------";

  fn decorate_creds(jwt: &str, seed: &str) -> String {
    format!("{JWT_BEGIN}\n{jwt}\n{JWT_END}\n\n{SEED_BEGIN}\n{seed}\n{SEED_END}\n")
  }

  fn user_seed() -> String {
    nkeys::KeyPair::new_user().seed().expect("user seed")
  }

  fn user_jwt(public: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{public}"}}"#).as_bytes());
    format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode(b"sig"))
  }

  fn write_context(root: &Path, name: &str, body: &str) {
    fs::create_dir_all(root.join("context")).unwrap();
    fs::write(root.join("context.txt"), format!("{name}\n")).unwrap();
    fs::write(root.join("context").join(format!("{name}.json")), body).unwrap();
  }

  fn run(root: &Path, home: &Path) -> Result<Vec<AdaptedNats>> {
    adapt(
      root,
      "/home/eng",
      home,
      &CertAuthority::generate().expect("ca"),
      &mut SandboxDecoys::new("/fixture".into()),
    )
  }

  /// The context `context.txt` selects, out of every rewritten one.
  fn adapted(root: &Path, home: &Path) -> AdaptedNats {
    let name = fs::read_to_string(root.join("context.txt")).expect("selection");
    let dest = format!("/home/eng/.config/nats/context/{}.json", name.trim());
    run(root, home)
      .expect("adapt")
      .into_iter()
      .find(|found| found.context_dest == dest)
      .expect("selected context is rewritten")
  }

  fn rule_of(found: &AdaptedNats) -> RuleCfg {
    found.adapted.rules.first().map(|(_, rule)| rule.clone()).expect("one rule")
  }

  /// Every rule an adapted context derives, by label.
  fn rules_of(found: &AdaptedNats) -> BTreeMap<String, RuleCfg> {
    found.adapted.rules.iter().cloned().collect()
  }

  #[test]
  fn adapter_errors_preserve_safe_summaries() {
    let regex_error = RegexError::Syntax("unclosed group".to_owned());
    let error = Error::CredentialsRegex { source: regex_error };
    assert_eq!(error.registration_summary(), "configuration could not be read");
    assert!(StdError::source(&error).is_some());
    assert_eq!(Error::Decoy.registration_summary(), "registration failed");
    assert!(StdError::source(&Error::Decoy).is_none());
  }

  #[test]
  fn ipv6_auth_url_is_bracketed_once() {
    let base = url::Url::parse("tls://[::1]:4222").expect("ipv6 url");
    let auth = NatsPlain::UserPass {
      user: "agent".to_string(),
      pass: "p".to_string(),
    };
    assert_eq!(auth_url(&base, "tls", &auth, &[]).expect("auth url"), "tls://agent:p@[::1]:4222");
  }

  #[test]
  fn absent_context_dir_derives_nothing() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    assert!(run(&root, home.path()).unwrap().is_empty());
  }

  #[test]
  fn user_password_context_keeps_the_real_password_in_the_grant() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(
      &root,
      "demo",
      r#"{"url":"tls://nats.internal:4222","user":"agent","password":"real-nats-pass","tls_first":true,"jetstream_domain":"app"}"#, // betterleaks:allow
    );
    fs::write(root.join("context").join("other.json"), r#"{"token":"other-real-pass"}"#).unwrap(); // betterleaks:allow
    let found = adapted(&root, home.path());
    let rule = rule_of(&found);
    let fake = rule.value.as_ref().unwrap().expose_secret();
    let real = rule.real.as_ref().expect("stated real").expose_secret();
    let scope = NatsScope::from_strings(fake, real).expect("grant strings");
    assert!(scope.auth.signer().is_none());
    assert_eq!(scope.auth.fields().len(), 2);
    assert!(real.contains("real-nats-pass"), "{real}");
    assert!(!fake.contains("real-nats-pass"), "{fake}");
    assert!(real.contains("handshake_first=true"), "{real}");
    assert!(!fake.contains("handshake_first"), "{fake}");
    let decoy: Value = serde_json::from_str(&found.adapted.decoy).unwrap();
    assert_eq!(decoy["user"], "agent");
    assert_eq!(decoy["tls_first"], true);
    assert_eq!(decoy["jetstream_domain"], "app");
    assert_ne!(decoy["password"], "real-nats-pass");
    assert!(!found.adapted.decoy.contains("real-nats-pass"));
    assert!(!found.adapted.decoy.contains("other-real-pass"));
    let mounted = found
      .adapted
      .decoy_files
      .iter()
      .any(|file| file.container == "/home/eng/.config/nats/context.txt");
    assert!(mounted);
    assert_eq!(found.context_dest, "/home/eng/.config/nats/context/demo.json");
  }

  #[test]
  fn creds_file_is_read_for_the_grant_and_replaced_for_the_guest() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public.clone();
    let jwt = user_jwt(&public);
    let creds = home.path().join(".nkeys").join("user.creds");
    fs::create_dir_all(creds.parent().unwrap()).unwrap();
    fs::write(&creds, decorate_creds(&jwt, &seed)).unwrap();
    write_context(
      &root,
      "demo",
      &format!(r#"{{"url":"nats://nats.internal:4222","creds":"{}"}}"#, creds.display()),
    );
    let found = adapted(&root, home.path());
    let rule = rule_of(&found);
    let real = rule.real.as_ref().unwrap().expose_secret().to_string();
    let fake = rule.value.as_ref().unwrap().expose_secret().to_string();
    NatsScope::from_strings(&fake, &real).expect("creds grant");
    assert!(real.contains(&seed), "the grant holds the real seed");
    assert!(real.contains(&jwt), "the grant holds the real jwt");
    let guest = found
      .adapted
      .decoy_files
      .iter()
      .find(|file| file.container.contains("user.creds"))
      .expect("mirrored creds");
    let guest_text = String::from_utf8(guest.bytes.clone()).unwrap();
    assert!(guest_text.contains(JWT_BEGIN));
    assert!(guest_text.contains(SEED_BEGIN));
    assert!(!guest_text.contains(&seed));
    assert!(!guest_text.contains(&jwt));
    assert!(!found.adapted.decoy.contains(&seed));
    assert!(!found.adapted.decoy.contains(&jwt));
    let decoy: Value = serde_json::from_str(&found.adapted.decoy).unwrap();
    assert!(decoy["creds"].as_str().unwrap().contains(".nkeys/user.creds"));
  }

  #[test]
  fn nkey_file_and_token_and_unmapped_contexts() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let nkey = root.join("operator.nk");
    fs::create_dir_all(&root).unwrap();
    fs::write(&nkey, format!("{seed}\n")).unwrap();
    write_context(
      &root,
      "keyed",
      &format!(r#"{{"url":"nats://127.0.0.1:4222","nkey":"{}"}}"#, nkey.display()),
    );
    let found = adapted(&root, home.path());
    let rule = rule_of(&found);
    let real = rule.real.unwrap().expose_secret().to_string();
    assert!(real.contains(&seed));
    let guest = &found
      .adapted
      .decoy_files
      .iter()
      .find(|file| file.container.ends_with("operator.nk"))
      .unwrap()
      .bytes;
    let guest = String::from_utf8(guest.clone()).unwrap();
    assert!(!guest.contains(&seed));
    NatsSeed::from_seed(&SecretString::from(guest.trim().to_string())).expect("decoy seed");
    fs::write(&nkey, format!("# operator key\n{seed}\n")).unwrap();
    assert!(run(&root, home.path()).is_err(), "an nkey file without one seed fails closed");

    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(&root, "tok", r#"{"url":"","token":"real-token"}"#);
    let found = adapted(&root, home.path());
    let rule = rule_of(&found);
    let real = rule.real.unwrap();
    assert!(real.expose_secret().contains("real-token"));
    assert!(real.expose_secret().contains("localhost"));
    assert!(!found.adapted.decoy.contains("real-token"));

    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(&root, "multi", r#"{"url":"nats://a:4222,nats://b:4222","token":"real-token"}"#);
    let found = adapted(&root, home.path());
    assert_eq!(rules_of(&found).len(), 2, "one rule per server");
    let decoy: Value = serde_json::from_str(&found.adapted.decoy).unwrap();
    assert_eq!(decoy["url"], "nats://a:4222,nats://b:4222");
    assert!(!found.adapted.decoy.contains("real-token"));

    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(
      &root,
      "nsc",
      r#"{"url":"nats://nats.internal:4222","nsc":"nsc://operator/account/user"}"#,
    );
    let found = adapted(&root, home.path());
    assert!(found.adapted.rules.is_empty(), "no credential, no grant");
    let decoy: Value = serde_json::from_str(&found.adapted.decoy).unwrap();
    assert_eq!(decoy["nsc"], "nsc://operator/account/user");
  }

  /// Every context is rewritten, not only the selected one.
  #[test]
  fn every_context_is_rewritten() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(&root, "one", r#"{"url":"nats://one:4222","token":"real-one"}"#);
    write_context(&root, "two", r#"{"url":"nats://two:4222","token":"real-two"}"#);
    let all = run(&root, home.path()).unwrap();
    let dests: Vec<&str> = all.iter().map(|found| found.context_dest.as_str()).collect();
    assert_eq!(
      dests,
      ["/home/eng/.config/nats/context/one.json", "/home/eng/.config/nats/context/two.json"]
    );
    for (found, real) in all.iter().zip(["real-one", "real-two"]) {
      let rule = rule_of(found);
      assert!(rule.real.unwrap().expose_secret().contains(real));
      assert!(!found.adapted.decoy.contains(real));
    }
  }

  /// `ca` becomes arkham's CA and `cert`/`key` a decoy pair it signs. The
  /// real string names the operator's own files; nothing is copied.
  #[test]
  fn tls_files_are_rewritten_with_guest_decoys() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    fs::create_dir_all(&root).unwrap();
    for (file, body) in [("ca.pem", "REAL-CA"), ("c.pem", "REAL-CERT"), ("c.key", "REAL-KEY")] {
      fs::write(root.join(file), body).unwrap();
    }
    write_context(
      &root,
      "demo",
      &format!(
        r#"{{"url":"nats://nats.internal:4222","token":"real-token","ca":"{}","cert":"{}","key":"{}"}}"#,
        root.join("ca.pem").display(),
        root.join("c.pem").display(),
        root.join("c.key").display()
      ),
    );
    let found = adapted(&root, home.path());
    let decoy: Value = serde_json::from_str(&found.adapted.decoy).unwrap();
    for (key, suffix) in [("ca", "guest-ca.pem"), ("cert", "guest-cert.pem"), ("key", "guest-key.pem")] {
      let written = decoy[key].as_str().unwrap();
      assert!(
        written.starts_with("~/.config/nats/decoy/") && written.ends_with(suffix),
        "{written}"
      );
    }
    let guest: Vec<String> = found
      .adapted
      .decoy_files
      .iter()
      .map(|file| String::from_utf8(file.bytes.clone()).unwrap())
      .collect();
    for real in ["REAL-CA", "REAL-CERT", "REAL-KEY"] {
      assert!(guest.iter().all(|text| !text.contains(real)), "{real} reached the guest");
    }
    let rule = rule_of(&found);
    let real = rule.real.unwrap().expose_secret().to_string();
    assert!(real.starts_with("tls://"), "tls files make the server leg tls");
    let query: BTreeMap<String, String> = Url::parse(&real).unwrap().query_pairs().into_owned().collect();
    for (param, file) in [("sslrootcert", "ca.pem"), ("sslcert", "c.pem"), ("sslkey", "c.key")] {
      assert_eq!(query.get(param), Some(&root.join(file).display().to_string()), "{param}");
    }
  }

  /// Preparing the same sandbox again gives byte-identical decoy files: the
  /// guest pair and the decoy seed are reused from the decoy table.
  #[test]
  fn adapting_again_reuses_the_guest_pair_and_decoy_seed() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    fs::create_dir_all(&root).unwrap();
    let nkey = root.join("user.nk");
    fs::write(&nkey, format!("{}\n", user_seed())).unwrap();
    for (file, body) in [("c.pem", "REAL-CERT"), ("c.key", "REAL-KEY")] {
      fs::write(root.join(file), body).unwrap();
    }
    write_context(
      &root,
      "demo",
      &format!(
        r#"{{"url":"nats://nats.internal:4222","nkey":"{}","cert":"{}","key":"{}"}}"#,
        nkey.display(),
        root.join("c.pem").display(),
        root.join("c.key").display()
      ),
    );
    let ca = CertAuthority::generate().expect("ca");
    let mut decoys = SandboxDecoys::new("/fixture".into());
    let mut twice = (0..2).map(|_| adapt(&root, "/home/eng", home.path(), &ca, &mut decoys).expect("adapt"));
    let first = twice.next().unwrap();
    let second = twice.next().unwrap();
    let files = |found: &[AdaptedNats]| -> Vec<(String, Vec<u8>)> {
      found[0]
        .adapted
        .decoy_files
        .iter()
        .map(|file| (file.name.clone(), file.bytes.clone()))
        .collect()
    };
    assert_eq!(files(&first), files(&second), "the decoy files are byte-identical");
    assert_eq!(
      first[0].adapted.decoy, second[0].adapted.decoy,
      "the decoy context is byte-identical"
    );
    let reals = |found: &[AdaptedNats]| -> Vec<String> {
      found[0]
        .adapted
        .rules
        .iter()
        .map(|(_, rule)| rule.real.as_ref().unwrap().expose_secret().to_string())
        .collect()
    };
    assert_eq!(reals(&first), reals(&second), "the grant is the same");
  }

  #[test]
  fn traversal_creds_path_stays_inside_the_decoy_dir() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public.clone();
    let jwt = user_jwt(&public);
    let ssh = home.path().join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    fs::write(ssh.join("config"), decorate_creds(&jwt, &seed)).unwrap();
    write_context(&root, "demo", r#"{"url":"nats://nats.internal:4222","creds":"../../.ssh/config"}"#);
    let found = adapted(&root, home.path());
    let containers: Vec<&str> = found.adapted.decoy_files.iter().map(|file| file.container.as_str()).collect();
    assert!(containers.iter().all(|path| !path.contains("..")), "{containers:?}");
    assert!(
      containers.iter().any(|path| path.starts_with("/home/eng/.config/nats/decoy/")),
      "{containers:?}"
    );
    let guest = found
      .adapted
      .decoy_files
      .iter()
      .find(|file| file.container.contains("decoy"))
      .expect("decoy creds");
    let guest_text = String::from_utf8(guest.bytes.clone()).unwrap();
    assert!(!guest_text.contains(&seed));
    assert!(rule_of(&found).real.unwrap().expose_secret().contains(&seed));
  }

  #[test]
  fn relative_creds_path_mirrors_under_the_nats_dir() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public.clone();
    let jwt = user_jwt(&public);
    let creds = root.join("creds");
    fs::create_dir_all(&creds).unwrap();
    fs::write(creds.join("user.creds"), decorate_creds(&jwt, &seed)).unwrap();
    write_context(&root, "demo", r#"{"url":"nats://nats.internal:4222","creds":"creds/user.creds"}"#);
    let found = adapted(&root, home.path());
    let guest = found
      .adapted
      .decoy_files
      .iter()
      .find(|file| file.container.ends_with("/.config/nats/creds/user.creds"))
      .expect("mirrored relative creds");
    let guest_text = String::from_utf8(guest.bytes.clone()).unwrap();
    assert!(!guest_text.contains(&seed));
  }

  #[test]
  fn symlink_creds_mounts_at_the_lexical_path() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public.clone();
    let jwt = user_jwt(&public);
    let outside = home.path().join("outside.creds");
    fs::write(&outside, decorate_creds(&jwt, &seed)).unwrap();
    let creds = root.join("creds");
    fs::create_dir_all(&creds).unwrap();
    symlink_file(&outside, creds.join("link.creds")).unwrap();
    write_context(&root, "demo", r#"{"url":"nats://nats.internal:4222","creds":"creds/link.creds"}"#);
    let found = adapted(&root, home.path());
    let guest = found
      .adapted
      .decoy_files
      .iter()
      .find(|file| file.container == "/home/eng/.config/nats/creds/link.creds")
      .expect("lexical symlink path");
    let guest_text = String::from_utf8(guest.bytes.clone()).unwrap();
    assert!(!guest_text.contains(&seed));
    assert!(rule_of(&found).real.unwrap().expose_secret().contains(&seed));
    assert!(
      !found
        .adapted
        .decoy_files
        .iter()
        .any(|file| file.container.contains("outside.creds"))
    );
  }

  #[test]
  fn unknown_context_field_stays_on_the_decoy_and_secret_keys_do_not() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(
      &root,
      "demo",
      r#"{"url":"nats://nats.internal:4222","user":"agent","password":"real-token","description":"kept","name":"demo","operator_note":"kept-too","windows_cert_match":"subject","socks_proxy":"socks5://proxy:1080"}"#, // betterleaks:allow
    );
    let found = adapted(&root, home.path());
    let decoy: Value = serde_json::from_str(&found.adapted.decoy).unwrap();
    assert_eq!(decoy["description"], "kept");
    assert_eq!(decoy["name"], "demo");
    assert_eq!(decoy["operator_note"], "kept-too");
    assert_eq!(decoy["windows_cert_match"], "subject");
    assert_eq!(decoy["socks_proxy"], "socks5://proxy:1080");
    assert!(!found.adapted.decoy.contains("real-token"));
    assert_ne!(decoy["password"], "real-token");
  }

  #[test]
  fn short_banner_creds_file_still_grants() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public.clone();
    let jwt = user_jwt(&public);
    let creds = root.join("user.creds");
    fs::create_dir_all(&root).unwrap();
    let body = format!(
      "---BEGIN NATS USER JWT---\n{jwt}\n---END NATS USER JWT---\n\n---BEGIN USER NKEY SEED---\n{seed}\n---END USER NKEY SEED---\n"
    );
    fs::write(&creds, body).unwrap();
    write_context(
      &root,
      "demo",
      &format!(r#"{{"url":"nats://nats.internal:4222","creds":"{}"}}"#, creds.display()),
    );
    let found = adapted(&root, home.path());
    let real = rule_of(&found).real.unwrap().expose_secret().to_string();
    assert!(real.contains(&seed));
    assert!(real.contains(&jwt));
  }

  #[test]
  fn user_with_empty_password_is_userinfo() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(&root, "demo", r#"{"url":"nats://nats.internal:4222","user":"agent","password":""}"#);
    let found = adapted(&root, home.path());
    let rule = rule_of(&found);
    let scope = NatsScope::from_strings(rule.value.unwrap().expose_secret(), rule.real.unwrap().expose_secret()).expect("userinfo");
    assert_eq!(
      scope
        .auth
        .fields()
        .iter()
        .map(|field| (<&str>::from(field.name), field.pair.fake.as_str(), field.pair.real.expose_secret()))
        .collect::<Vec<_>>(),
      vec![("user", "agent", "agent"), ("pass", "", "")]
    );
  }

  #[test]
  fn password_and_token_keep_surrounding_whitespace() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let password = "  spaced  "; // betterleaks:allow
    write_context(
      &root,
      "demo",
      &format!(r#"{{"url":"nats://nats.internal:4222","user":"agent","password":"{password}"}}"#),
    );
    let found = adapted(&root, home.path());
    let rule = rule_of(&found);
    let scope = NatsScope::from_strings(rule.value.unwrap().expose_secret(), rule.real.unwrap().expose_secret()).expect("spaced password");
    let pass = scope
      .auth
      .fields()
      .into_iter()
      .find(|field| <&str>::from(field.name) == "pass")
      .expect("pass");
    assert_eq!(pass.pair.real.expose_secret(), password);
    assert!(!found.adapted.decoy.contains(password));

    write_context(
      &root,
      "demo",
      &format!(r#"{{"url":"nats://nats.internal:4222","token":"{password}"}}"#),
    );
    let found = adapted(&root, home.path());
    let rule = rule_of(&found);
    let scope = NatsScope::from_strings(rule.value.unwrap().expose_secret(), rule.real.unwrap().expose_secret()).expect("spaced token");
    let token = scope.auth.fields().into_iter().next().expect("token");
    assert_eq!(token.pair.real.expose_secret(), password);
  }

  #[test]
  fn user_named_nkey_or_creds_with_a_password_is_userinfo() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    for (user, password) in [("nkey", "ordinary-pass"), ("creds", "ordinary-pass")] {
      write_context(
        &root,
        "demo",
        &format!(r#"{{"url":"nats://nats.internal:4222","user":"{user}","password":"{password}"}}"#),
      );
      let found = adapted(&root, home.path());
      let rule = rule_of(&found);
      let scope = NatsScope::from_strings(rule.value.unwrap().expose_secret(), rule.real.unwrap().expose_secret())
        .unwrap_or_else(|err| panic!("{user}: {err}"));
      assert!(scope.auth.signer().is_none(), "{user}");
      let pairs: Vec<_> = scope
        .auth
        .fields()
        .iter()
        .map(|field| {
          (
            <&str>::from(field.name),
            field.pair.fake.clone(),
            field.pair.real.expose_secret().to_string(),
          )
        })
        .collect();
      assert_eq!(pairs[0].0, "user", "{user}");
      assert_eq!(pairs[0].1, user, "{user}");
      assert_eq!(pairs[0].2, user, "{user}");
      assert_eq!(pairs[1].0, "pass", "{user}");
      assert_eq!(pairs[1].2, password, "{user}");
      assert_ne!(pairs[1].1, password, "{user}");
    }
  }

  #[test]
  fn absolute_creds_path_outside_home_falls_back_to_the_decoy_dir() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let outside = tempdir().unwrap();
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public.clone();
    let jwt = user_jwt(&public);
    let creds = outside.path().join("user.creds");
    fs::write(&creds, decorate_creds(&jwt, &seed)).unwrap();
    write_context(
      &root,
      "demo",
      &format!(r#"{{"url":"nats://nats.internal:4222","creds":"{}"}}"#, creds.display()),
    );
    let found = adapted(&root, home.path());
    let containers: Vec<&str> = found.adapted.decoy_files.iter().map(|file| file.container.as_str()).collect();
    assert!(
      containers.iter().any(|path| path.starts_with("/home/eng/.config/nats/decoy/")),
      "{containers:?}"
    );
    assert!(
      containers
        .iter()
        .all(|path| !path.contains(outside.path().to_string_lossy().as_ref())),
      "{containers:?}"
    );
    let guest = found
      .adapted
      .decoy_files
      .iter()
      .find(|file| file.container.contains("decoy"))
      .expect("decoy creds");
    let guest_text = String::from_utf8(guest.bytes.clone()).unwrap();
    assert!(!guest_text.contains(&seed));
    assert!(!guest_text.contains(&jwt));
    let real = rule_of(&found).real.unwrap().expose_secret().to_string();
    assert!(real.contains(&seed));
    assert!(real.contains(&jwt));
  }

  #[test]
  fn inline_user_jwt_and_user_seed_are_rewritten_inline() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public.clone();
    let jwt = user_jwt(&public);
    write_context(
      &root,
      "demo",
      &format!(r#"{{"url":"nats://nats.internal:4222","user_jwt":"{jwt}","user_seed":"{seed}"}}"#),
    );
    let found = adapted(&root, home.path());
    let real = rule_of(&found).real.unwrap().expose_secret().to_string();
    assert!(real.contains(&seed));
    assert!(real.contains(&jwt));
    let decoy: Value = serde_json::from_str(&found.adapted.decoy).unwrap();
    let decoy_seed = decoy["user_seed"].as_str().expect("decoy seed");
    let decoy_jwt = decoy["user_jwt"].as_str().expect("decoy jwt");
    assert_ne!(decoy_seed, seed);
    assert_ne!(decoy_jwt, jwt);
    let decoy_public = NatsSeed::from_seed(&SecretString::from(decoy_seed.to_string()))
      .unwrap()
      .public
      .clone();
    check_user_jwt(decoy_jwt, &decoy_public).expect("the decoy jwt names the decoy seed");
    assert!(decoy.get("creds").is_none(), "inline stays inline");
    assert!(!found.adapted.decoy.contains(&seed));
    assert!(!found.adapted.decoy.contains(&jwt));
    let scope = NatsScope::from_strings(rule_of(&found).value.unwrap().expose_secret(), &real).expect("inline user jwt");
    assert!(scope.auth.signer().is_some());
  }

  #[test]
  fn bare_jwt_or_seed_line_is_not_a_creds_file() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    let public = NatsSeed::from_seed(&SecretString::from(seed.clone())).unwrap().public;
    let jwt = user_jwt(&public);
    let creds = root.join("user.creds");
    fs::create_dir_all(&root).unwrap();
    fs::write(&creds, format!("{jwt}\n")).unwrap();
    write_context(
      &root,
      "demo",
      &format!(r#"{{"url":"nats://nats.internal:4222","creds":"{}"}}"#, creds.display()),
    );
    run(&root, home.path()).unwrap_err();
    fs::write(&creds, format!("{jwt}\n{seed}\n")).unwrap();
    run(&root, home.path()).unwrap_err();
  }

  #[test]
  fn inline_nkey_text_is_not_a_path() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    let seed = user_seed();
    write_context(&root, "demo", &format!(r#"{{"url":"nats://nats.internal:4222","nkey":"{seed}"}}"#));
    run(&root, home.path()).unwrap_err();
  }

  #[test]
  fn contexts_that_differ_in_punctuation_get_distinct_rules() {
    let home = tempdir().unwrap();
    let root = home.path().join(".config").join("nats");
    write_context(&root, "demo-a", r#"{"url":"nats://nats.internal:4222","token":"one"}"#);
    write_context(&root, "demo_a", r#"{"url":"nats://nats.internal:4222","token":"two"}"#);
    let found = run(&root, home.path()).unwrap();
    let labels: BTreeSet<&str> = found.iter().map(|item| item.adapted.rules[0].0.as_str()).collect();
    assert_eq!(labels.len(), 2, "{labels:?}");
  }
}
