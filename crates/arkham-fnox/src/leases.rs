//! A project's fnox handle on the wire: the leases it declares, the request
//! each one answers, obtaining one from fnox, and the reply its issuer would
//! have sent, carrying decoys in place of the issued values; plus writing
//! back a refresh token an agent's own flow rotated.

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter, Result as FmtResult};
use std::fs::{read_to_string, write};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use fnox_core::config::{Config, SecretConfig, find_local_config_walk_up};
use fnox_core::lease::{DEFAULT_LEASE_DURATION, TempEnvGuard, load_backend_secrets, parse_duration, resolve_lease};
use fnox_core::lease_backends::LeaseBackendConfig;
use fnox_core::providers::{Provider, ProviderCapability, get_provider_resolved};
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Map, Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use toml_edit::{DocumentMut, Item, Table, value};
use url::{Url, form_urlencoded};

use crate::{Error, FnoxSource, resolve_value};

/// fnox hands a backend its parent credentials through the process
/// environment, so one lease is set up at a time across every project.
static BACKEND_ENV: Mutex<()> = Mutex::const_new(());

/// The profile whose leases every profile sees.
const DEFAULT_PROFILE: &str = "default";

/// The leases one project declares that a client obtains from an endpoint.
pub struct Leases {
  config: Config,
  profiles: Vec<String>,
  project_dir: PathBuf,
  declared: Vec<Lease>,
}

impl Debug for Leases {
  /// Lease names only: the fnox config holds secret values.
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.debug_list().entries(self.declared.iter().map(|lease| &lease.name)).finish()
  }
}

/// One declared lease and the endpoint its credential is issued from.
pub struct Lease {
  name: String,
  config: LeaseBackendConfig,
  issuing: Url,
}

impl Debug for Lease {
  /// Name and endpoint only: a backend config can hold a token.
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.debug_struct("Lease")
      .field("name", &self.name)
      .field("issuing", &self.issuing.as_str())
      .finish_non_exhaustive()
  }
}

/// A lease fnox issued: each produced variable with its real value, and how
/// long the lease lasts.
#[derive(Debug)]
pub struct Obtained {
  /// Produced variable and real value, in fnox's order.
  pub credentials: Vec<(String, SecretString)>,
  /// Lifetime in seconds.
  pub expires_in: u64,
}

impl FnoxSource {
  /// The leases this source declares whose backend issues from one endpoint.
  /// Each backend is built with its parent credentials loaded, as fnox builds
  /// it to obtain one, so the endpoint is the one it calls.
  ///
  /// # Errors
  ///
  /// Returns an error when the declared leases do not list, when a lease's
  /// parent credentials do not resolve, when its backend cannot be built, or
  /// when its endpoint is not a URL.
  pub async fn leases(&self, project_dir: &Path) -> Result<Leases, Error> {
    let all = self
      .config
      .get_leases(&self.profiles)
      .map_err(|source| Error::ListLeases { source: Box::new(source) })?;
    let mut declared = Vec::new();
    for (name, config) in all {
      let failed = |source| Error::Lease {
        name: name.clone(),
        source: Box::new(source),
      };
      let issuing = {
        let _env = BACKEND_ENV.lock().await;
        let mut guard = TempEnvGuard::default();
        let _files = load_backend_secrets(&config, &self.config, &self.profiles, &mut guard)
          .await
          .map_err(failed)?;
        config.create_backend().map_err(failed)?.issuing_url()
      };
      let Some(url) = issuing else {
        continue;
      };
      let issuing = Url::parse(&url).map_err(|source| Error::IssuingUrl {
        name: name.clone(),
        url,
        source,
      })?;
      declared.push(Lease { name, config, issuing });
    }
    Ok(Leases {
      config: self.config.clone(),
      profiles: self.profiles.clone(),
      project_dir: project_dir.to_path_buf(),
      declared,
    })
  }
}

impl Leases {
  /// The lease issued at `scheme://host:port` + `path`, when one is.
  #[must_use]
  pub fn issued_at(&self, scheme: &str, host: &str, port: u16, path: &str) -> Option<&Lease> {
    self.declared.iter().find(|lease| {
      lease.issuing.scheme().eq_ignore_ascii_case(scheme)
        && lease.issuing.host_str().is_some_and(|issuer| issuer.eq_ignore_ascii_case(host))
        && lease.issuing.port_or_known_default() == Some(port)
        && lease.issuing.path() == path
    })
  }

  /// The declared lease named `name`.
  #[must_use]
  pub fn named(&self, name: &str) -> Option<&Lease> {
    self.declared.iter().find(|lease| lease.name == name)
  }

  /// Obtain `lease` from fnox, reusing a cached one it still holds.
  ///
  /// The future is boxed as a trait object: fnox's resolution nests deep
  /// enough that callers several async layers up overflow the compiler's
  /// recursion limit proving it `Send`.
  ///
  /// # Errors
  ///
  /// Returns an error when the lease's parent credentials do not resolve, or
  /// when fnox cannot issue the lease.
  pub fn obtain<'a>(&'a self, lease: &'a Lease) -> Pin<Box<dyn Future<Output = Result<Obtained, Error>> + Send + 'a>> {
    Box::pin(async move {
      let failed = |source| Error::Lease {
        name: lease.name.clone(),
        source: Box::new(source),
      };
      let duration = parse_duration(lease.config.duration().unwrap_or(DEFAULT_LEASE_DURATION)).map_err(failed)?;
      let credentials = {
        let _env = BACKEND_ENV.lock().await;
        let mut guard = TempEnvGuard::default();
        let _files = load_backend_secrets(&lease.config, &self.config, &self.profiles, &mut guard)
          .await
          .map_err(failed)?;
        resolve_lease(
          &lease.name,
          &lease.config,
          &self.config,
          &self.profiles,
          &self.project_dir,
          None,
          "arkham",
          false,
        )
        .await
        .map_err(failed)?
      };
      Ok(Obtained {
        credentials: credentials
          .into_iter()
          .map(|(key, value)| (key, SecretString::from(value)))
          .collect(),
        expires_in: duration.as_secs(),
      })
    })
  }

  /// Resolve a stored secret through the same fnox configuration used for issuance.
  ///
  /// # Errors
  ///
  /// Returns an error when the declared secret cannot be resolved.
  pub fn stored_secret<'a>(&'a self, key: &'a str) -> Pin<Box<dyn Future<Output = Result<Option<SecretString>, Error>> + Send + 'a>> {
    Box::pin(async move {
      resolve_value(&self.config, &self.profiles, key)
        .await
        .map(|value| value.map(SecretString::from))
    })
  }

  /// Check that the fnox secret `key` takes a new value: a config file
  /// declares it and its provider stores values. Boxed for the reason
  /// [`Leases::obtain`] is.
  ///
  /// # Errors
  ///
  /// Returns the error [`Leases::store_secret`] would return before writing.
  pub fn can_store<'a>(&'a self, key: &'a str) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'a>> {
    Box::pin(async move { self.writable(key).await.map(drop) })
  }

  /// Write `value` as the new value of the fnox secret `key` the way `fnox
  /// set` does: through the secret's provider (its own, else the default
  /// one), into the config file that declares it. Boxed for the reason
  /// [`Leases::obtain`] is.
  ///
  /// # Errors
  ///
  /// Returns an error when no config file declares the secret, when it has no
  /// provider that stores values, when its provider cannot store the value,
  /// or when the file cannot be written.
  pub fn store_secret<'a>(&'a self, key: &'a str, value: &'a SecretString) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + 'a>> {
    Box::pin(async move {
      let Writable {
        mut secret,
        file,
        provider,
      } = self.writable(key).await?;
      let failed = |source| Error::StoreSecret {
        key: key.to_string(),
        source: Box::new(source),
      };
      // A remote store keeps the value under the name the secret already
      // holds; an encrypting provider ignores the name.
      let remote_name = secret.value().unwrap_or(key).to_string();
      let stored = provider.put_secret(&remote_name, value.expose_secret()).await.map_err(failed)?;
      secret.set_value(Some(stored));
      let profile = match (secret.source_is_profile, secret.source_profile.clone()) {
        (true, Some(profile)) => profile,
        _ => DEFAULT_PROFILE.to_string(),
      };
      self.config.save_secret_to_source(key, &secret, &profile, &file).map_err(failed)
    })
  }

  /// The fnox secret `key` as declared, the file declaring it, and the
  /// provider that stores its values.
  async fn writable(&self, key: &str) -> Result<Writable, Error> {
    let failed = |source| Error::StoreSecret {
      key: key.to_string(),
      source: Box::new(source),
    };
    let declared = self.config.get_secret(&self.profiles, key).map_err(failed)?;
    let Some((secret, file)) = declared.and_then(|secret| Some((secret.clone(), secret.source_path.clone()?))) else {
      return Err(Error::StoreUndeclared { key: key.to_string() });
    };
    let name = match secret.provider() {
      Some(name) => Some(name.to_string()),
      None => self.config.get_default_provider(&self.profiles).map_err(failed)?,
    };
    let Some(name) = name else {
      return Err(Error::StoreNoProvider { key: key.to_string() });
    };
    let providers = self.config.get_providers(&self.profiles).map_err(failed)?;
    let Some(provider_config) = providers.get(&name) else {
      return Err(Error::StoreProvider {
        key: key.to_string(),
        provider: name,
      });
    };
    let provider = get_provider_resolved(&self.config, &self.profiles, &name, provider_config)
      .await
      .map_err(failed)?;
    let capabilities = provider.capabilities();
    if !capabilities.contains(&ProviderCapability::Encryption) && !capabilities.contains(&ProviderCapability::RemoteStorage) {
      return Err(Error::StoreReadOnly {
        key: key.to_string(),
        provider: name,
      });
    }
    Ok(Writable { secret, file, provider })
  }
}

/// A fnox secret ready for a new value.
struct Writable {
  /// The secret as declared.
  secret: SecretConfig,
  /// The config file declaring it.
  file: PathBuf,
  /// The provider that stores its values.
  provider: Box<dyn Provider>,
}

impl Lease {
  /// The lease's name in fnox.
  #[must_use]
  pub fn name(&self) -> &str {
    &self.name
  }

  /// Whether a request with this form-encoded `body` asks only for what the
  /// lease gives. An `OAuth2` client-credentials request asks for its grant
  /// type and for scopes; any other backend's request is taken as asking for
  /// the lease.
  // shortcut: only the OAuth2 grant and scopes are compared; compare other
  // backends' request bodies once a client asks for less than a lease gives.
  #[must_use]
  pub fn answers(&self, body: &[u8]) -> bool {
    let LeaseBackendConfig::Oauth2ClientCredentials { scope, .. } = &self.config else {
      return true;
    };
    let fields: BTreeMap<String, String> = form_urlencoded::parse(body).into_owned().collect();
    if fields.get("grant_type").is_some_and(|grant| grant != "client_credentials") {
      return false;
    }
    let Some(requested) = fields.get("scope") else {
      return true;
    };
    let given = scope.as_deref().unwrap_or_default();
    requested
      .split_whitespace()
      .all(|wanted| given.split_whitespace().any(|have| have == wanted))
  }

  /// The JSON body the lease's issuer answers with, carrying `decoys` (by
  /// produced variable) in place of the issued values. `None` when a value
  /// the reply carries has no decoy.
  #[must_use]
  pub fn reply(&self, decoys: &BTreeMap<String, String>, expires_in: u64) -> Option<Vec<u8>> {
    let decoy = |var: &str| decoys.get(var).cloned();
    let expires_at = rfc3339_in(expires_in);
    let body = match &self.config {
      LeaseBackendConfig::Oauth2ClientCredentials { env_var, scope, .. } => {
        let mut body = json!({"access_token": decoy(env_var)?, "token_type": "Bearer", "expires_in": expires_in});
        if let (Some(scope), Some(object)) = (scope, body.as_object_mut()) {
          object.insert("scope".to_string(), Value::from(scope.as_str()));
        }
        body
      }
      LeaseBackendConfig::GithubApp { env_var, .. } => json!({"token": decoy(env_var)?, "expires_at": expires_at}),
      LeaseBackendConfig::GithubOauth { env_var, scope, .. } => {
        json!({"access_token": decoy(env_var)?, "token_type": "bearer", "scope": scope, "expires_in": expires_in})
      }
      LeaseBackendConfig::Gitlab { env_var, scopes, .. } => {
        json!({"token": decoy(env_var)?, "scopes": scopes, "expires_at": expires_at.get(..10).unwrap_or_default()})
      }
      LeaseBackendConfig::Tailscale { env_var, .. } => json!({"key": decoy(env_var)?, "expires": expires_at}),
      LeaseBackendConfig::Cloudflare { env_var, .. } => json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": {"value": decoy(env_var)?, "expires_on": expires_at},
      }),
      LeaseBackendConfig::GcpIam { env_var, .. } => json!({"accessToken": decoy(env_var)?, "expireTime": expires_at}),
      LeaseBackendConfig::Vault { env_map, .. } => {
        let mut data = Map::new();
        for (field, var) in env_map {
          data.insert(field.clone(), Value::from(decoy(var)?));
        }
        json!({"lease_duration": expires_in, "renewable": false, "data": data})
      }
      // Backends without an issuing endpoint never become a `Lease`.
      LeaseBackendConfig::AwsSts { .. }
      | LeaseBackendConfig::AzureToken { .. }
      | LeaseBackendConfig::Kubernetes { .. }
      | LeaseBackendConfig::Command { .. } => return None,
    };
    Some(body.to_string().into_bytes())
  }
}

/// RFC 3339 time `secs` from now; empty when the clock cannot express it.
fn rfc3339_in(secs: u64) -> String {
  i64::try_from(secs)
    .ok()
    .and_then(|secs| OffsetDateTime::now_utc().checked_add(Duration::seconds(secs)))
    .and_then(|at| at.format(&Rfc3339).ok())
    .unwrap_or_default()
}

/// Declare `name` as an `oauth2-client-credentials` lease at `token_url` in
/// the fnox config fnox writes to from `dir`, creating `fnox.toml` when no
/// config is found. The client secret is the fnox secret
/// `OAUTH2_CLIENT_SECRET`, as fnox reads it. Returns the file written.
///
/// # Errors
///
/// Returns an error when the config does not read or parse, when it already
/// declares `name`, or when it cannot be written.
pub fn declare_client_credentials(dir: &Path, name: &str, token_url: &str, client_id: &str, env_var: &str) -> Result<PathBuf, Error> {
  let profiles = Config::get_profiles(&[]);
  let path = find_local_config_walk_up(dir, &profiles, DEFAULT_PROFILE);
  let io = |source| Error::ConfigIo {
    path: path.clone(),
    source,
  };
  let text = match read_to_string(&path) {
    Ok(text) => text,
    Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
    Err(err) => return Err(io(err)),
  };
  let mut doc: DocumentMut = text.parse().map_err(|source| Error::ConfigToml {
    path: path.clone(),
    source,
  })?;
  let leases = doc
    .entry("leases")
    .or_insert_with(|| {
      let mut leases = Table::new();
      leases.set_implicit(true);
      Item::Table(leases)
    })
    .as_table_like_mut();
  let Some(leases) = leases.filter(|leases| !leases.contains_key(name)) else {
    return Err(Error::LeaseExists {
      path: path.clone(),
      name: name.to_string(),
    });
  };
  let mut lease = Table::new();
  lease.insert("type", value("oauth2-client-credentials"));
  lease.insert("token_url", value(token_url));
  lease.insert("client_id", value(client_id));
  lease.insert("env_var", value(env_var));
  leases.insert(name, Item::Table(lease));
  write(&path, doc.to_string()).map_err(io)?;
  Ok(path)
}

#[cfg(test)]
mod tests {
  use arkham_test_support::IsolatedHome;
  use test_context::test_context;

  use super::*;

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn declared_lease_is_one_fnox_lists(_home: &mut IsolatedHome) {
    let dir = tempfile::tempdir().unwrap();
    write(
      dir.path().join("fnox.toml"),
      "# kept\n[secrets]\nOAUTH2_CLIENT_SECRET = { default = \"client-secret\" }\n",
    )
    .unwrap();
    let path = declare_client_credentials(
      dir.path(),
      "issuer",
      "https://auth.example.com/oauth/token",
      "agent",
      "ISSUER_TOKEN",
    )
    .unwrap();
    assert_eq!(path, dir.path().join("fnox.toml"));
    assert!(read_to_string(&path).unwrap().starts_with("# kept\n"));
    let fnox = FnoxSource::open_from(dir.path()).unwrap().expect("the project has a fnox config");
    let leases = fnox.leases(dir.path()).await.unwrap();
    let lease = leases
      .issued_at("https", "auth.example.com", 443, "/oauth/token")
      .expect("fnox lists the declared lease at its token endpoint");
    assert_eq!(lease.name(), "issuer");
    let again = declare_client_credentials(
      dir.path(),
      "issuer",
      "https://auth.example.com/oauth/token",
      "agent",
      "ISSUER_TOKEN",
    );
    assert!(matches!(again, Err(Error::LeaseExists { .. })), "{again:?}");
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn stored_secret_is_the_value_fnox_resolves_next(_home: &mut IsolatedHome) {
    let dir = tempfile::tempdir().unwrap();
    write(
      dir.path().join("fnox.toml"),
      "# kept\n[providers.plain]\ntype = \"plain\"\n\n[secrets]\nISSUER_REFRESH = { provider = \"plain\", value = \"refresh-one\" }\n",
    )
    .unwrap();
    let fnox = FnoxSource::open_from(dir.path()).unwrap().expect("the project has a fnox config");
    let handle = fnox.leases(dir.path()).await.unwrap();
    handle
      .store_secret("ISSUER_REFRESH", &SecretString::from("refresh-two"))
      .await
      .unwrap();
    let again = FnoxSource::open_from(dir.path()).unwrap().expect("the project has a fnox config");
    let value = again.value("ISSUER_REFRESH").await.unwrap();
    assert_eq!(value.as_deref(), Some("refresh-two"));
    let undeclared = handle.store_secret("NOT_DECLARED", &SecretString::from("x")).await;
    assert!(matches!(undeclared, Err(Error::StoreUndeclared { .. })), "{undeclared:?}");
  }
}
