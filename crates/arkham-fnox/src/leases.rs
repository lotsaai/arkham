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

use fnox_core::FnoxError;
use fnox_core::config::{Config, SecretConfig, find_local_config_walk_up};
use fnox_core::lease::{DEFAULT_LEASE_DURATION, TempEnvGuard, load_backend_secrets, parse_duration, resolve_lease};
use fnox_core::lease_backends::LeaseBackendConfig;
use fnox_core::providers::{Provider, ProviderCapability, get_provider_resolved};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, Serializer};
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

type LeaseFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;
type LeaseExchange = dyn Fn(LeaseRequest) -> LeaseFuture<'static, LeaseReply> + Send + Sync;

/// The leases one project declares that a client obtains from an endpoint.
pub struct Leases {
  access: LeaseAccess,
}

enum LeaseAccess {
  Local(Box<LeaseOwner>),
  Delegated {
    declared: Vec<Lease>,
    exchange: Box<LeaseExchange>,
  },
}

impl Debug for Leases {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.debug_list().entries(self.declared().iter().map(Lease::name)).finish()
  }
}

/// The operator-owned fnox configuration and providers for one project.
pub struct LeaseOwner {
  config: Config,
  profiles: Vec<String>,
  project_dir: PathBuf,
  declared: Vec<Lease>,
  backends: BTreeMap<String, LeaseBackendConfig>,
}

impl Debug for LeaseOwner {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.debug_list().entries(self.declared.iter().map(Lease::name)).finish()
  }
}

/// Metadata for matching an issuer request and rendering its decoy response.
#[derive(Clone, Deserialize, Serialize)]
pub struct Lease {
  name: String,
  issuing: IssuingEndpoint,
  shape: LeaseReplyShape,
}

impl Debug for Lease {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.debug_struct("Lease").field("name", &self.name).finish_non_exhaustive()
  }
}

/// Only the parts of the endpoint needed for matching; no userinfo or query.
#[derive(Clone, Deserialize, Serialize)]
struct IssuingEndpoint {
  scheme: String,
  host: Option<String>,
  port: Option<u16>,
  path: String,
}

impl From<&Url> for IssuingEndpoint {
  fn from(url: &Url) -> Self {
    Self {
      scheme: url.scheme().to_string(),
      host: url.host_str().map(str::to_string),
      port: url.port_or_known_default(),
      path: url.path().to_string(),
    }
  }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum LeaseReplyShape {
  Oauth2ClientCredentials { env_var: String, scope: Option<String> },
  GithubApp { env_var: String },
  GithubOauth { env_var: String, scope: String },
  Gitlab { env_var: String, scopes: Vec<String> },
  Tailscale { env_var: String },
  Cloudflare { env_var: String },
  GcpIam { env_var: String },
  Vault { env_map: Vec<(String, String)> },
}

/// An operation on the operator's fnox, scoped to the project owning the exchange.
///
/// Serialized store requests contain the real value; only send them over
/// authenticated operator IPC.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseRequest {
  /// Obtain a lease listed in the project's metadata.
  Obtain {
    /// Declared lease name.
    name: String,
  },
  /// Read the value of a declared fnox secret.
  Read {
    /// Secret key.
    key: String,
  },
  /// Check whether a declared secret can be written through its provider.
  CheckStore {
    /// Secret key.
    key: String,
  },
  /// Write the new value through the secret's declared provider.
  Store {
    /// Secret key.
    key: String,
    /// Real value, redacted in debug output.
    #[serde(serialize_with = "serialize_secret")]
    value: SecretString,
  },
}

/// A successful result of an operator's fnox operation.
///
/// Serialized read and issuance results contain real values; only send them
/// over authenticated operator IPC.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseReply {
  /// Issued values and their lifetime.
  Obtained(Obtained),
  /// The stored value, or none when fnox does not declare the key.
  Read(#[serde(serialize_with = "serialize_read")] Option<SecretString>),
  /// The secret's provider supports writing it.
  CanStore,
  /// The secret was written.
  Stored,
}

/// A lease fnox issued: each produced variable with its real value, and how
/// long the lease lasts. The serialized form contains the real values.
#[derive(Debug, Deserialize, Serialize)]
pub struct Obtained {
  /// Produced variable and real value, in fnox's order.
  #[serde(serialize_with = "serialize_credentials")]
  pub credentials: Vec<(String, SecretString)>,
  /// Lifetime in seconds.
  pub expires_in: u64,
}

fn serialize_secret<S: Serializer>(value: &SecretString, serializer: S) -> Result<S::Ok, S::Error> {
  serializer.serialize_str(value.expose_secret())
}

fn serialize_read<'a, S: Serializer>(value: impl Into<Option<&'a SecretString>>, serializer: S) -> Result<S::Ok, S::Error> {
  value.into().map(ExposeSecret::expose_secret).serialize(serializer)
}

fn serialize_credentials<S: Serializer>(credentials: &[(String, SecretString)], serializer: S) -> Result<S::Ok, S::Error> {
  serializer.collect_seq(credentials.iter().map(|(name, secret)| (name, secret.expose_secret())))
}

impl FnoxSource {
  /// Prepare this project's leases with access to fnox in this process.
  ///
  /// # Errors
  ///
  /// Returns the setup errors documented by [`Self::lease_owner`].
  pub async fn leases(&self, project_dir: &Path) -> Result<Leases, Error> {
    let owner = self.lease_owner(project_dir).await?;
    Ok(Leases {
      access: LeaseAccess::Local(Box::new(owner)),
    })
  }

  /// Prepare fnox and derive safe metadata for a separate lease consumer.
  ///
  /// Run this in the operator process: finding the issuing endpoints requires
  /// resolving parent credentials just as fnox does when it issues a lease.
  ///
  /// # Errors
  ///
  /// Returns an error when the declared leases do not list, when a lease's
  /// parent credentials do not resolve, when its backend cannot be built, or
  /// when its endpoint is not a URL.
  pub async fn lease_owner(&self, project_dir: &Path) -> Result<LeaseOwner, Error> {
    let all = self
      .config
      .get_leases(&self.profiles)
      .map_err(|source| Error::ListLeases { source: Box::new(source) })?;
    let mut declared = Vec::new();
    let mut backends = BTreeMap::new();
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
      let Some(shape) = LeaseReplyShape::from_backend(&config) else {
        continue;
      };
      let issuing = Url::parse(&url).map_err(|source| Error::IssuingUrl {
        name: name.clone(),
        source,
      })?;
      backends.insert(name.clone(), config);
      declared.push(Lease {
        name,
        issuing: IssuingEndpoint::from(&issuing),
        shape,
      });
    }
    Ok(LeaseOwner {
      config: self.config.clone(),
      profiles: self.profiles.clone(),
      project_dir: project_dir.to_path_buf(),
      declared,
      backends,
    })
  }
}

impl Leases {
  /// Match and render leases locally, delegating all fnox operations to `exchange`.
  ///
  /// Bind the exchange to the operator who provided `metadata` for this
  /// project. It must return [`Error::OperatorDisconnected`] when that
  /// connection is lost; this handle never falls back to local providers.
  #[must_use]
  pub fn delegated<F, Fut>(metadata: Vec<Lease>, exchange: F) -> Self
  where
    F: Fn(LeaseRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<LeaseReply, Error>> + Send + 'static,
  {
    Self {
      access: LeaseAccess::Delegated {
        declared: metadata,
        exchange: Box::new(move |request| Box::pin(exchange(request))),
      },
    }
  }

  /// Recover the owner from a handle prepared with [`FnoxSource::leases`].
  ///
  /// # Errors
  ///
  /// Returns [`Error::NotLeaseOwner`] if this handle delegates to an operator.
  pub fn into_owner(self) -> Result<LeaseOwner, Error> {
    match self.access {
      LeaseAccess::Local(owner) => Ok(*owner),
      LeaseAccess::Delegated { .. } => Err(Error::NotLeaseOwner),
    }
  }

  fn declared(&self) -> &[Lease] {
    match &self.access {
      LeaseAccess::Local(owner) => owner.metadata(),
      LeaseAccess::Delegated { declared, .. } => declared,
    }
  }

  /// The lease issued at `scheme://host:port` + `path`, when one is.
  #[must_use]
  pub fn issued_at(&self, scheme: &str, host: &str, port: u16, path: &str) -> Option<&Lease> {
    self.declared().iter().find(|lease| {
      let issuing = &lease.issuing;
      issuing.scheme.eq_ignore_ascii_case(scheme)
        && issuing.host.as_deref().is_some_and(|issuer| issuer.eq_ignore_ascii_case(host))
        && issuing.port == Some(port)
        && issuing.path == path
    })
  }

  /// The declared lease named `name`.
  #[must_use]
  pub fn named(&self, name: &str) -> Option<&Lease> {
    self.declared().iter().find(|lease| lease.name == name)
  }

  /// Obtain `lease` from fnox, reusing a cached one it still holds.
  ///
  /// The future is boxed as a trait object: fnox's resolution nests deep
  /// enough that callers several async layers up overflow the compiler's
  /// recursion limit proving it `Send`.
  ///
  /// # Errors
  ///
  /// Returns an error if the owner disconnects, the lease is not declared,
  /// its parent credentials do not resolve, or fnox cannot issue it.
  pub fn obtain<'a>(&'a self, lease: &'a Lease) -> LeaseFuture<'a, Obtained> {
    Box::pin(async move {
      match &self.access {
        LeaseAccess::Local(owner) => owner.obtain(lease.name()).await,
        LeaseAccess::Delegated { exchange, .. } => {
          let reply = exchange(LeaseRequest::Obtain { name: lease.name.clone() }).await?;
          match reply {
            LeaseReply::Obtained(obtained) => Ok(obtained),
            _ => Err(Error::OperatorLeaseUnexpectedReply),
          }
        }
      }
    })
  }

  /// Resolve a stored secret through the same fnox configuration used for issuance.
  ///
  /// # Errors
  ///
  /// Returns an error if the owner disconnects or the secret cannot be resolved.
  pub fn stored_secret<'a>(&'a self, key: &'a str) -> LeaseFuture<'a, Option<SecretString>> {
    Box::pin(async move {
      match &self.access {
        LeaseAccess::Local(owner) => owner.stored_secret(key).await,
        LeaseAccess::Delegated { exchange, .. } => match exchange(LeaseRequest::Read { key: key.to_string() }).await? {
          LeaseReply::Read(value) => Ok(value),
          _ => Err(Error::OperatorLeaseUnexpectedReply),
        },
      }
    })
  }

  /// Check that the fnox secret `key` takes a new value: a config file
  /// declares it and its provider stores values. Boxed for the reason
  /// [`Leases::obtain`] is.
  ///
  /// # Errors
  ///
  /// Returns the error [`Leases::store_secret`] would return before writing.
  pub fn can_store<'a>(&'a self, key: &'a str) -> LeaseFuture<'a, ()> {
    Box::pin(async move {
      match &self.access {
        LeaseAccess::Local(owner) => owner.can_store(key).await,
        LeaseAccess::Delegated { exchange, .. } => match exchange(LeaseRequest::CheckStore { key: key.to_string() }).await? {
          LeaseReply::CanStore => Ok(()),
          _ => Err(Error::OperatorLeaseUnexpectedReply),
        },
      }
    })
  }

  /// Write `value` as the new value of the fnox secret `key` the way `fnox
  /// set` does: through the secret's provider (its own, else the default
  /// one), into the config file that declares it. Boxed for the reason
  /// [`Leases::obtain`] is.
  ///
  /// # Errors
  ///
  /// Returns an error if the owner disconnects, no config file declares the
  /// secret, its provider cannot store the value, or the file cannot be written.
  pub fn store_secret<'a>(&'a self, key: &'a str, value: &'a SecretString) -> LeaseFuture<'a, ()> {
    Box::pin(async move {
      match &self.access {
        LeaseAccess::Local(owner) => owner.store_secret(key, value).await,
        LeaseAccess::Delegated { exchange, .. } => {
          let request = LeaseRequest::Store {
            key: key.to_string(),
            value: value.clone(),
          };
          match exchange(request).await? {
            LeaseReply::Stored => Ok(()),
            _ => Err(Error::OperatorLeaseUnexpectedReply),
          }
        }
      }
    })
  }
}

impl LeaseOwner {
  /// The endpoint and reply metadata this operator can hand to a lease consumer.
  #[must_use]
  pub fn metadata(&self) -> &[Lease] {
    &self.declared
  }

  /// Execute an operation using only this project's operator-owned fnox.
  ///
  /// # Errors
  ///
  /// Returns an error for an unknown lease, a provider or resolution failure,
  /// or an unwritable secret. The caller should keep these diagnostics in the
  /// operator process, not serialize the underlying provider error.
  pub fn execute(&self, request: LeaseRequest) -> LeaseFuture<'_, LeaseReply> {
    Box::pin(async move {
      match request {
        LeaseRequest::Obtain { name } => self.obtain(&name).await.map(LeaseReply::Obtained),
        LeaseRequest::Read { key } => self.stored_secret(&key).await.map(LeaseReply::Read),
        LeaseRequest::CheckStore { key } => self.can_store(&key).await.map(|()| LeaseReply::CanStore),
        LeaseRequest::Store { key, value } => self.store_secret(&key, &value).await.map(|()| LeaseReply::Stored),
      }
    })
  }

  async fn obtain(&self, name: &str) -> Result<Obtained, Error> {
    let config = self
      .backends
      .get(name)
      .ok_or_else(|| Error::LeaseNotDeclared { name: name.to_string() })?;
    let failed = |source| Error::Lease {
      name: name.to_string(),
      source: Box::new(source),
    };
    let duration = parse_duration(config.duration().unwrap_or(DEFAULT_LEASE_DURATION)).map_err(failed)?;
    let credentials = {
      let _env = BACKEND_ENV.lock().await;
      let mut guard = TempEnvGuard::default();
      let _files = load_backend_secrets(config, &self.config, &self.profiles, &mut guard)
        .await
        .map_err(failed)?;
      resolve_lease(name, config, &self.config, &self.profiles, &self.project_dir, None, "arkham", false)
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
  }

  async fn stored_secret(&self, key: &str) -> Result<Option<SecretString>, Error> {
    resolve_value(&self.config, &self.profiles, key)
      .await
      .map(|value| value.map(SecretString::from))
  }

  async fn can_store(&self, key: &str) -> Result<(), Error> {
    self.writable(key).await.map(drop)
  }

  async fn store_secret(&self, key: &str, value: &SecretString) -> Result<(), Error> {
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
    // Provider capabilities alone do not make the declaration writable. Reject
    // a pinned source before the issuer or provider can rotate the live value.
    let target = tokio::fs::OpenOptions::new().write(true).open(&file).await.map_err(|source| {
      failed(FnoxError::ConfigWriteFailed {
        path: file.clone(),
        source,
      })
    })?;
    drop(target);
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

impl LeaseReplyShape {
  fn from_backend(config: &LeaseBackendConfig) -> Option<Self> {
    Some(match config {
      LeaseBackendConfig::Oauth2ClientCredentials { env_var, scope, .. } => Self::Oauth2ClientCredentials {
        env_var: env_var.clone(),
        scope: scope.clone(),
      },
      LeaseBackendConfig::GithubApp { env_var, .. } => Self::GithubApp { env_var: env_var.clone() },
      LeaseBackendConfig::GithubOauth { env_var, scope, .. } => Self::GithubOauth {
        env_var: env_var.clone(),
        scope: scope.clone(),
      },
      LeaseBackendConfig::Gitlab { env_var, scopes, .. } => Self::Gitlab {
        env_var: env_var.clone(),
        scopes: scopes.clone(),
      },
      LeaseBackendConfig::Tailscale { env_var, .. } => Self::Tailscale { env_var: env_var.clone() },
      LeaseBackendConfig::Cloudflare { env_var, .. } => Self::Cloudflare { env_var: env_var.clone() },
      LeaseBackendConfig::GcpIam { env_var, .. } => Self::GcpIam { env_var: env_var.clone() },
      LeaseBackendConfig::Vault { env_map, .. } => Self::Vault {
        env_map: env_map.iter().map(|(field, var)| (field.clone(), var.clone())).collect(),
      },
      // These backends have no issuing endpoint.
      LeaseBackendConfig::AwsSts { .. }
      | LeaseBackendConfig::AzureToken { .. }
      | LeaseBackendConfig::Kubernetes { .. }
      | LeaseBackendConfig::Command { .. } => return None,
    })
  }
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
    let LeaseReplyShape::Oauth2ClientCredentials { scope, .. } = &self.shape else {
      return true;
    };
    let mut grant = None;
    let mut requested = None;
    for (key, value) in form_urlencoded::parse(body) {
      match key.as_ref() {
        "grant_type" => grant = Some(value),
        "scope" => requested = Some(value),
        _ => {}
      }
    }
    if grant.is_some_and(|grant| grant != "client_credentials") {
      return false;
    }
    let Some(requested) = requested else {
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
    let decoy = |var: &str| decoys.get(var).map(String::as_str);
    let expires_at = || rfc3339_in(expires_in);
    let body = match &self.shape {
      LeaseReplyShape::Oauth2ClientCredentials { env_var, scope } => {
        let mut body = json!({"access_token": decoy(env_var)?, "token_type": "Bearer", "expires_in": expires_in});
        if let (Some(scope), Some(object)) = (scope, body.as_object_mut()) {
          object.insert("scope".to_string(), Value::from(scope.as_str()));
        }
        body
      }
      LeaseReplyShape::GithubApp { env_var } => json!({"token": decoy(env_var)?, "expires_at": expires_at()}),
      LeaseReplyShape::GithubOauth { env_var, scope } => {
        json!({"access_token": decoy(env_var)?, "token_type": "bearer", "scope": scope, "expires_in": expires_in})
      }
      LeaseReplyShape::Gitlab { env_var, scopes } => {
        json!({"token": decoy(env_var)?, "scopes": scopes, "expires_at": expires_at().get(..10).unwrap_or_default()})
      }
      LeaseReplyShape::Tailscale { env_var } => json!({"key": decoy(env_var)?, "expires": expires_at()}),
      LeaseReplyShape::Cloudflare { env_var } => json!({
        "success": true,
        "errors": [],
        "messages": [],
        "result": {"value": decoy(env_var)?, "expires_on": expires_at()},
      }),
      LeaseReplyShape::GcpIam { env_var } => json!({"accessToken": decoy(env_var)?, "expireTime": expires_at()}),
      LeaseReplyShape::Vault { env_map } => {
        let mut data = Map::new();
        for (field, var) in env_map {
          data.insert(field.clone(), Value::from(decoy(var)?));
        }
        json!({"lease_duration": expires_in, "renewable": false, "data": data})
      }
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
  use std::sync::Arc;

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
      "https://auth.example.com/oauth/token?private=issuer-query",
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

    let owner = leases.into_owner().unwrap();
    let metadata = serde_json::to_string(owner.metadata()).unwrap();
    assert!(!metadata.contains("issuer-query"));
    assert!(!metadata.contains("client-secret"));
    assert!(!metadata.contains("client_id"));
    let delegated = Leases::delegated(serde_json::from_str(&metadata).unwrap(), |_| async {
      Err(Error::OperatorDisconnected)
    });
    assert!(delegated.issued_at("https", "auth.example.com", 80, "/oauth/token").is_none());
    let lease = delegated
      .issued_at("HTTPS", "AUTH.EXAMPLE.COM", 443, "/oauth/token")
      .expect("metadata retains the issuer path and effective port");
    assert!(lease.answers(b"grant_type=client_credentials"));
    assert!(!lease.answers(b"grant_type=refresh_token"));
    assert!(!lease.answers(b"scope=write"));
    let decoys = BTreeMap::from([("ISSUER_TOKEN".to_string(), "guest-decoy".to_string())]);
    let body = lease.reply(&decoys, 60).expect("metadata retains the reply shape");
    assert_eq!(
      serde_json::from_slice::<Value>(&body).unwrap(),
      json!({"access_token": "guest-decoy", "token_type": "Bearer", "expires_in": 60}),
    );
    assert!(matches!(delegated.obtain(lease).await, Err(Error::OperatorDisconnected)));
    assert!(matches!(
      delegated.stored_secret("ISSUER_TOKEN").await,
      Err(Error::OperatorDisconnected)
    ));
    assert!(matches!(
      delegated.can_store("ISSUER_TOKEN").await,
      Err(Error::OperatorDisconnected)
    ));
    assert!(matches!(
      delegated.store_secret("ISSUER_TOKEN", &SecretString::from("new-value")).await,
      Err(Error::OperatorDisconnected)
    ));
    assert!(matches!(delegated.into_owner(), Err(Error::NotLeaseOwner)));

    let again = declare_client_credentials(
      dir.path(),
      "issuer",
      "https://auth.example.com/oauth/token",
      "agent",
      "ISSUER_TOKEN",
    );
    assert!(matches!(again, Err(Error::LeaseExists { .. })), "{again:?}");
  }

  #[cfg(windows)]
  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn a_pinned_source_is_not_advertised_as_writable(_home: &mut IsolatedHome) {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt as _;

    const FILE_SHARE_READ: u32 = 1;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fnox.toml");
    write(
      &path,
      "[providers.plain]\ntype = \"plain\"\n\n[secrets]\nISSUER_REFRESH = { provider = \"plain\", value = \"refresh-one\" }\n",
    )
    .unwrap();
    let fnox = FnoxSource::open_from(dir.path()).unwrap().unwrap();
    let owner = fnox.lease_owner(dir.path()).await.unwrap();
    let pin = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();

    let request = || LeaseRequest::CheckStore {
      key: "ISSUER_REFRESH".into(),
    };
    let error = owner.execute(request()).await.unwrap_err();
    assert!(matches!(
      error,
      Error::StoreSecret { source, .. }
        if matches!(source.as_ref(), FnoxError::ConfigWriteFailed { source, .. }
          if source.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
    ));

    drop(pin);
    assert!(matches!(owner.execute(request()).await.unwrap(), LeaseReply::CanStore));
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

    let owner = Arc::new(again.lease_owner(dir.path()).await.unwrap());
    let delegated = Leases::delegated(owner.metadata().to_vec(), move |request| {
      let owner = Arc::clone(&owner);
      async move {
        let request = serde_json::to_vec(&request).unwrap();
        let reply = owner.execute(serde_json::from_slice(&request).unwrap()).await?;
        let reply = serde_json::to_vec(&reply).unwrap();
        Ok(serde_json::from_slice(&reply).unwrap())
      }
    });
    let read = delegated.stored_secret("ISSUER_REFRESH").await.unwrap();
    assert_eq!(read.as_ref().map(ExposeSecret::expose_secret), Some("refresh-two"));
    let undeclared = delegated.can_store("NOT_DECLARED").await;
    assert!(matches!(undeclared, Err(Error::StoreUndeclared { .. })), "{undeclared:?}");
    delegated.can_store("ISSUER_REFRESH").await.unwrap();
    delegated
      .store_secret("ISSUER_REFRESH", &SecretString::from("refresh-three"))
      .await
      .unwrap();
    let reopened = FnoxSource::open_from(dir.path()).unwrap().unwrap();
    assert_eq!(reopened.value("ISSUER_REFRESH").await.unwrap().as_deref(), Some("refresh-three"));
  }
}
