//! Crate error type: every fallible API returns `Result<T, Error>`.

use std::io::Error as IoError;
use std::path::PathBuf;

use arkham_config::Error as ConfigError;
use fnox_core::FnoxError;
use toml_edit::TomlError;
use url::ParseError;

/// Every way fnox discovery and secret resolution can fail.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// fnox discovery fails.
  #[error("fnox discovery failed: {source}")]
  Discovery {
    /// Underlying discovery failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// Active profiles do not resolve.
  #[error("fnox profiles: {source}")]
  Profiles {
    /// Underlying profile failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// Declared secrets cannot be listed.
  #[error("fnox: cannot list secrets: {source}")]
  ListSecrets {
    /// Underlying listing failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// One config file does not load.
  #[error("fnox config {}: {source}", path.display())]
  ConfigFile {
    /// File that did not load.
    path: PathBuf,
    /// Underlying load failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// One secret does not read.
  #[error("fnox secret `{key}`: {source}")]
  Secret {
    /// Secret key.
    key: String,
    /// Underlying read failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// A declared key resolves to no value.
  #[error("fnox key `{key}` is declared but resolves to no value")]
  DeclaredNoValue {
    /// Secret key.
    key: String,
  },
  /// A declared key resolves to an empty value.
  #[error("fnox key `{key}` is declared but resolves to an empty value")]
  DeclaredEmpty {
    /// Secret key.
    key: String,
  },
  /// fnox records no file that declares a secret.
  #[error("fnox secret `{key}` names no file that declares it")]
  SecretWithoutSource {
    /// Secret key.
    key: String,
  },
  /// No configuration level is recorded as loading a secret's file.
  #[error("fnox secret `{key}`: no configuration level is recorded as loading {}", file.display())]
  SecretWithoutLoader {
    /// Secret key.
    key: String,
    /// The file fnox records as declaring the secret.
    file: PathBuf,
  },
  /// A rule resolves to no usable grant.
  #[error("rule `{label}` (env {env}): {detail}")]
  UnresolvedRule {
    /// Rule label.
    label: String,
    /// Rule env name.
    env: String,
    /// Why the rule drops.
    detail: String,
  },
  /// The declared leases do not list.
  #[error("fnox: cannot list leases: {source}")]
  ListLeases {
    /// Underlying listing failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// One lease cannot be set up or issued.
  #[error("fnox lease `{name}`: {source}")]
  Lease {
    /// Lease name.
    name: String,
    /// Underlying fnox failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// A lease's issuing endpoint is not a URL.
  #[error("fnox lease `{name}`: issuing endpoint is not a URL: {source}")]
  IssuingUrl {
    /// Lease name.
    name: String,
    /// Parse failure.
    #[source]
    source: ParseError,
  },
  /// The requested lease is not one the owner can issue.
  #[error("fnox lease `{name}` has no declared issuing backend")]
  LeaseNotDeclared {
    /// Requested lease name.
    name: String,
  },
  /// A delegated lease handle does not own the project's fnox.
  #[error("delegated fnox leases do not have a local owner")]
  NotLeaseOwner,
  /// The connection to the operator who owns a project's fnox was lost.
  #[error("fnox lease operator disconnected")]
  OperatorDisconnected,
  /// The operator could not complete the requested fnox operation.
  #[error("fnox lease operation failed on the operator")]
  OperatorLeaseFailed,
  /// The operator returned the result of a different operation.
  #[error("fnox lease operator returned an unexpected reply")]
  OperatorLeaseUnexpectedReply,
  /// The fnox config already declares a lease by this name.
  #[error("fnox config {}: lease `{name}` already exists", path.display())]
  LeaseExists {
    /// Config file declaring it.
    path: PathBuf,
    /// Lease name.
    name: String,
  },
  /// A fnox config file cannot be read or written.
  #[error("fnox config {}: {source}", path.display())]
  ConfigIo {
    /// File that failed.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// A fnox config file is not TOML.
  #[error("fnox config {}: {source}", path.display())]
  ConfigToml {
    /// File that did not parse.
    path: PathBuf,
    /// Underlying parse failure.
    #[source]
    source: TomlError,
  },
  /// No fnox config file declares the secret a value is written to.
  #[error("fnox secret `{key}` is not declared in a config file")]
  StoreUndeclared {
    /// Secret name.
    key: String,
  },
  /// A secret's new value has no provider to store it through.
  #[error("fnox secret `{key}` has no provider to store its new value")]
  StoreNoProvider {
    /// Secret name.
    key: String,
  },
  /// A secret's provider only reads values.
  #[error("fnox secret `{key}`: provider `{provider}` does not store values")]
  StoreReadOnly {
    /// Secret name.
    key: String,
    /// Provider name.
    provider: String,
  },
  /// The provider a secret names is not configured.
  #[error("fnox secret `{key}`: provider `{provider}` is not configured")]
  StoreProvider {
    /// Secret name.
    key: String,
    /// Provider name.
    provider: String,
  },
  /// A secret's new value cannot be stored.
  #[error("fnox secret `{key}`: cannot store its new value: {source}")]
  StoreSecret {
    /// Secret name.
    key: String,
    /// Underlying fnox failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// A registry error passes through from `arkham-config`.
  #[error(transparent)]
  Registry(Box<ConfigError>),
}

impl From<ConfigError> for Error {
  fn from(source: ConfigError) -> Self {
    Self::Registry(Box::new(source))
  }
}
