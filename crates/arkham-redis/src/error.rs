//! Crate error type: every fallible API returns [`Result`].

use std::fmt::{Display, Formatter, Result as FmtResult};
use std::result::Result as StdResult;

use url::ParseError as UrlError;

/// Which of a rule's two connection strings failed. Errors name the leg and
/// never the string, because the real string carries the upstream password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leg {
  /// The fake string the rule states.
  Fake,
  /// The real string the secret source resolved.
  Real,
}

impl Display for Leg {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.write_str(match self {
      Self::Fake => "fake",
      Self::Real => "real",
    })
  }
}

/// Every way a Redis rule fails to parse. The proxy prefixes the rule label.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// A string's scheme is neither `redis://` nor `rediss://`.
  #[error("{leg} connection string: expected redis:// or rediss://")]
  BadScheme {
    /// Failing string.
    leg: Leg,
  },
  /// A string is not a URL.
  #[error("{leg} connection string does not parse: {source}")]
  Url {
    /// Failing string.
    leg: Leg,
    /// URL parse failure.
    #[source]
    source: UrlError,
  },
  /// A string names no host.
  #[error("{leg} connection string: empty host")]
  EmptyHost {
    /// Failing string.
    leg: Leg,
  },
  /// A string carries no password.
  #[error("{leg} connection string: the password is required — a string with no credential maps nothing")]
  MissingPassword {
    /// Failing string.
    leg: Leg,
  },
  /// A string's path is not one database segment.
  #[error("{leg} connection string: database is one path segment")]
  DatabaseSegments {
    /// Failing string.
    leg: Leg,
  },
  /// The real string states its transport in its query.
  #[error("real connection string: redis strings state their transport in the scheme, never in `{key}`")]
  TransportQuery {
    /// Offending query key.
    key: String,
  },
  /// A trust or identity query key in the real string has no path.
  #[error("real connection string: {key} needs a path")]
  EmptyQueryPath {
    /// Offending query key.
    key: String,
  },
  /// A TLS file named in the real string could not be resolved.
  #[error("real connection string: {0}")]
  UpstreamMaterial(#[source] Box<arkham_config::Error>),
  /// The real string carries a query key redis does not know.
  #[error("real connection string: unknown query `{key}`")]
  UnknownQuery {
    /// Offending query key.
    key: String,
  },
  /// The real string names only one of `sslcert` and `sslkey`.
  #[error("real connection string: sslcert and sslkey come together")]
  CertKeyPair,
  /// A `tls` row names an env that is not the rule's own.
  #[error("tls config names `{key}` but the rule's env is `{env}`")]
  TlsEnvMismatch {
    /// Offending key.
    key: String,
    /// Rule env name.
    env: String,
  },
  /// A redis rule states its upstream identity outside the connection string.
  #[error("redis states the upstream identity in its connection string (`sslcert`/`sslkey`), never in the rule table")]
  Identity,
  /// A redis rule states its upstream trust outside the connection string.
  #[error("redis states upstream trust in its connection string (`sslrootcert`), never in the rule table")]
  Trust,
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
