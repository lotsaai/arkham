//! Crate error type: every fallible API returns [`Result`].

use std::error::Error as StdError;
use std::fmt::{Display, Formatter, Result as FmtResult};
use std::io::Error as IoError;
use std::result::Result as StdResult;
use std::str::Utf8Error;

use arkham_transport::Error as TransportError;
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

/// Every way a Postgres rule fails to parse, and every way its wire fails
/// after both legs settled. The proxy prefixes the rule label.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// A string's scheme is not `postgres://`.
  #[error("{leg} connection string: expected postgres://")]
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
  /// A string's percent-decoded user is not UTF-8.
  #[error("{leg} connection string: user is not utf-8")]
  UserNotUtf8 {
    /// Failing string.
    leg: Leg,
    /// Decode failure.
    #[source]
    source: Utf8Error,
  },
  /// A string's percent-decoded password is not UTF-8.
  #[error("{leg} connection string: password is not utf-8")]
  PasswordNotUtf8 {
    /// Failing string.
    leg: Leg,
    /// Decode failure.
    #[source]
    source: Utf8Error,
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
  /// The real string's `sslmode` is not a libpq mode.
  #[error("real connection string: sslmode is disable, allow, prefer, require, verify-ca or verify-full")]
  SslMode,
  /// The real string's `sslnegotiation` is not a libpq negotiation.
  #[error("real connection string: sslnegotiation is postgres or direct")]
  SslNegotiation,
  /// A trust or identity query key in the real string has no path.
  #[error("real connection string: {key} needs a path")]
  EmptyQueryPath {
    /// Query key with the empty value.
    key: &'static str,
  },
  /// A TLS file named in the real string could not be resolved.
  #[error("real connection string: {0}")]
  UpstreamMaterial(#[source] Box<arkham_config::Error>),
  /// The real string carries a query key libpq does not know here.
  #[error("real connection string: unknown query `{key}`")]
  UnknownQuery {
    /// Unknown key.
    key: String,
  },
  /// The real string names only one of `sslcert` and `sslkey`.
  #[error("real connection string: sslcert and sslkey come together")]
  CertKeyPair,
  /// A verifying `sslmode` with nothing to verify against.
  #[error("real connection string: sslmode needs `sslrootcert=<path>` to verify against")]
  VerifyNeedsRoot,
  /// A `tls` row names an env that is not the rule's own.
  #[error("tls config names `{key}` but the rule's env is `{env}`")]
  TlsEnvMismatch {
    /// Key the row names.
    key: String,
    /// The rule's env.
    env: String,
  },
  /// A postgres rule states its upstream identity outside the connection string.
  #[error("postgres states the upstream identity in its libpq URL (`sslcert`/`sslkey`), never in the rule table")]
  Identity,
  /// A postgres rule states its upstream trust outside the connection string.
  #[error("postgres states upstream trust in its libpq URL (`sslrootcert`), never in the rule table")]
  Trust,
  /// A leg's socket failed.
  #[error(transparent)]
  Io(#[from] IoError),
  /// The upstream never answered the `SSLRequest`.
  #[error("upstream never answered the TLS request")]
  TlsRequestUnanswered,
  /// Authentication did not finish inside the handshake budget.
  #[error("postgres authentication timed out")]
  AuthTimeout,
  /// SCRAM framing failed after the server offered SASL.
  #[error("postgres scram authentication: {source}")]
  Scram {
    /// Underlying protocol failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
}

impl From<Error> for TransportError {
  /// Socket failures and the auth timeout map onto the shared variants; the
  /// rest keep their source under the protocol's name.
  fn from(err: Error) -> Self {
    match err {
      Error::Io(source) => Self::Io(source),
      Error::AuthTimeout => Self::HandshakeTimeout { protocol: "postgres" },
      other => Self::Protocol {
        protocol: "postgres",
        source: Box::new(other),
      },
    }
  }
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
