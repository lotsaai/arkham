//! Crate error type: every fallible API returns [`Result`].
//!
//! The text names the field or the problem. It never includes a connection
//! string: that string carries the user and the password.

use std::result::Result as StdResult;
use std::str::Utf8Error;

use url::ParseError as UrlError;

/// Every way an SMTP rule fails to parse, plus the one wire failure. The
/// proxy prefixes the rule label.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// The string is not `smtp://` or `smtps://`.
  #[error("bad connection string: expected smtp:// or smtps://")]
  Scheme,
  /// `url` could not parse the string.
  #[error("bad connection string: {source}")]
  Url {
    /// Parser failure.
    #[source]
    source: UrlError,
  },
  /// The string has no host.
  #[error("bad connection string: empty host")]
  EmptyHost,
  /// The userinfo component is not UTF-8 after percent-decoding.
  #[error("bad connection string: the {label} is not valid UTF-8")]
  UserinfoUtf8 {
    /// `user` or `password`.
    label: &'static str,
    /// Decoder failure.
    #[source]
    source: Utf8Error,
  },
  /// AUTH has no identity.
  #[error("bad connection string: the user is required — a string with no AUTH identity maps nothing")]
  UserRequired,
  /// AUTH has no secret.
  #[error("bad connection string: the password is required — a string with no credential maps nothing")]
  PasswordRequired,
  /// An SMTP string carries a path.
  #[error("bad connection string: an SMTP string has no path")]
  Path,
  /// `starttls` was set on `smtps://`.
  #[error("bad connection string: smtps:// is already TLS; `starttls` belongs on smtp://")]
  StarttlsOnTls,
  /// `starttls` was not `required`.
  #[error("bad connection string: starttls is `required` or absent, not `{value}`")]
  StarttlsValue {
    /// The rejected value.
    value: String,
  },
  /// A query tried to restate the transport the scheme already states.
  #[error("bad connection string: smtp strings state their transport in the scheme, never in `{key}`")]
  TransportQuery {
    /// `sslmode`, `ssl`, or `sslnegotiation`.
    key: String,
  },
  /// The operator could not supply upstream TLS material.
  #[error("bad connection string: {0}")]
  UpstreamMaterial(#[from] Box<arkham_config::Error>),
  /// A path query was empty.
  #[error("bad connection string: {key} needs a path")]
  EmptyMaterial {
    /// `sslrootcert`, `sslcert`, or `sslkey`.
    key: &'static str,
  },
  /// The query key is not one this scheme accepts.
  #[error("bad connection string: unknown query `{key}`")]
  UnknownQuery {
    /// The rejected key.
    key: String,
  },
  /// Trust material on a cleartext `smtp://` string.
  #[error("bad connection string: cleartext `smtp://` carries no TLS state; trust belongs on `smtps://` or `starttls=required`")]
  TrustOnCleartext,
  /// Client identity on a cleartext `smtp://` string.
  #[error("bad connection string: cleartext `smtp://` carries no TLS state; identity belongs on `smtps://` or `starttls=required`")]
  IdentityOnCleartext,
  /// `sslcert` and `sslkey` were not paired.
  #[error("bad connection string: sslcert and sslkey come together")]
  CertKeyPair,
  /// The fake string carried an option that only the real string may set.
  #[error("bad connection string: `{key}` belongs on the real connection string")]
  FakeRealOnly {
    /// `starttls`, or a trust or identity key.
    key: String,
  },
  /// The fake string carried a query key it does not accept.
  #[error("bad connection string: the fake connection string does not accept `{key}`")]
  FakeUnknown {
    /// The rejected key.
    key: String,
  },
  /// A `tls` row names an env that is not the rule's own.
  #[error("tls config names `{key}` but the rule's env is `{env}`")]
  TlsEnvMismatch {
    /// Env the row names.
    key: String,
    /// The rule's own env.
    env: String,
  },
  /// An SMTP rule states its upstream identity outside the connection string.
  #[error("smtp states the upstream identity in its connection string (`sslcert`/`sslkey`), never in the rule table")]
  Identity,
  /// An SMTP rule states its upstream trust outside the connection string.
  #[error("smtp states upstream trust in its connection string (`sslrootcert`), never in the rule table")]
  Trust,
  /// `STARTTLS` was accepted on an upstream leg that is already TLS.
  #[error("smtp leg is already TLS")]
  LegAlreadyTls,
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
