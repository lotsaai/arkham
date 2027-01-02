//! Crate error type: every fallible API returns [`Result`].
//!
//! The text names the field or the problem. It never includes a connection
//! string: that string carries the bind DN and the password.

use std::result::Result as StdResult;
use std::str::Utf8Error;

use rasn::error::EncodeError;
use url::ParseError as UrlError;

/// Every way an LDAP rule fails to parse, plus the one wire failure. The
/// proxy prefixes the rule label.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// The string is not `ldap://` or `ldaps://`.
  #[error("bad connection string: expected ldap:// or ldaps://")]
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
    /// `bind dn` or `password`.
    label: &'static str,
    /// Decoder failure.
    #[source]
    source: Utf8Error,
  },
  /// The bind has no DN.
  #[error("bad connection string: the bind dn is required — a string with no credential maps nothing")]
  DnRequired,
  /// The bind has no password.
  #[error("bad connection string: the password is required — a string with no credential maps nothing")]
  PasswordRequired,
  /// An LDAP string carries a path.
  #[error("bad connection string: an ldap string has no path")]
  Path,
  /// A query tried to restate the transport the scheme already states.
  #[error("bad connection string: ldap strings state their transport in the scheme, never in `{key}`")]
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
  /// `sslcert` and `sslkey` were not paired.
  #[error("bad connection string: sslcert and sslkey come together")]
  CertKeyPair,
  /// A `tls` row names an env that is not the rule's own.
  #[error("tls config names `{key}` but the rule's env is `{env}`")]
  TlsEnvMismatch {
    /// The `tls` key.
    key: String,
    /// The rule's env.
    env: String,
  },
  /// An LDAP rule states its upstream identity outside the connection string.
  #[error("ldap states the upstream identity in its connection string (`sslcert`/`sslkey`), never in the rule table")]
  Identity,
  /// An LDAP rule states its upstream trust outside the connection string.
  #[error("ldap states upstream trust in its connection string (`sslrootcert`), never in the rule table")]
  Trust,
  /// An LDAP message this proxy built could not be encoded.
  #[error("ldap encode: {source}")]
  Encode {
    /// Encoder failure.
    #[source]
    source: EncodeError,
  },
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
