//! Crate error type: every fallible API returns [`Result`].
//!
//! The text names the field or the problem. It never includes a connection
//! string: that string carries the user and the password.

use std::result::Result as StdResult;
use std::str::Utf8Error;

use url::ParseError as UrlError;

/// Every way an AMQP rule fails to parse, plus the wire failures. The proxy
/// prefixes the rule label.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// The string is not `amqp://` or `amqps://`.
  #[error("bad connection string: expected amqp:// or amqps://")]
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
  /// A component is not UTF-8 after percent-decoding.
  #[error("bad connection string: the {label} is not valid UTF-8")]
  NotUtf8 {
    /// `user`, `password`, or `vhost`.
    label: &'static str,
    /// Decoder failure.
    #[source]
    source: Utf8Error,
  },
  /// The string has no user.
  #[error("bad connection string: the user is required — a string with no credential maps nothing")]
  UserRequired,
  /// The string has no password.
  #[error("bad connection string: the password is required — a string with no credential maps nothing")]
  PasswordRequired,
  /// A query tried to restate the transport the scheme already states.
  #[error("bad connection string: amqp strings state their transport in the scheme, never in `{key}`")]
  TransportQuery {
    /// `sslmode`, `ssl`, or `sslnegotiation`.
    key: String,
  },
  /// TLS material on a cleartext string, which never opens TLS.
  #[error("bad connection string: {key} is legal only on amqps://")]
  CleartextMaterial {
    /// `sslrootcert`, `sslcert`, or `sslkey`.
    key: &'static str,
  },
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
  /// An AMQP rule states its upstream identity outside the connection string.
  #[error("amqp states the upstream identity in its connection string (`sslcert`/`sslkey`), never in the rule table")]
  Identity,
  /// An AMQP rule states its upstream trust outside the connection string.
  #[error("amqp states upstream trust in its connection string (`sslrootcert`), never in the rule table")]
  Trust,
  /// A secret does not fit the smallest frame either peer can negotiate.
  #[error("amqp secret of {len} bytes exceeds the minimum frame")]
  SecretTooLong {
    /// Secret length in bytes.
    len: usize,
  },
  /// A guest Open cannot reserve the withheld prefix and stay above the minimum frame size.
  #[error("amqp open max-frame-size {offered} cannot reserve {room} bytes")]
  FrameMax {
    /// Maximum the guest offered.
    offered: u32,
    /// Bytes withheld from a later frame.
    room: usize,
  },
  /// A grant is active and the guest Open could not be lowered.
  #[error("amqp open could not be lowered")]
  OpenUnlowered,
  /// Retained AMQP payload exceeded the connection carry budget.
  #[error("amqp carry holds {bytes} bytes across {entries} links")]
  CarryBudget {
    /// Total retained bytes.
    bytes: usize,
    /// Carry-map entries.
    entries: usize,
  },
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
