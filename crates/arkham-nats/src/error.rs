//! Crate error type: every fallible API returns [`Result`].
//!
//! The text names the field or the problem. It never includes a connection
//! string, because the string carries the credential.

use std::fmt::{Display, Formatter, Result as FmtResult};
use std::result::Result as StdResult;
use std::str::Utf8Error;

use arkham_pki::Error as PkiError;
use arkham_tool_config::Error as ToolError;
use regex::Error as RegexError;
use url::ParseError as UrlError;

/// Which of a rule's two connection strings failed. Errors name the leg and
/// never the string, because the real string carries the upstream credential.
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

/// Every way a NATS rule or context fails to parse, plus the adapter
/// failures. The proxy prefixes the rule label.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// One of the two strings failed; `source` names the problem.
  #[error("{leg} connection string: {source}")]
  Leg {
    /// The string that failed.
    leg: Leg,
    /// The problem.
    #[source]
    source: Box<Error>,
  },
  /// The string is not `nats://` or `tls://`.
  #[error("expected nats:// or tls://")]
  Scheme,
  /// `url` could not parse the string.
  #[error("{source}")]
  Url {
    /// Parser failure.
    #[source]
    source: UrlError,
  },
  /// The string has no host.
  #[error("empty host")]
  EmptyHost,
  /// The userinfo component is not UTF-8 after percent-decoding.
  #[error("the {label} is not valid UTF-8")]
  UserinfoUtf8 {
    /// `user`, `password`, or `token`.
    label: &'static str,
    /// Decoder failure.
    #[source]
    source: Utf8Error,
  },
  /// The string has no userinfo.
  #[error("a string with no userinfo maps nothing")]
  CredentialRequired,
  /// The userinfo has a password and no user.
  #[error("a password needs a user; a lone value is a token")]
  UserRequired,
  /// A NATS string carries a path.
  #[error("a NATS string has no path")]
  Path,
  /// `handshake_first` on a cleartext `nats://` string.
  #[error("handshake_first belongs on tls://")]
  HandshakeFirstOnCleartext,
  /// `handshake_first` was not `true`.
  #[error("handshake_first is `true` or absent, not `{value}`")]
  HandshakeFirstValue {
    /// The rejected value.
    value: String,
  },
  /// A path query was empty.
  #[error("{key} needs a path")]
  EmptyMaterial {
    /// `sslrootcert`, `sslcert`, or `sslkey`.
    key: &'static str,
  },
  /// The operator could not provide material named by the real string.
  #[error(transparent)]
  UpstreamMaterial(#[from] Box<arkham_config::Error>),
  /// The query key is not one a NATS string accepts.
  #[error("unknown query `{key}`")]
  UnknownQuery {
    /// The rejected key.
    key: String,
  },
  /// Trust material on a cleartext `nats://` string.
  #[error("cleartext `nats://` carries no TLS state; trust belongs on `tls://`")]
  TrustOnCleartext,
  /// Client identity on a cleartext `nats://` string.
  #[error("cleartext `nats://` carries no TLS state; identity belongs on `tls://`")]
  IdentityOnCleartext,
  /// `sslcert` and `sslkey` were not paired.
  #[error("sslcert and sslkey come together")]
  CertKeyPair,
  /// The fake string carried an option only the real string may set.
  #[error("`{key}` belongs on the real connection string")]
  FakeRealOnly {
    /// The rejected key.
    key: String,
  },
  /// The fake string carried a query key it does not accept.
  #[error("query `{key}` is not accepted")]
  FakeUnknown {
    /// The rejected key.
    key: String,
  },
  /// The two strings use different auth kinds.
  #[error("bad connection strings: fake and real use different auth kinds")]
  AuthKindMismatch,
  /// A decoy user seed could not be minted. The source may contain a seed.
  #[error("decoy nkey seed could not be minted")]
  Decoy,
  /// The `nkey` or `creds` password is not a parseable nkey seed.
  #[error("nkey seed does not parse")]
  Seed,
  /// The seed parses and its public key is not a user key.
  #[error("nkey seed is not a user nkey")]
  UserSeed,
  /// The `creds` password is not `seed:jwt` with a three-segment user JWT.
  #[error("user jwt must be three segments with a string sub")]
  UserJwt,
  /// The JWT `sub` and the seed's public key differ.
  #[error("user jwt sub does not match the nkey seed")]
  JwtSeedMismatch,
  /// An nkey seed is a user, a password, a token, or a password segment
  /// other than the `nkey` password or the `creds` seed half.
  #[error("nkey seed is outside the nkey or creds field")]
  MisplacedSeed,
  /// A `tls` row names an env that is not the rule's own.
  #[error("tls config names `{key}` but the rule's env is `{env}`")]
  TlsEnvMismatch {
    /// Offending key.
    key: String,
    /// Rule env name.
    env: String,
  },
  /// A NATS rule states its upstream identity outside the connection string.
  #[error("nats states the upstream identity in its connection string (`sslcert`/`sslkey`), never in the rule table")]
  Identity,
  /// A NATS rule states its upstream trust outside the connection string.
  #[error("nats states upstream trust in its connection string (`sslrootcert`), never in the rule table")]
  Trust,
  /// A shared adapter operation failed.
  #[error(transparent)]
  Shared(#[from] ToolError),
  /// A decoy client pair could not be minted.
  #[error(transparent)]
  Pki(#[from] PkiError),
  /// The credentials parser could not be initialized.
  #[error("NATS credentials parser could not be initialized")]
  CredentialsRegex {
    /// The regex compilation failure.
    #[source]
    source: RegexError,
  },
}

impl Error {
  /// This failure, attributed to one of the rule's two strings.
  pub(crate) fn on(self, leg: Leg) -> Self {
    Self::Leg {
      leg,
      source: Box::new(self),
    }
  }

  /// Return a safe summary for the registering client.
  #[must_use]
  pub fn registration_summary(&self) -> &'static str {
    match self {
      Self::Shared(source) => source.registration_summary(),
      Self::CredentialsRegex { .. } | Self::Pki(_) => "configuration could not be read",
      _ => "registration failed",
    }
  }
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
