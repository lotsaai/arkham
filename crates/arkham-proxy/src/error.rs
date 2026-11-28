//! Crate error type: every fallible API returns `Result<T, Error>`.

use std::error::Error as StdError;
use std::io::Error as IoError;
use std::path::PathBuf;

use crate::connection::TrustAnchorsError;
use arkham_transport::Error as TransportError;
use httparse::Error as HttparseError;
use russh::Error as RusshError;

/// Every way proxy setup and connection serving can fail.
///
/// Per-connection failures mostly close quietly with a debug log; these
/// surface startup failures and the pre-auth errors the driver reports.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// A plugin error passes through.
  #[error(transparent)]
  Plugin(#[from] arkham_plugin::Error),
  /// A PKI error passes through.
  #[error(transparent)]
  Pki(#[from] arkham_pki::Error),
  /// A shared transport error passes through.
  #[error(transparent)]
  Transport(#[from] TransportError),
  /// A raw I/O failure with no extra context.
  #[error(transparent)]
  Io(#[from] IoError),
  /// An ssh leg protocol failure.
  #[error(transparent)]
  Ssh(#[from] RusshError),
  /// No ssh host key path is set or derivable for a granted ssh leg.
  #[error("ssh host key path is unset")]
  SshHostKeyUnset,
  /// An ssh leg blob does not load.
  #[error("ssh blob {path}: {source}")]
  SshRead {
    /// Blob path.
    path: PathBuf,
    /// Underlying read failure.
    #[source]
    source: IoError,
  },
  /// A CONNECT head that does not parse.
  #[error(transparent)]
  HeadParse(#[from] HttparseError),
  /// The egress trust anchors reject.
  #[error("egress trust anchors: {source}")]
  EgressTrustAnchors {
    /// Underlying anchor failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// A trust bundle does not load.
  #[error(transparent)]
  TrustAnchors(#[from] TrustAnchorsError),
  /// An entry `root_cert` relay does not build.
  #[error("trust bundle {path}: {source}", path = path.display())]
  EntryTrustBundle {
    /// Bundle path.
    path: PathBuf,
    /// Underlying relay failure.
    #[source]
    source: Box<Error>,
  },
  /// The mTLS trust store does not build.
  #[error("mtls trust store: {source}")]
  MtlsTrustStore {
    /// Underlying store failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The mTLS trust anchor does not load.
  #[error("mtls trust anchor: {source}")]
  MtlsTrustAnchor {
    /// Underlying anchor failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The MITM relay fails.
  #[error("MITM relay: {source}")]
  MitmRelay {
    /// Underlying relay failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The explicit listen socket does not build.
  #[error("explicit listen socket: {source}")]
  ListenSocket {
    /// Underlying socket failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The explicit listener does not listen.
  #[error("explicit listen: {source}")]
  Listen {
    /// Underlying listen failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The explicit listener does not bind.
  #[error("explicit bind: {source}")]
  Bind {
    /// Underlying bind failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The client head read times out.
  #[error("client head read timed out")]
  HeadTimeout,
  /// A MITM identity does not parse.
  #[error("bad MITM identity {identity}: {source}")]
  BadIdentity {
    /// Offending identity.
    identity: String,
    /// Underlying parse failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The upstream never answers the TLS request.
  #[error("upstream never answered the TLS request")]
  TlsRequestUnanswered,
  /// A secret does not fit the smallest frame either peer can negotiate.
  #[error("amqp secret of {len} bytes exceeds the minimum frame")]
  AmqpSecretTooLong {
    /// Secret length in bytes.
    len: usize,
  },
  /// A guest Open cannot reserve the withheld prefix and stay above the minimum frame size.
  #[error("amqp open max-frame-size {offered} cannot reserve {room} bytes")]
  AmqpFrameMax {
    /// Maximum the guest offered.
    offered: u32,
    /// Bytes withheld from a later frame.
    room: usize,
  },
  /// A grant is active and the guest Open could not be lowered.
  #[error("amqp open could not be lowered")]
  AmqpOpenUnlowered,
  /// Retained AMQP payload exceeded the connection carry budget.
  #[error("amqp carry holds {bytes} bytes across {entries} links")]
  AmqpCarryBudget {
    /// Total retained bytes.
    bytes: usize,
    /// Carry-map entries.
    entries: usize,
  },
  /// An SMTP leg was asked to start TLS when it was already in TLS.
  #[error("smtp leg is already TLS")]
  SmtpLegAlreadyTls,
  /// An LDAP message this proxy built could not be encoded.
  #[error("ldap encode: {source}")]
  LdapEncode {
    /// Underlying encoder failure.
    #[source]
    source: rasn::error::EncodeError,
  },
  /// Postgres authentication did not finish inside the handshake budget.
  #[error("postgres authentication timed out")]
  PostgresAuthTimeout,
  /// Postgres SCRAM framing failed after the server offered SASL.
  #[error("postgres scram authentication: {source}")]
  PostgresScram {
    /// Underlying protocol failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// An egress client identity does not build.
  #[error("client identity: {source}")]
  ClientAuthPolicy {
    /// Underlying build failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// An entry names a trust bundle the state never built.
  #[error("unknown trust bundle `{path}`", path = path.display())]
  UnknownTrustBundle {
    /// Missing bundle path.
    path: PathBuf,
  },
  /// A project was registered at cgroup id zero.
  #[error("cgroup id zero is not a project")]
  ProjectCgroup,
  /// A protocol crate rejects one of its connection-string rules.
  #[error("rule `{label}`: {source}")]
  Rule {
    /// Rule label.
    label: String,
    /// The protocol crate's own error.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// No protocol crate claims a connection-string rule's scheme.
  #[error("rule `{label}`: no protocol serves scheme `{scheme}`")]
  UnclaimedScheme {
    /// Rule label.
    label: String,
    /// The scheme the rule states.
    scheme: &'static str,
  },
}

impl Error {
  /// Registration message safe to show the agent: no paths, no secrets.
  #[must_use]
  pub fn registration_detail(&self) -> &'static str {
    if matches!(self, Self::Rule { .. } | Self::UnclaimedScheme { .. }) {
      "configuration could not be read"
    } else {
      "registration failed"
    }
  }
}
