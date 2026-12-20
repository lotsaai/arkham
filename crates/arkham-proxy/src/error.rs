//! Crate error type: every fallible API returns `Result<T, Error>`.

use std::error::Error as StdError;
use std::io::Error as IoError;

use crate::connection::TrustAnchorsError;
use arkham_config::Error as ConfigError;
use arkham_config::Material;
use arkham_fnox::Error as FnoxError;
use arkham_transport::Error as TransportError;
use httparse::Error as HttparseError;
use serde_json::Error as JsonError;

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
  /// A central registration contains a CA bundle or plugin file path.
  #[cfg(any(windows, test))]
  #[error("project registration requires held CA bundles and plugin components")]
  ProjectAssetPath,
  /// A CA bundle or plugin field is too large to encode for publication.
  #[cfg(windows)]
  #[error("project assets exceed the wire format size limit")]
  ProjectAssetSize,
  /// The received project asset frame is malformed or unsupported.
  #[cfg(windows)]
  #[error("invalid project asset frame")]
  ProjectAssetFrame,
  /// The plugin's endpoint grants cannot be transferred.
  #[cfg(windows)]
  #[error("plugin `{name}`: cannot transfer endpoint grants: {source}")]
  ProjectPluginGrants {
    /// Plugin associated with the endpoint grants.
    name: String,
    /// Underlying grant snapshot failure.
    #[source]
    source: Box<ConfigError>,
  },
  /// A trust bundle does not load.
  #[error(transparent)]
  TrustAnchors(#[from] TrustAnchorsError),
  /// An entry `root_cert` relay does not build.
  #[error("trust bundle {bundle}: {source}")]
  EntryTrustBundle {
    /// The bundle.
    bundle: Material,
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
  /// An egress client identity does not build.
  #[error("client identity: {source}")]
  ClientAuthPolicy {
    /// Underlying build failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// An entry names a trust bundle the state never built.
  #[error("unknown trust bundle {bundle}")]
  UnknownTrustBundle {
    /// The missing bundle.
    bundle: Material,
  },
  /// A project was registered at cgroup id zero.
  #[error("cgroup id zero is not a project")]
  ProjectCgroup,
  /// The kernel delivered a redirect for a sandbox with no live registration.
  #[cfg(windows)]
  #[error("WFP redirect does not belong to a registered project")]
  UnknownWfpProject,
  /// The state directory does not resolve.
  #[error(transparent)]
  StateDir(Box<ConfigError>),
  /// The sandbox store cannot be listed, or a sandbox's entry cannot be
  /// created or removed.
  #[error(transparent)]
  Store(Box<ConfigError>),
  /// An issuer returned an access token for a flow with no fnox target.
  #[error("grant `{label}`: access token issued, but the flow names no access_key")]
  AccessUnbound {
    /// Grant label.
    label: String,
  },
  /// Distinct values cannot be recovered from a single fnox key.
  #[error("grant `{label}`: multiple issued values target fnox key `{key}`")]
  MintKeyConflict {
    /// Grant label.
    label: String,
    /// The shared fnox key.
    key: String,
  },
  /// An issued token needs a fnox configuration.
  #[error("the project has no fnox configuration for issued tokens")]
  MintWithoutFnox,
  /// A persisted project must be recovered before publication.
  #[error("project {project} has issued decoys to restore")]
  MintRestoreRequired {
    /// The project's cgroup id.
    project: u64,
  },
  /// The token could not be saved in fnox.
  #[error("could not store issued token under `{key}`")]
  MintStore {
    /// The target fnox key.
    key: String,
    /// Underlying write failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// The rewritten token response cannot be serialized.
  #[error("serialize minted token response: {source}")]
  MintBody {
    /// Underlying serialization failure.
    #[source]
    source: JsonError,
  },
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
  /// A lease a project obtained cannot be obtained again after a reload.
  #[error("lease `{lease}` could not be obtained again")]
  Renew {
    /// The lease's name in fnox.
    lease: String,
    /// The fnox failure.
    #[source]
    source: Box<FnoxError>,
  },
  /// A lease no longer produces a variable a decoy the agent holds stands for.
  #[error("lease `{lease}` no longer produces `{field}`")]
  RenewField {
    /// The lease's name in fnox.
    lease: String,
    /// The variable the decoy stands for.
    field: String,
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
