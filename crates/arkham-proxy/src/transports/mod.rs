//! Protocol transports. This root is protocol-blind: it holds the trait a
//! transport implements, the stream a transport is handed, and the context
//! a framing pair is built from. Each protocol vertical implements the
//! responsibilities it owns; the composition root (lib.rs) retains the
//! strategies, and the picker (identity.rs) routes one stream to one
//! strategy in one place. The shared TLS leg, relay, and needle engine live
//! in `arkham-transport`.

mod engine;
mod http;
mod tcp;
mod unscoped;

#[cfg(test)]
pub use http::machine::Http;
pub use http::transport::{HttpTransport, HttpsTransport, MAX_HEAD, http_pair};
pub use tcp::transport::TcpTransport;
pub use unscoped::UnscopedTransport;

use std::sync::Arc;

use arkham_config::Grant;
use arkham_fnox::Leases;
use arkham_plugin::Registry;
use arkham_transport::MintStore;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::Error;
use crate::identity::CandidateParams;
use crate::projects::Known;
use crate::snapshot::Live;

/// One candidate stream handed to a transport: the guest stream and the
/// dispatch params.
pub(crate) struct ServeStream<'a, G> {
  /// The guest's stream, plus any bytes the ingress already read.
  pub(crate) guest: G,
  /// Targets, identity material, and the shared state.
  pub(crate) params: CandidateParams<'a>,
}

/// Serving one stream for one protocol: the dispatchable strategy.
pub(crate) trait Transport: Send + Sync {
  /// Settle both legs of one candidate stream and pump it.
  ///
  /// # Errors
  ///
  /// Returns an error when a leg cannot be settled; malformed guest
  /// traffic closes quietly instead.
  fn serve<G>(&self, stream: ServeStream<'_, G>) -> impl Future<Output = Result<(), Error>>
  where
    G: AsyncRead + AsyncWrite + Unpin + Send + 'static;
}

/// Borrowed construction context for a framing pair: grants authorize,
/// plugins hook, and the connection identity scopes both.
pub struct PairCtx<'a> {
  /// Grant source for eligible pairs.
  pub(crate) grants: &'a [Grant],
  /// Connection endpoint host.
  pub(crate) host: &'a str,
  /// Connection endpoint port.
  pub(crate) port: u16,
  /// Per-connection plugin registry.
  pub(crate) plugins: Arc<Registry>,
  /// Runtime token-mint store; `None` keeps value-swap-only behavior.
  pub(crate) mint: Option<MintStore>,
  /// Other projects' real values to decoys, redacted from responses.
  pub(crate) known: Known,
  /// Leases the connection's project declares, answered on request legs.
  pub(crate) leases: Option<Arc<Leases>>,
  /// The project's live snapshot: HTTP machines take its grant pairs again
  /// at each message after a reload.
  pub(crate) live: Option<Live>,
}

impl<'a> PairCtx<'a> {
  /// Grants, plugins, port, and the mint store from `params`, keyed by `host`.
  #[must_use]
  pub(crate) fn new(params: &CandidateParams<'a>, host: &'a str) -> Self {
    Self {
      grants: &params.snapshot.grants,
      host,
      port: params.port,
      plugins: params.state.plugins_for(params.cgroup_id),
      mint: Some(params.state.mint_for(params.cgroup_id)),
      known: params.state.known(params.cgroup_id),
      leases: params.state.leases_for(params.cgroup_id),
      live: params.live.cloned(),
    }
  }
}
