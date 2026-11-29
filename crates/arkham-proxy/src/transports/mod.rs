//! Protocol transports. This root is protocol-blind: it holds the trait a
//! transport implements, the stream a transport is handed, and the context
//! a framing pair is built from. Each protocol vertical implements the
//! responsibilities it owns; the composition root (lib.rs) retains the
//! strategies, and the picker (identity.rs) routes one stream to one
//! strategy in one place. The shared TLS leg, relay, and needle engine live
//! in `arkham-transport`.

mod amqp;
mod engine;
mod http;
mod ldap;
mod nats;
mod smtp;
mod ssh;
mod tcp;

pub use amqp::transport::AmqpTransport;
#[cfg(test)]
pub use http::machine::Http;
pub use http::transport::{HttpTransport, HttpsTransport, MAX_HEAD, http_pair};
pub use ldap::transport::LdapTransport;
#[cfg(test)]
pub use nats::fixtures::{mint_user, nats_grants};
pub use nats::transport::NatsTransport;
pub use smtp::transport::SmtpTransport;
pub use ssh::transport::SshTransport;
pub use tcp::transport::{TcpTransport, splice};

use std::sync::Arc;

use arkham_config::Grant;
use arkham_plugin::Registry;
use arkham_transport::MintStore;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::Error;
use crate::identity::CandidateParams;

/// One candidate stream handed to a transport: the guest stream, the
/// dispatch params, and the scope the grants stated for it.
pub(crate) struct ServeStream<'a, G, S> {
  /// The guest's stream, plus any bytes the ingress already read.
  pub(crate) guest: G,
  /// Targets, identity material, and the shared state.
  pub(crate) params: CandidateParams<'a>,
  /// The typed scope this protocol's grants carry.
  pub(crate) scope: &'a S,
}

/// Serving one stream for one protocol: the dispatchable strategy.
pub(crate) trait Transport: Send + Sync {
  /// The typed scope this protocol's grants carry.
  type Scope: Sync;

  /// Settle both legs of one candidate stream and pump it.
  ///
  /// # Errors
  ///
  /// Returns an error when a leg cannot be settled; malformed guest
  /// traffic closes quietly instead.
  fn serve<G>(&self, stream: ServeStream<'_, G, Self::Scope>) -> impl Future<Output = Result<(), Error>>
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
    }
  }
}
