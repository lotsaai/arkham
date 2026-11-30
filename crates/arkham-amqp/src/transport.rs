//! Both legs on the shared TLS leg, then the AMQP machines. Each string's
//! scheme states its leg's transport and there is no in-band upgrade, so the
//! legs settle once and relay.

use std::path::Path;

use arkham_config::{GuestTlsMode, RootCert};
use arkham_transport::{
  Conn, Direction, Error as TransportError, FlaggedScope, GuestStream, TlsCache, TlsHalves, open_flagged, relay_guarded, relay_settled,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{AmqpRoute, AmqpScope};
use crate::machine::AmqpWire;

/// TLS halves for one connection.
struct AmqpTransport<'a> {
  tls: &'a TlsCache,
}

impl TlsHalves for AmqpTransport<'_> {
  type Scope = AmqpScope;

  fn tls(&self) -> &TlsCache {
    self.tls
  }

  fn tls_label(&self) -> &'static str {
    "amqp"
  }

  fn root_cert<'a>(&self, scope: &'a AmqpScope) -> Option<&'a RootCert> {
    scope.root_cert.as_ref()
  }

  fn client_paths<'a>(&self, scope: &'a AmqpScope) -> Option<(&'a Path, &'a Path)> {
    Some((scope.client_cert.as_deref()?, scope.client_key.as_deref()?))
  }

  fn guest_tls(&self, scope: &AmqpScope) -> GuestTlsMode {
    scope.guest_tls
  }

  fn upstream_host<'a>(&self, scope: &'a AmqpScope) -> &'a str {
    scope.upstream.host.as_str()
  }
}

impl FlaggedScope for AmqpScope {
  fn downstream_host(&self) -> &str {
    self.downstream.host.as_str()
  }

  fn is_downstream_tls(&self) -> bool {
    self.is_downstream_tls
  }

  fn upstream_host(&self) -> &str {
    self.upstream.host.as_str()
  }

  fn upstream_port(&self) -> u16 {
    self.upstream.port
  }

  fn is_upstream_tls(&self) -> bool {
    self.is_upstream_tls
  }
}

impl AmqpRoute {
  /// Settle both legs of one guest stream under the handshake budget, then
  /// relay through the AMQP machines. The password is swapped on cleartext
  /// the same way it is on TLS.
  ///
  /// # Errors
  ///
  /// Returns an error when a leg cannot be settled, read, or written, or
  /// when the real password cannot fit the minimum frame. Malformed guest
  /// traffic closes quietly instead.
  pub(crate) async fn serve_stream(&self, guest: Box<dyn GuestStream>, conn: Conn<'_>) -> Result<(), TransportError> {
    let Some(opened) = open_flagged(guest, &conn, &self.scope).await? else {
      return Ok(());
    };
    let legs = AmqpTransport { tls: conn.tls };
    let settled = legs.settle(&self.scope, opened, Some(conn.budget)).await?;
    relay_settled!(settled, relay, self)
  }
}

async fn relay<G, S>(guest: G, server: S, route: &AmqpRoute) -> Result<(), TransportError>
where
  G: AsyncRead + AsyncWrite + Unpin,
  S: AsyncRead + AsyncWrite + Unpin,
{
  let wire = |dir, swap| {
    AmqpWire::new(&route.scope, &route.label, dir, swap).map_err(|source| TransportError::Protocol {
      protocol: "amqp",
      source: Box::new(source),
    })
  };
  let mut downstream = wire(Direction::Downstream, true)?;
  let mut upstream = wire(Direction::Upstream, false)?;
  relay_guarded(guest, server, &mut downstream, &mut upstream, &[], &[]).await
}
