//! Both legs on the shared TLS leg, then the RESP machines. Each
//! connection string states its own leg's transport, so both legs settle
//! here and the machines work on plaintext whichever way either arrived.

use std::path::Path;

use arkham_config::grants::{GuestTlsMode, RootCert};
use arkham_transport::engine::Direction;
use arkham_transport::{
  Conn, Error as TransportError, FlaggedScope, GuestStream, Settled, TlsCache, TlsHalves, open_flagged, relay_guarded,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::{RedisRoute, RedisScope};
use crate::machine::Resp;

/// TLS halves for one connection. The upstream `rediss` leg verifies the
/// chain and the host name — the https precedent, not libpq's.
struct RedisTransport<'a> {
  tls: &'a TlsCache,
}

impl TlsHalves for RedisTransport<'_> {
  type Scope = RedisScope;

  fn tls(&self) -> &TlsCache {
    self.tls
  }

  fn tls_label(&self) -> &'static str {
    "redis"
  }

  fn root_cert<'a>(&self, scope: &'a RedisScope) -> Option<&'a RootCert> {
    scope.root_cert.as_ref()
  }

  fn client_paths<'a>(&self, scope: &'a RedisScope) -> Option<(&'a Path, &'a Path)> {
    Some((scope.client_cert.as_deref()?, scope.client_key.as_deref()?))
  }

  fn guest_tls(&self, scope: &RedisScope) -> GuestTlsMode {
    scope.guest_tls
  }

  fn upstream_host<'a>(&self, scope: &'a RedisScope) -> &'a str {
    scope.upstream.host.as_str()
  }
}

impl FlaggedScope for RedisScope {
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

impl RedisRoute {
  /// Settle both legs of one guest stream under the handshake budget, then
  /// relay it through the RESP machines.
  ///
  /// # Errors
  ///
  /// Returns an error when a leg cannot be settled; malformed guest traffic
  /// closes quietly instead.
  pub(crate) async fn serve_stream(&self, guest: Box<dyn GuestStream>, conn: Conn<'_>) -> Result<(), TransportError> {
    // The real string states the far end: the dial follows its host and port.
    let Some(opened) = open_flagged(guest, &conn, &self.scope).await? else {
      return Ok(());
    };
    let legs = RedisTransport { tls: conn.tls };
    match legs.settle(&self.scope, opened, Some(conn.budget)).await? {
      Settled::Clear { guest, server } => self.relay(guest, server).await,
      Settled::GuestTls { guest, server } => self.relay(guest, server).await,
      Settled::ServerTls { guest, server } => self.relay(guest, server).await,
      Settled::Both { guest, server } => self.relay(guest, server).await,
    }
  }

  /// Pump one settled pair: AUTH and HELLO reframe downstream, redaction
  /// upstream.
  async fn relay<G, S>(&self, guest: G, server: S) -> Result<(), TransportError>
  where
    G: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
  {
    let mut downstream = Resp::new(&self.scope, &self.label, Direction::Downstream);
    let mut upstream = Resp::new(&self.scope, &self.label, Direction::Upstream);
    relay_guarded(guest, server, &mut downstream, &mut upstream, &[], &[]).await
  }
}
