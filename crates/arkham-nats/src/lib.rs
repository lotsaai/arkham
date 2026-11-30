//! NATS protocol crate: the `nats://` and `tls://` connection-string config,
//! the CONNECT credential swap, and the NATS CLI context adapter.

mod config;
mod context;
mod error;
mod machine;
mod transport;

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod props;

use arkham_config::{ConnectionRule, downstream_covers};
use arkham_transport::{BoxFuture, Conn, Error as TransportError, GuestStream, Protocol, Route, RuleError};

use config::NatsRoute;

pub use config::NatsUrl;
pub use context::{AdaptedNats, BLOB_PREFIX_NATS, adapt};
pub use error::{Error, Leg, Result};

/// The NATS protocol crate: claims `nats://` and `tls://`.
#[derive(Debug, Clone, Copy)]
pub struct Nats;

impl Protocol for Nats {
  fn schemes(&self) -> &'static [&'static str] {
    &["nats", "tls"]
  }

  fn route(&self, rule: &ConnectionRule) -> Result<Box<dyn Route>, RuleError> {
    Ok(Box::new(NatsRoute::parse(rule)?))
  }

  /// Rules on one guest endpoint and one server leg serve each other's CONNECT.
  fn routes<'r>(&self, rules: &[&'r ConnectionRule]) -> Result<Vec<Box<dyn Route>>, (&'r ConnectionRule, RuleError)> {
    let routes = NatsRoute::parse_all(rules).map_err(|(rule, source)| (rule, source.into()))?;
    Ok(routes.into_iter().map(|route| Box::new(route) as Box<dyn Route>).collect())
  }
}

impl Route for NatsRoute {
  fn covers(&self, host: Option<&str>, port: u16) -> bool {
    downstream_covers(&self.scope.downstream.host, self.scope.downstream.port, host, port)
  }

  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), TransportError>> {
    Box::pin(self.serve_stream(guest, conn))
  }
}
