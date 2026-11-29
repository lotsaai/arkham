//! Postgres protocol crate: the `postgres://` connection-string config with
//! libpq's `sslmode` grammar, the pgwire greeting and SCRAM credential swap,
//! and the transport that settles both legs on the shared TLS leg.

mod auth;
mod config;
mod error;
mod machine;
mod transport;

#[cfg(test)]
mod fixture;

use arkham_config::{ConnectionRule, downstream_covers};
use arkham_transport::{BoxFuture, Conn, Error as TransportError, GuestStream, Protocol, Route, RuleError};

use config::PostgresRoute;

pub use config::{PostgresLeg, PostgresScope, PostgresUrl, SslMode, SslNegotiation};
pub use error::{Error, Leg, Result};

/// The Postgres protocol crate: claims `postgres://`.
#[derive(Debug, Clone, Copy)]
pub struct Postgres;

impl Protocol for Postgres {
  fn schemes(&self) -> &'static [&'static str] {
    &["postgres"]
  }

  fn route(&self, rule: &ConnectionRule) -> Result<Box<dyn Route>, RuleError> {
    Ok(Box::new(PostgresRoute::parse(rule)?))
  }
}

impl Route for PostgresRoute {
  fn covers(&self, host: Option<&str>, port: u16) -> bool {
    downstream_covers(&self.scope.downstream.host, self.scope.downstream.port, host, port)
  }

  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), TransportError>> {
    Box::pin(self.serve_stream(guest, conn))
  }
}
