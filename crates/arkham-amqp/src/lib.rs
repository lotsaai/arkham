//! AMQP protocol crate: the `amqp://` and `amqps://` connection-string
//! config and the 0-9-1 and 1.0 SASL credential swap.

mod config;
mod error;
mod machine;
mod transport;

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod props;

use arkham_config::{ConnectionRule, downstream_covers};
use arkham_transport::{BoxFuture, Conn, Error as TransportError, GuestStream, Protocol, Route, RuleError};

use config::AmqpRoute;

pub use error::{Error, Result};

/// The AMQP protocol crate: claims `amqp://` and `amqps://`.
#[derive(Debug, Clone, Copy)]
pub struct Amqp;

impl Protocol for Amqp {
  fn schemes(&self) -> &'static [&'static str] {
    &["amqp", "amqps"]
  }

  fn route(&self, rule: &ConnectionRule) -> Result<Box<dyn Route>, RuleError> {
    Ok(Box::new(AmqpRoute::parse(rule)?))
  }
}

impl Route for AmqpRoute {
  fn covers(&self, host: Option<&str>, port: u16) -> bool {
    downstream_covers(&self.scope.downstream.host, self.scope.downstream.port, host, port)
  }

  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), TransportError>> {
    Box::pin(self.serve_stream(guest, conn))
  }
}
