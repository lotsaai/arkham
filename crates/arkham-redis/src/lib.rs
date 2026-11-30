//! Redis protocol crate: the `redis://` and `rediss://` connection-string
//! config, the RESP `AUTH` and `HELLO` credential swap, and the transport
//! that settles both legs on the shared TLS leg.

mod config;
mod error;
mod machine;
mod transport;

#[cfg(test)]
mod fixture;

use arkham_config::{ConnectionRule, ResolvedConfig, downstream_covers};
use arkham_transport::{BoxFuture, Conn, Error as TransportError, GuestStream, Protocol, Rejected, Route, parse_each};

use config::RedisRoute;

pub use config::{RedisLeg, RedisScope, RedisUrl};
pub use error::{Error, Leg, Result};

/// The Redis protocol crate: claims `redis://` and `rediss://`.
#[derive(Debug, Clone, Copy)]
pub struct Redis;

impl Protocol for Redis {
  fn schemes(&self) -> &'static [&'static str] {
    &["redis", "rediss"]
  }

  fn routes<'r>(&self, _config: &ResolvedConfig, rules: &[&'r ConnectionRule]) -> Result<Vec<Box<dyn Route>>, Rejected<'r>> {
    parse_each(rules, RedisRoute::parse)
  }
}

impl Route for RedisRoute {
  fn covers(&self, host: Option<&str>, port: u16) -> bool {
    downstream_covers(&self.scope.downstream.host, self.scope.downstream.port, host, port)
  }

  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), TransportError>> {
    Box::pin(self.serve_stream(guest, conn))
  }
}
