//! SMTP protocol crate: the `smtp://` and `smtps://` connection-string
//! config, the AUTH credential swap, and the cleartext opening that upgrades
//! both legs with `STARTTLS`.

mod config;
mod error;
mod machine;
mod session;
mod transport;

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod props;

use arkham_config::{ConnectionRule, ResolvedConfig, downstream_covers};
use arkham_transport::{BoxFuture, Conn, Error as TransportError, GuestStream, Protocol, Rejected, Route, parse_each};

use config::SmtpRoute;

pub use error::{Error, Result};

/// The SMTP protocol crate: claims `smtp://` and `smtps://`.
#[derive(Debug, Clone, Copy)]
pub struct Smtp;

impl Protocol for Smtp {
  fn schemes(&self) -> &'static [&'static str] {
    &["smtp", "smtps"]
  }

  fn routes<'r>(&self, _config: &ResolvedConfig, rules: &[&'r ConnectionRule]) -> Result<Vec<Box<dyn Route>>, Rejected<'r>> {
    parse_each(rules, SmtpRoute::parse)
  }
}

impl Route for SmtpRoute {
  fn covers(&self, host: Option<&str>, port: u16) -> bool {
    downstream_covers(&self.scope.downstream.host, self.scope.downstream.port, host, port)
  }

  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), TransportError>> {
    Box::pin(self.serve_stream(guest, conn))
  }
}
