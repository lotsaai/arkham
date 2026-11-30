//! LDAP protocol crate: the `ldap://` and `ldaps://` connection-string
//! config, the simple-bind credential swap, and the cleartext opening that
//! upgrades both legs with `StartTLS`.

mod config;
mod error;
mod machine;
mod transport;

#[cfg(test)]
mod fixture;
#[cfg(test)]
mod props;
#[cfg(test)]
mod relay_tests;

use arkham_config::{ConnectionRule, downstream_covers};
use arkham_transport::{BoxFuture, Conn, Error as TransportError, GuestStream, Protocol, Route, RuleError};

use config::LdapRoute;

pub use error::{Error, Result};

/// The LDAP protocol crate: claims `ldap://` and `ldaps://`.
#[derive(Debug, Clone, Copy)]
pub struct Ldap;

impl Protocol for Ldap {
  fn schemes(&self) -> &'static [&'static str] {
    &["ldap", "ldaps"]
  }

  fn route(&self, rule: &ConnectionRule) -> Result<Box<dyn Route>, RuleError> {
    Ok(Box::new(LdapRoute::parse(rule)?))
  }
}

impl Route for LdapRoute {
  fn covers(&self, host: Option<&str>, port: u16) -> bool {
    downstream_covers(&self.scope.downstream.host, self.scope.downstream.port, host, port)
  }

  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), TransportError>> {
    Box::pin(self.serve_stream(guest, conn))
  }
}
