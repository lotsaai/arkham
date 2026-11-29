//! Both legs on the shared TLS leg, then the SMTP dialogue. Implicit TLS
//! settles before the dialogue and relays. A cleartext guest runs the
//! opening, which may upgrade both legs with `STARTTLS`. The upstream
//! `smtps` leg, and a `starttls=required` leg after it upgrades, verify the
//! chain and the host name.

use std::path::Path;

use arkham_config::{GuestTlsMode, RootCert};
use arkham_transport::{
  Conn, Error as TransportError, FlaggedScope, GuestStream, Settled, TlsCache, TlsHalves, matched_host, open_flagged,
};

use crate::config::{SmtpRoute, SmtpScope};
use crate::session::{Dialogue, ServerLeg};

/// TLS halves for one connection.
pub(crate) struct SmtpTransport<'a> {
  tls: &'a TlsCache,
}

impl TlsHalves for SmtpTransport<'_> {
  type Scope = SmtpScope;

  fn tls(&self) -> &TlsCache {
    self.tls
  }

  fn tls_label(&self) -> &'static str {
    "smtp"
  }

  fn root_cert<'a>(&self, scope: &'a SmtpScope) -> Option<&'a RootCert> {
    scope.root_cert.as_ref()
  }

  fn client_paths<'a>(&self, scope: &'a SmtpScope) -> Option<(&'a Path, &'a Path)> {
    Some((scope.client_cert.as_deref()?, scope.client_key.as_deref()?))
  }

  fn guest_tls(&self, scope: &SmtpScope) -> GuestTlsMode {
    scope.guest_tls
  }

  fn upstream_host<'a>(&self, scope: &'a SmtpScope) -> &'a str {
    scope.upstream.host.as_str()
  }
}

impl FlaggedScope for SmtpScope {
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

impl SmtpRoute {
  /// Settle both legs of one guest stream under the handshake budget, then
  /// run the dialogue.
  ///
  /// # Errors
  ///
  /// Returns an error when a leg cannot be settled, read, written, or
  /// upgraded. Malformed guest traffic closes quietly instead.
  pub(crate) async fn serve_stream(&self, guest: Box<dyn GuestStream>, conn: Conn<'_>) -> Result<(), TransportError> {
    let Some(mut opened) = open_flagged(guest, &conn, &self.scope).await? else {
      return Ok(());
    };
    let server_name = opened.server_name.take();
    let legs = SmtpTransport { tls: conn.tls };
    let dialogue = Dialogue {
      legs: &legs,
      scope: &self.scope,
      label: &self.label,
      leaf: matched_host(server_name.as_deref(), &self.scope.downstream.host),
      budget: conn.budget,
    };
    match legs.settle(&self.scope, opened, Some(conn.budget)).await? {
      Settled::Clear { guest, server } => dialogue.open(guest, ServerLeg::Plain(server)).await,
      Settled::ServerTls { guest, server } => dialogue.open(guest, ServerLeg::Tls(Box::new(server))).await,
      Settled::GuestTls { guest, server } => dialogue.relay(guest, server).await,
      Settled::Both { guest, server } => dialogue.relay(guest, server).await,
    }
  }
}
