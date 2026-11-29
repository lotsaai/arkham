use arkham_config::{AmqpScope, LdapScope, SmtpScope};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::connection::{dial_marked, guest_tls_opening};
use crate::protocol::Conn;
use crate::{Error, Result};

/// First byte of a TLS record carrying a handshake.
pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;

/// Downstream opening when the scope says whether the guest leg is TLS.
#[derive(Debug)]
pub struct FlaggedOpen<G> {
  /// Guest stream, after any hello bytes were read off it.
  pub guest: G,
  /// Cleartext bytes already read, replayed when the guest leg stays clear.
  pub guest_head: Vec<u8>,
  /// Guest TLS hello and the name the leaf was minted for.
  pub guest_tls: Option<(Vec<u8>, String)>,
  /// SNI or authority captured for the swap key.
  pub server_name: Option<String>,
  /// Dialed upstream.
  pub upstream: TcpStream,
  /// Whether the upstream leg is TLS. [`open_flagged`] copies the scope flag;
  /// a protocol that negotiates the upgrade stores the negotiated result.
  pub upstream_tls: bool,
}

/// Downstream and upstream facts [`open_flagged`] reads off a grant scope.
pub trait FlaggedScope {
  /// Host the guest dialed.
  fn downstream_host(&self) -> &str;
  /// Whether the guest leg is TLS from the first byte.
  fn is_downstream_tls(&self) -> bool;
  /// Host the proxy dials.
  fn upstream_host(&self) -> &str;
  /// Port the proxy dials.
  fn upstream_port(&self) -> u16;
  /// Whether the upstream leg is TLS from the first byte.
  fn is_upstream_tls(&self) -> bool;
}

macro_rules! flagged_scope {
  ($($ty:ty),+ $(,)?) => {$(
    impl FlaggedScope for $ty {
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
  )+};
}

flagged_scope!(AmqpScope, LdapScope, SmtpScope);

/// Open the downstream leg and dial upstream. `Ok(None)` closes quietly.
///
/// # Errors
///
/// Returns an error when the hello cannot be read or the upstream dial fails.
pub async fn open_flagged<G, S: FlaggedScope>(mut guest: G, conn: &Conn<'_>, scope: &S) -> Result<Option<FlaggedOpen<G>>, Error>
where
  G: AsyncRead + AsyncWrite + Unpin,
{
  let mut server_name = conn.host.map(ToString::to_string);
  let guest_head = conn.initial.to_vec();
  let mut guest_tls = None;
  if scope.is_downstream_tls() {
    let authority = conn.host.or(Some(scope.downstream_host()));
    let Some((hello_buf, identity, sni_name)) = guest_tls_opening(&mut guest, conn.initial, conn.budget, authority, conn.mint).await?
    else {
      return Ok(None);
    };
    server_name = Some(sni_name);
    guest_tls = Some((hello_buf, identity));
  }
  let dialed = dial_marked(scope.upstream_host(), scope.upstream_port(), conn.fwmark).await?;
  Ok(Some(FlaggedOpen {
    guest,
    guest_head,
    guest_tls,
    server_name,
    upstream: dialed,
    upstream_tls: scope.is_upstream_tls(),
  }))
}

/// Captured name when it matches the downstream host, otherwise that host.
#[must_use]
pub fn matched_host<'a>(server_name: Option<&'a str>, downstream_host: &'a str) -> &'a str {
  server_name
    .filter(|name| downstream_host.eq_ignore_ascii_case(name))
    .unwrap_or(downstream_host)
}

/// The four ways a guest leg and an upstream leg can settle.
#[derive(Debug)]
pub enum Settled<ClearGuest, TlsGuest, ClearServer, TlsServer> {
  /// Both legs stay cleartext.
  Clear {
    /// Guest leg.
    guest: ClearGuest,
    /// Upstream leg.
    server: ClearServer,
  },
  /// Guest TLS, cleartext upstream.
  GuestTls {
    /// Guest leg.
    guest: TlsGuest,
    /// Upstream leg.
    server: ClearServer,
  },
  /// Cleartext guest, TLS upstream.
  ServerTls {
    /// Guest leg.
    guest: ClearGuest,
    /// Upstream leg.
    server: TlsServer,
  },
  /// TLS on both legs.
  Both {
    /// Guest leg.
    guest: TlsGuest,
    /// Upstream leg.
    server: TlsServer,
  },
}

/// Relay every settled leg pair through one function.
#[macro_export]
macro_rules! relay_settled {
  ($settled:expr, $relay:path, $($arg:expr),+ $(,)?) => {
    match $settled {
      $crate::Settled::Clear { guest, server } => $relay(guest, server, $($arg),+).await,
      $crate::Settled::GuestTls { guest, server } => $relay(guest, server, $($arg),+).await,
      $crate::Settled::ServerTls { guest, server } => $relay(guest, server, $($arg),+).await,
      $crate::Settled::Both { guest, server } => $relay(guest, server, $($arg),+).await,
    }
  };
}
