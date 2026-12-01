//! The contract a protocol crate implements. A protocol crate claims URL
//! schemes; the proxy hands it the resolved config and each
//! connection-string rule stating one of them, and serves the routes it
//! returns. The proxy holds `&dyn Protocol` and `Box<dyn Route>` and names
//! no protocol crate.

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt::Debug;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use arkham_config::{ConnectionRule, ResolvedConfig};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::halves::TlsCache;
use crate::mint::MintBucket;
use crate::{Error, Result};

/// The future [`Route::serve`] returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A protocol crate's own config error.
pub type RuleError = Box<dyn StdError + Send + Sync>;

/// A guest stream any ingress hands over.
pub trait GuestStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> GuestStream for T {}

/// What the proxy knows about one guest stream and hands a [`Route`]: the
/// identity, the dial target, the replay buffer, and the shared state a TLS
/// leg and the dial read.
#[derive(Clone, Copy, Debug)]
pub struct Conn<'a> {
  /// Identity the ingress already knows, or `None` when only the capture
  /// destination is known and the identity has to be read from the protocol.
  pub host: Option<&'a str>,
  /// The destination the guest dialed.
  pub dial_host: &'a str,
  /// The port the guest dialed.
  pub port: u16,
  /// Pipelined bytes read past the ingress head.
  pub initial: &'a [u8],
  /// Budget for one handshake.
  pub budget: Duration,
  /// Burst guard on leaf issuance.
  pub mint: &'a MintBucket,
  /// `SO_MARK` for upstream dials (`None` = unmarked).
  pub fwmark: Option<u32>,
  /// The operator's resolution overrides every upstream dial honours.
  pub resolve: &'a BTreeMap<String, Vec<IpAddr>>,
  /// Guest leaves and upstream trust anchors every TLS leg shares.
  pub tls: &'a TlsCache,
}

/// A rule a protocol crate rejects, with why.
pub type Rejected<'r> = (&'r ConnectionRule, RuleError);

/// A protocol crate. The binary lists each one once.
pub trait Protocol: Send + Sync {
  /// Schemes this crate claims in a rule's connection string.
  fn schemes(&self) -> &'static [&'static str];

  /// Build this crate's routes: one per connection-string rule it claims,
  /// in rule order, plus any it serves from the grants `config` resolved.
  ///
  /// # Errors
  ///
  /// Returns the first rule that breaks this crate's connection-string law.
  fn routes<'r>(&self, config: &ResolvedConfig, rules: &[&'r ConnectionRule]) -> Result<Vec<Box<dyn Route>>, Rejected<'r>>;
}

/// One route per rule, each parsed alone by `parse`.
///
/// # Errors
///
/// Returns the first rule `parse` rejects, with why.
pub fn parse_each<'r, R, E>(
  rules: &[&'r ConnectionRule],
  parse: impl Fn(&ConnectionRule) -> Result<R, E>,
) -> Result<Vec<Box<dyn Route>>, Rejected<'r>>
where
  R: Route + 'static,
  E: StdError + Send + Sync + 'static,
{
  rules
    .iter()
    .map(|rule| match parse(rule) {
      Ok(route) => Ok(Box::new(route) as Box<dyn Route>),
      Err(source) => Err((*rule, Box::new(source) as RuleError)),
    })
    .collect()
}

/// One rule's config, served by the protocol crate that parsed it.
pub trait Route: Debug + Send + Sync {
  /// Whether this rule covers a destination. `host` is `None` when capture
  /// only knows the port.
  fn covers(&self, host: Option<&str>, port: u16) -> bool;

  /// Settle both legs of one guest stream and relay it.
  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), Error>>;
}
