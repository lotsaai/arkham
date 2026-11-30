//! The contract a protocol crate implements. A protocol crate claims URL
//! schemes; the proxy hands it each connection-string rule stating one of
//! them and serves the routes it returns. The proxy holds `&dyn Protocol`
//! and `Box<dyn Route>` and names no protocol crate.

use std::error::Error as StdError;
use std::fmt::Debug;
use std::pin::Pin;
use std::time::Duration;

use arkham_config::ConnectionRule;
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
/// identity, the replay buffer, and the shared state a TLS leg and the
/// dial read.
#[derive(Clone, Copy, Debug)]
pub struct Conn<'a> {
  /// Identity the ingress already knows, or `None` when only the capture
  /// destination is known and the identity has to be read from the protocol.
  pub host: Option<&'a str>,
  /// Pipelined bytes read past the ingress head.
  pub initial: &'a [u8],
  /// Budget for one handshake.
  pub budget: Duration,
  /// Burst guard on leaf issuance.
  pub mint: &'a MintBucket,
  /// `SO_MARK` for upstream dials (`None` = unmarked).
  pub fwmark: Option<u32>,
  /// Guest leaves and upstream trust anchors every TLS leg shares.
  pub tls: &'a TlsCache,
}

/// A protocol crate. The binary lists each one once.
pub trait Protocol: Send + Sync {
  /// Schemes this crate claims in a rule's connection string.
  fn schemes(&self) -> &'static [&'static str];

  /// Parse one connection-string rule into this crate's own config.
  ///
  /// # Errors
  ///
  /// Returns an error when the rule breaks this crate's connection-string law.
  fn route(&self, rule: &ConnectionRule) -> Result<Box<dyn Route>, RuleError>;

  /// Parse every rule this crate claims, in rule order, into one route per
  /// rule. The default parses each rule alone; a crate whose rules share
  /// an endpoint overrides it so each route knows the others.
  ///
  /// # Errors
  ///
  /// Returns the first rule this crate rejects, with why.
  fn routes<'r>(&self, rules: &[&'r ConnectionRule]) -> Result<Vec<Box<dyn Route>>, (&'r ConnectionRule, RuleError)> {
    rules
      .iter()
      .map(|rule| self.route(rule).map_err(|source| (*rule, source)))
      .collect()
  }
}

/// One rule's config, served by the protocol crate that parsed it.
pub trait Route: Debug + Send + Sync {
  /// Whether this rule covers a destination. `host` is `None` when capture
  /// only knows the port.
  fn covers(&self, host: Option<&str>, port: u16) -> bool;

  /// Settle both legs of one guest stream and relay it.
  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), Error>>;
}
