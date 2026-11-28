//! One served config and the routes the protocol crates built from it.

use arkham_config::grants::ResolvedConfig;
use arkham_transport::{Protocol, Route};

use crate::Error;

/// One served config: the resolved rules plus the routes protocol crates
/// built from its connection-string rules.
#[derive(Debug)]
pub struct Snapshot {
  /// Resolved rules.
  pub config: ResolvedConfig,
  /// Routes in rule order.
  pub(crate) routes: Vec<Box<dyn Route>>,
}

impl Snapshot {
  /// Parse each connection-string rule with the protocol crate that claims
  /// its scheme.
  ///
  /// # Errors
  ///
  /// Returns an error when no protocol claims a rule's scheme, or when the
  /// claiming crate rejects the rule.
  pub(crate) fn new(config: ResolvedConfig, protocols: &[&dyn Protocol]) -> Result<Self, Error> {
    let mut routes = Vec::with_capacity(config.connections.len());
    for rule in &config.connections {
      let Some(protocol) = protocols.iter().find(|protocol| protocol.schemes().contains(&rule.scheme())) else {
        return Err(Error::UnclaimedScheme {
          label: rule.label().to_string(),
          scheme: rule.scheme(),
        });
      };
      let route = protocol.route(rule).map_err(|source| Error::Rule {
        label: rule.label().to_string(),
        source,
      })?;
      routes.push(route);
    }
    Ok(Self { config, routes })
  }
}
