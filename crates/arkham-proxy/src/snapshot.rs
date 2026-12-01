//! One served config and the routes the protocol crates built from it.

use std::sync::Arc;

use arkham_config::{ConnectionRule, ResolvedConfig};
use arkham_transport::{Protocol, Route};
use tokio::sync::watch::Receiver;

use crate::Error;

/// One served config: the resolved rules plus the routes protocol crates
/// built from its connection-string rules.
#[derive(Debug)]
pub struct Snapshot {
  /// Resolved rules.
  pub config: ResolvedConfig,
  /// Routes grouped by protocol in `PROTOCOLS` order, each protocol's in
  /// rule order.
  pub(crate) routes: Vec<Box<dyn Route>>,
}

/// A registered project's snapshot as it is now: a reload replaces the value,
/// and the sender is dropped when the project is unregistered.
pub type Live = Receiver<Arc<Snapshot>>;

impl Snapshot {
  /// Hand each protocol crate the resolved config and every
  /// connection-string rule whose scheme it claims.
  ///
  /// # Errors
  ///
  /// Returns an error when no protocol claims a rule's scheme, or when the
  /// claiming crate rejects the rule.
  pub(crate) fn new(config: ResolvedConfig, protocols: &[&dyn Protocol]) -> Result<Self, Error> {
    let mut claimed: Vec<Vec<&ConnectionRule>> = protocols.iter().map(|_| Vec::new()).collect();
    for rule in &config.connections {
      let Some(rules) = protocols
        .iter()
        .position(|protocol| protocol.schemes().contains(&rule.scheme()))
        .and_then(|at| claimed.get_mut(at))
      else {
        return Err(Error::UnclaimedScheme {
          label: rule.label().to_string(),
          scheme: rule.scheme(),
        });
      };
      rules.push(rule);
    }
    let mut routes = Vec::with_capacity(config.connections.len());
    for (protocol, rules) in protocols.iter().zip(&claimed) {
      let built = protocol.routes(&config, rules).map_err(|(rule, source)| Error::Rule {
        label: rule.label().to_string(),
        source,
      })?;
      routes.extend(built);
    }
    Ok(Self { config, routes })
  }
}
