//! An HTTP machine following its project's reloads.

use std::sync::Arc;

use arkham_config::Scheme;
use arkham_transport::{CredentialPair, Direction, eligible_pairs, redaction_pairs};

use crate::snapshot::Live;

/// The endpoint one machine reaches, the grants that matched it when the
/// connection opened, and the live snapshot of its project: what the machine
/// needs to take its grant pairs again after a reload.
#[derive(Debug)]
pub struct Reload {
  live: Live,
  scheme: Scheme,
  host: String,
  port: u16,
  granted: Vec<String>,
}

impl Reload {
  /// Follow `live` for the endpoint `scheme://host:port`, which the grants
  /// labelled `granted` matched when the connection opened.
  pub fn new(live: Live, scheme: Scheme, host: &str, port: u16, granted: Vec<String>) -> Self {
    Self {
      live,
      scheme,
      host: host.to_string(),
      port,
      granted,
    }
  }

  /// The grant pairs for `dir` when the project was reloaded since the last
  /// call. A request leg keeps to the grants that matched at open: how the
  /// upstream was reached was decided for them, so a grant a reload adds
  /// does not write here. A response leg redacts every value the project
  /// now holds.
  pub fn reloaded(&mut self, dir: Direction) -> Option<Vec<CredentialPair>> {
    if !matches!(self.live.has_changed(), Ok(true)) {
      return None;
    }
    let snapshot = Arc::clone(&self.live.borrow_and_update());
    let grants = &snapshot.config.grants;
    Some(match dir {
      Direction::Downstream => eligible_pairs(grants, self.scheme, &self.host, self.port)
        .into_iter()
        .filter(|pair| self.granted.contains(&pair.label))
        .collect(),
      Direction::Upstream => redaction_pairs(grants),
    })
  }
}
