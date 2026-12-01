//! Requests a project's declared lease may answer: matching the endpoint,
//! and deciding a held request once its body is whole; plus whether a flow
//! endpoint's refresh token has a place in fnox. HTTP/1 and HTTP/2 frame
//! the outcome.

use std::collections::BTreeMap;
use std::sync::Arc;

use arkham_config::Scheme;
use arkham_fnox::Leases;
use arkham_transport::{LeaseSource, MintPlan, MintStore};
use secrecy::ExposeSecret as _;
use tracing::warn;

/// Max buffered body of a request a lease may answer.
pub const MAX_LEASE_BODY: usize = 64 * 1024;

/// The leases a request leg answers, and the endpoint it reaches.
pub struct LeaseTarget {
  leases: Arc<Leases>,
  scheme: &'static str,
  host: String,
  port: u16,
}

/// What happens to a held request.
pub enum Decision {
  /// The lease answered: the issuer's JSON body, decoys in place of the
  /// issued values.
  Answer(Vec<u8>),
  /// The request asks for something the lease does not give: send it on
  /// unchanged, decoy and all.
  Forward,
  /// The lease could not answer: end the connection.
  Close,
}

impl LeaseTarget {
  /// The target for a request leg reaching `scheme://host:port`, when the
  /// project declares leases and the scheme carries HTTP.
  pub fn new(leases: Option<Arc<Leases>>, scheme: Scheme, host: &str, port: u16) -> Option<Self> {
    let scheme = match scheme {
      Scheme::Https => "https",
      Scheme::Http => "http",
      _ => return None,
    };
    Some(Self {
      leases: leases?,
      scheme,
      host: host.to_string(),
      port,
    })
  }

  /// Path of a request target when a declared lease is issued there.
  pub fn issued_at(&self, target: &str) -> Option<String> {
    let path = target.split('?').next().unwrap_or_default();
    self
      .leases
      .issued_at(self.scheme, &self.host, self.port, path)
      .map(|_| path.to_string())
  }

  /// Decide the request held at `path` with this whole `body`. An answer
  /// mints a decoy for each issued value under `label`, so it swaps back to
  /// the real value only where that grant matches.
  pub async fn decide(&self, path: &str, body: &[u8], label: &str, mint: &MintStore) -> Decision {
    let Some(lease) = self.leases.issued_at(self.scheme, &self.host, self.port, path) else {
      return Decision::Close;
    };
    if !lease.answers(body) {
      return Decision::Forward;
    }
    let obtained = match self.leases.obtain(lease).await {
      Ok(obtained) => obtained,
      Err(err) => {
        warn!(lease = lease.name(), %err, "lease not obtained; closing the connection");
        return Decision::Close;
      }
    };
    let mut decoys = BTreeMap::new();
    for (var, real) in &obtained.credentials {
      let source = LeaseSource {
        lease: lease.name().to_string(),
        field: var.clone(),
      };
      let Ok(decoy) = mint.mint_leased(label, source, real.expose_secret(), obtained.expires_in) else {
        return Decision::Close;
      };
      decoys.insert(var.clone(), decoy);
    }
    lease.reply(&decoys, obtained.expires_in).map_or(Decision::Close, Decision::Answer)
  }
}

/// Whether a refresh token the flow endpoint `plan` issues has a place in
/// the project's fnox, so a request to that endpoint may go out. A token the
/// issuer rotates that arkham cannot keep is lost, and the decoy the agent
/// holds has nothing behind it.
pub async fn refresh_keepable(plan: &MintPlan, store: Option<&Leases>) -> bool {
  let key = match plan.refresh_target() {
    Ok(None) => return true,
    Ok(Some(key)) => key,
    Err(err) => {
      warn!(label = %plan.label, %err, "token endpoint request refused; closing the connection");
      return false;
    }
  };
  let Some(store) = store else {
    warn!(label = %plan.label, key, "token endpoint request refused: the project has no fnox config; closing the connection");
    return false;
  };
  match store.can_store(key).await {
    Ok(()) => true,
    Err(err) => {
      warn!(label = %plan.label, key, %err, "token endpoint request refused; closing the connection");
      false
    }
  }
}
