//! SSH protocol crate: the guest leg that admits only the decoy key, the
//! upstream leg that presents the real identity, and the ssh config adapter.

mod context;
mod error;
mod legs;
mod route;

use arkham_config::{ConnectionRule, Grant, ResolvedConfig};
use arkham_transport::{BoxFuture, Conn, Error as TransportError, GuestStream, Protocol, Rejected, Route};
use dashmap::DashMap;

use route::SshRoute;

pub use context::{BLOB_PREFIX_SSH, adapt};
pub use error::{Error, Result};

/// The SSH protocol crate. It claims no connection-string scheme: it serves
/// the `ssh://` allow entries config resolved into grants.
#[derive(Debug, Clone, Copy)]
pub struct Ssh;

impl Protocol for Ssh {
  fn schemes(&self) -> &'static [&'static str] {
    &[]
  }

  fn routes<'r>(&self, config: &ResolvedConfig, _rules: &[&'r ConnectionRule]) -> Result<Vec<Box<dyn Route>>, Rejected<'r>> {
    Ok(
      config
        .grants
        .iter()
        .filter_map(|grant| match grant {
          Grant::Ssh { allow } => Some(allow),
          Grant::Token { .. } => None,
        })
        .flatten()
        .map(|scope| {
          Box::new(SshRoute {
            scope: scope.clone(),
            host_key: config.proxy.ssh_host_key.clone(),
            known_hosts: config.proxy.ssh_known_hosts.clone(),
            keys: DashMap::new(),
          }) as Box<dyn Route>
        })
        .collect(),
    )
  }
}

impl Route for SshRoute {
  fn covers(&self, host: Option<&str>, port: u16) -> bool {
    self.scope.covers(host, port)
  }

  fn serve<'a>(&'a self, guest: Box<dyn GuestStream>, conn: Conn<'a>) -> BoxFuture<'a, Result<(), TransportError>> {
    Box::pin(self.serve_stream(guest, conn))
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;
  use std::path::PathBuf;

  use arkham_config::{HostPat, ProxyCfg, SshScope};

  use super::*;

  fn config(grants: Vec<Grant>) -> ResolvedConfig {
    ResolvedConfig {
      proxy: ProxyCfg {
        listen: "127.0.0.1:8080".parse().unwrap(),
        handoff_socket: None,
        handoff_uid: None,
        ca_file: None,
        state_dir: None,
        root_certs: Vec::new(),
        handshake_timeout_secs: 10,
        resolve: BTreeMap::new(),
        ssh_host_key: None,
        ssh_known_hosts: None,
      },
      grants,
      connections: Vec::new(),
      plugins: Vec::new(),
    }
  }

  #[test]
  fn an_ssh_grant_routes_by_host_and_only_its_port() {
    // An ssh grant must be reached by host and port alone (transparent
    // capture); nothing else may reach it.
    let config = config(vec![Grant::Ssh {
      allow: vec![SshScope {
        host: HostPat::Exact("git.example".to_string()),
        port: 22,
        identity: PathBuf::from("/etc/arkham/ssh/t.identity").into(),
        guest_key: PathBuf::from("/etc/arkham/ssh/t.guest_key").into(),
      }],
    }]);
    let routes = Ssh.routes(&config, &[]).unwrap();
    let [route] = routes.as_slice() else {
      panic!("one route per ssh entry, got {routes:?}");
    };
    assert!(route.covers(Some("git.example"), 22), "host and port route");
    assert!(route.covers(None, 22), "port alone routes");
    assert!(!route.covers(Some("git.example"), 2222), "another port does not");
    assert!(!route.covers(Some("elsewhere.example"), 22), "another host does not");
  }
}
