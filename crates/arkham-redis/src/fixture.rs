//! Test fixture: one connection-string rule, configured the way serve loads it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use arkham_config::{AppConfig, IfMissing, Origin, ProxyCfg, RuleCfg, WorkspaceCfg};
use secrecy::SecretString;

/// One connection-string rule labelled `t` with env `DATABASE_URL`: the
/// stated fake string plus the secret-source real string.
pub(crate) fn cfg_with_db(fake: &str, real: &str) -> AppConfig {
  let mut rules = BTreeMap::new();
  rules.insert(
    "t".to_string(),
    RuleCfg {
      env: "DATABASE_URL".into(),
      value: Some(SecretString::from(fake)),
      real: Some(SecretString::from(real)),
      generated: false,
      fnox_key: None,
      allow: vec![],
      pattern: None,
      registry: None,
      oauth2: None,
      tls: BTreeMap::new(),
      ssh: BTreeMap::new(),
      if_missing: IfMissing::default(),
      origin: Origin::Declared {
        file: PathBuf::from("/fixture/arkham.toml"),
        loaded_by: vec![PathBuf::from("/fixture")],
      },
    },
  );
  AppConfig {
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
    workspace: WorkspaceCfg::default(),
    rules,
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  }
}
