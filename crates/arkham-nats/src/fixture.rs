//! Test fixtures: minted user seeds, a scope from two strings, and one
//! connection-string rule configured the way serve loads it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use arkham_config::{AppConfig, IfMissing, Origin, ProxyCfg, RuleCfg, WorkspaceCfg};
use secrecy::SecretString;

use crate::config::{NatsScope, NatsSeed};

/// User seed minted for tests. The `String` is the seed text a connection string carries.
pub(crate) fn mint_user() -> (String, NatsSeed) {
  let pair = nkeys::KeyPair::new_user();
  let raw = pair.seed().expect("user seed");
  let seed = NatsSeed::from_seed(&SecretString::from(raw.clone())).expect("user seed");
  (raw, seed)
}

/// One NATS scope parsed from a decoy string and a real string.
pub(crate) fn nats_scope(fake: &str, real: &str) -> NatsScope {
  NatsScope::from_strings(fake, real).expect("nats strings")
}

/// One connection-string rule labelled `t` with env `NATS_URL`: the stated
/// fake string plus the secret-source real string.
pub(crate) fn cfg_with_nats(fake: &str, real: &str) -> AppConfig {
  let mut rules = BTreeMap::new();
  rules.insert(
    "t".to_string(),
    RuleCfg {
      env: "NATS_URL".into(),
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
