//! What docs/engineering/requirements.md demands of a decoy, one behaviour per
//! test.

use std::collections::BTreeMap;
use std::path::PathBuf;

use secrecy::SecretString;
use sha2::{Digest as _, Sha256};

use crate::config::render_template;
use crate::{AppConfig, IfMissing, Origin, ProxyCfg, RuleCfg, SandboxDecoys, WorkspaceCfg};

use super::{Grant, resolve};

/// The decoy anyone who knows `name` computes when a decoy is a hash of the
/// secret's name rendered from `template`.
fn name_seeded(name: &str, template: &str) -> String {
  render_template(template, &hex::encode(Sha256::digest(name.as_bytes())))
}

const ENV: &str = "SERVICE_TOKEN";

/// The decoy `resolve` gives a rule named [`ENV`] holding `value`.
fn decoy(value: &str) -> String {
  let rule = RuleCfg {
    env: ENV.to_string(),
    value: Some(SecretString::from(value)),
    real: None,
    generated: false,
    fnox_key: None,
    allow: vec!["https://api.example.com:443".to_string()],
    pattern: None,
    oauth2: None,
    registry: None,
    if_missing: IfMissing::default(),
    tls: BTreeMap::new(),
    ssh: BTreeMap::new(),
    origin: Origin::Declared {
      file: PathBuf::from("/fixture/arkham.toml"),
      loaded_by: vec![PathBuf::from("/fixture")],
    },
  };
  let app = AppConfig {
    proxy: ProxyCfg {
      listen: "127.0.0.1:0".parse().unwrap(),
      handoff_socket: None,
      handoff_uid: None,
      ca_file: None,
      state_dir: None,
      ssh_host_key: None,
      ssh_known_hosts: None,
      root_certs: Vec::new(),
      handshake_timeout_secs: 10,
      resolve: BTreeMap::new(),
    },
    workspace: WorkspaceCfg::default(),
    rules: BTreeMap::from([(ENV.to_string(), rule)]),
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  };
  let resolved = resolve(&app, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap();
  resolved
    .grants
    .iter()
    .find_map(Grant::credential)
    .map(|credential| credential.fake.clone())
    .expect("the rule resolves to a credential")
}

#[test]
fn decoy_is_not_computed_from_the_secret_name() {
  let issued = decoy("realvalue-0123456789abcdef");
  let length = format!("{{hex:{}}}", issued.len());
  assert_ne!(
    issued,
    name_seeded(ENV, &length),
    "anyone who knows the secret's name can compute its decoy"
  );
}

/// Each project resolves its own rule; equal names and values leave only a
/// decoy unique to the project, or random, to tell them apart.
#[test]
fn same_name_and_value_in_two_projects_get_different_decoys() {
  let first = decoy("realvalue-0123456789abcdef");
  let second = decoy("realvalue-0123456789abcdef");
  assert_ne!(first, second, "two project secrets under one name share a decoy");
}
