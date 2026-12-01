//! The words `specs/vocabulary.qnt` gives both proxy replays, the session
//! cgroups a sandbox's projects are registered under, and the helpers that
//! read a quint step.

use std::collections::BTreeMap;
use std::io::Error;

use arkham_config::ProxyCfg;
use quint_connect::{Result, Step};
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
pub(super) enum Sandbox {
  S1,
  S2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
pub(super) enum Project {
  P1,
  P2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
pub(super) enum SecretId {
  K1,
  K2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub(super) struct Pair {
  pub(super) sandbox: Sandbox,
  pub(super) secret: SecretId,
}

pub(super) const SANDBOXES: [Sandbox; 2] = [Sandbox::S1, Sandbox::S2];
pub(super) const PROJECTS: [Project; 2] = [Project::P1, Project::P2];
pub(super) const SECRETS: [SecretId; 2] = [SecretId::K1, SecretId::K2];

/// The session cgroup of a sandbox's project: the id capture records and the
/// registry is keyed by.
pub(super) fn cgroup(x: Sandbox, p: Project) -> u64 {
  match (x, p) {
    (Sandbox::S1, Project::P1) => 11,
    (Sandbox::S1, Project::P2) => 12,
    (Sandbox::S2, Project::P1) => 21,
    (Sandbox::S2, Project::P2) => 22,
  }
}

pub(super) fn missing(what: &str) -> Error {
  Error::other(format!("the trace has no `{what}`"))
}

pub(super) fn pick<T: DeserializeOwned>(step: &Step, name: &str) -> Result<T> {
  let value = step.nondet_picks.get(name).ok_or_else(|| missing(name))?;
  Ok(T::deserialize(value.clone())?)
}

pub(super) fn proxy_cfg() -> ProxyCfg {
  ProxyCfg {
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
  }
}
