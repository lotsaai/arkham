//! What docs/engineering/requirements.md demands of the files a sandbox sees,
//! one behaviour per test.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::slice::from_ref;

use arkham_config::{FileRewrite, Registry, SandboxDecoys};
use arkham_pki::CertAuthority;
use arkham_tool_config::Decoy;
use arkham_workspace::build_expander;
use tempfile::{TempDir, tempdir};

use crate::rewrites::{RewriteInputs, write_rewrites};
use crate::test_support::{KUBE_DOC, set_env};

const ENV: &str = "GAPS_TOKEN";
/// The bearer token [`KUBE_DOC`] states, declared in fnox under [`ENV`].
const REAL: &str = "probe-token";

/// A host file prepared as a session prepares it.
struct Prepared {
  /// The operator's file.
  host: PathBuf,
  /// The copy the sandbox sees.
  twin: PathBuf,
  /// The decoy the sandbox's environment holds for [`ENV`].
  decoy: String,
  _dir: TempDir,
}

/// Prepare `text` as a declared rewrite: through its format's adapter when
/// `envs` is empty, through the raw swap of `envs` otherwise.
async fn prepare(text: &str, envs: &[&str]) -> Prepared {
  let dir = tempdir().unwrap();
  set_env("ARKHAM_CONFIG", dir.path().join("arkham").join("config.toml"));
  let host = dir.path().join("host.conf");
  fs::write(&host, text).unwrap();
  let work = dir.path().join("work");
  let mut table = SandboxDecoys::new(work.clone());
  let registry = Registry::load(None).unwrap();
  let decoy = table.global().decoy(ENV, &registry.template(ENV, None), Some(REAL.len()));
  let decoys = [Decoy {
    env: ENV.to_string(),
    value: decoy.clone(),
  }];
  let env = HashMap::from([(ENV.to_string(), REAL.to_string())]);
  let rewrite = FileRewrite {
    source: host.clone(),
    dest: "{home}/host.conf".to_string(),
    envs: envs.iter().map(ToString::to_string).collect(),
    format: None,
  };
  let outputs = write_rewrites(RewriteInputs {
    files_dir: &work.join("files"),
    root: &work,
    rewrites: from_ref(&rewrite),
    decoys: &decoys,
    env: &env,
    expander: &build_expander(HashMap::new()),
    home: "/home/eng",
    host_home: None,
    ca: &CertAuthority::generate().unwrap(),
    table: &mut table,
  })
  .await
  .unwrap();
  let twin = outputs.mounts.into_iter().next().expect("the rewrite mounts its copy").host;
  Prepared {
    host,
    twin,
    decoy,
    _dir: dir,
  }
}

#[tokio::test]
async fn kubeconfig_copy_and_environment_show_one_decoy_for_a_secret() {
  let prepared = prepare(KUBE_DOC, &[]).await;
  let copy = fs::read_to_string(&prepared.twin).unwrap();
  assert!(
    copy.contains(&prepared.decoy),
    "the kubeconfig copy carries a decoy other than the environment's {}:\n{copy}",
    prepared.decoy
  );
}

#[tokio::test]
async fn operator_edit_after_preparation_reaches_the_sandbox() {
  let prepared = prepare(&format!("{ENV}={REAL}\n"), &[ENV]).await;
  fs::write(&prepared.host, format!("{ENV}={REAL}\nadded=after-preparation\n")).unwrap();
  let copy = fs::read_to_string(&prepared.twin).unwrap();
  assert!(
    copy.contains("added=after-preparation"),
    "the sandbox reads the file as it was when the session was prepared:\n{copy}"
  );
}

#[tokio::test]
async fn kubeconfig_broken_after_preparation_fails_reads() {
  let prepared = prepare(KUBE_DOC, &[]).await;
  fs::write(&prepared.host, format!("{KUBE_DOC}broken: [\n")).unwrap();
  let read = fs::read_to_string(&prepared.twin);
  assert!(
    read.is_err(),
    "a read of a broken kubeconfig was served:\n{}",
    read.unwrap_or_default()
  );
}

#[tokio::test]
async fn agent_write_that_changes_a_secret_is_rejected() {
  let prepared = prepare(KUBE_DOC, &[]).await;
  let copy = fs::read_to_string(&prepared.twin).unwrap();
  let token = copy
    .lines()
    .find_map(|line| line.split("token:").nth(1))
    .map(|rest| rest.trim().trim_end_matches('}').trim().trim_matches(['\'', '"']).to_string())
    .expect("the kubeconfig copy states a token");
  let written = fs::write(&prepared.twin, copy.replace(&token, "agent-chosen-token"));
  assert!(written.is_err(), "the agent replaced the secret in its kubeconfig");
}
