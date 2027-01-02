//! Prepare projected files and grants for host sessions.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use arkham_config::{AppConfig, GuestTlsMode, Registry, SandboxDecoys, config_dir, project_profiles_dir};
use arkham_fnox::FnoxSource;
#[cfg(test)]
use arkham_pki::CertAuthority;
use arkham_pki::ClientCertificateIssuer;
use dirs::home_dir;
use xpanda::Xpanda;

use crate::ambient::{DeriveInputs, derive_sources};
use crate::error::Error;
use crate::rewrites::{RewriteInputs, write_rewrites};
use arkham_paths::Mount;
use arkham_profiles::{ProfileRoots, profile_mounts};
use arkham_tool_config::{Decoy, RewriteAdapted};
use arkham_workspace::{Layout, build_expander, expand_path, expand_value, resolution_env};
use arkham_workspace::{Selection, validate_passthrough};

/// What every preparation derives from a project: its grants, decoys and
/// decoy twins. The mounts only a launch plan needs come from its methods.
pub(crate) struct HostMaterial {
  /// Workspace config with its rules resolved, before the adapter rules
  /// join it.
  pub config: AppConfig,
  /// Fnox source discovered from the project root.
  pub fnox: Option<FnoxSource>,
  /// Registry joined against that source.
  pub registry: Registry,
  /// Decoy env values.
  pub decoys: Vec<Decoy>,
  /// The sandbox's scoped decoy tables every decoy above came from.
  pub table: SandboxDecoys,
  /// Adapter grants, their real material held in memory.
  pub grants: Vec<RewriteAdapted>,
  /// Include mounts, workspace root included.
  pub mounts: Vec<Mount>,
  /// Rewritten file mounts.
  pub file_mounts: Vec<Mount>,
  /// Real files which are protected even when the native twin uses another path.
  #[cfg(windows)]
  pub rewrite_originals: Vec<PathBuf>,
  /// Native tool configuration pointers for the workload.
  #[cfg(windows)]
  pub tool_env: Vec<(&'static str, String)>,
  /// Names copied through from the operator environment.
  pub passthrough: Vec<String>,
  /// Configured shell, when one is set.
  pub shell: Option<String>,
  /// Workspace root.
  pub workspace: PathBuf,
  /// Mount layout the material was prepared in.
  layout: Layout,
}

impl HostMaterial {
  /// The tool-config mounts for the selected profile.
  ///
  /// # Errors
  ///
  /// Returns an error when a `[tools.*]` name or `config_dir` is invalid, or
  /// a profile directory cannot be created.
  pub fn profile_mounts(&self) -> Result<Vec<Mount>, Error> {
    let global_profiles = config_dir().map(|dir| dir.join("profiles"));
    let project_profiles = project_profiles_dir(self.layout.root());
    let roots = ProfileRoots {
      project: Some(project_profiles.as_path()),
      global: global_profiles.as_deref(),
    };
    Ok(profile_mounts(
      &roots,
      self.config.workspace.profile_name(),
      &self.config.tools,
      self.layout.home(),
    )?)
  }

  /// Guest identity pairs for the project's rules that request mTLS, minted
  /// from `ca`, kept in the decoy table and mounted read-only at their
  /// declared container paths; none when no rule requests one.
  ///
  /// # Errors
  ///
  /// Returns an error when a pair cannot be minted or written.
  pub fn guest_identity_mounts(&mut self, ca: &dyn ClientCertificateIssuer) -> Result<Vec<Mount>, Error> {
    let mtls = self
      .config
      .rules
      .values()
      .any(|rule| rule.tls.values().any(|tls| tls.guest_tls_mode == GuestTlsMode::Mtls));
    if !mtls {
      return Ok(Vec::new());
    }
    let guests_dir = self.layout.guests_dir();
    Ok(
      self
        .layout
        .guest_identity_mounts(&self.config.rules, ca, &guests_dir, &mut self.table)?,
    )
  }
}

struct StackBuilder<'a> {
  /// Mount layout: root, container home, and host home every mount resolves
  /// against.
  layout: Layout,
  /// The CA the adapters mint guest identities from.
  ca: &'a dyn ClientCertificateIssuer,
  /// Secret selection: fnox discovery joined against the registry.
  selection: Selection,
  /// The workspace's merged config.
  config: AppConfig,
  /// Expansion environment: the process env plus fnox-resolved names.
  env: HashMap<String, String>,
  /// Xpanda expander built over `env`.
  expander: Xpanda,
  /// Include-derived mounts, deepest path first.
  mounts: Vec<Mount>,
  /// `SandboxDecoys` for the agent environment, from [`StackBuilder::secrets`].
  decoys: Vec<Decoy>,
  /// The sandbox's scoped decoy tables.
  table: SandboxDecoys,
  /// Adapter grants from rewrites and ambient sources.
  grants: Vec<RewriteAdapted>,
  /// Rewritten-file mounts, from [`StackBuilder::rewrites`] and
  /// [`StackBuilder::ambient`].
  file_mounts: Vec<Mount>,
  #[cfg(windows)]
  rewrite_originals: Vec<PathBuf>,
  #[cfg(windows)]
  tool_env: Vec<(&'static str, String)>,
}

impl<'a> StackBuilder<'a> {
  /// Resolve the registry, fnox, and include mounts for `config`.
  ///
  /// # Errors
  ///
  /// Returns an error when the registry fails to load, when value
  /// resolution fails, or when a path fails to expand.
  async fn resolve(
    root: &Path,
    config: AppConfig,
    scratch: &Path,
    ca: &'a dyn ClientCertificateIssuer,
    table: SandboxDecoys,
    selection: Selection,
  ) -> Result<Self, Error> {
    // The Windows Known Folder lookup ignores IsolatedHome's profile override.
    let host = if cfg!(all(test, windows)) {
      std::env::home_dir()
    } else {
      home_dir()
    };
    let raw_home = host.clone().ok_or(Error::NoHome)?.to_string_lossy().into_owned();
    let referenced = config.workspace.referenced_variables(&[raw_home.as_str()]);
    let env = resolution_env(&selection.registry, selection.fnox.as_ref(), &referenced).await?;
    let expander = build_expander(env.clone());
    let home = expand_value(&expander, &raw_home)?;
    let layout = Layout::new(root, home, host).with_scratch(scratch.to_path_buf());
    let includes: Vec<PathBuf> = config
      .workspace
      .include
      .iter()
      .map(|entry| expand_path(&expander, &entry.to_string_lossy()).map(PathBuf::from))
      .collect::<arkham_workspace::Result<_>>()?;
    let mounts = layout.include_mounts(&includes)?;
    Ok(Self {
      layout,
      ca,
      selection,
      config,
      env,
      expander,
      mounts,
      decoys: Vec::new(),
      table,
      grants: Vec::new(),
      file_mounts: Vec::new(),
      #[cfg(windows)]
      rewrite_originals: Vec::new(),
      #[cfg(windows)]
      tool_env: Vec::new(),
    })
  }

  /// Resolve the rules' real values, then select the decoys the agent
  /// environment holds: a connection rule uses its stated fake string,
  /// and a token rule uses the sandbox decoy shared with its grant.
  /// Check the passthrough names against them.
  ///
  /// # Errors
  ///
  /// Returns an error when a rule fails to resolve, or when a passthrough
  /// name overlaps a rule env or a selected decoy.
  async fn secrets(mut self, claimed: &[&'static str]) -> Result<Self, Error> {
    arkham_fnox::resolve(&mut self.config, &self.selection.registry, self.selection.fnox.clone(), claimed).await?;
    self.decoys = self.selection.select(&self.config.rules, claimed, &self.env, &mut self.table)?;
    validate_passthrough(&self.config.rules, &self.decoys, &self.config.workspace.passthrough)?;
    if let Some(warning) = self.selection.coverage_warning(&self.decoys, &self.config.workspace.passthrough) {
      tracing::warn!("{warning}");
    }
    Ok(self)
  }

  /// The declared `[workspace] file_rewrite` entries: decoy twins written
  /// under the state directory and mounted read-only into the agent, plus
  /// the grants their adapters derive.
  ///
  /// # Errors
  ///
  /// Returns an error when a rewrite names an env with no known value or no
  /// decoy, or its dest does not expand to an absolute container path.
  async fn rewrites(mut self) -> Result<Self, Error> {
    let files_dir = self.layout.files_dir();
    let rewritten = write_rewrites(RewriteInputs {
      files_dir: &files_dir,
      root: self.layout.root(),
      rewrites: &self.config.workspace.file_rewrite,
      decoys: &self.decoys,
      env: &self.env,
      expander: &self.expander,
      home: self.layout.home(),
      host_home: self.layout.host_home(),
      ca: self.ca,
      table: &mut self.table,
    })
    .await?;
    self.grants = rewritten.grants;
    self.file_mounts = rewritten.mounts;
    #[cfg(windows)]
    self.rewrite_originals.extend(rewritten.originals);
    Ok(self)
  }

  /// The ambient sources — gitconfig, jj, ssh, nats, kube, talos from their
  /// default locations: decoy twins mounted read-only plus the grants they
  /// derive, joined onto the declared rewrites.
  ///
  /// # Errors
  ///
  /// Returns an error when a source does not map onto grants or a decoy
  /// twin.
  async fn ambient(mut self) -> Result<Self, Error> {
    let files_dir = self.layout.files_dir();
    let derived = derive_sources(DeriveInputs {
      files_dir: &files_dir,
      root: self.layout.root(),
      registry: &self.selection.registry,
      decoys: &self.decoys,
      env: &self.env,
      expander: &self.expander,
      home: self.layout.home(),
      host_home: self.layout.host_home(),
      rewrites: &self.config.workspace.file_rewrite,
      ca: self.ca,
      table: &mut self.table,
    })
    .await?;
    self.grants.extend(derived.grants);
    self.file_mounts.extend(derived.mounts);
    #[cfg(windows)]
    self.rewrite_originals.extend(derived.originals);
    #[cfg(windows)]
    self.tool_env.extend(derived.env);
    Ok(self)
  }
}

/// Prepare host session material for `config` while keeping real material
/// in memory. Every decoy comes from `table`, which the material hands back,
/// and every guest identity an adapter mints comes from `ca`.
///
/// # Errors
///
/// Returns whatever step fails: discovery, rewrites, or ambient derivation.
pub(crate) async fn host_material(
  root: &Path,
  config: AppConfig,
  scratch: &Path,
  ca: &dyn ClientCertificateIssuer,
  claimed: &[&'static str],
  table: SandboxDecoys,
  selection: Selection,
) -> Result<HostMaterial, Error> {
  let built = Box::pin(
    Box::pin(StackBuilder::resolve(root, config, scratch, ca, table, selection))
      .await?
      .secrets(claimed),
  )
  .await?
  .rewrites()
  .await?
  .ambient()
  .await?;
  Ok(HostMaterial {
    passthrough: built.config.workspace.passthrough.clone(),
    shell: built.config.workspace.shell.clone(),
    workspace: root.to_path_buf(),
    config: built.config,
    fnox: built.selection.fnox,
    registry: built.selection.registry,
    decoys: built.decoys,
    table: built.table,
    grants: built.grants,
    mounts: built.mounts,
    file_mounts: built.file_mounts,
    #[cfg(windows)]
    rewrite_originals: built.rewrite_originals,
    #[cfg(windows)]
    tool_env: built.tool_env,
    layout: built.layout,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use arkham_config::{HostTlsCfg, IfMissing, Origin, RuleCfg};
  use std::collections::BTreeMap;
  use std::fs;

  fn mtls_rule(guest_cert: Option<&str>, guest_key: Option<&str>) -> BTreeMap<String, RuleCfg> {
    let mut tls = BTreeMap::new();
    tls.insert(
      "https://api.github.com".to_string(),
      HostTlsCfg {
        client_cert: None,
        client_key: None,
        root_cert: None,
        guest_tls_mode: GuestTlsMode::Mtls,
        guest_cert: guest_cert.map(PathBuf::from),
        guest_key: guest_key.map(PathBuf::from),
      },
    );
    let rule = RuleCfg {
      env: "GITHUB_TOKEN".into(),
      value: None,
      real: None,
      generated: false,
      fnox_key: None,
      allow: vec!["https://api.github.com".to_string()],
      pattern: None,
      registry: None,
      oauth2: None,
      tls,
      ssh: BTreeMap::new(),
      if_missing: IfMissing::default(),
      origin: Origin::Declared {
        file: PathBuf::from("/fixture/arkham.toml"),
        loaded_by: vec![PathBuf::from("/fixture")],
      },
    };
    let mut rules = BTreeMap::new();
    rules.insert("github".to_string(), rule);
    rules
  }

  /// One minted pair per rule, mounted read-only at the declared container
  /// paths, and the second call writes the pair the decoy table kept.
  #[test]
  fn guest_identity_mounts_declared_paths_and_keeps_an_existing_pair() {
    let ca = CertAuthority::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(dir.path(), "/root".to_string(), None);
    let guests = dir.path().join("guests");
    let rules = mtls_rule(Some("/safe/cert.pem"), Some("/safe/cert.key"));
    let mut table = SandboxDecoys::new("/fixture".into());
    let mounts = layout.guest_identity_mounts(&rules, &ca, &guests, &mut table).unwrap();
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0].container, PathBuf::from("/safe/cert.pem"));
    assert_eq!(mounts[1].container, PathBuf::from("/safe/cert.key"));
    assert!(mounts.iter().all(|mount| mount.ro));
    assert!(mounts[0].host.is_file() && mounts[1].host.is_file());
    let cert_before = fs::read(&mounts[0].host).unwrap();
    let again = layout.guest_identity_mounts(&rules, &ca, &guests, &mut table).unwrap();
    assert_eq!(again[0].host, mounts[0].host);
    assert_eq!(fs::read(&mounts[0].host).unwrap(), cert_before);
  }

  /// An entry that declares no container paths gets the per-rule default
  /// under the agent's home.
  #[test]
  fn guest_identity_defaults_the_container_paths_when_none_declared() {
    let ca = CertAuthority::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(dir.path(), "/root".to_string(), None);
    let rules = mtls_rule(None, None);
    let mounts = layout
      .guest_identity_mounts(&rules, &ca, &dir.path().join("guests"), &mut SandboxDecoys::new("/fixture".into()))
      .unwrap();
    assert_eq!(mounts[0].container, PathBuf::from("/root/.config/arkham/guest/github.pem"));
    assert_eq!(mounts[1].container, PathBuf::from("/root/.config/arkham/guest/github.key"));
  }
}
