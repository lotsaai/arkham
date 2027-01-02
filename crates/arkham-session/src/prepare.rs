//! Build the in-memory session and the launch plan.
//!
//! Adapter rules join the config the proxy keeps; their real material stays
//! in memory and is never written where the agent can open it.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};

use arkham_config::{AppConfig, ProjectEntry, Registry, ResolvedConfig, SandboxDecoys, WriteProfile};
use arkham_fnox::{FnoxSource, Leases};
use arkham_pki::{CertAuthority, ClientCertificateIssuer};

use crate::material::{HostMaterial, host_material};
use crate::{CaKeySource, Error};
use arkham_launch_plan::{Bind, LaunchPlan, is_private_session};
#[cfg(not(windows))]
use arkham_launch_plan::{CA_DEST, PROGRAM_DEST};
use arkham_paths::{FileIdentity, Mount};
use arkham_projection::{
  forged_bytes, indexed_aliases, inode_index, projected_files, protected_config_paths, push_with_aliases, scan_roots,
};
use arkham_workspace::{Selection, Workspace};

mod env;
#[cfg(windows)]
mod windows_projection;

use self::env::{env_contains, set_agent_env, set_env};
#[cfg(windows)]
pub use self::windows_projection::{PinnedWindowsFile, pin_windows_projection, uncovered_windows_material};

/// A session ready to register. `resolved` holds real secrets and stays in
/// the daemon. `plan` is what the wrapper is allowed to see.
#[derive(Debug)]
pub struct PreparedSession {
  /// Proxy config for this project.
  pub resolved: ResolvedConfig,
  /// Leases the project declares in fnox, when it has a fnox config.
  pub leases: Option<Leases>,
  /// Decoy plan for the wrapper.
  pub plan: LaunchPlan,
  /// Managed environment names captured while the config files were read.
  pub rule_envs: BTreeSet<String>,
  passthrough: Vec<String>,
}

/// A leaf's launch plan and the environment names its callers may pass through.
#[derive(Debug)]
pub struct ProjectLaunch {
  /// The leaf's prepared mounts and decoy environment.
  pub plan: LaunchPlan,
  passthrough: Vec<String>,
  managed_env: BTreeSet<String>,
}

impl PreparedSession {
  /// Keep the launch data apart from the real values sent to the proxy.
  #[must_use]
  pub fn into_parts(self) -> (Registration, ProjectLaunch) {
    (
      Registration {
        resolved: self.resolved,
        leases: self.leases,
      },
      ProjectLaunch {
        plan: self.plan,
        passthrough: self.passthrough,
        managed_env: self.rule_envs,
      },
    )
  }
}

impl ProjectLaunch {
  /// Assemble the wrapper's plan without copying managed values from the caller.
  ///
  /// # Errors
  ///
  /// Returns an error when other leaves disagree on a bind this leaf does not own,
  /// or their projected files cannot be compared.
  pub fn agent_plan<'a>(
    &'a self,
    caller: &BTreeMap<String, String>,
    profile: WriteProfile,
    others: impl Iterator<Item = &'a Self> + Clone,
  ) -> Result<LaunchPlan, Error> {
    let mut plan = self.plan.clone();
    set_agent_env(&mut plan, caller, &self.passthrough, profile, |name| {
      if env_contains(&self.managed_env, name)? {
        return Ok(true);
      }
      for leaf in others.clone() {
        if env_contains(&leaf.managed_env, name)? {
          return Ok(true);
        }
      }
      Ok(false)
    })?;
    let mut binds: BTreeMap<_, _> = plan.binds.drain(..).map(|bind| (bind.dest.clone(), (true, bind))).collect();
    let mut protected: BTreeSet<_> = plan.protected.drain(..).collect();
    for leaf in others {
      let leaf_binds: BTreeMap<_, _> = leaf.plan.binds.iter().map(|bind| (&bind.dest, bind)).collect();
      for (dest, bind) in leaf_binds {
        match binds.entry(dest.clone()) {
          Entry::Vacant(slot) => {
            slot.insert((false, bind.clone()));
          }
          Entry::Occupied(mut slot) => {
            let (own, selected) = slot.get_mut();
            if !*own {
              if !same_source(&selected.source, &bind.source)? {
                return Err(Error::BindConflict { dest: dest.clone() });
              }
              selected.read_only |= bind.read_only;
            }
          }
        }
      }
      protected.extend(leaf.plan.protected.iter().cloned());
    }
    plan.binds = binds.into_values().map(|(_, bind)| bind).collect();
    plan.protected = protected.into_iter().collect();
    Ok(plan)
  }
}

fn same_source(left: &Path, right: &Path) -> Result<bool, Error> {
  if left == right {
    return Ok(true);
  }
  let (left_id, left_meta) = FileIdentity::with_metadata(left)?;
  let (right_id, right_meta) = FileIdentity::with_metadata(right)?;
  if left_id == right_id {
    return Ok(true);
  }
  if !left_meta.is_file() || !right_meta.is_file() || left_meta.len() != right_meta.len() {
    return Ok(false);
  }
  let mut left = BufReader::new(File::open(left)?);
  let mut right = BufReader::new(File::open(right)?);
  loop {
    let a = left.fill_buf()?;
    let b = right.fill_buf()?;
    if a.is_empty() || b.is_empty() {
      return Ok(a.is_empty() && b.is_empty());
    }
    let n = a.len().min(b.len());
    if !a.iter().zip(b).all(|(a, b)| a == b) {
      return Ok(false);
    }
    left.consume(n);
    right.consume(n);
  }
}

/// The CA a session is prepared with: the authority that signs its guest
/// identities, its public trust anchor, and the daemon's private source
/// bundle.
#[derive(Debug, Clone, Copy)]
pub struct SessionCa<'a> {
  /// The CA the proxy signs with; guest identities are minted from it.
  pub authority: &'a dyn ClientCertificateIssuer,
  /// Certificate-only PEM passed into the sandbox.
  pub cert: &'a Path,
  /// How the private CA is kept outside the sandbox.
  pub source: CaKeySource<'a>,
}

/// What the proxy holds for a project: its grants and leases. `resolved`
/// holds real secrets and stays in the daemon.
#[derive(Debug)]
pub struct Registration {
  /// Proxy config for this project.
  pub resolved: ResolvedConfig,
  /// Leases the project declares in fnox, when it has a fnox config.
  pub leases: Option<Leases>,
}

/// What the resolution half of preparation produces.
struct Resolution {
  resolved: ResolvedConfig,
  leases: Option<Leases>,
  rule_envs: BTreeSet<String>,
}

/// Prepare `root` into `scratch` for a project in the sandbox.
///
/// `ca` is the proxy's CA, with the public certificate kept apart from the
/// sensitive daemon source.
/// `caller_env` is the agent process environment from the register request.
/// `claimed` lists the schemes of the protocol crates the daemon serves.
/// Every decoy comes from the project's decoy table in the store, so
/// preparing the same project again gives the same decoys.
///
/// # Errors
///
/// Returns an error when the workspace cannot be prepared, the decoy table
/// cannot be read or kept, or a projected file cannot be written.
pub async fn prepare_session(
  root: &Path,
  scratch: &Path,
  entry: &ProjectEntry,
  profile: WriteProfile,
  ca: SessionCa<'_>,
  caller_env: &BTreeMap<String, String>,
  claimed: &[&'static str],
) -> Result<PreparedSession, Error> {
  let inputs = MaterialInputs::single(root, scratch, entry)?;
  let mut prepared = Box::pin(prepare_plan(root, scratch, entry, profile, ca, claimed, inputs)).await?;
  set_agent_env(&mut prepared.plan, caller_env, &prepared.passthrough, profile, |name| {
    env_contains(&prepared.rule_envs, name)
  })?;
  Ok(prepared)
}

/// Input for one leaf of a sandbox whose projects have already been discovered.
#[derive(Debug)]
pub struct ScopedProject<'a> {
  /// The sandbox's writable scope.
  pub scope: &'a Path,
  /// The project's canonical root, absent for the global-only leaf.
  pub owner: Option<&'a Path>,
  /// All canonical project roots in this sandbox.
  pub roots: &'a [PathBuf],
  /// The leaf's fnox chain with the union of all loaders in the sandbox.
  pub fnox: Option<FnoxSource>,
}

/// The directory used for a leaf's config and fnox discovery.
#[must_use]
pub fn scoped_source(scope: &Path, owner: Option<&Path>, roots: &[PathBuf], scratch: &Path) -> PathBuf {
  if owner.is_none() && roots.iter().any(|root| root == scope) {
    scratch.join("empty")
  } else {
    source_root(owner.unwrap_or(scope), scratch)
  }
}

/// Prepare a leaf's registration and reusable launch plan.
///
/// # Errors
///
/// Returns an error when config, decoys or projected files cannot be prepared.
pub async fn prepare_scoped(
  project: ScopedProject<'_>,
  scratch: &Path,
  entry: &ProjectEntry,
  profile: WriteProfile,
  ca: SessionCa<'_>,
  claimed: &[&'static str],
) -> Result<PreparedSession, Error> {
  let root = project.owner.unwrap_or(project.scope);
  let source = scoped_source(project.scope, project.owner, project.roots, scratch);
  let mut config = Workspace::new(&source).config()?;
  let table = entry.scoped_decoys(project.scope, project.owner, project.roots)?;
  let mut fnox = project.fnox;
  let mut managed_env: BTreeSet<_> = config.rules.values().map(|rule| rule.env.clone()).collect();
  if let Some(source) = &fnox {
    managed_env.extend(source.declared().iter().cloned());
  }
  let omitted = match &mut fnox {
    Some(fnox) => fnox.restrict(if is_private_session(root) { &source } else { root }, &table)?,
    None => BTreeSet::new(),
  };
  managed_env.extend(omitted.iter().cloned());
  config.workspace.passthrough.retain(|name| !omitted.contains(name));
  filter_rules(&mut config, &table, fnox.as_ref(), &omitted, claimed)?;
  let selection = Selection::with_source(&source, fnox)?;
  let inputs = MaterialInputs {
    root: source,
    config,
    table,
    selection,
  };
  let mut prepared = Box::pin(prepare_plan(project.scope, scratch, entry, profile, ca, claimed, inputs)).await?;
  prepared.rule_envs.append(&mut managed_env);
  Ok(prepared)
}

fn filter_rules(
  config: &mut AppConfig,
  table: &SandboxDecoys,
  fnox: Option<&FnoxSource>,
  omitted: &BTreeSet<String>,
  claimed: &[&'static str],
) -> Result<(), Error> {
  let mut foreign = Vec::new();
  for (label, rule) in &mut config.rules {
    if !table.permits(&rule.origin)? {
      foreign.push(label.clone());
      continue;
    }
    if !rule.is_ssh()
      && (rule.value.is_none() || rule.is_connection_string(claimed))
      && let Some(fnox) = fnox
    {
      let key = rule.fnox_key.as_ref().unwrap_or(&rule.env);
      if omitted.contains(key) {
        tracing::debug!(label, "omitting a rule that uses another project's secret");
        foreign.push(label.clone());
        continue;
      }
      if fnox.declared().contains(key) {
        rule.origin = fnox.origin(key)?;
      }
    }
  }
  for label in foreign {
    config.rules.remove(&label);
  }
  Ok(())
}

async fn prepare_plan(
  root: &Path,
  scratch: &Path,
  entry: &ProjectEntry,
  profile: WriteProfile,
  ca: SessionCa<'_>,
  claimed: &[&'static str],
  inputs: MaterialInputs,
) -> Result<PreparedSession, Error> {
  let material_root = inputs.root.clone();
  let (mut material, resolution) = Box::pin(prepare_material(inputs, scratch, ca.authority, claimed)).await?;
  let tool_mounts = material.profile_mounts()?;
  let guest = material.guest_identity_mounts(ca.authority)?;
  entry.write_decoys(&material.table)?;
  // A home directory is not a project: the private session reads an empty
  // tree, so the host directory at the session path is not read, then uses
  // the private tmpfs.
  let private = is_private_session(root);
  let material_root = material_root.as_path();
  let mut binds = material_binds(&material, &tool_mounts, &guest);
  let forged_dir = scratch.join("forged");
  fs::create_dir_all(&forged_dir)?;
  let projected = projected_files(material_root, &material.mounts)?;
  let mut devices = HashSet::new();
  for path in projected.iter().chain(binds.iter().map(|bind| &bind.dest)) {
    #[cfg(windows)]
    if !windows_projection::native_path(path) {
      continue;
    }
    if let Some(identity) = FileIdentity::probe(path)? {
      devices.insert(identity.volume());
    }
  }
  let projection_root = if private { material_root } else { root };
  let roots = scan_roots(projection_root, &projected);
  let inodes = inode_index(&devices, &roots)?;
  let mut index = 0u32;
  for path in projected {
    let source = forged_dir.join(index.to_string());
    index = index.saturating_add(1);
    fs::write(&source, forged_bytes(&path))?;
    push_with_aliases(&mut binds, &inodes, source, path)?;
  }
  add_bind_aliases(&mut binds, &inodes)?;
  // Linux mounts the daemon's binary at the guest path used by `arkham request`.
  #[cfg(not(windows))]
  binds.push(Bind {
    source: std::env::current_exe()?,
    dest: PathBuf::from(PROGRAM_DEST),
    read_only: true,
  });
  let config_masks = protected_config_paths(projection_root, material_root, &binds, ca.source)?;
  #[cfg(windows)]
  let config_masks = {
    let mut paths = config_masks;
    paths.extend(material.rewrite_originals);
    paths
  };
  let mut env = Vec::new();
  for decoy in material.decoys {
    #[cfg(windows)]
    set_env(&mut env, decoy.env, decoy.value)?;
    #[cfg(not(windows))]
    set_env(&mut env, decoy.env, decoy.value);
  }
  #[cfg(windows)]
  for (name, value) in material.tool_env {
    set_env(&mut env, name, value)?;
  }
  let workspace = root.to_path_buf();
  #[cfg(windows)]
  let (ca_dest, workdir, default_shell) = (
    ca.cert.to_path_buf(),
    if private { material_root.to_path_buf() } else { workspace.clone() },
    "cmd.exe",
  );
  #[cfg(not(windows))]
  let (ca_dest, workdir, default_shell) = (PathBuf::from(CA_DEST), workspace.clone(), "sh");
  let plan = LaunchPlan {
    profile,
    workspace,
    binds,
    protected: config_masks,
    ca_host: ca.cert.to_path_buf(),
    ca_dest,
    requests: entry.requests(),
    env,
    workdir,
    shell: material.shell.unwrap_or_else(|| default_shell.to_owned()),
  };
  Ok(PreparedSession {
    resolved: resolution.resolved,
    leases: resolution.leases,
    plan,
    rule_envs: resolution.rule_envs,
    passthrough: material.passthrough,
  })
}

fn add_bind_aliases(binds: &mut Vec<Bind>, inodes: &HashMap<FileIdentity, Vec<PathBuf>>) -> Result<(), Error> {
  let mut aliases = Vec::new();
  for bind in &*binds {
    #[cfg(windows)]
    if !windows_projection::native_path(&bind.dest) {
      continue;
    }
    for alias in indexed_aliases(inodes, &bind.dest)? {
      if binds.iter().chain(&aliases).any(|existing| existing.dest == alias) {
        continue;
      }
      aliases.push(Bind {
        source: bind.source.clone(),
        dest: alias,
        read_only: true,
      });
    }
  }
  binds.extend(aliases);
  Ok(())
}

/// Prepare a running project again from `root` into `scratch`, after the
/// daemon restarted or reloaded its configuration. Reuse the project's
/// decoy table without producing a new launch plan.
///
/// # Errors
///
/// Returns an error when the workspace cannot be prepared or the decoy table
/// cannot be read or kept.
pub async fn prepare_registration(
  root: &Path,
  scratch: &Path,
  entry: &ProjectEntry,
  ca: &CertAuthority,
  claimed: &[&'static str],
) -> Result<Registration, Error> {
  let inputs = MaterialInputs::single(root, scratch, entry)?;
  let (material, resolution) = Box::pin(prepare_material(inputs, scratch, ca, claimed)).await?;
  entry.write_decoys(&material.table)?;
  Ok(Registration {
    resolved: resolution.resolved,
    leases: resolution.leases,
  })
}

/// Prepare the process's own project from the config `arkham serve` loaded,
/// with the decoy twins written into `scratch`.
///
/// # Errors
///
/// Returns an error when the project cannot be prepared, the decoy table
/// cannot be read or kept, or a decoy twin cannot be written.
pub async fn prepare_process(
  root: &Path,
  config: AppConfig,
  scratch: &Path,
  entry: &ProjectEntry,
  ca: &CertAuthority,
  claimed: &[&'static str],
) -> Result<Registration, Error> {
  let inputs = MaterialInputs {
    root: root.to_path_buf(),
    config,
    table: entry.decoys(root)?,
    selection: Selection::load_from(root)?,
  };
  let (material, resolution) = Box::pin(prepare_material(inputs, scratch, ca, claimed)).await?;
  entry.write_decoys(&material.table)?;
  Ok(Registration {
    resolved: resolution.resolved,
    leases: resolution.leases,
  })
}

struct MaterialInputs {
  root: PathBuf,
  config: AppConfig,
  table: SandboxDecoys,
  selection: Selection,
}

impl MaterialInputs {
  fn single(root: &Path, scratch: &Path, entry: &ProjectEntry) -> Result<Self, Error> {
    let source = source_root(root, scratch);
    if is_private_session(root) {
      fs::create_dir_all(&source)?;
    }
    let root = source;
    let config = Workspace::new(&root).config()?;
    let table = entry.decoys(&root)?;
    let selection = Selection::load_from(&root)?;
    Ok(Self {
      root,
      config,
      table,
      selection,
    })
  }
}

/// Every preparation's shared core: the host material for `config` with its
/// decoy twins written and guest identities minted from `ca`, the adapter
/// rules joined onto a copy of the config, and that copy resolved against
/// fnox and the sandbox's scoped decoy tables. The
/// material keeps the project's own rules; nothing here feeds only a launch
/// plan.
async fn prepare_material(
  inputs: MaterialInputs,
  scratch: &Path,
  ca: &dyn ClientCertificateIssuer,
  claimed: &[&'static str],
) -> Result<(HostMaterial, Resolution), Error> {
  let MaterialInputs {
    root,
    config,
    table,
    selection,
  } = inputs;
  let mut material = Box::pin(host_material(&root, config, scratch, ca, claimed, table, selection)).await?;
  let mut config = material.config.clone();
  config
    .rules
    .extend(material.grants.iter_mut().flat_map(|grant| grant.rules.drain(..)));
  let resolution = Box::pin(resolve_session(
    &root,
    &mut config,
    &material.registry,
    material.fnox.as_ref(),
    claimed,
    &mut material.table,
  ))
  .await?;
  Ok((material, resolution))
}

/// The tree preparation reads: `root`, or an empty tree in `scratch` for a
/// private session, so the host directory at the session path is not read.
fn source_root(root: &Path, scratch: &Path) -> PathBuf {
  if is_private_session(root) {
    scratch.join("empty")
  } else {
    root.to_path_buf()
  }
}

/// The resolution half of preparation: fnox values for `config`'s rules,
/// the project's leases, and the grants with their decoys from `table`.
async fn resolve_session(
  root: &Path,
  config: &mut AppConfig,
  registry: &Registry,
  fnox: Option<&FnoxSource>,
  claimed: &[&'static str],
  table: &mut SandboxDecoys,
) -> Result<Resolution, Error> {
  arkham_fnox::resolve(config, registry, fnox.cloned(), claimed).await?;
  let leases = match fnox {
    Some(fnox) => Some(fnox.leases(root).await?),
    None => None,
  };
  let rule_envs = config.rules.values().map(|rule| rule.env.clone()).collect();
  let resolved = arkham_config::resolve(config, claimed, table)?;
  Ok(Resolution {
    resolved,
    leases,
    rule_envs,
  })
}

#[cfg(not(windows))]
fn material_binds(material: &HostMaterial, tool_mounts: &[Mount], guest: &[Mount]) -> Vec<Bind> {
  let mut binds = Vec::new();
  push_mounts(&mut binds, &material.mounts, &material.workspace, false);
  push_mounts(&mut binds, &material.file_mounts, &material.workspace, true);
  push_mounts(&mut binds, tool_mounts, &material.workspace, false);
  push_mounts(&mut binds, guest, &material.workspace, true);
  binds
}

#[cfg(windows)]
fn material_binds(material: &HostMaterial, tool_mounts: &[Mount], guest: &[Mount]) -> Vec<Bind> {
  // Keep transformations for the Windows converter to validate, even when
  // their targets cannot be represented as native paths.
  let mut binds = Vec::new();
  let includes = material
    .mounts
    .iter()
    .filter(|mount| mount.host != material.workspace && (mount.host != mount.container || mount.ro));
  windows_projection::push_mounts(&mut binds, includes, false);
  windows_projection::push_mounts(&mut binds, &material.file_mounts, true);
  windows_projection::push_mounts(&mut binds, tool_mounts, false);
  windows_projection::push_mounts(&mut binds, guest, true);
  binds
}

#[cfg(not(windows))]
fn push_mounts(binds: &mut Vec<Bind>, mounts: &[Mount], workspace: &Path, force_read_only: bool) {
  for mount in mounts {
    if mount.container == workspace || mount.host == workspace {
      continue;
    }
    if !mount.container.is_absolute() || !mount.host.is_absolute() {
      continue;
    }
    binds.push(Bind {
      source: mount.host.clone(),
      dest: mount.container.clone(),
      read_only: force_read_only || mount.ro,
    });
  }
}

#[cfg(test)]
mod tests {
  use arkham_pki::SshKey;
  use arkham_test_support::IsolatedHome;
  use test_context::test_context;

  use super::*;
  use arkham_config::{Grant, Origin, SandboxStore};

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn nested_projects_share_imported_decoys_but_not_project_secrets(ctx: &mut IsolatedHome) {
    let workspace = tempfile::tempdir().unwrap();
    let scope = workspace.path().canonicalize().unwrap();
    let outer = scope.join("outer");
    let inner = outer.join("inner");
    fs::create_dir_all(&inner).unwrap();
    let global = ctx.path().join(".config/fnox");
    fs::create_dir_all(&global).unwrap();
    fs::write(
      global.join("config.toml"),
      "[providers.plain]\ntype = 'plain'\n[secrets]\nGITHUB_TOKEN = { provider = 'plain', value = 'fixture-global' }\n",
    )
    .unwrap();
    fs::write(
      scope.join("shared.toml"),
      "[secrets]\nOPENAI_API_KEY = { provider = 'plain', value = 'fixture-import' }\n",
    )
    .unwrap();
    fs::write(
      outer.join("fnox.toml"),
      "import = ['../shared.toml']\n[secrets]\nANTHROPIC_API_KEY = { provider = 'plain', value = 'fixture-outer' }\n",
    )
    .unwrap();
    fs::write(
      inner.join("fnox.toml"),
      "import = ['../../shared.toml']\n[secrets]\nGITLAB_TOKEN = { provider = 'plain', value = 'fixture-inner' }\n",
    )
    .unwrap();
    let config = outer.join(".config/arkham");
    fs::create_dir_all(&config).unwrap();
    fs::write(
      config.join("config.toml"),
      "[workspace]\npassthrough = ['GITLAB_TOKEN', 'UNMANAGED']\n",
    )
    .unwrap();
    let roots = vec![outer, inner];
    let sources = FnoxSource::discover_sandbox(roots.iter().map(PathBuf::as_path)).unwrap();
    let state = tempfile::tempdir().unwrap();
    let sandbox = SandboxStore::at(state.path()).sandbox(42);
    sandbox.create().unwrap();
    let authority = CertAuthority::generate().unwrap();
    let cert = state.path().join("ca.pem");
    fs::write(&cert, authority.cert_pem()).unwrap();
    let ca = SessionCa {
      authority: &authority,
      cert: &cert,
      source: CaKeySource::File(&cert),
    };
    let mut grants = Vec::new();
    let mut launches = Vec::new();
    for ((root, fnox), id) in roots.iter().zip(sources).zip(101..) {
      let project = ScopedProject {
        scope: &scope,
        owner: Some(root),
        roots: &roots,
        fnox,
      };
      let entry = sandbox.project(id);
      entry.create().unwrap();
      let session = prepare_scoped(
        project,
        &state.path().join(id.to_string()),
        &entry,
        WriteProfile::WorkspaceWrite,
        ca,
        &[],
      )
      .await
      .unwrap();
      let (registration, launch) = session.into_parts();
      launches.push(launch);
      grants.push(
        registration
          .resolved
          .grants
          .into_iter()
          .filter_map(|grant| {
            let credential = grant.credential()?;
            Some((credential.label.clone(), credential.fake.clone()))
          })
          .collect::<BTreeMap<_, _>>(),
      );
    }
    let [outer, inner] = grants.as_slice() else {
      panic!("expected both registrations")
    };
    for label in ["github_token", "openai_api_key"] {
      assert_eq!(outer.get(label).unwrap(), inner.get(label).unwrap());
    }
    assert!(!outer.contains_key("gitlab_token"));
    assert!(!inner.contains_key("anthropic_api_key"));
    assert_ne!(outer.get("anthropic_api_key").unwrap(), inner.get("gitlab_token").unwrap());

    let caller = BTreeMap::from([
      ("GITLAB_TOKEN".to_string(), "fixture-inner".to_string()),
      ("UNMANAGED".to_string(), "caller-value".to_string()),
    ]);
    let [outer, inner] = launches.as_slice() else {
      panic!("expected both launch plans")
    };
    let plan = outer
      .agent_plan(&caller, WriteProfile::WorkspaceWrite, [inner].into_iter())
      .unwrap();
    assert!(!plan.env.iter().any(|(key, _)| key == "GITLAB_TOKEN"));
    assert!(plan.env.iter().any(|(key, value)| key == "UNMANAGED" && value == "caller-value"));
    let plan = inner
      .agent_plan(&caller, WriteProfile::WorkspaceWrite, [outer].into_iter())
      .unwrap();
    assert!(
      plan
        .env
        .iter()
        .any(|(key, value)| key == "GITLAB_TOKEN" && value != "fixture-inner")
    );
  }

  #[test]
  fn an_own_bind_wins_and_foreign_binds_must_agree() {
    let dir = tempfile::tempdir().unwrap();
    let make_bind = |name, bytes: &[u8]| {
      let source = dir.path().join(name);
      fs::write(&source, bytes).unwrap();
      Bind {
        source,
        dest: dir.path().join("target"),
        read_only: true,
      }
    };
    let own = make_bind("own", b"own");
    let first = make_bind("first", b"one");
    let second = make_bind("second", b"two");
    let launch = |binds| ProjectLaunch {
      plan: LaunchPlan {
        profile: WriteProfile::ReadOnly,
        workspace: dir.path().to_path_buf(),
        binds,
        protected: Vec::new(),
        ca_host: dir.path().join("ca.pem"),
        ca_dest: dir.path().join("ca.pem"),
        requests: dir.path().join("requests"),
        env: Vec::new(),
        workdir: dir.path().to_path_buf(),
        shell: "sh".to_string(),
      },
      passthrough: Vec::new(),
      managed_env: BTreeSet::new(),
    };
    let left = launch(vec![first.clone()]);
    let right = launch(vec![second.clone()]);
    let caller = BTreeMap::new();
    let with_own = launch(vec![own.clone()]);
    let without_own = launch(Vec::new());
    let plan = |leaf: &ProjectLaunch| leaf.agent_plan(&caller, WriteProfile::ReadOnly, [&left, &right].into_iter());
    assert_eq!(plan(&with_own).unwrap().binds, vec![own]);
    assert!(matches!(plan(&without_own), Err(Error::BindConflict { dest }) if dest == first.dest));
    fs::write(&second.source, b"one").unwrap();
    assert_eq!(plan(&without_own).unwrap().binds, vec![first]);
  }

  /// Every file under `dir` by relative path: its bytes and filesystem identity.
  fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, FileIdentity)> {
    let mut files = BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
      for entry in std::fs::read_dir(&next).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
          pending.push(path);
        } else {
          let identity = FileIdentity::at(&path).unwrap();
          let relative = path.strip_prefix(dir).unwrap().to_path_buf();
          files.insert(relative, (std::fs::read(&path).unwrap(), identity));
        }
      }
    }
    files
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn preparation_keeps_global_and_project_fnox_decoys_in_separate_tables(ctx: &mut IsolatedHome) {
    let root = tempfile::tempdir().unwrap();
    let global_dir = ctx.path().join(".config/fnox");
    std::fs::create_dir_all(&global_dir).unwrap();
    let global_source = global_dir.join("config.toml");
    let project_source = root.path().join("fnox.toml");
    std::fs::write(
      &global_source,
      "[providers.plain]\ntype = \"plain\"\n\n[secrets]\nGITHUB_TOKEN = { provider = \"plain\", value = \"fixture-global\" }\n",
    )
    .unwrap();
    std::fs::write(
      &project_source,
      "[providers.plain]\ntype = \"plain\"\n\n[secrets]\nANTHROPIC_API_KEY = { provider = \"plain\", value = \"fixture-project\" }\n",
    )
    .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let entry = SandboxStore::at(state.path()).process_project().unwrap();
    let ca = CertAuthority::generate().unwrap();
    let prepare = || prepare_registration(root.path(), scratch.path(), &entry, &ca, &[]);
    let first = prepare().await.unwrap();
    let again = prepare().await.unwrap();
    let mut stored = entry.decoys(root.path()).unwrap();
    for (name, label, real, source, other) in [
      ("GITHUB_TOKEN", "github_token", "fixture-global", &global_source, &project_source),
      (
        "ANTHROPIC_API_KEY",
        "anthropic_api_key",
        "fixture-project",
        &project_source,
        &global_source,
      ),
    ] {
      let credential = |registration: &Registration| {
        registration
          .resolved
          .grants
          .iter()
          .filter_map(Grant::credential)
          .find(|credential| credential.label == label)
          .unwrap()
          .fake
          .clone()
      };
      let value = credential(&first);
      assert_ne!(value, real);
      assert_eq!(credential(&again), value);
      assert_eq!(
        stored.table(&Origin::direct(source).unwrap()).unwrap().get(name),
        Some(value.as_str())
      );
      assert_eq!(stored.table(&Origin::direct(other).unwrap()).unwrap().get(name), None);
    }
  }

  /// Preparing the same sandbox again, for a new session or for the
  /// sandbox that already runs from it, writes every file the sandbox holds
  /// with the same bytes, in place, and keeps its decoys and decoy keys.
  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn preparing_the_same_scratch_again_writes_identical_files(ctx: &mut IsolatedHome) {
    let home = ctx.path().to_path_buf();
    let ssh = home.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("id_ed25519"), SshKey::generate().unwrap().to_openssh().unwrap()).unwrap();
    std::fs::write(ssh.join("config"), "Host git.example\n  IdentityFile ~/.ssh/id_ed25519\n").unwrap();
    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join(".config").join("arkham");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
      config_dir.join("config.toml"),
      "[rules.again]\nenv = \"AGAIN_TOKEN\"\nvalue = \"real-again-value\"\nallow = [\"https://example.com\"]\n",
    )
    .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let project = SandboxStore::at(state.path()).process_project().unwrap();
    let ca = scratch.path().join("ca.pem");
    std::fs::write(&ca, "-----BEGIN CERTIFICATE-----\n").unwrap();
    let missing = root.path().join("missing-ca");
    let caller_env = BTreeMap::new();
    let authority = CertAuthority::generate().unwrap();
    let prepare = || {
      prepare_session(
        root.path(),
        scratch.path(),
        &project,
        WriteProfile::WorkspaceWrite,
        SessionCa {
          authority: &authority,
          cert: &ca,
          source: CaKeySource::File(&missing),
        },
        &caller_env,
        &[],
      )
    };
    let first = prepare().await.unwrap();
    let written = snapshot(scratch.path());
    assert!(
      written.keys().any(|path| path.to_string_lossy().ends_with(".decoy-key")),
      "the ssh config gives the sandbox a decoy key: {:?}",
      written.keys()
    );
    let decoy = |plan: &LaunchPlan| {
      plan
        .env
        .iter()
        .find(|(name, _)| name == "AGAIN_TOKEN")
        .map(|(_, value)| value.clone())
    };
    let again = prepare().await.unwrap();
    assert_eq!(decoy(&again.plan), decoy(&first.plan), "the decoy is kept");
    let registration = prepare_registration(root.path(), scratch.path(), &project, &authority, &[])
      .await
      .unwrap();
    assert_eq!(
      registration.resolved.grants.len(),
      first.resolved.grants.len(),
      "the registration carries the same grants"
    );
    let rewritten = snapshot(scratch.path());
    let bytes = |files: &BTreeMap<PathBuf, (Vec<u8>, FileIdentity)>| -> BTreeMap<PathBuf, Vec<u8>> {
      files.iter().map(|(path, (bytes, _))| (path.clone(), bytes.clone())).collect()
    };
    assert_eq!(bytes(&rewritten), bytes(&written), "every file is byte-identical");
    for (path, (_, identity)) in written.iter().filter(|(path, _)| path.starts_with("files")) {
      assert_eq!(rewritten[path].1, *identity, "{} is written in place", path.display());
    }
  }

  #[test]
  fn proxy_environment_names_are_filtered_case_insensitively() {
    let mut env = Vec::new();
    for (name, value) in [
      ("HTTP_PROXY", "secret"),
      ("Https_Proxy", "secret"),
      ("all_proxy", "secret"),
      ("NO_PROXY", "localhost"),
    ] {
      #[cfg(windows)]
      set_env(&mut env, name, value.to_string()).unwrap();
      #[cfg(not(windows))]
      set_env(&mut env, name, value.to_string());
    }
    assert_eq!(env, vec![("NO_PROXY".to_string(), "localhost".to_string())]);
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn the_rule_set_stays_at_the_snapshot_after_the_file_changes(_ctx: &mut IsolatedHome) {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let config_dir = root.path().join(".config").join("arkham");
    std::fs::create_dir_all(&config_dir).unwrap();
    let config_path = config_dir.join("config.toml");
    std::fs::write(
      &config_path,
      "[rules.snapshot]\nenv = \"SNAPSHOT_PROBE\"\nvalue = \"real-snapshot-value\"\nallow = [\"https://example.com\"]\n",
    )
    .unwrap();
    std::fs::write(scratch.path().join("ca.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();
    let prepared = prepare_session(
      root.path(),
      scratch.path(),
      &SandboxStore::at(scratch.path()).process_project().unwrap(),
      WriteProfile::WorkspaceWrite,
      SessionCa {
        authority: &CertAuthority::generate().unwrap(),
        cert: &scratch.path().join("ca.pem"),
        source: CaKeySource::File(&root.path().join("missing-ca")),
      },
      &BTreeMap::new(),
      &[],
    )
    .await
    .unwrap();
    assert!(prepared.rule_envs.contains("SNAPSHOT_PROBE"));
    std::fs::write(
      &config_path,
      "[rules.other]\nenv = \"OTHER\"\nvalue = \"x\"\nallow = [\"https://example.com\"]\n",
    )
    .unwrap();
    assert!(prepared.rule_envs.contains("SNAPSHOT_PROBE"));
    assert!(!prepared.rule_envs.contains("OTHER"));
    let rendered = format!("{:?}", prepared.plan);
    assert!(!rendered.contains("real-snapshot-value"));
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn an_include_tree_projects_its_fnox_file(_ctx: &mut IsolatedHome) {
    let base = tempfile::tempdir().unwrap();
    let base = base.path().canonicalize().unwrap();
    let root = base.join("proj");
    let sibling = base.join("sibling");
    std::fs::create_dir_all(root.join(".config/arkham")).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    let marker = "REAL_INCLUDE_SECRET_9f3a";
    let fnox = sibling.join("fnox.toml");
    std::fs::write(&fnox, format!("# {marker}\n")).unwrap();
    std::fs::write(root.join("fnox.toml"), "# workspace\n").unwrap();
    std::fs::write(root.join(".config/arkham/config.toml"), "[workspace]\ninclude = [\"../sibling\"]\n").unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::write(scratch.path().join("ca.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();
    let prepared = prepare_session(
      &root,
      scratch.path(),
      &SandboxStore::at(scratch.path()).process_project().unwrap(),
      WriteProfile::WorkspaceWrite,
      SessionCa {
        authority: &CertAuthority::generate().unwrap(),
        cert: &scratch.path().join("ca.pem"),
        source: CaKeySource::File(&root.join("missing-ca")),
      },
      &BTreeMap::new(),
      &[],
    )
    .await
    .unwrap();
    let bind = prepared.plan.binds.iter().find(|bind| bind.dest == fnox).unwrap();
    assert_ne!(bind.source, fnox);
    let forged = std::fs::read_to_string(&bind.source).unwrap();
    assert!(!forged.contains(marker), "{forged}");
    assert!(std::fs::read_to_string(&fnox).unwrap().contains(marker));
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn a_private_tmp_session_does_not_project_home_or_the_host_tmp(ctx: &mut IsolatedHome) {
    let home = ctx.path().canonicalize().unwrap();
    let marker = "HOME_PROJECT_SECRET_9f3a";
    std::fs::write(home.join("fnox.toml"), format!("# {marker}\n")).unwrap();
    std::fs::create_dir(home.join(".git")).unwrap();
    let probe = PathBuf::from(format!("/tmp/arkham-probe-{}", std::process::id()));
    std::fs::create_dir_all(&probe).unwrap();
    let host_fnox = probe.join("fnox.toml");
    std::fs::write(&host_fnox, "# HOST_TMP_FNOX\n").unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::write(scratch.path().join("ca.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();
    let prepared = prepare_session(
      Path::new("/tmp"),
      scratch.path(),
      &SandboxStore::at(scratch.path()).process_project().unwrap(),
      WriteProfile::WorkspaceWrite,
      SessionCa {
        authority: &CertAuthority::generate().unwrap(),
        cert: &scratch.path().join("ca.pem"),
        source: CaKeySource::File(&scratch.path().join("missing-ca")),
      },
      &BTreeMap::new(),
      &[],
    )
    .await;
    let _ = std::fs::remove_dir_all(&probe);
    let prepared = prepared.unwrap();
    assert_eq!(prepared.plan.workspace, Path::new("/tmp"));
    #[cfg(not(windows))]
    assert_eq!(prepared.plan.workdir, Path::new("/tmp"));
    #[cfg(windows)]
    assert_eq!(prepared.plan.workdir, scratch.path().join("empty"));
    #[cfg(target_os = "linux")]
    assert_private_session_argv(&prepared.plan, &home);
    assert!(
      prepared
        .plan
        .binds
        .iter()
        .all(|bind| { bind.source != home && !bind.source.starts_with(&home) && bind.dest != home && !bind.dest.starts_with(&home) }),
      "home was bound\n{:?}",
      prepared.plan.binds
    );
    assert!(
      prepared.plan.binds.iter().all(|bind| {
        bind.source != Path::new("/tmp")
          && bind.dest != Path::new("/tmp")
          && !bind.source.starts_with(&probe)
          && !bind.dest.starts_with(&probe)
      }),
      "host tmp was projected\n{:?}",
      prepared.plan.binds
    );
    let rendered = format!("{:?}", prepared.plan);
    assert!(!rendered.contains(marker), "{rendered}");
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn the_plan_env_comes_from_the_caller_not_the_process(_ctx: &mut IsolatedHome) {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let config_dir = root.path().join(".config").join("arkham");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(config_dir.join("config.toml"), "[workspace]\npassthrough = [\"FROM_AGENT\"]\n").unwrap();
    std::fs::write(root.path().join("fnox.toml"), "# workspace\n").unwrap();
    std::fs::write(scratch.path().join("ca.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();
    let mut caller = BTreeMap::new();
    caller.insert("PATH".to_string(), "/from-agent/bin".to_string());
    caller.insert("HOME".to_string(), "/from-agent/home".to_string());
    #[cfg(windows)]
    caller.insert("UserProfile".to_string(), r"C:\from-agent\profile".to_string());
    caller.insert("TERM".to_string(), "agent-term".to_string());
    caller.insert("FROM_AGENT".to_string(), "agent-value".to_string());
    let prepared = prepare_session(
      root.path(),
      scratch.path(),
      &SandboxStore::at(scratch.path()).process_project().unwrap(),
      WriteProfile::WorkspaceWrite,
      SessionCa {
        authority: &CertAuthority::generate().unwrap(),
        cert: &scratch.path().join("ca.pem"),
        source: CaKeySource::File(&root.path().join("missing-ca")),
      },
      &caller,
      &[],
    )
    .await
    .unwrap();
    let env: BTreeMap<_, _> = prepared.plan.env.iter().cloned().collect();
    let process_path = std::env::var("PATH").unwrap();
    assert_ne!(process_path, "/from-agent/bin");
    assert_eq!(env.get("PATH").map(String::as_str), Some("/from-agent/bin"));
    #[cfg(not(windows))]
    assert_eq!(env.get("HOME").map(String::as_str), Some("/from-agent/home"));
    #[cfg(windows)]
    assert_eq!(env.get("USERPROFILE").map(String::as_str), Some(r"C:\from-agent\profile"));
    #[cfg(windows)]
    assert!(!env.contains_key("HOME"));
    assert_eq!(env.get("TERM").map(String::as_str), Some("agent-term"));
    assert_eq!(env.get("FROM_AGENT").map(String::as_str), Some("agent-value"));
    assert_ne!(env.get("PATH").map(String::as_str), Some(process_path.as_str()));
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn the_plan_uses_the_platforms_launch_paths(_ctx: &mut IsolatedHome) {
    let root = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    std::fs::write(scratch.path().join("ca.pem"), "-----BEGIN CERTIFICATE-----\n").unwrap();
    let project = SandboxStore::at(scratch.path()).process_project().unwrap();
    let prepared = prepare_session(
      root.path(),
      scratch.path(),
      &project,
      WriteProfile::ReadOnly,
      SessionCa {
        authority: &CertAuthority::generate().unwrap(),
        cert: &scratch.path().join("ca.pem"),
        source: CaKeySource::File(&root.path().join("missing-ca")),
      },
      &BTreeMap::new(),
      &[],
    )
    .await
    .unwrap();
    assert_eq!(prepared.plan.requests, project.requests());
    #[cfg(not(windows))]
    assert_unix_plan_paths(&prepared.plan);
    #[cfg(windows)]
    assert_windows_plan_paths(&prepared.plan, scratch.path());
  }

  #[cfg(not(windows))]
  fn assert_unix_plan_paths(plan: &LaunchPlan) {
    let program = plan.binds.iter().find(|bind| bind.dest == Path::new(PROGRAM_DEST)).unwrap();
    assert!(program.read_only);
    assert_eq!(program.source, std::env::current_exe().unwrap());
    assert_eq!(plan.ca_dest, Path::new(CA_DEST));
  }

  #[cfg(windows)]
  fn assert_windows_plan_paths(plan: &LaunchPlan, scratch: &Path) {
    assert_eq!(plan.ca_dest, scratch.join("ca.pem"));
    assert_eq!(plan.shell, "cmd.exe");
    for name in ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"] {
      let (_, value) = plan.env.iter().find(|(key, _)| key == name).unwrap();
      assert_eq!(Path::new(value), plan.ca_dest);
    }
  }

  #[cfg(target_os = "linux")]
  fn assert_private_session_argv(plan: &LaunchPlan, home: &Path) {
    let args = arkham_sandbox::bwrap_argv(plan, &[]).unwrap();
    assert!(
      args.windows(2).any(|window| window[0] == "--chdir" && window[1] == "/tmp"),
      "argv missing --chdir /tmp"
    );
    assert!(
      !args.windows(3).any(|window| {
        (window[0] == "--bind" || window[0] == "--ro-bind")
          && (window[1] == "/tmp" || window[1] == home.as_os_str() || window[2] == home.as_os_str())
      }),
      "argv mounted home or host tmp"
    );
  }
}
