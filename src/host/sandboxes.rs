use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arkham_config::{AgentRecord, ProjectRecord, Sandbox, SandboxRecord, WriteProfile};
use arkham_fnox::FnoxSource;
use arkham_launch_plan::{LaunchPlan, is_private_session};
use arkham_pki::CertAuthority;
use arkham_proxy::ProxyState;
use arkham_sandbox::{SessionSlot, Wrapper, release_session, session_cgroup, set_sandbox_frozen};
use arkham_session::{CaKeySource, ProjectLaunch, ScopedProject, SessionCa, prepare_scoped, scoped_source};
use arkham_session_protocol::{RegisterRequest, ReloadScope};
use arkham_workspace::{discover_projects, project_root};
use eyre::Result;
use tokio::sync::Mutex;

use super::{FnoxWatch, session_dir};
use crate::claimed_schemes;

/// Serializes scope admission, preparation and teardown against the live registry.
pub struct HostSandboxes {
  /// Proxy whose leaf registrations this daemon owns.
  pub state: Arc<ProxyState>,
  ca: Arc<CertAuthority>,
  ca_file: PathBuf,
  capturing: AtomicBool,
  live: Mutex<BTreeMap<u64, LiveSandbox>>,
}

struct LiveSandbox {
  entry: Sandbox,
  record: SandboxRecord,
  projects: BTreeMap<u64, ProjectRecord>,
  launches: BTreeMap<u64, ProjectLaunch>,
  frozen: bool,
}

impl HostSandboxes {
  /// Build the owner of the daemon's live sandbox registry.
  pub fn new(state: Arc<ProxyState>, ca: Arc<CertAuthority>, ca_file: PathBuf) -> Self {
    Self {
      state,
      ca,
      ca_file,
      capturing: AtomicBool::default(),
      live: Mutex::default(),
    }
  }

  /// Find or open a sandbox and reserve a leaf for the authenticated wrapper.
  pub async fn admit(&self, request: RegisterRequest, pid: u32, started: u64, watch: &FnoxWatch) -> Result<(SessionSlot, LaunchPlan)> {
    let cwd = request.cwd.canonicalize()?;
    let mut live = self.live.lock().await;
    if !self.capturing.load(Ordering::Relaxed) {
      eyre::bail!("sandbox capture is not running");
    }
    let (scope, existing) = self.select_scope(&cwd, &mut live).await?;
    let (id, opened) = if let Some(id) = existing {
      (id, false)
    } else {
      let (id, sandbox) = self.open(scope, request.profile, pid, started, watch).await?;
      live.insert(id, sandbox);
      (id, true)
    };
    let sandbox = live.get_mut(&id).ok_or_else(|| eyre::eyre!("sandbox {id} is not open"))?;
    let result = sandbox.admit(&request, &cwd, pid, started);
    if result.is_err() && opened {
      self.destroy(&sandbox.entry, &sandbox.record.cgroup).await?;
      live.remove(&id);
    }
    result
  }

  async fn select_scope(&self, cwd: &Path, live: &mut BTreeMap<u64, LiveSandbox>) -> Result<(PathBuf, Option<u64>)> {
    loop {
      let roots: Vec<_> = live
        .values()
        .filter(|&sandbox| !is_private_session(&sandbox.record.root))
        .map(|sandbox| sandbox.record.root.clone())
        .collect();
      let scope = project_root(cwd, &roots).ok_or_else(|| eyre::eyre!("no project"))?;
      let existing = open_scope(cwd, &scope, live.iter().map(|(&id, sandbox)| (id, sandbox.record.root.as_path())));
      let Some(id) = existing else {
        return Ok((scope, None));
      };
      let sandbox = live.get(&id).ok_or_else(|| eyre::eyre!("sandbox {id} is not open"))?;
      if sandbox.has_running_wrapper()? {
        return Ok((scope, Some(id)));
      }
      self.destroy(&sandbox.entry, &sandbox.record.cgroup).await?;
      live.remove(&id);
    }
  }

  async fn open(&self, scope: PathBuf, profile: WriteProfile, pid: u32, started: u64, watch: &FnoxWatch) -> Result<(u64, LiveSandbox)> {
    let roots = if is_private_session(&scope) {
      Vec::new()
    } else {
      discover_projects(&scope)?
    };
    let slot = session_cgroup(pid, started)?;
    let entry = self.state.store().sandbox(slot.sandbox_id);
    let record = SandboxRecord {
      root: scope.clone(),
      profile,
      cgroup: slot.sandbox_path.clone(),
      global_project: slot.project_id,
      agents: Vec::new(),
    };
    let result = async {
      entry.write_record(&record)?;
      let mut projects = BTreeMap::from([(
        slot.project_id,
        ProjectRecord {
          root: scope,
          cgroup: slot.project_path.clone(),
        },
      )]);
      for (index, root) in roots.into_iter().enumerate() {
        let (id, cgroup) = slot.add_project(index)?;
        projects.insert(id, ProjectRecord { root, cgroup });
      }
      for (&id, project) in &projects {
        entry.project(id).write_record(project)?;
      }
      let launches = Box::pin(self.refresh(&entry, &record, &projects)).await?;
      for project in projects.values() {
        if !is_private_session(&project.root) {
          watch.follow(&project.root);
        }
      }
      Ok((
        slot.sandbox_id,
        LiveSandbox {
          entry: entry.clone(),
          record,
          projects,
          launches,
          frozen: false,
        },
      ))
    }
    .await;
    if result.is_err() {
      self.destroy(&entry, &slot.sandbox_path).await?;
    }
    result
  }

  async fn refresh(
    &self,
    entry: &Sandbox,
    record: &SandboxRecord,
    projects: &BTreeMap<u64, ProjectRecord>,
  ) -> Result<BTreeMap<u64, ProjectLaunch>> {
    let roots: Vec<_> = projects
      .iter()
      .filter(|(id, _)| **id != record.global_project)
      .map(|(_, project)| project.root.clone())
      .collect();
    let sessions = session_dir()?;
    let mut inputs = Vec::with_capacity(projects.len());
    for (&id, project) in projects {
      let base = sessions.join(id.to_string());
      std::fs::create_dir_all(&base)?;
      let scratch = tempfile::tempdir_in(base)?;
      let owner = (id != record.global_project).then_some(project.root.as_path());
      let source = scoped_source(&record.root, owner, &roots, scratch.path());
      if source.starts_with(scratch.path()) {
        std::fs::create_dir_all(&source)?;
      }
      let discovery = if is_private_session(&record.root) {
        source
      } else {
        project.root.clone()
      };
      inputs.push((id, owner, scratch, discovery));
    }
    let sources = FnoxSource::discover_sandbox(inputs.iter().map(|(_, _, _, source)| source.as_path()))?;
    let claimed = claimed_schemes();
    let mut registrations = Vec::with_capacity(inputs.len());
    let mut directories = Vec::with_capacity(inputs.len());
    let mut launches = BTreeMap::new();
    for ((id, owner, scratch, _), fnox) in inputs.into_iter().zip(sources) {
      let cert = scratch.path().join("ca.pem");
      std::fs::write(&cert, self.ca.cert_pem())?;
      let ca = SessionCa {
        authority: self.ca.as_ref(),
        cert: &cert,
        source: CaKeySource::File(&self.ca_file),
      };
      let project = ScopedProject {
        scope: &record.root,
        owner,
        roots: &roots,
        fnox,
      };
      let session = Box::pin(prepare_scoped(
        project,
        scratch.path(),
        &entry.project(id),
        record.profile,
        ca,
        &claimed,
      ))
      .await?;
      let (registration, launch) = session.into_parts();
      tracing::debug!(project = id, overrides = ?registration.resolved.proxy.resolve, "registering project");
      registrations.push((entry.project(id), registration.resolved, registration.leases));
      launches.insert(id, launch);
      directories.push(scratch);
    }
    self.state.replace_projects(registrations, &self.ca).await?;
    // A wrapper may still be activating with a plan from before this refresh.
    for scratch in directories {
      let _ = scratch.keep();
    }
    Ok(launches)
  }

  /// Pause and restore sandboxes with live wrappers, returning their cgroups for capture.
  pub async fn restore(self: &Arc<Self>, watch: &FnoxWatch) -> Result<Vec<PathBuf>> {
    let mut live = self.live.lock().await;
    let mut restored = Vec::new();
    for id in self.state.store().sandbox_ids()? {
      let entry = self.state.store().sandbox(id);
      let Some(mut record) = entry.record()? else {
        self.clear(&entry)?;
        continue;
      };
      let mut wrappers = Vec::new();
      for agent in &record.agents {
        if let Some(wrapper) = Wrapper::find(agent.pid, agent.started)? {
          wrappers.push((*agent, wrapper));
        }
      }
      if wrappers.is_empty() {
        self.destroy(&entry, &record.cgroup).await?;
        continue;
      }
      set_sandbox_frozen(&record.cgroup, true)?;
      restored.push(record.cgroup.clone());
      record.agents = wrappers.iter().map(|(agent, _)| *agent).collect();
      entry.write_record(&record)?;
      let mut projects = BTreeMap::new();
      for id in entry.project_ids()? {
        let project = entry
          .project(id)
          .record()?
          .ok_or_else(|| eyre::eyre!("project {id} has no record"))?;
        watch.follow(&project.root);
        projects.insert(id, project);
      }
      let launches = match Box::pin(self.refresh(&entry, &record, &projects)).await {
        Ok(launches) => launches,
        Err(err) => {
          tracing::error!(error = ?err, sandbox = id, "sandbox stays frozen until its configuration reloads");
          BTreeMap::new()
        }
      };
      live.insert(
        id,
        LiveSandbox {
          entry,
          record,
          projects,
          launches,
          frozen: true,
        },
      );
      for (agent, wrapper) in wrappers {
        let host = Arc::clone(self);
        tokio::spawn(async move {
          if let Err(err) = wrapper.exited().await {
            tracing::error!(%err, sandbox = id, "could not watch restored agent");
            return;
          }
          if let Err(err) = host.depart(id, agent.pid, agent.started).await {
            tracing::error!(%err, sandbox = id, "could not release restored agent");
          }
        });
      }
    }
    Ok(restored)
  }

  /// Thaw only sandboxes whose registrations are ready after capture attaches.
  pub async fn capture_started(&self) -> Result<()> {
    let mut live = self.live.lock().await;
    for sandbox in live.values_mut().filter(|sandbox| !sandbox.launches.is_empty()) {
      sandbox.thaw()?;
    }
    self.capturing.store(true, Ordering::Relaxed);
    Ok(())
  }

  /// Stop admitting wrappers and freeze every live sandbox before capture detaches.
  pub async fn freeze(&self) -> Result<()> {
    let live = self.live.lock().await;
    self.capturing.store(false, Ordering::Relaxed);
    let mut result = Ok(());
    for sandbox in live.values() {
      let frozen = set_sandbox_frozen(&sandbox.record.cgroup, true);
      result = result.and(frozen);
    }
    result.map_err(Into::into)
  }

  /// Refresh all leaves of each affected sandbox under the same write lock.
  pub async fn reload(&self, scope: &ReloadScope) -> Reloaded {
    let mut live = self.live.lock().await;
    let mut result = Reloaded::default();
    for (&id, sandbox) in &mut *live {
      if let ReloadScope::Project { root } = scope
        && !sandbox.projects.values().any(|project| project.root == *root)
      {
        continue;
      }
      match Box::pin(self.refresh(&sandbox.entry, &sandbox.record, &sandbox.projects)).await {
        Ok(launches) => {
          sandbox.launches = launches;
          if self.capturing.load(Ordering::Relaxed)
            && let Err(err) = sandbox.thaw()
          {
            tracing::error!(%err, sandbox = id, "sandbox could not thaw after reload");
            result.failed.push(id);
            continue;
          }
          result.sandboxes = result.sandboxes.saturating_add(1);
        }
        Err(err) => {
          tracing::error!(error = ?err, sandbox = id, "sandbox could not reload its configuration");
          result.failed.push(id);
        }
      }
    }
    result
  }

  /// Forget a departed wrapper and release its sandbox when nobody remains.
  pub async fn depart(&self, id: u64, pid: u32, started: u64) -> Result<()> {
    let mut live = self.live.lock().await;
    let Some(sandbox) = live.get_mut(&id) else {
      return Ok(());
    };
    let mut record = sandbox.record.clone();
    let before = record.agents.len();
    record.agents.retain(|agent| (agent.pid, agent.started) != (pid, started));
    if record.agents.len() == before {
      return Ok(());
    }
    if record.agents.is_empty() {
      self.destroy(&sandbox.entry, &record.cgroup).await?;
      live.remove(&id);
    } else {
      sandbox.entry.write_record(&record)?;
      sandbox.record = record;
    }
    Ok(())
  }

  async fn destroy(&self, entry: &Sandbox, path: &Path) -> Result<()> {
    release_session(path).await?;
    self.clear(entry)
  }

  fn clear(&self, entry: &Sandbox) -> Result<()> {
    let sessions = session_dir()?;
    for id in entry.project_ids()? {
      self.state.unregister_project(&entry.project(id))?;
      let scratch = sessions.join(id.to_string());
      match std::fs::remove_dir_all(&scratch) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => tracing::warn!(%err, path = %scratch.display(), "project scratch directory could not be removed"),
      }
    }
    entry.remove()?;
    Ok(())
  }
}

impl LiveSandbox {
  fn thaw(&mut self) -> Result<()> {
    if self.frozen {
      set_sandbox_frozen(&self.record.cgroup, false)?;
      self.frozen = false;
    }
    Ok(())
  }

  fn has_running_wrapper(&self) -> Result<bool> {
    for agent in &self.record.agents {
      if Wrapper::find(agent.pid, agent.started)?.is_some() {
        return Ok(true);
      }
    }
    Ok(false)
  }

  fn admit(&mut self, request: &RegisterRequest, cwd: &Path, pid: u32, started: u64) -> Result<(SessionSlot, LaunchPlan)> {
    if self.record.agents.iter().any(|agent| (agent.pid, agent.started) == (pid, started)) {
      eyre::bail!("wrapper is already registered");
    }
    let project_id = project_at(cwd, &self.projects, self.record.global_project);
    let project = self
      .projects
      .get(&project_id)
      .ok_or_else(|| eyre::eyre!("project {project_id} has no record"))?;
    let launch = self
      .launches
      .get(&project_id)
      .ok_or_else(|| eyre::eyre!("sandbox configuration is unavailable"))?;
    let slot = SessionSlot::join(pid, started, self.record.cgroup.clone(), project.cgroup.clone())?;
    let other_leaves = self
      .launches
      .iter()
      .filter_map(|(&id, launch)| (id != project_id).then_some(launch));
    let mut plan = launch.agent_plan(&request.env, request.profile, other_leaves)?;
    plan.workspace.clone_from(&self.record.root);
    plan.workdir = if !is_private_session(&self.record.root) && cwd.starts_with(&self.record.root) {
      cwd.to_path_buf()
    } else {
      self.record.root.clone()
    };
    let mut record = self.record.clone();
    record.agents.push(AgentRecord {
      pid,
      started,
      project: project_id,
    });
    self.entry.write_record(&record)?;
    self.record = record;
    Ok((slot, plan))
  }
}

fn open_scope<'a>(cwd: &Path, scope: &Path, roots: impl Iterator<Item = (u64, &'a Path)> + Clone) -> Option<u64> {
  roots
    .clone()
    .find(|(_, root)| !is_private_session(root) && cwd.starts_with(root))
    .or_else(|| {
      let mut roots = roots;
      roots.find(|(_, root)| overlaps(scope, root))
    })
    .map(|(id, _)| id)
}

fn overlaps(left: &Path, right: &Path) -> bool {
  if is_private_session(left) || is_private_session(right) {
    left == right
  } else {
    left.starts_with(right) || right.starts_with(left)
  }
}

fn project_at(cwd: &Path, projects: &BTreeMap<u64, ProjectRecord>, global: u64) -> u64 {
  projects
    .iter()
    .filter(|(id, project)| **id != global && cwd.starts_with(&project.root))
    .max_by_key(|(_, project)| project.root.components().count())
    .map_or(global, |(&id, _)| id)
}

/// The result of one reload across live sandboxes.
#[derive(Default)]
pub struct Reloaded {
  /// Number of sandboxes refreshed.
  pub sandboxes: usize,
  /// Sandbox ids whose refresh failed.
  pub failed: Vec<u64>,
}

#[cfg(test)]
mod tests {
  use std::process::Command;

  use arkham_sandbox::read_starttime;
  use arkham_test_support::IsolatedHome;
  use test_context::test_context;

  use super::*;
  use crate::host::tests::{proxy_state, runtime_dir};

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn admission_retires_an_exited_wrapper_before_its_watcher(_ctx: &mut IsolatedHome) {
    let (runtime, _env) = runtime_dir();
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let state = Arc::new(proxy_state(runtime.path().join("state"), &ca));
    let host = HostSandboxes::new(Arc::clone(&state), ca, runtime.path().join("ca.pem"));
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let cgroup = root.join("released-by-admission");
    std::fs::create_dir(&cgroup).unwrap();
    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let pid = child.id();
    let started = read_starttime(pid).unwrap();
    let wrapper = Wrapper::find(pid, started).unwrap().unwrap();
    let entry = state.store().sandbox(42);
    let record = SandboxRecord {
      root: root.clone(),
      profile: WriteProfile::WorkspaceWrite,
      cgroup: cgroup.clone(),
      global_project: 7,
      agents: vec![AgentRecord { pid, started, project: 7 }],
    };
    entry.write_record(&record).unwrap();
    let mut live = host.live.lock().await;
    live.insert(
      42,
      LiveSandbox {
        entry: entry.clone(),
        record,
        projects: BTreeMap::new(),
        launches: BTreeMap::new(),
        frozen: false,
      },
    );
    assert_eq!(host.select_scope(&root, &mut live).await.unwrap().1, Some(42));
    child.kill().unwrap();
    wrapper.exited().await.unwrap();
    let selection = host.select_scope(&root, &mut live).await;
    child.wait().unwrap();
    assert_eq!(selection.unwrap(), (root, None));
    assert!(!cgroup.exists());
    assert!(entry.record().unwrap().is_none());
    drop(live);
    host.depart(42, pid, started).await.unwrap();
  }

  #[test_context(IsolatedHome)]
  #[tokio::test]
  async fn failed_reload_preserves_previous_projected_bytes(_ctx: &mut IsolatedHome) {
    let (runtime, _env) = runtime_dir();
    let ca = Arc::new(CertAuthority::generate().unwrap());
    let state = Arc::new(proxy_state(runtime.path().join("state"), &ca));
    let host = HostSandboxes::new(Arc::clone(&state), ca, runtime.path().join("ca.pem"));
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let first = root.join("first");
    let second = root.join("second");
    for project in [&first, &second] {
      std::fs::create_dir_all(project.join(".config/arkham")).unwrap();
      std::fs::create_dir(project.join(".git")).unwrap();
    }
    let payload = first.join("payload");
    std::fs::write(&payload, b"old bytes").unwrap();
    let config = first.join(".config/arkham/config.toml");
    let rewrite = "[[workspace.file_rewrite]]\nsource = 'payload'\ndest = '/arkham/test-payload'\n";
    std::fs::write(&config, rewrite).unwrap();
    let entry = state.store().sandbox(42);
    let record = SandboxRecord {
      root: root.clone(),
      profile: WriteProfile::WorkspaceWrite,
      cgroup: root.join("sandbox"),
      global_project: 7,
      agents: Vec::new(),
    };
    entry.write_record(&record).unwrap();
    let projects = BTreeMap::from_iter([(7, root), (8, first.clone()), (9, second.clone())].map(|(id, root)| {
      let record = ProjectRecord {
        cgroup: root.join("cgroup"),
        root,
      };
      entry.project(id).write_record(&record).unwrap();
      (id, record)
    }));
    let launches = host.refresh(&entry, &record, &projects).await.unwrap();
    host.live.lock().await.insert(
      42,
      LiveSandbox {
        entry,
        record,
        projects,
        launches,
        frozen: false,
      },
    );
    let projected = |plan: &LaunchPlan| {
      let bind = plan
        .binds
        .iter()
        .find(|bind| bind.dest == Path::new("/arkham/test-payload"))
        .unwrap();
      std::fs::read(&bind.source).unwrap()
    };
    let plan = |sandbox: &LiveSandbox| {
      sandbox.launches[&8]
        .agent_plan(&BTreeMap::new(), WriteProfile::WorkspaceWrite, std::iter::empty())
        .unwrap()
    };
    let old_plan = plan(&host.live.lock().await[&42]);
    assert_eq!(projected(&old_plan), b"old bytes");
    std::fs::write(&payload, b"new bytes").unwrap();
    std::fs::write(&config, format!("[workspace]\nshell = 'new-shell'\n{rewrite}")).unwrap();
    let broken = second.join(".config/arkham/config.toml");
    std::fs::write(&broken, "[proxy]\nroot_certs = ['/missing-arkham-test-root.pem']\n").unwrap();
    let scope = ReloadScope::Project { root: first };

    let failed = host.reload(&scope).await;
    assert_eq!(failed.failed, vec![42]);
    assert_eq!(plan(&host.live.lock().await[&42]), old_plan);
    assert_eq!(projected(&old_plan), b"old bytes");

    std::fs::remove_file(broken).unwrap();
    let refreshed = host.reload(&scope).await;
    assert_eq!(refreshed.sandboxes, 1);
    assert_eq!(refreshed.failed, Vec::<u64>::new());
    let new_plan = plan(&host.live.lock().await[&42]);
    assert_eq!(new_plan.shell, "new-shell");
    assert_eq!(projected(&new_plan), b"new bytes");
    assert_eq!(projected(&old_plan), b"old bytes");
  }

  #[test]
  fn contained_and_enclosing_scopes_join_without_creating_an_overlap() {
    let open = [(10, Path::new("/work/a")), (20, Path::new("/work/b"))];
    let select = |cwd, scope| open_scope(Path::new(cwd), Path::new(scope), open.into_iter());
    assert_eq!(select("/work/a/nested", "/work/a/nested"), Some(10));
    assert_eq!(select("/work/b/nested", "/work"), Some(20));
    assert_eq!(select("/work", "/work"), Some(10));
    assert_eq!(select("/work/c", "/work/c"), None);
  }

  #[test]
  fn an_agent_uses_its_deepest_project_or_the_global_leaf() {
    let record = |root| ProjectRecord {
      root: PathBuf::from(root),
      cgroup: PathBuf::new(),
    };
    let projects = BTreeMap::from([(1, record("/work")), (2, record("/work/a")), (3, record("/work/a/nested"))]);
    assert_eq!(project_at(Path::new("/work/a/nested/src"), &projects, 1), 3);
    assert_eq!(project_at(Path::new("/work/a/src"), &projects, 1), 2);
    assert_eq!(project_at(Path::new("/work/b"), &projects, 1), 1);
  }
}
