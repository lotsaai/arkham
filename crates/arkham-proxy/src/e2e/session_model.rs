//! Model-based test of `specs/session.qnt`. Quint generates traces of the
//! actions the driver can make happen (`specs/session_mbt.qnt`); each step
//! runs against a [`ProxyState`] standing in for the daemon, with one
//! sandbox record and registrations for its project cgroup leaves. After
//! every step the state must equal the model's.
//!
//! The registry and the attribution of a TCP connection are read
//! from the daemon's [`ProxyState`]. The platform's side, which session.qnt
//! assumes, is the driver's: which sandboxes run, which session cgroup each
//! process is in, and which connections interception takes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Error;

use arkham_config::{Origin, ProjectEntry, ProjectRecord, ProxyCfg, Sandbox as StoredSandbox, SandboxRecord, SandboxStore, WriteProfile};
use quint_connect::{Driver, Result, State, Step, quint_run};
use secrecy::SecretString;
use serde::Deserialize;
use tempfile::{TempDir, tempdir};

use super::fixture::*;
use super::vocab::{PROJECTS, Project, SANDBOXES, SECRETS, Sandbox, SecretId, cgroup, missing, pick, proxy_cfg};

// ------------------------------------------------------------- the model's types

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum ProcId {
  Q1,
  Q2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum SandboxKind {
  Container,
  Isolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Life {
  Absent,
  Running,
  Paused,
  Destroyed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Transport {
  Tcp,
  Quic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
struct Membership {
  sandbox: Sandbox,
  project: Project,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Proc {
  Free,
  Host,
  Member(Membership),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Registration {
  Unregistered,
  Registered(Membership),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
struct Connection {
  opener: ProcId,
  transport: Transport,
  inside: bool,
  intercepted: bool,
  attribution: Registration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Seen {
  Nothing,
  Opened(Connection),
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Session {
  #[serde(rename = "daemonUp")]
  daemon_up: bool,
  life: BTreeMap<Sandbox, Life>,
  procs: BTreeMap<ProcId, Proc>,
  registry: BTreeMap<ProcId, Registration>,
  restarted: bool,
  last: Seen,
}

/// The model's variables, compared after every step. `kinds` is not: it is
/// the platform's, chosen at `init` and never changed.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Spec {
  st: Session,
}

const PROC_IDS: [ProcId; 2] = [ProcId::Q1, ProcId::Q2];

// ------------------------------------------------- what the code is given

/// The secret's label in a project's configuration.
fn label(k: SecretId, p: Project) -> String {
  format!("{k:?}-{p:?}")
}

fn real_text(k: SecretId) -> String {
  format!("real-{k:?}")
}

/// Both projects use the same global secrets, with labels identifying the leaf.
fn resolved(p: Option<Project>, entry: &ProjectEntry, sandbox: &SandboxRecord) -> Result<ResolvedConfig> {
  let project = entry.record()?.ok_or_else(|| missing("project entry record"))?;
  let roots = PROJECTS.map(|p| sandbox.root.join(format!("{p:?}")));
  let owner = p.map(|_| project.root.as_path());
  let mut decoys = entry.scoped_decoys(&sandbox.root, owner, &roots)?;
  let origin = Origin::Declared {
    file: sandbox.root.join("fnox.toml"),
    loaded_by: vec![sandbox.root.clone()],
  };
  let table = decoys.table(&origin)?;
  let grants = SECRETS
    .into_iter()
    .map(|k| {
      let value = real_text(k);
      let key = format!("{k:?}");
      let fake = table.decoy(&key, "", Some(value.len()));
      Grant::Token {
        credential: Credential {
          label: p.map_or(key, |p| label(k, p)),
          fake,
          value: SecretString::from(value),
        },
        allow: vec![EndpointScope {
          scheme: Scheme::Https,
          host: format!("{k:?}.example.com").to_lowercase().parse().unwrap(),
          port: 443,
          client_cert: None,
          client_key: None,
          root_cert: None,
          guest_tls: GuestTlsMode::Tls,
        }],
        pattern: None,
        oauth2: None,
      }
    })
    .collect();
  entry.write_decoys(&decoys)?;
  Ok(ResolvedConfig {
    proxy: proxy_cfg(),
    grants,
    connections: Vec::new(),
    plugins: Vec::new(),
  })
}

/// The sandbox and project whose session cgroup is `id`.
fn membership_of(id: u64) -> Result<Membership> {
  let found = SANDBOXES
    .into_iter()
    .flat_map(|x| PROJECTS.into_iter().map(move |p| (x, p)))
    .find(|(x, p)| cgroup(*x, *p) == id);
  let (sandbox, project) = found.ok_or_else(|| Error::other(format!("no sandbox has cgroup {id}")))?;
  Ok(Membership { sandbox, project })
}

fn sandbox_id(x: Sandbox) -> u64 {
  match x {
    Sandbox::S1 => 10,
    Sandbox::S2 => 20,
  }
}

fn unregister_sandbox(state: &ProxyState, sandbox: &StoredSandbox) -> Result {
  for id in sandbox.project_ids()? {
    state.unregister_project(&sandbox.project(id))?;
  }
  Ok(sandbox.remove()?)
}

/// The attribution the daemon gives a TCP flow tagged with cgroup `id`.
fn attribute(state: &ProxyState, id: u64) -> Result<Registration> {
  if state.attributed(id).1.is_none() {
    return Ok(Registration::Unregistered);
  }
  Ok(Registration::Registered(membership_of(id)?))
}

// ---------------------------------------------------------------- the driver

/// One trace: the daemon, and the platform around it.
struct Run {
  ca: CertAuthority,
  daemon: Option<ProxyState>,
  kinds: BTreeMap<Sandbox, SandboxKind>,
  life: BTreeMap<Sandbox, Life>,
  procs: BTreeMap<ProcId, Proc>,
  /// The session cgroup each process is in; a free or host process is in
  /// none.
  cgroup: BTreeMap<ProcId, u64>,
  /// The session cgroup each process was registered under; it outlives the
  /// process's membership when its sandbox ends with the daemon.
  registered_in: BTreeMap<ProcId, u64>,
  restarted: bool,
  last: Seen,
  /// The daemon's state directory, kept across its restarts.
  dir: TempDir,
}

impl Run {
  fn start(step: &Step) -> Result<Self> {
    Ok(Self {
      ca: CertAuthority::generate()?,
      daemon: None,
      kinds: pick(step, "chosen")?,
      life: SANDBOXES.into_iter().map(|x| (x, Life::Absent)).collect(),
      procs: PROC_IDS.into_iter().map(|q| (q, Proc::Free)).collect(),
      cgroup: BTreeMap::new(),
      registered_in: BTreeMap::new(),
      restarted: false,
      last: Seen::Nothing,
      dir: tempdir()?,
    })
  }

  fn daemon(&self) -> Result<&ProxyState> {
    Ok(self.daemon.as_ref().ok_or_else(|| missing("running daemon"))?)
  }

  fn state_config(&self) -> ProxyCfg {
    ProxyCfg {
      state_dir: Some(self.dir.path().to_path_buf()),
      ..proxy_cfg()
    }
  }

  /// The daemon's state as `ProxyState::new` loads it from the state
  /// directory: the sandboxes its store kept, each pending with no grants.
  fn load_state(&self) -> Result<ProxyState> {
    let base = ResolvedConfig {
      proxy: self.state_config(),
      grants: Vec::new(),
      connections: Vec::new(),
      plugins: Vec::new(),
    };
    Ok(ProxyState::new(base, &self.ca, &[])?)
  }

  /// Restore the leaves of a sandbox that still runs, and remove the entire
  /// store entry for one that ended.
  fn daemon_starts(&mut self) -> Result {
    let state = self.load_state()?;
    for id in state.store().sandbox_ids()? {
      let x = SANDBOXES
        .into_iter()
        .find(|&x| sandbox_id(x) == id)
        .ok_or_else(|| Error::other(format!("no sandbox has store id {id}")))?;
      let sandbox = state.store().sandbox(id);
      if matches!(self.life[&x], Life::Running | Life::Paused) {
        let record = sandbox.record()?.ok_or_else(|| missing("sandbox entry record"))?;
        for leaf in sandbox.project_ids()? {
          let p = if leaf == record.global_project {
            None
          } else {
            Some(membership_of(leaf)?.project)
          };
          let entry = sandbox.project(leaf);
          state.register_project(&entry, resolved(p, &entry, &record)?, None, &self.ca)?;
        }
      } else {
        unregister_sandbox(&state, &sandbox)?;
      }
    }
    self.daemon = Some(state);
    self.restarted = self.restarted || self.life.values().any(|life| *life != Life::Absent);
    Ok(())
  }

  /// The daemon's state goes with its process. The platform ends an
  /// isolated sandbox with the daemon and pauses a running container.
  fn daemon_stops(&mut self) {
    self.daemon = None;
    for x in SANDBOXES {
      let life = self.life[&x];
      let alive = matches!(life, Life::Running | Life::Paused);
      if alive && self.kinds[&x] == SandboxKind::Isolated {
        self.end(x);
      } else if life == Life::Running {
        self.life.insert(x, Life::Paused);
      }
    }
  }

  /// The platform ends the sandbox: its processes go with it.
  fn end(&mut self, x: Sandbox) {
    self.life.insert(x, Life::Destroyed);
    for (q, process) in &mut self.procs {
      if matches!(process, Proc::Member(m) if m.sandbox == x) {
        *process = Proc::Free;
        self.cgroup.remove(q);
      }
    }
  }

  fn create(&mut self, x: Sandbox) -> Result {
    let state = self.daemon()?;
    let id = sandbox_id(x);
    let sandbox = state.store().sandbox(id);
    let record = SandboxRecord {
      root: self.dir.path().join(format!("{x:?}")),
      profile: WriteProfile::ReadOnly,
      cgroup: self.dir.path().join("cgroup").join(id.to_string()),
      global_project: id + 3,
      agents: Vec::new(),
    };
    sandbox.write_record(&record)?;
    let leaves = PROJECTS.map(|p| (cgroup(x, p), Some(p)));
    for (id, p) in [(record.global_project, None)].into_iter().chain(leaves) {
      let entry = sandbox.project(id);
      let root = p.map_or_else(|| record.root.clone(), |p| record.root.join(format!("{p:?}")));
      entry.write_record(&ProjectRecord {
        root,
        cgroup: record.cgroup.join(id.to_string()),
      })?;
      state.register_project(&entry, resolved(p, &entry, &record)?, None, &self.ca)?;
    }
    self.life.insert(x, Life::Running);
    Ok(())
  }

  /// The platform freezes the sandbox; nothing tells arkham.
  fn pause(&mut self, x: Sandbox) {
    self.life.insert(x, Life::Paused);
  }

  /// The platform thaws the sandbox; nothing tells arkham.
  fn resume(&mut self, x: Sandbox) {
    self.life.insert(x, Life::Running);
  }

  /// Unregister the sandbox's sessions; the platform kills what ran in them.
  fn destroy(&mut self, x: Sandbox) -> Result {
    let state = self.daemon()?;
    unregister_sandbox(state, &state.store().sandbox(sandbox_id(x)))?;
    self.end(x);
    Ok(())
  }

  /// The agent joins the session cgroup of its sandbox and project, which
  /// `create` registered; nothing is told to arkham.
  fn start_agent(&mut self, q: ProcId, x: Sandbox, p: Project) {
    self.procs.insert(q, Proc::Member(Membership { sandbox: x, project: p }));
    self.cgroup.insert(q, cgroup(x, p));
    self.registered_in.insert(q, cgroup(x, p));
  }

  /// The kernel puts a child in its parent's cgroup; nothing tells arkham.
  fn spawn(&mut self, parent: ProcId, child: ProcId) {
    let process = self.procs[&parent];
    self.procs.insert(child, process);
    if let Some(id) = self.cgroup.get(&parent).copied() {
      self.cgroup.insert(child, id);
    }
    if let Some(id) = self.registered_in.get(&parent).copied() {
      self.registered_in.insert(child, id);
    }
  }

  /// The process leaves its cgroup; nothing tells arkham.
  fn process_exits(&mut self, q: ProcId) {
    self.procs.insert(q, Proc::Free);
    self.cgroup.remove(&q);
    self.registered_in.remove(&q);
  }

  fn host_starts(&mut self, q: ProcId) {
    self.procs.insert(q, Proc::Host);
  }

  fn host_exits(&mut self, q: ProcId) {
    self.procs.insert(q, Proc::Free);
  }

  /// A process opens a TCP connection to the outside. Interception is the
  /// platform's: it takes the connections of a running sandbox's processes
  /// while the daemon is up. The flow reaches the proxy tagged with the
  /// opener's cgroup and is attributed by the daemon's registration for it.
  fn connect(&mut self, q: ProcId) -> Result {
    let running = matches!(self.procs[&q], Proc::Member(m) if self.life[&m.sandbox] == Life::Running);
    let intercepted = self.daemon.is_some() && running;
    let attribution = if intercepted {
      self.registration(q)?
    } else {
      Registration::Unregistered
    };
    self.last = Seen::Opened(Connection {
      opener: q,
      transport: Transport::Tcp,
      inside: false,
      intercepted,
      attribution,
    });
    Ok(())
  }

  /// The registration the daemon holds for the cgroup the process is in.
  fn registration(&self, q: ProcId) -> Result<Registration> {
    match (&self.daemon, self.cgroup.get(&q)) {
      (Some(state), Some(id)) => attribute(state, *id),
      _ => Ok(Registration::Unregistered),
    }
  }

  /// While the daemon is down, read its registrations from the state directory.
  fn session(&self) -> Result<Session> {
    let mut held = BTreeSet::new();
    if let Some(state) = &self.daemon {
      for x in SANDBOXES {
        for p in PROJECTS {
          let id = cgroup(x, p);
          if state.attributed(id).1.is_some() {
            held.insert(id);
          }
        }
      }
    } else {
      let store = SandboxStore::open(&self.state_config())?;
      for id in store.project_ids()? {
        let entry = store.project(id)?;
        let record = store
          .sandbox(entry.sandbox_id())
          .record()?
          .ok_or_else(|| missing("sandbox entry record"))?;
        if id == record.global_project {
          continue;
        }
        held.insert(id);
      }
    }
    let mut registry = BTreeMap::new();
    for q in PROC_IDS {
      let registration = match self.registered_in.get(&q) {
        Some(id) if held.contains(id) => Registration::Registered(membership_of(*id)?),
        _ => Registration::Unregistered,
      };
      registry.insert(q, registration);
    }
    Ok(Session {
      daemon_up: self.daemon.is_some(),
      life: self.life.clone(),
      procs: self.procs.clone(),
      registry,
      restarted: self.restarted,
      last: self.last,
    })
  }
}

struct Replay {
  run: Option<Run>,
}

impl Replay {
  fn new() -> Self {
    install_crypto_provider();
    Self { run: None }
  }
}

impl State<Replay> for Spec {
  fn from_driver(driver: &Replay) -> Result<Self> {
    let run = driver.run.as_ref().ok_or_else(|| missing("init"))?;
    Ok(Self { st: run.session()? })
  }
}

impl Driver for Replay {
  type State = Spec;

  // `switch!` expands to `anyhow::bail!`, which would make anyhow a direct
  // dependency of this crate, so the actions are matched by hand.
  fn step(&mut self, step: &Step) -> Result {
    if step.action_taken == "init" {
      self.run = Some(Run::start(step)?);
      return Ok(());
    }
    let run = self.run.as_mut().ok_or_else(|| missing("init"))?;
    run.last = Seen::Nothing;
    match step.action_taken.as_str() {
      "daemonStarts" => run.daemon_starts()?,
      "daemonStops" => run.daemon_stops(),
      "create" => run.create(pick(step, "x")?)?,
      "pause" => run.pause(pick(step, "x")?),
      "resume" => run.resume(pick(step, "x")?),
      "destroy" => run.destroy(pick(step, "x")?)?,
      "startAgent" => run.start_agent(pick(step, "q")?, pick(step, "x")?, pick(step, "p")?),
      "spawn" => run.spawn(pick(step, "parent")?, pick(step, "child")?),
      "processExits" => run.process_exits(pick(step, "q")?),
      "hostStarts" => run.host_starts(pick(step, "q")?),
      "hostExits" => run.host_exits(pick(step, "q")?),
      "connect" => run.connect(pick(step, "q")?)?,
      action => return Err(Error::other(format!("session_mbt has no action {action}")).into()),
    }
    Ok(())
  }
}

#[quint_run(
  spec = "../../specs/session_mbt.qnt",
  main = "session_mbt",
  step = "implemented",
  max_samples = 1000,
  max_steps = 25,
  seed = "0x61726b68"
)]
fn proxy_follows_the_model_of_a_session() -> impl Driver {
  Replay::new()
}
