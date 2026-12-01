//! Persistent sandbox state: global decoys at the sandbox level and each
//! project's record, decoys, and requests under its own cgroup id.
//!
//! ```text
//! <state_dir>/sandboxes/<sandbox-id>/
//!   sandbox.toml
//!   decoys.toml
//!   projects/<project-id>/
//!     project.toml
//!     decoys.toml
//!     minted.toml
//!     requests/
//! ```
//!
//! The process's own sandbox and project both use id 0 and have no wrapper
//! or cgroup records. No real value is kept here.

use std::fs::{create_dir_all, read_dir, read_to_string, remove_dir_all};
use std::io::{Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::config::{ProxyCfg, state_dir};
use crate::decoys::{Decoys, write_atomic};
use crate::escalation::{Pending, pending};
use crate::{Error, Origin, Scope, WriteProfile};

/// The id of the process's own sandbox and its project, neither registered with capture.
pub const PROCESS_SANDBOX: u64 = 0;

/// A project's view of the sandbox-wide and project-specific decoy tables.
#[derive(Debug)]
pub struct SandboxDecoys {
  global: Decoys,
  project: Decoys,
  root: PathBuf,
  roots: Vec<PathBuf>,
  global_only: bool,
}

impl SandboxDecoys {
  /// Start with empty tables for a sandbox with one canonical project root.
  #[must_use]
  pub fn new(root: PathBuf) -> Self {
    Self {
      global: Decoys::default(),
      project: Decoys::default(),
      roots: vec![root.clone()],
      root,
      global_only: false,
    }
  }

  /// Select the table for the secret declared at `origin`.
  ///
  /// # Errors
  ///
  /// Returns an error when the origin is unknown or belongs to another project.
  pub fn table(&mut self, origin: &Origin) -> Result<&mut Decoys, Error> {
    let Origin::Declared { file, .. } = origin else {
      return Err(Error::OriginUnassigned);
    };
    match origin.scope(&self.roots)? {
      Scope::Global => Ok(&mut self.global),
      Scope::Project(root) if !self.global_only && root == self.root => Ok(&mut self.project),
      Scope::Project(root) => Err(Error::DecoyProjectMismatch {
        file: file.clone(),
        owner: root,
        project: self.root.clone(),
      }),
    }
  }

  /// Whether this registration may use the secret declared at `origin`.
  ///
  /// # Errors
  ///
  /// Returns an error when `origin` was not attributed.
  pub fn permits(&self, origin: &Origin) -> Result<bool, Error> {
    match origin.scope(&self.roots)? {
      Scope::Global => Ok(true),
      Scope::Project(owner) if !self.global_only && owner == self.root => Ok(true),
      Scope::Project(owner) => {
        tracing::debug!(project = %self.root.display(), owner = %owner.display(), "omitting another project's secret");
        Ok(false)
      }
    }
  }

  /// Whether discovery from `path` crosses another project's root.
  #[must_use]
  pub fn has_foreign_ancestor(&self, path: &Path) -> bool {
    self
      .roots
      .iter()
      .any(|root| (self.global_only || *root != self.root) && path.starts_with(root))
  }

  /// The global table for `arkham fake` names that have no rule.
  pub fn global(&mut self) -> &mut Decoys {
    &mut self.global
  }
}

/// The sandbox store under one state directory.
#[derive(Debug, Clone)]
pub struct SandboxStore {
  dir: PathBuf,
}

impl SandboxStore {
  /// The store under `proxy`'s state directory: `state_dir` when set, else
  /// `arkham` under the per-user state root.
  ///
  /// # Errors
  ///
  /// Returns [`Error::NoStateDir`] when neither is available.
  pub fn open(proxy: &ProxyCfg) -> Result<Self, Error> {
    Ok(Self::at(&state_dir(proxy)?))
  }

  /// The store under the state directory `state`.
  #[must_use]
  pub fn at(state: &Path) -> Self {
    Self {
      dir: state.join("sandboxes"),
    }
  }

  /// List sandbox cgroup ids, excluding the process's own sandbox.
  ///
  /// # Errors
  ///
  /// Returns an error if the store cannot be listed or contains a misnamed entry.
  pub fn sandbox_ids(&self) -> Result<Vec<u64>, Error> {
    let mut ids = list_ids(
      &self.dir,
      |path, source| Error::ListSandboxes { path, source },
      |path| Error::SandboxName { path },
    )?;
    ids.retain(|&id| id != PROCESS_SANDBOX);
    Ok(ids)
  }

  /// List project cgroup ids across all registered sandboxes.
  ///
  /// # Errors
  ///
  /// Returns an error if a directory cannot be listed or contains a misnamed entry.
  pub fn project_ids(&self) -> Result<Vec<u64>, Error> {
    let mut ids = Vec::new();
    for id in self.sandbox_ids()? {
      ids.extend(self.sandbox(id).project_ids()?);
    }
    ids.sort_unstable();
    Ok(ids)
  }

  /// Find a registered project and its owning sandbox by the project's cgroup id.
  ///
  /// # Errors
  ///
  /// Returns [`Error::ProjectNotFound`] if no sandbox contains `id`, or an error
  /// if a directory cannot be listed or contains a misnamed entry.
  pub fn project(&self, id: u64) -> Result<ProjectEntry, Error> {
    for sandbox_id in self.sandbox_ids()? {
      let sandbox = self.sandbox(sandbox_id);
      if sandbox.project_ids()?.binary_search(&id).is_ok() {
        return Ok(sandbox.project(id));
      }
    }
    Err(Error::ProjectNotFound { id })
  }

  /// Address the entry of sandbox `id`, even before it is created.
  #[must_use]
  pub fn sandbox(&self, id: u64) -> Sandbox {
    Sandbox {
      id,
      dir: self.dir.join(id.to_string()),
    }
  }

  /// Open or initialize the project whose decoys `arkham serve` and `arkham fake` share.
  ///
  /// # Errors
  ///
  /// Returns an error if the sandbox or project cannot be initialized.
  pub fn process_project(&self) -> Result<ProjectEntry, Error> {
    let sandbox = self.sandbox(PROCESS_SANDBOX);
    sandbox.create()?;
    let project = sandbox.project(PROCESS_SANDBOX);
    project.create()?;
    Ok(project)
  }
}

/// One sandbox's entry in the store.
#[derive(Debug, Clone)]
pub struct Sandbox {
  id: u64,
  dir: PathBuf,
}

/// Scope and membership used to restore a sandbox after a daemon restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRecord {
  /// Scope root the sandbox was opened for.
  pub root: PathBuf,
  /// Write profile the sandbox runs under.
  pub profile: WriteProfile,
  /// The sandbox's cgroup directory, released when the sandbox ends.
  pub cgroup: PathBuf,
  /// Leaf cgroup id for agents outside every project.
  pub global_project: u64,
  /// Wrappers admitted to the sandbox.
  pub agents: Vec<AgentRecord>,
}

/// A host wrapper's identity and assigned project cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
  /// The wrapper's pid.
  pub pid: u32,
  /// Its start time, so a reused pid is not mistaken for this wrapper.
  pub started: u64,
  /// The leaf cgroup id.
  pub project: u64,
}

impl Sandbox {
  /// Create the sandbox's directories. Its global table is written with the
  /// project tables, by the first preparation.
  ///
  /// # Errors
  ///
  /// Returns an error when the directories cannot be created.
  pub fn create(&self) -> Result<(), Error> {
    let projects = self.dir.join("projects");
    create_dir_all(&projects).map_err(|source| Error::SandboxDir { path: projects, source })
  }

  /// Remove the sandbox and all its projects; a missing sandbox is already removed.
  ///
  /// # Errors
  ///
  /// Returns an error when the directory cannot be removed.
  pub fn remove(&self) -> Result<(), Error> {
    remove(&self.dir, |path, source| Error::SandboxDir { path, source })
  }

  /// Read the sandbox's scope and membership, if recorded.
  ///
  /// # Errors
  ///
  /// Returns an error when the record cannot be read or does not parse.
  pub fn record(&self) -> Result<Option<SandboxRecord>, Error> {
    read_record(self.dir.join("sandbox.toml"))
  }

  /// Record the sandbox's scope and membership and initialize its global table.
  ///
  /// # Errors
  ///
  /// Returns an error when the sandbox cannot be initialized or its record cannot be written.
  pub fn write_record(&self, record: &SandboxRecord) -> Result<(), Error> {
    write_record(self.dir.join("sandbox.toml"), record)?;
    self.create()
  }

  /// List the project cgroup ids belonging to this sandbox.
  ///
  /// # Errors
  ///
  /// Returns an error if the projects directory cannot be listed or contains a misnamed entry.
  pub fn project_ids(&self) -> Result<Vec<u64>, Error> {
    list_ids(
      &self.dir.join("projects"),
      |path, source| Error::ListProjects { path, source },
      |path| Error::ProjectName { path },
    )
  }

  /// Address project `id` within this sandbox, even before it is created.
  #[must_use]
  pub fn project(&self, id: u64) -> ProjectEntry {
    ProjectEntry {
      id,
      sandbox: self.clone(),
      dir: self.dir.join("projects").join(id.to_string()),
    }
  }
}

/// A project's entry within one sandbox.
#[derive(Debug, Clone)]
pub struct ProjectEntry {
  id: u64,
  sandbox: Sandbox,
  dir: PathBuf,
}

/// The project root and the leaf cgroup capture uses to attribute its traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRecord {
  /// Root used to prepare the project.
  pub root: PathBuf,
  /// The project's cgroup directory.
  pub cgroup: PathBuf,
}

/// The non-secret part of an issued credential that survives a daemon restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedRecord {
  /// The value the sandbox holds.
  pub decoy: String,
  /// Grant under which the decoy was issued.
  pub label: String,
  /// Where to obtain the current value.
  pub source: MintedSource,
}

/// The fnox reference for a persisted minted pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MintedSource {
  /// A variable produced by a fnox lease.
  Lease {
    /// Declared lease name.
    lease: String,
    /// Variable produced by the lease.
    field: String,
  },
  /// A value stored under a fnox secret key.
  Secret {
    /// Declared secret key.
    key: String,
  },
}

#[derive(Serialize, Deserialize)]
struct MintedRecords {
  pairs: Vec<MintedRecord>,
}

impl ProjectEntry {
  /// The project cgroup id used for capture attribution.
  #[must_use]
  pub fn id(&self) -> u64 {
    self.id
  }

  /// The id of the enclosing sandbox.
  #[must_use]
  pub fn sandbox_id(&self) -> u64 {
    self.sandbox.id
  }

  /// Initialize the project's requests directory.
  ///
  /// # Errors
  ///
  /// Returns an error when the directory cannot be created.
  pub fn create(&self) -> Result<(), Error> {
    let path = self.requests();
    create_dir_all(&path).map_err(|source| Error::ProjectDir { path, source })
  }

  /// Remove just this project's entry; a missing project is already removed.
  ///
  /// # Errors
  ///
  /// Returns an error when the directory cannot be removed.
  pub fn remove(&self) -> Result<(), Error> {
    remove(&self.dir, |path, source| Error::ProjectDir { path, source })
  }

  /// Read the project's root and cgroup, if they were recorded.
  ///
  /// # Errors
  ///
  /// Returns an error when the record cannot be read or does not parse.
  pub fn record(&self) -> Result<Option<ProjectRecord>, Error> {
    read_record(self.dir.join("project.toml"))
  }

  /// Read persisted minted pairs. A project that has never issued any has no file.
  ///
  /// # Errors
  ///
  /// Returns an error when the file cannot be read or parsed.
  pub fn minted(&self) -> Result<Vec<MintedRecord>, Error> {
    Ok(read_record::<MintedRecords>(self.dir.join("minted.toml"))?.map_or_else(Vec::new, |records| records.pairs))
  }

  /// Atomically write the decoys and source references, never their real values.
  ///
  /// # Errors
  ///
  /// Returns an error when the file cannot be serialized or replaced.
  pub fn write_minted(&self, pairs: Vec<MintedRecord>) -> Result<(), Error> {
    write_record(self.dir.join("minted.toml"), &MintedRecords { pairs })
  }

  /// Record the project's root and cgroup and initialize its requests directory.
  ///
  /// # Errors
  ///
  /// Returns an error when the record cannot be written or the directory cannot be created.
  pub fn write_record(&self, record: &ProjectRecord) -> Result<(), Error> {
    write_record(self.dir.join("project.toml"), record)?;
    self.create()
  }

  /// Directory where agents in this project submit requests to the operator.
  #[must_use]
  pub fn requests(&self) -> PathBuf {
    self.dir.join("requests")
  }

  /// Every entry of this project's requests directory, by id.
  ///
  /// # Errors
  ///
  /// Returns an error when the directory cannot be listed.
  pub fn pending(&self) -> Result<Vec<Pending>, Error> {
    pending(&self.requests())
  }

  /// Read the sandbox's global table and this project's table.
  ///
  /// # Errors
  ///
  /// Returns an error when the root cannot be resolved or either table cannot be read.
  pub fn decoys(&self, root: &Path) -> Result<SandboxDecoys, Error> {
    let root = root.canonicalize().map_err(|source| Error::OriginDir {
      dir: root.to_path_buf(),
      source,
    })?;
    self.read_decoys(&root, vec![root.clone()], false)
  }

  /// Read decoys for a leaf in a sandbox with fixed project roots.
  /// `owner` is absent for the global-only leaf.
  ///
  /// # Errors
  ///
  /// Returns an error when either table cannot be read.
  pub fn scoped_decoys(&self, scope: &Path, owner: Option<&Path>, roots: &[PathBuf]) -> Result<SandboxDecoys, Error> {
    self.read_decoys(owner.unwrap_or(scope), roots.to_vec(), owner.is_none())
  }

  fn read_decoys(&self, root: &Path, roots: Vec<PathBuf>, global_only: bool) -> Result<SandboxDecoys, Error> {
    Ok(SandboxDecoys {
      global: Decoys::read(&self.sandbox.dir.join("decoys.toml"))?,
      project: Decoys::read(&self.dir.join("decoys.toml"))?,
      roots,
      root: root.to_path_buf(),
      global_only,
    })
  }

  /// Persist the sandbox's global table and this project's table.
  ///
  /// # Errors
  ///
  /// Returns an error when either table does not render or cannot be written.
  pub fn write_decoys(&self, decoys: &SandboxDecoys) -> Result<(), Error> {
    decoys.global.write(&self.sandbox.dir.join("decoys.toml"))?;
    decoys.project.write(&self.dir.join("decoys.toml"))
  }
}

fn list_ids(dir: &Path, io_error: impl Fn(PathBuf, IoError) -> Error, name_error: impl Fn(PathBuf) -> Error) -> Result<Vec<u64>, Error> {
  let entries = match read_dir(dir) {
    Ok(entries) => entries,
    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
    Err(source) => return Err(io_error(dir.to_path_buf(), source)),
  };
  let mut ids = Vec::new();
  for entry in entries {
    let entry = entry.map_err(|source| io_error(dir.to_path_buf(), source))?;
    let name = entry.file_name();
    let Some(id) = name
      .to_str()
      .filter(|name| *name == "0" || name.as_bytes().first().is_some_and(|byte| matches!(byte, b'1'..=b'9')))
      .and_then(|name| name.parse::<u64>().ok())
    else {
      return Err(name_error(entry.path()));
    };
    let kind = entry.file_type().map_err(|source| io_error(entry.path(), source))?;
    if !kind.is_dir() {
      return Err(name_error(entry.path()));
    }
    ids.push(id);
  }
  ids.sort_unstable();
  Ok(ids)
}

fn read_record<T: DeserializeOwned>(path: PathBuf) -> Result<Option<T>, Error> {
  match read_to_string(&path) {
    Ok(text) => toml::from_str(&text).map(Some).map_err(|source| Error::ParseFile {
      path,
      source: Box::new(source),
    }),
    Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
    Err(source) => Err(Error::ReadFile { path, source }),
  }
}

fn write_record(path: PathBuf, record: &impl Serialize) -> Result<(), Error> {
  let text = toml::to_string(record).map_err(|source| Error::RenderRecord {
    path: path.clone(),
    source: Box::new(source),
  })?;
  write_atomic(&path, text.as_bytes()).map_err(|source| Error::WriteFile { path, source })
}

fn remove(dir: &Path, io_error: impl FnOnce(PathBuf, IoError) -> Error) -> Result<(), Error> {
  match remove_dir_all(dir) {
    Ok(()) => Ok(()),
    Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
    Err(source) => Err(io_error(dir.to_path_buf(), source)),
  }
}

#[cfg(test)]
mod tests {
  use pretty_assertions::assert_eq;
  use tempfile::tempdir;

  use super::*;

  #[test]
  fn a_sandbox_keeps_its_scope_and_project_state_until_removed() {
    let state = tempdir().unwrap();
    let store = SandboxStore::at(state.path());
    let sandbox = store.sandbox(42);
    let record = SandboxRecord {
      root: PathBuf::from("/work"),
      profile: WriteProfile::ReadOnly,
      cgroup: PathBuf::from("/sys/fs/cgroup/arkham-host/7-99"),
      global_project: 44,
      agents: vec![AgentRecord {
        pid: 7,
        started: 99,
        project: 43,
      }],
    };
    sandbox.write_record(&record).unwrap();
    let project = sandbox.project(43);
    let project_record = ProjectRecord {
      root: PathBuf::from("/work/project"),
      cgroup: record.cgroup.join("project"),
    };
    project.write_record(&project_record).unwrap();
    assert!(project.requests().is_dir());
    let mut decoys = project.decoys(state.path()).unwrap();
    let global_decoy = decoys.global.decoy("TOKEN", "global", None);
    let project_decoy = decoys.project.decoy("TOKEN", "project", None);
    project.write_decoys(&decoys).unwrap();
    store.process_project().unwrap();

    let store = SandboxStore::at(state.path());
    assert_eq!(store.sandbox_ids().unwrap(), vec![42]);
    assert_eq!(store.project_ids().unwrap(), vec![43]);
    let project = store.project(43).unwrap();
    assert_eq!(project.sandbox_id(), 42);
    assert_eq!(project.record().unwrap(), Some(project_record));
    let decoys = project.decoys(state.path()).unwrap();
    assert_eq!(decoys.project.get("TOKEN"), Some(project_decoy.as_str()));
    assert_eq!(decoys.global.get("TOKEN"), Some(global_decoy.as_str()));
    let sandbox = store.sandbox(project.sandbox_id());
    assert_eq!(sandbox.record().unwrap(), Some(record));

    sandbox.remove().unwrap();
    assert_eq!(store.sandbox_ids().unwrap(), Vec::<u64>::new());
    assert_eq!(store.project_ids().unwrap(), Vec::<u64>::new());
    assert!(matches!(store.project(43), Err(Error::ProjectNotFound { id: 43 })));
    assert!(!project.requests().exists());
    assert!(!sandbox.dir.exists());
  }

  #[test]
  fn minted_state_round_trips_only_decoys_and_source_references() {
    let state = tempdir().unwrap();
    let store = SandboxStore::at(state.path());
    let sandbox = store.sandbox(42);
    let project = sandbox.project(43);
    project.create().unwrap();
    let records = vec![
      MintedRecord {
        decoy: "decoy-access".into(),
        label: "issuer".into(),
        source: MintedSource::Secret {
          key: "ISSUER_ACCESS".into(),
        },
      },
      MintedRecord {
        decoy: "decoy-lease".into(),
        label: "api".into(),
        source: MintedSource::Lease {
          lease: "api".into(),
          field: "TOKEN".into(),
        },
      },
    ];
    project.write_minted(records.clone()).unwrap();
    let path = state.path().join("sandboxes/42/projects/43/minted.toml");
    let text = read_to_string(&path).unwrap();
    let parsed = text.parse::<toml::Table>().unwrap();
    for pair in parsed["pairs"].as_array().unwrap() {
      assert_eq!(
        pair.as_table().unwrap().keys().map(String::as_str).collect::<Vec<_>>(),
        ["decoy", "label", "source"]
      );
    }
    assert_eq!(store.project(43).unwrap().minted().unwrap(), records);
    sandbox.remove().unwrap();
    assert!(!path.exists());
  }

  #[test]
  fn origin_selects_the_table_and_rejects_other_projects() {
    let root = PathBuf::from("/work/project");
    let other = PathBuf::from("/work/other");
    let mut decoys = SandboxDecoys::new(root.clone());
    decoys.roots.push(other.clone());
    let declared = |dir: &Path| Origin::Declared {
      file: dir.join("fnox.toml"),
      loaded_by: vec![dir.to_path_buf()],
    };
    let global = declared(Path::new("/work"));
    let local = declared(&root);
    let global_decoy = decoys.table(&global).unwrap().decoy("TOKEN", "global{hex:8}", None);
    let local_decoy = decoys.table(&local).unwrap().decoy("TOKEN", "project{hex:8}", None);
    assert!(global_decoy.starts_with("global"));
    assert!(local_decoy.starts_with("project"));
    assert_eq!(decoys.table(&global).unwrap().decoy("TOKEN", "global{hex:8}", None), global_decoy);
    assert_eq!(decoys.table(&local).unwrap().decoy("TOKEN", "project{hex:8}", None), local_decoy);
    assert!(matches!(
      decoys.table(&declared(&other)),
      Err(Error::DecoyProjectMismatch { file, owner, project })
        if file == other.join("fnox.toml") && owner == other && project == root
    ));
  }

  #[test]
  fn entries_not_named_after_cgroup_ids_are_refused_at_both_levels() {
    let state = tempdir().unwrap();
    let store = SandboxStore::at(state.path());
    let sandbox = store.sandbox(42);
    let stray = sandbox.dir.join("projects").join("stray");
    create_dir_all(&stray).unwrap();
    assert!(matches!(store.project_ids(), Err(Error::ProjectName { path }) if path == stray));
    let stray = state.path().join("sandboxes").join("stray");
    create_dir_all(&stray).unwrap();
    assert!(matches!(store.sandbox_ids(), Err(Error::SandboxName { path }) if path == stray));
  }
}
