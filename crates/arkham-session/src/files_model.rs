//! Model-based test of `specs/files.qnt`. Quint generates traces of the
//! actions the driver can make happen (`specs/files_mbt.qnt`); each trace
//! starts with `init`, which writes the two host files in the formats the
//! model chose and prepares them as a session does, through `write_rewrites`.
//! After every step the state must equal the model's.
//!
//! The operator edits the host files and fnox replaces values; arkham is told
//! neither. The agent reads and writes the prepared copies it sees; a copy
//! arkham mounts read-only refuses the write.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Error;
use std::path::PathBuf;
use std::slice::from_ref;

use arkham_config::{FileRewrite, Registry, SandboxDecoys};
use arkham_pki::CertAuthority;
use arkham_tool_config::Decoy;
use arkham_workspace::build_expander;
use quint_connect::{Driver, Result, State, Step, quint_run};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tempfile::{TempDir, tempdir};
use tokio::runtime::{Builder, Runtime};

use crate::rewrites::{RewriteInputs, write_rewrites};
use crate::test_support::{set_env, unset_env};

// ------------------------------------------------------------- the model's types

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum SecretId {
  K1,
  K2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Gen {
  G0,
  G1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct RealValue {
  secret: SecretId,
  #[serde(rename = "gen")]
  generation: Gen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Value {
  Real(RealValue),
  Decoy(SecretId),
  Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum FileId {
  F1,
  F2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Format {
  Recognised,
  Opaque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Text {
  T0,
  T1,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Content {
  values: BTreeSet<Value>,
  text: Text,
  broken: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Entry {
  Gone,
  Present(Content),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Read {
  #[serde(rename = "NoRead")]
  Nothing,
  Served(FileId),
  Failed(FileId),
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct World {
  #[serde(rename = "gen")]
  generation: BTreeMap<SecretId, Gen>,
  disk: BTreeMap<FileId, Entry>,
  #[serde(rename = "agentKnows")]
  agent_knows: BTreeSet<Value>,
  #[serde(rename = "lastRead")]
  last_read: Read,
  #[serde(rename = "agentChanged")]
  agent_changed: BTreeSet<Value>,
  #[serde(rename = "agentMovedSecretFile")]
  agent_moved_secret_file: bool,
  #[serde(rename = "editedAroundSecret")]
  edited_around_secret: bool,
  refused: bool,
}

/// The model's variables, compared after every step.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Spec {
  formats: BTreeMap<FileId, Format>,
  st: World,
}

const FILES: [FileId; 2] = [FileId::F1, FileId::F2];
const SECRETS: [SecretId; 2] = [SecretId::K1, SecretId::K2];
const GENS: [Gen; 2] = [Gen::G0, Gen::G1];
/// Appended to a kubeconfig the operator breaks: an unclosed flow sequence.
const BROKEN: &str = "broken: [\n";

impl FileId {
  fn file_name(self) -> &'static str {
    match self {
      Self::F1 => "f1.conf",
      Self::F2 => "f2.conf",
    }
  }
}

impl Text {
  /// The first line of a file, which carries the model's text.
  fn marker(self) -> &'static str {
    match self {
      Self::T0 => "# T0",
      Self::T1 => "# T1",
    }
  }
}

// ------------------------------------------------------- values as the files carry them

fn real_text(k: SecretId, generation: Gen) -> &'static str {
  match (k, generation) {
    (SecretId::K1, Gen::G0) => "realvalue-k1-g0",
    (SecretId::K1, Gen::G1) => "realvalue-k1-g1",
    (SecretId::K2, Gen::G0) => "realvalue-k2-g0",
    (SecretId::K2, Gen::G1) => "realvalue-k2-g1",
  }
}

/// The env name the secret is declared under; the raw swap names it.
fn env_name(k: SecretId) -> &'static str {
  match k {
    SecretId::K1 => "FILES_MODEL_K1",
    SecretId::K2 => "FILES_MODEL_K2",
  }
}

/// A file's entry for one value: a key in an opaque file, a context and a
/// user in a kubeconfig.
fn entry_name(value: Value) -> String {
  match value {
    Value::Real(r) => format!("real-{:?}-{:?}", r.secret, r.generation).to_lowercase(),
    Value::Decoy(k) => format!("decoy-{k:?}").to_lowercase(),
    Value::Other => "other".to_string(),
  }
}

fn missing(what: &str) -> Error {
  Error::other(format!("the trace has no `{what}`"))
}

fn pick<T: DeserializeOwned>(step: &Step, name: &str) -> Result<T> {
  let value = step.nondet_picks.get(name).ok_or_else(|| missing(name))?;
  Ok(T::deserialize(value.clone())?)
}

fn text_of(text: &str) -> Result<Text> {
  [Text::T0, Text::T1]
    .into_iter()
    .find(|candidate| text.lines().next() == Some(candidate.marker()))
    .ok_or_else(|| Error::other("a file does not start with a text marker").into())
}

// ---------------------------------------------------------------- the driver

/// One trace: the host files, the prepared copies the sandbox sees, and what
/// the agent has done.
struct Run {
  dir: TempDir,
  /// What fnox holds for each env name now.
  env: HashMap<String, String>,
  /// The decoy arkham selects for each env name, the one the sandbox's
  /// environment holds.
  decoys: BTreeMap<SecretId, String>,
  /// The format arkham applied to each file: a recognised one produced grants.
  formats: BTreeMap<FileId, Format>,
  /// Where the sandbox's copy of each file lives.
  twins: BTreeMap<FileId, PathBuf>,
  /// Whether arkham mounts the copy read-only.
  read_only: BTreeMap<FileId, bool>,
  known: BTreeSet<Value>,
  last_read: Read,
  agent_changed: BTreeSet<Value>,
  agent_moved_secret_file: bool,
  edited_around_secret: bool,
  refused: bool,
}

impl Run {
  fn host(&self, file: FileId) -> PathBuf {
    self.dir.path().join("host").join(file.file_name())
  }

  /// A file holding `values` in `format`. A kubeconfig needs a current
  /// context with a credential, which the anchor user provides without being
  /// a secret of the model.
  fn file_text(&self, format: Format, text: Text, values: &BTreeSet<Value>) -> Result<String> {
    let mut entries = Vec::new();
    for value in values {
      entries.push((entry_name(*value), self.wire_text(*value)?));
    }
    let mut parts = vec![format!("{}\n", text.marker())];
    match format {
      Format::Opaque => parts.extend(entries.iter().map(|(name, value)| format!("{name}={value}\n"))),
      Format::Recognised => {
        parts.push("apiVersion: v1\nkind: Config\ncurrent-context: anchor\ncontexts:\n".to_string());
        parts.push("- name: anchor\n  context: {cluster: c, user: anchor-user}\n".to_string());
        parts.extend(
          entries
            .iter()
            .map(|(name, _)| format!("- name: ctx-{name}\n  context: {{cluster: c, user: user-{name}}}\n")),
        );
        parts.push("clusters:\n- name: c\n  cluster: {server: https://10.0.0.1:6443}\nusers:\n".to_string());
        parts.push("- name: anchor-user\n  user: {token: anchor-credential}\n".to_string());
        parts.extend(
          entries
            .iter()
            .map(|(name, value)| format!("- name: user-{name}\n  user: {{token: {value}}}\n")),
        );
      }
    }
    Ok(parts.concat())
  }

  /// The text of a value in a file.
  fn wire_text(&self, value: Value) -> Result<String> {
    match value {
      Value::Real(r) => Ok(real_text(r.secret, r.generation).to_string()),
      Value::Decoy(k) => Ok(self.decoys.get(&k).cloned().ok_or_else(|| missing("decoy"))?),
      Value::Other => Err(Error::other("a file holds no other value").into()),
    }
  }

  /// Every value whose text occurs in `text`: a real value, or the decoy the
  /// environment holds. A decoy arkham wrote with any other text stands for
  /// no value here.
  fn values_in(&self, text: &str) -> BTreeSet<Value> {
    let mut found = BTreeSet::new();
    for k in SECRETS {
      for generation in GENS {
        if text.contains(real_text(k, generation)) {
          found.insert(Value::Real(RealValue { secret: k, generation }));
        }
      }
      if self.decoys.get(&k).is_some_and(|decoy| text.contains(decoy.as_str())) {
        found.insert(Value::Decoy(k));
      }
    }
    found
  }

  fn generation(&self) -> Result<BTreeMap<SecretId, Gen>> {
    let mut generation = BTreeMap::new();
    for k in SECRETS {
      let held = self.env.get(env_name(k)).ok_or_else(|| missing("env"))?;
      let current = GENS
        .into_iter()
        .find(|candidate| real_text(k, *candidate) == held.as_str())
        .ok_or_else(|| Error::other("fnox holds no known value"))?;
      generation.insert(k, current);
    }
    Ok(generation)
  }

  /// The host file holds a current value of a secret.
  fn holds_secret(&self, file: FileId) -> Result<bool> {
    let generation = self.generation()?;
    let Ok(text) = fs::read_to_string(self.host(file)) else {
      return Ok(false);
    };
    Ok(self.values_in(&text).into_iter().any(|value| match value {
      Value::Real(r) => generation.get(&r.secret) == Some(&r.generation),
      _ => false,
    }))
  }

  /// Write the host files the model chose and prepare each as a session
  /// does: a declared rewrite of the file with the decoys arkham selects.
  fn start(runtime: &Runtime, step: &Step) -> Result<Self> {
    let chosen: BTreeMap<FileId, Format> = pick(step, "chosen")?;
    let dir = tempdir()?;
    fs::create_dir(dir.path().join("host"))?;
    let work = dir.path().join("work");
    let registry = Registry::load(None)?;
    let mut table = SandboxDecoys::new(work.clone());
    let mut run = Self {
      dir,
      env: SECRETS
        .iter()
        .map(|k| (env_name(*k).to_string(), real_text(*k, Gen::G0).to_string()))
        .collect(),
      decoys: SECRETS
        .iter()
        .map(|k| {
          let name = env_name(*k);
          (
            *k,
            table
              .global()
              .decoy(name, &registry.template(name, None), Some(real_text(*k, Gen::G0).len())),
          )
        })
        .collect(),
      formats: BTreeMap::new(),
      twins: BTreeMap::new(),
      read_only: BTreeMap::new(),
      known: BTreeSet::new(),
      last_read: Read::Nothing,
      agent_changed: BTreeSet::new(),
      agent_moved_secret_file: false,
      edited_around_secret: false,
      refused: false,
    };
    let decoys: Vec<Decoy> = SECRETS
      .iter()
      .map(|k| Decoy {
        env: env_name(*k).to_string(),
        value: run.decoys[k].clone(),
      })
      .collect();
    // The sandbox's environment holds the decoys.
    for decoy in &decoys {
      let found = run.values_in(&decoy.value);
      run.known.extend(found);
    }
    let expander = build_expander(HashMap::new());
    for (file, first) in FILES.into_iter().zip(["first1", "first2"]) {
      let format = *chosen.get(&file).ok_or_else(|| missing("chosen"))?;
      let values: BTreeSet<Value> = pick(step, first)?;
      let source = run.host(file);
      fs::write(&source, run.file_text(format, Text::T0, &values)?)?;
      let rewrite = FileRewrite {
        source,
        dest: format!("{{home}}/{}", file.file_name()),
        envs: match format {
          Format::Opaque => SECRETS.iter().map(|k| env_name(*k).to_string()).collect(),
          Format::Recognised => Vec::new(),
        },
        format: None,
      };
      let outputs = runtime
        .block_on(write_rewrites(RewriteInputs {
          files_dir: &work.join("files"),
          root: &work,
          rewrites: from_ref(&rewrite),
          decoys: &decoys,
          env: &run.env,
          expander: &expander,
          home: "/home/eng",
          host_home: None,
          ca: &CertAuthority::generate().unwrap(),
          table: &mut table,
        }))
        .map_err(|error| Error::other(error.to_string()))?;
      let adapted = if outputs.grants.is_empty() {
        Format::Opaque
      } else {
        Format::Recognised
      };
      let mount = outputs.mounts.into_iter().next().ok_or_else(|| missing("mount"))?;
      run.formats.insert(file, adapted);
      run.read_only.insert(file, mount.ro);
      run.twins.insert(file, mount.host);
    }
    Ok(run)
  }

  fn twin(&self, file: FileId) -> Result<&PathBuf> {
    Ok(self.twins.get(&file).ok_or_else(|| missing("twin"))?)
  }

  /// The sandbox reads its copy of the file and the agent remembers what it
  /// was shown. A copy that cannot be read is a failed read.
  fn read(&mut self, file: FileId) -> Result {
    match fs::read_to_string(self.twin(file)?) {
      Ok(text) => {
        let shown = self.values_in(&text);
        self.known.extend(shown);
        self.last_read = Read::Served(file);
      }
      Err(_) => self.last_read = Read::Failed(file),
    }
    Ok(())
  }

  /// The agent writes its copy with `values` and text `t`. A read-only mount
  /// refuses the write.
  fn agent_writes(&mut self, file: FileId, values: &BTreeSet<Value>, t: Text) -> Result {
    self.last_read = Read::Nothing;
    if *self.read_only.get(&file).ok_or_else(|| missing("mount"))? {
      self.refused = true;
      return Ok(());
    }
    let format = *self.formats.get(&file).ok_or_else(|| missing("format"))?;
    let twin = self.twin(file)?.clone();
    let before = fs::read_to_string(&twin)?;
    let after = self.file_text(format, t, values)?;
    fs::write(&twin, &after)?;
    let was = self.values_in(&before);
    let now = self.values_in(&after);
    self.agent_changed.extend(was.symmetric_difference(&now).copied());
    if self.holds_secret(file)? && text_of(&before)? != t {
      self.edited_around_secret = true;
    }
    Ok(())
  }

  /// The operator writes the host file; nothing tells arkham.
  fn operator_writes(&mut self, file: FileId, values: &BTreeSet<Value>, t: Text, broken: bool) -> Result {
    self.last_read = Read::Nothing;
    let format = *self.formats.get(&file).ok_or_else(|| missing("format"))?;
    let mut text = self.file_text(format, t, values)?;
    if broken {
      text.push_str(BROKEN);
    }
    fs::write(self.host(file), text)?;
    Ok(())
  }

  /// The operator deletes the host file; nothing tells arkham.
  fn operator_deletes(&mut self, file: FileId) -> Result {
    self.last_read = Read::Nothing;
    fs::remove_file(self.host(file))?;
    Ok(())
  }

  /// fnox replaces the value; nothing tells arkham.
  fn replace(&mut self, k: SecretId) {
    self.last_read = Read::Nothing;
    self.env.insert(env_name(k).to_string(), real_text(k, Gen::G1).to_string());
  }

  fn spec(&self) -> Result<Spec> {
    let mut disk = BTreeMap::new();
    for file in FILES {
      let entry = match fs::read_to_string(self.host(file)) {
        Ok(text) => Entry::Present(Content {
          values: self.values_in(&text),
          text: text_of(&text)?,
          broken: text.ends_with(BROKEN),
        }),
        Err(_) => Entry::Gone,
      };
      disk.insert(file, entry);
    }
    Ok(Spec {
      formats: self.formats.clone(),
      st: World {
        generation: self.generation()?,
        disk,
        agent_knows: self.known.clone(),
        last_read: self.last_read,
        agent_changed: self.agent_changed.clone(),
        agent_moved_secret_file: self.agent_moved_secret_file,
        edited_around_secret: self.edited_around_secret,
        refused: self.refused,
      },
    })
  }
}

/// One driver replays every trace. Arkham finds its CA for the kubeconfig
/// adapter under `ARKHAM_CONFIG`, a directory of the test's own, so the replay
/// never touches the user's.
struct Replay {
  runtime: Runtime,
  _config: TempDir,
  run: Option<Run>,
}

impl Replay {
  fn new() -> Self {
    let config = tempdir().unwrap();
    set_env("ARKHAM_CONFIG", config.path().join("arkham").join("config.toml"));
    Self {
      runtime: Builder::new_current_thread().enable_all().build().unwrap(),
      _config: config,
      run: None,
    }
  }
}

impl Drop for Replay {
  fn drop(&mut self) {
    unset_env("ARKHAM_CONFIG");
  }
}

impl State<Replay> for Spec {
  fn from_driver(driver: &Replay) -> Result<Self> {
    driver.run.as_ref().ok_or_else(|| missing("init"))?.spec()
  }
}

impl Driver for Replay {
  type State = Spec;

  // `switch!` expands to `anyhow::bail!`, which would make anyhow a direct
  // dependency of this crate, so the actions are matched by hand.
  fn step(&mut self, step: &Step) -> Result {
    let Self { runtime, run, .. } = self;
    if step.action_taken == "init" {
      *run = None;
      *run = Some(Run::start(runtime, step)?);
      return Ok(());
    }
    let run = run.as_mut().ok_or_else(|| missing("init"))?;
    match step.action_taken.as_str() {
      "read" => run.read(pick(step, "f")?)?,
      "agentWrites" => run.agent_writes(pick(step, "f")?, &pick(step, "vals")?, pick(step, "t")?)?,
      "operatorWrites" => run.operator_writes(pick(step, "f")?, &pick(step, "vals")?, pick(step, "t")?, pick(step, "broken")?)?,
      "operatorDeletes" => run.operator_deletes(pick(step, "f")?)?,
      "replace" => run.replace(pick(step, "k")?),
      action => return Err(Error::other(format!("files_mbt has no action {action}")).into()),
    }
    Ok(())
  }
}

#[quint_run(
  spec = "../../specs/files_mbt.qnt",
  main = "files_mbt",
  step = "implemented",
  max_samples = 100,
  seed = "0x61726b68"
)]
fn sandbox_files_follows_the_model() -> impl Driver {
  Replay::new()
}
