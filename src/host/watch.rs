//! Reload a sandbox when a fnox file its project reads changes. The reload
//! runs here, in the background: a connection takes the new values at its
//! next message and never waits on fnox.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arkham_fnox::chain_files;
use arkham_proxy::ProxyState;
use arkham_session_protocol::ReloadScope;
use eyre::Result;
use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Result as NotifyResult, Watcher as _, recommended_watcher};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::sleep;

use super::HostSandboxes;

/// How long a burst of writes settles before the reload, so one save
/// reloads once.
const SETTLE: Duration = Duration::from_millis(200);

/// Watches the directories holding every registered project's fnox files.
#[derive(Debug)]
pub struct FnoxWatch {
  watcher: Mutex<RecommendedWatcher>,
  dirs: Mutex<BTreeSet<PathBuf>>,
}

impl FnoxWatch {
  /// Start watching. A change reloads every sandbox whose project reads the
  /// changed file.
  ///
  /// # Errors
  ///
  /// Returns an error when the platform's file watcher cannot start.
  pub fn start(host: Arc<HostSandboxes>) -> Result<Self> {
    let (changes, received) = unbounded_channel();
    let watcher = recommended_watcher(move |event: NotifyResult<Event>| match event {
      Ok(event) if changes_contents(event.kind) => {
        for path in event.paths {
          if changes.send(path).is_err() {
            return;
          }
        }
      }
      Ok(_) => {}
      Err(err) => tracing::warn!(%err, "watching fnox files failed"),
    })?;
    tokio::spawn(reload_on_change(received, host));
    Ok(Self {
      watcher: Mutex::new(watcher),
      dirs: Mutex::default(),
    })
  }

  /// Watch the directories holding the fnox files the project at `root`
  /// reads.
  /// shortcut: a directory that does not exist yet is not watched, and no
  /// directory is unwatched; a fnox file created in a new directory is read
  /// at the sandbox's next registration.
  pub fn follow(&self, root: &Path) {
    let mut dirs = self.dirs.lock().unwrap_or_else(PoisonError::into_inner);
    let mut watcher = self.watcher.lock().unwrap_or_else(PoisonError::into_inner);
    for file in chain_files(root) {
      let Some(dir) = file.parent() else { continue };
      if dirs.contains(dir) || !dir.is_dir() {
        continue;
      }
      match watcher.watch(dir, RecursiveMode::NonRecursive) {
        Ok(()) => {
          dirs.insert(dir.to_path_buf());
        }
        Err(err) => {
          tracing::warn!(dir = %dir.display(), %err, "a fnox directory cannot be watched; its changes wait for the next registration");
        }
      }
    }
  }
}

/// Whether an event can change a file's contents. Reads and metadata changes
/// cannot, and a reload reads the files, so following them would loop.
fn changes_contents(kind: EventKind) -> bool {
  match kind {
    EventKind::Create(_) | EventKind::Remove(_) => true,
    EventKind::Modify(modify) => !matches!(modify, ModifyKind::Metadata(_)),
    EventKind::Any | EventKind::Access(_) | EventKind::Other => false,
  }
}

/// Reload the projects a burst of changed files affects, once per burst.
async fn reload_on_change(mut events: UnboundedReceiver<PathBuf>, host: Arc<HostSandboxes>) {
  while let Some(first) = events.recv().await {
    sleep(SETTLE).await;
    let mut changed = BTreeSet::from([first]);
    while let Ok(path) = events.try_recv() {
      changed.insert(path);
    }
    for root in affected(&host.state, &changed) {
      let scope = ReloadScope::Project { root };
      let reloaded = host.reload(&scope).await;
      tracing::info!(
        sandboxes = reloaded.sandboxes,
        failed = reloaded.failed.len(),
        "fnox changed; sandboxes reloaded"
      );
    }
  }
}

/// The project roots of registered sandboxes whose fnox chain reads a file
/// in `changed`.
fn affected(state: &ProxyState, changed: &BTreeSet<PathBuf>) -> BTreeSet<PathBuf> {
  let mut roots = BTreeSet::new();
  for id in state.registered_ids() {
    let record = state
      .store()
      .project(id)
      .map_err(eyre::Report::from)
      .and_then(|project| project.record().map_err(eyre::Report::from));
    match record {
      Ok(Some(record)) => {
        if chain_files(&record.root).iter().any(|file| changed.contains(file)) {
          roots.insert(record.root);
        }
      }
      Ok(None) => {}
      Err(err) => tracing::error!(project = id, error = ?err, "a project record could not be read; it is not reloaded"),
    }
  }
  roots
}

#[cfg(test)]
mod tests {
  use notify::event::{AccessKind, CreateKind, DataChange, MetadataKind};

  use super::*;

  #[test]
  fn only_content_changes_reload() {
    assert!(changes_contents(EventKind::Create(CreateKind::File)));
    assert!(changes_contents(EventKind::Modify(ModifyKind::Data(DataChange::Content))));
    assert!(!changes_contents(EventKind::Access(AccessKind::Any)));
    assert!(!changes_contents(EventKind::Modify(ModifyKind::Metadata(MetadataKind::AccessTime))));
  }
}
