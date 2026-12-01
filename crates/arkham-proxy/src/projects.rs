//! Live project registry for host backends.
//!
//! One proxy process holds every registered project. Capture attributes a
//! flow to a cgroup id, and that id selects the project's secret set. An
//! unknown id, including zero, uses the process snapshot the proxy was built
//! with. A host daemon builds that snapshot empty, so an unknown flow splices.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::{Debug, Formatter, Result as FmtResult};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use arkham_config::{Material, ProjectEntry, ResolvedConfig, SandboxStore};
use arkham_fnox::{Leases, Obtained};
use arkham_pki::CertAuthority;
use arkham_plugin::Registry;
use arkham_transport::{CloseNeedles, CredentialPair, Direction, LeaseRenewal, MintStore, minted_pairs, redaction_pairs};
use secrecy::{ExposeSecret as _, SecretString};
use tokio::sync::watch;

use crate::connection::trust_anchors;
use crate::minted;
use crate::snapshot::{Live, Snapshot};
use crate::{Error, HttpsRelay, ProxyState, entry_anchors, https_relay};

/// One registered project: its resolved config and the routes protocol
/// crates built from it, the leases it declares, and the relays that
/// config's trust bundles need. The mint store is per project so issued
/// pairs do not cross projects.
pub(crate) struct Project {
  /// The current snapshot. A reload replaces it and the connections
  /// attributed to the project follow; dropping it ends them.
  live: watch::Sender<Arc<Snapshot>>,
  plugins: Arc<Registry>,
  mint_store: Option<MintStore>,
  leases: Option<Arc<Leases>>,
  relay: HttpsRelay,
  extra_relays: HashMap<Material, HttpsRelay>,
}

struct ProjectUpdate {
  cgroup_id: u64,
  mint_store: Option<MintStore>,
  snapshot: Arc<Snapshot>,
  plugins: Arc<Registry>,
  leases: Option<Arc<Leases>>,
  relay: HttpsRelay,
  extra_relays: HashMap<Material, HttpsRelay>,
}

/// Projects keyed by cgroup id. The lock is held only around the map.
pub(crate) struct Projects {
  inner: Mutex<HashMap<u64, Project>>,
  retired: Mutex<Vec<Arc<SecretString>>>,
  /// Sent at each registration, reload and unregistration, so every open
  /// flow's [`Known`] reads the other projects' values again.
  changed: watch::Sender<()>,
}

impl Projects {
  /// Every stored project starts pending on the process snapshot with no leases.
  pub(crate) fn pending(
    store: &SandboxStore,
    config: &Arc<Snapshot>,
    plugins: &Arc<Registry>,
    relay: &HttpsRelay,
    extra_relays: &HashMap<Material, HttpsRelay>,
  ) -> Result<Self, Error> {
    let mut projects = HashMap::new();
    for id in store.project_ids().map_err(|source| Error::Store(Box::new(source)))? {
      let project = Project {
        live: watch::channel(Arc::clone(config)).0,
        plugins: Arc::clone(plugins),
        mint_store: None,
        leases: None,
        relay: relay.clone(),
        extra_relays: extra_relays.clone(),
      };
      projects.insert(id, project);
    }
    Ok(Self {
      inner: Mutex::new(projects),
      retired: Mutex::default(),
      changed: watch::channel(()).0,
    })
  }

  fn lock(&self) -> MutexGuard<'_, HashMap<u64, Project>> {
    self.inner.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// Values retained for detection after their owning project was removed.
  pub fn retired_values(&self) -> Vec<Arc<SecretString>> {
    self.retired.lock().unwrap_or_else(PoisonError::into_inner).clone()
  }
}

/// The HTTPS relay plus one relay per distinct `root_cert` bundle.
pub(crate) fn build_relays(resolved: &ResolvedConfig, ca: &CertAuthority) -> Result<(HttpsRelay, HashMap<Material, HttpsRelay>), Error> {
  let mut global = Vec::new();
  for path in &resolved.proxy.root_certs {
    global.extend(trust_anchors(&Material::File(path.clone()))?);
  }
  let relay = https_relay(ca, &global)?;
  let mut extra_relays = HashMap::new();
  for bundle in entry_anchors(resolved) {
    let mut anchors = global.clone();
    anchors.extend(trust_anchors(&bundle)?);
    let extra_relay = https_relay(ca, &anchors).map_err(|source| Error::EntryTrustBundle {
      bundle: bundle.clone(),
      source: Box::new(source),
    })?;
    extra_relays.insert(bundle, extra_relay);
  }
  Ok((relay, extra_relays))
}

impl ProxyState {
  /// Register `resolved` and its leases under the project's cgroup id.
  /// A project already registered there, pending or not, is updated in
  /// place: its minted pairs stay, and its open HTTP
  /// connections take the new values at their next message, as do the
  /// other projects' open HTTP connections, which redact them. A raw or
  /// protocol-crate connection keeps the values it opened with.
  ///
  /// The project's id is the cgroup directory inode capture records. Zero is not a
  /// cgroup, and registering it would make every unattributed flow use this
  /// project.
  ///
  /// # Errors
  ///
  /// Returns an error when the project id is zero, a protocol crate rejects
  /// a rule, a plugin cannot be loaded, or a trust bundle cannot be read.
  pub fn register_project(
    &self,
    entry: &ProjectEntry,
    resolved: ResolvedConfig,
    leases: Option<Leases>,
    ca: &CertAuthority,
  ) -> Result<(), Error> {
    let mut update = self.prepare_project(entry.id(), resolved, leases, ca)?;
    if self.project_mint(entry.id()).is_none() {
      update.mint_store = Some(minted::fresh(entry)?);
    }
    self.publish_projects([update], Vec::new())
  }

  /// Replace a sandbox's registrations together, keeping minted pairs and open
  /// connections. A failed preparation publishes no registrations or renewals.
  ///
  /// # Errors
  ///
  /// Returns an error if a project cannot be prepared or a lease cannot be renewed.
  pub async fn replace_projects(
    &self,
    registrations: impl IntoIterator<Item = (ProjectEntry, ResolvedConfig, Option<Leases>)>,
    ca: &CertAuthority,
  ) -> Result<(), Error> {
    let mut updates = registrations
      .into_iter()
      .map(|(entry, resolved, leases)| self.prepare_project(entry.id(), resolved, leases, ca).map(|update| (entry, update)))
      .collect::<Result<Vec<_>, _>>()?;
    let mut renewals = Vec::new();
    for (entry, update) in &mut updates {
      if self.project_mint(update.cgroup_id).is_some() {
        if let Some(renewal) = self.prepare_lease_renewals(update.cgroup_id, update.leases.as_deref()).await? {
          renewals.push(renewal);
        }
      } else {
        update.mint_store = Some(minted::restore(entry, update.leases.as_deref()).await?);
      }
    }
    self.publish_projects(updates.into_iter().map(|(_, update)| update), renewals)
  }

  fn prepare_project(
    &self,
    cgroup_id: u64,
    resolved: ResolvedConfig,
    leases: Option<Leases>,
    ca: &CertAuthority,
  ) -> Result<ProjectUpdate, Error> {
    if cgroup_id == 0 {
      return Err(Error::ProjectCgroup);
    }
    let snapshot = Arc::new(Snapshot::new(resolved, self.protocols)?);
    let plugins = Arc::new(Registry::load(&snapshot.config.plugins)?);
    let (relay, extra_relays) = build_relays(&snapshot.config, ca)?;
    let leases = leases.map(Arc::new);
    Ok(ProjectUpdate {
      cgroup_id,
      mint_store: None,
      snapshot,
      plugins,
      leases,
      relay,
      extra_relays,
    })
  }

  fn publish_projects(
    &self,
    updates: impl IntoIterator<Item = ProjectUpdate>,
    renewals: Vec<(MintStore, Vec<LeaseRenewal>)>,
  ) -> Result<(), Error> {
    let mut projects = self.projects.lock();
    for (mint, renewals) in renewals {
      for renewal in renewals {
        mint.renew(renewal)?;
      }
    }
    for update in updates {
      let ProjectUpdate {
        cgroup_id,
        mint_store,
        snapshot,
        plugins,
        leases,
        relay,
        extra_relays,
      } = update;
      if let Some(project) = projects.get_mut(&cgroup_id) {
        if mint_store.is_some() {
          project.mint_store = mint_store;
        }
        project.plugins = plugins;
        project.leases = leases;
        project.relay = relay;
        project.extra_relays = extra_relays;
        project.live.send_replace(snapshot);
      } else {
        projects.insert(
          cgroup_id,
          Project {
            live: watch::channel(snapshot).0,
            plugins,
            mint_store,
            leases,
            relay,
            extra_relays,
          },
        );
      }
    }
    drop(projects);
    self.projects.changed.send_replace(());
    Ok(())
  }

  /// Drop this project's registration and remove its store entry and decoys.
  /// The sandbox and its other projects are left alone.
  ///
  /// # Errors
  ///
  /// Returns an error when the project's entry cannot be removed.
  pub fn unregister_project(&self, entry: &ProjectEntry) -> Result<(), Error> {
    {
      let mut projects = self.projects.lock();
      if let Some(project) = projects.remove(&entry.id()) {
        if let Some(mint) = project.mint_store {
          let mut retired = self.projects.retired.lock().unwrap_or_else(PoisonError::into_inner);
          for real in mint.retire() {
            if !retired.iter().any(|value| value.expose_secret() == real.expose_secret()) {
              retired.push(Arc::new(real));
            }
          }
        }
        self.projects.changed.send_replace(());
      }
    }
    entry.remove().map_err(|source| Error::Store(Box::new(source)))
  }

  /// Every cgroup id that holds a project, pending ones included.
  #[must_use]
  pub fn registered_ids(&self) -> Vec<u64> {
    self.projects.lock().keys().copied().collect()
  }

  /// The store every registered sandbox is kept in across restarts.
  #[must_use]
  pub fn store(&self) -> &SandboxStore {
    &self.store
  }

  /// Config for `cgroup_id` with the project's live snapshot, which follows
  /// its reloads and ends when it is unregistered, or the process snapshot
  /// and `None` when the id is unknown.
  pub(crate) fn attributed(&self, cgroup_id: u64) -> (Arc<Snapshot>, Option<Live>) {
    if cgroup_id != 0
      && let Some(project) = self.projects.lock().get(&cgroup_id)
    {
      return (Arc::clone(&project.live.borrow()), Some(project.live.subscribe()));
    }
    (Arc::clone(&self.config), None)
  }

  /// Plugin registry for `cgroup_id`, or the process registry when unknown.
  #[must_use]
  pub(crate) fn plugins_for(&self, cgroup_id: u64) -> Arc<arkham_plugin::Registry> {
    if cgroup_id != 0
      && let Some(project) = self.projects.lock().get(&cgroup_id)
    {
      return Arc::clone(&project.plugins);
    }
    Arc::clone(&self.plugins)
  }

  /// Mint store for `cgroup_id`. An unknown id uses the process store.
  #[must_use]
  pub(crate) fn mint_for(&self, cgroup_id: u64) -> MintStore {
    if cgroup_id != 0
      && let Some(project) = self.projects.lock().get(&cgroup_id)
    {
      return project.mint_store.clone().unwrap_or_default();
    }
    self.mint_store.clone()
  }

  /// Leases the project registered at `cgroup_id` declares. An unknown id
  /// uses the process leases.
  #[must_use]
  pub(crate) fn leases_for(&self, cgroup_id: u64) -> Option<Arc<Leases>> {
    if cgroup_id != 0
      && let Some(project) = self.projects.lock().get(&cgroup_id)
    {
      return project.leases.clone();
    }
    self.leases.clone()
  }

  /// Relay for this flow's project and optional per-entry trust bundle.
  ///
  /// # Errors
  ///
  /// Returns [`Error::UnknownTrustBundle`] when the entry names a bundle the
  /// project's relays do not contain.
  pub(crate) fn relay_for(&self, cgroup_id: u64, root_cert: Option<&Material>) -> Result<HttpsRelay, Error> {
    let projects = self.projects.lock();
    let project = (cgroup_id != 0).then(|| projects.get(&cgroup_id)).flatten();
    let relay = match &project {
      Some(item) => &item.relay,
      None => &self.relay,
    };
    let extra = match &project {
      Some(item) => &item.extra_relays,
      None => &self.extra_relays,
    };
    match root_cert {
      None => Ok(relay.clone()),
      Some(bundle) => extra
        .get(bundle)
        .cloned()
        .ok_or_else(|| Error::UnknownTrustBundle { bundle: bundle.clone() }),
    }
  }

  /// Bind every decoy the project at `cgroup_id` obtained from a lease to
  /// the value fnox issues for that lease now, as `leases` declares it. A
  /// value fnox replaced is no longer managed, and the decoy the agent holds
  /// stands for the new one. A lease `leases` no longer declares keeps its
  /// value until it expires.
  ///
  /// # Errors
  ///
  /// Returns an error when a lease cannot be obtained again, or no longer
  /// produces a variable a decoy stands for; no decoy is rebound then.
  pub async fn renew_leases(&self, cgroup_id: u64, leases: Option<&Leases>) -> Result<(), Error> {
    if let Some((mint, renewals)) = self.prepare_lease_renewals(cgroup_id, leases).await? {
      for renewal in renewals {
        mint.renew(renewal)?;
      }
      self.projects.changed.send_replace(());
    }
    Ok(())
  }

  async fn prepare_lease_renewals(&self, cgroup_id: u64, leases: Option<&Leases>) -> Result<Option<(MintStore, Vec<LeaseRenewal>)>, Error> {
    let Some(leases) = leases else {
      return Ok(None);
    };
    let Some(mint) = self.project_mint(cgroup_id) else {
      return Ok(None);
    };
    let mut obtained: HashMap<String, Obtained> = HashMap::new();
    let mut renewals = Vec::new();
    for (decoy, source) in mint.leased() {
      let Some(lease) = leases.named(&source.lease) else {
        continue;
      };
      let fresh = match obtained.entry(source.lease.clone()) {
        Entry::Occupied(held) => held.into_mut(),
        Entry::Vacant(slot) => slot.insert(leases.obtain(lease).await.map_err(|err| Error::Renew {
          lease: source.lease.clone(),
          source: Box::new(err),
        })?),
      };
      let value = fresh
        .credentials
        .iter()
        .find(|(var, _)| *var == source.field)
        .map(|(_, value)| value.clone())
        .ok_or_else(|| Error::RenewField {
          lease: source.lease.clone(),
          field: source.field.clone(),
        })?;
      renewals.push(LeaseRenewal::new(decoy, value)?);
    }
    Ok(Some((mint, renewals)))
  }

  fn project_mint(&self, cgroup_id: u64) -> Option<MintStore> {
    self.projects.lock().get(&cgroup_id)?.mint_store.clone()
  }

  /// The secrets held outside `cgroup_id`'s project, which a response on
  /// this flow redacts. A registered flow also redacts the process config's
  /// secrets.
  pub(crate) fn known(&self, cgroup_id: u64) -> Known {
    let mut process = Vec::new();
    if self.projects.lock().contains_key(&cgroup_id) {
      process.extend(redaction_pairs(&self.config.config.grants));
      process.extend(minted_pairs(&self.mint_store, Direction::Upstream, &[]));
    }
    let mut known = Known {
      projects: Arc::clone(&self.projects),
      own: cgroup_id,
      process: process.into(),
      changed: self.projects.changed.subscribe(),
      pairs: Arc::from([]),
      retired: CloseNeedles::default(),
    };
    known.read();
    known
  }
}

/// Real values held outside one flow's project. Live pairs redact; retired
/// values without a live pair close the response. Read again after each
/// registration, reload and unregistration.
// shortcut: a lease obtained between two of those, and any lease the process
// config's flows obtain after this flow opened, is not redacted here; follow
// the mint stores too once leases are obtained mid-connection elsewhere.
#[derive(Clone)]
pub(crate) struct Known {
  projects: Arc<Projects>,
  own: u64,
  process: Arc<[CredentialPair]>,
  changed: watch::Receiver<()>,
  pairs: Arc<[CredentialPair]>,
  retired: CloseNeedles,
}

impl Known {
  fn read(&mut self) {
    let mut pairs = Vec::new();
    let projects = self.projects.lock();
    for (_, project) in projects.iter().filter(|&(id, _)| *id != self.own) {
      pairs.extend(redaction_pairs(&project.live.borrow().config.grants));
      if let Some(mint) = &project.mint_store {
        pairs.extend(minted_pairs(mint, Direction::Upstream, &[]));
      }
    }
    pairs.extend_from_slice(&self.process);
    self.pairs = pairs.into();
    self.retired = CloseNeedles::new(self.projects.retired_values());
  }

  /// Read the pairs again when a project changed since the last call;
  /// `true` when it did.
  pub(crate) fn refresh(&mut self) -> bool {
    if !matches!(self.changed.has_changed(), Ok(true)) {
      return false;
    }
    self.changed.mark_unchanged();
    self.read();
    true
  }

  /// The pairs as last read.
  pub(crate) fn pairs(&self) -> &[CredentialPair] {
    &self.pairs
  }

  /// Retired values for which this response has no live replacement.
  pub fn close_needles(&self, pairs: &[CredentialPair]) -> CloseNeedles {
    self.retired.without_pairs(pairs)
  }
}

impl Debug for Known {
  /// The pairs hold real values, so only the flow's project is shown.
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.debug_struct("Known").field("own", &self.own).finish_non_exhaustive()
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;
  use std::net::{Ipv4Addr, SocketAddr};

  use arkham_config::ProxyCfg;
  use arkham_config::{Credential, EndpointScope, Grant, GuestTlsMode, Scheme};
  use tempfile::{TempDir, tempdir};

  use super::*;

  fn proxy() -> ProxyCfg {
    ProxyCfg {
      listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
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

  fn resolved(label: &str) -> ResolvedConfig {
    ResolvedConfig {
      proxy: proxy(),
      grants: vec![Grant::Token {
        credential: Credential {
          label: label.into(),
          fake: format!("fake-{label}"),
          value: SecretString::from(format!("real-{label}")),
        },
        allow: vec![EndpointScope {
          scheme: Scheme::Https,
          host: "example.com".parse().expect("host"),
          port: 443,
          client_cert: None,
          client_key: None,
          root_cert: None,
          guest_tls: GuestTlsMode::Tls,
        }],
        pattern: None,
        oauth2: None,
      }],
      connections: Vec::new(),
      plugins: Vec::new(),
    }
  }

  fn state(ca: &CertAuthority, dir: &TempDir) -> ProxyState {
    ProxyState::new(
      ResolvedConfig {
        proxy: ProxyCfg {
          state_dir: Some(dir.path().to_path_buf()),
          ..proxy()
        },
        grants: Vec::new(),
        connections: Vec::new(),
        plugins: Vec::new(),
      },
      ca,
      &[],
    )
    .expect("state")
  }

  fn entry(state: &ProxyState, id: u64) -> ProjectEntry {
    let sandbox = state.store().sandbox(42);
    sandbox.create().expect("sandbox");
    let project = sandbox.project(id);
    project.create().expect("project");
    project
  }

  #[test]
  fn registered_cgroup_selects_its_project_and_unknown_keeps_the_base() {
    arkham_pki::install_crypto_provider();
    let ca = CertAuthority::generate().expect("ca");
    let dir = tempdir().expect("state dir");
    let state = state(&ca, &dir);
    let base = state.snapshot();
    assert!(base.config.grants.is_empty());
    let project = entry(&state, 7);
    state.register_project(&project, resolved("one"), None, &ca).expect("register");
    assert!(state.snapshot().config.grants.is_empty(), "the base snapshot stays empty");
    assert_eq!(state.attributed(0).0.config.grants.len(), 0);
    assert!(state.attributed(99).1.is_none());
    let (selected, live) = state.attributed(7);
    assert_eq!(selected.config.grants.len(), 1);
    assert!(live.is_some());
    state.unregister_project(&project).expect("unregister");
    assert!(state.attributed(7).0.config.grants.is_empty());
    let zero = state.store().process_project().expect("process project");
    let err = state.register_project(&zero, resolved("zero"), None, &ca).expect_err("zero");
    assert!(matches!(err, Error::ProjectCgroup));
    let _ = Arc::new(state);
  }

  #[test]
  fn registering_again_keeps_the_projects_connections_and_hands_them_the_new_values() {
    arkham_pki::install_crypto_provider();
    let ca = CertAuthority::generate().expect("ca");
    let dir = tempdir().expect("state dir");
    let state = state(&ca, &dir);
    let project = entry(&state, 7);
    state.register_project(&project, resolved("one"), None, &ca).expect("register");
    let mut live = state.attributed(7).1.expect("registered");
    state
      .register_project(&project, resolved("two"), None, &ca)
      .expect("register again");
    assert!(live.has_changed().expect("the reload ended the project's connections"));
    let snapshot = Arc::clone(&live.borrow_and_update());
    let labels: Vec<&str> = snapshot
      .config
      .grants
      .iter()
      .filter_map(Grant::credential)
      .map(|credential| credential.label.as_str())
      .collect();
    assert_eq!(labels, vec!["two"]);
  }

  #[tokio::test]
  async fn one_failed_project_update_keeps_every_registration() {
    arkham_pki::install_crypto_provider();
    let ca = CertAuthority::generate().unwrap();
    let dir = tempdir().unwrap();
    let state = state(&ca, &dir);
    for (id, label) in [(7, "first"), (8, "second")] {
      state.register_project(&entry(&state, id), resolved(label), None, &ca).unwrap();
    }
    let mut broken = resolved("broken");
    broken.proxy.root_certs.push(dir.path().join("missing.pem"));
    let result = state
      .replace_projects(
        [(entry(&state, 7), resolved("changed"), None), (entry(&state, 8), broken, None)],
        &ca,
      )
      .await;
    assert!(matches!(result, Err(Error::TrustAnchors(_))));
    for (id, label) in [(7, "first"), (8, "second")] {
      let selected = state.attributed(id).0;
      assert_eq!(selected.config.grants[0].credential().unwrap().label, label);
    }
  }

  #[test]
  fn a_restarted_state_holds_what_was_registered_until_it_is_dropped() {
    arkham_pki::install_crypto_provider();
    let ca = CertAuthority::generate().expect("ca");
    let dir = tempdir().expect("state dir");
    let first = state(&ca, &dir);
    let kept = entry(&first, 7);
    let removed = entry(&first, 8);
    first.register_project(&kept, resolved("one"), None, &ca).expect("register");
    first.register_project(&removed, resolved("two"), None, &ca).expect("register");
    first.unregister_project(&removed).expect("unregister");
    drop(first);
    let second = state(&ca, &dir);
    assert_eq!(second.registered_ids(), vec![7]);
    let (pending, live) = second.attributed(7);
    assert!(live.is_some(), "the registration came back");
    assert!(pending.config.grants.is_empty(), "a pending project holds no secret");
    second.unregister_project(&kept).expect("unregister");
    drop(second);
    assert_eq!(state(&ca, &dir).registered_ids(), Vec::<u64>::new());
  }
}
