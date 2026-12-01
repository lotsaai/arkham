//! Runtime token minting: freshly issued tokens never reach the guest as
//! real values.
//!
//! A flow-granted token endpoint's response is scanned for the flow's field
//! names; each real value found is paired with a freshly minted decoy and
//! recorded here. The decoy is what the guest holds. Later requests swap
//! the decoy back to the real value through the ordinary substitution path.

use std::error::Error as StdError;
use std::fmt::{Debug, Formatter, Result as FmtResult};
use std::result::Result as StdResult;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use arkham_config::random_decoy;
use dashmap::DashSet;
use secrecy::{ExposeSecret as _, SecretString};

use crate::{Error, Result};

/// The public metadata of a minted pair, without its real value.
#[derive(Debug, Clone)]
pub struct MintedPair {
  /// Grant label owning the flow (log identifier, never the value).
  pub label: String,
  /// The decoy the guest sees and re-sends.
  pub decoy: String,
  /// Where to obtain the current value.
  pub source: MintSource,
}

/// The fnox lease a minted value came from, and the variable it produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSource {
  /// The lease's name in fnox.
  pub lease: String,
  /// The variable of the lease the value is.
  pub field: String,
}

/// Reference to a minted credential's source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintSource {
  /// A lease and its variable.
  Lease(LeaseSource),
  /// The secret key where the issuer's value is stored.
  Secret(String),
}

/// A lease value checked before any live decoys are rebound.
#[derive(Debug)]
pub struct LeaseRenewal {
  decoy: String,
  value: SecretString,
}

impl LeaseRenewal {
  /// Prepare to rebind a decoy to its newly issued value.
  ///
  /// # Errors
  ///
  /// Returns an error when the value is empty.
  pub fn new(decoy: String, value: SecretString) -> Result<Self> {
    if value.expose_secret().is_empty() {
      return Err(Error::MintEmpty);
    }
    Ok(Self { decoy, value })
  }
}

type Persistence = dyn Fn(&[&MintedPair]) -> StdResult<(), Box<dyn StdError + Send + Sync>> + Send + Sync;

#[derive(Default)]
struct MintEntries {
  pairs: Vec<(MintedPair, SecretString)>,
  closed: bool,
}

/// Per-project minted pairs shared across connections.
#[derive(Clone, Default)]
pub struct MintStore {
  entries: Arc<Mutex<MintEntries>>,
  persist: Option<Arc<Persistence>>,
}

impl Debug for MintStore {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    let entries = self.lock();
    let labels: Vec<_> = entries.pairs.iter().map(|(pair, _)| pair.label.as_str()).collect();
    f.debug_struct("MintStore")
      .field("len", &entries.pairs.len())
      .field("labels", &labels)
      .finish()
  }
}

impl MintStore {
  /// Install recovered pairs and a writer for later changes to their metadata.
  #[must_use]
  pub fn with_persistence(
    pairs: Vec<(MintedPair, SecretString)>,
    persist: impl Fn(&[&MintedPair]) -> StdResult<(), Box<dyn StdError + Send + Sync>> + Send + Sync + 'static,
  ) -> Self {
    Self {
      entries: Arc::new(Mutex::new(MintEntries { pairs, closed: false })),
      persist: Some(Arc::new(persist)),
    }
  }

  fn lock(&self) -> MutexGuard<'_, MintEntries> {
    self.entries.lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn persist<'a>(&self, pairs: impl Iterator<Item = &'a MintedPair>) -> Result<()> {
    if let Some(persist) = &self.persist {
      persist(&pairs.collect::<Vec<_>>()).map_err(|source| Error::MintPersist { source })?;
    }
    Ok(())
  }

  /// Prevent a connection being torn down from writing into a removed project.
  pub fn close(&self) {
    self.lock().closed = true;
  }

  /// Mint a decoy for one stored value. Reuse the decoy if this source
  /// already issued this value under the same grant.
  ///
  /// # Errors
  ///
  /// Returns an error if the value is empty, the store is closed, or persistence fails.
  pub fn mint(&self, label: &str, pattern: Option<&str>, field: &str, value: &str, key: &str) -> Result<String> {
    self.insert(label, pattern, field, value, None, MintSource::Secret(key.to_string()))
  }

  /// Mint a lease value so [`MintStore::renew`] can later bind its decoy to
  /// the value fnox issues then.
  ///
  /// # Errors
  ///
  /// Returns an error when the value is empty.
  pub fn mint_leased(&self, label: &str, source: LeaseSource, value: &str, expires_in: u64) -> Result<String, Error> {
    let field = source.field.clone();
    self.insert(label, None, &field, value, Some(expires_in), MintSource::Lease(source))
  }

  fn insert(
    &self,
    label: &str,
    pattern: Option<&str>,
    field: &str,
    value: &str,
    expires_in: Option<u64>,
    source: MintSource,
  ) -> Result<String, Error> {
    if value.is_empty() {
      return Err(Error::MintEmpty);
    }
    let mut entries = self.lock();
    if entries.closed {
      return Err(Error::MintClosed);
    }
    if let Some((pair, _)) = entries
      .pairs
      .iter()
      .find(|(pair, real)| real.expose_secret() == value && pair.label == label && pair.source == source)
    {
      return Ok(pair.decoy.clone());
    }
    let decoy = random_decoy(pattern.unwrap_or_default(), Some(value.len()));
    let pair = MintedPair {
      label: label.to_string(),
      decoy: decoy.clone(),
      source,
    };
    self.persist(entries.pairs.iter().map(|(pair, _)| pair).chain(std::iter::once(&pair)))?;
    let value = SecretString::from(value);
    rebind_source(&mut entries.pairs, &pair.source, &value);
    entries.pairs.push((pair, value));
    tracing::debug!(label, field, expires_in = ?expires_in, "minted decoy for freshly issued token");
    Ok(decoy)
  }

  /// Every decoy a lease produced, with the lease and variable behind it.
  #[must_use]
  pub fn leased(&self) -> Vec<(String, LeaseSource)> {
    self
      .lock()
      .pairs
      .iter()
      .filter_map(|(pair, _)| match &pair.source {
        MintSource::Lease(source) => Some((pair.decoy.clone(), source.clone())),
        MintSource::Secret(_) => None,
      })
      .collect()
  }

  /// Rebind the decoy to the value its lease now issues.
  /// The value it stood for before is no longer managed.
  ///
  /// # Errors
  ///
  /// Returns an error if the store is closed or the pair metadata cannot be written.
  pub fn renew(&self, renewal: LeaseRenewal) -> Result<()> {
    let mut entries = self.lock();
    if entries.closed {
      return Err(Error::MintClosed);
    }
    if let Some(index) = entries
      .pairs
      .iter()
      .position(|(pair, old)| pair.decoy == renewal.decoy && old.expose_secret() != renewal.value.expose_secret())
    {
      self.persist(entries.pairs.iter().map(|(pair, _)| pair))?;
      if let Some((_, value)) = entries.pairs.get_mut(index) {
        *value = renewal.value;
      }
    }
    Ok(())
  }

  /// Record `decoy` for the real `value` issued under `label`, replacing
  /// whatever real value that decoy stood for before: the decoy the agent
  /// already holds now stands for the rotated refresh token.
  ///
  /// # Errors
  ///
  /// Returns an error if the value is empty, the store is closed, or persistence fails.
  pub fn bind(&self, pair: MintedPair, value: SecretString) -> Result<()> {
    if value.expose_secret().is_empty() {
      return Err(Error::MintEmpty);
    }
    let mut entries = self.lock();
    if entries.closed {
      return Err(Error::MintClosed);
    }
    let replaced = |current: &MintedPair| current.label == pair.label && current.decoy == pair.decoy;
    self.persist(
      entries
        .pairs
        .iter()
        .map(|(pair, _)| pair)
        .filter(|current| !replaced(current))
        .chain(std::iter::once(&pair)),
    )?;
    entries.pairs.retain(|(current, _)| !replaced(current));
    rebind_source(&mut entries.pairs, &pair.source, &value);
    entries.pairs.push((pair, value));
    Ok(())
  }

  /// Every minted pair as (decoy, real, label), for request machines to
  /// union into their pair set at construction time.
  #[must_use]
  pub fn snapshot_pairs(&self) -> Vec<(String, SecretString, String)> {
    self
      .lock()
      .pairs
      .iter()
      .map(|(pair, real)| (pair.decoy.clone(), real.clone(), pair.label.clone()))
      .collect()
  }

  /// Close the store and remove all pairs, retaining only their real values
  /// so other projects cannot receive them in responses.
  #[must_use]
  pub fn retire(&self) -> Vec<SecretString> {
    let mut entries = self.lock();
    entries.closed = true;
    std::mem::take(&mut entries.pairs).into_iter().map(|(_, real)| real).collect()
  }
}

fn rebind_source(pairs: &mut [(MintedPair, SecretString)], source: &MintSource, value: &SecretString) {
  for (pair, real) in pairs {
    if &pair.source == source && real.expose_secret() != value.expose_secret() {
      *real = value.clone();
    }
  }
}

/// Most fresh leaves issued per window.
const MINT_BURST: usize = 20;
/// Length of the issuance window in seconds.
const MINT_WINDOW_SECS: u64 = 10;

/// On-demand issuance burst guard: at most `MINT_BURST` fresh leaves per
/// window. Bounds remote-triggered issuance (Any-host grants, SNI rotation).
/// An identity already issued is cached by the relay and costs nothing.
/// Two atomics, no lock: the window rolls by compare-exchange, the count by
/// fetch-add. A lost rollover race undercounts by a hair (fail-open); the
/// count never overshoots past in-flight increments (fail-closed).
#[derive(Debug)]
pub struct MintBucket {
  /// Epoch seconds the current window started.
  window: AtomicU64,
  /// Leaves minted in the current window.
  count: AtomicUsize,
  /// Identities a leaf was already issued for.
  issued: DashSet<String>,
}

impl Default for MintBucket {
  fn default() -> Self {
    Self::new()
  }
}

impl MintBucket {
  /// A bucket whose window starts now.
  #[must_use]
  pub fn new() -> Self {
    Self {
      window: AtomicU64::new(epoch_secs()),
      count: AtomicUsize::new(0),
      issued: DashSet::new(),
    }
  }

  /// Check and record one issuance for `identity` in a single call: every
  /// `true` for a new identity already spent the budget it approved, so the
  /// old allow-then-record split (and its double-spend race) is gone.
  #[must_use]
  pub fn allow(&self, identity: &str) -> bool {
    if self.issued.contains(identity) {
      return true;
    }
    let fresh = self.charge();
    if fresh {
      self.issued.insert(identity.to_string());
    }
    fresh
  }

  /// Spend one fresh issuance from the current window.
  fn charge(&self) -> bool {
    let now = epoch_secs();
    loop {
      let start = self.window.load(Ordering::Acquire);
      if now.saturating_sub(start) >= MINT_WINDOW_SECS {
        if self
          .window
          .compare_exchange(start, now, Ordering::AcqRel, Ordering::Acquire)
          .is_ok()
        {
          self.count.store(1, Ordering::Release);
          return true;
        }
        continue;
      }
      if self.count.fetch_add(1, Ordering::AcqRel) < MINT_BURST {
        return true;
      }
      self.count.fetch_sub(1, Ordering::AcqRel);
      return false;
    }
  }
}

/// Wall-clock epoch seconds for the burst window. Skew backwards saturates
/// the age to zero, which only keeps counting the current window.
fn epoch_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |age| age.as_secs())
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn an_identity_already_issued_never_exhausts_the_burst() {
    let bucket = MintBucket::new();
    for _ in 0..MINT_BURST * 3 {
      assert!(bucket.allow("registry.example"));
    }
    for n in 1..MINT_BURST {
      assert!(bucket.allow(&format!("host-{n}.example")));
    }
    assert!(!bucket.allow("one-too-many.example"));
    assert!(bucket.allow("registry.example"));
  }

  #[test]
  fn repeated_mint_returns_one_pattern_shaped_decoy() {
    let store = MintStore::default();
    let one = store
      .mint("t", Some("tok_{hex:16}"), "access_token", "real-value-one", "ACCESS")
      .unwrap();
    let again = store
      .mint("t", Some("tok_{hex:16}"), "access_token", "real-value-one", "ACCESS")
      .unwrap();
    assert_eq!(one, again, "repeated mint is idempotent");
    assert!(one.starts_with("tok_"), "{one}");
    let other = store
      .mint("t", Some("tok_{hex:16}"), "access_token", "real-value-two", "ACCESS")
      .unwrap();
    assert_ne!(one, other, "distinct values mint distinct decoys");
  }

  #[test]
  fn snapshot_pairs_map_decoy_back_to_real() {
    let store = MintStore::default();
    let decoy = store.mint("t", None, "refresh_token", "real-refresh", "REFRESH").unwrap();
    let pairs = store.snapshot_pairs();
    let Some((_, real, label)) = pairs.iter().find(|(d, _, _)| d == &decoy) else {
      panic!("pair recorded");
    };
    assert_eq!(real.expose_secret(), "real-refresh");
    assert_eq!(label, "t");
  }

  #[test]
  fn store_rejects_empty_values() {
    let store = MintStore::default();
    let err = store.mint("t", None, "access_token", "", "ACCESS").unwrap_err();
    assert!(err.to_string().contains("empty value"), "{err:?}");
  }

  #[test]
  fn mint_records_the_label() {
    let store = MintStore::default();
    store.mint("my-rule", None, "access_token", "v", "ACCESS").unwrap();
    let entries = store.lock();
    let (pair, _) = entries.pairs.first().expect("pair recorded");
    assert_eq!(pair.label, "my-rule");
  }

  #[test]
  fn debug_lists_labels_without_the_issued_token() {
    let store = MintStore::default();
    let token = "issued-token-9f3c1a";
    store.mint("my-rule", None, "access_token", token, "ACCESS").unwrap();
    let rendered = format!("{store:?}");
    assert!(!rendered.contains(token), "{rendered}");
    assert!(rendered.contains("my-rule"), "{rendered}");
    assert!(rendered.contains("len: 1"), "{rendered}");
  }

  #[test]
  fn clone_shares_the_minted_pair() {
    let store = MintStore::default();
    let cloned = store.clone();
    let decoy = cloned.mint("rule", Some("d_{d:8}"), "access_token", "value", "ACCESS").unwrap();
    assert!(decoy.starts_with("d_"), "{decoy}");
    assert!(decoy[2..].bytes().all(|b| b.is_ascii_digit()), "{decoy}");
    assert_eq!(store.snapshot_pairs().len(), 1);
  }

  #[test]
  fn a_renewed_lease_decoy_stands_for_the_new_value_only() {
    let store = MintStore::default();
    let source = LeaseSource {
      lease: "api".into(),
      field: "TOKEN".into(),
    };
    let decoy = store.mint_leased("rule", source.clone(), "old-value", 60).unwrap();
    assert_eq!(store.leased(), vec![(decoy.clone(), source.clone())]);
    store
      .renew(LeaseRenewal::new(decoy.clone(), SecretString::from("new-value")).unwrap())
      .unwrap();
    let pairs = store.snapshot_pairs();
    let reals: Vec<&str> = pairs.iter().map(|(_, real, _)| real.expose_secret()).collect();
    assert_eq!(reals, vec!["new-value"]);
    assert_eq!(store.leased(), vec![(decoy, source)]);
  }
}
