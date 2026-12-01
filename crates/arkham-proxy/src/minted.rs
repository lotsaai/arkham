//! Restore issued decoys from fnox and persist only their source references.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use arkham_config::{MintedRecord, MintedSource, ProjectEntry};
use arkham_fnox::{Leases, Obtained};
use arkham_transport::{LeaseSource, MintSource, MintStore, MintedPair};
use secrecy::SecretString;

use crate::Error;

type Pairs = Vec<(MintedPair, SecretString)>;

pub(super) fn fresh(entry: &ProjectEntry) -> Result<MintStore, Error> {
  if !entry.minted().map_err(|source| Error::Store(Box::new(source)))?.is_empty() {
    return Err(Error::MintRestoreRequired { project: entry.id() });
  }
  Ok(persistent(entry, Vec::new()))
}

pub(super) async fn restore(entry: &ProjectEntry, leases: Option<&Leases>) -> Result<MintStore, Error> {
  let records = entry.minted().map_err(|source| Error::Store(Box::new(source)))?;
  let mut recovered = Vec::with_capacity(records.len());
  let mut obtained = HashMap::new();
  let mut secrets = HashMap::new();
  let count = records.len();
  for MintedRecord { decoy, label, source } in records {
    let value = match (leases, &source) {
      (Some(leases), MintedSource::Secret { key }) => match secrets.entry(key.clone()) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(slot) => slot.insert(match leases.stored_secret(key).await {
          Ok(value) => value,
          Err(error) => {
            tracing::warn!(%error, %key, "could not read issued token from fnox");
            None
          }
        }),
      }
      .clone(),
      (Some(leases), MintedSource::Lease { lease, field }) => {
        let obtained: &mut Option<Obtained> = match obtained.entry(lease.clone()) {
          Entry::Occupied(entry) => entry.into_mut(),
          Entry::Vacant(slot) => slot.insert(match leases.named(lease) {
            Some(declared) => match leases.obtain(declared).await {
              Ok(value) => Some(value),
              Err(error) => {
                tracing::warn!(%error, %lease, "could not obtain issued lease from fnox");
                None
              }
            },
            None => None,
          }),
        };
        obtained.as_ref().and_then(|obtained| {
          obtained
            .credentials
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value.clone())
        })
      }
      (None, _) => None,
    };
    let Some(value) = value else {
      tracing::warn!(sandbox = entry.sandbox_id(), project = entry.id(), %label, ?source, "discarding issued decoy with no current fnox value");
      continue;
    };
    let source = match source {
      MintedSource::Secret { key } => MintSource::Secret(key),
      MintedSource::Lease { lease, field } => MintSource::Lease(LeaseSource { lease, field }),
    };
    recovered.push((MintedPair { decoy, label, source }, value));
  }
  if recovered.len() != count {
    entry
      .write_minted(recovered.iter().map(|(pair, _)| record(pair)).collect())
      .map_err(|source| Error::Store(Box::new(source)))?;
  }
  Ok(persistent(entry, recovered))
}

fn persistent(entry: &ProjectEntry, recovered: Pairs) -> MintStore {
  let entry = entry.clone();
  MintStore::with_persistence(recovered, move |pairs| {
    Ok(entry.write_minted(pairs.iter().map(|pair| record(pair)).collect())?)
  })
}

fn record(pair: &MintedPair) -> MintedRecord {
  let source = match &pair.source {
    MintSource::Secret(key) => MintedSource::Secret { key: key.clone() },
    MintSource::Lease(LeaseSource { lease, field }) => MintedSource::Lease {
      lease: lease.clone(),
      field: field.clone(),
    },
  };
  MintedRecord {
    decoy: pair.decoy.clone(),
    label: pair.label.clone(),
    source,
  }
}
