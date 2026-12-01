use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use arkham_fnox::Leases;
use arkham_transport::{CredentialPair, Error as TransportError, Hit, Location, MintPlan, MintSource, MintStore, MintedPair, replace_in};
use secrecy::SecretString;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::Error;

const REFRESH_TOKEN: &str = "refresh_token";
static TOKEN_WRITE: Mutex<()> = Mutex::const_new(());

pub(super) async fn mint_and_redact(
  plan: &MintPlan,
  mint: &MintStore,
  store: Option<&Leases>,
  body: &[u8],
  pairs: &[CredentialPair],
) -> Result<(Vec<u8>, Vec<Hit>), Error> {
  let Ok(Value::Object(mut object)) = serde_json::from_slice(body) else {
    let (body, hits) = replace_in(body, pairs, Location::Body);
    return Ok((body.into_owned(), hits));
  };
  let mut targets = BTreeMap::new();
  let mut issued = Vec::new();
  for field in &plan.fields {
    let Some(real) = object.get(field).and_then(Value::as_str) else {
      continue;
    };
    if real.is_empty() {
      return Err(TransportError::MintEmpty.into());
    }
    let (key, refresh) = if field == REFRESH_TOKEN {
      let (Some(key), Some(decoy)) = (&plan.refresh_key, &plan.refresh_decoy) else {
        return Err(TransportError::RefreshUnbound { label: plan.label.clone() }.into());
      };
      (key, Some(decoy))
    } else {
      let key = plan
        .access_key
        .as_ref()
        .ok_or_else(|| Error::AccessUnbound { label: plan.label.clone() })?;
      (key, None)
    };
    match targets.entry(key) {
      Entry::Occupied(entry) if *entry.get() != real => {
        return Err(Error::MintKeyConflict {
          label: plan.label.clone(),
          key: key.clone(),
        });
      }
      Entry::Occupied(_) => {}
      Entry::Vacant(entry) => {
        entry.insert(real);
      }
    }
    issued.push((field, key, refresh, real));
  }
  let mut redactions = Vec::new();
  let mut replacements = Vec::new();
  if !issued.is_empty() {
    let store = store.ok_or(Error::MintWithoutFnox)?;
    // Keep each fnox write and its live binding in the same order.
    let _write = TOKEN_WRITE.lock().await;
    for (key, real) in targets {
      store
        .store_secret(key, &SecretString::from(real))
        .await
        .map_err(|source| Error::MintStore {
          key: key.clone(),
          source: Box::new(source),
        })?;
    }
    for (field, key, refresh, real) in issued {
      let decoy = if let Some(decoy) = refresh {
        let pair = MintedPair {
          label: plan.label.clone(),
          decoy: decoy.clone(),
          source: MintSource::Secret(key.clone()),
        };
        mint.bind(pair, SecretString::from(real))?;
        decoy.clone()
      } else {
        mint.mint(&plan.label, plan.pattern.as_deref(), field, real, key)?
      };
      redactions.push(CredentialPair {
        needle: real.as_bytes().to_vec(),
        replacement: decoy.as_bytes().to_vec(),
        label: plan.label.clone(),
      });
      replacements.push((field.clone(), Value::String(decoy)));
    }
  }
  let mut hits = Vec::new();
  for (field, decoy) in replacements {
    object.insert(field, decoy);
    hits.push(Hit {
      label: plan.label.clone(),
      location: Location::Body,
    });
  }
  let body = serde_json::to_vec(&object).map_err(|source| Error::MintBody { source })?;
  redactions.extend_from_slice(pairs);
  let (body, extra_hits) = replace_in(&body, &redactions, Location::Body);
  hits.extend(extra_hits);
  Ok((body.into_owned(), hits))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn refresh_token_for_a_grant_with_no_fnox_key_is_refused() {
    let plan = MintPlan {
      label: "issuer".into(),
      pattern: None,
      fields: vec!["refresh_token".into()],
      access_key: None,
      refresh_decoy: Some("issuer-refresh-decoy".into()),
      refresh_key: None,
    };
    let err = mint_and_redact(&plan, &MintStore::default(), None, br#"{"refresh_token":"refresh-real"}"#, &[])
      .await
      .unwrap_err();
    assert!(matches!(err, Error::Transport(TransportError::RefreshUnbound { .. })), "{err:?}");
  }
}
