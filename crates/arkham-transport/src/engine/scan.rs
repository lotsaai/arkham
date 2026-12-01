use std::borrow::Cow;

use secrecy::ExposeSecret as _;

use arkham_config::{EndpointScope, Grant, OAuthFlow, Scheme, authority_of, uri_match};

use super::raw::Window;
use super::wire::{CredentialPair, Direction, Hit, Location};
use crate::Error;
use crate::mint::MintStore;

/// Request pairs for one connection endpoint: decoy to real for the grants
/// it matches. Framed formats re-encode freely, unframed bytes need equal
/// lengths.
#[must_use]
pub fn eligible_pairs(grants: &[Grant], scheme: Scheme, host: &str, port: u16) -> Vec<CredentialPair> {
  grants
    .iter()
    .filter(|grant| grant.matches(scheme, host, port))
    .filter_map(|grant| credential_pair(grant, Direction::Downstream))
    .collect()
}

/// Response pairs of an HTTP connection: the real value of every grant the
/// project holds, whatever host it names, back to its decoy. Only HTTP
/// rewrites responses; every other protocol passes server bytes unchanged.
#[must_use]
pub fn redaction_pairs(grants: &[Grant]) -> Vec<CredentialPair> {
  grants
    .iter()
    .filter_map(|grant| credential_pair(grant, Direction::Upstream))
    .collect()
}

/// One grant's credential as a pair for `dir`; `None` for a grant that swaps
/// nothing on the wire.
fn credential_pair(grant: &Grant, dir: Direction) -> Option<CredentialPair> {
  let credential = grant.credential()?;
  let (needle, replacement) = match dir {
    Direction::Downstream => (credential.fake.as_bytes(), credential.value.expose_secret().as_bytes()),
    Direction::Upstream => (credential.value.expose_secret().as_bytes(), credential.fake.as_bytes()),
  };
  (!needle.is_empty() && !replacement.is_empty()).then(|| CredentialPair {
    needle: needle.to_vec(),
    replacement: replacement.to_vec(),
    label: credential.label.clone(),
  })
}

/// Labels of the grants matching one endpoint: a request toward it carries
/// only the leases those grants minted.
#[must_use]
pub fn granted_labels(grants: &[Grant], scheme: Scheme, host: &str, port: u16) -> Vec<String> {
  grants
    .iter()
    .filter(|grant| grant.matches(scheme, host, port))
    .filter_map(Grant::credential)
    .map(|credential| credential.label.clone())
    .collect()
}

/// Minted pairs as needle→replacement pairs for one direction. Responses
/// redact every minted real value back to its decoy. Requests swap a minted
/// decoy back to its real value only where the grant that minted it
/// matches: `granted` holds the labels of the grants matching the endpoint.
#[must_use]
pub fn minted_pairs(mint: &MintStore, dir: Direction, granted: &[String]) -> Vec<CredentialPair> {
  mint
    .snapshot_pairs()
    .into_iter()
    .filter(|(_, _, label)| dir == Direction::Upstream || granted.contains(label))
    .filter_map(|(decoy, real, label)| {
      let real = real.expose_secret();
      if decoy.is_empty() || real.is_empty() {
        return None;
      }
      let (needle, replacement) = match dir {
        Direction::Downstream => (decoy.as_bytes(), real.as_bytes()),
        Direction::Upstream => (real.as_bytes(), decoy.as_bytes()),
      };
      Some(CredentialPair {
        needle: needle.to_vec(),
        replacement: replacement.to_vec(),
        label,
      })
    })
    .collect()
}

/// Cap on a buffered token-response body. A larger one fails closed rather
/// than buffering unbounded data.
pub const MAX_MINT_BODY: usize = 1024 * 1024;

/// What a response machine mints in a token response the agent's own flow
/// produced: the flow grant's label and decoy template, the fields that
/// carry issued values, and where the refresh token is kept.
#[derive(Debug, Clone)]
pub struct MintPlan {
  /// Label of the grant owning the flow (log identifier, never a value).
  pub label: String,
  /// Decoy template the access token's decoy renders from.
  pub pattern: Option<String>,
  /// Response body fields carrying issued values.
  pub fields: Vec<String>,
  /// The fnox key the real access token is written to.
  pub access_key: Option<String>,
  /// The decoy the agent holds for the rule's env, which the refresh token
  /// keeps; `None` when the flow names no env.
  pub refresh_decoy: Option<String>,
  /// The fnox key the real refresh token is written to.
  pub refresh_key: Option<String>,
}

impl MintPlan {
  /// The fnox key the refresh token this endpoint issues is kept under;
  /// `None` when it issues none.
  ///
  /// # Errors
  ///
  /// Returns an error when it issues one and the grant names no fnox key or
  /// env name for it.
  pub fn refresh_target(&self) -> Result<Option<&str>, Error> {
    if !self.fields.iter().any(|field| field == REFRESH_TOKEN) {
      return Ok(None);
    }
    match (&self.refresh_decoy, &self.refresh_key) {
      (Some(_), Some(key)) => Ok(Some(key)),
      _ => Err(Error::RefreshUnbound { label: self.label.clone() }),
    }
  }
}

/// The mint plan for a leg reaching a flow grant's token or refresh
/// endpoint. The grant's other hosts are its API: their responses stream as
/// usual.
#[must_use]
pub fn mint_plan_for(grants: &[Grant], scheme: Scheme, host: &str, port: u16) -> Option<MintPlan> {
  grants.iter().find_map(|grant| match grant {
    Grant::Token {
      credential,
      pattern,
      oauth2: Some(flow),
      ..
    } if grant.matches(scheme, host, port) && issues_at(flow, scheme, host, port) => Some(MintPlan {
      label: credential.label.clone(),
      pattern: pattern.clone(),
      fields: flow.fields().into_iter().map(str::to_string).collect(),
      refresh_decoy: flow.env.as_ref().map(|_| credential.fake.clone()),
      access_key: flow.access_key.clone(),
      refresh_key: flow.refresh_key.clone(),
    }),
    _ => None,
  })
}

/// Whether the flow's token or refresh endpoint is at `scheme://host:port`.
fn issues_at(flow: &OAuthFlow, scheme: Scheme, host: &str, port: u16) -> bool {
  let scopes: Vec<EndpointScope> = [Some(flow.token_url.as_str()), flow.refresh_url.as_deref()]
    .into_iter()
    .flatten()
    .filter_map(|url| authority_of(url).ok()?.parse().ok())
    .collect();
  uri_match(&scopes, scheme, host, port)
}

/// The token-response field a refresh token travels in (RFC 6749 §5.1).
const REFRESH_TOKEN: &str = "refresh_token";

/// Cross-chunk overlap window: longest needle minus one.
#[must_use]
pub fn max_tail_size(pairs: &[CredentialPair]) -> usize {
  pairs.iter().map(|pair| pair.needle.len()).max().unwrap_or(1).saturating_sub(1)
}

/// True for a match ending past `tail_len`: not wholly inside the tail the
/// previous chunk already reported.
#[must_use]
pub fn find_new_match(combined: &[u8], needle: &[u8], tail_len: usize) -> bool {
  if needle.is_empty() || combined.len() < needle.len() {
    return false;
  }
  combined
    .windows(needle.len())
    .enumerate()
    .any(|(i, w)| w == needle && i + needle.len() > tail_len)
}

/// True when needle matches in window starting before `old_tail_len`
/// (straddling the previous tail boundary).
#[must_use]
pub fn find_crossing(window: &[u8], needle: &[u8], old_tail_len: usize) -> bool {
  if needle.is_empty() || window.len() < needle.len() {
    return false;
  }
  window
    .windows(needle.len())
    .enumerate()
    .any(|(i, w)| i < old_tail_len && w == needle)
}

/// Scan-only hit detection with a rolling tail window. One hit per pair per
/// chunk: a chunk containing repeated needles reports one hit, not one per
/// occurrence.
pub fn scan_with_tail(pairs: &[CredentialPair], tail: &mut Vec<u8>, tail_size: usize, data: &[u8], location: Location) -> Vec<Hit> {
  let mut hits = Vec::new();
  if tail.is_empty() {
    for pair in pairs {
      if find_new_match(data, &pair.needle, 0) {
        hits.push(Hit {
          label: pair.label.clone(),
          location,
        });
      }
    }
  } else {
    let old_tail_len = tail.len();
    let bound = tail_size.min(data.len());
    let mut window = std::mem::take(tail);
    window.extend_from_slice(&data[..bound]);
    for pair in pairs {
      let inside = find_new_match(data, &pair.needle, 0);
      let crossing = find_crossing(&window, &pair.needle, old_tail_len);
      if inside || crossing {
        hits.push(Hit {
          label: pair.label.clone(),
          location,
        });
      }
    }
  }
  let keep = tail_size.min(data.len());
  *tail = data[data.len() - keep..].to_vec();
  hits
}

/// Replace every pair's needle in `data` in one pass, borrowing when nothing
/// matched. A byte covered only by an overlapping occurrence is written from
/// that occurrence's replacement. One hit per pair that matched.
#[must_use]
pub fn replace_in<'a>(data: &'a [u8], pairs: &[CredentialPair], location: Location) -> (Cow<'a, [u8]>, Vec<Hit>) {
  Window::default().rewrite(pairs, data, true, location)
}

/// True for response statuses that never carry a body (1xx, 204, 304).
#[must_use]
pub fn response_has_no_body(status: Option<u16>) -> bool {
  let Some(code) = status else {
    return false;
  };
  (100..200).contains(&code) || code == 204 || code == 205 || code == 304
}
