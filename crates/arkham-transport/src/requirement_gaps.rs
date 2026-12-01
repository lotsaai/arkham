//! What docs/engineering/requirements.md demands of the substitution engine
//! and of minted decoys, one behaviour per test.

use arkham_config::render_template;
use sha2::{Digest as _, Sha256};

use crate::{CredentialPair, Location, MintStore, replace_in};

/// The decoy anyone who holds `real` computes when a decoy is a hash of the
/// value rendered from the default pattern.
fn value_seeded(real: &str) -> String {
  render_template("{hex:32}", &hex::encode(Sha256::digest(real.as_bytes())))
}

#[test]
fn overlapping_occurrences_of_a_real_value_are_fully_redacted_on_the_http_path() {
  let pairs = [CredentialPair {
    needle: b"aba".to_vec(),
    replacement: b"XYZ".to_vec(),
    label: "overlap".to_string(),
  }];
  let (redacted, _) = replace_in(b"ababa", &pairs, Location::Body);
  // The raw machine writes the second occurrence's last two bytes from its
  // replacement too.
  assert_eq!(
    redacted.as_ref(),
    b"XYZYZ",
    "bytes of an overlapping occurrence passed through: {}",
    redacted.escape_ascii()
  );
}

#[test]
fn minted_decoy_is_not_computed_from_the_real_value() {
  let store = MintStore::default();
  let real = "issued-token-0123456789abcdef";
  let minted = store.mint("lease", None, "access_token", real, "ACCESS").unwrap();
  assert_ne!(minted, value_seeded(real), "anyone who holds the real token can compute its decoy");
}
