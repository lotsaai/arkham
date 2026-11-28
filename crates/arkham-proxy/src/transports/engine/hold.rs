//! Scan-and-hold for the machines that close a leg on a complete needle.

use arkham_transport::engine::{CredentialPair, find_new_match, max_tail_size, needle_prefix_suffix_len};

/// Hold back a needle suffix and close when a full needle is already present.
///
/// # Errors
///
/// Returns `Err(())` when `pairs` contains a complete needle in `held` plus `data`.
pub(crate) fn scan_close_hold(held: &mut Vec<u8>, data: &[u8], out: &mut Vec<u8>, pairs: &[CredentialPair]) -> Result<(), ()> {
  let bound = max_tail_size(pairs);
  let mut combined = std::mem::take(held);
  combined.extend_from_slice(data);
  if pairs.iter().any(|pair| find_new_match(&combined, &pair.needle, 0)) {
    return Err(());
  }
  let keep = needle_prefix_suffix_len(&combined, pairs, bound);
  let emit = combined.len().saturating_sub(keep);
  let tail = combined.split_off(emit);
  out.extend_from_slice(&combined);
  *held = tail;
  Ok(())
}
