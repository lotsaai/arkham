//! Scan-and-hold for the machines that close a leg on a complete needle.

use super::{CredentialPair, find_new_match, max_tail_size, needle_prefix_suffix_len};

/// A complete needle was already present, so the leg closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeedleFound;

/// Hold back a needle suffix and close when a full needle is already present.
///
/// # Errors
///
/// Returns [`NeedleFound`] when `pairs` contains a complete needle in `held` plus `data`.
pub fn scan_close_hold(held: &mut Vec<u8>, data: &[u8], out: &mut Vec<u8>, pairs: &[CredentialPair]) -> Result<(), NeedleFound> {
  let bound = max_tail_size(pairs);
  let mut combined = std::mem::take(held);
  combined.extend_from_slice(data);
  if pairs.iter().any(|pair| find_new_match(&combined, &pair.needle, 0)) {
    return Err(NeedleFound);
  }
  let keep = needle_prefix_suffix_len(&combined, pairs, bound);
  let emit = combined.len().saturating_sub(keep);
  let tail = combined.split_off(emit);
  out.extend_from_slice(&combined);
  *held = tail;
  Ok(())
}
