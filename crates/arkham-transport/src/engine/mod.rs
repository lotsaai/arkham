//! Substitution engine: the shared needle machinery every framing machine
//! is built on — pair eligibility, mint plans, and the scan/replace
//! primitives, plus the raw byte machine. Protocol-agnostic by construction;
//! the framing machines that use it live in their protocol verticals.

mod hold;
mod raw;
mod scan;
mod wire;

pub use hold::{NeedleFound, scan_close_hold};
pub use raw::Raw;
pub use scan::{
  MAX_MINT_BODY, MintPlan, eligible_pairs, find_crossing, find_new_match, max_tail_size, mint_and_redact, mint_plan_for, minted_pairs,
  needle_prefix_suffix_len, needle_safe_emit_len, replace_bytes, replace_in, response_has_no_body, scan_with_tail,
};
pub use wire::{CredentialPair, Direction, Hit, LocalUpgrade, Location, PeerFact, Rewritten, UpgradeNote, Wire};
