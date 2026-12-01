//! Substitution engine: the shared needle machinery every framing machine
//! is built on — pair eligibility, token-response minting, and the
//! scan/replace primitives, plus the raw byte machine. Protocol-agnostic by
//! construction; the framing machines that use it live in their protocol
//! verticals.

mod raw;
mod scan;
mod wire;

pub use raw::{CloseNeedles, CloseWindow, Raw, Window};
pub use scan::{
  MAX_MINT_BODY, MintPlan, eligible_pairs, find_crossing, granted_labels, max_tail_size, mint_plan_for, minted_pairs, redaction_pairs,
  replace_in, response_has_no_body, scan_with_tail,
};
pub use wire::{CredentialPair, Direction, Hit, LocalUpgrade, Location, PeerFact, Rewritten, UpgradeNote, Wire};
