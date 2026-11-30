//! Protocol-blind transport layer. The proxy and every protocol crate depend
//! on this crate and never on each other: it holds the `Protocol` and `Route`
//! contract, the shared TLS legs and dial, the relay pump, the substitution
//! engine's needle primitives, and the leaf issuance burst guard.

mod connection;
mod engine;
mod error;
mod halves;
mod hello;
mod legs;
mod mint;
mod protocol;
mod relay;
mod tls;

pub use connection::{Prefixed, client_identity, dial_marked, guest_tls_opening, splice};
pub use engine::{
  CredentialPair, Direction, Hit, LocalUpgrade, Location, MAX_MINT_BODY, MintPlan, NeedleFound, PeerFact, Raw, Rewritten, UpgradeNote,
  Wire, eligible_pairs, find_crossing, find_new_match, max_tail_size, mint_and_redact, mint_plan_for, minted_pairs,
  needle_prefix_suffix_len, needle_safe_emit_len, replace_bytes, replace_in, response_has_no_body, scan_close_hold, scan_with_tail,
};
pub use error::{Error, Result};
pub use halves::{SettledLegs, TlsCache, TlsHalves, within};
pub use hello::{Hello, hello_complete, hello_sni, read_client_hello};
pub use legs::{FlaggedOpen, FlaggedScope, Settled, TLS_RECORD_HANDSHAKE, matched_host, open_flagged};
pub use mint::{MintBucket, MintStore};
pub use protocol::{BoxFuture, Conn, GuestStream, Protocol, Rejected, Route, RuleError, parse_each};
pub use relay::{RelayEnd, RelayUpgrade, log_hits, relay_guarded, relay_stop};
pub use tls::cached_roots;
