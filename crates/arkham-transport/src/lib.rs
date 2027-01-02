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
#[cfg(windows)]
mod wfp;

#[cfg(test)]
mod requirement_gaps;

pub use connection::{Dial, OwnedDial, Prefixed, client_identity, guest_tls_opening};
pub use engine::{
  CloseNeedles, CloseWindow, CredentialPair, Direction, Hit, LocalUpgrade, Location, MAX_MINT_BODY, MintPlan, PeerFact, Raw, Rewritten,
  UpgradeNote, Window, Wire, eligible_pairs, find_crossing, granted_labels, max_tail_size, mint_plan_for, minted_pairs, redaction_pairs,
  replace_in, response_has_no_body, scan_with_tail,
};
pub use error::{Error, Result};
pub use halves::{SettledLegs, TlsCache, TlsHalves, within};
pub use hello::{Hello, hello_complete, hello_sni, read_client_hello};
pub use legs::{FlaggedOpen, FlaggedScope, Settled, TLS_RECORD_HANDSHAKE, matched_host, open_flagged};
pub use mint::{LeaseRenewal, LeaseSource, MintBucket, MintSource, MintStore, MintedPair};
pub use protocol::{BoxFuture, Conn, GuestStream, Protocol, Rejected, Route, RuleError, parse_each};
pub use relay::{RelayEnd, RelayUpgrade, log_hits, relay_guarded, relay_stop};
pub use tls::cached_roots;
#[cfg(windows)]
pub use wfp::RedirectRecords;
