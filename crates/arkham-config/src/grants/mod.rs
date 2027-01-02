//! Grant model: a credential is one real secret, and a grant says what kind
//! of endpoints that secret may be presented at. A rule is one kind, inferred
//! from the URL schemes of its `allow` entries. This module owns the enum,
//! the matching dispatch, and the collection of rules into grants. A
//! connection-string rule whose scheme a protocol crate claims passes
//! through unparsed as a [`ConnectionRule`].

mod resolve;
mod scope;
#[cfg(any(windows, test))]
mod snapshot;

#[cfg(test)]
mod requirement_gaps;
#[cfg(test)]
mod snapshot_tests;
#[cfg(test)]
mod tests;

#[cfg(any(windows, test))]
pub use resolve::OperatorMaterialReader;
pub use resolve::{ConnectionRule, Grant, ResolvedConfig, TlsRow, apply_guest_tls, downstream_covers, resolve, uri_match};
pub use scope::{Credential, EndpointScope, GuestTlsMode, HostPat, RootCert, Scheme, SshScope};
#[cfg(any(windows, test))]
pub use snapshot::{
  decode_endpoint_snapshot, decode_grant_snapshot, encode_endpoint_snapshot, encode_grant_snapshot, encode_grant_snapshot_with,
};
