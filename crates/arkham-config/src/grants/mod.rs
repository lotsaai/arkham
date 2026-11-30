//! Grant model: a credential is one real secret, and a grant says what kind
//! of endpoints that secret may be presented at. A rule is one kind, inferred
//! from the URL schemes of its `allow` entries. This module owns the enum,
//! the matching dispatch, and the collection of rules into grants. A
//! connection-string rule whose scheme a protocol crate claims passes
//! through unparsed as a [`ConnectionRule`].

mod resolve;
mod scope;

#[cfg(test)]
mod tests;

pub use resolve::{ConnectionRule, Grant, ResolvedConfig, TlsRow, apply_guest_tls, decoy_for_rule, downstream_covers, resolve, uri_match};
pub use scope::{Credential, EndpointScope, GuestTlsMode, HostPat, RootCert, Scheme, SshScope};
