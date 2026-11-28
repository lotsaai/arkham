//! LDAP vertical: transport halves, a lockstep `StartTLS` opening, and the BER machine.
//!
//! `ldaps://` settles TLS, then both sockets go to [`arkham_transport::relay_guarded`].
//! `ldap://` reads only enough of the first message to recognize `StartTLS`.
//! That one exchange runs lockstep. A bind, a search, and every later byte
//! go through [`arkham_transport::relay_guarded`] with no second session pump and no
//! hold-until-complete buffer.

pub(crate) mod machine;
#[cfg(test)]
mod relay_tests;
pub(crate) mod transport;
