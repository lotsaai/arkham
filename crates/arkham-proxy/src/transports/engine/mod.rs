//! The framing machines the proxy owns, reached through one path. Each is
//! built in its protocol vertical on the needle machinery `arkham_transport`
//! exports.

#[cfg(test)]
pub(crate) mod harness;

#[cfg(test)]
mod fuzz_props;

mod hold;

pub(crate) use super::amqp::machine::Amqp;
pub(crate) use super::http::h2::H2;
pub(crate) use super::http::machine::Http;
pub(crate) use super::ldap::machine::Ldap;
pub(crate) use super::ssh::legs::{LegKeys, SshLegs, SshLegsFiles, Upstream};

pub(crate) use hold::scan_close_hold;
