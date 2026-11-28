//! The framing machines the proxy owns, reached through one path. Each is
//! built in its protocol vertical on the needle machinery in
//! `arkham_transport::engine`.

#[cfg(test)]
pub(crate) mod harness;

#[cfg(test)]
mod fuzz_props;

mod hold;

pub(crate) use super::amqp::machine::Amqp;
pub(crate) use super::http::h2::H2;
pub(crate) use super::http::machine::Http;
pub(crate) use super::ldap::machine::Ldap;
pub(crate) use super::postgres::machine::{GuestOpening, Postgres, read_guest_opening, request_upstream_tls};
pub(crate) use super::ssh::legs::{LegKeys, SshLegs, SshLegsFiles, Upstream};

pub(crate) use hold::scan_close_hold;
