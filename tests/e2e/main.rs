//! End-to-end tests that drive each protocol crate through the whole proxy,
//! served the way the `arkham` binary serves it.

use arkham_amqp::Amqp;
use arkham_ldap::Ldap;
use arkham_nats::Nats;
use arkham_postgres::Postgres;
use arkham_redis::Redis;
use arkham_smtp::Smtp;
use arkham_ssh::Ssh;
use arkham_transport::Protocol;

mod amqp;
mod ldap;
mod nats;
mod postgres;
mod redis;
mod smtp;
mod support;

/// The protocols the proxy under test serves, as the binary lists them.
const PROTOCOLS: &[&dyn Protocol] = &[&Amqp, &Ldap, &Nats, &Postgres, &Redis, &Smtp, &Ssh];
