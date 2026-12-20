//! Redis connection-string config: both legs of one rule's mapping. Each
//! string's scheme states its leg's transport, the real string's query
//! states upstream trust and identity, and the rule's `tls` table states the
//! guest leg's mode.

use std::path::PathBuf;

use arkham_config::{ConnectionRule, GuestTlsMode, Material, MaterialAccess, RootCert, TlsRow, apply_guest_tls};
use secrecy::{ExposeSecret as _, SecretString};
use url::Url;

use crate::{Error, Leg, Result};

/// One leg of a redis rule: the connection facts of one connection string.
#[derive(Debug, Clone)]
pub struct RedisLeg {
  /// Dial host.
  pub host: String,
  /// Dial port.
  pub port: u16,
  /// User this leg presents (Redis 6 ACL).
  pub user: Option<String>,
  /// Password this leg presents.
  pub password: SecretString,
  /// Database index, when the string names one.
  pub database: Option<String>,
}

/// A redis rule's scope: both legs of its one connection-string mapping.
/// Each string states its own leg's transport in its scheme: `redis://` is
/// cleartext, `rediss://` is TLS. Trust and identity ride the real string's
/// query (`sslrootcert`, `sslcert`/`sslkey`); the rule's `tls` table states
/// the guest leg's mode, keyed by the rule's env name.
#[derive(Debug, Clone)]
pub struct RedisScope {
  /// The guest's leg, from the rule's stated fake connection string: the
  /// guest dials this host and port — the port is the rule's match key —
  /// and presents this user and password.
  pub downstream: RedisLeg,
  /// Whether the guest leg is TLS (a `rediss://` fake string).
  pub is_downstream_tls: bool,
  /// The server's leg, from the resolved real connection string: arkham
  /// dials this host and port and presents this user and password.
  pub upstream: RedisLeg,
  /// Whether the upstream leg is TLS (a `rediss://` real string).
  pub is_upstream_tls: bool,
  /// Trust anchor for upstream verification, when the real string names one.
  pub root_cert: Option<RootCert>,
  /// PEM client certificate for upstream mTLS, when the real string names one.
  pub client_cert: Option<Material>,
  /// PEM client key for upstream mTLS, when the real string names one.
  pub client_key: Option<Material>,
  /// How the guest leg treats client certificates (rule table, not the URL).
  pub guest_tls: GuestTlsMode,
}

/// One redis connection string, whole, behind [`SecretString`]. The real
/// string carries the upstream password, so the string never leaves this
/// type: `Debug` redacts it, there is no `Display`, and only parsing
/// exposes it.
#[derive(Debug, Clone)]
pub struct RedisUrl {
  leg: Leg,
  value: SecretString,
}

impl RedisUrl {
  /// Wrap one of a rule's two strings.
  #[must_use]
  pub fn new(leg: Leg, value: SecretString) -> Self {
    Self { leg, value }
  }

  /// Parse into connection facts. The password is required — a string
  /// with no credential maps nothing.
  fn parse(&self) -> Result<RedisUri> {
    let leg = self.leg;
    let entry = self.value.expose_secret();
    let tls = if entry.starts_with("redis://") {
      false
    } else if entry.starts_with("rediss://") {
      true
    } else {
      return Err(Error::BadScheme { leg });
    };
    let url = Url::parse(entry).map_err(|source| Error::Url { leg, source })?;
    let host = url.host().map(|host| host.to_string()).ok_or(Error::EmptyHost { leg })?;
    let user = (!url.username().is_empty()).then(|| url.username().to_string());
    let password = url
      .password()
      .filter(|password| !password.is_empty())
      .map(SecretString::from)
      .ok_or(Error::MissingPassword { leg })?;
    let database = match url.path() {
      "" | "/" => None,
      path => match path.strip_prefix('/').filter(|rest| !rest.contains('/')) {
        Some(name) if !name.is_empty() => Some(name.to_string()),
        _ => return Err(Error::DatabaseSegments { leg }),
      },
    };
    Ok(RedisUri {
      tls,
      host,
      port: url.port().unwrap_or(6379),
      user,
      password,
      database,
      query: url.query_pairs().map(|(key, value)| (key.to_string(), value.to_string())).collect(),
    })
  }
}

/// One parsed `redis://` or `rediss://` string: connection facts plus raw
/// query pairs.
#[derive(Debug)]
struct RedisUri {
  tls: bool,
  host: String,
  port: u16,
  user: Option<String>,
  password: SecretString,
  database: Option<String>,
  query: Vec<(String, String)>,
}

impl RedisUri {
  /// The leg a rule builds from this string.
  fn leg(self) -> RedisLeg {
    RedisLeg {
      host: self.host,
      port: self.port,
      user: self.user,
      password: self.password,
      database: self.database,
    }
  }
}

/// Trust and identity from one string's query. The scheme states the
/// transport. `sslmode` and `sslnegotiation` are rejected. `sslrootcert`,
/// `sslcert`, and `sslkey` are stored on either scheme.
struct RedisTls<'url> {
  root_cert: Option<&'url str>,
  client_cert: Option<&'url str>,
  client_key: Option<&'url str>,
}

fn redis_tls(uri: &RedisUri) -> Result<RedisTls<'_>> {
  let mut root_cert = None;
  let mut client_cert = None;
  let mut client_key = None;
  for (key, value) in &uri.query {
    match key.as_str() {
      "sslmode" | "ssl" | "sslnegotiation" => return Err(Error::TransportQuery { key: key.clone() }),
      "sslrootcert" | "sslcert" | "sslkey" if value.is_empty() => return Err(Error::EmptyQueryPath { key: key.clone() }),
      "sslrootcert" => root_cert = Some(value.as_str()),
      "sslcert" => client_cert = Some(value.as_str()),
      "sslkey" => client_key = Some(value.as_str()),
      _ => return Err(Error::UnknownQuery { key: key.clone() }),
    }
  }
  if client_cert.is_some() != client_key.is_some() {
    return Err(Error::CertKeyPair);
  }
  Ok(RedisTls {
    root_cert,
    client_cert,
    client_key,
  })
}

impl RedisScope {
  /// Both legs of a redis rule from its two connection strings: the fake
  /// the rule states, the real the secret source resolved.
  ///
  /// This parser is for local use: TLS paths become local file references.
  ///
  /// # Errors
  ///
  /// Either string is not a `redis://` or `rediss://` connection string,
  /// or its query breaks the redis law above.
  pub fn from_urls(fake: &RedisUrl, real: &RedisUrl) -> Result<Self> {
    Self::parse_urls(fake, real, |path, _| Ok(Material::File(PathBuf::from(path))))
  }

  fn parse_urls(fake: &RedisUrl, real: &RedisUrl, material: impl Fn(&str, MaterialAccess) -> Result<Material>) -> Result<Self> {
    let downstream = fake.parse()?;
    let upstream = real.parse()?;
    let RedisTls {
      root_cert,
      client_cert,
      client_key,
    } = redis_tls(&upstream)?;
    let certificate = |path| material(path, MaterialAccess::Public);
    let root_cert = match root_cert {
      Some("system") => Some(RootCert::System),
      path => path.map(certificate).transpose()?.map(RootCert::Source),
    };
    let client_cert = client_cert.map(certificate).transpose()?;
    let client_key = client_key.map(|path| material(path, MaterialAccess::Private)).transpose()?;
    Ok(Self {
      is_downstream_tls: downstream.tls,
      downstream: downstream.leg(),
      is_upstream_tls: upstream.tls,
      upstream: upstream.leg(),
      root_cert,
      client_cert,
      client_key,
      guest_tls: GuestTlsMode::default(),
    })
  }
}

/// One redis rule, parsed: its label for hits and both legs.
#[derive(Debug)]
pub(crate) struct RedisRoute {
  /// Rule label, for hits.
  pub(crate) label: String,
  /// Both legs.
  pub(crate) scope: RedisScope,
}

impl RedisRoute {
  /// Parse one claimed rule: the scope from its two strings, the guest-leg
  /// mode from its `tls` table keyed by its env name.
  ///
  /// # Errors
  ///
  /// Returns an error when either string fails the redis law, a TLS file
  /// cannot be resolved, or a `tls` row states what only the real string may state.
  pub(crate) fn parse(rule: &ConnectionRule) -> Result<Self> {
    let fake = RedisUrl::new(Leg::Fake, SecretString::from(rule.fake()));
    let real = RedisUrl::new(Leg::Real, rule.real().clone());
    let mut scope = RedisScope::parse_urls(&fake, &real, |path, access| {
      rule.upstream_material(path.into(), access).map_err(Error::UpstreamMaterial)
    })?;
    scope.guest_tls = apply_guest_tls(rule.rule()).map_err(|row| match row {
      TlsRow::Mismatch { key, env } => Error::TlsEnvMismatch { key, env },
      TlsRow::Identity => Error::Identity,
      TlsRow::Trust => Error::Trust,
    })?;
    Ok(Self {
      label: rule.label().to_string(),
      scope,
    })
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;
  use std::path::PathBuf;

  use arkham_config::{AppConfig, HostTlsCfg};
  use arkham_config::{GuestTlsMode, Material, RootCert, SandboxDecoys, resolve};
  use arkham_transport::{Protocol as _, Route as _};
  use secrecy::SecretString;

  use super::{RedisRoute, RedisScope, RedisUrl};
  use crate::fixture::cfg_with_db;
  use crate::{Leg, Redis};

  fn tls_row(guest_tls_mode: GuestTlsMode) -> HostTlsCfg {
    HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls_mode,
      guest_cert: None,
      guest_key: None,
    }
  }

  fn mtls_on(cfg: &mut AppConfig) {
    let mut tls = BTreeMap::new();
    tls.insert("DATABASE_URL".to_string(), tls_row(GuestTlsMode::Mtls));
    cfg.rules.get_mut("t").unwrap().tls = tls;
  }

  /// The one rule, claimed by config the way serve resolves it, then parsed here.
  fn route(cfg: &AppConfig) -> crate::Result<RedisRoute> {
    let resolved = resolve(cfg, Redis.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let [rule] = resolved.connections.as_slice() else {
      panic!("one claimed rule, got {:?}", resolved.connections);
    };
    RedisRoute::parse(rule)
  }

  fn scope(fake: &str, real: &str) -> RedisScope {
    route(&cfg_with_db(fake, real)).unwrap().scope
  }

  #[test]
  fn a_rule_covers_its_fake_host_and_port() {
    let route = route(&cfg_with_db(
      "redis://app:fake@db.internal:6379/0", // betterleaks:allow
      "redis://app:real@db.internal:6379/0", // betterleaks:allow
    ))
    .unwrap();
    assert!(route.covers(Some("db.internal"), 6379));
    assert!(route.covers(Some("DB.internal"), 6379));
    assert!(route.covers(None, 6379));
    assert!(!route.covers(Some("db.internal"), 6380));
    assert!(!route.covers(Some("other.internal"), 6379));
    assert_eq!(route.label, "t");
  }

  #[test]
  fn legs_come_from_their_own_strings() {
    let scope = scope(
      "redis://guest:fake@fake.internal:6380/0", // betterleaks:allow
      "rediss://svc:real@db.internal:6381/1",    // betterleaks:allow
    );
    assert_eq!(scope.downstream.host, "fake.internal");
    assert_eq!(scope.downstream.port, 6380);
    assert_eq!(scope.downstream.user.as_deref(), Some("guest"));
    assert_eq!(scope.upstream.host, "db.internal");
    assert_eq!(scope.upstream.port, 6381);
    assert_eq!(scope.upstream.user.as_deref(), Some("svc"));
    assert_eq!(scope.upstream.database.as_deref(), Some("1"));
  }

  #[test]
  fn default_port_is_6379() {
    let scope = scope(
      "redis://app:fake@db.internal/0",  // betterleaks:allow
      "rediss://app:real@db.internal/0", // betterleaks:allow
    );
    assert_eq!(scope.downstream.port, 6379);
    assert_eq!(scope.upstream.port, 6379);
  }

  #[test]
  fn strings_need_their_credentials() {
    let cfg = cfg_with_db("redis://app@db.internal:6379/0", "redis://app:real@db.internal:6379/0"); // betterleaks:allow
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("the password is required"), "{err}");
    let cfg = cfg_with_db("redis://app:fake@db.internal:6379/0", "redis://app@db.internal:6379/0"); // betterleaks:allow
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("the password is required"), "{err}");
  }

  #[test]
  fn strings_reject_libpq_transport_queries() {
    let cfg = cfg_with_db(
      "redis://app:fake@db.internal:6379/0",                 // betterleaks:allow
      "redis://app:real@db.internal:6379/0?sslmode=require", // betterleaks:allow
    );
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("sslmode"), "{err}");
  }

  #[test]
  fn trust_and_identity_ride_the_real_string() {
    let scope = scope(
      "redis://app:fake@db.internal:6379/0",                                        // betterleaks:allow
      "rediss://app:real@h:6380/0?sslrootcert=system&sslcert=/c.pem&sslkey=/c.key", // betterleaks:allow
    );
    assert_eq!(scope.root_cert, Some(RootCert::System));
    assert_eq!(scope.client_cert, Some(Material::File("/c.pem".into())));
    assert_eq!(scope.client_key, Some(Material::File("/c.key".into())));
    let cfg = cfg_with_db(
      "redis://app:fake@db.internal:6379/0",       // betterleaks:allow
      "rediss://app:real@h:6380/0?sslcert=/c.pem", // betterleaks:allow
    );
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("come together"), "{err}");
  }

  #[test]
  fn literal_urls_keep_local_tls_paths() {
    let fake = RedisUrl::new(Leg::Fake, "redis://app:fake@db.internal/0".into()); // betterleaks:allow
    let real = RedisUrl::new(
      Leg::Real,
      "rediss://app:real@db.internal/0?sslrootcert=ca%20bundle.pem&sslcert=client.pem&sslkey=client.key".into(), // betterleaks:allow
    );
    let scope = RedisScope::from_urls(&fake, &real).unwrap();
    assert_eq!(scope.root_cert, Some(RootCert::Source(Material::File("ca bundle.pem".into()))));
    assert_eq!(scope.client_cert, Some(Material::File("client.pem".into())));
    assert_eq!(scope.client_key, Some(Material::File("client.key".into())));
  }

  #[cfg(windows)]
  #[test]
  fn cleartext_snapshot_resolves_client_identity_without_opening_the_system_store_as_a_file() {
    use std::io;

    use arkham_config::{Held, MaterialAccess, OperatorMaterialReader, decode_grant_snapshot, encode_grant_snapshot};

    let cfg = cfg_with_db(
      "redis://app:fake@db/0",                                                         // betterleaks:allow
      "redis://app:real@db/0?sslrootcert=system&sslcert=client.pem&sslkey=client.key", // betterleaks:allow
    );
    let resolved = resolve(&cfg, Redis.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let snapshot = encode_grant_snapshot(&resolved.grants, &resolved.connections).unwrap();
    let reader = OperatorMaterialReader::new(|path, access| {
      let (name, bytes): (&str, &[u8]) = match (path.to_str(), access) {
        (Some("client.pem"), MaterialAccess::Public) => ("cert", b"operator certificate"),
        (Some("client.key"), MaterialAccess::Private) => ("key", b"operator key"),
        _ => return Err(io::Error::new(io::ErrorKind::PermissionDenied, path.display().to_string())),
      };
      Ok(Held::new(name, bytes.to_vec()))
    });
    let (_, rules) = decode_grant_snapshot(&snapshot, Redis.schemes(), &reader).unwrap();
    let scope = RedisRoute::parse(&rules[0]).unwrap().scope;
    assert!(!scope.is_upstream_tls);
    assert_eq!(scope.root_cert, Some(RootCert::System));
    assert_eq!(scope.client_cert.unwrap().read().unwrap().as_ref(), b"operator certificate");
    assert_eq!(scope.client_key.unwrap().read().unwrap().as_ref(), b"operator key");
  }

  #[test]
  fn rules_state_no_allow_entries() {
    let mut cfg = cfg_with_db(
      "redis://app:fake@db.internal:6379/0", // betterleaks:allow
      "redis://app:real@db.internal:6379/0", // betterleaks:allow
    );
    cfg.rules.get_mut("t").unwrap().allow = vec!["https://api.github.com".to_string()];
    resolve(&cfg, Redis.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap_err();
  }

  #[test]
  fn a_redis_allow_entry_is_refused_as_a_connection_string() {
    let mut cfg = cfg_with_db("unused", "unused");
    let rule = cfg.rules.get_mut("t").unwrap();
    rule.value = Some(SecretString::from("token"));
    rule.real = None;
    rule.allow = vec!["rediss://db.internal:6380".to_string()];
    let err = resolve(&cfg, Redis.schemes(), &mut SandboxDecoys::new("/fixture".into()))
      .unwrap_err()
      .to_string();
    assert!(err.contains("database rules state no allow entries"), "{err}");
  }

  #[test]
  fn mtls_on_a_cleartext_fake_loads() {
    let mut cfg = cfg_with_db(
      "redis://app:arkham_fake_redis_pass@db.internal:6379/0",     // betterleaks:allow
      "rediss://app:arkham_real_redis_pass_01@db.internal:6379/0", // betterleaks:allow
    );
    mtls_on(&mut cfg);
    let scope = route(&cfg).expect("mtls on a cleartext fake loads").scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
    assert!(!scope.is_downstream_tls);
  }

  #[test]
  fn mtls_on_a_cleartext_upstream_loads() {
    let mut cfg = cfg_with_db(
      "redis://app:arkham_fake_redis_pass@db.internal:6379/0",    // betterleaks:allow
      "redis://app:arkham_real_redis_pass_01@db.internal:6379/0", // betterleaks:allow
    );
    mtls_on(&mut cfg);
    let scope = route(&cfg).expect("mtls on a cleartext upstream loads").scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
    assert!(!scope.is_upstream_tls);
  }

  #[test]
  fn cleartext_rule_loads_client_cert_and_trust() {
    let scope = scope(
      "redis://app:fake@db.internal:6379/0", // betterleaks:allow
      "redis://app:real@db.internal:6379/0?sslrootcert=/ca.pem&sslcert=/c.pem&sslkey=/c.key", // betterleaks:allow
    );
    assert!(!scope.is_upstream_tls);
    assert_eq!(scope.root_cert, Some(RootCert::Source(Material::File("/ca.pem".into()))));
    assert_eq!(scope.client_cert, Some(Material::File("/c.pem".into())));
    assert_eq!(scope.client_key, Some(Material::File("/c.key".into())));
  }

  #[test]
  fn mtls_on_rediss_lands_on_the_scope() {
    let mut cfg = cfg_with_db(
      "rediss://app:arkham_fake_redis_pass@db.internal:6379/0",    // betterleaks:allow
      "rediss://app:arkham_real_redis_pass_01@db.internal:6379/0", // betterleaks:allow
    );
    mtls_on(&mut cfg);
    let scope = route(&cfg).expect("rediss fake can demand a client certificate").scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
    assert!(scope.is_downstream_tls);
  }

  #[test]
  fn rule_table_keys_by_the_rule_env() {
    let mut cfg = cfg_with_db(
      "rediss://app:fake@db.internal:6379/0", // betterleaks:allow
      "rediss://app:real@db.internal:6379/0", // betterleaks:allow
    );
    let entry = || HostTlsCfg {
      guest_cert: Some(PathBuf::from("/in/cert.pem")),
      guest_key: Some(PathBuf::from("/in/key.pem")),
      ..tls_row(GuestTlsMode::Mtls)
    };
    // A wrong key names nothing; the rule's env is the key.
    let mut tls = BTreeMap::new();
    tls.insert("REDIS_PASSWORD".to_string(), entry());
    cfg.rules.get_mut("t").unwrap().tls = tls;
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("the rule's env is `DATABASE_URL`"), "{err}");
    // The table states the guest leg, never the upstream identity or trust —
    // the connection string already owns those.
    let mut tls = BTreeMap::new();
    let mut e = entry();
    e.client_cert = Some(PathBuf::from("/c.pem").into());
    e.client_key = Some(PathBuf::from("/c.key").into());
    tls.insert("DATABASE_URL".to_string(), e);
    cfg.rules.get_mut("t").unwrap().tls = tls;
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("never in the rule table"), "{err}");
    // Keyed correctly, the guest-leg mode lands on the scope.
    let mut tls = BTreeMap::new();
    tls.insert("DATABASE_URL".to_string(), entry());
    cfg.rules.get_mut("t").unwrap().tls = tls;
    assert_eq!(route(&cfg).unwrap().scope.guest_tls, GuestTlsMode::Mtls);
  }
}
