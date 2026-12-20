//! Postgres connection-string config: both legs of one rule's mapping. The
//! real string's libpq query (`sslmode`, `sslnegotiation`, `sslrootcert`,
//! `sslcert`/`sslkey`) states the upstream policy; the rule's `tls` table
//! states the guest leg's mode.

use std::borrow::Cow;
use std::path::PathBuf;
use std::str::Utf8Error;

use arkham_config::{ConnectionRule, GuestTlsMode, Material, MaterialAccess, RootCert, TlsRow, apply_guest_tls};
use percent_encoding::percent_decode_str;
use secrecy::{ExposeSecret as _, SecretString};
use url::Url;

use crate::{Error, Leg, Result};

/// libpq's TLS mode for the leg to the real server, from the real string's
/// `sslmode`.
///
/// The values are libpq's, because the connection string is the user's
/// statement about how this server is reached, not a place for the proxy's
/// own policy. The guest leg answers what the guest asks for, the way a real
/// server does.
///
/// A `require` verifies the chain only when the string also names a
/// `sslrootcert`, which is what libpq does. `verify-ca` and `verify-full`
/// need one, because there is no other source of trust this proxy could use
/// without inventing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
  /// Never TLS.
  Disable,
  /// Cleartext first; TLS when the server refuses cleartext.
  Allow,
  /// TLS when the server accepts it, cleartext when it refuses.
  Prefer,
  /// TLS only; a server that refuses it fails the connection.
  Require,
  /// TLS only, verifying the server certificate chain.
  VerifyCa,
  /// TLS only, verifying the chain and the host name.
  VerifyFull,
}

/// How the real string asks a server for TLS, from its `sslnegotiation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslNegotiation {
  /// The 8-byte `SSLRequest`, then its one-byte answer. Every server.
  Postgres,
  /// TLS straight away, with the `postgresql` ALPN identifier. PostgreSQL 17
  /// and later only.
  Direct,
}

/// One leg of a postgres rule: the connection facts of one connection string.
#[derive(Debug, Clone)]
pub struct PostgresLeg {
  /// Dial host.
  pub host: String,
  /// Dial port.
  pub port: u16,
  /// User this leg presents.
  pub user: Option<String>,
  /// Password this leg presents.
  pub password: SecretString,
  /// Database name, when the string names one.
  pub database: Option<String>,
}

/// A postgres rule's scope: both legs of its one connection-string mapping.
#[derive(Debug, Clone)]
pub struct PostgresScope {
  /// The guest's leg, from the rule's stated fake connection string: the
  /// guest dials this host and port — the port is the rule's match key —
  /// and presents this user and password.
  pub downstream: PostgresLeg,
  /// The server's leg, from the resolved real connection string: arkham
  /// dials this host and port and presents this user and password.
  pub upstream: PostgresLeg,
  /// TLS mode for the leg to the real server.
  pub ssl: SslMode,
  /// How TLS is asked for.
  pub negotiation: SslNegotiation,
  /// Trust anchor for server verification, when the real string names one:
  /// PEM material, or the platform store via `sslrootcert=system`.
  pub root_cert: Option<RootCert>,
  /// PEM client certificate for upstream mTLS, when the real string names one.
  pub client_cert: Option<Material>,
  /// PEM client key for upstream mTLS, when the real string names one.
  pub client_key: Option<Material>,
  /// How the guest leg treats client certificates (rule table, not the URL).
  pub guest_tls: GuestTlsMode,
}

/// One postgres connection string, whole, behind [`SecretString`]. The real
/// string carries the upstream password, so the string never leaves this
/// type: `Debug` redacts it, there is no `Display`, and only parsing
/// exposes it.
#[derive(Debug, Clone)]
pub struct PostgresUrl {
  leg: Leg,
  value: SecretString,
}

impl PostgresUrl {
  /// Wrap one of a rule's two strings.
  #[must_use]
  pub fn new(leg: Leg, value: SecretString) -> Self {
    Self { leg, value }
  }

  /// Parse into connection facts. The password is required — a string with
  /// no credential maps nothing.
  fn parse(&self) -> Result<PgUri> {
    let leg = self.leg;
    let entry = self.value.expose_secret();
    if !entry.starts_with("postgres://") {
      return Err(Error::BadScheme { leg });
    }
    let url = Url::parse(entry).map_err(|source| Error::Url { leg, source })?;
    let host = url.host().map(|host| host.to_string()).ok_or(Error::EmptyHost { leg })?;
    // `Url` leaves userinfo percent-encoded. A `:` in the password is stored
    // as `%3A`, and the client sends the decoded bytes.
    let user = if url.username().is_empty() {
      None
    } else {
      Some(
        decode_userinfo(url.username())
          .map_err(|source| Error::UserNotUtf8 { leg, source })?
          .into_owned(),
      )
    };
    let password = url
      .password()
      .map(decode_userinfo)
      .transpose()
      .map_err(|source| Error::PasswordNotUtf8 { leg, source })?
      .filter(|password| !password.is_empty())
      .map(|password| SecretString::from(password.into_owned()))
      .ok_or(Error::MissingPassword { leg })?;
    let database = match url.path() {
      "" | "/" => None,
      path => match path.strip_prefix('/').filter(|rest| !rest.contains('/')) {
        Some(name) if !name.is_empty() => Some(name.to_string()),
        _ => return Err(Error::DatabaseSegments { leg }),
      },
    };
    Ok(PgUri {
      host,
      port: url.port().unwrap_or(5432),
      user,
      password,
      database,
      query: url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect(),
    })
  }
}

fn decode_userinfo(raw: &str) -> Result<Cow<'_, str>, Utf8Error> {
  percent_decode_str(raw).decode_utf8()
}

/// One parsed `postgres://` string: connection facts plus raw query pairs.
#[derive(Debug)]
struct PgUri {
  host: String,
  port: u16,
  user: Option<String>,
  password: SecretString,
  database: Option<String>,
  query: Vec<(String, String)>,
}

impl PgUri {
  /// The leg a rule builds from this string.
  fn leg(self) -> PostgresLeg {
    PostgresLeg {
      host: self.host,
      port: self.port,
      user: self.user,
      password: self.password,
      database: self.database,
    }
  }

  /// libpq's TLS parameters from this string's query.
  fn tls(&self) -> Result<PgTls<'_>> {
    let mut tls = PgTls {
      ssl: SslMode::Prefer,
      negotiation: SslNegotiation::Postgres,
      root_cert: None,
      client_cert: None,
      client_key: None,
    };
    for (key, value) in &self.query {
      match key.as_str() {
        "sslmode" | "ssl" => {
          tls.ssl = match value.as_str() {
            "disable" => SslMode::Disable,
            "allow" => SslMode::Allow,
            "prefer" => SslMode::Prefer,
            "require" => SslMode::Require,
            "verify-ca" => SslMode::VerifyCa,
            "verify-full" => SslMode::VerifyFull,
            _ => return Err(Error::SslMode),
          };
        }
        "sslnegotiation" => {
          tls.negotiation = match value.as_str() {
            "postgres" => SslNegotiation::Postgres,
            "direct" => SslNegotiation::Direct,
            _ => return Err(Error::SslNegotiation),
          };
        }
        "sslrootcert" => tls.root_cert = Some(query_path("sslrootcert", value)?),
        "sslcert" => tls.client_cert = Some(query_path("sslcert", value)?),
        "sslkey" => tls.client_key = Some(query_path("sslkey", value)?),
        _ => return Err(Error::UnknownQuery { key: key.clone() }),
      }
    }
    if tls.client_cert.is_some() != tls.client_key.is_some() {
      return Err(Error::CertKeyPair);
    }
    if matches!(tls.ssl, SslMode::VerifyCa | SslMode::VerifyFull) && tls.root_cert.is_none() {
      return Err(Error::VerifyNeedsRoot);
    }
    Ok(tls)
  }
}

fn query_path<'url>(key: &'static str, value: &'url str) -> Result<&'url str> {
  if value.is_empty() {
    return Err(Error::EmptyQueryPath { key });
  }
  Ok(value)
}

/// libpq's TLS parameters from the real string's query, before resolving files.
struct PgTls<'url> {
  ssl: SslMode,
  negotiation: SslNegotiation,
  root_cert: Option<&'url str>,
  client_cert: Option<&'url str>,
  client_key: Option<&'url str>,
}

impl PostgresScope {
  /// Both legs of a postgres rule from its two connection strings: the fake
  /// the rule states, the real the secret source resolved. The real
  /// string's libpq query states the upstream policy.
  ///
  /// This parser is for local use: TLS paths become local file references.
  ///
  /// # Errors
  ///
  /// Either string is not a `postgres://` connection string, or the real
  /// one's query breaks libpq's grammar or names a verifying `sslmode` with
  /// no `sslrootcert`.
  pub fn from_urls(fake: &PostgresUrl, real: &PostgresUrl) -> Result<Self> {
    Self::parse_urls(fake, real, |path, _| Ok(Material::File(PathBuf::from(path))))
  }

  fn parse_urls(fake: &PostgresUrl, real: &PostgresUrl, material: impl Fn(&str, MaterialAccess) -> Result<Material>) -> Result<Self> {
    let downstream = fake.parse()?;
    let upstream = real.parse()?;
    let PgTls {
      ssl,
      negotiation,
      root_cert,
      client_cert,
      client_key,
    } = upstream.tls()?;
    let certificate = |path| material(path, MaterialAccess::Public);
    let root_cert = match root_cert {
      Some("system") => Some(RootCert::System),
      path => path.map(certificate).transpose()?.map(RootCert::Source),
    };
    let client_cert = client_cert.map(certificate).transpose()?;
    let client_key = client_key.map(|path| material(path, MaterialAccess::Private)).transpose()?;
    Ok(Self {
      downstream: downstream.leg(),
      upstream: upstream.leg(),
      ssl,
      negotiation,
      root_cert,
      client_cert,
      client_key,
      guest_tls: GuestTlsMode::default(),
    })
  }
}

/// One postgres rule, parsed: its label for hits and both legs.
#[derive(Debug)]
pub(crate) struct PostgresRoute {
  /// Rule label, for hits.
  pub(crate) label: String,
  /// Both legs.
  pub(crate) scope: PostgresScope,
}

impl PostgresRoute {
  /// Parse one claimed rule: the scope from its two strings, the guest-leg
  /// mode from its `tls` table keyed by its env name.
  ///
  /// # Errors
  ///
  /// Returns an error when either string fails the postgres law, a TLS file
  /// cannot be resolved, or a `tls` row states what only the real string may state.
  pub(crate) fn parse(rule: &ConnectionRule) -> Result<Self> {
    let fake = PostgresUrl::new(Leg::Fake, SecretString::from(rule.fake()));
    let real = PostgresUrl::new(Leg::Real, rule.real().clone());
    let mut scope = PostgresScope::parse_urls(&fake, &real, |path, access| {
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
  use secrecy::{ExposeSecret as _, SecretString};

  use super::{Leg, PostgresRoute, PostgresScope, PostgresUrl, SslMode, SslNegotiation};
  use crate::fixture::cfg_with_db;
  use crate::{Postgres, Result};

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

  /// The one rule, claimed by config the way serve resolves it, then parsed here.
  fn route(cfg: &AppConfig) -> Result<PostgresRoute> {
    let resolved = resolve(cfg, Postgres.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let [rule] = resolved.connections.as_slice() else {
      panic!("one claimed rule, got {:?}", resolved.connections);
    };
    PostgresRoute::parse(rule)
  }

  fn scope(fake: &str, real: &str) -> PostgresScope {
    route(&cfg_with_db(fake, real)).unwrap().scope
  }

  fn error(fake: &str, real: &str) -> String {
    route(&cfg_with_db(fake, real)).unwrap_err().to_string()
  }

  #[test]
  fn a_rule_covers_its_fake_host_and_port() {
    let route = route(&cfg_with_db(
      "postgres://app:fake@db.internal:5432/main",                 // betterleaks:allow
      "postgres://app:real@db.internal:5432/main?sslmode=require", // betterleaks:allow
    ))
    .unwrap();
    assert!(route.covers(Some("db.internal"), 5432));
    assert!(route.covers(Some("DB.internal"), 5432));
    assert!(route.covers(None, 5432));
    assert!(!route.covers(Some("db.internal"), 5433));
    assert!(!route.covers(Some("other.internal"), 5432));
    assert_eq!(route.label, "t");
  }

  #[test]
  fn a_rule_maps_two_connection_strings() {
    let scope = scope(
      "postgres://app:fake@fake.internal:5433/main", // betterleaks:allow
      "postgres://app:real@db.internal:5432/main?sslmode=verify-full&sslrootcert=/ca.pem", // betterleaks:allow
    );
    // The fake string states the guest's leg; its port is the match key.
    assert_eq!(scope.downstream.host, "fake.internal");
    assert_eq!(scope.downstream.port, 5433);
    assert_eq!(scope.downstream.user.as_deref(), Some("app"));
    assert_eq!(scope.downstream.password.expose_secret(), "fake");
    assert_eq!(scope.downstream.database.as_deref(), Some("main"));
    // The real string states the server's leg and the upstream policy.
    assert_eq!(scope.upstream.host, "db.internal");
    assert_eq!(scope.upstream.port, 5432);
    assert_eq!(scope.upstream.user.as_deref(), Some("app"));
    assert_eq!(scope.upstream.password.expose_secret(), "real");
    assert_eq!(scope.upstream.database.as_deref(), Some("main"));
    assert_eq!(scope.ssl, SslMode::VerifyFull);
    assert_eq!(scope.root_cert, Some(RootCert::Source(Material::File("/ca.pem".into()))));
  }

  #[test]
  fn userinfo_is_percent_decoded() {
    let scope = scope(
      "postgres://app:fake%3Apass@db.internal:5432/main", // betterleaks:allow
      "postgres://app:real%3Apass@db.internal:5432/main", // betterleaks:allow
    );
    assert_eq!(scope.downstream.password.expose_secret(), "fake:pass");
    assert_eq!(scope.upstream.password.expose_secret(), "real:pass");
  }

  #[test]
  fn defaults_are_prefer_over_an_sslrequest_on_5432() {
    let scope = scope(
      "postgres://app:fake@db.internal/main", // betterleaks:allow
      "postgres://app:real@db.internal/main", // betterleaks:allow
    );
    assert_eq!(scope.downstream.port, 5432);
    assert_eq!(scope.upstream.port, 5432);
    assert_eq!(scope.ssl, SslMode::Prefer);
    assert_eq!(scope.negotiation, SslNegotiation::Postgres);
  }

  #[test]
  fn client_identity_and_trust_ride_the_real_string() {
    let identity = scope(
      "postgres://app:fake@db.internal:5432/main", // betterleaks:allow
      "postgres://app:real@db.internal:5432/main?sslmode=require&sslcert=/c.pem&sslkey=/c.key&sslnegotiation=direct", // betterleaks:allow
    );
    assert_eq!(identity.client_cert, Some(Material::File("/c.pem".into())));
    assert_eq!(identity.client_key, Some(Material::File("/c.key".into())));
    assert_eq!(identity.negotiation, SslNegotiation::Direct);
    let system = scope(
      "postgres://app:fake@db.internal:5432/main",                         // betterleaks:allow
      "postgres://app:real@h:5432?sslmode=verify-full&sslrootcert=system", // betterleaks:allow
    );
    assert_eq!(system.root_cert, Some(RootCert::System));
  }

  #[test]
  fn literal_urls_keep_local_tls_paths() {
    let fake = PostgresUrl::new(Leg::Fake, "postgres://app:fake@db.internal/main".into()); // betterleaks:allow
    let real = PostgresUrl::new(
      Leg::Real,
      "postgres://app:real@db/main?sslmode=verify-ca&sslrootcert=ca%20bundle.pem&sslcert=client.pem&sslkey=client.key".into(), // betterleaks:allow
    );
    let scope = PostgresScope::from_urls(&fake, &real).unwrap();
    assert_eq!(scope.root_cert, Some(RootCert::Source(Material::File("ca bundle.pem".into()))));
    assert_eq!(scope.client_cert, Some(Material::File("client.pem".into())));
    assert_eq!(scope.client_key, Some(Material::File("client.key".into())));
  }

  #[cfg(windows)]
  #[test]
  fn snapshot_resolves_the_final_tls_paths_with_the_operator() {
    use std::io;
    use std::path::Path;

    use arkham_config::{Held, MaterialAccess, OperatorMaterialReader, decode_grant_snapshot, encode_grant_snapshot};

    let cfg = cfg_with_db(
      "postgres://app:fake@db/main", // betterleaks:allow
      "postgres://app:real@db/main?sslmode=verify-full&sslrootcert=unused.pem&sslrootcert=ca%20bundle.pem&sslcert=client.pem&sslkey=client.key", // betterleaks:allow
    );
    let resolved = resolve(&cfg, Postgres.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let snapshot = encode_grant_snapshot(&resolved.grants, &resolved.connections).unwrap();
    let reader = OperatorMaterialReader::new(|path, access| {
      let (name, bytes): (&str, &[u8]) = match (path.to_str(), access) {
        (Some("ca bundle.pem"), MaterialAccess::Public) => ("root", b"operator root"),
        (Some("client.pem"), MaterialAccess::Public) => ("cert", b"operator certificate"),
        (Some("client.key"), MaterialAccess::Private) => ("key", b"operator key"),
        _ => return Err(io::Error::new(io::ErrorKind::PermissionDenied, path.display().to_string())),
      };
      Ok(Held::new(name, bytes.to_vec()))
    });
    let (_, rules) = decode_grant_snapshot(&snapshot, Postgres.schemes(), &reader).unwrap();
    let scope = PostgresRoute::parse(&rules[0]).unwrap().scope;
    let Some(RootCert::Source(root)) = scope.root_cert else {
      panic!("expected the operator's root bundle");
    };
    assert_eq!(root.read().unwrap().as_ref(), b"operator root");
    assert_eq!(scope.client_cert.unwrap().read().unwrap().as_ref(), b"operator certificate");
    assert_eq!(scope.client_key.unwrap().read().unwrap().as_ref(), b"operator key");

    let reader = OperatorMaterialReader::new(|_, _| Err(io::ErrorKind::PermissionDenied.into()));
    let (_, rules) = decode_grant_snapshot(&snapshot, Postgres.schemes(), &reader).unwrap();
    assert!(matches!(
      PostgresRoute::parse(&rules[0]),
      Err(crate::Error::UpstreamMaterial(error))
        if matches!(&*error, arkham_config::Error::ReadFile { path, .. } if path == Path::new("ca bundle.pem"))
    ));
  }

  #[test]
  fn the_real_query_follows_libpq_grammar() {
    let fake = "postgres://app:fake@db.internal:5432/main"; // betterleaks:allow
    for (real, expected) in [
      ("postgres://app:real@h:5432?sslmode=maybe", "sslmode is disable"), // betterleaks:allow
      (
        "postgres://app:real@h:5432?sslnegotiation=maybe", // betterleaks:allow
        "sslnegotiation is postgres or direct",
      ),
      ("postgres://app:real@h:5432?sslmode=verify-ca", "to verify against"), // betterleaks:allow
      ("postgres://app:real@h:5432?sslmode=verify-full", "to verify against"), // betterleaks:allow
      (
        "postgres://app:real@h:5432?sslmode=require&sslrootcert=", // betterleaks:allow
        "sslrootcert needs a path",
      ),
      ("postgres://app:real@h:5432?sslcert=/c.pem", "come together"), // betterleaks:allow
      ("postgres://app:real@h:5432?nope=1", "unknown query `nope`"),  // betterleaks:allow
      ("postgres://app:real@h:5432/a/b?sslmode=disable", "database is one path segment"), // betterleaks:allow
    ] {
      let err = error(fake, real);
      assert!(err.contains(expected), "{real}: {err}");
    }
  }

  #[test]
  fn strings_need_their_credentials() {
    let err = error("postgres://app@db.internal:5432/main", "postgres://app:real@db.internal:5432/main"); // betterleaks:allow
    assert!(err.contains("fake connection string: the password is required"), "{err}");
    let err = error("postgres://app:fake@db.internal:5432/main", "postgres://app@db.internal:5432/main"); // betterleaks:allow
    assert!(err.contains("real connection string: the password is required"), "{err}");
    let err = error("postgres://app:fake@/main", "postgres://app:real@db.internal:5432/main"); // betterleaks:allow
    assert!(err.contains("empty host"), "{err}");
  }

  #[test]
  fn errors_never_carry_the_string() {
    let real = SecretString::from("postgres://app:hunter2-real@db.internal:5432/main?sslmode=bogus"); // betterleaks:allow
    let fake = PostgresUrl::new(Leg::Fake, SecretString::from("postgres://app:fake@db.internal:5432/main")); // betterleaks:allow
    let err = PostgresScope::from_urls(&fake, &PostgresUrl::new(Leg::Real, real)).unwrap_err();
    for text in [err.to_string(), format!("{err:?}")] {
      assert!(!text.contains("hunter2-real"), "{text}");
    }
  }

  #[test]
  fn a_rule_without_a_resolved_real_string_maps_nothing() {
    let mut cfg = cfg_with_db(
      "postgres://app:fake@db.internal:5432/main", // betterleaks:allow
      "postgres://app:real@db.internal:5432/main", // betterleaks:allow
    );
    cfg.rules.get_mut("t").unwrap().real = None;
    let resolved = resolve(&cfg, Postgres.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    assert!(resolved.connections.is_empty());
    assert!(resolved.grants.is_empty());
  }

  #[test]
  fn rules_state_no_allow_entries() {
    let mut cfg = cfg_with_db(
      "postgres://app:fake@db.internal:5432/main", // betterleaks:allow
      "postgres://app:real@db.internal:5432/main", // betterleaks:allow
    );
    cfg.rules.get_mut("t").unwrap().allow = vec!["https://api.github.com".to_string()];
    resolve(&cfg, Postgres.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap_err();
  }

  #[test]
  fn a_postgres_allow_entry_is_refused_as_a_connection_string() {
    let mut cfg = cfg_with_db("unused", "unused");
    let rule = cfg.rules.get_mut("t").unwrap();
    rule.value = Some(SecretString::from("token"));
    rule.real = None;
    rule.allow = vec!["postgres://db.internal:5432".to_string()];
    let err = resolve(&cfg, Postgres.schemes(), &mut SandboxDecoys::new("/fixture".into()))
      .unwrap_err()
      .to_string();
    assert!(err.contains("database rules state no allow entries"), "{err}");
  }

  #[test]
  fn mtls_stays_when_the_guest_picks_tls() {
    let mut cfg = cfg_with_db(
      "postgres://app:arkham_fake_pg_pass@db.internal:5432/main", // betterleaks:allow
      "postgres://app:arkham_real_pg_pass_01@db.internal:5432/main?sslmode=require", // betterleaks:allow
    );
    let mut tls = BTreeMap::new();
    tls.insert("DATABASE_URL".to_string(), tls_row(GuestTlsMode::Mtls));
    cfg.rules.get_mut("t").unwrap().tls = tls;
    let scope = route(&cfg).expect("postgres mtls stays, the guest picks the transport").scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
  }

  #[test]
  fn rule_table_keys_by_the_rule_env() {
    let mut cfg = cfg_with_db(
      "postgres://app:fake@db.internal:5432/main",                 // betterleaks:allow
      "postgres://app:real@db.internal:5432/main?sslmode=require", // betterleaks:allow
    );
    let entry = || HostTlsCfg {
      guest_cert: Some(PathBuf::from("/in/cert.pem")),
      guest_key: Some(PathBuf::from("/in/key.pem")),
      ..tls_row(GuestTlsMode::Mtls)
    };
    // A wrong key names nothing; the rule's env is the key.
    let mut tls = BTreeMap::new();
    tls.insert("PGPASSWORD".to_string(), entry());
    cfg.rules.get_mut("t").unwrap().tls = tls;
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("the rule's env is `DATABASE_URL`"), "{err}");
    // The table states the guest leg, never the upstream identity — libpq's
    // URL already owns that (`sslcert`/`sslkey`).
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
