//! AMQP connection-string config: both legs of one rule's mapping.
//!
//! Each string's scheme states its leg's transport: `amqp://` is cleartext,
//! `amqps://` is TLS from the first byte, and there is no in-band upgrade.
//! Trust and identity ride the real string's query (`sslrootcert`,
//! `sslcert`/`sslkey`); the rule's `tls` table states the guest leg's mode,
//! keyed by the rule's env name.

use std::borrow::Cow;
use std::path::PathBuf;
use std::str::FromStr;

use arkham_config::{ConnectionRule, GuestTlsMode, Material, MaterialAccess, RootCert, TlsRow, apply_guest_tls};
use percent_encoding::percent_decode_str;
use secrecy::{ExposeSecret as _, SecretString};
use url::{Host, Url};

use crate::{Error, Result};

/// One leg of an AMQP rule: the connection facts of one connection string.
#[derive(Debug, Clone)]
pub(crate) struct AmqpLeg {
  /// Dial host.
  pub(crate) host: String,
  /// Dial port.
  pub(crate) port: u16,
  /// SASL user this leg presents.
  pub(crate) user: String,
  /// SASL password this leg presents.
  pub(crate) password: SecretString,
}

/// An AMQP rule's scope: both legs of its one connection-string mapping.
/// Each string's scheme states its leg's transport: `amqp://` is cleartext,
/// `amqps://` is TLS from the first byte, and there is no in-band upgrade.
/// Trust and identity ride the real string's query (`sslrootcert`,
/// `sslcert`/`sslkey`); the rule's `tls` table states the guest leg's
/// mode, keyed by the rule's env name.
#[derive(Debug, Clone)]
pub(crate) struct AmqpScope {
  /// The guest's leg, from the rule's stated fake connection string.
  pub(crate) downstream: AmqpLeg,
  /// Whether the guest leg is TLS from the first byte (an `amqps://` fake string).
  pub(crate) is_downstream_tls: bool,
  /// The server's leg, from the resolved real connection string.
  pub(crate) upstream: AmqpLeg,
  /// Whether the upstream leg is TLS from the first byte (an `amqps://` real string).
  pub(crate) is_upstream_tls: bool,
  /// Trust anchor for upstream verification, when the real string names one.
  pub(crate) root_cert: Option<RootCert>,
  /// PEM client certificate for upstream mTLS, when the real string names one.
  pub(crate) client_cert: Option<Material>,
  /// PEM client key for upstream mTLS, when the real string names one.
  pub(crate) client_key: Option<Material>,
  /// How the guest leg treats client certificates (rule table, not the URL).
  pub(crate) guest_tls: GuestTlsMode,
}

#[derive(Debug)]
struct AmqpUri {
  tls: bool,
  host: String,
  port: u16,
  user: String,
  password: SecretString,
  query: Vec<(String, String)>,
}

fn decode(raw: &str, label: &'static str) -> Result<String> {
  percent_decode_str(raw)
    .decode_utf8()
    .map(Cow::into_owned)
    .map_err(|source| Error::NotUtf8 { label, source })
}

impl FromStr for AmqpUri {
  type Err = Error;

  fn from_str(entry: &str) -> Result<Self> {
    let url = Url::parse(entry).map_err(|source| Error::Url { source })?;
    let tls = match url.scheme() {
      "amqps" => true,
      "amqp" => false,
      _ => return Err(Error::Scheme),
    };
    let host = match url.host() {
      Some(Host::Domain(domain)) => domain.to_string(),
      Some(Host::Ipv4(addr)) => addr.to_string(),
      Some(Host::Ipv6(addr)) => addr.to_string(),
      None => return Err(Error::EmptyHost),
    };
    let user = decode(url.username(), "user")?;
    if user.is_empty() {
      return Err(Error::UserRequired);
    }
    let password = match url.password().filter(|password| !password.is_empty()) {
      Some(password) => SecretString::new(decode(password, "password")?.into()),
      None => return Err(Error::PasswordRequired),
    };
    // The relay never rewrites the virtual host; it only has to decode.
    if let Some(path) = url.path().strip_prefix('/') {
      decode(path, "vhost")?;
    }
    let port = url.port().unwrap_or(if tls { 5671 } else { 5672 });
    Ok(Self {
      tls,
      host,
      port,
      user,
      password,
      query: url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect(),
    })
  }
}

impl AmqpUri {
  fn leg(self) -> AmqpLeg {
    AmqpLeg {
      host: self.host,
      port: self.port,
      user: self.user,
      password: self.password,
    }
  }
}

struct AmqpTls<'a> {
  root_cert: Option<&'a str>,
  client_cert: Option<&'a str>,
  client_key: Option<&'a str>,
}

fn amqp_tls(uri: &AmqpUri) -> Result<AmqpTls<'_>> {
  let mut root_cert = None;
  let mut client_cert = None;
  let mut client_key = None;
  for (key, value) in &uri.query {
    let material = |key: &'static str| {
      if !uri.tls {
        Err(Error::CleartextMaterial { key })
      } else if value.is_empty() {
        Err(Error::EmptyMaterial { key })
      } else {
        Ok(value.as_str())
      }
    };
    match key.as_str() {
      "sslmode" | "ssl" | "sslnegotiation" => {
        return Err(Error::TransportQuery { key: key.clone() });
      }
      "sslrootcert" => root_cert = Some(material("sslrootcert")?),
      "sslcert" => client_cert = Some(material("sslcert")?),
      "sslkey" => client_key = Some(material("sslkey")?),
      _ => return Err(Error::UnknownQuery { key: key.clone() }),
    }
  }
  if client_cert.is_some() != client_key.is_some() {
    return Err(Error::CertKeyPair);
  }
  Ok(AmqpTls {
    root_cert,
    client_cert,
    client_key,
  })
}

impl AmqpScope {
  /// Both legs of an AMQP rule from its two connection strings.
  ///
  /// # Errors
  ///
  /// Either string is not an `amqp://` or `amqps://` connection string,
  /// or its query breaks the amqp law above.
  #[cfg(test)]
  pub(crate) fn from_strings(fake: &str, real: &str) -> Result<Self> {
    Self::from_strings_with(fake, real, |path, _| Ok(Material::File(path)))
  }

  fn from_strings_with(
    fake: &str,
    real: &str,
    upstream_material: impl Fn(PathBuf, MaterialAccess) -> Result<Material, Box<arkham_config::Error>>,
  ) -> Result<Self> {
    let downstream = fake.parse::<AmqpUri>()?;
    let upstream = real.parse::<AmqpUri>()?;
    amqp_tls(&downstream)?;
    let AmqpTls {
      root_cert,
      client_cert,
      client_key,
    } = amqp_tls(&upstream)?;
    let certificate = |path: &str| upstream_material(PathBuf::from(path), MaterialAccess::Public);
    let root_cert = match root_cert {
      None => None,
      Some("system") => Some(RootCert::System),
      Some(path) => Some(RootCert::Source(certificate(path)?)),
    };
    let client_cert = client_cert.map(certificate).transpose()?;
    let client_key = client_key
      .map(|path| upstream_material(PathBuf::from(path), MaterialAccess::Private))
      .transpose()?;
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

/// One AMQP rule, parsed: its label for hits and both legs.
#[derive(Debug)]
pub(crate) struct AmqpRoute {
  /// Rule label, for hits.
  pub(crate) label: String,
  /// Both legs.
  pub(crate) scope: AmqpScope,
}

impl AmqpRoute {
  /// Parse one claimed rule: the scope from its two strings, the guest-leg
  /// mode from its `tls` table keyed by its env name.
  ///
  /// # Errors
  ///
  /// Returns an error when either string fails the law above, or when a
  /// `tls` row states what only the real string may state.
  pub(crate) fn parse(rule: &ConnectionRule) -> Result<Self> {
    let mut scope = AmqpScope::from_strings_with(rule.fake(), rule.real().expose_secret(), |path, access| {
      rule.upstream_material(path, access)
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

  use arkham_config::{AppConfig, GuestTlsMode, HostTlsCfg, Material, RootCert, SandboxDecoys, resolve};
  use arkham_transport::{Protocol as _, Route as _};
  use pretty_assertions::assert_eq;

  use super::{AmqpRoute, AmqpScope, AmqpUri};
  use crate::Amqp;
  use crate::fixture::cfg_with_db;

  const USER: &str = "arkham-amqp";
  const PASS: &str = "arkham_real_amqp_pass_01"; // betterleaks:allow

  /// The one rule, claimed by config the way serve resolves it, then parsed here.
  fn route(cfg: &AppConfig) -> crate::Result<AmqpRoute> {
    let resolved = resolve(cfg, Amqp.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let [rule] = resolved.connections.as_slice() else {
      panic!("one claimed rule, got {:?}", resolved.connections);
    };
    AmqpRoute::parse(rule)
  }

  fn guest_row() -> HostTlsCfg {
    HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls_mode: GuestTlsMode::Mtls,
      guest_cert: Some(PathBuf::from("/in/cert.pem")),
      guest_key: Some(PathBuf::from("/in/key.pem")),
    }
  }

  fn with_row(cfg: &mut AppConfig, row: HostTlsCfg) {
    cfg.rules.get_mut("t").unwrap().tls = BTreeMap::from([("DATABASE_URL".to_string(), row)]);
  }

  #[test]
  fn a_rule_covers_its_fake_host_and_port() {
    let route = route(&cfg_with_db(
      "amqp://agent:fake@mq.internal",                          // betterleaks:allow
      "amqps://agent:real@mq.internal:5671?sslrootcert=system", // betterleaks:allow
    ))
    .unwrap();
    assert!(route.covers(Some("mq.internal"), 5672));
    assert!(route.covers(Some("MQ.INTERNAL"), 5672));
    assert!(route.covers(None, 5672), "port alone routes");
    assert!(!route.covers(Some("mq.internal"), 5671));
    assert!(!route.covers(Some("other.internal"), 5672));
    assert_eq!(route.label, "t");
    assert_eq!(route.scope.root_cert, Some(RootCert::System));
    assert!(route.scope.is_upstream_tls);
    assert!(!route.scope.is_downstream_tls);
  }

  #[test]
  fn rule_table_states_only_the_guest_leg() {
    let mut cfg = cfg_with_db(
      "amqps://agent:fake@mq.internal",                     // betterleaks:allow
      "amqps://agent:real@mq.internal?sslrootcert=/ca.pem", // betterleaks:allow
    );
    let mut identity = guest_row();
    identity.client_cert = Some(PathBuf::from("/c.pem").into());
    identity.client_key = Some(PathBuf::from("/c.key").into());
    with_row(&mut cfg, identity);
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("amqp states the upstream identity"), "{err}");
    let mut trust = guest_row();
    trust.root_cert = Some(PathBuf::from("/ca.pem").into());
    with_row(&mut cfg, trust);
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("amqp states upstream trust"), "{err}");
    with_row(&mut cfg, guest_row());
    let scope = route(&cfg).unwrap().scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
    assert!(scope.is_downstream_tls);
    assert_eq!(scope.root_cert, Some(RootCert::Source(Material::File(PathBuf::from("/ca.pem")))));
  }

  #[test]
  fn mtls_on_a_cleartext_fake_loads() {
    let mut cfg = cfg_with_db(
      "amqp://agent:arkham_fake_amqp_pass@mq.internal",        // betterleaks:allow
      "amqps://svc:arkham_real_amqp_pass_01@mq.internal:5671", // betterleaks:allow
    );
    let mut row = guest_row();
    row.guest_cert = None;
    row.guest_key = None;
    with_row(&mut cfg, row);
    let scope = route(&cfg).unwrap().scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
    assert!(!scope.is_downstream_tls);
  }

  #[test]
  fn uri_error_names_the_problem_and_hides_userinfo() {
    let parsed = [
      (format!("http://{USER}:{PASS}@mq.internal"), "expected amqp:// or amqps://"),
      (format!("amqp://{USER}@mq.internal"), "the password is required"),
      (format!("amqp://:{PASS}@mq.internal"), "the user is required"),
      (format!("amqp://{USER}:%FF@mq.internal"), "the password is not valid UTF-8"), // betterleaks:allow
    ];
    for (entry, problem) in parsed {
      let err = entry.parse::<AmqpUri>().expect_err("rejected string");
      assert_hides(&entry, &err.to_string(), problem);
    }
    let fake = format!("amqp://{USER}:{PASS}@mq.internal");
    let queried = [
      (format!("amqp://{USER}:{PASS}@mq.internal?sslmode=require"), "sslmode"),
      (format!("amqps://{USER}:{PASS}@mq.internal?sslcert="), "sslcert needs a path"),
      (format!("amqps://{USER}:{PASS}@mq.internal?unknown=1"), "unknown query"),
      (format!("amqps://{USER}:{PASS}@mq.internal?sslcert=/c.pem"), "come together"),
      (format!("amqp://{USER}:{PASS}@mq.internal?sslrootcert=system"), "amqps"),
    ];
    for (real, problem) in queried {
      let err = AmqpScope::from_strings(&fake, &real).expect_err("rejected string");
      assert_hides(&real, &err.to_string(), problem);
      assert_hides(&fake, &err.to_string(), problem);
    }
  }

  #[test]
  fn uri_ipv6_host_has_no_brackets() {
    let uri = "amqps://u:p@[::1]:5671".parse::<AmqpUri>().expect("ipv6"); // betterleaks:allow
    assert_eq!(uri.host, "::1");
    assert_eq!(uri.port, 5671);
    assert!(uri.tls);
  }

  #[test]
  fn scope_ports_and_tls_follow_each_string() {
    let fake = format!("amqp://{USER}:arkham_fake_amqp_pass@mq.internal/demo"); // betterleaks:allow
    let real = format!("amqps://{USER}:{PASS}@mq.internal:5671/%2F?sslrootcert=system");
    let scope = AmqpScope::from_strings(&fake, &real).expect("pair of strings");
    assert_eq!(scope.downstream.port, 5672);
    assert_eq!(scope.upstream.port, 5671);
    assert!(!scope.is_downstream_tls);
    assert!(scope.is_upstream_tls);
    assert_eq!(scope.downstream.user, USER);
    let bare = format!("amqp://{USER}:arkham_fake_amqp_pass@mq.internal"); // betterleaks:allow
    AmqpScope::from_strings(&bare, &real).expect("default vhost");
  }

  fn assert_hides(entry: &str, text: &str, problem: &str) {
    assert!(text.contains(problem), "{text}");
    for secret in [USER, PASS, "arkham_fake_amqp_pass", entry] {
      assert!(!text.contains(secret), "{text} contains {secret}");
    }
  }
}
