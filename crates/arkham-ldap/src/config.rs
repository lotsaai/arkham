//! LDAP connection-string config: both legs of one rule's mapping.
//!
//! Each string states how its leg opens: `ldap://` is cleartext (and may
//! upgrade with `StartTLS`), `ldaps://` is TLS from the first byte. Trust
//! and identity ride the real string's query (`sslrootcert`,
//! `sslcert`/`sslkey`); the rule's `tls` table states the guest leg's mode,
//! keyed by the rule's env name.

use std::path::PathBuf;
use std::str::FromStr;

use arkham_config::{ConnectionRule, GuestTlsMode, RootCert, TlsRow, apply_guest_tls};
use percent_encoding::percent_decode_str;
use secrecy::{ExposeSecret as _, SecretString};
use url::Url;

use crate::{Error, Result};

/// One leg of an LDAP rule: the connection facts of one connection string.
#[derive(Debug, Clone)]
pub(crate) struct LdapLeg {
  /// Dial host.
  pub(crate) host: String,
  /// Dial port.
  pub(crate) port: u16,
  /// Bind DN this leg presents.
  pub(crate) dn: String,
  /// Simple-bind password this leg presents.
  pub(crate) password: SecretString,
}

/// An LDAP rule's scope: both legs of its one connection-string mapping.
#[derive(Debug, Clone)]
pub(crate) struct LdapScope {
  /// The guest's leg, from the rule's stated fake connection string.
  pub(crate) downstream: LdapLeg,
  /// Whether the guest leg is TLS from the first byte (an `ldaps://` fake string).
  pub(crate) is_downstream_tls: bool,
  /// The server's leg, from the resolved real connection string.
  pub(crate) upstream: LdapLeg,
  /// Whether the upstream leg is TLS from the first byte (an `ldaps://` real string).
  pub(crate) is_upstream_tls: bool,
  /// Trust anchor for upstream verification, when the real string names one.
  /// `StartTLS` uses it after the upgrade; LDAPS uses it on connect.
  pub(crate) root_cert: Option<RootCert>,
  /// PEM client certificate for upstream mTLS, when the real string names one.
  pub(crate) client_cert: Option<PathBuf>,
  /// PEM client key for upstream mTLS, when the real string names one.
  pub(crate) client_key: Option<PathBuf>,
  /// How the guest leg treats client certificates (rule table, not the URL).
  pub(crate) guest_tls: GuestTlsMode,
}

/// One parsed `ldap://` or `ldaps://` string.
#[derive(Debug)]
struct LdapUri {
  tls: bool,
  host: String,
  port: u16,
  dn: String,
  password: SecretString,
  query: Vec<(String, String)>,
}

impl FromStr for LdapUri {
  type Err = Error;

  /// Parse one LDAP connection string. The bind DN and the password are both
  /// required: a string with no credential maps nothing. An omitted port is
  /// 389 for `ldap://` and 636 for `ldaps://`.
  fn from_str(entry: &str) -> Result<Self> {
    let tls = if entry.starts_with("ldaps://") {
      true
    } else if entry.starts_with("ldap://") {
      false
    } else {
      return Err(Error::Scheme);
    };
    let url = Url::parse(entry).map_err(|source| Error::Url { source })?;
    let host = url.host().map(|host| host.to_string()).ok_or(Error::EmptyHost)?;
    // `Url` leaves userinfo percent-encoded. A bind DN carries `=` and
    // spaces, written `%3D` and `%20`, and has to be decoded before the
    // directory sees it. A `%` that is not two hex digits stays literal;
    // only invalid UTF-8 fails.
    let dn = percent_decode_str(url.username())
      .decode_utf8()
      .map_err(|source| Error::UserinfoUtf8 { label: "bind dn", source })?
      .into_owned();
    if dn.is_empty() {
      return Err(Error::DnRequired);
    }
    let password = match url.password().filter(|password| !password.is_empty()) {
      Some(password) => {
        let decoded = percent_decode_str(password)
          .decode_utf8()
          .map_err(|source| Error::UserinfoUtf8 { label: "password", source })?
          .into_owned();
        SecretString::new(decoded.into())
      }
      None => return Err(Error::PasswordRequired),
    };
    if !matches!(url.path(), "" | "/") {
      return Err(Error::Path);
    }
    let port = url.port().unwrap_or(if tls { 636 } else { 389 });
    Ok(Self {
      tls,
      host,
      port,
      dn,
      password,
      query: url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect(),
    })
  }
}

impl LdapUri {
  /// The leg a rule builds from this string.
  fn leg(self) -> LdapLeg {
    LdapLeg {
      host: self.host,
      port: self.port,
      dn: self.dn,
      password: self.password,
    }
  }
}

/// Trust and identity from one string's query. Both schemes may carry it:
/// `ldaps://` verifies on connect, and `ldap://` verifies after `StartTLS`.
struct LdapTls {
  root_cert: Option<RootCert>,
  client_cert: Option<PathBuf>,
  client_key: Option<PathBuf>,
}

fn ldap_tls(uri: &LdapUri) -> Result<LdapTls> {
  let mut root_cert = None;
  let mut client_cert = None;
  let mut client_key = None;
  for (key, value) in &uri.query {
    match key.as_str() {
      "sslmode" | "ssl" | "sslnegotiation" => {
        return Err(Error::TransportQuery { key: key.clone() });
      }
      "sslrootcert" => {
        if value.is_empty() {
          return Err(Error::EmptyMaterial { key: "sslrootcert" });
        }
        root_cert = Some(if value == "system" {
          RootCert::System
        } else {
          RootCert::Path(PathBuf::from(value))
        });
      }
      "sslcert" => {
        if value.is_empty() {
          return Err(Error::EmptyMaterial { key: "sslcert" });
        }
        client_cert = Some(PathBuf::from(value));
      }
      "sslkey" => {
        if value.is_empty() {
          return Err(Error::EmptyMaterial { key: "sslkey" });
        }
        client_key = Some(PathBuf::from(value));
      }
      _ => return Err(Error::UnknownQuery { key: key.clone() }),
    }
  }
  if client_cert.is_some() != client_key.is_some() {
    return Err(Error::CertKeyPair);
  }
  Ok(LdapTls {
    root_cert,
    client_cert,
    client_key,
  })
}

impl LdapScope {
  /// Both legs of an LDAP rule from its two connection strings.
  ///
  /// # Errors
  ///
  /// Either string is not an `ldap://` or `ldaps://` connection string, or
  /// its query breaks the ldap law above.
  pub(crate) fn from_strings(fake: &str, real: &str) -> Result<Self> {
    let downstream = fake.parse::<LdapUri>()?;
    let upstream = real.parse::<LdapUri>()?;
    ldap_tls(&downstream)?;
    let LdapTls {
      root_cert,
      client_cert,
      client_key,
    } = ldap_tls(&upstream)?;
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

/// One LDAP rule, parsed: its label for hits and both legs.
#[derive(Debug)]
pub(crate) struct LdapRoute {
  /// Rule label, for hits.
  pub(crate) label: String,
  /// Both legs.
  pub(crate) scope: LdapScope,
}

impl LdapRoute {
  /// Parse one claimed rule: the scope from its two strings, the guest-leg
  /// mode from its `tls` table keyed by its env name.
  ///
  /// # Errors
  ///
  /// Returns an error when either string fails the law above, or when a
  /// `tls` row states what only the real string may state.
  pub(crate) fn parse(rule: &ConnectionRule) -> Result<Self> {
    let mut scope = LdapScope::from_strings(rule.fake(), rule.real().expose_secret())?;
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

  use arkham_config::{AppConfig, GuestTlsMode, HostTlsCfg, RootCert, SandboxDecoys, resolve};
  use arkham_transport::{Protocol as _, Route as _};
  use pretty_assertions::assert_eq;

  use super::{LdapRoute, LdapScope, LdapUri};
  use crate::Ldap;
  use crate::fixture::cfg_with_db;

  const DN: &str = "cn%3DDirectory%20Manager";
  const DN_TEXT: &str = "cn=Directory Manager";
  const PASS: &str = "arkham_real_ldap_pass_01"; // betterleaks:allow

  fn mtls_on(cfg: &mut AppConfig) {
    let mut tls = BTreeMap::new();
    tls.insert(
      "DATABASE_URL".to_string(),
      HostTlsCfg {
        client_cert: None,
        client_key: None,
        root_cert: None,
        guest_tls_mode: GuestTlsMode::Mtls,
        guest_cert: None,
        guest_key: None,
      },
    );
    cfg.rules.get_mut("t").unwrap().tls = tls;
  }

  /// The one rule, claimed by config the way serve resolves it, then parsed here.
  fn route(cfg: &AppConfig) -> crate::Result<LdapRoute> {
    let resolved = resolve(cfg, Ldap.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let [rule] = resolved.connections.as_slice() else {
      panic!("one claimed rule, got {:?}", resolved.connections);
    };
    LdapRoute::parse(rule)
  }

  fn scope(fake: &str, real: &str) -> LdapScope {
    route(&cfg_with_db(fake, real)).unwrap().scope
  }

  fn rejected(fake: &str, real: &str) -> String {
    route(&cfg_with_db(fake, real)).unwrap_err().to_string()
  }

  #[test]
  fn a_rule_covers_its_fake_host_and_port() {
    let route = route(&cfg_with_db(
      "ldap://cn%3DDirectory%20Manager:fake@ldap.internal:389", // betterleaks:allow
      "ldap://cn%3DDirectory%20Manager:real@ldap.internal:389", // betterleaks:allow
    ))
    .unwrap();
    assert!(route.covers(Some("ldap.internal"), 389));
    assert!(route.covers(None, 389), "port alone routes");
    assert!(!route.covers(Some("ldap.internal"), 636));
    assert!(!route.covers(Some("other.internal"), 389));
    assert_eq!(route.label, "t");
    assert_eq!(route.scope.downstream.dn, "cn=Directory Manager");
    assert!(!route.scope.is_downstream_tls);
  }

  #[test]
  fn default_ports_follow_the_scheme() {
    let scope = scope(
      "ldap://cn%3Ddir:fake@ldap.internal",  // betterleaks:allow
      "ldaps://cn%3Ddir:real@ldap.internal", // betterleaks:allow
    );
    assert_eq!(scope.downstream.port, 389);
    assert_eq!(scope.upstream.port, 636);
    assert!(scope.is_upstream_tls);
    assert!(!scope.is_downstream_tls);
  }

  #[test]
  fn strings_need_a_bind_dn_and_password() {
    let err = rejected("ldap://ldap.internal:389", "ldap://cn%3Ddir:real@ldap.internal:389"); // betterleaks:allow
    assert!(err.contains("bind dn"), "{err}");
    let err = rejected("ldap://cn%3Ddir@ldap.internal:389", "ldap://cn%3Ddir:real@ldap.internal:389"); // betterleaks:allow
    assert!(err.contains("password is required"), "{err}");
  }

  #[test]
  fn strings_reject_sslmode_and_keep_trust_on_the_real_string() {
    let err = rejected(
      "ldap://cn%3Ddir:fake@ldap.internal:389",                 // betterleaks:allow
      "ldap://cn%3Ddir:real@ldap.internal:389?sslmode=require", // betterleaks:allow
    );
    assert!(err.contains("sslmode"), "{err}");
    let scope = scope(
      "ldap://cn%3Ddir:fake@ldap.internal:389", // betterleaks:allow
      "ldap://cn%3Ddir:real@ldap.internal:389?sslrootcert=system&sslcert=/c.pem&sslkey=/c.key", // betterleaks:allow
    );
    assert_eq!(scope.root_cert, Some(RootCert::System));
    assert_eq!(scope.client_cert, Some(PathBuf::from("/c.pem")));
    assert_eq!(scope.client_key, Some(PathBuf::from("/c.key")));
  }

  #[test]
  fn mtls_on_a_cleartext_fake_loads() {
    let mut cfg = cfg_with_db(
      "ldap://cn%3Ddir:arkham_fake_ldap_pass@ldap.internal:389",     // betterleaks:allow
      "ldaps://cn%3Ddir:arkham_real_ldap_pass_01@ldap.internal:636", // betterleaks:allow
    );
    mtls_on(&mut cfg);
    assert_eq!(route(&cfg).unwrap().scope.guest_tls, GuestTlsMode::Mtls);
  }

  #[test]
  fn mtls_on_a_cleartext_upstream_still_loads() {
    let mut cfg = cfg_with_db(
      "ldap://cn%3Ddir:arkham_fake_ldap_pass@ldap.internal:389",    // betterleaks:allow
      "ldap://cn%3Ddir:arkham_real_ldap_pass_01@ldap.internal:389", // betterleaks:allow
    );
    mtls_on(&mut cfg);
    let scope = route(&cfg).unwrap().scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
    assert!(!scope.is_downstream_tls);
    assert!(!scope.is_upstream_tls);
  }

  #[test]
  fn mtls_on_ldaps_lands_on_the_scope() {
    let mut cfg = cfg_with_db(
      "ldaps://cn%3Ddir:arkham_fake_ldap_pass@ldap.internal:636",    // betterleaks:allow
      "ldaps://cn%3Ddir:arkham_real_ldap_pass_01@ldap.internal:636", // betterleaks:allow
    );
    mtls_on(&mut cfg);
    let scope = route(&cfg).unwrap().scope;
    assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
    assert!(scope.is_downstream_tls);
  }

  #[test]
  fn uri_error_names_the_problem_and_hides_userinfo() {
    let parsed = [
      (format!("ldap://{DN}:{PASS}@ldap.internal:389/dc=example"), "no path"),
      (format!("http://{DN}:{PASS}@ldap.internal"), "expected ldap://"),
      (format!("ldap://{DN}@ldap.internal:389"), "the password is required"),
      (format!("ldap://:{PASS}@ldap.internal:389"), "the bind dn is required"),
      (format!("ldap://{DN}:%FF@ldap.internal:389"), "the password is not valid UTF-8"), // betterleaks:allow
    ];
    for (entry, problem) in parsed {
      let err = entry.parse::<LdapUri>().expect_err("rejected string");
      assert_hides(&entry, &err.to_string(), problem);
    }
    let fake = format!("ldap://{DN}:{PASS}@ldap.internal:389");
    let queried = [
      (format!("ldap://{DN}:{PASS}@ldap.internal:389?sslmode=require"), "sslmode"),
      (format!("ldap://{DN}:{PASS}@ldap.internal:389?sslcert="), "sslcert needs a path"),
      (format!("ldap://{DN}:{PASS}@ldap.internal:389?unknown=1"), "unknown query"),
      (format!("ldap://{DN}:{PASS}@ldap.internal:389?sslcert=/c.pem"), "come together"),
    ];
    for (real, problem) in queried {
      let err = LdapScope::from_strings(&fake, &real).expect_err("rejected string");
      assert_hides(&real, &err.to_string(), problem);
      assert_hides(&fake, &err.to_string(), problem);
    }
  }

  fn assert_hides(entry: &str, text: &str, problem: &str) {
    assert!(text.contains(problem), "{text}");
    for secret in [DN, DN_TEXT, PASS, entry] {
      assert!(!text.contains(secret), "{text} contains {secret}");
    }
  }
}
