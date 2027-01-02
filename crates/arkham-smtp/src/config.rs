//! SMTP connection-string config: both legs of one rule's mapping.
//!
//! `smtp://` is a cleartext session that may upgrade with STARTTLS.
//! `smtps://` is implicit TLS from the first byte. The real password is
//! swapped on cleartext the same way as on TLS. `starttls=required` on an
//! `smtp://` string is what submission (port 587) demands, and it is what
//! makes trust material legal on that scheme.

use std::path::PathBuf;
use std::str::FromStr;

use arkham_config::{ConnectionRule, GuestTlsMode, Material, MaterialAccess, RootCert, TlsRow, apply_guest_tls};
use percent_encoding::percent_decode_str;
use secrecy::{ExposeSecret as _, SecretString};
use strum::EnumIter;
use url::Url;

use crate::{Error, Result};

/// One leg of an SMTP rule: the connection facts of one connection string.
#[derive(Debug, Clone)]
pub(crate) struct SmtpLeg {
  /// Dial host.
  pub(crate) host: String,
  /// Dial port.
  pub(crate) port: u16,
  /// AUTH identity this leg presents.
  pub(crate) user: String,
  /// AUTH secret this leg presents.
  pub(crate) password: SecretString,
}

/// An SMTP rule's scope: both legs of its one connection-string mapping.
///
/// Each string states its own transport in its scheme. `smtp://` is
/// cleartext (STARTTLS when the peer asks, or when the real string says
/// `starttls=required`). `smtps://` is TLS from the first byte. Trust and
/// identity ride the real string's query (`sslrootcert`, `sslcert`/`sslkey`);
/// the rule's `tls` table states the guest leg's mode, keyed by the rule's
/// env name.
#[derive(Debug, Clone)]
pub(crate) struct SmtpScope {
  /// The guest's leg, from the rule's stated fake connection string.
  pub(crate) downstream: SmtpLeg,
  /// Whether the guest leg is implicit TLS (an `smtps://` fake string).
  pub(crate) is_downstream_tls: bool,
  /// The server's leg, from the resolved real connection string.
  pub(crate) upstream: SmtpLeg,
  /// Whether the upstream leg is implicit TLS (an `smtps://` real string).
  pub(crate) is_upstream_tls: bool,
  /// Trust anchor for upstream verification, when the real string names one.
  pub(crate) root_cert: Option<RootCert>,
  /// PEM client certificate for upstream authentication, when named.
  pub(crate) client_cert: Option<Material>,
  /// PEM client key, paired with [`Self::client_cert`].
  pub(crate) client_key: Option<Material>,
  /// How the guest leg treats client certificates (rule table, not the URL).
  pub(crate) guest_tls: GuestTlsMode,
}

/// One parsed `smtp://` or `smtps://` string.
#[derive(Debug)]
struct SmtpUri {
  tls: bool,
  host: String,
  port: u16,
  user: String,
  password: SecretString,
  starttls_required: bool,
  query: Vec<(String, String)>,
}

impl FromStr for SmtpUri {
  type Err = Error;

  /// Parse one SMTP connection string. The user and the password are both
  /// required: a string with no AUTH identity maps nothing. An omitted port
  /// is 587 for `smtp://` and 465 for `smtps://`.
  fn from_str(entry: &str) -> Result<Self> {
    let tls = if entry.starts_with("smtps://") {
      true
    } else if entry.starts_with("smtp://") {
      false
    } else {
      return Err(Error::Scheme);
    };
    let url = Url::parse(entry).map_err(|source| Error::Url { source })?;
    let host = url.host().map(|host| host.to_string()).ok_or(Error::EmptyHost)?;
    // `Url` leaves userinfo percent-encoded. An SMTP user is an address,
    // so `@` is written `%40` and has to be decoded before AUTH. A `%`
    // that is not two hex digits stays literal; only invalid UTF-8 fails.
    let user = percent_decode_str(url.username())
      .decode_utf8()
      .map_err(|source| Error::UserinfoUtf8 { label: "user", source })?
      .into_owned();
    if user.is_empty() {
      return Err(Error::UserRequired);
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
    if url.path() != "" && url.path() != "/" {
      return Err(Error::Path);
    }
    let mut starttls_required = false;
    let mut query = Vec::new();
    for (key, value) in url.query_pairs() {
      if key == "starttls" {
        if tls {
          return Err(Error::StarttlsOnTls);
        }
        if value != "required" {
          return Err(Error::StarttlsValue { value: value.into_owned() });
        }
        starttls_required = true;
        continue;
      }
      query.push((key.into_owned(), value.into_owned()));
    }
    let default_port = if tls { 465 } else { 587 };
    Ok(Self {
      tls,
      host,
      port: url.port().unwrap_or(default_port),
      user,
      password,
      starttls_required,
      query,
    })
  }
}

impl SmtpUri {
  /// The leg a rule builds from this string.
  fn leg(self) -> SmtpLeg {
    SmtpLeg {
      host: self.host,
      port: self.port,
      user: self.user,
      password: self.password,
    }
  }
}

/// Trust and identity from the real string's query. Legal on `smtps://`
/// and on `smtp://` that requires STARTTLS; cleartext AUTH carries none.
struct SmtpTls<'a> {
  root_cert: Option<&'a str>,
  client_cert: Option<&'a str>,
  client_key: Option<&'a str>,
}

/// A query key the real string may carry. `starttls` is consumed before
/// the query list, so it is not a variant. Both the fake-string check and
/// `smtp_tls` match this enum, so a new key has one place to land.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumIter)]
enum SmtpQuery {
  SslMode,
  Ssl,
  SslNegotiation,
  SslRootCert,
  SslCert,
  SslKey,
}

impl SmtpQuery {
  fn parse(key: &str) -> Option<Self> {
    Some(match key {
      "sslmode" => Self::SslMode,
      "ssl" => Self::Ssl,
      "sslnegotiation" => Self::SslNegotiation,
      "sslrootcert" => Self::SslRootCert,
      "sslcert" => Self::SslCert,
      "sslkey" => Self::SslKey,
      _ => return None,
    })
  }

  fn as_str(self) -> &'static str {
    match self {
      Self::SslMode => "sslmode",
      Self::Ssl => "ssl",
      Self::SslNegotiation => "sslnegotiation",
      Self::SslRootCert => "sslrootcert",
      Self::SslCert => "sslcert",
      Self::SslKey => "sslkey",
    }
  }
}

fn reject_fake_query(uri: &SmtpUri) -> Result<()> {
  if uri.starttls_required {
    return Err(Error::FakeRealOnly { key: "starttls".into() });
  }
  let Some((key, _)) = uri.query.first() else {
    return Ok(());
  };
  if SmtpQuery::parse(key).is_some() {
    return Err(Error::FakeRealOnly { key: key.clone() });
  }
  Err(Error::FakeUnknown { key: key.clone() })
}

fn smtp_tls(tls_leg: bool, uri: &SmtpUri) -> Result<SmtpTls<'_>> {
  let mut root_cert = None;
  let mut client_cert = None;
  let mut client_key = None;
  for (key, value) in &uri.query {
    match SmtpQuery::parse(key) {
      None => return Err(Error::UnknownQuery { key: key.clone() }),
      Some(SmtpQuery::SslMode | SmtpQuery::Ssl | SmtpQuery::SslNegotiation) => {
        return Err(Error::TransportQuery { key: key.clone() });
      }
      Some(query @ SmtpQuery::SslRootCert) => {
        if value.is_empty() {
          return Err(Error::EmptyMaterial { key: query.as_str() });
        }
        if !tls_leg {
          return Err(Error::TrustOnCleartext);
        }
        root_cert = Some(value.as_str());
      }
      Some(query @ SmtpQuery::SslCert) => {
        if value.is_empty() {
          return Err(Error::EmptyMaterial { key: query.as_str() });
        }
        client_cert = Some(value.as_str());
      }
      Some(query @ SmtpQuery::SslKey) => {
        if value.is_empty() {
          return Err(Error::EmptyMaterial { key: query.as_str() });
        }
        client_key = Some(value.as_str());
      }
    }
  }
  if !tls_leg && (client_cert.is_some() || client_key.is_some()) {
    return Err(Error::IdentityOnCleartext);
  }
  if client_cert.is_some() != client_key.is_some() {
    return Err(Error::CertKeyPair);
  }
  Ok(SmtpTls {
    root_cert,
    client_cert,
    client_key,
  })
}

impl SmtpScope {
  #[cfg(test)]
  fn from_strings(fake: &str, real: &str) -> Result<Self> {
    Self::from_strings_with(fake, real, |path, _| Ok(Material::File(path)))
  }

  /// Both legs of an SMTP rule from its two connection strings: the fake
  /// the rule states, the real the secret source resolved.
  ///
  /// # Errors
  ///
  /// Either string is not an `smtp://` or `smtps://` connection string, the
  /// fake string has a query, or the real string's query breaks the law above.
  /// The guest's TLS mode comes from the rule `tls` table, so the fake
  /// string takes no query options.
  fn from_strings_with(
    fake: &str,
    real: &str,
    upstream_material: impl Fn(PathBuf, MaterialAccess) -> Result<Material, Box<arkham_config::Error>>,
  ) -> Result<Self> {
    let downstream = fake.parse::<SmtpUri>()?;
    let upstream = real.parse::<SmtpUri>()?;
    reject_fake_query(&downstream)?;
    let upstream_tls = upstream.tls || upstream.starttls_required;
    let SmtpTls {
      root_cert,
      client_cert,
      client_key,
    } = smtp_tls(upstream_tls, &upstream)?;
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

/// One SMTP rule, parsed: its label for hits and both legs.
#[derive(Debug)]
pub(crate) struct SmtpRoute {
  /// Rule label, for hits.
  pub(crate) label: String,
  /// Both legs.
  pub(crate) scope: SmtpScope,
}

impl SmtpRoute {
  /// Parse one claimed rule: the scope from its two strings, the guest-leg
  /// mode from its `tls` table keyed by its env name.
  ///
  /// # Errors
  ///
  /// Returns an error when either string fails the law above, or when a
  /// `tls` row states what only the real string may state.
  pub(crate) fn parse(rule: &ConnectionRule) -> Result<Self> {
    let mut scope = SmtpScope::from_strings_with(rule.fake(), rule.real().expose_secret(), |path, access| {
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
  use secrecy::ExposeSecret as _;
  use strum::IntoEnumIterator as _;

  use super::{SmtpQuery, SmtpRoute, SmtpScope, SmtpUri};
  use crate::fixture::cfg_with_db;
  use crate::{Error, Smtp};

  const USER: &str = "agent%40box.test";
  const USER_TEXT: &str = "agent@box.test";
  const PASS: &str = "real-smtp-pass"; // betterleaks:allow

  fn tls_row(root_cert: Option<PathBuf>) -> HostTlsCfg {
    HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: root_cert.map(Into::into),
      guest_tls_mode: GuestTlsMode::Mtls,
      guest_cert: Some(PathBuf::from("/in/cert.pem")),
      guest_key: Some(PathBuf::from("/in/key.pem")),
    }
  }

  fn mtls_on(cfg: &mut AppConfig) {
    let mut tls = BTreeMap::new();
    tls.insert("DATABASE_URL".to_string(), tls_row(None));
    cfg.rules.get_mut("t").unwrap().tls = tls;
  }

  /// The one rule, claimed by config the way serve resolves it, then parsed here.
  fn route(cfg: &AppConfig) -> crate::Result<SmtpRoute> {
    let resolved = resolve(cfg, Smtp.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let [rule] = resolved.connections.as_slice() else {
      panic!("one claimed rule, got {:?}", resolved.connections);
    };
    SmtpRoute::parse(rule)
  }

  fn scope(fake: &str, real: &str) -> SmtpScope {
    route(&cfg_with_db(fake, real)).unwrap().scope
  }

  fn rejected(fake: &str, real: &str) -> String {
    route(&cfg_with_db(fake, real)).unwrap_err().to_string()
  }

  #[test]
  fn a_rule_covers_its_fake_host_and_port() {
    let route = route(&cfg_with_db(
      "smtp://agent%40demo.test:fake@mail.internal:587",                   // betterleaks:allow
      "smtp://agent%40demo.test:real@mail.internal:587?starttls=required", // betterleaks:allow
    ))
    .unwrap();
    assert!(route.covers(Some("mail.internal"), 587));
    assert!(route.covers(None, 587), "port alone routes");
    assert!(!route.covers(Some("mail.internal"), 25));
    assert!(!route.covers(Some("other.internal"), 587));
    assert_eq!(route.label, "t");
    assert_eq!(route.scope.downstream.user, "agent@demo.test");
    assert!(!route.scope.is_downstream_tls);
    assert!(!route.scope.is_upstream_tls);
  }

  #[test]
  fn userinfo_is_percent_decoded() {
    let encoded = scope(
      "smtp://agent%40demo.test:p%40ss@mail.internal:587", // betterleaks:allow
      "smtp://agent%40demo.test:re%61l@mail.internal:587", // betterleaks:allow
    );
    assert_eq!(encoded.downstream.user, "agent@demo.test");
    assert_eq!(encoded.downstream.password.expose_secret(), "p@ss");
    assert_eq!(encoded.upstream.password.expose_secret(), "real");
    // A `%` that is not two hex digits stays literal. Invalid UTF-8 fails.
    let literal = scope(
      "smtp://agent%zz:fake@mail.internal:587", // betterleaks:allow
      "smtp://agent:real@mail.internal:587",    // betterleaks:allow
    );
    assert_eq!(literal.downstream.user, "agent%zz");
    let err = rejected(
      "smtp://agent%FF:fake@mail.internal:587", // betterleaks:allow
      "smtp://agent:real@mail.internal:587",    // betterleaks:allow
    );
    assert!(err.contains("UTF-8"), "{err}");
  }

  #[test]
  fn default_ports_follow_the_scheme() {
    let scope = scope(
      "smtp://agent:fake@mail.internal",                     // betterleaks:allow
      "smtps://agent:real@mail.internal?sslrootcert=system", // betterleaks:allow
    );
    assert_eq!(scope.downstream.port, 587);
    assert_eq!(scope.upstream.port, 465);
    assert!(!scope.is_downstream_tls);
    assert!(scope.is_upstream_tls);
    assert_eq!(scope.root_cert, Some(RootCert::System));
  }

  #[test]
  fn resend_ports_keep_the_scheme_transport() {
    // 25, 465, 587, 2465, and 2587 are the ports Resend publishes. 2465 is
    // implicit TLS and 2587 is STARTTLS only because the string says so:
    // an explicit port is never rewritten, and it does not pick the scheme.
    let cases = [
      ("smtp", "", 25, false),
      ("smtp", "?starttls=required", 587, false),
      ("smtps", "", 465, true),
      ("smtps", "", 2465, true),
      ("smtp", "?starttls=required", 2587, false),
    ];
    for (scheme, query, port, tls) in cases {
      let scope = scope(
        &format!("{scheme}://agent:fake@mail.internal:{port}"),        // betterleaks:allow
        &format!("{scheme}://agent:real@mail.internal:{port}{query}"), // betterleaks:allow
      );
      assert_eq!((scope.downstream.port, scope.upstream.port), (port, port));
      assert_eq!((scope.is_downstream_tls, scope.is_upstream_tls), (tls, tls), "{port}");
    }
  }

  #[test]
  fn strings_need_user_and_password() {
    let err = rejected("smtp://mail.internal:587", "smtp://agent:real@mail.internal:587"); // betterleaks:allow
    assert!(err.contains("the user is required"), "{err}");
    let err = rejected("smtp://agent:fake@mail.internal:587", "smtp://agent@mail.internal:587"); // betterleaks:allow
    assert!(err.contains("the password is required"), "{err}");
  }

  #[test]
  fn trust_belongs_on_a_tls_leg() {
    let scope = scope(
      "smtp://agent:fake@mail.internal:587", // betterleaks:allow
      "smtp://agent:real@mail.internal:587?starttls=required&sslrootcert=/ca.pem&sslcert=/c.pem&sslkey=/c.key", // betterleaks:allow
    );
    assert_eq!(scope.root_cert, Some(RootCert::Source(Material::File(PathBuf::from("/ca.pem")))));
    assert_eq!(scope.client_cert, Some(Material::File(PathBuf::from("/c.pem"))));
    assert_eq!(scope.client_key, Some(Material::File(PathBuf::from("/c.key"))));
  }

  #[test]
  fn guest_mtls_comes_from_the_rule_table() {
    for (fake, real, downstream_tls) in [
      (
        "smtp://agent:arkham_fake_smtp_pass@mail.internal:587",     // betterleaks:allow
        "smtps://agent:arkham_real_smtp_pass_01@mail.internal:465", // betterleaks:allow
        false,
      ),
      (
        "smtp://agent:arkham_fake_smtp_pass@mail.internal:587", // betterleaks:allow
        "smtp://agent:arkham_real_smtp_pass_01@mail.internal:587?starttls=required", // betterleaks:allow
        false,
      ),
      (
        "smtps://agent:arkham_fake_smtp_pass@mail.internal:465",    // betterleaks:allow
        "smtps://agent:arkham_real_smtp_pass_01@mail.internal:465", // betterleaks:allow
        true,
      ),
    ] {
      let mut cfg = cfg_with_db(fake, real);
      mtls_on(&mut cfg);
      let scope = route(&cfg).expect("mtls loads").scope;
      assert_eq!(scope.guest_tls, GuestTlsMode::Mtls);
      assert_eq!(scope.is_downstream_tls, downstream_tls);
    }
  }

  #[test]
  fn rule_table_states_no_upstream_trust() {
    let mut cfg = cfg_with_db(
      "smtps://agent:fake@mail.internal:465", // betterleaks:allow
      "smtps://agent:real@mail.internal:465", // betterleaks:allow
    );
    let mut tls = BTreeMap::new();
    tls.insert("DATABASE_URL".to_string(), tls_row(Some(PathBuf::from("/ca.pem"))));
    cfg.rules.get_mut("t").unwrap().tls = tls;
    assert!(matches!(route(&cfg), Err(Error::Trust)));
  }

  #[test]
  fn errors_name_the_problem_and_hide_userinfo() {
    let parsed = [
      (format!("smtp://{USER}:{PASS}@mail.internal:587/inbox"), "no path"),
      (format!("smtp://{USER}:{PASS}@mail.internal:587?starttls=maybe"), "starttls"),
      (format!("smtp://{USER}:{PASS}@mail.internal:587?starttls=opportunistic"), "required"),
      (format!("smtps://{USER}:{PASS}@mail.internal:465?starttls=required"), "already TLS"),
      (format!("http://{USER}:{PASS}@mail.internal"), "expected smtp://"),
      (format!("smtp://{USER}@mail.internal:587"), "the password is required"),
      (format!("smtp://:{PASS}@mail.internal:587"), "the user is required"),
      (format!("smtp://{USER}:%FF@mail.internal:587"), "the password is not valid UTF-8"), // betterleaks:allow
    ];
    for (entry, problem) in parsed {
      let err = entry.parse::<SmtpUri>().expect_err("rejected string");
      assert_hides(&entry, &err.to_string(), problem);
    }
    let fake = format!("smtp://{USER}:{PASS}@mail.internal:587");
    let queried = [
      (format!("smtp://{USER}:{PASS}@mail.internal:25?sslrootcert=/ca.pem"), "no TLS state"),
      (
        format!("smtp://{USER}:{PASS}@mail.internal:25?sslcert=/c.pem&sslkey=/c.key"),
        "identity belongs",
      ),
      (format!("smtp://{USER}:{PASS}@mail.internal:587?sslmode=require"), "sslmode"),
      (format!("smtps://{USER}:{PASS}@mail.internal:465?sslcert="), "sslcert needs a path"),
    ];
    for (real, problem) in queried {
      let err = SmtpScope::from_strings(&fake, &real).expect_err("rejected string").to_string();
      assert_hides(&real, &err, problem);
      assert_hides(&fake, &err, problem);
    }
  }

  #[test]
  fn every_real_query_key_is_rejected_on_the_fake_string() {
    let real = format!("smtp://{USER}:{PASS}@mail.internal:587");
    for query in SmtpQuery::iter() {
      assert_eq!(SmtpQuery::parse(query.as_str()), Some(query));
      let key = query.as_str();
      let fake = format!("smtp://{USER}:{PASS}@mail.internal:587?{key}=1");
      let err = SmtpScope::from_strings(&fake, &real).expect_err(key);
      assert!(matches!(err, Error::FakeRealOnly { key: ref got } if got == key), "{key}: {err}");
      let text = err.to_string();
      assert_hides(&fake, &text, key);
      assert!(!text.contains("smtp://"), "{text}");
    }
  }

  #[test]
  fn fake_query_rejects_real_only_and_unknown_options() {
    let real = format!("smtp://{USER}:{PASS}@mail.internal:587");
    let cases = [
      (format!("smtp://{USER}:{PASS}@mail.internal:587?starttls=required"), "starttls"),
      (format!("smtp://{USER}:{PASS}@mail.internal:587?sslmode=require"), "sslmode"),
      (format!("smtp://{USER}:{PASS}@mail.internal:587?sslrootcert=/ca.pem"), "sslrootcert"),
      (format!("smtps://{USER}:{PASS}@mail.internal:465?sslcert=/c.pem"), "sslcert"),
      (format!("smtp://{USER}:{PASS}@mail.internal:587?foo=1"), "foo"),
    ];
    for (fake, key) in cases {
      let text = SmtpScope::from_strings(&fake, &real).expect_err("fake query").to_string();
      assert_hides(&fake, &text, key);
      assert_hides(&real, &text, key);
      assert!(!text.contains("smtp://"), "{text}");
    }
  }

  fn assert_hides(entry: &str, text: &str, problem: &str) {
    assert!(text.contains(problem), "{text}");
    for secret in [USER, USER_TEXT, PASS, entry] {
      assert!(!text.contains(secret), "{text} contains {secret}");
    }
  }
}
