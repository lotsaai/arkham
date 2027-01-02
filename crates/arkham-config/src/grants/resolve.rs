use std::path::PathBuf;
#[cfg(any(windows, test))]
use std::{fmt, io, path::Path, sync::Arc};

use secrecy::{ExposeSecret as _, SecretString};

use crate::config::{AppConfig, DEFAULT_PATTERN, ProxyCfg, RuleCfg};
use crate::error::Error;
#[cfg(any(windows, test))]
use crate::material::Held;
use crate::material::{Material, MaterialAccess};
use crate::plugins::{ResolvedPlugin, resolve_plugins};
use crate::registry::OAuthFlow;
use crate::sandboxes::SandboxDecoys;

use super::scope::{Credential, EndpointScope, GuestTlsMode, HostPat, Scheme, SshScope, connection_entry};

/// One secret and the endpoints it may be presented at. A rule is one kind,
/// so the variants carry only the fields their kind can use.
#[derive(Debug, Clone)]
pub enum Grant {
  /// Bearer-style secret for HTTP or raw TCP endpoints.
  Token {
    /// The real secret and its decoy.
    credential: Credential,
    /// Parsed endpoint entries.
    allow: Vec<EndpointScope>,
    /// Decoy template this grant's decoys render from.
    pattern: Option<String>,
    /// `OAuth2` token-issuer flow, when this grant's rule declares one.
    oauth2: Option<Box<OAuthFlow>>,
  },
  /// One SSH identity mapping: the guest presents the decoy key, arkham
  /// presents the real key upstream. No wire substitution, so no credential.
  Ssh {
    /// Parsed ssh entries, each carrying its key material.
    allow: Vec<SshScope>,
  },
}

impl Grant {
  /// The secret this grant swaps, when the kind swaps one on the wire. SSH
  /// grants swap keys at the protocol layer instead, so they carry none.
  #[must_use]
  pub fn credential(&self) -> Option<&Credential> {
    match self {
      Grant::Token { credential, .. } => Some(credential),
      Grant::Ssh { .. } => None,
    }
  }

  /// Grant-level match for a concrete request: scheme + port + host.
  #[must_use]
  pub fn matches(&self, scheme: Scheme, host: &str, port: u16) -> bool {
    match self {
      Grant::Token { allow, .. } => allow.iter().any(|entry| endpoint_match(entry, scheme, host, port)),
      Grant::Ssh { allow } => allow.iter().any(|entry| ssh_match(entry, scheme, host, port)),
    }
  }

  /// Endpoint entry of `scheme` covering a destination. `host` None matches
  /// any host on the port, which is all a transparent capture knows before
  /// the identity is read.
  #[must_use]
  pub fn endpoint(&self, scheme: Scheme, host: Option<&str>, port: u16) -> Option<&EndpointScope> {
    let Grant::Token { allow, .. } = self else {
      return None;
    };
    allow
      .iter()
      .find(|entry| entry.scheme == scheme && entry.port == port && host.is_none_or(|host| entry.host.matches(host)))
  }
}

/// Downstream `(host, port)` cover. `host` none matches any host on the port.
#[must_use]
pub fn downstream_covers(downstream_host: &str, downstream_port: u16, host: Option<&str>, port: u16) -> bool {
  downstream_port == port && host.is_none_or(|host| downstream_host.eq_ignore_ascii_case(host))
}

/// Why a rule `tls` row cannot state the guest leg.
#[derive(Debug)]
pub enum TlsRow {
  /// The row key is not the rule's env name.
  Mismatch {
    /// The row key.
    key: String,
    /// The rule's env name.
    env: String,
  },
  /// The row names a client certificate or key.
  Identity,
  /// The row names a root certificate.
  Trust,
}

/// Guest TLS mode from the rule table. The last matching row wins.
///
/// # Errors
///
/// Returns a row that names the wrong env, a client identity, or a root.
pub fn apply_guest_tls(rule: &RuleCfg) -> Result<GuestTlsMode, TlsRow> {
  let mut mode = GuestTlsMode::default();
  for (key, tls) in &rule.tls {
    if key != &rule.env {
      return Err(TlsRow::Mismatch {
        key: key.clone(),
        env: rule.env.clone(),
      });
    }
    if tls.client_cert.is_some() || tls.client_key.is_some() {
      return Err(TlsRow::Identity);
    }
    if tls.root_cert.is_some() {
      return Err(TlsRow::Trust);
    }
    mode = tls.guest_tls_mode;
  }
  Ok(mode)
}

fn endpoint_match(entry: &EndpointScope, scheme: Scheme, host: &str, port: u16) -> bool {
  entry.scheme == scheme && host_port_match(&entry.host, entry.port, host, port)
}

fn ssh_match(entry: &SshScope, scheme: Scheme, host: &str, port: u16) -> bool {
  scheme == Scheme::Ssh && entry.port == port && entry.host.matches(host)
}

fn host_port_match(pat: &HostPat, entry_port: u16, host: &str, port: u16) -> bool {
  entry_port == port && pat.matches(host)
}

/// Resolved proxy config: listener settings plus parsed grants.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
  /// Proxy listener settings.
  pub proxy: ProxyCfg,
  /// Parsed per-secret grants.
  pub grants: Vec<Grant>,
  /// Connection-string rules protocol crates claim, unparsed.
  pub connections: Vec<ConnectionRule>,
  /// Parsed plugin grants.
  pub plugins: Vec<ResolvedPlugin>,
}

/// A connection-string rule whose scheme a protocol crate claims. It passes
/// through unparsed; the claiming crate parses it into its own config.
#[derive(Debug, Clone)]
pub struct ConnectionRule {
  pub(super) label: String,
  pub(super) scheme: &'static str,
  pub(super) fake: SecretString,
  pub(super) real: SecretString,
  pub(super) rule: RuleCfg,
  pub(super) materials: ConnectionMaterials,
}

#[derive(Debug, Clone)]
pub(super) enum ConnectionMaterials {
  Local,
  #[cfg(any(windows, test))]
  Operator(OperatorMaterialReader),
}

/// A connection-rule material reader backed by the authenticated builder.
///
/// The daemon gives it paths chosen by the owning protocol's parser. The
/// operator must open them with its own access rights and return held bytes
/// under names unique across live proxy project snapshots, protecting files
/// the protocol identifies as private.
#[cfg(any(windows, test))]
#[derive(Clone)]
pub struct OperatorMaterialReader(Arc<ReadOperatorMaterial>);

#[cfg(any(windows, test))]
type ReadOperatorMaterial = dyn Fn(&Path, MaterialAccess) -> io::Result<Held> + Send + Sync;

#[cfg(any(windows, test))]
impl fmt::Debug for OperatorMaterialReader {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("OperatorMaterialReader").finish_non_exhaustive()
  }
}

#[cfg(any(windows, test))]
impl OperatorMaterialReader {
  /// Bind file reads to this session's authenticated operator.
  #[must_use]
  pub fn new(read: impl Fn(&Path, MaterialAccess) -> io::Result<Held> + Send + Sync + 'static) -> Self {
    Self(Arc::new(read))
  }
}

impl ConnectionRule {
  /// Rule label.
  #[must_use]
  pub fn label(&self) -> &str {
    &self.label
  }

  /// The claimed scheme the fake string states.
  #[must_use]
  pub fn scheme(&self) -> &'static str {
    self.scheme
  }

  /// The fake connection string the rule states.
  #[must_use]
  pub fn fake(&self) -> &str {
    self.fake.expose_secret()
  }

  /// The real connection string the secret source resolved.
  #[must_use]
  pub fn real(&self) -> &SecretString {
    &self.real
  }

  /// Resolve a TLS material path identified by the protocol parser.
  ///
  /// A local proxy keeps its usual file reference. A Windows daemon receiving
  /// a builder snapshot can only use bytes returned by that operator.
  ///
  /// # Errors
  ///
  /// Returns an error if the operator cannot open or read the referenced file.
  pub fn upstream_material(&self, path: PathBuf, access: MaterialAccess) -> Result<Material, Box<Error>> {
    match (&self.materials, access) {
      (ConnectionMaterials::Local, _) => Ok(Material::File(path)),
      #[cfg(any(windows, test))]
      (ConnectionMaterials::Operator(reader), access) => (reader.0)(&path, access)
        .map(Material::Held)
        .map_err(|source| Box::new(Error::ReadFile { path, source })),
    }
  }

  /// The rule, for its env name and `tls` table.
  #[must_use]
  pub fn rule(&self) -> &RuleCfg {
    &self.rule
  }
}

/// Parse every rule's `allow` entries into grants, and pass through the
/// connection-string rules a protocol crate claims. A rule's entries must
/// all be one kind; the kind comes from their schemes, and the grant carries
/// only that kind's fields. A token rule with no entries becomes a grant no
/// endpoint matches: its value is only redacted from responses. `claimed`
/// lists the schemes of the protocol crates the binary serves. A token
/// grant's decoy comes from `decoys`.
///
/// # Errors
///
/// Returns an error when an `allow` entry is not a valid URI grant, or when
/// one rule mixes endpoint and database entries, or when a token rule’s origin is invalid.
pub fn resolve(cfg: &AppConfig, claimed: &[&'static str], decoys: &mut SandboxDecoys) -> Result<ResolvedConfig, Error> {
  let mut collector = GrantCollector {
    claimed,
    decoys,
    grants: Vec::new(),
    connections: Vec::new(),
  };
  for (label, rule) in &cfg.rules {
    collector.collect(label, rule)?;
  }
  Ok(ResolvedConfig {
    proxy: cfg.proxy.clone(),
    grants: collector.grants,
    connections: collector.connections,
    plugins: resolve_plugins(cfg)?,
  })
}

/// One rule table's grants, collected kind by kind. Each method owns one
/// rule kind's validation and grant shape; a warn-and-skip outcome stays a
/// plain `Ok(())` so the entrypoint remains a fold over the rule table.
#[derive(Debug)]
struct GrantCollector<'a> {
  /// Schemes protocol crates claim.
  claimed: &'a [&'static str],
  /// Scoped tables for token grants.
  decoys: &'a mut SandboxDecoys,
  grants: Vec<Grant>,
  connections: Vec<ConnectionRule>,
}

impl GrantCollector<'_> {
  /// Fold one rule into the set, dispatching on the rule's kind.
  fn collect(&mut self, label: &str, rule: &RuleCfg) -> Result<(), Error> {
    if let Some(scheme) = rule.claimed_scheme(self.claimed) {
      return self.claimed_connection(label, rule, scheme);
    }
    let parsed = self.parse_entries(label, rule)?;
    if parsed.is_empty() {
      return self.token(label, rule, parsed);
    }
    // An ssh table that cannot apply — the rule's entries are not ssh —
    // would vanish silently; that is a misspecified rule, fail closed.
    if !rule.ssh.is_empty() && parsed.first().is_none_or(|(_, scope)| scope.scheme != Scheme::Ssh) {
      return Err(Error::SshMisplaced { label: label.to_string() });
    }
    if parsed.first().is_some_and(|(_, scope)| scope.scheme == Scheme::Ssh) {
      return self.ssh(label, rule, parsed);
    }
    self.token(label, rule, parsed)
  }

  /// The fake and real strings of a connection-string rule. No allow
  /// entries — the connection string is the grant. `None` when the secret
  /// source did not resolve the real string: no grant rather than a rule
  /// that swaps in nothing.
  fn connection_strings<'r>(label: &str, rule: &'r RuleCfg) -> Result<Option<(&'r SecretString, SecretString)>, Error> {
    if !rule.allow.is_empty() {
      return Err(Error::ConnectionStringAllow { label: label.to_string() });
    }
    let Some(real) = rule.real.clone() else {
      tracing::warn!(label, env = %rule.env, "rule has no resolved real connection string; no grant");
      return Ok(None);
    };
    let Some(fake) = rule.value.as_ref() else {
      return Err(Error::ConnectionStringValueMissing { label: label.to_string() });
    };
    Ok(Some((fake, real)))
  }

  /// Connection-string rule whose scheme a protocol crate claims: it passes
  /// through unparsed, and that crate parses it into its own config.
  fn claimed_connection(&mut self, label: &str, rule: &RuleCfg, scheme: &'static str) -> Result<(), Error> {
    let Some((fake, real)) = Self::connection_strings(label, rule)? else {
      return Ok(());
    };
    self.connections.push(ConnectionRule {
      label: label.to_string(),
      scheme,
      fake: fake.clone(),
      real,
      rule: rule.clone(),
      materials: ConnectionMaterials::Local,
    });
    Ok(())
  }

  /// Parse a rule's `allow` entries with their `tls` overlay applied, and
  /// reject `tls` rows no entry claims.
  fn parse_entries(&self, label: &str, rule: &RuleCfg) -> Result<Vec<(String, EndpointScope)>, Error> {
    let mut parsed = Vec::with_capacity(rule.allow.len());
    for entry in &rule.allow {
      // A scheme a protocol crate claims states a connection string, never an entry.
      let claimed = entry
        .split_once("://")
        .is_some_and(|(scheme, _)| self.claimed.iter().any(|claimed| claimed.eq_ignore_ascii_case(scheme)));
      let entry_scope = if claimed {
        Err(connection_entry(entry))
      } else {
        entry.parse::<EndpointScope>()
      };
      let mut scope = entry_scope.map_err(|err| Error::BadAllow {
        label: label.to_string(),
        entry: entry.clone(),
        detail: err,
      })?;
      // Identity comes from the entry; arkham's own TLS configuration comes
      // from the rule's `tls` table, keyed by the entry itself. SSH entries
      // pin their trust instead, so a `tls` row on one is a config error.
      if let Some(tls) = rule.tls.get(entry) {
        if scope.scheme == Scheme::Ssh {
          return Err(Error::SshTls {
            label: label.to_string(),
            entry: entry.clone(),
          });
        }
        if tls.client_cert.is_some() != tls.client_key.is_some() {
          return Err(Error::CertKeyPair {
            label: label.to_string(),
            entry: entry.clone(),
          });
        }
        scope.client_cert.clone_from(&tls.client_cert);
        scope.client_key.clone_from(&tls.client_key);
        scope.root_cert.clone_from(&tls.root_cert);
        scope.guest_tls = tls.guest_tls_mode;
      }
      parsed.push((entry.clone(), scope));
    }
    for key in rule.tls.keys() {
      if !rule.allow.iter().any(|entry| entry == key) {
        return Err(Error::TlsUnknownEntry {
          label: label.to_string(),
          key: key.clone(),
        });
      }
    }
    Ok(parsed)
  }

  /// SSH rule: every entry ssh, key material from the `ssh` table, and no
  /// credential to resolve — the swap happens at the protocol layer.
  fn ssh(&mut self, label: &str, rule: &RuleCfg, parsed: Vec<(String, EndpointScope)>) -> Result<(), Error> {
    if parsed.iter().any(|(_, scope)| scope.scheme != Scheme::Ssh) {
      return Err(Error::SshMixedSchemes { label: label.to_string() });
    }
    if rule.value.is_some() {
      return Err(Error::SshValue { label: label.to_string() });
    }
    for key in rule.ssh.keys() {
      if !rule.allow.iter().any(|entry| entry == key) {
        return Err(Error::SshUnknownEntry {
          label: label.to_string(),
          key: key.clone(),
        });
      }
    }
    let mut allow = Vec::with_capacity(parsed.len());
    for (entry, scope) in parsed {
      let Some(ssh) = rule.ssh.get(&entry) else {
        return Err(Error::SshIdentity {
          label: label.to_string(),
          entry,
          detail: "no ssh config for this entry".to_string(),
        });
      };
      let identity = ssh.identity.clone().ok_or_else(|| Error::SshIdentity {
        label: label.to_string(),
        entry: entry.clone(),
        detail: "identity is required".to_string(),
      })?;
      let guest_key = ssh.guest_key.clone().ok_or_else(|| Error::SshIdentity {
        label: label.to_string(),
        entry: entry.clone(),
        detail: "guest_key is required".to_string(),
      })?;
      allow.push(SshScope {
        host: scope.host,
        port: scope.port,
        identity,
        guest_key,
      });
    }
    self.grants.push(Grant::Ssh { allow });
    Ok(())
  }

  /// Token rule: `allow` names the hosts and `value` is the real secret.
  fn token(&mut self, label: &str, rule: &RuleCfg, parsed: Vec<(String, EndpointScope)>) -> Result<(), Error> {
    let Some(value) = rule.value.clone() else {
      // `secrets::resolve` fills this before `serve`; a caller that skips
      // resolution gets no grant rather than a rule that swaps in nothing.
      tracing::warn!(label, env = %rule.env, "rule has no resolved value; no grant");
      return Ok(());
    };
    let allow: Vec<EndpointScope> = parsed.into_iter().map(|(_, scope)| scope).collect();
    // The decoy has the real value's length, so a swap never changes the
    // length of what carries it.
    let template = rule
      .pattern
      .as_deref()
      .filter(|pattern| !pattern.is_empty())
      .unwrap_or(DEFAULT_PATTERN);
    let fake = self
      .decoys
      .table(&rule.origin)?
      .decoy(&rule.env, template, Some(value.expose_secret().len()));
    self.grants.push(Grant::Token {
      credential: Credential {
        label: label.to_string(),
        fake,
        value,
      },
      allow,
      pattern: rule.pattern.clone(),
      oauth2: rule.oauth2.clone().map(|mut flow| {
        flow.env = Some(rule.env.clone());
        Box::new(flow)
      }),
    });
    Ok(())
  }
}

/// Scheme + port + host all match, over raw parsed endpoint entries.
/// Plugins match this way.
#[must_use]
pub fn uri_match(allow: &[EndpointScope], scheme: Scheme, host: &str, port: u16) -> bool {
  allow.iter().any(|entry| endpoint_match(entry, scheme, host, port))
}
