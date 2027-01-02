//! Transient grant records for authenticated Windows session IPC, not config output.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::material::snapshot::{self, MaterialBytes, MaterialEncoder, MaterialId};
use crate::{Error, FlowKind, Held, HostSshCfg, HostTlsCfg, IfMissing, MaterialAccess, OAuthFlow, Origin, RuleCfg};

use super::resolve::ConnectionMaterials;
use super::{ConnectionRule, Credential, EndpointScope, Grant, GuestTlsMode, HostPat, OperatorMaterialReader, Scheme, SshScope};

/// Encode resolved grants and connection rules under the authenticated operator's identity.
///
/// Material files are read here. The returned plaintext contains credentials and key bytes:
/// send it only over the authenticated pipe, do not log or persist it, and zeroize it after use.
/// This encodes only grants and rules: the caller must handle `ProxyCfg::root_certs`, the
/// component at `ResolvedPlugin::path`, and material paths embedded in protocol URLs separately.
///
/// # Errors
///
/// Returns [`Error::ReadFile`] when material cannot be read or [`Error::GrantSnapshotEncode`]
/// when a field cannot be encoded.
pub fn encode_grant_snapshot(grants: &[Grant], connections: &[ConnectionRule]) -> Result<Vec<u8>, Error> {
  encode_grant_snapshot_with(grants, connections, |path, _| std::fs::read(path))
}

/// Encode grants using the operator's file reader, identifying files the workload must not read.
///
/// Plaintext output must only be used on the authenticated control pipe and zeroized after use.
/// A repeated file is read once with the strongest access policy of all its uses.
///
/// # Errors
///
/// Returns an error if material cannot be read or a field cannot be encoded.
pub fn encode_grant_snapshot_with(
  grants: &[Grant],
  connections: &[ConnectionRule],
  reader: impl FnMut(&Path, MaterialAccess) -> io::Result<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
  let mut materials = MaterialEncoder::default();
  let grants = grants.iter().map(|grant| WireGrant::encode(grant, &mut materials)).collect();
  let connections = connections
    .iter()
    .map(|connection| WireConnection::encode(connection, &mut materials))
    .collect();
  let snapshot = Snapshot {
    grants,
    connections,
    materials: materials.read(reader)?,
  };
  let mut output = Zeroizing::new(Vec::new());
  serde_json::to_writer(&mut *output, &snapshot).map_err(Error::GrantSnapshotEncode)?;
  Ok(std::mem::take(&mut *output))
}

/// Decode a grant snapshot from an authenticated Windows IPC peer without filesystem access.
///
/// Material references resolve only to held bytes. `claimed` is the daemon's enabled protocol
/// schemes. Connection URLs remain opaque until parsed by their owning protocol crate, which
/// requests path-valued TLS material through `reader`. Zeroize `bytes` after use.
///
/// # Errors
///
/// Returns [`Error::GrantSnapshotDecode`] for invalid input, [`Error::GrantSnapshotMaterial`]
/// for invalid material references, or [`Error::GrantSnapshotScheme`] for an unclaimed scheme.
pub fn decode_grant_snapshot(
  bytes: &[u8],
  claimed: &[&'static str],
  reader: &OperatorMaterialReader,
) -> Result<(Vec<Grant>, Vec<ConnectionRule>), Error> {
  let Snapshot {
    grants,
    connections,
    materials,
  } = serde_json::from_slice(bytes).map_err(|error| Error::GrantSnapshotDecode {
    // Serde error text may include unrecognized input, including secret strings.
    line: error.line(),
    column: error.column(),
  })?;
  let materials = MaterialBytes::into_held(materials);
  let grants = grants.into_iter().map(|grant| grant.decode(&materials)).collect::<Result<_, _>>()?;
  let connections = connections
    .into_iter()
    .map(|connection| connection.decode(claimed, &materials, reader.clone()))
    .collect::<Result<_, _>>()?;
  Ok((grants, connections))
}

/// Encode endpoint scopes for the authenticated Windows operator-to-daemon channel.
///
/// # Errors
///
/// Returns an error if any material cannot be read or the scopes cannot be encoded.
pub fn encode_endpoint_snapshot(endpoints: &[EndpointScope]) -> Result<Vec<u8>, Error> {
  let mut materials = MaterialEncoder::default();
  let endpoints = endpoints
    .iter()
    .map(|endpoint| WireEndpoint::encode(endpoint, &mut materials))
    .collect();
  let mut output = Zeroizing::new(Vec::new());
  serde_json::to_writer(
    &mut *output,
    &EndpointSnapshot {
      endpoints,
      materials: materials.read(|path, _| std::fs::read(path))?,
    },
  )
  .map_err(Error::GrantSnapshotEncode)?;
  Ok(std::mem::take(&mut *output))
}

/// Decode endpoint scopes without opening any files.
///
/// # Errors
///
/// Returns an error for malformed input or invalid material references.
pub fn decode_endpoint_snapshot(bytes: &[u8]) -> Result<Vec<EndpointScope>, Error> {
  let EndpointSnapshot { endpoints, materials } = serde_json::from_slice(bytes).map_err(|error| Error::GrantSnapshotDecode {
    line: error.line(),
    column: error.column(),
  })?;
  let materials = MaterialBytes::into_held(materials);
  endpoints.into_iter().map(|endpoint| endpoint.decode(&materials)).collect()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EndpointSnapshot<'src> {
  endpoints: Vec<WireEndpoint<'src>>,
  materials: Vec<MaterialBytes<'src>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot<'src> {
  grants: Vec<WireGrant<'src>>,
  connections: Vec<WireConnection<'src>>,
  materials: Vec<MaterialBytes<'src>>,
}

struct WireSecret<'src>(Cow<'src, SecretString>);

impl Serialize for WireSecret<'_> {
  fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(self.0.expose_secret())
  }
}

impl<'de> Deserialize<'de> for WireSecret<'_> {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    SecretString::deserialize(deserializer).map(|value| Self(Cow::Owned(value)))
  }
}

impl<'src> From<&'src SecretString> for WireSecret<'src> {
  fn from(secret: &'src SecretString) -> Self {
    Self(Cow::Borrowed(secret))
  }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum WireGrant<'src> {
  Token {
    label: Cow<'src, str>,
    fake: Cow<'src, str>,
    value: WireSecret<'src>,
    allow: Vec<WireEndpoint<'src>>,
    pattern: Option<Cow<'src, str>>,
    oauth2: Option<Box<WireOAuth<'src>>>,
  },
  Ssh {
    allow: Vec<WireSsh<'src>>,
  },
}

impl<'src> WireGrant<'src> {
  fn encode(grant: &'src Grant, materials: &mut MaterialEncoder<'src>) -> Self {
    match grant {
      Grant::Token {
        credential: Credential { label, fake, value },
        allow,
        pattern,
        oauth2,
      } => Self::Token {
        label: label.as_str().into(),
        fake: fake.as_str().into(),
        value: value.into(),
        allow: allow.iter().map(|endpoint| WireEndpoint::encode(endpoint, materials)).collect(),
        pattern: pattern.as_deref().map(Cow::Borrowed),
        oauth2: oauth2.as_deref().map(|flow| Box::new(flow.into())),
      },
      Grant::Ssh { allow } => Self::Ssh {
        allow: allow.iter().map(|scope| WireSsh::encode(scope, materials)).collect(),
      },
    }
  }

  fn decode(self, materials: &[Held]) -> Result<Grant, Error> {
    Ok(match self {
      Self::Token {
        label,
        fake,
        value,
        allow,
        pattern,
        oauth2,
      } => Grant::Token {
        credential: Credential {
          label: label.into_owned(),
          fake: fake.into_owned(),
          value: value.0.into_owned(),
        },
        allow: allow
          .into_iter()
          .map(|endpoint| endpoint.decode(materials))
          .collect::<Result<_, _>>()?,
        pattern: pattern.map(Cow::into_owned),
        oauth2: oauth2.map(|flow| Box::new((*flow).into())),
      },
      Self::Ssh { allow } => Grant::Ssh {
        allow: allow.into_iter().map(|scope| scope.decode(materials)).collect::<Result<_, _>>()?,
      },
    })
  }
}

#[derive(Deserialize, Serialize)]
#[serde(remote = "Scheme", rename_all = "snake_case")]
enum WireScheme {
  Http,
  Https,
  Tcp,
  Ssh,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum WireHost<'src> {
  Exact(Cow<'src, str>),
  Wildcard(Cow<'src, str>),
  Any,
}

impl<'src> From<&'src HostPat> for WireHost<'src> {
  fn from(host: &'src HostPat) -> Self {
    match host {
      HostPat::Exact(host) => Self::Exact(host.as_str().into()),
      HostPat::Wildcard(host) => Self::Wildcard(host.as_str().into()),
      HostPat::Any => Self::Any,
    }
  }
}

impl From<WireHost<'_>> for HostPat {
  fn from(host: WireHost<'_>) -> Self {
    match host {
      WireHost::Exact(host) => Self::Exact(host.into_owned()),
      WireHost::Wildcard(host) => Self::Wildcard(host.into_owned()),
      WireHost::Any => Self::Any,
    }
  }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireEndpoint<'src> {
  #[serde(with = "WireScheme")]
  scheme: Scheme,
  host: WireHost<'src>,
  port: u16,
  client_cert: Option<MaterialId>,
  client_key: Option<MaterialId>,
  root_cert: Option<MaterialId>,
  guest_tls: GuestTlsMode,
}

impl<'src> WireEndpoint<'src> {
  fn encode(endpoint: &'src EndpointScope, materials: &mut MaterialEncoder<'src>) -> Self {
    let EndpointScope {
      scheme,
      host,
      port,
      client_cert,
      client_key,
      root_cert,
      guest_tls,
    } = endpoint;
    Self {
      scheme: *scheme,
      host: host.into(),
      port: *port,
      client_cert: materials.optional(client_cert.as_ref(), MaterialAccess::Public),
      client_key: materials.optional(client_key.as_ref(), MaterialAccess::Private),
      root_cert: materials.optional(root_cert.as_ref(), MaterialAccess::Public),
      guest_tls: *guest_tls,
    }
  }

  fn decode(self, materials: &[Held]) -> Result<EndpointScope, Error> {
    Ok(EndpointScope {
      scheme: self.scheme,
      host: self.host.into(),
      port: self.port,
      client_cert: snapshot::optional(self.client_cert, materials)?,
      client_key: snapshot::optional(self.client_key, materials)?,
      root_cert: snapshot::optional(self.root_cert, materials)?,
      guest_tls: self.guest_tls,
    })
  }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireSsh<'src> {
  host: WireHost<'src>,
  port: u16,
  identity: MaterialId,
  guest_key: MaterialId,
}

impl<'src> WireSsh<'src> {
  fn encode(scope: &'src SshScope, materials: &mut MaterialEncoder<'src>) -> Self {
    let SshScope {
      host,
      port,
      identity,
      guest_key,
    } = scope;
    Self {
      host: host.into(),
      port: *port,
      identity: materials.add(identity, MaterialAccess::Private),
      guest_key: materials.add(guest_key, MaterialAccess::Public),
    }
  }

  fn decode(self, materials: &[Held]) -> Result<SshScope, Error> {
    Ok(SshScope {
      host: self.host.into(),
      port: self.port,
      identity: self.identity.resolve(materials)?,
      guest_key: self.guest_key.resolve(materials)?,
    })
  }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireConnection<'src> {
  label: Cow<'src, str>,
  scheme: Cow<'src, str>,
  fake: WireSecret<'src>,
  real: WireSecret<'src>,
  env: Cow<'src, str>,
  generated: bool,
  fnox_key: Option<Cow<'src, str>>,
  allow: Cow<'src, [String]>,
  pattern: Option<Cow<'src, str>>,
  oauth2: Option<WireOAuth<'src>>,
  registry: Option<bool>,
  if_missing: IfMissing,
  tls: BTreeMap<Cow<'src, str>, WireRuleTls<'src>>,
  ssh: BTreeMap<Cow<'src, str>, WireRuleSsh>,
  origin: WireOrigin<'src>,
}

impl<'src> WireConnection<'src> {
  fn encode(connection: &'src ConnectionRule, materials: &mut MaterialEncoder<'src>) -> Self {
    let ConnectionRule {
      label,
      scheme,
      fake,
      real,
      rule,
      ..
    } = connection;
    let RuleCfg {
      env,
      generated,
      fnox_key,
      allow,
      pattern,
      oauth2,
      registry,
      if_missing,
      tls,
      ssh,
      origin,
      ..
    } = rule;
    Self {
      label: label.as_str().into(),
      scheme: (*scheme).into(),
      fake: fake.into(),
      real: real.into(),
      env: env.as_str().into(),
      generated: *generated,
      fnox_key: fnox_key.as_deref().map(Cow::Borrowed),
      allow: Cow::Borrowed(allow),
      pattern: pattern.as_deref().map(Cow::Borrowed),
      oauth2: oauth2.as_ref().map(WireOAuth::from),
      registry: *registry,
      if_missing: *if_missing,
      tls: tls
        .iter()
        .map(|(entry, row)| (entry.as_str().into(), WireRuleTls::encode(row, materials)))
        .collect(),
      ssh: ssh
        .iter()
        .map(|(entry, row)| (entry.as_str().into(), WireRuleSsh::encode(row, materials)))
        .collect(),
      origin: origin.into(),
    }
  }

  fn decode(self, claimed: &[&'static str], materials: &[Held], reader: OperatorMaterialReader) -> Result<ConnectionRule, Error> {
    let fake = self.fake.0.into_owned();
    let real = self.real.0.into_owned();
    let rule = RuleCfg {
      env: self.env.into_owned(),
      value: Some(fake.clone()),
      real: Some(real.clone()),
      generated: self.generated,
      fnox_key: self.fnox_key.map(Cow::into_owned),
      allow: self.allow.into_owned(),
      pattern: self.pattern.map(Cow::into_owned),
      oauth2: self.oauth2.map(Into::into),
      registry: self.registry,
      if_missing: self.if_missing,
      tls: self
        .tls
        .into_iter()
        .map(|(entry, row)| Ok((entry.into_owned(), row.decode(materials)?)))
        .collect::<Result<_, Error>>()?,
      ssh: self
        .ssh
        .into_iter()
        .map(|(entry, row)| Ok((entry.into_owned(), row.decode(materials)?)))
        .collect::<Result<_, Error>>()?,
      origin: self.origin.into(),
    };
    let scheme = rule
      .claimed_scheme(claimed)
      .filter(|scheme| *scheme == self.scheme.as_ref())
      .ok_or(Error::GrantSnapshotScheme)?;
    Ok(ConnectionRule {
      label: self.label.into_owned(),
      scheme,
      fake,
      real,
      rule,
      materials: ConnectionMaterials::Operator(reader),
    })
  }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireRuleTls<'src> {
  client_cert: Option<MaterialId>,
  client_key: Option<MaterialId>,
  root_cert: Option<MaterialId>,
  guest_tls_mode: GuestTlsMode,
  guest_cert: Option<Cow<'src, Path>>,
  guest_key: Option<Cow<'src, Path>>,
}

impl<'src> WireRuleTls<'src> {
  fn encode(row: &'src HostTlsCfg, materials: &mut MaterialEncoder<'src>) -> Self {
    let HostTlsCfg {
      client_cert,
      client_key,
      root_cert,
      guest_tls_mode,
      guest_cert,
      guest_key,
    } = row;
    Self {
      client_cert: materials.optional(client_cert.as_ref(), MaterialAccess::Public),
      client_key: materials.optional(client_key.as_ref(), MaterialAccess::Private),
      root_cert: materials.optional(root_cert.as_ref(), MaterialAccess::Public),
      guest_tls_mode: *guest_tls_mode,
      guest_cert: guest_cert.as_deref().map(Cow::Borrowed),
      guest_key: guest_key.as_deref().map(Cow::Borrowed),
    }
  }

  fn decode(self, materials: &[Held]) -> Result<HostTlsCfg, Error> {
    Ok(HostTlsCfg {
      client_cert: snapshot::optional(self.client_cert, materials)?,
      client_key: snapshot::optional(self.client_key, materials)?,
      root_cert: snapshot::optional(self.root_cert, materials)?,
      guest_tls_mode: self.guest_tls_mode,
      guest_cert: self.guest_cert.map(Cow::into_owned),
      guest_key: self.guest_key.map(Cow::into_owned),
    })
  }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireRuleSsh {
  identity: Option<MaterialId>,
  guest_key: Option<MaterialId>,
}

impl WireRuleSsh {
  fn encode<'src>(row: &'src HostSshCfg, materials: &mut MaterialEncoder<'src>) -> Self {
    let HostSshCfg { identity, guest_key } = row;
    Self {
      identity: materials.optional(identity.as_ref(), MaterialAccess::Private),
      guest_key: materials.optional(guest_key.as_ref(), MaterialAccess::Public),
    }
  }

  fn decode(self, materials: &[Held]) -> Result<HostSshCfg, Error> {
    Ok(HostSshCfg {
      identity: snapshot::optional(self.identity, materials)?,
      guest_key: snapshot::optional(self.guest_key, materials)?,
    })
  }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum WireOrigin<'src> {
  Unassigned,
  Declared {
    file: Cow<'src, Path>,
    loaded_by: Cow<'src, [PathBuf]>,
  },
}

impl<'src> From<&'src Origin> for WireOrigin<'src> {
  fn from(origin: &'src Origin) -> Self {
    match origin {
      Origin::Unassigned => Self::Unassigned,
      Origin::Declared { file, loaded_by } => Self::Declared {
        file: Cow::Borrowed(file.as_path()),
        loaded_by: Cow::Borrowed(loaded_by),
      },
    }
  }
}

impl From<WireOrigin<'_>> for Origin {
  fn from(origin: WireOrigin<'_>) -> Self {
    match origin {
      WireOrigin::Unassigned => Self::Unassigned,
      WireOrigin::Declared { file, loaded_by } => Self::Declared {
        file: file.into_owned(),
        loaded_by: loaded_by.into_owned(),
      },
    }
  }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireOAuth<'src> {
  flow: FlowKind,
  token_url: Cow<'src, str>,
  authorize_url: Option<Cow<'src, str>>,
  refresh_url: Option<Cow<'src, str>>,
  rotates_refresh: bool,
  token_fields: Cow<'src, [String]>,
  client_id: Option<Cow<'src, str>>,
  client_secret: Option<Cow<'src, str>>,
  access_key: Option<Cow<'src, str>>,
  refresh_key: Option<Cow<'src, str>>,
  env: Option<Cow<'src, str>>,
}

impl<'src> From<&'src OAuthFlow> for WireOAuth<'src> {
  fn from(flow: &'src OAuthFlow) -> Self {
    let OAuthFlow {
      flow,
      token_url,
      authorize_url,
      refresh_url,
      rotates_refresh,
      token_fields,
      client_id,
      client_secret,
      access_key,
      refresh_key,
      env,
    } = flow;
    Self {
      flow: *flow,
      token_url: token_url.as_str().into(),
      authorize_url: authorize_url.as_deref().map(Cow::Borrowed),
      refresh_url: refresh_url.as_deref().map(Cow::Borrowed),
      rotates_refresh: *rotates_refresh,
      token_fields: Cow::Borrowed(token_fields),
      client_id: client_id.as_deref().map(Cow::Borrowed),
      client_secret: client_secret.as_deref().map(Cow::Borrowed),
      access_key: access_key.as_deref().map(Cow::Borrowed),
      refresh_key: refresh_key.as_deref().map(Cow::Borrowed),
      env: env.as_deref().map(Cow::Borrowed),
    }
  }
}

impl From<WireOAuth<'_>> for OAuthFlow {
  fn from(flow: WireOAuth<'_>) -> Self {
    Self {
      flow: flow.flow,
      token_url: flow.token_url.into_owned(),
      authorize_url: flow.authorize_url.map(Cow::into_owned),
      refresh_url: flow.refresh_url.map(Cow::into_owned),
      rotates_refresh: flow.rotates_refresh,
      token_fields: flow.token_fields.into_owned(),
      client_id: flow.client_id.map(Cow::into_owned),
      client_secret: flow.client_secret.map(Cow::into_owned),
      access_key: flow.access_key.map(Cow::into_owned),
      refresh_key: flow.refresh_key.map(Cow::into_owned),
      env: flow.env.map(Cow::into_owned),
    }
  }
}
