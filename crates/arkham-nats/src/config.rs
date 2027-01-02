//! NATS connection-string config: both legs of one rule's mapping, and the
//! credential kinds the context adapter mints decoys for.
//!
//! `nats://` and `tls://` are the two spellings official NATS clients
//! accept. A `nats://` real string is a cleartext upstream, and CONNECT
//! swaps the real credential the same way it does on TLS. A `tls://` real
//! string is a TLS upstream: the server sends one cleartext INFO line and
//! the client upgrades before CONNECT, or with `handshake_first=true` both
//! legs do TLS before any protocol byte.

use std::path::PathBuf;
use std::str::FromStr;

use arkham_config::{ConnectionRule, Decoys, GuestTlsMode, Material, MaterialAccess, RootCert, TlsRow, apply_guest_tls};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use strum::{EnumIter, IntoEnumIterator as _, IntoStaticStr};
use url::Url;

use crate::{Error, Leg, Result};

/// Port a NATS string means when it names none.
pub const NATS_DEFAULT_PORT: u16 = 4222;

/// The URL spellings official NATS clients accept. `tls` is a NATS
/// spelling, so the crate claims both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumIter)]
pub(crate) enum NatsUriScheme {
  Nats,
  Tls,
}

impl NatsUriScheme {
  fn prefix(self) -> &'static str {
    match self {
      Self::Nats => "nats://",
      Self::Tls => "tls://",
    }
  }

  /// The spelling `entry` starts with, so the prefix list has one home.
  pub(crate) fn of(entry: &str) -> Option<Self> {
    Self::iter().find(|scheme| entry.starts_with(scheme.prefix()))
  }
}

/// One dial address of a NATS rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsEndpoint {
  /// Dial host, lowercased once at parse.
  pub host: String,
  /// Dial port, [`NATS_DEFAULT_PORT`] when the string names none.
  pub port: u16,
}

/// One CONNECT field's decoy and the real value it stands in for.
#[derive(Debug, Clone)]
pub struct NatsPair {
  /// The value the agent's string states.
  pub fake: String,
  /// The value the real string states.
  pub real: SecretString,
}

/// Username and password of one NATS string.
///
/// `password: None` is a token, so the string has no colon. `Some("")` is a
/// user whose password is empty, so the string keeps `user:@host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsUserinfo {
  /// Username, or the token when [`Self::password`] is `None`.
  pub user: String,
  /// Password. `None` is a token. `Some("")` keeps the colon.
  pub password: Option<String>,
}

impl NatsUserinfo {
  /// `user`, `user:pass`, or `user:` when the password is empty.
  #[must_use]
  pub fn encode(&self) -> String {
    let user = percent_encoding::utf8_percent_encode(&self.user, USERINFO_COMPONENT).to_string();
    match &self.password {
      None => user,
      Some(pass) => format!("{user}:{}", percent_encoding::utf8_percent_encode(pass, USERINFO_COMPONENT)),
    }
  }
}

/// One credential before it is paired with the other string.
///
/// [`Self::NKEY_USER`] and [`Self::CREDS_USER`] are the username spellings.
/// A username with one of those spellings is that kind only when the
/// password parses as that kind. Any other password is [`Self::UserPass`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NatsPlain {
  /// CONNECT `user` and `pass`. `pass` may be empty.
  UserPass {
    /// CONNECT `user`.
    user: String,
    /// CONNECT `pass`.
    pass: String,
  },
  /// CONNECT `auth_token`.
  Token(String),
  /// Username [`Self::NKEY_USER`] and a user seed.
  Nkey(String),
  /// Username [`Self::CREDS_USER`] and `seed:jwt`.
  Creds {
    /// User seed.
    seed: String,
    /// User JWT.
    jwt: String,
  },
}

/// Guest credential file a discovered context mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsGuestFile {
  /// File body. The real seed and JWT are not in it.
  pub body: String,
  /// Suffix used when the context named no in-home path.
  pub suffix: &'static str,
}

/// Decoy credential and the guest file it needs.
///
/// `signs` is true when CONNECT must sign the server nonce. The proxy reads
/// that from [`NatsAuth::signer`] after the two strings are paired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsPrepared {
  /// Decoy of the same kind as the real credential.
  pub decoy: NatsPlain,
  /// Guest file, when this kind is read from a file.
  pub file: Option<NatsGuestFile>,
  /// CONNECT signs the nonce.
  pub signs: bool,
}

/// Auth fields of a decoy context file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NatsContextAuth {
  /// Context `user`.
  pub user: String,
  /// Context `password`.
  pub password: String,
  /// Context `token`.
  pub token: String,
  /// Context `nkey`. A path, not a seed.
  pub nkey: String,
  /// Context `creds`. A path, not the file body.
  pub creds: String,
}

impl NatsPlain {
  /// Username spelling of [`Self::Nkey`].
  pub const NKEY_USER: &'static str = "nkey";
  /// Username spelling of [`Self::Creds`].
  pub const CREDS_USER: &'static str = "creds";

  /// Username and password for a connection string.
  #[must_use]
  pub fn userinfo(&self) -> NatsUserinfo {
    match self {
      Self::UserPass { user, pass } => NatsUserinfo {
        user: user.clone(),
        password: Some(pass.clone()),
      },
      Self::Token(token) => NatsUserinfo {
        user: token.clone(),
        password: None,
      },
      Self::Nkey(seed) => NatsUserinfo {
        user: Self::NKEY_USER.to_string(),
        password: Some(seed.clone()),
      },
      Self::Creds { seed, jwt } => NatsUserinfo {
        user: Self::CREDS_USER.to_string(),
        password: Some(format!("{seed}:{jwt}")),
      },
    }
  }

  /// Connection string. An empty password stays `user:@host`.
  #[must_use]
  pub fn connection_string(&self, scheme: &str, host: &str, port: Option<u16>, query: &[(&str, &str)]) -> String {
    let host_part = if host.contains(':') {
      format!("[{host}]")
    } else {
      host.to_string()
    };
    let authority = match port {
      Some(port) => format!("{host_part}:{port}"),
      None => host_part,
    };
    let mut rendered = format!("{scheme}://{}@{authority}", self.userinfo().encode());
    if query.is_empty() {
      return rendered;
    }
    let Ok(mut url) = Url::parse("nats://placeholder.invalid/") else {
      return rendered;
    };
    {
      let mut pairs = url.query_pairs_mut();
      for (key, value) in query {
        pairs.append_pair(key, value);
      }
    }
    if let Some(query) = url.query() {
      rendered.push('?');
      rendered.push_str(query);
    }
    rendered
  }

  /// Mint the decoy and the guest file for this credential. A password or
  /// token decoy is the one `decoys` holds for `env`, and so is the decoy
  /// user seed of an nkey or creds credential: preparing the sandbox again
  /// hands it the same decoy.
  ///
  /// # Errors
  ///
  /// [`Error::Decoy`] when the decoy user seed cannot be minted.
  pub fn prepare(&self, env: &str, decoys: &mut Decoys) -> Result<NatsPrepared> {
    match self {
      Self::UserPass { user, pass } => {
        let decoy_pass = if pass.is_empty() {
          String::new()
        } else {
          decoys.decoy(env, "", Some(pass.len()))
        };
        Ok(NatsPrepared {
          decoy: Self::UserPass {
            user: user.clone(),
            pass: decoy_pass,
          },
          file: None,
          signs: false,
        })
      }
      Self::Token(token) => Ok(NatsPrepared {
        decoy: Self::Token(decoys.decoy(env, "", Some(token.len()))),
        file: None,
        signs: false,
      }),
      Self::Nkey(_) => {
        let seed = decoy_seed(env, decoys)?;
        Ok(NatsPrepared {
          decoy: Self::Nkey(seed.clone()),
          file: Some(NatsGuestFile {
            body: format!("{seed}\n"),
            suffix: "nk",
          }),
          signs: true,
        })
      }
      Self::Creds { .. } => {
        let seed = decoy_seed(env, decoys)?;
        let public = NatsSeed::from_seed(&SecretString::from(seed.clone()))?.public.clone();
        let jwt = decoy_user_jwt(&public);
        Ok(NatsPrepared {
          decoy: Self::Creds {
            seed: seed.clone(),
            jwt: jwt.clone(),
          },
          file: Some(NatsGuestFile {
            body: decorate_creds(&jwt, &seed),
            suffix: "creds",
          }),
          signs: true,
        })
      }
    }
  }

  /// Context auth fields for this decoy. `guest_path` is the mounted file.
  #[must_use]
  pub fn context_auth(&self, guest_path: Option<&str>) -> NatsContextAuth {
    let path = guest_path.unwrap_or("").to_string();
    match self {
      Self::UserPass { user, pass } => NatsContextAuth {
        user: user.clone(),
        password: pass.clone(),
        ..NatsContextAuth::default()
      },
      Self::Token(token) => NatsContextAuth {
        token: token.clone(),
        ..NatsContextAuth::default()
      },
      Self::Nkey(_) => NatsContextAuth {
        nkey: path,
        ..NatsContextAuth::default()
      },
      Self::Creds { .. } => NatsContextAuth {
        creds: path,
        ..NatsContextAuth::default()
      },
    }
  }

  fn pair(self, real: Self) -> Result<NatsAuth> {
    if std::mem::discriminant(&self) != std::mem::discriminant(&real) {
      return Err(Error::AuthKindMismatch);
    }
    match (self, real) {
      (
        Self::UserPass {
          user: fake_user,
          pass: fake_pass,
        },
        Self::UserPass {
          user: real_user,
          pass: real_pass,
        },
      ) => Ok(NatsAuth::UserPass {
        user: NatsPair {
          fake: fake_user,
          real: SecretString::from(real_user),
        },
        pass: NatsPair {
          fake: fake_pass,
          real: SecretString::from(real_pass),
        },
      }),
      (Self::Token(fake), Self::Token(real)) => Ok(NatsAuth::Token(NatsPair {
        fake,
        real: SecretString::from(real),
      })),
      (Self::Nkey(fake), Self::Nkey(real)) => {
        let fake_seed = NatsSeed::from_seed(&SecretString::from(fake)).map_err(|err| err.on(Leg::Fake))?;
        let real = NatsSeed::from_seed(&SecretString::from(real)).map_err(|err| err.on(Leg::Real))?;
        Ok(NatsAuth::Nkey {
          public_key: NatsPair {
            fake: fake_seed.public.clone(),
            real: SecretString::from(real.public.clone()),
          },
          seed: real,
        })
      }
      (
        Self::Creds {
          seed: fake_seed,
          jwt: fake_jwt,
        },
        Self::Creds {
          seed: real_seed,
          jwt: real_jwt,
        },
      ) => {
        let fake = NatsSeed::from_seed(&SecretString::from(fake_seed)).map_err(|err| err.on(Leg::Fake))?;
        check_user_jwt(&fake_jwt, &fake.public).map_err(|err| err.on(Leg::Fake))?;
        let real = NatsSeed::from_seed(&SecretString::from(real_seed)).map_err(|err| err.on(Leg::Real))?;
        check_user_jwt(&real_jwt, &real.public).map_err(|err| err.on(Leg::Real))?;
        Ok(NatsAuth::UserJwt {
          jwt: NatsPair {
            fake: fake_jwt,
            real: SecretString::from(real_jwt),
          },
          public_key: NatsPair {
            fake: fake.public.clone(),
            real: SecretString::from(real.public.clone()),
          },
          seed: real,
        })
      }
      _ => Err(Error::AuthKindMismatch),
    }
  }
}

/// The decoy user seed the sandbox's decoy table holds for `env`, or a
/// fresh one kept there. It is kept under its own name, apart from the
/// password or token decoy of the same env.
fn decoy_seed(env: &str, decoys: &mut Decoys) -> Result<String> {
  decoys.material(&format!("{env}.seed"), || {
    nkeys::KeyPair::new_user().seed().map_err(|_source| Error::Decoy)
  })
}

fn decoy_user_jwt(public: &str) -> String {
  let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
  let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{public}"}}"#).as_bytes());
  let sig = URL_SAFE_NO_PAD.encode([0u8; 64]);
  format!("{header}.{payload}.{sig}")
}

fn decorate_creds(jwt: &str, seed: &str) -> String {
  format!(
    "-----BEGIN NATS USER JWT-----\n{jwt}\n------END NATS USER JWT------\n\n-----BEGIN USER NKEY SEED-----\n{seed}\n------END USER NKEY SEED------\n"
  )
}

/// Unreserved characters stay literal. `%` and every other byte are encoded,
/// so a later parse decodes the same text.
const USERINFO_COMPONENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
  .remove(b'-')
  .remove(b'.')
  .remove(b'_')
  .remove(b'~');

/// User nkey seed. The raw seed is not a CONNECT field.
///
/// [`nkeys::KeyPair`]'s `Debug` prints the key type and not the seed.
#[derive(Debug, Clone)]
pub struct NatsSeed {
  /// Public key derived from the seed.
  pub public: String,
  /// Signing key for this seed.
  pub pair: nkeys::KeyPair,
}

impl NatsSeed {
  /// Parse a user seed and keep its public key.
  ///
  /// # Errors
  ///
  /// [`Error::Seed`] when the text is not an nkey seed.
  /// [`Error::UserSeed`] when the seed is not a user nkey.
  pub fn from_seed(raw: &SecretString) -> Result<Self, Error> {
    // `nkeys` errors can echo the seed, so the failure stays a static variant.
    let pair = nkeys::KeyPair::from_seed(raw.expose_secret()).map_err(|_source| Error::Seed)?;
    if pair.key_pair_type() != nkeys::KeyPairType::User {
      return Err(Error::UserSeed);
    }
    Ok(Self {
      public: pair.public_key(),
      pair,
    })
  }

  /// `true` when `sig` is an ed25519 signature of `message` under `public`.
  #[must_use]
  pub fn verify(public: &str, message: &[u8], sig: &[u8]) -> bool {
    let Ok(pair) = nkeys::KeyPair::from_public_key(public) else {
      return false;
    };
    pair.verify(message, sig).is_ok()
  }
}

/// JSON key of a CONNECT field. The spellings are this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumIter, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum NatsField {
  /// CONNECT `user`.
  User,
  /// CONNECT `pass`.
  Pass,
  /// CONNECT `auth_token`.
  AuthToken,
  /// CONNECT `nkey`.
  Nkey,
  /// CONNECT `jwt`.
  Jwt,
  /// CONNECT `sig`.
  Sig,
}

/// Whether a CONNECT field has to be present for the method to match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldPresence {
  /// The field must equal the decoy.
  Required,
  /// Absent is allowed. A present value must equal the decoy.
  Optional,
}

/// One CONNECT field this method rewrites.
#[derive(Debug, Clone, Copy)]
pub struct AuthField<'a> {
  /// JSON key.
  pub name: NatsField,
  /// Decoy and real value.
  pub pair: &'a NatsPair,
  /// Whether the field may be absent.
  pub presence: FieldPresence,
}

/// Nonce signature step. User/password and token have none.
#[derive(Debug, Clone, Copy)]
pub struct AuthSign<'a> {
  /// Public key the guest `sig` must verify under.
  pub verify: &'a str,
  /// Real seed that signs the upstream nonce.
  pub seed: &'a NatsSeed,
}

/// The credential a NATS rule maps. One variant covers both strings, so a
/// user/password fake with a token real cannot be built. Every variant
/// answers [`Self::fields`], [`Self::forbidden`], and [`Self::signer`].
#[derive(Debug, Clone)]
pub enum NatsAuth {
  /// `user:pass` userinfo. CONNECT `user` and `pass` swap together.
  UserPass {
    /// CONNECT `user`.
    user: NatsPair,
    /// CONNECT `pass`.
    pass: NatsPair,
  },
  /// Lone userinfo, which every official client sends as CONNECT
  /// `auth_token`.
  Token(NatsPair),
  /// Username `nkey` and a user seed. CONNECT `nkey` swaps the public key.
  Nkey {
    /// CONNECT `nkey`. The real value is the public key, not the seed.
    public_key: NatsPair,
    /// Real seed. It signs the upstream nonce and is not a CONNECT field.
    seed: NatsSeed,
  },
  /// Username `creds` and `seed:jwt`. CONNECT `jwt` swaps the user JWT.
  /// A present CONNECT `nkey` swaps the public key. nats.js
  /// `credsAuthenticator` sends `jwt`, `nkey`, and `sig` together. A missing
  /// `nkey` still matches.
  UserJwt {
    /// CONNECT `jwt`.
    jwt: NatsPair,
    /// CONNECT `nkey`, when the client sends one.
    public_key: NatsPair,
    /// Real seed. It signs the upstream nonce and is not a CONNECT field.
    seed: NatsSeed,
  },
}

impl NatsAuth {
  /// CONNECT fields this method rewrites. The user JWT comes before its
  /// public key, because the public key is a substring of the JWT.
  #[must_use]
  pub fn fields(&self) -> Vec<AuthField<'_>> {
    match self {
      Self::UserPass { user, pass } => vec![
        AuthField {
          name: NatsField::User,
          pair: user,
          presence: FieldPresence::Required,
        },
        AuthField {
          name: NatsField::Pass,
          pair: pass,
          presence: FieldPresence::Required,
        },
      ],
      Self::Token(token) => vec![AuthField {
        name: NatsField::AuthToken,
        pair: token,
        presence: FieldPresence::Required,
      }],
      Self::Nkey { public_key, .. } => vec![AuthField {
        name: NatsField::Nkey,
        pair: public_key,
        presence: FieldPresence::Required,
      }],
      Self::UserJwt { jwt, public_key, .. } => vec![
        AuthField {
          name: NatsField::Jwt,
          pair: jwt,
          presence: FieldPresence::Required,
        },
        AuthField {
          name: NatsField::Nkey,
          pair: public_key,
          presence: FieldPresence::Optional,
        },
      ],
    }
  }

  /// CONNECT fields that reject the line when present.
  #[must_use]
  pub fn forbidden(&self) -> &'static [NatsField] {
    match self {
      Self::Nkey { .. } => &[NatsField::Jwt],
      Self::UserPass { .. } | Self::Token(_) | Self::UserJwt { .. } => &[],
    }
  }

  /// Nonce signature, when this method signs.
  #[must_use]
  pub fn signer(&self) -> Option<AuthSign<'_>> {
    match self {
      Self::Nkey { public_key, seed, .. } | Self::UserJwt { public_key, seed, .. } => Some(AuthSign {
        verify: &public_key.fake,
        seed,
      }),
      Self::UserPass { .. } | Self::Token(_) => None,
    }
  }
}

/// How the proxy reaches the real server. Only the real string states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NatsUpstream {
  /// `nats://`. The leg never upgrades. CONNECT swaps the same way as TLS.
  Cleartext,
  /// `tls://`. The leg is TLS before CONNECT, verified against `trust`.
  Tls {
    /// Where TLS sits relative to the first protocol byte.
    order: NatsTlsOrder,
    /// Upstream verification material.
    trust: NatsTrust,
  },
}

impl NatsUpstream {
  /// Same upstream dial. CA bundles with the same bytes count as one trust
  /// anchor, even when named differently. Client identities compare by
  /// material identity.
  fn same_dial(&self, other: &Self) -> bool {
    match (self, other) {
      (Self::Cleartext, Self::Cleartext) => true,
      (
        Self::Tls {
          order: left_order,
          trust: left,
        },
        Self::Tls {
          order: right_order,
          trust: right,
        },
      ) => left_order == right_order && left.identity == right.identity && root_certs_match(&left.root_cert, &right.root_cert),
      (Self::Cleartext, Self::Tls { .. }) | (Self::Tls { .. }, Self::Cleartext) => false,
    }
  }
}

fn root_certs_match(left: &RootCert, right: &RootCert) -> bool {
  match (left, right) {
    (RootCert::System, RootCert::System) => true,
    (RootCert::Source(Material::File(left)), RootCert::Source(Material::File(right))) if left == right => true,
    (RootCert::Source(left), RootCert::Source(right)) => left.read().is_ok_and(|a| right.read().is_ok_and(|b| a == b)),
    (RootCert::System, RootCert::Source(_)) | (RootCert::Source(_), RootCert::System) => false,
  }
}

/// Where TLS sits relative to the first protocol byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatsTlsOrder {
  /// Cleartext INFO, then the client's TLS handshake, then CONNECT.
  AfterInfo,
  /// `handshake_first=true`. TLS before any protocol byte, on both legs.
  HandshakeFirst,
}

/// Upstream verification material. It lives only inside
/// [`NatsUpstream::Tls`], so trust on a cleartext leg cannot be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsTrust {
  /// `sslrootcert`, or [`RootCert::System`] when absent.
  pub root_cert: RootCert,
  /// `sslcert` with `sslkey`.
  pub identity: Option<NatsClientIdentity>,
}

/// A PEM client certificate and its key, named by the real string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsClientIdentity {
  /// `sslcert`.
  pub cert: Material,
  /// `sslkey`.
  pub key: Material,
}

/// Both legs of one NATS rule.
#[derive(Debug, Clone)]
pub struct NatsScope {
  /// Where the agent dials, from the fake string. The fake's spelling is
  /// not kept: the guest picks its own TLS after INFO.
  pub downstream: NatsEndpoint,
  /// Where the proxy dials, from the real string.
  pub upstream: NatsEndpoint,
  /// The upstream TLS law, from the real string alone.
  pub upstream_tls: NatsUpstream,
  /// Both legs' credential values, one kind.
  pub auth: NatsAuth,
  /// How the guest leg treats client certificates (rule table, not the URL).
  pub guest_tls: GuestTlsMode,
}

/// One parsed NATS string. Callers only ever see [`NatsScope`].
#[derive(Debug)]
struct NatsUri {
  scheme: NatsUriScheme,
  endpoint: NatsEndpoint,
  auth: NatsPlain,
  query: Vec<(String, String)>,
}

impl FromStr for NatsUri {
  type Err = Error;

  /// Parse one NATS string. A username of `nkey` or `creds` selects that
  /// kind. Any other `user:pass` is a user and password. A lone value is a
  /// token, and no userinfo maps nothing.
  fn from_str(entry: &str) -> Result<Self, Self::Err> {
    let scheme = NatsUriScheme::of(entry).ok_or(Error::Scheme)?;
    let url = Url::parse(entry).map_err(|source| Error::Url { source })?;
    let host = match url.host() {
      Some(url::Host::Domain(domain)) => domain.to_ascii_lowercase(),
      Some(url::Host::Ipv4(addr)) => addr.to_string(),
      Some(url::Host::Ipv6(addr)) => addr.to_string(),
      None => return Err(Error::EmptyHost),
    };
    let (user, password) = userinfo_parts(entry)?;
    let auth = match password {
      None if nkey_material(&user) => return Err(Error::MisplacedSeed),
      None => NatsPlain::Token(user),
      Some(pass) => classify_userinfo(user, pass)?,
    };
    if url.path() != "" && url.path() != "/" {
      return Err(Error::Path);
    }
    let query = url
      .query_pairs()
      .map(|(key, value)| (key.into_owned(), value.into_owned()))
      .collect();
    Ok(Self {
      scheme,
      endpoint: NatsEndpoint {
        host,
        port: url.port().unwrap_or(NATS_DEFAULT_PORT),
      },
      auth,
      query,
    })
  }
}

/// `Url` leaves userinfo percent-encoded. A `%` that is not two hex digits
/// stays literal; only invalid UTF-8 fails.
fn decode(raw: &str, label: &'static str) -> Result<String, Error> {
  percent_encoding::percent_decode_str(raw)
    .decode_utf8()
    .map(std::borrow::Cow::into_owned)
    .map_err(|source| Error::UserinfoUtf8 { label, source })
}

/// Userinfo from the raw string. `url` drops the colon of an empty password,
/// so this split is the only read of that form. `None` is a token.
fn userinfo_parts(entry: &str) -> Result<(String, Option<String>), Error> {
  let rest = entry.split_once("://").ok_or(Error::Scheme)?.1;
  let info = rest.split_once('@').ok_or(Error::CredentialRequired)?.0;
  if info.is_empty() {
    return Err(Error::CredentialRequired);
  }
  match info.split_once(':') {
    None => Ok((decode(info, "token")?, None)),
    Some((user, pass)) => {
      if user.is_empty() {
        return Err(Error::UserRequired);
      }
      Ok((decode(user, "user")?, Some(decode(pass, "password")?)))
    }
  }
}

fn classify_userinfo(user: String, pass: String) -> Result<NatsPlain, Error> {
  if user == NatsPlain::NKEY_USER {
    return match NatsSeed::from_seed(&SecretString::from(pass.clone())) {
      Ok(_) => Ok(NatsPlain::Nkey(pass)),
      Err(Error::Seed) => ordinary_userinfo(user, pass),
      Err(err) => Err(err),
    };
  }
  if user == NatsPlain::CREDS_USER {
    return match plain_creds(&pass) {
      Ok(plain) => Ok(plain),
      Err(Error::UserJwt) => match creds_parsed_seed(&pass) {
        Some(err) => Err(err),
        None => ordinary_userinfo(user, pass),
      },
      Err(Error::Seed) => ordinary_userinfo(user, pass),
      Err(err) => Err(err),
    };
  }
  ordinary_userinfo(user, pass)
}

fn ordinary_userinfo(user: String, pass: String) -> Result<NatsPlain, Error> {
  if nkey_material(&user) || pass.split(':').any(nkey_material) {
    return Err(Error::MisplacedSeed);
  }
  Ok(NatsPlain::UserPass { user, pass })
}

fn nkey_material(text: &str) -> bool {
  if text.is_empty() {
    return false;
  }
  matches!(
    NatsSeed::from_seed(&SecretString::from(text.to_string())),
    Ok(_) | Err(Error::UserSeed)
  )
}

fn creds_parsed_seed(password: &str) -> Option<Error> {
  let seed = match password.split_once(':') {
    Some((seed, _)) => seed,
    None => password,
  };
  if seed.is_empty() {
    return None;
  }
  match NatsSeed::from_seed(&SecretString::from(seed.to_string())) {
    Ok(_) => Some(Error::UserJwt),
    Err(Error::UserSeed) => Some(Error::UserSeed),
    Err(_) => None,
  }
}

fn plain_creds(password: &str) -> Result<NatsPlain, Error> {
  let (seed, jwt) = split_creds(password)?;
  let signer = NatsSeed::from_seed(&SecretString::from(seed.clone()))?;
  check_user_jwt(&jwt, &signer.public)?;
  Ok(NatsPlain::Creds { seed, jwt })
}

/// `seed:jwt`. The seed has no colon, so the first colon is the split.
fn split_creds(password: &str) -> Result<(String, String), Error> {
  let Some((seed, jwt)) = password.split_once(':') else {
    return Err(Error::UserJwt);
  };
  if seed.is_empty() || jwt.is_empty() {
    return Err(Error::UserJwt);
  }
  Ok((seed.to_string(), jwt.to_string()))
}

#[derive(Deserialize)]
struct UserJwtHeader {
  alg: String,
  typ: String,
}

#[derive(Deserialize)]
struct UserJwtClaims {
  sub: String,
}

/// A NATS user JWT. The header is `alg` `ed25519-nkey` and `typ` `JWT`.
/// The payload `sub` must be the seed's public key.
///
/// Only the header and claims are inspected. The NATS server verifies the
/// account signature; the supplied credential carries a user seed, not the account key.
///
/// # Errors
///
/// [`Error::UserJwt`] when the text is not that JWT.
/// [`Error::JwtSeedMismatch`] when `sub` is a different public key.
pub fn check_user_jwt(jwt: &str, public: &str) -> Result<(), Error> {
  let mut parts = jwt.split('.');
  let header = parts.next().ok_or(Error::UserJwt)?;
  let claims = parts.next().ok_or(Error::UserJwt)?;
  if parts.next().is_none() || parts.next().is_some() {
    return Err(Error::UserJwt);
  }
  let decoder = base64::engine::GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    base64::engine::GeneralPurposeConfig::new().with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
  );
  let header = decoder.decode(header).map_err(|_source| Error::UserJwt)?;
  let header: UserJwtHeader = serde_json::from_slice(&header).map_err(|_source| Error::UserJwt)?;
  let claims = decoder.decode(claims).map_err(|_source| Error::UserJwt)?;
  let claims: UserJwtClaims = serde_json::from_slice(&claims).map_err(|_source| Error::UserJwt)?;
  if header.alg != "ed25519-nkey" || header.typ != "JWT" {
    return Err(Error::UserJwt);
  }
  if claims.sub != public {
    return Err(Error::JwtSeedMismatch);
  }
  Ok(())
}

/// A query key the real string may carry. The fake-string check and
/// [`upstream_law`] both match this enum, so a new key has one place to land.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumIter)]
enum NatsQuery {
  HandshakeFirst,
  SslRootCert,
  SslCert,
  SslKey,
}

impl NatsQuery {
  fn as_str(self) -> &'static str {
    match self {
      Self::HandshakeFirst => "handshake_first",
      Self::SslRootCert => "sslrootcert",
      Self::SslCert => "sslcert",
      Self::SslKey => "sslkey",
    }
  }

  fn parse(key: &str) -> Option<Self> {
    Self::iter().find(|query| query.as_str() == key)
  }
}

/// The fake string takes no query. Its guest TLS mode is the rule `tls` table.
fn reject_fake_query(uri: &NatsUri) -> Result<(), Error> {
  let Some((key, _)) = uri.query.first() else {
    return Ok(());
  };
  if NatsQuery::parse(key).is_some() {
    return Err(Error::FakeRealOnly { key: key.clone() });
  }
  Err(Error::FakeUnknown { key: key.clone() })
}

/// The real string's TLS law. `nats://` takes no query. `tls://` is
/// [`NatsTlsOrder::AfterInfo`] unless `handshake_first=true`.
fn upstream_law(
  uri: &NatsUri,
  resolve: impl Fn(PathBuf, MaterialAccess) -> Result<Material, Box<arkham_config::Error>>,
) -> Result<NatsUpstream> {
  match uri.scheme {
    NatsUriScheme::Nats => match uri.query.first() {
      None => Ok(NatsUpstream::Cleartext),
      Some((key, _)) => Err(match NatsQuery::parse(key) {
        None => Error::UnknownQuery { key: key.clone() },
        Some(NatsQuery::HandshakeFirst) => Error::HandshakeFirstOnCleartext,
        Some(NatsQuery::SslRootCert) => Error::TrustOnCleartext,
        Some(NatsQuery::SslCert | NatsQuery::SslKey) => Error::IdentityOnCleartext,
      }),
    },
    NatsUriScheme::Tls => tls_upstream(&uri.query, resolve),
  }
}

fn tls_upstream(
  query: &[(String, String)],
  resolve: impl Fn(PathBuf, MaterialAccess) -> Result<Material, Box<arkham_config::Error>>,
) -> Result<NatsUpstream> {
  let mut order = NatsTlsOrder::AfterInfo;
  let mut root_path = None;
  let mut cert = None;
  let mut key = None;
  for (name, value) in query {
    let parsed = NatsQuery::parse(name).ok_or_else(|| Error::UnknownQuery { key: name.clone() })?;
    match parsed {
      NatsQuery::HandshakeFirst => {
        if value != "true" {
          return Err(Error::HandshakeFirstValue { value: value.clone() });
        }
        order = NatsTlsOrder::HandshakeFirst;
      }
      NatsQuery::SslRootCert if value == "system" => root_path = None,
      NatsQuery::SslRootCert => root_path = Some(material_path(parsed, value)?),
      NatsQuery::SslCert => cert = Some(material_path(parsed, value)?),
      NatsQuery::SslKey => key = Some(material_path(parsed, value)?),
    }
  }
  let identity_paths = match (cert, key) {
    (None, None) => None,
    (Some(cert), Some(key)) => Some((cert, key)),
    (Some(_), None) | (None, Some(_)) => return Err(Error::CertKeyPair),
  };
  let root_cert = match root_path {
    Some(path) => RootCert::Source(resolve(PathBuf::from(path), MaterialAccess::Public)?),
    None => RootCert::System,
  };
  let identity = match identity_paths {
    Some((cert, key)) => Some(NatsClientIdentity {
      cert: resolve(PathBuf::from(cert), MaterialAccess::Public)?,
      key: resolve(PathBuf::from(key), MaterialAccess::Private)?,
    }),
    None => None,
  };
  Ok(NatsUpstream::Tls {
    order,
    trust: NatsTrust { root_cert, identity },
  })
}

fn material_path(query: NatsQuery, value: &str) -> Result<&str> {
  if value.is_empty() {
    return Err(Error::EmptyMaterial { key: query.as_str() });
  }
  Ok(value)
}

/// One NATS connection string, whole, behind [`SecretString`]. The real
/// string carries the upstream credential, so the string never leaves this
/// type: `Debug` redacts it, there is no `Display`, and only parsing
/// exposes it.
#[derive(Debug, Clone)]
pub struct NatsUrl {
  leg: Leg,
  value: SecretString,
}

impl NatsUrl {
  /// Wrap one of a rule's two strings.
  #[must_use]
  pub fn new(leg: Leg, value: SecretString) -> Self {
    Self { leg, value }
  }

  /// Parse into connection facts; a failure names this string's leg.
  fn parse(&self) -> Result<NatsUri> {
    self.value.expose_secret().parse::<NatsUri>().map_err(|err| err.on(self.leg))
  }
}

impl NatsScope {
  /// Both legs of a NATS rule from its two connection strings: the fake
  /// the rule states, the real the secret source resolved.
  ///
  /// # Errors
  ///
  /// Either string is not a NATS string, the fake carries a query, the real
  /// query breaks [`upstream_law`], or the two userinfo kinds differ.
  pub fn from_urls(fake: &NatsUrl, real: &NatsUrl) -> Result<Self> {
    Self::from_urls_with_material(fake, real, |path, _| Ok(Material::File(path)))
  }

  fn from_urls_with_material(
    fake: &NatsUrl,
    real: &NatsUrl,
    resolve: impl Fn(PathBuf, MaterialAccess) -> Result<Material, Box<arkham_config::Error>>,
  ) -> Result<Self> {
    let downstream = fake.parse()?;
    let upstream = real.parse()?;
    reject_fake_query(&downstream).map_err(|err| err.on(Leg::Fake))?;
    let upstream_tls = upstream_law(&upstream, resolve).map_err(|err| err.on(Leg::Real))?;
    let auth = downstream.auth.pair(upstream.auth)?;
    Ok(Self {
      downstream: downstream.endpoint,
      upstream: upstream.endpoint,
      upstream_tls,
      auth,
      guest_tls: GuestTlsMode::default(),
    })
  }

  /// [`Self::from_urls`] over two strings already in hand.
  ///
  /// # Errors
  ///
  /// As [`Self::from_urls`].
  pub fn from_strings(fake: &str, real: &str) -> Result<Self> {
    Self::from_urls(
      &NatsUrl::new(Leg::Fake, SecretString::from(fake)),
      &NatsUrl::new(Leg::Real, SecretString::from(real)),
    )
  }
}

/// One NATS rule, parsed: its label for hits, both legs, and the other rules
/// served on the same legs.
#[derive(Debug)]
pub(crate) struct NatsRoute {
  /// Rule label, for hits.
  pub(crate) label: String,
  /// Both legs.
  pub(crate) scope: NatsScope,
  /// Labels and auth of the other rules with this guest endpoint, upstream,
  /// server-leg TLS, and guest-leg mode. CONNECT swaps with whichever
  /// rule's decoys it holds.
  pub(crate) peers: Vec<(String, NatsAuth)>,
}

impl NatsRoute {
  /// Parse one claimed rule: the scope from its two strings, the guest-leg
  /// mode from its `tls` table keyed by its env name.
  ///
  /// # Errors
  ///
  /// Returns an error when either string fails the law above, the operator
  /// cannot read upstream material, or a `tls` row states what only the
  /// real string may state.
  pub(crate) fn parse(rule: &ConnectionRule) -> Result<Self> {
    let fake = NatsUrl::new(Leg::Fake, SecretString::from(rule.fake()));
    let real = NatsUrl::new(Leg::Real, rule.real().clone());
    let mut scope = NatsScope::from_urls_with_material(&fake, &real, |path, access| rule.upstream_material(path, access))?;
    scope.guest_tls = apply_guest_tls(rule.rule()).map_err(|row| match row {
      TlsRow::Mismatch { key, env } => Error::TlsEnvMismatch { key, env },
      TlsRow::Identity => Error::Identity,
      TlsRow::Trust => Error::Trust,
    })?;
    Ok(Self {
      label: rule.label().to_string(),
      scope,
      peers: Vec::new(),
    })
  }

  /// Parse every claimed rule, then give each route its peers. A rule whose
  /// server leg differs is never a peer, so its real credential only
  /// reaches its own server.
  ///
  /// # Errors
  ///
  /// Returns the first rule [`Self::parse`] rejects, with why.
  pub(crate) fn parse_all<'r>(rules: &[&'r ConnectionRule]) -> Result<Vec<Self>, (&'r ConnectionRule, Error)> {
    let mut routes = rules
      .iter()
      .map(|rule| Self::parse(rule).map_err(|err| (*rule, err)))
      .collect::<Result<Vec<_>, _>>()?;
    let peers: Vec<Vec<(String, NatsAuth)>> = routes
      .iter()
      .enumerate()
      .map(|(at, route)| {
        routes
          .iter()
          .enumerate()
          .filter(|(other_at, other)| *other_at != at && other.scope.shares_legs(&route.scope))
          .map(|(_, other)| (other.label.clone(), other.scope.auth.clone()))
          .collect()
      })
      .collect();
    for (route, peers) in routes.iter_mut().zip(peers) {
      route.peers = peers;
    }
    Ok(routes)
  }
}

impl NatsScope {
  /// Same guest endpoint, upstream dial, and guest-leg mode.
  fn shares_legs(&self, other: &Self) -> bool {
    self.downstream == other.downstream
      && self.upstream == other.upstream
      && self.upstream_tls.same_dial(&other.upstream_tls)
      && self.guest_tls == other.guest_tls
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;
  use std::fs;
  use std::path::PathBuf;

  use arkham_config::{AppConfig, ConnectionRule, GuestTlsMode, Held, HostTlsCfg, Material, RootCert, SandboxDecoys, resolve};
  use arkham_transport::{Protocol as _, Route as _};
  use pretty_assertions::assert_eq;
  use secrecy::{ExposeSecret as _, SecretString};

  use super::{
    Error, NATS_DEFAULT_PORT, NatsAuth, NatsClientIdentity, NatsEndpoint, NatsPlain, NatsRoute, NatsScope, NatsTlsOrder, NatsTrust,
    NatsUpstream, NatsUri, root_certs_match,
  };
  use crate::Nats;
  use crate::fixture::cfg_with_nats;

  /// The failure itself, past the leg it names.
  fn kind(err: &Error) -> &Error {
    match err {
      Error::Leg { source, .. } => source.as_ref(),
      other => other,
    }
  }

  /// The one rule, claimed by config the way serve resolves it, then parsed here.
  fn route(cfg: &AppConfig) -> crate::Result<NatsRoute> {
    let resolved = resolve(cfg, Nats.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let [rule] = resolved.connections.as_slice() else {
      panic!("one claimed rule, got {:?}", resolved.connections);
    };
    NatsRoute::parse(rule)
  }

  /// Rules on one guest endpoint and one server leg serve each other's
  /// CONNECT. A rule with another upstream is not a peer.
  #[test]
  fn only_rules_sharing_both_legs_are_peers() {
    let mut cfg = cfg_with_nats("nats://agent:fake-a@nats.internal", "tls://agent:real-a@nats.upstream"); // betterleaks:allow
    let base = cfg.rules.get("t").cloned().unwrap();
    for (label, env, fake, real) in [
      (
        "u",
        "NATS_B",
        "nats://agent:fake-b@nats.internal", // betterleaks:allow
        "tls://agent:real-b@nats.upstream",  // betterleaks:allow
      ),
      (
        "v",
        "NATS_C",
        "nats://agent:fake-c@nats.internal", // betterleaks:allow
        "tls://agent:real-c@nats.elsewhere", // betterleaks:allow
      ),
    ] {
      let mut rule = base.clone();
      rule.env = env.into();
      rule.value = Some(SecretString::from(fake));
      rule.real = Some(SecretString::from(real));
      cfg.rules.insert(label.into(), rule);
    }
    let resolved = resolve(&cfg, Nats.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let rules: Vec<&ConnectionRule> = resolved.connections.iter().collect();
    let routes = NatsRoute::parse_all(&rules).unwrap();
    let peers = |label: &str| -> Vec<String> {
      let route = routes.iter().find(|route| route.label == label).unwrap();
      route.peers.iter().map(|(peer, _)| peer.clone()).collect()
    };
    assert_eq!(peers("t"), vec!["u".to_string()]);
    assert_eq!(peers("u"), vec!["t".to_string()]);
    assert_eq!(peers("v"), Vec::<String>::new());
  }

  #[test]
  fn trust_bundles_match_by_content_across_local_paths_and_held_names() {
    let temp = tempfile::tempdir().unwrap();
    let ca = temp.path().join("ca.pem");
    let copy = temp.path().join("copy.pem");
    fs::write(&ca, b"one trust bundle").unwrap();
    fs::write(&copy, b"one trust bundle").unwrap();

    let local = RootCert::Source(Material::File(ca));
    let local_copy = RootCert::Source(Material::File(copy));
    let held = RootCert::Source(Material::Held(Held::new("ca", b"one trust bundle".to_vec())));
    let held_copy = RootCert::Source(Material::Held(Held::new("ca-copy", b"one trust bundle".to_vec())));
    let other = RootCert::Source(Material::Held(Held::new("other-ca", b"another trust bundle".to_vec())));
    assert!(root_certs_match(&local, &local_copy));
    assert!(root_certs_match(&held, &held_copy));
    assert!(!root_certs_match(&held, &other));
    assert!(!root_certs_match(&held, &RootCert::System));
  }

  #[cfg(windows)]
  #[test]
  fn snapshot_route_uses_operator_tls_material() {
    use std::io;
    use std::path::Path;

    use arkham_config::{MaterialAccess, OperatorMaterialReader, decode_grant_snapshot, encode_grant_snapshot};

    let cfg = cfg_with_nats(
      "nats://fake-token@nats.internal",
      "tls://real-token@nats.upstream?sslrootcert=unused.pem&sslrootcert=ca.pem&sslcert=client.pem&sslkey=client.key",
    );
    let resolved = resolve(&cfg, Nats.schemes(), &mut SandboxDecoys::new("/fixture".into())).unwrap();
    let snapshot = encode_grant_snapshot(&resolved.grants, &resolved.connections).unwrap();
    let reader = OperatorMaterialReader::new(|path, access| {
      let bytes: &[u8] = if path == Path::new("ca.pem") && access == MaterialAccess::Public {
        b"operator root"
      } else if path == Path::new("client.pem") && access == MaterialAccess::Public {
        b"operator certificate"
      } else if path == Path::new("client.key") && access == MaterialAccess::Private {
        b"operator key"
      } else {
        return Err(io::ErrorKind::PermissionDenied.into());
      };
      Ok(Held::new(path.display().to_string(), bytes.to_vec()))
    });
    let (_, rules) = decode_grant_snapshot(&snapshot, Nats.schemes(), &reader).unwrap();
    let [rule] = rules.as_slice() else {
      panic!("expected one decoded rule");
    };
    let route = NatsRoute::parse(rule).unwrap();
    let NatsUpstream::Tls {
      order: NatsTlsOrder::AfterInfo,
      trust: NatsTrust {
        root_cert: RootCert::Source(ca),
        identity: Some(NatsClientIdentity { cert, key }),
      },
    } = route.scope.upstream_tls
    else {
      panic!("expected INFO-first TLS with a root and client identity");
    };
    for (material, bytes) in [
      (ca, b"operator root".as_slice()),
      (cert, b"operator certificate".as_slice()),
      (key, b"operator key".as_slice()),
    ] {
      assert_eq!(material.path(), None);
      assert_eq!(material.read().unwrap().as_ref(), bytes);
    }
  }

  #[test]
  fn a_rule_covers_its_fake_host_and_port() {
    let route = route(&cfg_with_nats(
      "nats://agent:fake@nats.internal",                               // betterleaks:allow
      "tls://agent:real@nats.upstream:4443?sslrootcert=/certs/ca.crt", // betterleaks:allow
    ))
    .unwrap();
    assert!(route.covers(Some("NATS.internal"), NATS_DEFAULT_PORT));
    assert!(route.covers(None, NATS_DEFAULT_PORT), "port alone routes");
    assert!(!route.covers(Some("nats.internal"), 4443));
    assert!(
      !route.covers(Some("nats.upstream"), NATS_DEFAULT_PORT),
      "the real host is not a guest destination"
    );
    assert_eq!(route.label, "t");
    assert_eq!(route.scope.upstream.port, 4443);
  }

  #[test]
  fn the_tls_spelling_is_claimed() {
    let route = route(&cfg_with_nats("tls://fake-token@nats.internal", "tls://real-token@nats.upstream")).unwrap(); // betterleaks:allow
    let NatsAuth::Token(token) = &route.scope.auth else {
      panic!("a lone value is a token");
    };
    assert_eq!((token.fake.as_str(), token.real.expose_secret()), ("fake-token", "real-token"));
  }

  #[test]
  fn rule_table_states_only_the_guest_leg() {
    let mut cfg = cfg_with_nats(
      "nats://agent:fake@nats.internal", // betterleaks:allow
      "tls://agent:real@nats.upstream",  // betterleaks:allow
    );
    let entry = || HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls_mode: GuestTlsMode::Mtls,
      guest_cert: None,
      guest_key: None,
    };
    let mut trust = entry();
    trust.root_cert = Some(PathBuf::from("/certs/ca.crt").into());
    cfg.rules.get_mut("t").unwrap().tls = BTreeMap::from([("NATS_URL".to_string(), trust)]);
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("nats states upstream trust"), "{err}");
    let mut identity = entry();
    identity.client_cert = Some(PathBuf::from("/c.pem").into());
    identity.client_key = Some(PathBuf::from("/c.key").into());
    cfg.rules.get_mut("t").unwrap().tls = BTreeMap::from([("NATS_URL".to_string(), identity)]);
    let err = route(&cfg).unwrap_err().to_string();
    assert!(err.contains("nats states the upstream identity"), "{err}");
    cfg.rules.get_mut("t").unwrap().tls = BTreeMap::from([("NATS_URL".to_string(), entry())]);
    assert_eq!(route(&cfg).unwrap().scope.guest_tls, GuestTlsMode::Mtls);
  }

  #[test]
  fn a_failure_names_its_leg() {
    let err = NatsScope::from_strings("http://agent:fake@nats.internal", "nats://agent:real@nats.upstream").unwrap_err(); // betterleaks:allow
    assert_eq!(err.to_string(), "fake connection string: expected nats:// or tls://");
    let err = NatsScope::from_strings("nats://agent:fake@nats.internal", "nats://nats.upstream").unwrap_err(); // betterleaks:allow
    assert_eq!(err.to_string(), "real connection string: a string with no userinfo maps nothing");
  }

  #[test]
  fn userinfo_round_trips_a_literal_percent() {
    let cases = [
      NatsPlain::UserPass {
        user: "agent".to_string(),
        pass: "secret%41".to_string(),
      },
      NatsPlain::UserPass {
        user: "a%2F".to_string(),
        pass: "p@ss%".to_string(),
      },
      NatsPlain::Token("secret%41".to_string()),
    ];
    for plain in cases {
      let rendered = plain.connection_string("nats", "nats.internal", Some(4222), &[]);
      let scope = NatsScope::from_strings(&rendered, &rendered).expect("round trip");
      match (&plain, &scope.auth) {
        (
          NatsPlain::UserPass { user, pass },
          NatsAuth::UserPass {
            user: got_user,
            pass: got_pass,
          },
        ) => {
          assert_eq!(&got_user.fake, user);
          assert_eq!(got_pass.fake.as_str(), pass);
        }
        (NatsPlain::Token(token), NatsAuth::Token(got)) => assert_eq!(&got.fake, token),
        (plain, auth) => panic!("kind changed: {plain:?} -> {auth:?}"),
      }
    }
  }

  #[test]
  fn username_nkey_or_creds_with_an_ordinary_password_is_userinfo() {
    for user in ["nkey", "creds"] {
      let scope = NatsScope::from_strings(
        &format!("nats://{user}:ordinary-pass@nats.internal:4222"),
        &format!("nats://{user}:ordinary-pass@nats.upstream:4222"),
      )
      .unwrap_or_else(|err| panic!("{user}: {err}"));
      assert_eq!(
        fields(&scope.auth),
        vec![
          ("user", user.to_string(), user.to_string()),
          ("pass", "ordinary-pass".to_string(), "ordinary-pass".to_string()),
        ],
        "{user}"
      );
    }
  }

  #[test]
  fn creds_username_with_a_colon_password_stays_user_and_password() {
    let colon = "a:b"; // betterleaks:allow
    let encoded = "a%3Ab"; // betterleaks:allow
    for pass in [colon, encoded] {
      let scope = NatsScope::from_strings(
        &format!("nats://creds:{pass}@nats.internal:4222"),
        &format!("nats://creds:{pass}@nats.upstream:4222"),
      )
      .unwrap_or_else(|err| panic!("{pass}: {err}"));
      let decoded = if pass.contains('%') { "a:b" } else { pass };
      assert_eq!(
        fields(&scope.auth),
        vec![
          ("user", "creds".to_string(), "creds".to_string()),
          ("pass", decoded.to_string(), decoded.to_string()),
        ],
        "{pass}"
      );
    }
  }

  #[derive(Clone, Copy)]
  enum SeedReject {
    JwtSeedMismatch,
    UserJwt,
    UserSeed,
    MisplacedSeed,
  }

  struct SeedCase {
    label: &'static str,
    fake: String,
    real: String,
    expect: SeedReject,
    secrets: Vec<String>,
  }

  fn both(label: &'static str, uri: String, expect: SeedReject, secrets: &[&str]) -> SeedCase {
    SeedCase {
      label,
      fake: uri.clone(),
      real: uri,
      expect,
      secrets: secrets.iter().map(|secret| (*secret).to_string()).collect(),
    }
  }

  fn seed_cases(seed: &str, public: &str, other: &str, account: &str, operator: &str) -> Vec<SeedCase> {
    let jwt = user_jwt(public, br#"{"alg":"ed25519-nkey","typ":"JWT"}"#);
    let other_jwt = user_jwt(other, br#"{"alg":"ed25519-nkey","typ":"JWT"}"#);
    let host = "nats.internal:4222";
    vec![
      both(
        "jwt names another key",
        format!("nats://creds:{seed}:{other_jwt}@{host}"),
        SeedReject::JwtSeedMismatch,
        &[seed, other_jwt.as_str(), other],
      ),
      both(
        "malformed jwt",
        format!("nats://creds:{seed}:not-a-jwt@{host}"),
        SeedReject::UserJwt,
        &[seed, "not-a-jwt"],
      ),
      both(
        "seed without jwt",
        format!("nats://creds:{seed}@{host}"),
        SeedReject::UserJwt,
        &[seed],
      ),
      both(
        "account seed without jwt",
        format!("nats://creds:{account}@{host}"),
        SeedReject::UserSeed,
        &[account],
      ),
      both(
        "jwt then seed",
        format!("nats://creds:{jwt}:{seed}@{host}"),
        SeedReject::MisplacedSeed,
        &[seed, jwt.as_str()],
      ),
      both("seed token", format!("nats://{seed}@{host}"), SeedReject::MisplacedSeed, &[seed]),
      both(
        "username",
        format!("nats://{seed}:ordinary-pass@{host}"),
        SeedReject::MisplacedSeed,
        &[seed],
      ),
      both(
        "password",
        format!("nats://agent:{seed}@{host}"),
        SeedReject::MisplacedSeed,
        &[seed],
      ),
      both(
        "account password",
        format!("nats://agent:{account}@{host}"),
        SeedReject::MisplacedSeed,
        &[account],
      ),
      both(
        "account token",
        format!("nats://{account}@{host}"),
        SeedReject::MisplacedSeed,
        &[account],
      ),
      both(
        "operator token",
        format!("nats://{operator}@{host}"),
        SeedReject::MisplacedSeed,
        &[operator],
      ),
      both(
        "nkey segment",
        format!("nats://nkey:not-a-seed:{seed}@{host}"),
        SeedReject::MisplacedSeed,
        &[seed],
      ),
      SeedCase {
        label: "real password",
        fake: "nats://agent:ordinary-pass@nats.internal:4222".to_string(),
        real: format!("tls://agent:{seed}@nats.upstream:4222"),
        expect: SeedReject::MisplacedSeed,
        secrets: vec![seed.to_string()],
      },
    ]
  }

  #[test]
  fn creds_and_userinfo_reject_a_seed_outside_its_place() {
    let (seed, public) = user_material();
    let other = user_material().1;
    let account = nkeys::KeyPair::new_account().seed().expect("account seed");
    let operator = nkeys::KeyPair::new_operator().seed().expect("operator seed");
    let cases = seed_cases(&seed, &public, &other, &account, &operator);
    for case in cases {
      let err = match NatsScope::from_strings(&case.fake, &case.real) {
        Ok(_scope) => panic!("{} was accepted", case.label),
        Err(err) => err,
      };
      let matched = matches!(
        (case.expect, kind(&err)),
        (SeedReject::JwtSeedMismatch, Error::JwtSeedMismatch)
          | (SeedReject::UserJwt, Error::UserJwt)
          | (SeedReject::UserSeed, Error::UserSeed)
          | (SeedReject::MisplacedSeed, Error::MisplacedSeed)
      );
      assert!(matched, "{}: {err}", case.label);
      let secrets: Vec<&str> = case.secrets.iter().map(String::as_str).collect();
      hides(&err, &secrets);
    }
  }

  #[test]
  fn empty_password_userinfo_is_user_and_password() {
    let scope = NatsScope::from_strings("nats://agent:@nats.internal:4222", "nats://agent:@nats.internal:4222").expect("empty password");
    assert_eq!(
      fields(&scope.auth),
      vec![
        ("user", "agent".to_string(), "agent".to_string()),
        ("pass", String::new(), String::new()),
      ]
    );
  }

  const FAKE_PASS: &str = "arkham_fake_nats_pass"; // betterleaks:allow
  const REAL_PASS: &str = "real-nats-pass"; // betterleaks:allow
  const FAKE_TOKEN: &str = "arkham_fake_nats_token"; // betterleaks:allow
  const REAL_TOKEN: &str = "real-nats-token"; // betterleaks:allow

  /// Every CONNECT field a scope swaps, as `(field, fake, real)`.
  fn fields(auth: &NatsAuth) -> Vec<(&'static str, String, String)> {
    auth
      .fields()
      .into_iter()
      .map(|field| {
        (
          <&str>::from(field.name),
          field.pair.fake.clone(),
          field.pair.real.expose_secret().to_string(),
        )
      })
      .collect()
  }

  fn endpoint(host: &str, port: u16) -> NatsEndpoint {
    NatsEndpoint {
      host: host.to_string(),
      port,
    }
  }

  fn system_trust() -> NatsTrust {
    NatsTrust {
      root_cert: RootCert::System,
      identity: None,
    }
  }

  #[test]
  fn nats_strings_accept_each_auth_kind_and_tls_order() {
    let user_fake = format!("nats://agent:{FAKE_PASS}@NATS.internal:4222");
    let user_pass = vec![
      ("user", "agent".to_string(), "agent".to_string()),
      ("pass", FAKE_PASS.to_string(), REAL_PASS.to_string()),
    ];
    let accepted = [
      (
        user_fake.clone(),
        format!("nats://agent:{REAL_PASS}@nats.upstream"),
        endpoint("nats.upstream", NATS_DEFAULT_PORT),
        NatsUpstream::Cleartext,
        user_pass.clone(),
      ),
      (
        format!("nats://{FAKE_TOKEN}@nats.internal:4222"),
        format!("nats://{REAL_TOKEN}@nats.upstream:4333"),
        endpoint("nats.upstream", 4333),
        NatsUpstream::Cleartext,
        vec![("auth_token", FAKE_TOKEN.to_string(), REAL_TOKEN.to_string())],
      ),
      (
        user_fake.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222"),
        endpoint("nats.upstream", 4222),
        NatsUpstream::Tls {
          order: NatsTlsOrder::AfterInfo,
          trust: system_trust(),
        },
        user_pass.clone(),
      ),
      (
        user_fake.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream?handshake_first=true"),
        endpoint("nats.upstream", NATS_DEFAULT_PORT),
        NatsUpstream::Tls {
          order: NatsTlsOrder::HandshakeFirst,
          trust: system_trust(),
        },
        user_pass.clone(),
      ),
      (
        user_fake.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222?sslrootcert=/certs/ca.crt"),
        endpoint("nats.upstream", 4222),
        NatsUpstream::Tls {
          order: NatsTlsOrder::AfterInfo,
          trust: NatsTrust {
            root_cert: RootCert::Source(Material::File(PathBuf::from("/certs/ca.crt"))),
            identity: None,
          },
        },
        user_pass.clone(),
      ),
      (
        user_fake.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222?sslcert=/certs/c.pem&sslkey=/certs/c.key"),
        endpoint("nats.upstream", 4222),
        NatsUpstream::Tls {
          order: NatsTlsOrder::AfterInfo,
          trust: NatsTrust {
            root_cert: RootCert::System,
            identity: Some(NatsClientIdentity {
              cert: Material::File(PathBuf::from("/certs/c.pem")),
              key: Material::File(PathBuf::from("/certs/c.key")),
            }),
          },
        },
        user_pass,
      ),
    ];
    for (fake, real, upstream, upstream_tls, swapped) in accepted {
      let scope = NatsScope::from_strings(&fake, &real).unwrap_or_else(|err| panic!("{real}: {err}"));
      assert_eq!(scope.downstream, endpoint("nats.internal", 4222), "{real}");
      assert_eq!(scope.upstream, upstream, "{real}");
      assert_eq!(scope.upstream_tls, upstream_tls, "{real}");
      assert_eq!(fields(&scope.auth), swapped, "{real}");
    }
  }

  #[test]
  fn tls_ipv6_host_drops_the_brackets() {
    let scope = NatsScope::from_strings("nats://u:p@[::1]:4222", "tls://u:p@[::1]:4222").expect("ipv6");
    assert_eq!(scope.downstream.host, "::1");
    assert_eq!(scope.upstream.host, "::1");
    assert_eq!(scope.upstream.port, 4222);
  }

  #[test]
  fn nats_uri_reads_both_spellings_with_the_default_port() {
    let plain: NatsUri = format!("nats://{FAKE_TOKEN}@nats.internal").parse().expect("nats://");
    assert_eq!(plain.endpoint, endpoint("nats.internal", 4222));
    let tls: NatsUri = format!("tls://agent:{FAKE_PASS}@nats.internal:4443").parse().expect("tls://");
    assert_eq!(tls.endpoint, endpoint("nats.internal", 4443));
    let err = format!("http://agent:{FAKE_PASS}@nats.internal")
      .parse::<NatsUri>()
      .expect_err("http://");
    assert!(matches!(err, Error::Scheme), "{err}");
    let err = "nats://nats.internal:4222".parse::<NatsUri>().expect_err("no userinfo");
    assert!(matches!(err, Error::CredentialRequired), "{err}");
  }

  #[test]
  fn nats_strings_reject_misplaced_tls_paths_and_mixed_auth() {
    let fake = format!("nats://agent:{FAKE_PASS}@nats.internal:4222");
    let rejected = [
      (
        fake.clone(),
        format!("nats://agent:{REAL_PASS}@nats.upstream:4222?sslrootcert=/certs/ca.crt"),
        "trust belongs on `tls://`",
      ),
      (
        fake.clone(),
        format!("nats://agent:{REAL_PASS}@nats.upstream:4222?handshake_first=true"),
        "handshake_first belongs on tls://",
      ),
      (
        fake.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222?sslcert=/certs/c.pem"),
        "sslcert and sslkey come together",
      ),
      (
        fake.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222/subject"),
        "a NATS string has no path",
      ),
      (
        fake.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222?sslmode=require"),
        "unknown query `sslmode`",
      ),
      (
        fake.clone(),
        format!("tls://{REAL_TOKEN}@nats.upstream:4222"),
        "different auth kinds",
      ),
      (
        format!("nats://agent:{FAKE_PASS}@nats.internal:4222?sslrootcert=/certs/ca.crt"),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222"),
        "`sslrootcert` belongs on the real connection string",
      ),
    ];
    for (fake, real, problem) in rejected {
      let err = NatsScope::from_strings(&fake, &real).expect_err(problem);
      let text = err.to_string();
      assert!(text.contains(problem), "{text}");
      for secret in [FAKE_PASS, REAL_PASS, REAL_TOKEN, fake.as_str(), real.as_str()] {
        assert!(!text.contains(secret), "{text} contains {secret}");
      }
    }
  }

  fn user_material() -> (String, String) {
    let pair = nkeys::KeyPair::new_user();
    let seed = pair.seed().expect("user seed");
    let public = pair.public_key();
    (seed, public)
  }

  fn b64_nopad(bytes: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
  }

  /// Three base64url segments. Header key order is the caller's.
  fn user_jwt(public: &str, header_json: &[u8]) -> String {
    let header = b64_nopad(header_json);
    let payload = b64_nopad(format!(r#"{{"name":"agent","sub":"{public}"}}"#).as_bytes());
    let sig = b64_nopad(b"sig");
    format!("{header}.{payload}.{sig}")
  }

  fn hides(err: &Error, secrets: &[&str]) {
    let text = err.to_string();
    for secret in secrets {
      assert!(!secret.is_empty(), "the check needs the material");
      assert!(!text.contains(secret), "{text} contains a secret");
    }
  }

  struct SignedStrings {
    fake_seed: String,
    real_seed: String,
    fake_public: String,
    real_public: String,
    fake_jwt: String,
    real_jwt: String,
    fake_nkey: String,
    real_nkey: String,
    fake_creds: String,
    real_creds: String,
  }

  fn signed_strings() -> SignedStrings {
    let (fake_seed, fake_public) = user_material();
    let (real_seed, real_public) = user_material();
    let fake_jwt = user_jwt(&fake_public, br#"{"alg":"ed25519-nkey","typ":"JWT"}"#);
    let real_jwt = user_jwt(&real_public, br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let fake_nkey = format!("nats://nkey:{fake_seed}@NATS.internal:4222");
    let real_nkey = format!("tls://nkey:{real_seed}@nats.upstream:4222?sslrootcert=/certs/ca.pem");
    let fake_creds = format!("nats://creds:{fake_seed}:{fake_jwt}@nats.internal:4222");
    let real_creds = format!("tls://creds:{real_seed}:{real_jwt}@nats.upstream:4222?handshake_first=true");
    SignedStrings {
      fake_seed,
      real_seed,
      fake_public,
      real_public,
      fake_jwt,
      real_jwt,
      fake_nkey,
      real_nkey,
      fake_creds,
      real_creds,
    }
  }

  /// Account-signed user JWT, the shape nats-server checks.
  fn account_signed_user_jwt(user_public: &str) -> String {
    let account = nkeys::KeyPair::new_account();
    let header = serde_json::json!({ "typ": "JWT", "alg": "ed25519-nkey" });
    let payload = serde_json::json!({
      "jti": format!("user-{user_public}"),
      "iat": 1_700_000_000_i64,
      "iss": account.public_key(),
      "name": "agent",
      "sub": user_public,
      "nats": {
        "pub": { "allow": [">"] },
        "sub": { "allow": [">"] },
        "subs": -1,
        "data": -1,
        "payload": -1,
        "type": "user",
        "version": 2
      }
    });
    let head = b64_nopad(&serde_json::to_vec(&header).expect("header"));
    let body = b64_nopad(&serde_json::to_vec(&payload).expect("payload"));
    let input = format!("{head}.{body}");
    let sig = account.sign(input.as_bytes()).expect("account signs");
    format!("{input}.{}", b64_nopad(&sig))
  }

  #[test]
  fn account_signed_nats_user_jwt_and_padded_claims_are_accepted() {
    let (seed, public) = user_material();
    let jwt = account_signed_user_jwt(&public);
    let real_jwt = account_signed_user_jwt(&public);
    let scope = NatsScope::from_strings(
      &format!("nats://creds:{seed}:{jwt}@nats.internal:4222"),
      &format!("tls://creds:{seed}:{real_jwt}@nats.upstream:4222"),
    );
    assert!(scope.is_ok(), "the grant rejected an account-signed user jwt");

    let header = b64_nopad(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let padded_payload = base64::Engine::encode(
      &base64::engine::general_purpose::URL_SAFE,
      format!(r#"{{"sub":"{public}","pad":"x"}}"#).as_bytes(),
    );
    assert!(padded_payload.contains('='), "the padded fixture needs padding");
    let padded = format!("{header}.{padded_payload}.{}", b64_nopad(b"sig"));
    super::check_user_jwt(&padded, &public).expect("padded claims");
  }

  #[test]
  fn user_jwt_rejects_malformed_segments() {
    let (_, public) = user_material();
    let header = b64_nopad(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let claims = b64_nopad(format!(r#"{{"sub":"{public}"}}"#).as_bytes());
    for token in [
      format!("{header}.{claims}"),
      format!("{header}.{claims}.sig.extra"),
      format!("!.{claims}.sig"),
      format!("{header}.!.sig"),
      format!("{header}.{}.sig", b64_nopad(b"not json")),
    ] {
      assert!(matches!(super::check_user_jwt(&token, &public), Err(Error::UserJwt)));
    }
  }

  #[test]
  fn nkey_and_user_jwt_round_trip_public_material_and_reject_the_rest() {
    let case = signed_strings();
    assert_nkey_round_trip(&case);
    assert_user_jwt_round_trip(&case);
    assert_lone_userinfo(&case);
    assert_signed_kinds_reject(&case);
  }

  fn assert_nkey_round_trip(case: &SignedStrings) {
    let scope = NatsScope::from_strings(&case.fake_nkey, &case.real_nkey).expect("nkey");
    let NatsAuth::Nkey { public_key, seed, .. } = &scope.auth else {
      panic!("nkey username is the nkey kind");
    };
    assert_eq!(public_key.fake, case.fake_public);
    assert_eq!(public_key.real.expose_secret(), case.real_public);
    assert!(public_key.fake.starts_with('U'));
    assert_eq!(scope.auth.forbidden(), &[super::NatsField::Jwt]);
    assert!(scope.auth.signer().is_some());
    let nonce = b"N0NCE";
    let signed = seed.pair.sign(nonce).expect("real seed signs");
    assert!(super::NatsSeed::verify(&case.real_public, nonce, &signed));
    assert!(!super::NatsSeed::verify(&case.fake_public, nonce, &signed));
    let shown = format!("{scope:?}");
    assert!(!shown.contains(&case.fake_seed));
    assert!(!shown.contains(&case.real_seed));
  }

  fn assert_user_jwt_round_trip(case: &SignedStrings) {
    let header_typ_first = br#"{"typ":"JWT","alg":"ed25519-nkey"}"#;
    let padded_payload = base64::Engine::encode(
      &base64::engine::general_purpose::URL_SAFE,
      format!(r#"{{"sub":"{}","pad":"x"}}"#, case.fake_public).as_bytes(),
    );
    assert!(padded_payload.contains('='), "the padded fixture needs padding");
    let padded_jwt = format!("{}.{padded_payload}.{}", b64_nopad(header_typ_first), b64_nopad(b"sig"));
    let padded = NatsScope::from_strings(
      &format!("nats://creds:{}:{padded_jwt}@nats.internal:4222", case.fake_seed),
      &format!("tls://creds:{}:{}@nats.upstream:4222", case.real_seed, case.real_jwt),
    )
    .expect("padded jwt payload");
    let NatsAuth::UserJwt { public_key, .. } = &padded.auth else {
      panic!("creds username is the user jwt kind");
    };
    assert_eq!(public_key.fake, case.fake_public);

    let scope = NatsScope::from_strings(&case.fake_creds, &case.real_creds).expect("creds");
    assert!(matches!(
      scope.upstream_tls,
      NatsUpstream::Tls {
        order: NatsTlsOrder::HandshakeFirst,
        ..
      }
    ));
    let NatsAuth::UserJwt { jwt, public_key, seed, .. } = &scope.auth else {
      panic!("creds username is the user jwt kind");
    };
    assert_eq!(jwt.fake, case.fake_jwt);
    assert_eq!(jwt.real.expose_secret(), case.real_jwt);
    assert_eq!(public_key.fake, case.fake_public);
    assert_eq!(public_key.real.expose_secret(), case.real_public);
    assert_eq!(scope.auth.forbidden(), &[]);
    let names: Vec<&str> = scope.auth.fields().iter().map(|field| <&str>::from(field.name)).collect();
    assert_eq!(names, ["jwt", "nkey"]);
    let signed = seed.pair.sign(b"N0NCE").expect("real seed signs");
    assert!(super::NatsSeed::verify(public_key.real.expose_secret(), b"N0NCE", &signed));
    let shown = format!("{scope:?}");
    assert!(!shown.contains(&case.fake_seed));
    assert!(!shown.contains(&case.real_seed));
    assert!(!shown.contains(&case.real_jwt));
  }

  fn assert_lone_userinfo(case: &SignedStrings) {
    let err = NatsScope::from_strings(
      &format!("nats://{}@nats.internal:4222", case.fake_seed),
      &format!("nats://{}@nats.upstream:4222", case.real_seed),
    )
    .expect_err("lone seed");
    assert!(matches!(kind(&err), Error::MisplacedSeed), "{err}");
    hides(&err, &[case.fake_seed.as_str(), case.real_seed.as_str()]);
    for name in ["nkey", "creds"] {
      let token = NatsScope::from_strings(
        &format!("nats://{name}@nats.internal:4222"),
        &format!("tls://{name}@nats.upstream:4222"),
      )
      .expect(name);
      let NatsAuth::Token(token) = &token.auth else {
        panic!("{name} without a password is a token");
      };
      assert_eq!(token.fake, name);
    }
    let user = NatsScope::from_strings(
      &format!("nats://agent:{FAKE_PASS}@nats.internal:4222"),
      &format!("tls://agent:{REAL_PASS}@nats.upstream:4222"),
    )
    .expect("user pass");
    assert!(matches!(user.auth, NatsAuth::UserPass { .. }));
  }

  fn assert_signed_kinds_reject(case: &SignedStrings) {
    let account_seed = nkeys::KeyPair::new_account().seed().expect("account seed");
    let other_public = user_material().1;
    let bad_sub = user_jwt(&other_public, br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let rejected = [
      (case.fake_nkey.clone(), case.real_creds.clone(), Error::AuthKindMismatch),
      (
        case.fake_nkey.clone(),
        format!("tls://agent:{REAL_PASS}@nats.upstream:4222"),
        Error::AuthKindMismatch,
      ),
      (
        format!("nats://agent:{FAKE_PASS}@nats.internal:4222"),
        case.real_nkey.clone(),
        Error::AuthKindMismatch,
      ),
      (
        format!("nats://nkey:{account_seed}@nats.internal:4222"),
        case.real_nkey.clone(),
        Error::UserSeed,
      ),
      (
        "nats://nkey:not-a-seed@nats.internal:4222".to_string(),
        case.real_nkey.clone(),
        Error::AuthKindMismatch,
      ),
      (
        format!("nats://creds:{}@nats.internal:4222", case.fake_seed),
        case.real_creds.clone(),
        Error::UserJwt,
      ),
      (
        format!("nats://creds:{account_seed}:{}@nats.internal:4222", case.fake_jwt),
        case.real_creds.clone(),
        Error::UserSeed,
      ),
      (
        format!("nats://creds:{}:{bad_sub}@nats.internal:4222", case.fake_seed),
        case.real_creds.clone(),
        Error::JwtSeedMismatch,
      ),
      (
        format!("nats://creds:{}:aaaa.bbbb@nats.internal:4222", case.fake_seed),
        case.real_creds.clone(),
        Error::UserJwt,
      ),
    ];
    for (fake, real, kind_of) in rejected {
      let err = NatsScope::from_strings(&fake, &real).expect_err("rejected");
      assert!(
        std::mem::discriminant(kind(&err)) == std::mem::discriminant(&kind_of),
        "{err} != {kind_of}"
      );
      hides(
        &err,
        &[
          case.fake_seed.as_str(),
          case.real_seed.as_str(),
          account_seed.as_str(),
          case.fake_jwt.as_str(),
          case.real_jwt.as_str(),
          bad_sub.as_str(),
          "not-a-seed",
        ],
      );
    }
  }
}
