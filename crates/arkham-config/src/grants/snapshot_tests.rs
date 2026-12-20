use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use secrecy::{ExposeSecret as _, SecretString};
use tempfile::tempdir;

use super::resolve::ConnectionMaterials;
use super::{
  ConnectionRule, Credential, EndpointScope, Grant, GuestTlsMode, HostPat, OperatorMaterialReader, Scheme, SshScope, apply_guest_tls,
  decode_grant_snapshot, encode_grant_snapshot, encode_grant_snapshot_with,
};
use crate::{Error, FlowKind, Held, HostSshCfg, HostTlsCfg, IfMissing, Material, MaterialAccess, OAuthFlow, Origin, RuleCfg};

const CLAIMED: &[&str] = &["rediss", "redis"];
const FAKE_URL: &str = "redis://guest:decoy@cache.test:6379/3"; // betterleaks:allow
const REAL_URL: &str = "rediss://user:example%21@upstream.test:6380/3?sslrootcert=operator-only.pem"; // betterleaks:allow

fn held(name: &str, bytes: &[u8]) -> Material {
  Material::Held(Held::new(name, bytes.to_vec()))
}

fn oauth() -> OAuthFlow {
  OAuthFlow {
    flow: FlowKind::AuthorizationCode,
    token_url: "https://issuer.test/token".into(),
    authorize_url: Some("https://issuer.test/authorize".into()),
    refresh_url: Some("https://issuer.test/refresh".into()),
    rotates_refresh: true,
    token_fields: vec!["access_token".into(), "refresh_token".into()],
    client_id: Some("client-id".into()),
    client_secret: Some("CLIENT_SECRET_NAME".into()),
    access_key: Some("ACCESS_NAME".into()),
    refresh_key: Some("REFRESH_NAME".into()),
    env: Some("APP_TOKEN".into()),
  }
}

fn token(allow: Vec<EndpointScope>) -> Grant {
  Grant::Token {
    credential: Credential {
      label: "app".into(),
      fake: "sample-decoy".into(),
      value: SecretString::from("real\nvalue"),
    },
    allow,
    pattern: Some("prefix_{random}".into()),
    oauth2: Some(Box::new(oauth())),
  }
}

fn connection() -> ConnectionRule {
  let fake = SecretString::from(FAKE_URL);
  let real = SecretString::from(REAL_URL);
  ConnectionRule {
    label: "cache".into(),
    scheme: "redis",
    rule: RuleCfg {
      env: "CACHE_URL".into(),
      value: Some(fake.clone()),
      real: Some(real.clone()),
      generated: true,
      fnox_key: Some("cache-upstream".into()),
      allow: Vec::new(),
      pattern: Some("cache-{random}".into()),
      oauth2: Some(oauth()),
      registry: Some(false),
      if_missing: IfMissing::Warn,
      tls: BTreeMap::from([(
        "CACHE_URL".into(),
        HostTlsCfg {
          client_cert: None,
          client_key: None,
          root_cert: None,
          guest_tls_mode: GuestTlsMode::Mtls,
          guest_cert: Some("guest-cert.pem".into()),
          guest_key: Some("guest-key.pem".into()),
        },
      )]),
      ssh: BTreeMap::new(),
      origin: Origin::Declared {
        file: "operator-config.toml".into(),
        loaded_by: vec!["operator-project".into(), "operator-overlay".into()],
      },
    },
    fake,
    real,
    materials: ConnectionMaterials::Local,
  }
}

fn no_operator_files() -> OperatorMaterialReader {
  OperatorMaterialReader::new(|_, _| Err(io::ErrorKind::PermissionDenied.into()))
}

fn assert_held(material: &Material, bytes: &[u8]) {
  assert!(matches!(material, Material::Held(_)));
  assert_eq!(material.read().unwrap().as_ref(), bytes);
}

#[test]
fn snapshot_preserves_grants_and_protocol_policy() {
  let grants = [
    token(vec![
      "http://api.test:8000".parse().unwrap(),
      "https://*.test:8443".parse().unwrap(),
      "tcp://*:5555".parse().unwrap(),
    ]),
    Grant::Ssh {
      allow: vec![SshScope {
        host: "*.ssh.test".parse().unwrap(),
        port: 2200,
        identity: held("identity", b"operator ssh key"),
        guest_key: held("guest", b"guest ssh key"),
      }],
    },
  ];
  let connections = [connection()];

  let encoded = encode_grant_snapshot(&grants, &connections).unwrap();
  let (decoded, rules) = decode_grant_snapshot(&encoded, CLAIMED, &no_operator_files()).unwrap();

  let [token, ssh] = decoded.as_slice() else {
    panic!("expected token and ssh grants");
  };
  let Grant::Token {
    credential,
    pattern,
    oauth2,
    ..
  } = token
  else {
    panic!("expected a token grant");
  };
  assert_eq!(credential.label, "app");
  assert_eq!(credential.fake, "sample-decoy");
  assert_eq!(credential.value.expose_secret(), "real\nvalue");
  assert_eq!(pattern.as_deref(), Some("prefix_{random}"));
  assert_eq!(oauth2.as_deref(), Some(&oauth()));
  assert!(token.matches(Scheme::Http, "API.TEST", 8000));
  assert!(token.matches(Scheme::Https, "x.test", 8443));
  assert!(!token.matches(Scheme::Https, "test", 8443));
  assert!(!token.matches(Scheme::Https, "x.test", 8000));
  assert!(token.matches(Scheme::Tcp, "unrelated.test", 5555));
  assert!(ssh.matches(Scheme::Ssh, "git.ssh.test", 2200));
  assert!(!ssh.matches(Scheme::Ssh, "ssh.test", 2200));
  let Grant::Ssh { allow } = ssh else {
    panic!("expected an ssh grant");
  };
  let [scope] = allow.as_slice() else {
    panic!("expected one ssh scope");
  };
  assert_held(&scope.identity, b"operator ssh key");
  assert_held(&scope.guest_key, b"guest ssh key");

  let [rule] = rules.as_slice() else {
    panic!("expected one connection rule");
  };
  assert_eq!(rule.label(), "cache");
  assert_eq!(rule.scheme(), "redis");
  assert_eq!(rule.fake(), FAKE_URL);
  assert_eq!(rule.real().expose_secret(), REAL_URL);
  let rule = rule.rule();
  assert_eq!(rule.env, "CACHE_URL");
  assert_eq!(rule.value.as_ref().unwrap().expose_secret(), FAKE_URL);
  assert_eq!(rule.real.as_ref().unwrap().expose_secret(), REAL_URL);
  assert_eq!(rule.fnox_key.as_deref(), Some("cache-upstream"));
  assert!(rule.generated);
  assert_eq!(rule.allow, Vec::<String>::new());
  assert_eq!(rule.pattern.as_deref(), Some("cache-{random}"));
  assert_eq!(rule.oauth2, Some(oauth()));
  assert_eq!(rule.registry, Some(false));
  assert_eq!(rule.if_missing, IfMissing::Warn);
  assert_eq!(rule.origin, connections[0].rule().origin);
  assert_eq!(apply_guest_tls(rule).unwrap(), GuestTlsMode::Mtls);
  let row = &rule.tls["CACHE_URL"];
  assert_eq!(row.guest_cert.as_deref(), Some(Path::new("guest-cert.pem")));
  assert_eq!(row.guest_key.as_deref(), Some(Path::new("guest-key.pem")));

  // The ordinary config representation must not become a credential export path.
  let displayed = serde_json::to_string(rule).unwrap();
  assert!(!displayed.contains(FAKE_URL));
  assert!(!displayed.contains(REAL_URL));
  assert!(!displayed.contains("refresh_key"));
}

#[test]
fn snapshot_material_stays_available_after_operator_files_are_gone() {
  let dir = tempdir().unwrap();
  let cert = dir.path().join("operator-cert.pem");
  let key = dir.path().join("operator-key.pem");
  fs::write(&cert, b"certificate").unwrap();
  fs::write(&key, [0, 255, 1, 128]).unwrap();
  let cert_material = Material::File(cert.clone());
  let key_material = Material::File(key.clone());
  let endpoint = EndpointScope {
    client_cert: Some(cert_material.clone()),
    client_key: Some(key_material.clone()),
    root_cert: Some(held("trust", b"root bundle")),
    guest_tls: GuestTlsMode::Mtls,
    .."https://api.test".parse().unwrap()
  };
  let grants = [
    token(vec![endpoint]),
    Grant::Ssh {
      allow: vec![SshScope {
        host: HostPat::Any,
        port: 22,
        identity: key_material.clone(),
        guest_key: held("guest", b"guest key"),
      }],
    },
  ];
  let mut rule = connection();
  let tls = rule.rule.tls.get_mut("CACHE_URL").unwrap();
  tls.client_cert = Some(cert_material);
  tls.client_key = Some(key_material.clone());
  tls.root_cert = Some(held("db trust", b"db root bundle"));
  rule.rule.ssh.insert(
    "unused-metadata".into(),
    HostSshCfg {
      identity: Some(key_material),
      guest_key: Some(held("rule guest", b"rule guest key")),
    },
  );
  let encoded = encode_grant_snapshot(&grants, &[rule]).unwrap();
  fs::remove_file(cert).unwrap();
  fs::write(key, b"replacement").unwrap();

  let (decoded, rules) = decode_grant_snapshot(&encoded, CLAIMED, &no_operator_files()).unwrap();
  let endpoint = decoded[0].endpoint(Scheme::Https, Some("api.test"), 443).unwrap();
  assert_eq!(endpoint.guest_tls, GuestTlsMode::Mtls);
  let captured_key = endpoint.client_key.as_ref().unwrap();
  assert_held(endpoint.client_cert.as_ref().unwrap(), b"certificate");
  assert_held(captured_key, &[0, 255, 1, 128]);
  assert_held(endpoint.root_cert.as_ref().unwrap(), b"root bundle");
  let Grant::Ssh { allow } = &decoded[1] else {
    panic!("expected an ssh grant");
  };
  assert_eq!(&allow[0].identity, captured_key);
  let rule = rules[0].rule();
  let tls = &rule.tls["CACHE_URL"];
  assert_held(tls.client_cert.as_ref().unwrap(), b"certificate");
  assert_held(tls.client_key.as_ref().unwrap(), &[0, 255, 1, 128]);
  assert_held(tls.root_cert.as_ref().unwrap(), b"db root bundle");
  let ssh = &rule.ssh["unused-metadata"];
  assert_held(ssh.identity.as_ref().unwrap(), &[0, 255, 1, 128]);
  assert_held(ssh.guest_key.as_ref().unwrap(), b"rule guest key");
}

#[test]
fn snapshot_reads_a_shared_certificate_and_key_once_as_private() {
  let file = Material::File("combined.pem".into());
  let allow = vec![EndpointScope {
    client_cert: Some(file.clone()),
    client_key: Some(file),
    .."https://api.test".parse().unwrap()
  }];
  let mut reads = 0;
  let encoded = encode_grant_snapshot_with(&[token(allow)], &[], |path, access| {
    assert_eq!(path, Path::new("combined.pem"));
    assert_eq!(access, MaterialAccess::Private);
    reads += 1;
    Ok(b"operator identity".to_vec())
  })
  .unwrap();

  let (grants, _) = decode_grant_snapshot(&encoded, CLAIMED, &no_operator_files()).unwrap();
  let endpoint = grants[0].endpoint(Scheme::Https, Some("api.test"), 443).unwrap();
  assert_held(endpoint.client_cert.as_ref().unwrap(), b"operator identity");
  assert_eq!(endpoint.client_cert, endpoint.client_key);
  assert_eq!(reads, 1);
}

#[test]
fn snapshot_rejects_a_path_instead_of_material_without_echoing_it() {
  let forged = br#"{"grants":[{"ssh":{"allow":[{"host":"any","port":22,"identity":"operator-key.pem","guest_key":0}]}}],"connections":[],"materials":[[1]]}"#;
  let error = decode_grant_snapshot(forged, CLAIMED, &no_operator_files()).unwrap_err();
  assert!(matches!(error, Error::GrantSnapshotDecode { .. }));
  assert!(!format!("{error:?} {error}").contains("operator-key.pem"));
}

#[test]
fn snapshot_rejects_an_out_of_range_material_reference() {
  let forged =
    br#"{"grants":[{"ssh":{"allow":[{"host":"any","port":22,"identity":1,"guest_key":0}]}}],"connections":[],"materials":[[1]]}"#;
  let error = decode_grant_snapshot(forged, CLAIMED, &no_operator_files()).unwrap_err();
  assert!(matches!(error, Error::GrantSnapshotMaterial { index: 1 }));
}

#[test]
fn snapshot_material_uses_the_operator_even_when_available_locally() {
  let directory = tempdir().unwrap();
  let privileged_file = directory.path().join("service-only.pem");
  fs::write(&privileged_file, "service-side fixture").unwrap();

  let reader = OperatorMaterialReader::new(|path, access| {
    if path != Path::new("operator-only.pem") || access != MaterialAccess::Public {
      return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(Held::new("builder-1/root", b"operator fixture".to_vec()))
  });
  let encoded = encode_grant_snapshot(&[], &[connection()]).unwrap();
  let (_, rules) = decode_grant_snapshot(&encoded, CLAIMED, &reader).unwrap();
  let material = rules[0]
    .upstream_material("operator-only.pem".into(), MaterialAccess::Public)
    .unwrap();
  assert_held(&material, b"operator fixture");
  assert!(matches!(
    *rules[0].upstream_material(privileged_file, MaterialAccess::Private).unwrap_err(),
    Error::ReadFile { .. }
  ));
}

#[test]
fn snapshot_rejects_unclaimed_connection_schemes() {
  let encoded = encode_grant_snapshot(&[], &[connection()]).unwrap();
  let error = decode_grant_snapshot(&encoded, &["rediss"], &no_operator_files()).unwrap_err();
  assert!(matches!(error, Error::GrantSnapshotScheme));
}
