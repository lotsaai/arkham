use std::collections::BTreeMap;
use std::path::PathBuf;

use secrecy::SecretString;

use crate::config::{AppConfig, RuleCfg};
use crate::decoys::random_decoy;
use crate::sandboxes::SandboxDecoys;
use crate::scope::Origin;

use super::*;
use crate::config::{HostSshCfg, HostTlsCfg, IfMissing, ProxyCfg, WorkspaceCfg};

/// Where every fixture rule here is declared.
fn fixture_origin() -> Origin {
  Origin::Declared {
    file: PathBuf::from("/fixture/arkham.toml"),
    loaded_by: vec![PathBuf::from("/fixture")],
  }
}

fn endpoint_grant(entries: &[&str]) -> Grant {
  Grant::Token {
    credential: Credential {
      label: "t".into(),
      fake: "fake".into(),
      value: SecretString::from("value"),
    },
    allow: entries.iter().map(|entry| endpoint_scope(entry)).collect(),
    pattern: None,
    oauth2: None,
  }
}

fn endpoint_scope(entry: &str) -> EndpointScope {
  entry.parse().unwrap()
}

fn cfg_with_rule(entries: &[&str]) -> AppConfig {
  cfg_with_tls(entries, BTreeMap::new())
}

/// [`cfg_with_rule`] plus per-entry TLS configuration.
fn cfg_with_tls(entries: &[&str], tls: BTreeMap<String, HostTlsCfg>) -> AppConfig {
  let mut rules = BTreeMap::new();
  rules.insert(
    "t".to_string(),
    RuleCfg {
      env: "T".into(),
      value: Some(SecretString::from("value")),
      real: None,
      generated: false,
      fnox_key: None,
      allow: entries.iter().map(|entry| (*entry).to_string()).collect(),
      pattern: None,
      registry: None,
      oauth2: None,
      ssh: BTreeMap::new(),
      tls,
      if_missing: crate::config::IfMissing::default(),
      origin: fixture_origin(),
    },
  );
  AppConfig {
    proxy: ProxyCfg {
      listen: "127.0.0.1:8080".parse().unwrap(),
      handoff_socket: None,
      handoff_uid: None,
      ca_file: None,
      state_dir: None,
      ssh_host_key: None,
      ssh_known_hosts: None,
      root_certs: Vec::new(),
      handshake_timeout_secs: 10,
      resolve: BTreeMap::new(),
    },
    workspace: WorkspaceCfg::default(),
    rules,
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  }
}

fn config_with_rule(label: &str, env: &str, value: &str, allow: Vec<&str>) -> AppConfig {
  let mut rules = BTreeMap::new();
  rules.insert(
    label.to_string(),
    RuleCfg {
      env: env.to_string(),
      value: Some(SecretString::from(value)),
      real: None,
      generated: false,
      fnox_key: None,
      allow: allow.into_iter().map(str::to_string).collect(),
      pattern: None,
      oauth2: None,
      registry: Some(false),
      ssh: BTreeMap::new(),
      tls: BTreeMap::new(),
      if_missing: IfMissing::Error,
      origin: fixture_origin(),
    },
  );
  AppConfig {
    proxy: ProxyCfg {
      listen: "127.0.0.1:8080".parse().unwrap(),
      handoff_socket: None,
      handoff_uid: None,
      ca_file: None,
      state_dir: None,
      ssh_host_key: None,
      ssh_known_hosts: None,
      root_certs: Vec::new(),
      handshake_timeout_secs: 10,
      resolve: BTreeMap::new(),
    },
    workspace: WorkspaceCfg::default(),
    rules,
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  }
}

#[test]
fn tcp_grant_decoy_matches_the_real_value_length() {
  let config = config_with_rule("db", "PGPASSWORD", "twenty-char-password", vec!["tcp://10.0.0.8:5432"]);
  let resolved = resolve(&config, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap();
  let grant = &resolved.grants[0];
  let credential = grant.credential().expect("an endpoint rule carries a credential");
  assert_eq!(credential.fake.len(), 20, "decoy length equals the real value length");
}

#[test]
fn https_grant_decoy_matches_the_real_value_length() {
  let config = config_with_rule("gh", "GITHUB_TOKEN", "ghp_real", vec!["https://api.github.com"]);
  let resolved = resolve(&config, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap();
  let grant = &resolved.grants[0];
  let credential = grant.credential().expect("an endpoint rule carries a credential");
  assert_eq!(credential.fake.len(), 8, "decoy length equals the real value length");
}

#[test]
fn fitted_decoy_keeps_the_pattern_prefix() {
  let decoy = random_decoy("ghp_{hex:40}", Some(40));
  assert!(decoy.starts_with("ghp_"), "{decoy}");
  assert_eq!(decoy.len(), 40, "{decoy}");
}

#[test]
fn decoy_shorter_than_the_pattern_prefix_renders_as_hex() {
  let decoy = random_decoy("sk-live-{hex:8}", Some(5));
  assert_eq!(decoy.len(), 5, "{decoy}");
  assert!(decoy.bytes().all(|byte| byte.is_ascii_hexdigit()), "{decoy}");
}

#[test]
fn uri_matching_covers_scheme_port_host() {
  let grant = endpoint_grant(&[
    "https://api.github.com",
    "https://*.githubusercontent.com",
    "tcp://10.0.0.8:5432",
    "https://*",
  ]);
  assert!(grant.matches(Scheme::Https, "api.github.com", 443));
  assert!(grant.matches(Scheme::Https, "API.GITHUB.COM", 443));
  assert!(!grant.matches(Scheme::Https, "api.github.com", 8443));
  assert!(!grant.matches(Scheme::Http, "api.github.com", 80));
  assert!(grant.matches(Scheme::Https, "x.githubusercontent.com", 443));
  // Apex matches here via the `https://*` entry; wildcard-apex exclusion
  // is covered by `wildcard_excludes_apex_but_matches_subdomains`.
  assert!(grant.matches(Scheme::Https, "githubusercontent.com", 443));
  assert!(grant.matches(Scheme::Tcp, "10.0.0.8", 5432));
  assert!(!grant.matches(Scheme::Tcp, "10.0.0.8", 5433));
  assert!(grant.matches(Scheme::Https, "anything.example", 443));
  assert!(!grant.matches(Scheme::Http, "anything.example", 80));
}

#[test]
fn wildcard_excludes_apex_but_matches_subdomains() {
  let grant = endpoint_grant(&["https://*.example.com"]);
  assert!(!grant.matches(Scheme::Https, "example.com", 443));
  assert!(grant.matches(Scheme::Https, "a.example.com", 443));
  assert!(grant.matches(Scheme::Https, "A.EXAMPLE.COM", 443));
  assert!(
    grant.matches(Scheme::Https, "a.b.example.com", 443),
    "matches at any depth, e.g. api.v3.aave.com"
  );
  assert!(!grant.matches(Scheme::Https, "notexample.com", 443));
  assert!(!grant.matches(Scheme::Https, "example.com.evil.com", 443));
}

#[test]
fn a_tcp_scope_is_not_an_https_scope() {
  // A tcp:// scope on a TLS port is not a TLS scope: the arm comes from the
  // scheme the config names.
  let grant = endpoint_grant(&["tcp://api.github.com:443"]);
  assert!(grant.endpoint(Scheme::Tcp, Some("api.github.com"), 443).is_some());
  assert!(grant.endpoint(Scheme::Https, Some("api.github.com"), 443).is_none());
  let grant = endpoint_grant(&["https://api.github.com"]);
  assert!(grant.endpoint(Scheme::Https, Some("api.github.com"), 443).is_some());
}

#[test]
fn bad_entries_error() {
  "gopher://h".parse::<EndpointScope>().unwrap_err();
  "tcp://h".parse::<EndpointScope>().unwrap_err();
  "https://".parse::<EndpointScope>().unwrap_err();
  "https://:443".parse::<EndpointScope>().unwrap_err();
  "https://h:abc".parse::<EndpointScope>().unwrap_err();
  "no-scheme".parse::<EndpointScope>().unwrap_err();
  "https://::1".parse::<EndpointScope>().unwrap_err();
  "https://::1:443".parse::<EndpointScope>().unwrap_err();
  "https://user@h".parse::<EndpointScope>().unwrap_err();
  "https://h/path".parse::<EndpointScope>().unwrap_err();
  "https://h?q=1".parse::<EndpointScope>().unwrap_err();
  "https://h?sslnegotiation=direct".parse::<EndpointScope>().unwrap_err();
  "https://h?sslrootcert=/ca.pem".parse::<EndpointScope>().unwrap_err();
  "https://h:443?sslcert=/c.pem&sslkey=/c.key".parse::<EndpointScope>().unwrap_err();
  "https://h?sslcert=/c.pem".parse::<EndpointScope>().unwrap_err();
  "https://h?sslkey=/c.key".parse::<EndpointScope>().unwrap_err();
  "https://h?sslcert=&sslkey=/c.key".parse::<EndpointScope>().unwrap_err();
  "tcp://h:443?sslcert=/c.pem&sslkey=/c.key".parse::<EndpointScope>().unwrap_err();
  "http://h?sslcert=/c.pem&sslkey=/c.key".parse::<EndpointScope>().unwrap_err();
}

#[test]
fn rule_table_states_arkham_own_tls_configuration() {
  let mut tls = BTreeMap::new();
  tls.insert(
    "https://api.internal:443".to_string(),
    HostTlsCfg {
      client_cert: Some(PathBuf::from("/c.pem").into()),
      client_key: Some(PathBuf::from("/c.key").into()),
      root_cert: None,
      guest_tls_mode: GuestTlsMode::Mtls,
      guest_cert: Some(PathBuf::from("/in/cert.pem")),
      guest_key: Some(PathBuf::from("/in/key.pem")),
    },
  );
  let cfg = cfg_with_tls(&["https://api.internal:443"], tls);
  let resolved = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap();
  let Grant::Token { allow, .. } = &resolved.grants[0] else {
    panic!("an endpoint rule");
  };
  assert_eq!(allow[0].client_cert, Some(PathBuf::from("/c.pem").into()));
  assert_eq!(allow[0].client_key, Some(PathBuf::from("/c.key").into()));
  assert_eq!(allow[0].guest_tls, GuestTlsMode::Mtls);
}

#[test]
fn rule_table_keys_must_name_allowed_entries() {
  let mut tls = BTreeMap::new();
  tls.insert(
    "https://other.internal:443".to_string(),
    HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls_mode: GuestTlsMode::default(),
      guest_cert: None,
      guest_key: None,
    },
  );
  let cfg = cfg_with_tls(&["https://api.internal:443"], tls);
  assert!(
    resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
      .unwrap_err()
      .to_string()
      .contains("the rule does not allow")
  );
}

#[test]
fn bracketed_ipv6_matches_bare_ip() {
  let grant = endpoint_grant(&["tcp://[::1]:5432", "https://[2001:db8::1]"]);
  assert!(grant.matches(Scheme::Tcp, "::1", 5432));
  assert!(grant.matches(Scheme::Https, "2001:db8::1", 443));
}

#[test]
fn scope_lookup_answers_by_scheme_and_by_port() {
  // A port-only lookup answers while the identity is still unknown, which is
  // all a transparent capture has to work with.
  let grant = endpoint_grant(&["https://api.github.com"]);
  assert!(grant.endpoint(Scheme::Https, Some("api.github.com"), 443).is_some());
  assert!(grant.endpoint(Scheme::Https, Some("api.github.com"), 80).is_none());
  assert!(grant.endpoint(Scheme::Https, Some("evil.example"), 443).is_none());
  assert!(grant.endpoint(Scheme::Https, None, 443).is_some());
}

#[test]
fn the_kind_comes_from_the_stated_value() {
  let cfg = cfg_with_rule(&["https://api.github.com"]);
  let resolved = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap();
  assert!(matches!(resolved.grants[0], Grant::Token { .. }));
  let credential = resolved.grants[0].credential().expect("an endpoint rule carries a credential");
  assert_eq!(credential.label, "t");
}

/// One ssh rule: entries plus per-entry key material, no value.
fn cfg_with_ssh(entries: &[&str], ssh: BTreeMap<String, HostSshCfg>) -> AppConfig {
  let mut rules = BTreeMap::new();
  rules.insert(
    "t".to_string(),
    RuleCfg {
      env: "T".into(),
      value: None,
      real: None,
      generated: false,
      fnox_key: None,
      allow: entries.iter().map(|entry| (*entry).to_string()).collect(),
      pattern: None,
      oauth2: None,
      registry: None,
      if_missing: IfMissing::Error,
      tls: BTreeMap::new(),
      ssh,
      origin: fixture_origin(),
    },
  );
  AppConfig {
    proxy: ProxyCfg {
      listen: "127.0.0.1:8080".parse().unwrap(),
      handoff_socket: None,
      handoff_uid: None,
      ca_file: None,
      state_dir: None,
      ssh_host_key: None,
      ssh_known_hosts: None,
      root_certs: Vec::new(),
      handshake_timeout_secs: 10,
      resolve: BTreeMap::new(),
    },
    workspace: WorkspaceCfg::default(),
    rules,
    plugins: BTreeMap::new(),
    tools: BTreeMap::new(),
  }
}

/// Complete per-entry ssh config pointing at state-side blobs.
fn ssh_material(entry: &str) -> BTreeMap<String, HostSshCfg> {
  BTreeMap::from([(
    entry.to_string(),
    HostSshCfg {
      identity: Some(PathBuf::from("/etc/arkham/ssh/t.identity").into()),
      guest_key: Some(PathBuf::from("/etc/arkham/ssh/t.guest_key").into()),
    },
  )])
}

#[test]
fn ssh_entry_defaults_to_port_22() {
  let scope: EndpointScope = "ssh://git.example".parse().unwrap();
  assert_eq!(scope.scheme, Scheme::Ssh);
  assert_eq!(scope.port, 22);
  assert!(matches!(&scope.host, HostPat::Exact(host) if host == "git.example"));

  let scope: EndpointScope = "ssh://git.example:2222".parse().unwrap();
  assert_eq!(scope.port, 2222);

  let err = "ssh://user@git.example".parse::<EndpointScope>().unwrap_err();
  assert!(err.contains("userinfo lives in values"), "{err}");
  let err = "ssh://git.example?sslmode=require".parse::<EndpointScope>().unwrap_err();
  assert!(err.contains("unknown query `sslmode`"), "{err}");
}

#[test]
fn ssh_rule_resolves_with_its_key_material() {
  let cfg = cfg_with_ssh(&["ssh://git.example"], ssh_material("ssh://git.example"));
  let resolved = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap();
  let Some(Grant::Ssh { allow }) = resolved.grants.first() else {
    panic!("an ssh rule resolves to an ssh grant");
  };
  let scope = &allow[0];
  assert_eq!(scope.port, 22);
  assert_eq!(scope.identity, PathBuf::from("/etc/arkham/ssh/t.identity").into());
  assert_eq!(scope.guest_key, PathBuf::from("/etc/arkham/ssh/t.guest_key").into());
  assert!(resolved.grants[0].matches(Scheme::Ssh, "git.example", 22));
  assert!(!resolved.grants[0].matches(Scheme::Tcp, "git.example", 22));
  assert!(!resolved.grants[0].matches(Scheme::Ssh, "git.example", 2222));
  assert!(resolved.grants[0].credential().is_none());
}

#[test]
fn transparent_capture_finds_the_ssh_scope_before_the_host_is_known() {
  let cfg = cfg_with_ssh(&["ssh://git.example:2222"], ssh_material("ssh://git.example:2222"));
  let resolved = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into())).unwrap();
  let Some(Grant::Ssh { allow }) = resolved.grants.first() else {
    panic!("an ssh rule resolves to an ssh grant");
  };
  let [scope] = allow.as_slice() else {
    panic!("one ssh entry");
  };
  assert!(scope.covers(None, 2222), "the port alone narrows the scope");
  assert!(matches!(&scope.host, HostPat::Exact(host) if host == "git.example"));
  assert!(!scope.covers(Some("elsewhere.example"), 2222));
  assert!(!scope.covers(None, 22));
}

#[test]
fn ssh_entry_without_key_material_fails_closed() {
  let cfg = cfg_with_ssh(&["ssh://git.example"], BTreeMap::new());
  let err = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
    .unwrap_err()
    .to_string();
  assert!(err.contains("no ssh config for this entry"), "{err}");
}

#[test]
fn ssh_config_missing_a_field_fails_closed() {
  let mut ssh = ssh_material("ssh://git.example");
  ssh.get_mut("ssh://git.example").unwrap().identity = None;
  let cfg = cfg_with_ssh(&["ssh://git.example"], ssh);
  let err = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
    .unwrap_err()
    .to_string();
  assert!(err.contains("identity is required"), "{err}");
}

#[test]
fn ssh_config_naming_an_ungranted_entry_fails_closed() {
  let mut ssh = ssh_material("ssh://git.example");
  ssh.insert(
    "ssh://other.example".to_string(),
    HostSshCfg {
      identity: None,
      guest_key: None,
    },
  );
  let cfg = cfg_with_ssh(&["ssh://git.example"], ssh);
  let err = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
    .unwrap_err()
    .to_string();
  assert!(err.contains("ssh config names entry `ssh://other.example`"), "{err}");
}

#[test]
fn ssh_rule_cannot_mix_schemes() {
  let cfg = cfg_with_ssh(&["ssh://git.example", "https://git.example"], BTreeMap::new());
  let err = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
    .unwrap_err()
    .to_string();
  assert!(err.contains("ssh entries cannot mix"), "{err}");
}

#[test]
fn ssh_rule_states_no_value() {
  let mut cfg = cfg_with_ssh(&["ssh://git.example"], ssh_material("ssh://git.example"));
  cfg.rules.get_mut("t").unwrap().value = Some(SecretString::from("nothing would swap it"));
  let err = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
    .unwrap_err()
    .to_string();
  assert!(err.contains("an ssh rule states no `value`"), "{err}");
}

#[test]
fn ssh_entry_takes_no_tls_config() {
  let mut cfg = cfg_with_ssh(&["ssh://git.example"], ssh_material("ssh://git.example"));
  cfg.rules.get_mut("t").unwrap().tls.insert(
    "ssh://git.example".to_string(),
    HostTlsCfg {
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls_mode: GuestTlsMode::default(),
      guest_cert: None,
      guest_key: None,
    },
  );
  let err = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
    .unwrap_err()
    .to_string();
  assert!(err.contains("states no `tls` config"), "{err}");
}

#[test]
fn ssh_material_on_a_non_ssh_rule_fails_closed() {
  let mut cfg = cfg_with_ssh(&["https://api.example"], BTreeMap::new());
  cfg.rules.get_mut("t").unwrap().ssh.insert(
    "ssh://git.example".to_string(),
    HostSshCfg {
      identity: Some(PathBuf::from("/etc/arkham/ssh/t.identity").into()),
      guest_key: Some(PathBuf::from("/etc/arkham/ssh/t.guest_key").into()),
    },
  );
  let err = resolve(&cfg, &[], &mut SandboxDecoys::new("/fixture".into()))
    .unwrap_err()
    .to_string();
  assert!(err.contains("ssh config on a rule with no ssh entry"), "{err}");
}
