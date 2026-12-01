//! Curation-time import of `OAuth2` issuers from discovery and `OpenAPI`
//! documents. A `client_credentials` issuer becomes a fnox lease; any other
//! flow becomes a rule arkham runs itself. Nothing here fetches; the
//! operator hands it a file.

use std::collections::BTreeMap;
use std::fs::{OpenOptions, create_dir_all, read_to_string};
use std::io::{ErrorKind, Write as _};
use std::path::Path;

use serde::Serialize;
use serde_json::Value;
use toml::Table;

use crate::error::Error;
use crate::registry::{FlowKind, OAuthFlow, validate_flow};

/// What one issuer becomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Imported {
  /// A `client_credentials` issuer: a fnox `oauth2-client-credentials`
  /// lease at this token endpoint.
  Lease {
    /// The issuer's token endpoint.
    token_url: String,
  },
  /// A flow fnox has no lease for, which arkham runs itself.
  Flow(OAuthFlow),
}

/// Map an OIDC discovery document onto what its issuer becomes.
///
/// `grant_types_supported` picks the flow: `authorization_code` becomes an
/// arkham flow, else `client_credentials` becomes a fnox lease; anything
/// else is an error because arkham only covers flows whose token exchanges
/// run on the wire.
///
/// # Errors
///
/// Returns an error when the document is not valid JSON, when
/// `token_endpoint` is missing, or when no supported grant type is listed.
pub fn flow_from_oidc(doc: &str) -> Result<Imported, Error> {
  let value: Value = serde_json::from_str(doc).map_err(|source| Error::ParseDiscovery { source })?;
  let obj = value.as_object().ok_or(Error::DiscoveryNotAnObject)?;
  let token_url = obj
    .get("token_endpoint")
    .and_then(Value::as_str)
    .ok_or(Error::DiscoveryMissingTokenEndpoint)?;
  let grants = obj
    .get("grant_types_supported")
    .and_then(Value::as_array)
    .ok_or(Error::DiscoveryMissingGrantTypes)?;
  if grants.iter().any(|g| g.as_str() == Some("authorization_code")) {
    return Ok(Imported::Flow(authorization_code(
      token_url,
      obj.get("authorization_endpoint").and_then(Value::as_str),
      obj.get("refresh_endpoint").and_then(Value::as_str),
    )));
  }
  if grants.iter().any(|g| g.as_str() == Some("client_credentials")) {
    return Ok(Imported::Lease {
      token_url: token_url.to_string(),
    });
  }
  Err(Error::DiscoveryNoSupportedGrantType)
}

fn authorization_code(token_url: &str, authorize_url: Option<&str>, refresh_url: Option<&str>) -> OAuthFlow {
  OAuthFlow {
    flow: FlowKind::AuthorizationCode,
    token_url: token_url.to_string(),
    authorize_url: authorize_url.map(str::to_string),
    refresh_url: refresh_url.map(str::to_string),
    rotates_refresh: false,
    token_fields: Vec::new(),
    client_id: None,
    client_secret: None,
    access_key: None,
    refresh_key: None,
    env: None,
  }
}

/// One curated scheme: its name and what it becomes, or why it was skipped.
pub type FlowEntry = (String, Result<Imported, String>);

/// Map an `OpenAPI` document's `components.securitySchemes`, one entry per
/// `type: oauth2` scheme. `type: openIdConnect` schemes are reported and
/// skipped: that leg is user-login authorization-code, which the operator
/// curates from the issuer's discovery document instead.
///
/// # Errors
///
/// Returns an error when the document is not valid JSON.
pub fn flows_from_openapi(doc: &str) -> Result<Vec<FlowEntry>, Error> {
  let value: Value = serde_json::from_str(doc).map_err(|source| Error::ParseOpenapi { source })?;
  let schemes = value
    .pointer("/components/securitySchemes")
    .and_then(Value::as_object)
    .ok_or(Error::OpenapiNoSchemes)?;
  let mut out = Vec::new();
  for (name, scheme) in schemes {
    let imported = match scheme.get("type").and_then(Value::as_str) {
      Some("oauth2") => flow_from_openapi_scheme(scheme),
      Some("openIdConnect") => Err("openIdConnect scheme: curate from the issuer's discovery document instead".to_string()),
      _ => continue,
    };
    out.push((name.clone(), imported));
  }
  Ok(out)
}

/// Map one `type: oauth2` security scheme. Flow keys follow `OpenAPI`:
/// `clientCredentials` → fnox lease, `authorizationCode` → arkham flow.
fn flow_from_openapi_scheme(scheme: &Value) -> Result<Imported, String> {
  let flows = scheme
    .get("flows")
    .and_then(Value::as_object)
    .ok_or_else(|| "oauth2 scheme has no `flows`".to_string())?;
  for (key, flow) in flows {
    if key != "clientCredentials" && key != "authorizationCode" {
      continue;
    }
    let Some(token_url) = flow.get("tokenUrl").and_then(Value::as_str) else {
      return Err(format!("oauth2 flow `{key}` has no `tokenUrl`"));
    };
    if key == "clientCredentials" {
      return Ok(Imported::Lease {
        token_url: token_url.to_string(),
      });
    }
    return Ok(Imported::Flow(authorization_code(
      token_url,
      flow.get("authorizationUrl").and_then(Value::as_str),
      flow.get("refreshUrl").and_then(Value::as_str),
    )));
  }
  Err("oauth2 scheme has no supported flow (`clientCredentials` or `authorizationCode`)".to_string())
}

#[derive(Serialize)]
struct FlowRule<'a> {
  env: &'a str,
  oauth2: &'a OAuthFlow,
}

/// Append `[rules.<label>]` for an arkham-run flow to the config file at
/// `path`, creating it when absent. The rule's own fnox secret, named
/// `env`, holds the refresh token.
///
/// # Errors
///
/// Returns an error when the flow fails validation, when `path` does not
/// read or parse, when it already declares `label`, or when it cannot be
/// written.
pub fn write_flow_rule(path: &Path, label: &str, env: &str, flow: &OAuthFlow) -> Result<(), Error> {
  validate_flow(flow, &path.display().to_string(), label)?;
  let existing = match read_to_string(path) {
    Ok(text) => text,
    Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
    Err(source) => {
      return Err(Error::ReadFile {
        path: path.to_path_buf(),
        source,
      });
    }
  };
  let doc: Table = toml::from_str(&existing).map_err(|source| Error::ParseFile {
    path: path.to_path_buf(),
    source: Box::new(source),
  })?;
  if doc
    .get("rules")
    .and_then(|rules| rules.as_table())
    .is_some_and(|rules| rules.contains_key(label))
  {
    return Err(Error::RuleExists {
      path: path.to_path_buf(),
      label: label.to_string(),
    });
  }
  let rule = BTreeMap::from([("rules", BTreeMap::from([(label, FlowRule { env, oauth2: flow })]))]);
  let rendered = toml::to_string(&rule).map_err(|source| Error::RenderRule {
    label: label.to_string(),
    source,
  })?;
  let write_failed = |source| Error::WriteFile {
    path: path.to_path_buf(),
    source,
  };
  if let Some(dir) = path.parent() {
    create_dir_all(dir).map_err(write_failed)?;
  }
  let mut file = OpenOptions::new().create(true).append(true).open(path).map_err(write_failed)?;
  let separator = if existing.is_empty() || existing.ends_with("\n\n") {
    ""
  } else if existing.ends_with('\n') {
    "\n"
  } else {
    "\n\n"
  };
  file.write_all(format!("{separator}{rendered}").as_bytes()).map_err(write_failed)
}

#[cfg(test)]
mod tests {
  use std::fs::write;

  use super::*;
  use crate::RuleCfg;

  #[test]
  fn oidc_authorization_code_becomes_an_arkham_flow() {
    let imported = flow_from_oidc(
      r#"{
        "token_endpoint": "https://auth.example.com/oauth/token",
        "authorization_endpoint": "https://auth.example.com/authorize",
        "grant_types_supported": ["authorization_code", "client_credentials", "refresh_token"]
      }"#,
    )
    .unwrap();
    let Imported::Flow(flow) = imported else {
      panic!("expected a flow, got {imported:?}");
    };
    assert_eq!(flow.flow, FlowKind::AuthorizationCode);
    assert_eq!(flow.token_url, "https://auth.example.com/oauth/token");
    assert_eq!(flow.authorize_url.as_deref(), Some("https://auth.example.com/authorize"));
  }

  #[test]
  fn oidc_client_credentials_becomes_a_fnox_lease() {
    let imported = flow_from_oidc(
      r#"{
        "token_endpoint": "https://auth.example.com/oauth/token",
        "grant_types_supported": ["client_credentials"]
      }"#,
    )
    .unwrap();
    assert_eq!(
      imported,
      Imported::Lease {
        token_url: "https://auth.example.com/oauth/token".into()
      }
    );
  }

  #[test]
  fn openapi_schemes_map_by_flow() {
    let flows = flows_from_openapi(
      r#"{
        "components": {"securitySchemes": {
          "bearer": {"type": "http", "scheme": "bearer"},
          "machine": {"type": "oauth2", "flows": {
            "clientCredentials": {"tokenUrl": "https://auth.example.com/oauth/token"}
          }},
          "user": {"type": "oauth2", "flows": {
            "authorizationCode": {
              "tokenUrl": "https://auth.example.com/oauth/token",
              "authorizationUrl": "https://auth.example.com/authorize"
            }
          }}
        }}
      }"#,
    )
    .unwrap();
    assert_eq!(flows.len(), 2, "{flows:?}");
    let machine = &flows.iter().find(|(name, _)| name == "machine").unwrap().1;
    assert_eq!(
      machine.as_ref().unwrap(),
      &Imported::Lease {
        token_url: "https://auth.example.com/oauth/token".into()
      }
    );
    let user = &flows.iter().find(|(name, _)| name == "user").unwrap().1;
    assert!(matches!(user, Ok(Imported::Flow(flow)) if flow.flow == FlowKind::AuthorizationCode));
  }

  #[test]
  fn openapi_openid_connect_is_reported_and_skipped() {
    let flows = flows_from_openapi(
      r#"{
        "components": {"securitySchemes": {
          "oidc": {"type": "openIdConnect", "openIdConnectUrl": "https://a.example/.well-known/openid-configuration"}
        }}
      }"#,
    )
    .unwrap();
    assert_eq!(flows.len(), 1);
    let err = flows[0].1.as_ref().unwrap_err();
    assert!(err.contains("discovery document"), "{err}");
  }

  #[test]
  fn openapi_scheme_without_token_url_is_an_error() {
    let flows = flows_from_openapi(
      r#"{
        "components": {"securitySchemes": {
          "bad": {"type": "oauth2", "flows": {"clientCredentials": {}}}
        }}
      }"#,
    )
    .unwrap();
    let err = flows[0].1.as_ref().unwrap_err();
    assert!(err.contains("no `tokenUrl`"), "{err}");
  }

  fn issuer_flow() -> OAuthFlow {
    let mut flow = authorization_code(
      "https://auth.example.com/oauth/token",
      Some("https://auth.example.com/authorize"),
      None,
    );
    flow.client_id = Some("agent".into());
    flow
  }

  #[test]
  fn written_flow_rule_appends_and_parses_as_a_rule() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".config/arkham/config.toml");
    create_dir_all(path.parent().unwrap()).unwrap();
    write(&path, "# kept\n[rules.other]\nenv = \"OTHER_TOKEN\"\n").unwrap();
    write_flow_rule(&path, "issuer", "ISSUER_REFRESH", &issuer_flow()).unwrap();
    let text = read_to_string(&path).unwrap();
    assert!(text.starts_with("# kept\n"), "{text}");
    let doc: Table = toml::from_str(&text).unwrap();
    let rules = doc["rules"].as_table().unwrap();
    assert!(rules.contains_key("other"));
    let rule: RuleCfg = rules["issuer"].clone().try_into().unwrap();
    assert_eq!(rule.env, "ISSUER_REFRESH");
    assert_eq!(rule.oauth2, Some(issuer_flow()));
  }

  #[test]
  fn written_flow_rule_refuses_an_existing_label() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    write_flow_rule(&path, "issuer", "ISSUER_REFRESH", &issuer_flow()).unwrap();
    let err = write_flow_rule(&path, "issuer", "ISSUER_REFRESH", &issuer_flow()).unwrap_err();
    assert!(matches!(err, Error::RuleExists { .. }), "{err:?}");
  }
}
