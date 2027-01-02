//! Decoy selection and `arkham rules` rendering: which fnox-declared names get
//! decoys, which still need hosts, and the env-only TOML both commands print.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;

use arkham_config::{ExposeSecret as _, Origin, Registry, RuleCfg, SandboxDecoys};
use arkham_fnox::{FNOX_ENV, FnoxSource, selected_envs};
use arkham_tool_config::Decoy;

use crate::workspace::generation_registry;
use crate::{Error, Result};

/// A passthrough name that is also a rule env or a selected decoy is a
/// generation-time error: one name takes one path, never both. A pure
/// relation over three collections owned by different parties, so it stays
/// a free function instead of pretending one of them owns it.
///
/// # Errors
///
/// Returns an error naming the offending name when it overlaps.
pub fn validate_passthrough(rules: &BTreeMap<String, RuleCfg>, decoys: &[Decoy], passthrough: &[String]) -> Result<()> {
  for name in passthrough {
    if rules.values().any(|rule| &rule.env == name) {
      return Err(Error::PassthroughOverlapRule { name: name.clone() });
    }
    if decoys.iter().any(|decoy| &decoy.env == name) {
      return Err(Error::PassthroughOverlapDecoy { name: name.clone() });
    }
  }
  Ok(())
}

/// The secret selection for one run: fnox discovery joined against the
/// registry. Every decoy query reads through this owner instead of threading
/// the pair through free functions.
#[derive(Debug)]
pub struct Selection {
  /// The secret source, when one is configured.
  pub fnox: Option<FnoxSource>,
  /// Host-known registry joined with fnox names.
  pub registry: Registry,
}

/// fnox-declared names not covered by a decoy, passthrough, or fnox's own
/// provider wiring (which the proxy forwards itself).
fn uncovered_names(declared: &BTreeSet<String>, selected: &[Decoy], passthrough: &[String]) -> Vec<String> {
  declared
    .iter()
    .filter(|name| !selected.iter().any(|decoy| &decoy.env == *name) && !passthrough.contains(name) && !FNOX_ENV.contains(&name.as_str()))
    .cloned()
    .collect()
}

/// One sorted warning naming uncovered names and the fix; `None` when every
/// declared name is covered.
fn uncovered_warning(names: &[String]) -> Option<String> {
  if names.is_empty() {
    return None;
  }
  let mut sorted = names.to_vec();
  sorted.sort();
  Some(format!(
    "warning: fnox declares {} with no rule or passthrough ({}); add [rules.*] entries or [workspace] passthrough names, or remove them from fnox if unused",
    if sorted.len() == 1 { "a secret" } else { "secrets" },
    sorted.join(", ")
  ))
}

impl Selection {
  /// Load the selection for `root`: bundled plus global plus workspace
  /// `rules.d`, joined against fnox discovery with no arkham-specific env
  /// vars. `None` matches what generation derives decoys from.
  ///
  /// # Errors
  ///
  /// Returns an error when the registry or the fnox source cannot be opened.
  fn load(root: Option<&Path>) -> Result<Self> {
    Ok(Self {
      fnox: FnoxSource::open()?,
      registry: generation_registry(root)?,
    })
  }

  /// Load the selection for `root`, discovering fnox from that directory
  /// rather than from the process cwd.
  ///
  /// # Errors
  ///
  /// Returns an error when the registry or the fnox source cannot be opened.
  pub fn load_from(root: &Path) -> Result<Self> {
    Self::with_source(root, FnoxSource::open_from(root)?)
  }

  /// Join the registry at `root` with an already discovered fnox chain.
  ///
  /// # Errors
  ///
  /// Returns an error when the registry cannot be opened.
  pub fn with_source(root: &Path, fnox: Option<FnoxSource>) -> Result<Self> {
    Ok(Self {
      fnox,
      registry: generation_registry(Some(root))?,
    })
  }

  /// Select decoys for resolved connection and host-scoped token rules, plus
  /// fnox-declared names the registry knows. Connection strings use the
  /// stated fake verbatim; token rules use the sandbox table shared with grants.
  ///
  /// # Errors
  ///
  /// Returns an error when a declaration’s origin does not resolve in this sandbox.
  pub fn select(
    &self,
    rules: &BTreeMap<String, RuleCfg>,
    claimed: &[&'static str],
    reals: &HashMap<String, String>,
    decoys: &mut SandboxDecoys,
  ) -> Result<Vec<Decoy>> {
    let mut selected = Vec::new();
    let mut covered = BTreeSet::new();
    for rule in rules.values() {
      let env = rule.env.as_str();
      let Some(value) = rule.value.as_ref() else { continue };
      if rule.is_connection_string(claimed) {
        if rule.real.is_some() && covered.insert(env) {
          selected.push(Decoy {
            env: env.to_owned(),
            value: value.expose_secret().to_owned(),
          });
        }
      } else if !rule.is_ssh() && !rule.allow.is_empty() && covered.insert(env) {
        let value = self.decoy_for(env, Some(rule), &rule.origin, claimed, reals, decoys)?;
        selected.push(Decoy {
          env: env.to_owned(),
          value,
        });
      }
    }

    if let Some(fnox) = &self.fnox {
      for env in fnox.declared() {
        if covered.contains(env.as_str()) || self.registry.lookup(env).is_none() {
          continue;
        }
        let rule = rules.values().find(|rule| rule.env == *env);
        let declared;
        let origin = if let Some(rule) = rule {
          &rule.origin
        } else {
          declared = fnox.origin(env)?;
          &declared
        };
        let value = self.decoy_for(env, rule, origin, claimed, reals, decoys)?;
        selected.push(Decoy { env: env.clone(), value });
      }
    }
    Ok(selected)
  }

  /// The decoy [`Selection::select`] gives one name.
  fn decoy_for(
    &self,
    env: &str,
    rule: Option<&RuleCfg>,
    origin: &Origin,
    claimed: &[&'static str],
    reals: &HashMap<String, String>,
    decoys: &mut SandboxDecoys,
  ) -> Result<String> {
    let table = decoys.table(origin)?;
    let pattern = rule.and_then(|rule| rule.pattern.as_deref());
    if rule.is_some_and(|rule| rule.is_ssh() || rule.is_connection_string(claimed)) {
      return Ok(self.registry.decoy(env, pattern, table));
    }
    if let Some(real) = rule.and_then(|rule| rule.value.as_ref()) {
      return Ok(table.decoy(env, pattern.unwrap_or_default(), Some(real.expose_secret().len())));
    }
    Ok(match reals.get(env).filter(|real| !real.is_empty()) {
      Some(real) => table.decoy(env, &self.registry.template(env, pattern), Some(real.len())),
      None => self.registry.decoy(env, pattern, table),
    })
  }

  /// Split names by whether the registry states hosts for them. Names with
  /// hosts come first, names with no endpoint second.
  fn split_by_hosts(&self, names: Vec<String>) -> (Vec<String>, Vec<String>) {
    names
      .into_iter()
      .partition(|name| self.registry.lookup(name).is_some_and(|known| !known.hosts.is_empty()))
  }

  /// Coverage warning for entering the agent: one sorted warning for
  /// fnox-declared names no rule, passthrough, or provider wiring covers.
  /// Never prints values.
  #[must_use]
  pub fn coverage_warning(&self, selected: &[Decoy], passthrough: &[String]) -> Option<String> {
    let uncovered = self
      .fnox
      .as_ref()
      .map_or_default(|fnox| uncovered_names(fnox.declared(), selected, passthrough));
    uncovered_warning(&uncovered)
  }

  /// Names fnox declares that no registry entry covers, so nothing derives
  /// for them.
  fn unregistered(&self, known: &[String]) -> Vec<String> {
    self.fnox.as_ref().map_or_default(|fnox| {
      fnox
        .declared()
        .iter()
        .filter(|name| !known.contains(name))
        .cloned()
        .collect::<Vec<_>>()
    })
  }

  /// The report `arkham rules` prints: what derivation substitutes, what
  /// still needs a host, and what no registry entry covers.
  fn report(&self) -> Report {
    let known = selected_envs(self.fnox.as_ref(), &self.registry);
    let unregistered = self.unregistered(&known);
    let (active, hostless) = self.split_by_hosts(known);
    Report {
      active,
      hostless,
      unregistered,
    }
  }
}

/// What derivation substitutes, what still needs a host, and what no
/// registry entry covers: the three lists `arkham rules` renders.
struct Report {
  /// Names with registry hosts: what substitutes at serve time.
  active: Vec<String>,
  /// Registry-known names with no endpoint: what still needs a host.
  hostless: Vec<String>,
  /// fnox declarations no registry entry covers: what never derives.
  unregistered: Vec<String>,
}

impl Report {
  /// Render the env-only TOML for the selection.
  fn render(&self) -> String {
    let mut out = String::from(
      "# `arkham rules` — what this workspace's proxy substitutes.\n\
       #\n\
       # The catalog derives at serve time: every fnox-declared name the registry\n\
       # gives hosts becomes a rule, its value resolving from fnox. Config states\n\
       # overrides only — a [rules.<env>] block in the workspace\n\
       # `.config/arkham/config.toml` or the global `<config-dir>/arkham/config.toml`,\n\
       # where the workspace file wins per label; its `allow` unions with the\n\
       # registry hosts, and `registry = false` keeps only `allow`. To give a name\n\
       # hosts in every workspace instead, add an override file in\n\
       # `<config-dir>/arkham/rules.d/` or `<workspace root>/.config/arkham/rules.d/`.\n",
    );
    if !self.active.is_empty() {
      out.push_str("#\n# derives automatically at serve time, hosts from the registry:\n");
      for env in &self.active {
        let _ = writeln!(out, "[rules.{}]\nenv = \"{env}\"\n", env.to_lowercase());
      }
    }
    if !self.hostless.is_empty() {
      out.push_str(
        "#\n\
         # The registry knows these names but states no hosts: either the endpoint is\n\
         # per deployment (self-hosted control planes) or the value is a signing input\n\
         # that never reaches the wire (exchange API secrets — see\n\
         # https://github.com/casualjim/arkham/issues/19). Name the endpoint to use the\n\
         # key as a rule, or drop it from fnox to stop emitting a decoy:\n\
         #\n",
      );
      for env in &self.hostless {
        let _ = writeln!(
          out,
          "# [rules.{}]\n# env = \"{env}\"\n# allow = [\"https://<your-host>\"]\n",
          env.to_lowercase()
        );
      }
    }
    if !self.unregistered.is_empty() {
      let _ = writeln!(
        out,
        "#\n# fnox declares these but no registry entry covers them, so nothing derives:\n# {}\n",
        self.unregistered.join(", ")
      );
    }
    out
  }
}

/// `arkham rules`: env-only rules for secrets known to this workspace, plus
/// notes naming fnox declarations that cannot be derived.
///
/// `root` adds the workspace's own `rules.d` overrides, so the printed rules
/// match the ones generation derives decoys from.
///
/// # Errors
///
/// Returns an error when the registry or the fnox source cannot be opened.
pub fn rules_command(root: Option<&Path>) -> Result<String> {
  Ok(Selection::load(root)?.report().render())
}

#[cfg(test)]
mod tests {
  use super::*;
  use arkham_config::{AppConfig, Grant, ProxyCfg, WorkspaceCfg, resolve};

  fn names() -> Vec<String> {
    vec!["GITHUB_TOKEN".into(), "ANTHROPIC_API_KEY".into()]
  }

  #[test]
  fn uncovered_diff_excludes_selected_passthrough_and_fnox_wiring() {
    let declared = BTreeSet::from([
      "GITHUB_TOKEN".to_string(),
      "WAYLAND_DISPLAY".to_string(),
      "DISPLAY".to_string(),
      "FNOX_PROFILE".to_string(),
    ]);
    let selected = [Decoy {
      env: "GITHUB_TOKEN".to_string(),
      value: "decoy".to_string(),
    }];
    let uncovered = uncovered_names(&declared, &selected, &["WAYLAND_DISPLAY".to_string()]);
    assert_eq!(uncovered, vec!["DISPLAY".to_string()]);
    let warning = uncovered_warning(&["B".to_string(), "A".to_string()]).unwrap();
    assert!(warning.contains("A, B"), "{warning}");
    assert!(warning.contains("[workspace] passthrough"), "{warning}");
    assert_eq!(uncovered_warning(&[]), None);
  }

  #[test]
  fn passthrough_overlapping_a_rule_or_decoy_fails() {
    let rule: RuleCfg = toml_edit::de::from_str("env = \"GITHUB_TOKEN\"\n").unwrap();
    let rules = BTreeMap::from([("github".to_string(), rule)]);
    let decoys = vec![Decoy {
      env: "ANTHROPIC_API_KEY".to_string(),
      value: "decoy".to_string(),
    }];
    let error = validate_passthrough(&rules, &[], &["GITHUB_TOKEN".to_string()])
      .unwrap_err()
      .to_string();
    assert!(error.contains("GITHUB_TOKEN"), "{error}");
    let error = validate_passthrough(&rules, &decoys, &["ANTHROPIC_API_KEY".to_string()])
      .unwrap_err()
      .to_string();
    assert!(error.contains("ANTHROPIC_API_KEY"), "{error}");
    validate_passthrough(&rules, &decoys, &["DISPLAY".to_string()]).unwrap();
  }

  #[test]
  fn rules_toml_prints_derived_rules_as_blocks() {
    let toml = Report {
      active: names(),
      hostless: Vec::new(),
      unregistered: Vec::new(),
    }
    .render();
    assert!(toml.contains("[rules.github_token]\nenv = \"GITHUB_TOKEN\""), "{toml}");
    assert!(toml.contains("[rules.anthropic_api_key]\nenv = \"ANTHROPIC_API_KEY\""), "{toml}");
    assert!(!toml.contains("value ="), "{toml}");
  }

  #[test]
  fn names_the_registry_states_no_hosts_for_split_out_of_the_active_rules() {
    let selection = Selection {
      fnox: None,
      registry: generation_registry(None).unwrap(),
    };
    let (with_hosts, hostless) = selection.split_by_hosts(vec!["GITHUB_TOKEN".to_string(), "VAULT_TOKEN".to_string()]);
    assert_eq!(with_hosts, vec!["GITHUB_TOKEN".to_string()]);
    assert_eq!(hostless, vec!["VAULT_TOKEN".to_string()]);
  }

  #[test]
  fn rules_toml_comments_out_names_the_registry_knows_without_hosts() {
    let toml = Report {
      active: names(),
      hostless: vec!["ARGO_CD_TOKEN".to_string()],
      unregistered: vec!["TAVILY_API_KEY".to_string()],
    }
    .render();
    assert!(toml.contains("# [rules.argo_cd_token]"), "{toml}");
    assert!(toml.contains("# env = \"ARGO_CD_TOKEN\""), "{toml}");
    assert!(toml.contains("# allow = [\"https://<your-host>\"]"), "{toml}");
    assert!(toml.contains("# TAVILY_API_KEY"), "{toml}");
  }

  fn fixture_origin() -> Origin {
    Origin::Declared {
      file: "/fixture/arkham.toml".into(),
      loaded_by: vec!["/fixture".into()],
    }
  }

  #[test]
  fn decoy_of_a_rule_without_a_value_follows_the_rule_pattern() {
    let mut rule: RuleCfg = toml_edit::de::from_str("env = \"ANTHROPIC_API_KEY\"\npattern = \"sk-ant-api03-{hex:8}\"\n").unwrap();
    rule.origin = fixture_origin();
    let selection = Selection {
      fnox: None,
      registry: Registry::load(None).unwrap(),
    };
    let mut decoys = SandboxDecoys::new("/fixture".into());
    let shaped = selection
      .decoy_for("ANTHROPIC_API_KEY", Some(&rule), &rule.origin, &[], &HashMap::new(), &mut decoys)
      .unwrap();
    assert!(shaped.starts_with("sk-ant-api03-"), "{shaped}");
    assert_eq!(shaped.len(), "sk-ant-api03-".len() + 8, "{shaped}");
    assert_eq!(
      selection
        .decoy_for("ANTHROPIC_API_KEY", Some(&rule), &rule.origin, &[], &HashMap::new(), &mut decoys)
        .unwrap(),
      shaped
    );
  }

  #[test]
  fn resolved_connections_export_only_the_stated_fake_even_for_registry_names() {
    let dir = tempfile::tempdir().unwrap();
    let fnox_path = dir.path().join("fnox.toml");
    std::fs::write(
      &fnox_path,
      r#"
[providers.plain]
type = "plain"

[secrets.GITHUB_TOKEN]
provider = "plain"
value = "placeholder"
"#,
    )
    .unwrap();
    let fnox = FnoxSource::open_from(dir.path()).unwrap().unwrap();
    assert!(fnox.declared().contains("GITHUB_TOKEN"));
    let selection = Selection {
      fnox: Some(fnox),
      registry: Registry::load(None).unwrap(),
    };
    let rules: BTreeMap<String, RuleCfg> = toml_edit::de::from_str(
      r#"
[database]
env = "DATABASE_URL"
value = "postgres://fake@localhost/app?sslmode=disable"
real = "postgres://private@localhost/app"

[redis]
env = "GITHUB_TOKEN"
value = "redis://fake@localhost/0"
real = "redis://private@localhost/0"

[missing]
env = "UNRESOLVED_URL"
value = "redis://fake@localhost/1"
"#,
    )
    .unwrap();
    let mut decoys = SandboxDecoys::new(dir.path().to_path_buf());
    let selected = selection
      .select(&rules, &["postgres", "redis"], &HashMap::new(), &mut decoys)
      .unwrap();
    let env: Vec<_> = selected
      .iter()
      .filter(|decoy| rules.values().any(|rule| rule.env == decoy.env))
      .map(|decoy| (decoy.env.as_str(), decoy.value.as_str()))
      .collect();
    assert_eq!(
      env,
      [
        ("DATABASE_URL", "postgres://fake@localhost/app?sslmode=disable"),
        ("GITHUB_TOKEN", "redis://fake@localhost/0"),
      ]
    );
  }

  #[test]
  fn unregistered_token_environment_decoy_matches_the_grant_fake() {
    const REAL: &str = "sk-ant-api03-real-value"; // betterleaks:allow
    let mut rule: RuleCfg = toml_edit::de::from_str(&format!(
      "env = \"CUSTOM_TEST_TOKEN\"\nvalue = \"{REAL}\"\nallow = [\"https://example.test\"]\npattern = \"sk-ant-api03-{{hex:8}}\"\n"
    ))
    .unwrap();
    rule.origin = fixture_origin();
    let rules = BTreeMap::from([("custom".to_string(), rule)]);
    let config = AppConfig {
      proxy: ProxyCfg {
        listen: "127.0.0.1:0".parse().unwrap(),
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
    };
    let mut decoys = SandboxDecoys::new("/fixture".into());
    let resolved = resolve(&config, &[], &mut decoys).unwrap();
    let grant_fake = &resolved
      .grants
      .iter()
      .find_map(Grant::credential)
      .expect("the rule resolves to a credential")
      .fake;

    let selection = Selection {
      fnox: None,
      registry: Registry::load(None).unwrap(),
    };
    let selected = selection.select(&config.rules, &[], &HashMap::new(), &mut decoys).unwrap();
    let [decoy] = selected.as_slice() else {
      panic!("expected one token decoy, got {selected:?}");
    };

    assert_eq!(decoy.env, "CUSTOM_TEST_TOKEN");
    assert_eq!(&decoy.value, grant_fake);
    assert_ne!(decoy.value, REAL);
    assert_eq!(decoy.value.len(), REAL.len());
  }
}
