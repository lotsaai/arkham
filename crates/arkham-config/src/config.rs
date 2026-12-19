//! Config overlay: global + project files, env, CLI via confique.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use confique::{Config, Layer as _};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use validator::{Validate, ValidationError};

use crate::cli::Cli;
use crate::error::Error;
use crate::grants::{EndpointScope, GuestTlsMode, HostPat};
use crate::material::Material;
use crate::plugins::{PluginCfg, PluginDirection};
use crate::registry::{FlowKind, OAuthFlow, validate_flow};
use crate::scope::Origin;
use code_workspace::{Workspace, resolve_root};

/// Pattern used when neither the rule nor the registry supplies one.
pub const DEFAULT_PATTERN: &str = "{hex:32}";

/// Runtime config: listener settings, workspace mounts, plus rules by label.
#[derive(confique::Config, Debug, Clone, Serialize)]
pub struct AppConfig {
  /// Proxy listener settings.
  #[config(nested)]
  pub proxy: ProxyCfg,
  /// Workspace settings for generated compose output.
  #[config(nested)]
  pub workspace: WorkspaceCfg,
  /// Rules by label; merged per label across global + project files.
  #[config(default = {})]
  #[serde(skip_serializing_if = "BTreeMap::is_empty")]
  pub rules: BTreeMap<String, RuleCfg>,
  /// WASM rewrite plugins by name; loaded at startup, fail closed.
  #[config(default = {})]
  #[serde(skip_serializing_if = "BTreeMap::is_empty")]
  pub plugins: BTreeMap<String, PluginCfg>,
  /// Tool config mounts by tool name; extends or overrides the built-in table.
  #[config(default = {})]
  #[serde(skip_serializing_if = "BTreeMap::is_empty")]
  pub tools: BTreeMap<String, ToolCfg>,
}

/// The profile every other profile inherits off: the shared base namespace.
/// Selected when `[workspace] profile` is unset.
pub const SHARED_PROFILE: &str = "__shared__";

/// One tool config mount: the directory of this name under
/// `profiles/<profile>/` mounts at `config_dir` inside the agent container,
/// so the tool finds its own configuration where it looks by default.
#[derive(confique::Config, Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCfg {
  /// Host path the directory mounts at; `{home}` expands to the host home.
  pub config_dir: String,
}

/// Workspace settings for host agent sessions.
#[derive(confique::Config, Debug, Clone, Default, Serialize)]
#[config(layer_attr(serde(deny_unknown_fields)))]
pub struct WorkspaceCfg {
  /// Shell `arkham agent` runs when no command is given; defaults to sh.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub shell: Option<String>,
  /// Paths included in the sandbox; `~` expands and relative paths resolve against the workspace root.
  #[config(default = [])]
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub include: Vec<PathBuf>,
  /// Isolated tool-config profile; unset selects the shared base profile.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub profile: Option<String>,
  /// Environment names forwarded from the agent process.
  #[config(default = [])]
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub passthrough: Vec<String>,
  /// Host files rewritten with decoys and mounted read-only into the agent:
  /// each listed env name's real value is byte-replaced by its decoy and the
  /// result lands under the workspace state directory, mounted at `dest`
  /// (`{home}` expands to `home` above). A name with no known real value or
  /// no decoy fails generation, naming the name. Kubeconfig sources take a
  /// structural adapter instead of the byte-swap (detected, not declared)
  /// and state no `envs`: the file is the secret source.
  #[config(default = [])]
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub file_rewrite: Vec<FileRewrite>,
}
impl WorkspaceCfg {
  /// Selected profile name, or the shared base when unset.
  #[must_use]
  pub fn profile_name(&self) -> &str {
    self.profile.as_deref().unwrap_or(SHARED_PROFILE)
  }

  /// Every `$VAR` this workspace's settings reference: `include` entries,
  /// rewrite sources and dests with their envs, plus any extra strings the
  /// caller layers on top (the home).
  #[must_use]
  pub fn referenced_variables(&self, extra: &[&str]) -> BTreeSet<String> {
    let mut referenced = BTreeSet::new();
    for entry in &self.include {
      collect_referenced_variables(&entry.to_string_lossy(), &mut referenced);
    }
    for rewrite in &self.file_rewrite {
      collect_referenced_variables(&rewrite.source.to_string_lossy(), &mut referenced);
      collect_referenced_variables(&rewrite.dest, &mut referenced);
      referenced.extend(rewrite.envs.iter().cloned());
    }
    for value in extra {
      collect_referenced_variables(value, &mut referenced);
    }
    referenced
  }
}

/// Collect every `$VAR` reference in one interpolated string.
fn collect_referenced_variables(value: &str, names: &mut BTreeSet<String>) {
  for candidate in value.split('$').skip(1) {
    let name = match candidate.strip_prefix('{') {
      Some(braced) => match braced.split_once('}') {
        Some((inside, _)) => inside.split_once(":-").map_or(inside, |(name, _)| name),
        None => continue,
      },
      None => candidate
        .split(|character: char| !matches!(character, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_'))
        .next()
        .unwrap_or_default(),
    };
    if valid_env_name(name) {
      names.insert(name.to_string());
    }
  }
}

/// Env names are `[_A-Za-z][_0-9A-Za-z]*`; anything else after a `$` is not a
/// reference.
fn valid_env_name(name: &str) -> bool {
  let mut chars = name.chars();
  let Some(first) = chars.next() else {
    return false;
  };
  matches!(first, 'A'..='Z' | 'a'..='z' | '_') && chars.all(|character| matches!(character, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_'))
}

/// One host file to rewrite with decoys before the agent sees it.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileRewrite {
  /// Host file to read: `~` and `$VAR` expand, relative paths resolve
  /// against the workspace root.
  pub source: PathBuf,
  /// Host path the rewritten file mounts at, read-only; `{home}` expands to the host home.
  pub dest: String,
  /// Env names whose real values are replaced by their decoys in the file.
  /// Empty for the known config formats (`kubeconfig`, `talos`): the
  /// adapter knows where the secrets live.
  #[serde(default)]
  pub envs: Vec<String>,
  /// Declared format, skipping detection. Known formats: `kubeconfig`
  /// (kubectl), `talos` (talosctl). The git, jj, ssh, and nats configs are
  /// not declared: arkham reads them as ambient sources from their default
  /// locations. Unknown files keep the raw byte-swap when this is absent.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub format: Option<RewriteFormat>,
}

/// Declared `file_rewrite` format: the named adapter handles the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RewriteFormat {
  /// Kubectl config: structural grant derivation plus decoy twin.
  Kubeconfig,
  /// Talos client config: structural grant derivation plus decoy twin.
  Talos,
}

impl fmt::Display for RewriteFormat {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::Kubeconfig => "kubeconfig",
      Self::Talos => "talos",
    })
  }
}

/// Proxy listener settings (CLI/env/file overlay).
#[derive(confique::Config, Clone, Debug, Serialize)]
#[config(layer_attr(derive(clap::Args, Clone, Debug, Default)))]
pub struct ProxyCfg {
  /// Explicit-proxy listen address.
  #[config(default = "127.0.0.1:8080", env = "ARKHAM_LISTEN")]
  #[config(layer_attr(arg(long = "listen", help = "explicit-proxy listen address")))]
  pub listen: SocketAddr,
  /// Unix-socket path for the authenticated NE/daemon PROXY handoff.
  /// When unset, `<config-dir>/arkham/handoff.sock`.
  #[config(env = "ARKHAM_HANDOFF_SOCKET")]
  #[config(layer_attr(arg(
    long = "handoff-socket",
    help = "unix socket path for the NE/daemon PROXY handoff (default <config-dir>/arkham/handoff.sock)"
  )))]
  #[serde(skip_serializing_if = "Option::is_none")]
  pub handoff_socket: Option<PathBuf>,
  /// Peer uid admitted on the handoff socket. When unset, this process's uid.
  /// Only the Network Extension or daemon uid is admitted.
  #[config(env = "ARKHAM_HANDOFF_UID")]
  #[config(layer_attr(arg(long = "handoff-uid", help = "uid admitted on the handoff socket (default: this process)")))]
  #[serde(skip_serializing_if = "Option::is_none")]
  pub handoff_uid: Option<u32>,
  /// CA PEM path (default `/certs/ca.pem` when the generated stack mounted
  /// it there, else `<config-dir>/arkham/ca.pem`).
  #[config(env = "ARKHAM_CA_FILE")]
  #[config(layer_attr(arg(
    long = "ca-file",
    help = "CA PEM path (default /certs/ca.pem when mounted there, else <config-dir>/arkham/ca.pem)"
  )))]
  #[serde(skip_serializing_if = "Option::is_none")]
  pub ca_file: Option<PathBuf>,
  /// Directory the sandbox store lives under: each sandbox's record and
  /// decoy table, so a restart finds the sandboxes that were running and
  /// hands every one the same decoys (default `<state-dir>/arkham`).
  #[config(env = "ARKHAM_STATE_DIR")]
  #[config(layer_attr(arg(long = "state-dir", help = "daemon state directory (default <state-dir>/arkham)")))]
  #[serde(skip_serializing_if = "Option::is_none")]
  pub state_dir: Option<PathBuf>,
  /// SSH host key path (default `<config-dir>/arkham/ssh_host_ed25519`):
  /// the key the guest leg presents, generated on first run.
  #[config(env = "ARKHAM_SSH_HOST_KEY")]
  #[config(layer_attr(arg(long = "ssh-host-key", help = "SSH host key path (default <config-dir>/arkham/ssh_host_ed25519)")))]
  #[serde(skip_serializing_if = "Option::is_none")]
  pub ssh_host_key: Option<PathBuf>,
  /// Arkham's own upstream `known_hosts`, OpenSSH `accept-new` semantics:
  /// first-seen keys are recorded, a changed key on a known host fails.
  #[config(env = "ARKHAM_SSH_KNOWN_HOSTS")]
  #[serde(skip_serializing_if = "Option::is_none")]
  pub ssh_known_hosts: Option<PathBuf>,
  /// Extra upstream CA bundles trusted on egress, additive to webpki roots.
  /// Entries extend this further with their own `root_cert`. Config file
  /// only: one path per bundle.
  #[config(default = [])]
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub root_certs: Vec<PathBuf>,
  /// Seconds the pre-auth or handshake reads may wait on a peer before the
  /// connection closes: the TLS `ClientHello`, the HTTP head, the Postgres
  /// greeting, and the upstream `SSLRequest` answer all share this budget.
  #[config(default = 10, env = "ARKHAM_HANDSHAKE_TIMEOUT_SECS")]
  #[config(layer_attr(arg(long = "handshake-timeout", help = "seconds a handshake read may wait before closing")))]
  pub handshake_timeout_secs: u64,
  /// Where a hostname resolves for arkham's own upstream dials, in place of
  /// DNS: a name and its IPv4 and IPv6 addresses. Config file only.
  #[config(default = {})]
  #[config(layer_attr(arg(skip)))]
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub resolve: BTreeMap<String, Vec<IpAddr>>,
}

/// One rule: env name, allowed hosts, decoy shape, and value source.
#[derive(Debug, Clone, Deserialize, Serialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct RuleCfg {
  /// Env var name: registry key, default fnox key, and the key of its decoy
  /// in a sandbox's decoy table.
  #[validate(length(min = 1, message = "env must not be empty"))]
  pub env: String,
  /// Endpoint rules: the inline real secret (never serialized), winning over
  /// fnox. Database rules: the FAKE connection string the rule states — a
  /// proper `postgres://` URL, so the env var holds a URL — while the real
  /// connection string resolves from the secret source into `real`.
  #[serde(default, skip_serializing)]
  pub value: Option<SecretString>,
  /// Connection-string rules: the real connection string.
  /// Fnox fills it when the key is present. A generated grant fragment may
  /// also state it. That stated value is used only when [`Self::generated`]
  /// is true and fnox has no value. A hand-written rule's stated real is ignored.
  #[serde(default, skip_serializing)]
  pub real: Option<SecretString>,
  /// Set by a generated grant fragment. A stated [`Self::real`] is kept only
  /// when this is true and fnox has no value for the rule. A hand-written
  /// rule leaves it false, and a stated real is ignored.
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub generated: bool,
  /// fnox secret name; defaults to `env`.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub fnox_key: Option<String>,
  /// Raw `scheme://host[:port]` allow entries; unioned with registry hosts.
  #[serde(default)]
  #[validate(custom(function = "validate_allow"))]
  pub allow: Vec<String>,
  /// Explicit fake pattern overriding the registry.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  #[validate(custom(function = "validate_opt_pattern"))]
  pub pattern: Option<String>,
  /// `OAuth2` token-issuer flow overriding the registry.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub oauth2: Option<OAuthFlow>,
  /// Consult the host registry for this rule (default true).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub registry: Option<bool>,
  /// What to do when the value or the hosts are missing.
  #[serde(default)]
  pub if_missing: IfMissing,
  /// Per-entry TLS configuration keyed by the exact `allow` entry string.
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub tls: BTreeMap<String, HostTlsCfg>,
  /// Per-entry SSH key material, keyed by the exact `allow` entry string.
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub ssh: BTreeMap<String, HostSshCfg>,
  /// Where the rule's secret is declared. Never read from or written to a
  /// file: deserializing leaves it [`Origin::Unassigned`], and the loader
  /// that read the rule records its file.
  #[serde(skip)]
  pub origin: Origin,
}

impl RuleCfg {
  /// The scheme a connection-string `value` states when a protocol crate
  /// claims it. `claimed` lists the schemes of the protocol crates the
  /// binary serves.
  #[must_use]
  pub fn claimed_scheme(&self, claimed: &[&'static str]) -> Option<&'static str> {
    let value = self.value.as_ref()?.expose_secret();
    claimed
      .iter()
      .copied()
      .find(|scheme| value.strip_prefix(scheme).is_some_and(|rest| rest.starts_with("://")))
  }

  /// Whether `value` states a fake connection string, whose real string
  /// resolves into [`Self::real`].
  #[must_use]
  pub fn is_connection_string(&self, claimed: &[&'static str]) -> bool {
    self.claimed_scheme(claimed).is_some()
  }

  /// An ssh rule's allow entries are all `ssh://` and its secret is key
  /// material in the `ssh` table: nothing resolves from fnox, and no
  /// registry union may touch the entry list.
  #[must_use]
  pub fn is_ssh(&self) -> bool {
    !self.ssh.is_empty()
  }
}

/// Per-entry TLS configuration, keyed by the rule's own `allow` entry string.
/// The proxy reads `client_cert`, `client_key`, `root_cert` and `guest_tls_mode`;
/// `guest_cert` and `guest_key` are compose-only mount targets inside the
/// guest container and no proxy behavior reads them.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostTlsCfg {
  /// Upstream client certificate (arkham → host), for endpoint entries.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub client_cert: Option<Material>,
  /// Upstream client key, paired with `client_cert`.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub client_key: Option<Material>,
  /// Upstream CA bundle trusting this entry's host, additive to the global
  /// egress trust (webpki roots plus the arkham CA).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub root_cert: Option<Material>,
  /// How the guest leg treats client certificates.
  #[serde(default)]
  pub guest_tls_mode: GuestTlsMode,
  /// Container-internal path the guest's minted certificate mounts at.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub guest_cert: Option<PathBuf>,
  /// Container-internal path the guest's minted key mounts at.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub guest_key: Option<PathBuf>,
}

/// Per-entry SSH key material, keyed by the rule's own `allow` entry string.
/// Both are required for an `ssh://` entry: the resolve step fails closed
/// when either is missing.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostSshCfg {
  /// Real private key (openssh format) the upstream leg presents.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub identity: Option<Material>,
  /// Decoy public key (`authorized_keys` format) the guest leg admits.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub guest_key: Option<Material>,
}

/// `allow` entries must all parse as URI grants.
fn validate_allow(entries: &Vec<String>) -> Result<(), ValidationError> {
  for entry in entries {
    entry.parse::<EndpointScope>().map_err(|err| {
      let mut error = ValidationError::new("allow");
      error.message = Some(format!("bad allow entry `{entry}`: {err}").into());
      error
    })?;
  }
  Ok(())
}

/// Present fake patterns must compile as templates. The validator derive
/// unwraps `Option` fields: `None` skips the check, `Some` lands here.
fn validate_opt_pattern(pattern: &String) -> Result<(), ValidationError> {
  if !pattern.is_empty() {
    validate_pattern(pattern).map_err(|err| {
      let mut error = ValidationError::new("pattern");
      error.message = Some(format!("bad pattern `{pattern}`: {err}").into());
      error
    })?;
  }
  Ok(())
}

/// What to do when a rule cannot be fully resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IfMissing {
  /// Fail startup.
  #[default]
  Error,
  /// Log a warning and drop the rule's grant.
  Warn,
  /// Drop the rule's grant silently.
  Ignore,
}

/// Load config with precedence CLI > env > project > global.
/// Returns the config plus the discovered workspace (`None` when no
/// workspace marker was found and no explicit root was given).
///
/// # Errors
///
/// Returns an error when the working directory is unreadable, when a config
/// layer is malformed, or when an `allow` entry fails to resolve.
pub fn load(cli: &Cli, proxy: Option<&<ProxyCfg as Config>::Layer>) -> Result<(AppConfig, Option<Workspace>), Error> {
  let cwd = env::current_dir().map_err(Error::CurrentDir)?;
  let mut cli_layer = <AppConfig as confique::Config>::Layer::empty();
  if let Some(proxy) = proxy {
    cli_layer.proxy = proxy.clone();
  }

  let mut builder = AppConfig::builder().preloaded(cli_layer).env();
  let project = match &cli.config {
    Some(path) => Some(path.clone()),
    None => discover_project_config(&cwd),
  };
  if let Some(path) = &project
    && path.exists()
  {
    builder = builder.file(path);
  }
  let global = global_config_path().filter(|path| path.exists());
  if let Some(path) = &global {
    builder = builder.file(path);
  }

  let mut config: AppConfig = builder.load()?;
  // confique merges the `rules` map wholesale per winning file, so re-merge
  // by label here: global entries first, project entries replace by label.
  // This second read of the same files is deliberate. confique's builder
  // produces the scalars and this pass produces the rule labels, so a file
  // edited between the two reads yields scalars from one parse and labels
  // from the other. Do not collapse it into a single read without accounting
  // for that.
  config.rules = load_merged_rules(project.as_deref(), global.as_deref())?;
  config.tools = load_merged_tools(project.as_deref(), global.as_deref())?;
  config.validate()?;

  let workspace = resolve_root(None, &cwd).ok().and_then(|root| Workspace::from_root(&root).ok());
  Ok((config, workspace))
}

/// Workspace root `code-workspace` resolves from `start`.
#[must_use]
pub fn workspace_root(start: &Path) -> Option<PathBuf> {
  resolve_root(None, start).ok()
}

/// Locate the project-layer file: resolve the workspace root upward from
/// `start`, then check the unified project config path with a legacy
/// fallback.
#[must_use]
pub fn discover_project_config(start: &Path) -> Option<PathBuf> {
  let root = workspace_root(start)?;
  project_config_file(&root)
}

/// Merge `[rules]` tables by label: global first, project wins wholesale
/// per label. Errors name the file + label. A file that does not exist is
/// no layer at all: generation names the project path even when the
/// workspace has no config yet.
fn load_merged_rules(project: Option<&Path>, global: Option<&Path>) -> Result<BTreeMap<String, RuleCfg>, Error> {
  let mut merged = BTreeMap::new();
  for path in [global, project].into_iter().flatten() {
    let text = match fs::read_to_string(path) {
      Ok(text) => text,
      Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
      Err(source) => {
        return Err(Error::ReadFile {
          path: path.to_path_buf(),
          source,
        });
      }
    };
    let doc: toml::Table = toml::from_str(&text).map_err(|source| Error::ParseFile {
      path: path.to_path_buf(),
      source: Box::new(source),
    })?;
    let Some(rules) = doc.get("rules") else {
      continue;
    };
    let table = rules.as_table().ok_or_else(|| Error::RulesNotTable { path: path.to_path_buf() })?;
    let origin = Origin::direct(path)?;
    for (label, entry) in table {
      let cfg = RuleCfg::deserialize(entry.clone()).map_err(|source| Error::BadRule {
        path: path.to_path_buf(),
        label: label.clone(),
        source: Box::new(source),
      })?;
      merged.insert(
        label.clone(),
        RuleCfg {
          origin: origin.clone(),
          ..cfg
        },
      );
    }
  }
  Ok(merged)
}

/// Merge `[tools]` tables by name: global first, project wins per name.
/// A file that does not exist is no layer at all, as in
/// [`load_merged_rules`].
fn load_merged_tools(project: Option<&Path>, global: Option<&Path>) -> Result<BTreeMap<String, ToolCfg>, Error> {
  let mut merged = BTreeMap::new();
  for path in [global, project].into_iter().flatten() {
    let text = match std::fs::read_to_string(path) {
      Ok(text) => text,
      Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
      Err(source) => {
        return Err(Error::ReadFile {
          path: path.to_path_buf(),
          source,
        });
      }
    };
    let doc: toml::Table = toml::from_str(&text).map_err(|source| Error::ParseFile {
      path: path.to_path_buf(),
      source: Box::new(source),
    })?;
    if let Some(tools) = doc.get("tools") {
      let table = tools.as_table().ok_or_else(|| Error::ToolsNotTable { path: path.to_path_buf() })?;
      for (name, entry) in table {
        let cfg = ToolCfg::deserialize(entry.clone()).map_err(|source| Error::BadTool {
          path: path.to_path_buf(),
          name: name.clone(),
          source: Box::new(source),
        })?;
        merged.insert(name.clone(), cfg);
      }
    }
  }
  Ok(merged)
}

/// Project config directory: `<root>/.config/arkham/`, mirroring the global
/// config directory layout.
#[must_use]
pub fn project_config_dir(root: &Path) -> PathBuf {
  root.join(".config").join("arkham")
}

/// Project-layer file: the unified path first, the legacy flat file when the
/// unified one is absent.
#[must_use]
pub fn project_config_file(root: &Path) -> Option<PathBuf> {
  let unified = project_config_dir(root).join("config.toml");
  if unified.is_file() {
    return Some(unified);
  }
  let legacy = root.join(".config").join("arkham.toml");
  if legacy.is_file() {
    tracing::warn!(path = %legacy.display(), "legacy project config path; move it to .config/arkham/config.toml");
    return Some(legacy);
  }
  None
}

/// Path `arkham init` writes the workspace config to: always the unified one.
#[must_use]
pub fn project_config_write_path(root: &Path) -> PathBuf {
  project_config_dir(root).join("config.toml")
}

/// Project registry overrides: `<root>/.config/arkham/rules.d/`.
#[must_use]
pub fn project_rules_dir(root: &Path) -> PathBuf {
  project_config_dir(root).join("rules.d")
}

/// Project profile roots: `<root>/.config/arkham/profiles/`.
#[must_use]
pub fn project_profiles_dir(root: &Path) -> PathBuf {
  project_config_dir(root).join("profiles")
}

/// Project registry overrides for the workspace enclosing the working
/// directory, when one encloses it.
#[must_use]
pub fn cwd_project_rules_dir() -> Option<PathBuf> {
  let cwd = env::current_dir().ok()?;
  let root = resolve_root(None, &cwd).ok()?;
  Some(project_rules_dir(&root))
}

/// One profile dir name: a single path segment, never `.` or `..`.
#[must_use]
pub fn valid_profile(name: &str) -> bool {
  !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\')
}

/// The parent a profile inherits off, from its `profile.toml` cookie. The
/// first layer holding a cookie wins outright, project before global: a
/// cookie without a `parent` key inherits the shared base directly, it does
/// not fall through to the other layer's cookie. No cookie at all means the
/// shared base. The shared base itself takes no parent.
fn profile_parent(project: Option<&Path>, global: Option<&Path>, profile: &str) -> Result<Option<String>, Error> {
  for layer in [project, global].into_iter().flatten() {
    let cookie = layer.join(profile).join("profile.toml");
    if !cookie.is_file() {
      continue;
    }
    let text = std::fs::read_to_string(&cookie).map_err(|source| Error::ReadFile {
      path: cookie.clone(),
      source,
    })?;
    let doc: toml::Table = toml::from_str(&text).map_err(|source| Error::ParseFile {
      path: cookie.clone(),
      source: Box::new(source),
    })?;
    let Some(parent) = doc.get("profile").and_then(|table| table.get("parent")) else {
      return Ok(None);
    };
    let Some(parent) = parent.as_str() else {
      return Err(Error::ProfileParentNotString { path: cookie.clone() });
    };
    if profile == SHARED_PROFILE {
      return Err(Error::SharedProfileParent { path: cookie.clone() });
    }
    if !valid_profile(parent) {
      return Err(Error::BadProfileParent {
        path: cookie.clone(),
        parent: parent.to_string(),
      });
    }
    return Ok(Some(parent.to_string()));
  }
  Ok(None)
}

/// Inheritance chain for `selected`, nearest first, ending at the shared
/// base. A profile missing from every layer resolves to the shared base
/// alone only when nothing names it; the selected profile missing everywhere
/// warns, since that is usually a misspelled `[workspace] profile`.
///
/// # Errors
///
/// Returns an error on an inheritance cycle, an invalid parent name, a
/// parent no layer holds, or a parent on the shared base.
pub fn profile_chain(project: Option<&Path>, global: Option<&Path>, selected: &str) -> Result<Vec<String>, Error> {
  if !valid_profile(selected) {
    return Err(Error::BadProfileName {
      name: selected.to_string(),
    });
  }
  let mut chain = vec![selected.to_string()];
  let mut name = selected.to_string();
  loop {
    if name == SHARED_PROFILE {
      profile_parent(project, global, &name)?;
      break;
    }
    let parent = profile_parent(project, global, &name)?.unwrap_or_else(|| SHARED_PROFILE.to_string());
    if chain.contains(&parent) {
      return Err(Error::ProfileCycle { parent: parent.clone() });
    }
    let held = parent == SHARED_PROFILE || [project, global].into_iter().flatten().any(|layer| layer.join(&parent).is_dir());
    if !held {
      return Err(Error::ProfileParentMissing {
        name: name.clone(),
        parent: parent.clone(),
      });
    }
    chain.push(parent.clone());
    name = parent;
  }
  let held = [project, global].into_iter().flatten().any(|layer| layer.join(selected).is_dir());
  if !held && selected != SHARED_PROFILE {
    tracing::warn!(
      profile = selected,
      "selected profile holds no directory in any layer; only shared tools mount"
    );
  }
  Ok(chain)
}

/// The global config file: `$ARKHAM_CONFIG`, else `arkham/config.toml`
/// under the per-user config root; `None` when no config root resolves.
#[must_use]
pub fn global_config_path() -> Option<PathBuf> {
  if let Ok(path) = env::var("ARKHAM_CONFIG") {
    return Some(PathBuf::from(path));
  }
  user_config_file(Path::new("arkham").join("config.toml"))
}

/// Per-user config roots in lookup order. macOS checks the platform
/// directory, then the XDG one (`$XDG_CONFIG_HOME`, else `~/.config`), where
/// command-line tools keep theirs.
#[must_use]
pub fn user_config_dirs() -> Vec<PathBuf> {
  let platform = dirs::config_dir();
  let xdg = xdg_config_dir().filter(|xdg| platform.as_ref() != Some(xdg));
  platform.into_iter().chain(xdg).collect()
}

#[cfg(target_os = "macos")]
fn xdg_config_dir() -> Option<PathBuf> {
  use etcetera::BaseStrategy as _;
  etcetera::base_strategy::Xdg::new().ok().map(|xdg| xdg.config_dir())
}

#[cfg(not(target_os = "macos"))]
fn xdg_config_dir() -> Option<PathBuf> {
  None
}

/// `relative` under the first per-user config root that holds it, else under
/// the first root, so a file not yet created lands in the platform default.
#[must_use]
pub fn user_config_file(relative: impl AsRef<Path>) -> Option<PathBuf> {
  let candidates: Vec<PathBuf> = user_config_dirs().iter().map(|root| root.join(relative.as_ref())).collect();
  candidates.iter().find(|path| path.exists()).or_else(|| candidates.first()).cloned()
}

/// Per-user state root: the platform state directory, else its data
/// directory where the platform has no state directory (macOS).
#[must_use]
pub fn user_state_dir() -> Option<PathBuf> {
  dirs::state_dir().or_else(dirs::data_dir)
}

/// The state directory the sandbox store lives under: `state_dir` when set,
/// else `arkham` under the per-user state root; [`Error::NoStateDir`] when
/// neither is available.
pub(crate) fn state_dir(proxy: &ProxyCfg) -> Result<PathBuf, Error> {
  if let Some(dir) = &proxy.state_dir {
    return Ok(dir.clone());
  }
  user_state_dir().map(|dir| dir.join("arkham")).ok_or(Error::NoStateDir)
}

/// Directory holding the global config file, and `rules.d` beside it.
#[must_use]
pub fn config_dir() -> Option<PathBuf> {
  global_config_path().and_then(|path| path.parent().map(Path::to_path_buf))
}

/// Registry override directory: `rules.d` beside the global config file.
#[must_use]
pub fn rules_dir() -> Option<PathBuf> {
  config_dir().map(|dir| dir.join("rules.d"))
}

impl AppConfig {
  fn validate(&self) -> Result<(), Error> {
    let mut env_names: BTreeMap<&str, &str> = BTreeMap::new();
    for (label, rule) in &self.rules {
      if let Some(previous) = env_names.insert(rule.env.as_str(), label.as_str()) {
        return Err(Error::DuplicateEnv {
          previous: previous.to_string(),
          label: label.clone(),
          env: rule.env.clone(),
        });
      }
      rule.validate().map_err(|source| Error::InvalidRule {
        label: label.clone(),
        source,
      })?;
      if let Some(value) = &rule.value
        && value.expose_secret().is_empty()
      {
        return Err(Error::EmptyValue { label: label.clone() });
      }
      for entry in &rule.allow {
        if let Ok(scope) = entry.parse::<EndpointScope>()
          && matches!(scope.host, HostPat::Any)
        {
          tracing::warn!(label, entry, "grant matches any host; secret is exfil-risky");
        }
      }
      if let Some(flow) = &rule.oauth2 {
        validate_flow(flow, "config", label)?;
      }
    }
    Ok(())
  }
}

/// `template` with its last encoded segment resized so a render is `len`
/// bytes long, given that it renders `rendered` bytes now. `None` when the
/// last `{...}` is no encoded segment, or when the rest of the template
/// alone reaches `len`.
#[must_use]
pub fn fit_template(template: &str, rendered: usize, len: usize) -> Option<String> {
  let open = template.rfind('{')?;
  let after = template.get(open + 1..)?;
  let close = after.find('}')?;
  let (kind, count) = after.get(..close)?.split_once(':')?;
  Encoding::parse(kind)?;
  let count = count.parse::<usize>().ok()?;
  let fitted = count
    .checked_add(len)?
    .checked_sub(rendered)
    .filter(|fitted| (1..=MAX_PATTERN_COUNT).contains(fitted))?;
  let head = template.get(..open)?;
  let tail = after.get(close + 1..)?;
  Some(format!("{head}{{{kind}:{fitted}}}{tail}"))
}

/// Validate an explicit `pattern` template: every `{...}` must be a known
/// encoding (`hex`, `d`, `base62`) with a nonzero count. Rejects typos that
/// would otherwise render silently wrong (`{bogus:10}` → base62) or empty
/// (`{hex:0}` → skipped grant).
///
/// # Errors
///
/// Returns an error naming the offending encoding or count when a `{...}` segment
/// names no known encoding or carries a zero count.
pub fn validate_pattern(pattern: &str) -> Result<(), String> {
  let mut rest = pattern;
  while let Some(open) = rest.find('{') {
    let after = &rest[open + 1..];
    let Some(close) = after.find('}') else {
      return Err("unclosed `{`".to_string());
    };
    let body = &after[..close];
    let valid = match body.split_once(':') {
      Some((kind, count)) if matches!(kind, "hex" | "d" | "base62") && !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()) => {
        count.parse::<usize>().is_ok_and(|n| n > 0)
      }
      _ => false,
    };
    if !valid {
      return Err(format!(
        "bad encoding `{{{body}}}`: expected {{hex:N}}, {{d:N}}, or {{base62:N}} with N > 0"
      ));
    }
    rest = &after[close + 1..];
  }
  Ok(())
}

/// A validated fake-template encoding: only these three render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
  Hex,
  Decimal,
  Base62,
}

impl Encoding {
  /// Parse an encoding name; `None` for anything `validate_pattern` rejects.
  fn parse(kind: &str) -> Option<Self> {
    match kind {
      "hex" => Some(Self::Hex),
      "d" => Some(Self::Decimal),
      "base62" => Some(Self::Base62),
      _ => None,
    }
  }

  /// Stable seed tag so each encoding streams independently per index.
  fn tag(self) -> &'static str {
    match self {
      Self::Hex => "hex",
      Self::Decimal => "d",
      Self::Base62 => "base62",
    }
  }
}

/// Upper bound on one pattern segment's count. Patterns come from config
/// and the bundled registry; real decoys are token-sized.
const MAX_PATTERN_COUNT: usize = 4096;

/// `template` rendered with every `{encoding:count}` segment filled from
/// `seed`; segments that are not a known encoding render literally.
#[must_use]
pub fn render_template(template: &str, seed: &str) -> String {
  let mut out = String::new();
  let mut rest = template;
  while let Some(open) = rest.find('{') {
    out.push_str(&rest[..open]);
    let after = &rest[open + 1..];
    let Some(close) = after.find('}') else {
      out.push_str(&rest[open..]);
      return out;
    };
    let body = &after[..close];
    // Unknown encodings and unparseable counts render literally: silently
    // emitting base62 (or nothing) would mint the wrong decoy shape.
    let literal = |out: &mut String| {
      out.push('{');
      out.push_str(body);
      out.push('}');
    };
    let validated = match body.split_once(':') {
      Some((kind, count_raw)) if !count_raw.is_empty() && count_raw.bytes().all(|b| b.is_ascii_digit()) => {
        match (Encoding::parse(kind), count_raw.parse::<usize>()) {
          // A count past the cap renders literally: an absurd pattern is a
          // config mistake, not a multi-gigabyte decoy to grind out.
          (Some(encoding), Ok(count)) if count <= MAX_PATTERN_COUNT => Some((encoding, count)),
          _ => None,
        }
      }
      _ => None,
    };
    match validated {
      Some((encoding, count)) => out.push_str(&fill_encoding(seed, encoding, count)),
      None => literal(&mut out),
    }
    rest = &after[close + 1..];
  }
  out.push_str(rest);
  out
}

/// Render `count` chars of `verb` from `seed`. Every encoding is a library
/// call: `hex::encode`, `base62::encode`, or std `Display` for decimal.
fn fill_encoding(seed: &str, encoding: Encoding, count: usize) -> String {
  let mut out = String::with_capacity(count);
  let mut index = 0;
  while out.len() < count {
    let digest = Sha256::digest(format!("{}:{}:{index}", seed, encoding.tag()).as_bytes());
    match encoding {
      Encoding::Hex => out.push_str(&hex::encode(digest)),
      Encoding::Decimal => {
        let head: [u8; 4] = digest.get(..4).and_then(|bytes| bytes.try_into().ok()).unwrap_or([0; 4]);
        out.push_str(&u32::from_be_bytes(head).to_string());
      }
      Encoding::Base62 => {
        let mut word = [0u8; 16];
        if let (Some(bytes), Some(slot)) = (digest.get(..16), word.get_mut(..16)) {
          slot.copy_from_slice(bytes);
        }
        out.push_str(&base62::encode(u128::from_be_bytes(word)));
      }
    }
    index += 1;
  }
  out.truncate(count);
  out
}

/// One sample entry per map-valued table, serialized for the reference
/// `arkham config` appends to the schema template. Drift is compile-checked:
/// every literal below names all fields of its struct, so a new field fails
/// the build until the sample states it, and
/// `reference_samples_name_every_setting` fails when the serializer then
/// hides one. No production type carries reference-only baggage.
///
/// # Errors
///
/// Returns an error when the in-repo sample literals fail to serialize.
pub fn reference_samples() -> Result<String, Error> {
  #[derive(Serialize)]
  struct Samples<'a> {
    rules: BTreeMap<&'a str, RuleCfg>,
    plugins: BTreeMap<&'a str, PluginCfg>,
    tools: BTreeMap<&'a str, ToolCfg>,
    workspace: WorkspaceSamples,
  }
  #[derive(Serialize)]
  struct WorkspaceSamples {
    file_rewrite: Vec<FileRewrite>,
  }
  let mut rule_tls = BTreeMap::new();
  rule_tls.insert(
    "https://api.example".to_string(),
    HostTlsCfg {
      client_cert: Some(PathBuf::from("/certs/client.pem").into()),
      client_key: Some(PathBuf::from("/certs/client.key").into()),
      root_cert: Some(PathBuf::from("/certs/bundle.pem").into()),
      guest_tls_mode: GuestTlsMode::Mtls,
      guest_cert: Some("{home}/.certs/client.pem".into()),
      guest_key: Some("{home}/.certs/client.key".into()),
    },
  );
  let rule = RuleCfg {
    env: "EXAMPLE_TOKEN".to_string(),
    value: None,
    real: None,
    generated: false,
    fnox_key: Some("EXAMPLE_FNOX_KEY".to_string()),
    allow: vec!["https://api.example".to_string(), "ssh://git.example".to_string()],
    pattern: Some("example_{hex:32}".to_string()),
    oauth2: Some(OAuthFlow {
      flow: FlowKind::AuthorizationCode,
      token_url: "https://auth.example/token".to_string(),
      authorize_url: Some("https://auth.example/authorize".to_string()),
      refresh_url: Some("https://auth.example/refresh".to_string()),
      rotates_refresh: true,
      token_fields: vec!["access_token".to_string(), "refresh_token".to_string()],
      client_id: Some("example-client".to_string()),
      client_secret: Some("EXAMPLE_CLIENT_SECRET".to_string()),
      access_key: Some("EXAMPLE_ACCESS_TOKEN".to_string()),
      refresh_key: None,
      env: None,
    }),
    registry: Some(true),
    if_missing: IfMissing::Warn,
    tls: rule_tls,
    ssh: BTreeMap::from([(
      "ssh://git.example".to_string(),
      HostSshCfg {
        identity: Some(PathBuf::from("/etc/arkham/ssh/example.identity").into()),
        guest_key: Some(PathBuf::from("/etc/arkham/ssh/example.guest_key").into()),
      },
    )]),
    origin: Origin::Unassigned,
  };
  let samples = Samples {
    rules: [("example", rule)].into_iter().collect(),
    plugins: [(
      "example",
      PluginCfg {
        path: "target/plugins/example.wasm".into(),
        allow: vec!["https://api.example".to_string()],
        direction: PluginDirection::Both,
      },
    )]
    .into_iter()
    .collect(),
    tools: [(
      "example",
      ToolCfg {
        config_dir: "{home}/.example".to_string(),
      },
    )]
    .into_iter()
    .collect(),
    workspace: WorkspaceSamples {
      file_rewrite: vec![FileRewrite {
        source: "~/.example/settings".into(),
        dest: "{home}/.example/settings".to_string(),
        envs: vec!["EXAMPLE_TOKEN".to_string()],
        format: Some(RewriteFormat::Kubeconfig),
      }],
    },
  };
  let mut out = String::from("\n# ── Map-valued tables: one sample entry each; copy and rename the key ──\n\n");
  out.push_str("# `value` and `real` never serialize (secrets): `value` is the inline\n# real secret (or the database rule's FAKE postgres:// URL), `real` is the\n# database rule's REAL string, resolved from the secret source.\n\n");
  out.push_str(&toml::to_string_pretty(&samples).map_err(|source| Error::SerializeSamples { source })?);
  Ok(out)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::ffi::OsStr;
  use std::io::Write as _;

  use crate::decoys::random_decoy;
  use crate::scope::Scope;

  use arkham_test_support::IsolatedHome;
  use clap::Parser as _;
  use test_context::test_context;

  /// Remove the `ARKHAM_*` variables `IsolatedHome` does not own.
  fn scrub_env() {
    for key in ["ARKHAM_LISTEN", "ARKHAM_CA_FILE", "ARKHAM_HANDOFF_SOCKET", "ARKHAM_HANDOFF_UID"] {
      // SAFETY: test-only mutation, serialized by `IsolatedHome`.
      unsafe { env::remove_var(key) };
    }
  }

  /// Test-only env write; callers run under `IsolatedHome`.
  fn set_env(key: &str, value: impl AsRef<OsStr>) {
    // SAFETY: test-only mutation, serialized by `IsolatedHome`.
    unsafe { env::set_var(key, value) };
  }

  fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
      fs::create_dir_all(parent).unwrap();
    }
    let mut file = fs::File::create(path).unwrap();
    file.write_all(body.as_bytes()).unwrap();
  }

  #[derive(clap::Parser)]
  struct TestCli {
    #[command(flatten)]
    cli: Cli,
  }

  fn cli_for(argv: &[&str]) -> Cli {
    TestCli::try_parse_from(argv).unwrap().cli
  }

  /// Enter `dir` as the process cwd, restoring the previous one on drop.
  struct CwdGuard(PathBuf);

  impl CwdGuard {
    fn enter(dir: &Path) -> Self {
      let previous = env::current_dir().unwrap();
      env::set_current_dir(dir).unwrap();
      Self(previous)
    }
  }

  impl Drop for CwdGuard {
    fn drop(&mut self) {
      env::set_current_dir(&self.0).unwrap();
    }
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn overlay_merges_proxy_scalar_and_rules_by_label(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    let project_root = dir.path().join("proj");
    let project = project_root.join(".config").join("arkham.toml");
    write_file(
      &global,
      r#"
[proxy]
listen = "127.0.0.1:1111"
[rules.a]
env = "A_TOKEN"
value = "global-a"
allow = ["https://a.example"]
[rules.b]
env = "B_TOKEN"
value = "global-b"
allow = ["https://b.example"]
"#,
    );
    write_file(
      &project,
      r#"
[proxy]
listen = "127.0.0.1:2222"
[rules.b]
env = "B_TOKEN"
value = "project-b"
allow = ["https://b.example"]
[rules.c]
env = "C_TOKEN"
value = "project-c"
allow = ["https://c.example"]
"#,
    );
    set_env("ARKHAM_CONFIG", &global);
    let nested = project_root.join("crates").join("inner");
    write_file(&project_root.join("Cargo.toml"), "[workspace]\n");
    fs::create_dir_all(&nested).unwrap();
    let _cwd = CwdGuard::enter(&nested);
    let cli = cli_for(&["arkham"]);
    let (config, _ws) = load(&cli, None).unwrap();
    assert_eq!(config.proxy.listen.to_string(), "127.0.0.1:2222");
    assert_eq!(config.rules["a"].value.as_ref().unwrap().expose_secret(), "global-a");
    assert_eq!(config.rules["b"].value.as_ref().unwrap().expose_secret(), "project-b");
    assert_eq!(config.rules["c"].value.as_ref().unwrap().expose_secret(), "project-c");
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn a_config_flag_pointing_at_nothing_yields_the_global_layer_alone(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(
      &global,
      r#"
[rules.a]
env = "A_TOKEN"
value = "global-a"
allow = ["https://a.example"]
"#,
    );
    set_env("ARKHAM_CONFIG", &global);
    let missing = dir.path().join("fresh").join(".config").join("arkham").join("config.toml");
    let cli = cli_for(&["arkham", "--config", missing.to_str().unwrap()]);
    let (config, _) = load(&cli, None).unwrap();
    assert_eq!(config.rules["a"].value.as_ref().unwrap().expose_secret(), "global-a");
    assert_eq!(
      config.rules.len(),
      1,
      "a project file that does not exist is no project layer at all"
    );
    scrub_env();
  }

  #[test]
  fn merged_rules_are_attributed_to_the_file_that_declares_them() {
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global").join("config.toml");
    let project_root = dir.path().join("proj");
    let project = project_root.join(".config").join("arkham.toml");
    write_file(&global, "[rules.a]\nenv = \"A_TOKEN\"\nvalue = \"global-a\"\n");
    write_file(&project, "[rules.b]\nenv = \"B_TOKEN\"\nvalue = \"project-b\"\n");
    let rules = load_merged_rules(Some(&project), Some(&global)).unwrap();
    let canonical = |path: &Path| fs::canonicalize(path).unwrap();
    assert_eq!(
      rules["a"].origin,
      Origin::Declared {
        file: global,
        loaded_by: vec![canonical(&dir.path().join("global"))],
      }
    );
    assert_eq!(
      rules["b"].origin,
      Origin::Declared {
        file: project,
        loaded_by: vec![canonical(&project_root.join(".config"))],
      }
    );
    let roots = [canonical(&project_root)];
    assert_eq!(rules["a"].origin.scope(&roots).unwrap(), Scope::Global);
    assert_eq!(rules["b"].origin.scope(&roots).unwrap(), Scope::Project(canonical(&project_root)));
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn unified_project_path_wins_over_the_legacy_flat_file(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let project_root = dir.path().join("proj");
    write_file(&project_root.join("Cargo.toml"), "[workspace]\n");
    write_file(
      &project_root.join(".config").join("arkham.toml"),
      "[proxy]\nlisten = \"127.0.0.1:2222\"\n",
    );
    write_file(
      &project_root.join(".config").join("arkham").join("config.toml"),
      "[proxy]\nlisten = \"127.0.0.1:3333\"\n",
    );
    let nested = project_root.join("inner");
    std::fs::create_dir_all(&nested).unwrap();
    let _cwd = CwdGuard::enter(&nested);
    assert_eq!(
      discover_project_config(&nested),
      Some(project_root.join(".config").join("arkham").join("config.toml"))
    );
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    assert_eq!(config.proxy.listen.to_string(), "127.0.0.1:3333");
    assert_eq!(WorkspaceCfg::default().profile_name(), SHARED_PROFILE);
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn tools_merge_by_name_with_project_winning(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    let project_root = dir.path().join("proj");
    write_file(
      &global,
      "[tools.pi]\nconfig_dir = \"{home}/.pi\"\n[tools.gh]\nconfig_dir = \"{home}/.config/gh\"\n",
    );
    write_file(
      &project_root.join(".config").join("arkham.toml"),
      "[workspace]\nprofile = \"work\"\n[tools.pi]\nconfig_dir = \"{home}/.pi-proj\"\n",
    );
    write_file(&project_root.join("Cargo.toml"), "[workspace]\n");
    set_env("ARKHAM_CONFIG", &global);
    let _cwd = CwdGuard::enter(&project_root);
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    assert_eq!(config.tools["pi"].config_dir, "{home}/.pi-proj");
    assert_eq!(config.tools["gh"].config_dir, "{home}/.config/gh");
    assert_eq!(config.workspace.profile_name(), "work");
    scrub_env();
  }

  #[test]
  fn profile_chain_follows_cookies_project_first() {
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("g").join("profiles");
    let project = dir.path().join("p").join("profiles");
    for d in [
      global.join("__shared__"),
      global.join("mid"),
      project.join("leaf"),
      project.join("mid"),
    ] {
      std::fs::create_dir_all(&d).unwrap();
    }
    write_file(&global.join("mid").join("profile.toml"), "[profile]\nparent = \"__shared__\"\n");
    write_file(&project.join("leaf").join("profile.toml"), "[profile]\nparent = \"mid\"\n");
    let chain = profile_chain(Some(project.as_path()), Some(global.as_path()), "leaf").unwrap();
    assert_eq!(chain, vec!["leaf", "mid", "__shared__"]);
    write_file(&project.join("leaf").join("profile.toml"), "[profile]\nparent = \"ghost\"\n");
    let err = profile_chain(Some(project.as_path()), Some(global.as_path()), "leaf").unwrap_err();
    assert!(err.to_string().contains("ghost"), "{err:?}");
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn precedence_cli_beats_env_beats_project_beats_global(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    let project_root = dir.path().join("proj");
    write_file(&global, "[proxy]\nlisten = \"127.0.0.1:1111\"\n");
    write_file(
      &project_root.join(".config").join("arkham.toml"),
      "[proxy]\nlisten = \"127.0.0.1:2222\"\n",
    );
    set_env("ARKHAM_CONFIG", &global);
    let nested = project_root.join("crates").join("inner");
    write_file(&project_root.join("Cargo.toml"), "[workspace]\n");
    fs::create_dir_all(&nested).unwrap();
    let _cwd = CwdGuard::enter(&nested);
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    assert_eq!(config.proxy.listen.to_string(), "127.0.0.1:2222");
    set_env("ARKHAM_LISTEN", "127.0.0.1:3333");
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    assert_eq!(config.proxy.listen.to_string(), "127.0.0.1:3333");
    let mut proxy = <ProxyCfg as Config>::Layer::empty();
    proxy.listen = Some("127.0.0.1:4444".parse().unwrap());
    let (config, _) = load(&cli_for(&["arkham"]), Some(&proxy)).unwrap();
    assert_eq!(config.proxy.listen.to_string(), "127.0.0.1:4444");
    // the handshake budget defaults to 10 and layers like everything else
    assert_eq!(config.proxy.handshake_timeout_secs, 10);
    set_env("ARKHAM_HANDSHAKE_TIMEOUT_SECS", "3");
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    assert_eq!(config.proxy.handshake_timeout_secs, 3);
    let mut proxy = <ProxyCfg as Config>::Layer::empty();
    proxy.handshake_timeout_secs = Some(5);
    let (config, _) = load(&cli_for(&["arkham"]), Some(&proxy)).unwrap();
    assert_eq!(config.proxy.handshake_timeout_secs, 5);
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn resolve_overrides_load_from_the_config_file(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(&global, "[proxy.resolve]\n\"api.example.test\" = [\"127.0.0.1\", \"::1\"]\n");
    set_env("ARKHAM_CONFIG", &global);
    let _cwd = CwdGuard::enter(dir.path());
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    let expected: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    assert_eq!(config.proxy.resolve.get("api.example.test"), Some(&expected));
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn config_flag_replaces_project_layer(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    let override_file = dir.path().join("override.toml");
    write_file(&global, "[proxy]\nlisten = \"127.0.0.1:1111\"\n");
    write_file(&override_file, "[proxy]\nlisten = \"127.0.0.1:5555\"\n");
    set_env("ARKHAM_CONFIG", &global);
    let markerless = dir.path().join("markerless");
    fs::create_dir_all(&markerless).unwrap();
    let _cwd = CwdGuard::enter(&markerless);
    let cli = cli_for(&["arkham", "--config", override_file.to_str().unwrap()]);
    let (config, _) = load(&cli, None).unwrap();
    assert_eq!(config.proxy.listen.to_string(), "127.0.0.1:5555");
    scrub_env();
  }

  #[test]
  fn discovery_finds_workspace_root_from_nested_subdir() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("ws");
    let nested = root.join("crates").join("inner");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    write_file(&root.join("Cargo.toml"), "[workspace]\n");
    let project = root.join(".config").join("arkham.toml");
    write_file(&project, "[proxy]\n");
    assert_eq!(discover_project_config(&nested), Some(project));
    fs::remove_file(root.join(".config").join("arkham.toml")).unwrap();
    assert_eq!(discover_project_config(&nested), None);
  }

  #[test]
  fn discovery_bare_dir_yields_no_project_layer() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(discover_project_config(dir.path()), None);
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn rule_value_is_optional_and_defaults_absent(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(
      &global,
      r#"
[rules.gh]
env = "GITHUB_TOKEN"
"#,
    );
    set_env("ARKHAM_CONFIG", &global);
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    let rule = &config.rules["gh"];
    assert!(rule.value.is_none());
    assert_eq!(rule.allow, [] as [String; 0]);
    assert_eq!(rule.if_missing, IfMissing::Error);
    assert_eq!(rule.registry, None);
    assert!(rule.fnox_key.is_none());
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn rule_parses_every_new_field(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(
      &global,
      r#"
[rules.gh]
env = "GITHUB_TOKEN"
value = "inline"
fnox_key = "GH_PAT"
allow = ["https://ghe.corp.example"]
pattern = "ghp_{hex:40}"
registry = false
if_missing = "warn"
"#,
    );
    set_env("ARKHAM_CONFIG", &global);
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    let rule = &config.rules["gh"];
    assert_eq!(rule.fnox_key.as_deref(), Some("GH_PAT"));
    assert_eq!(rule.registry, Some(false));
    assert_eq!(rule.if_missing, IfMissing::Warn);
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn an_ssh_rule_loads_its_key_material_from_the_file(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(
      &global,
      r#"
[rules.ssh]
env = "SSH_KEY"
registry = false
if_missing = "ignore"
allow = ["ssh://git.example"]

[rules.ssh.ssh."ssh://git.example"]
identity = "/etc/arkham/ssh/t.identity"
guest_key = "/etc/arkham/ssh/t.guest_key"
"#,
    );
    set_env("ARKHAM_CONFIG", &global);
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    let rule = &config.rules["ssh"];
    assert_eq!(rule.allow, ["ssh://git.example"]);
    let entry = &rule.ssh["ssh://git.example"];
    assert_eq!(entry.identity, Some(PathBuf::from("/etc/arkham/ssh/t.identity").into()));
    assert_eq!(entry.guest_key, Some(PathBuf::from("/etc/arkham/ssh/t.guest_key").into()));
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn rules_dir_sits_beside_the_config_file(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    set_env("ARKHAM_CONFIG", &global);
    assert_eq!(rules_dir(), Some(dir.path().join("rules.d")));
    scrub_env();
  }

  #[test]
  fn absurd_pattern_counts_render_literally() {
    assert_eq!(render_template("{hex:4097}", "seed"), "{hex:4097}");
    assert_eq!(render_template("{hex:4096}", "seed").len(), 4096);
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn validate_rejects_bad_entries(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(&global, "[rules.bad]\nenv = \"B\"\nvalue = \"v\"\nallow = [\"gopher://h\"]\n");
    set_env("ARKHAM_CONFIG", &global);
    let err = load(&cli_for(&["arkham"]), None).unwrap_err();
    assert!(err.to_string().contains("gopher://h"), "{err:?}");
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn validate_rejects_empty_env(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(&global, "[rules.bad]\nenv = \"\"\nvalue = \"v\"\nallow = [\"https://h.example\"]\n");
    set_env("ARKHAM_CONFIG", &global);
    let message = load(&cli_for(&["arkham"]), None).unwrap_err().to_string();
    assert!(message.contains("rule `bad`"), "{message}");
    assert!(message.contains("env: env must not be empty"), "{message}");
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn validate_rejects_a_bad_pattern(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(
      &global,
      "[rules.bad]\nenv = \"B\"\nvalue = \"v\"\nallow = [\"https://h.example\"]\npattern = \"{bogus:10}\"\n",
    );
    set_env("ARKHAM_CONFIG", &global);
    let message = load(&cli_for(&["arkham"]), None).unwrap_err().to_string();
    assert!(message.contains("rule `bad`"), "{message}");
    assert!(message.contains("pattern: bad pattern"), "{message}");
    assert!(message.contains("{bogus:10}"), "{message}");
    scrub_env();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn any_host_allow_still_loads(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(&global, "[rules.wide]\nenv = \"W\"\nvalue = \"v\"\nallow = [\"https://*\"]\n");
    set_env("ARKHAM_CONFIG", &global);
    let (config, _) = load(&cli_for(&["arkham"]), None).unwrap();
    assert_eq!(config.rules["wide"].allow, ["https://*"]);
    scrub_env();
  }

  #[test]
  fn validate_rejects_bad_patterns() {
    validate_pattern("sk_live_{base62:24}").unwrap();
    validate_pattern("prefix_{hex:8}").unwrap();
    validate_pattern("{hex:0}").unwrap_err();
    validate_pattern("{bogus:10}").unwrap_err();
    validate_pattern("unclosed_{hex:8").unwrap_err();
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn duplicate_env_names_rejected(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    write_file(
      &global,
      r#"
[rules.a]
env = "A_TOKEN"
value = "a"
allow = ["https://a.example"]
[rules.b]
env = "A_TOKEN"
value = "b"
allow = ["https://b.example"]
"#,
    );
    set_env("ARKHAM_CONFIG", &global);
    let err = load(&cli_for(&["arkham"]), None).unwrap_err();
    assert!(err.to_string().contains("share env name"), "{err:?}");
    scrub_env();
  }

  #[test]
  fn unknown_encoding_renders_literally() {
    assert_eq!(render_template("{bogus:10}", "seed"), "{bogus:10}");
    assert_eq!(render_template("a{bogus:10}b", "seed"), "a{bogus:10}b");
    assert_eq!(random_decoy("{bogus:10}", None), "{bogus:10}");
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn compose_workspace_settings_are_rejected(_ctx: &mut IsolatedHome) {
    scrub_env();
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.toml");
    set_env("ARKHAM_CONFIG", &global);
    for setting in [
      "name = \"old\"",
      "init = \"old\"",
      "home = \"/old\"",
      "ports = [3000]",
      "expose = []",
      "devices = []",
      "cap_add = []",
      "networks = []",
      "extra_hosts = []",
      "image = \"old\"",
      "build = {}",
    ] {
      write_file(&global, &format!("[workspace]\n{setting}\n"));
      assert!(load(&cli_for(&["arkham"]), None).is_err(), "{setting} was accepted");
    }
    scrub_env();
  }

  /// `$VAR`, `${VAR}` and `${VAR:-default}` all collect from every setting
  /// that interpolates, plus the extras; `$` alone and non-names do not.
  #[test]
  fn referenced_variables_collect_dollar_references_and_skip_noise() {
    let workspace = WorkspaceCfg {
      include: vec![PathBuf::from("$HOME/.cargo/${TOOL_BIN:-tool}/x")],
      file_rewrite: vec![FileRewrite {
        source: PathBuf::from("${UNBRACED}.npmrc"),
        dest: "{home}/.npmrc".to_string(),
        envs: vec!["NPM_TOKEN".to_string()],
        format: None,
      }],
      ..WorkspaceCfg::default()
    };
    let names = workspace.referenced_variables(&["$HOME"]);
    assert!(names.contains("HOME"));
    assert!(names.contains("TOOL_BIN"));
    assert!(names.contains("UNBRACED"));
    assert!(names.contains("NPM_TOKEN"));
    assert!(!names.contains("1"));
    assert!(!names.contains(""));
  }

  /// Braced references collect the name before `:-`, and a missing closing
  /// brace collects nothing.
  #[test]
  fn referenced_variables_collect_inside_composed_values() {
    let workspace = WorkspaceCfg {
      include: vec![PathBuf::from("https://${REGISTRY_HOST}/v2/${MISSING")],
      ..WorkspaceCfg::default()
    };
    assert_eq!(workspace.referenced_variables(&[]), BTreeSet::from(["REGISTRY_HOST".to_string()]));
  }

  /// `arkham config` prints this: every setting, its default, and the doc
  /// comment explaining it, so undiscovered settings surface here first.
  #[test]
  fn config_template_lists_every_setting_with_its_default() {
    let template = confique::toml::template::<AppConfig>(confique::toml::FormatOptions::default());
    // Defaults render even though no config file names them.
    assert!(template.contains("handshake_timeout_secs = 10"), "{template}");
    assert!(template.contains("listen = \"127.0.0.1:8080\""), "{template}");
    // Every configurable table appears, including the maps.
    for section in ["[proxy]", "[workspace]", "#rules", "#plugins", "#tools", "#file_rewrite"] {
      assert!(template.contains(section), "missing `{section}` in:\n{template}");
    }
    // Doc comments travel with the settings they explain.
    assert!(template.contains("Default value"), "{template}");
    // Derived from the schema, never from values, and every line is
    // commented out: the template is a reference, never live config.
    assert!(!template.contains("\nvalue ="), "{template}");
  }

  /// Every field the sample literals name must survive serialization into
  /// the reference. The literals in [`reference_samples`] are exhaustive
  /// over their structs, so a new field fails to compile until sampled
  /// there; this test then fails if a skip attribute hides it anyway.
  #[test]
  fn reference_samples_name_every_setting() {
    let samples = reference_samples().expect("in-repo literals serialize");
    for name in [
      "[rules.example]",
      "env",
      "fnox_key",
      "allow",
      "pattern",
      "oauth2",
      "flow",
      "token_url",
      "authorize_url",
      "refresh_url",
      "rotates_refresh",
      "token_fields",
      "registry",
      "if_missing",
      "[rules.example.tls.\"https://api.example\"]",
      "client_cert",
      "client_key",
      "root_cert",
      "guest_tls_mode",
      "guest_cert",
      "guest_key",
      "[plugins.example]",
      "path",
      "direction",
      "[tools.example]",
      "config_dir",
      "[[workspace.file_rewrite]]",
      "source",
      "dest",
      "envs",
      "format",
    ] {
      assert!(samples.contains(name), "samples miss `{name}`:\n{samples}");
    }
    // The two secret fields never serialize; the sample explains them in
    // its own comment instead.
    assert!(samples.contains("`value` and `real` never serialize"), "{samples}");
    assert!(!samples.contains("\nvalue ="), "{samples}");
    assert!(!samples.contains("\nreal ="), "{samples}");
  }
}
