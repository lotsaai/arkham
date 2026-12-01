//! Binary-owned subcommands: each args struct implements [`CliCommand`] and
//! owns its `run`.
//!
//! The `agent` command lives in `arkham-agent`; [`serve`](crate::serve)
//! keeps its backend machinery in the crate root.

use std::env::current_dir;
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::path::PathBuf;

use crate::{ca_path, claimed_schemes, generation_registry, serve};
use arkham_config::ExposeSecret;
use arkham_config::{AppConfig, ProxyCfg, cwd_project_rules_dir, load, reference_samples, validate_pattern};
use arkham_config::{Cli, CliCommand, ProxyBackend};
use arkham_config::{
  Imported, flow_from_oidc, flows_from_openapi, project_config_file, project_config_write_path, workspace_root, write_flow_rule,
};
use arkham_config::{Origin, SandboxStore, Scheme, random_decoy};
use arkham_fnox::{FnoxSource, declare_client_credentials, resolve};
use arkham_pki::load_or_generate;
use arkham_workspace::rules_command;
use clap::{Args, Subcommand};
use confique::Config;
use confique::toml::FormatOptions;
use eyre::{Report, eyre};
use tracing::warn;
/// Arguments for the serve command.
#[derive(Args, Debug, Clone, Default)]
pub struct ServeArgs {
  /// Proxy settings (CLI layer of the config overlay).
  #[command(flatten)]
  pub proxy: <ProxyCfg as Config>::Layer,
  // Deployment mode is CLI + env only, not ambient file configuration.
  /// Capture traffic transparently with this backend, instead of only
  /// serving the explicit proxy alone.
  #[arg(long, env = "ARKHAM_PROXY_BACKEND", value_enum, default_value_t = ProxyBackend::None)]
  pub proxy_backend: ProxyBackend,
  /// cgroup v2 directory whose member processes get captured by
  /// `--proxy-backend ebpf`. Required for that backend: there is deliberately
  /// no default, because defaulting to the root cgroup would capture every
  /// process on the machine. Without `enclosing`, arkham must live *outside* the
  /// named cgroup. The literal `enclosing` attaches to the cgroup this
  /// process's own cgroup lives under — what a stack that gives both services
  /// one `cgroup_parent` needs, since the daemon resolves that parent relative
  /// to its own cgroup root. arkham is a member of the attached subtree then,
  /// and the recorded proxy PID is what keeps its own sockets out of the loop.
  #[arg(long, env = "ARKHAM_EBPF_CGROUP")]
  pub ebpf_cgroup: Option<PathBuf>,
  /// File with runtime bypass CIDRs for the eBPF backend, one per line,
  /// re-read while capture runs. Podman networks are created inside the
  /// agent long after arkham starts, so the generated stack has the agent
  /// rewrite this file from `podman network inspect` and arkham applies it
  /// live. CLI/env only, like the other backend switches.
  #[arg(long, env = "ARKHAM_EBPF_BYPASS_FILE")]
  pub ebpf_bypass_file: Option<PathBuf>,
  /// Extra CIDRs the eBPF backend never captures (`10.89.0.0/16`), from the
  /// operator: podman ranges inside the agent, usually. Repeat or
  /// comma-separate; the loader always adds its own non-loopback addresses on
  /// top. CLI/env only, like the other backend switches — never a file key.
  #[cfg(target_os = "linux")]
  #[arg(long = "ebpf-bypass", env = "ARKHAM_EBPF_BYPASS", value_delimiter = ',', value_parser = arkham_ebpf::parse_bypass_cidr)]
  pub ebpf_bypass: Vec<(Ipv4Addr, u8)>,
}

impl CliCommand for ServeArgs {
  type Error = Report;
  /// Serves the proxy through the crate-root backend wiring.
  ///
  /// # Errors
  ///
  /// Returns whatever [`serve`](crate::serve) returns: bad backend flags, an
  /// unloadable config, an unbindable listener, a failed capture backend.
  async fn run(self, cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    serve(cli, self).await
  }
}

/// Arguments for [`Command::Fake`](crate::Command::Fake).
#[derive(Args, Debug, Clone)]
pub struct FakeArgs {
  /// Env var name the fake is shaped for.
  pub env: String,
  /// Explicit fake pattern overriding the prefix default.
  #[arg(long)]
  pub pattern: Option<String>,
}

impl CliCommand for FakeArgs {
  type Error = Report;
  /// Prints the decoy `serve` uses for the env var, storing one in the
  /// rule's scoped table or the global table for a name without a rule. With `--pattern`, prints a
  /// random decoy of that shape and stores nothing.
  ///
  /// # Errors
  ///
  /// Returns an error when the pattern is invalid, the registry or config
  /// does not load, or the decoy table cannot be read or written.
  async fn run(self, cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    if let Some(pattern) = self.pattern.as_deref() {
      validate_pattern(pattern).map_err(|err| eyre!("bad --pattern: {err}"))?;
    }
    let registry = generation_registry()?;
    let (mut config, workspace) = load(cli, None)?;
    let root = match workspace {
      Some(workspace) => workspace.root().to_path_buf(),
      None => current_dir()?,
    };
    // Resolve the way `serve` does, so a rule with a value gets the decoy
    // fitted to that value's length the proxy uses; fnox also supplies the
    // names derivation turns into rules, so it opens unconditionally.
    let fnox = FnoxSource::open_from(&root)?;
    let claimed = claimed_schemes();
    let stated_connection = config
      .rules
      .iter()
      .find(|(_, rule)| rule.env == self.env && rule.is_connection_string(&claimed))
      .map(|(label, _)| label.clone());
    resolve(&mut config, &registry, fnox, &claimed).await?;
    let rule = config.rules.iter().find(|(_, rule)| rule.env == self.env);
    if let Some(pattern) = self.pattern.as_deref() {
      let len = rule.and_then(|(_, rule)| rule.value.as_ref().map(|value| value.expose_secret().len()));
      println!("{}", random_decoy(pattern, len));
      return Ok(());
    }
    let project = SandboxStore::open(&config.proxy)?.process_project()?;
    let mut decoys = project.decoys(&root)?;
    let decoy = if let Some((label, rule)) = rule {
      let table = decoys.table(&rule.origin)?;
      let pattern = rule.pattern.as_deref();
      match rule.value.as_ref() {
        Some(value) if stated_connection.as_ref() == Some(label) => {
          println!("{}", value.expose_secret());
          return Ok(());
        }
        Some(value) => table.decoy(&self.env, pattern.unwrap_or_default(), Some(value.expose_secret().len())),
        None => registry.decoy(&self.env, pattern, table),
      }
    } else {
      // A name with no rule yet is the one this project's config is about to
      // grant, so it takes the decoy a rule declared here would draw.
      let root = root.canonicalize()?;
      let here = Origin::Declared {
        file: root.clone(),
        loaded_by: vec![root],
      };
      registry.decoy(&self.env, None, decoys.table(&here)?)
    };
    project.write_decoys(&decoys)?;
    println!("{decoy}");
    Ok(())
  }
}

/// Arguments for [`Command::Schemes`](crate::Command::Schemes).
#[derive(Args, Debug, Clone, Copy)]
pub struct SchemesArgs;

impl CliCommand for SchemesArgs {
  type Error = Report;
  /// Prints each supported URL scheme, one per line: the core schemes, then
  /// the ones protocol crates claim.
  ///
  /// # Errors
  ///
  /// This command does not fail.
  fn run(self, _cli: &Cli, _arkham_version: &str) -> impl Future<Output = Result<(), Self::Error>> + Send {
    for scheme in Scheme::all() {
      println!("{}", scheme.as_str());
    }
    for scheme in claimed_schemes() {
      println!("{scheme}");
    }
    std::future::ready(Ok(()))
  }
}

/// Arguments for [`Command::Ca`](crate::Command::Ca).
#[derive(Args, Debug, Clone, Copy)]
pub struct CaArgs;

impl CliCommand for CaArgs {
  type Error = Report;
  /// Loads or generates the CA and prints its certificate PEM.
  ///
  /// # Errors
  ///
  /// Returns an error when the config or CA does not load.
  async fn run(self, cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    let cli = cli.clone();
    let (config, _) = tokio::task::spawn_blocking(move || load(&cli, None).map_err(Box::new))
      .await
      .map_err(|err| eyre!("config load task failed: {err}"))?
      .map_err(|err| eyre!("config load: {err}"))?;
    let ca = load_or_generate(&ca_path(&config.proxy)?)?;
    print!("{}", String::from_utf8_lossy(&ca.cert_pem()));
    Ok(())
  }
}

/// Arguments for [`Command::Rules`](crate::Command::Rules).
#[derive(Args, Debug, Clone, Copy)]
pub struct RulesArgs;

impl CliCommand for RulesArgs {
  type Error = Report;
  /// Prints what this workspace's proxy substitutes: derived rules, names
  /// still needing a host, and uncovered fnox declarations.
  ///
  /// # Errors
  ///
  /// Returns an error when the registry or fnox source does not open.
  async fn run(self, _cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    let rendered = tokio::task::spawn_blocking(|| rules_command(cwd_project_rules_dir().as_deref()))
      .await
      .map_err(|err| eyre!("rules task failed: {err}"))??;
    print!("{rendered}");
    Ok(())
  }
}

/// Arguments for the registry import commands.
#[derive(Args, Debug, Clone)]
pub struct ImportArgs {
  /// Path to the saved discovery or `OpenAPI` JSON document.
  pub file: PathBuf,
  /// Name of the fnox lease or arkham rule the issuer becomes.
  pub slug: String,
  /// Environment name the agent holds the credential in.
  pub env: String,
  /// `OAuth2` client id the issuer knows this client by.
  #[arg(long)]
  pub client_id: String,
}

/// [`Command::Registry`](crate::Command::Registry) subcommands.
#[derive(Subcommand, Debug, Clone)]
pub enum RegistryCommand {
  /// Import an OIDC discovery document (`<issuer>/.well-known/openid-configuration`).
  /// A `client_credentials` issuer becomes a fnox lease; an
  /// `authorization_code` issuer becomes an arkham rule.
  FromOidc(ImportArgs),
  /// Import an `OpenAPI` document's `components.securitySchemes`
  /// (`type: oauth2`), one lease or rule per scheme, named by the scheme.
  /// `openIdConnect` schemes are reported and skipped.
  FromOpenapi(ImportArgs),
}

#[derive(Args, Debug, Clone)]
pub struct RegistryArgs {
  /// Which document kind to import.
  #[command(subcommand)]
  pub command: RegistryCommand,
}

impl CliCommand for RegistryArgs {
  type Error = Report;
  /// Writes what the document's issuers become: client-credentials leases to
  /// the project's fnox config, other flows as rules to the project's arkham
  /// config.
  ///
  /// # Errors
  ///
  /// Returns an error when the document cannot be read or parsed, or when a
  /// lease or rule cannot be written.
  async fn run(self, _cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    let import = match &self.command {
      RegistryCommand::FromOidc(import) | RegistryCommand::FromOpenapi(import) => import,
    };
    let doc = tokio::fs::read_to_string(&import.file)
      .await
      .map_err(|err| eyre!("read {}: {err}", import.file.display()))?;
    let entries = match &self.command {
      RegistryCommand::FromOidc(_) => {
        vec![(import.slug.clone(), flow_from_oidc(&doc).map_err(|err| err.to_string()))]
      }
      RegistryCommand::FromOpenapi(_) => flows_from_openapi(&doc)?,
    };
    let cwd = current_dir()?;
    let root = workspace_root(&cwd).ok_or_else(|| eyre!("no workspace encloses {}", cwd.display()))?;
    for (name, imported) in entries {
      match imported {
        Ok(Imported::Lease { token_url }) => {
          let path = declare_client_credentials(&root, &name, &token_url, &import.client_id, &import.env)?;
          println!("lease `{name}` written to {}", path.display());
        }
        Ok(Imported::Flow(mut flow)) => {
          flow.client_id = Some(import.client_id.clone());
          let path = project_config_file(&root).unwrap_or_else(|| project_config_write_path(&root));
          write_flow_rule(&path, &name, &import.env, &flow)?;
          println!("rule `{name}` written to {}", path.display());
        }
        Err(reason) => warn!(scheme = %name, reason, "skipped security scheme"),
      }
    }
    Ok(())
  }
}

/// Arguments for the `arkham config` reference dump.
#[derive(Args, Debug, Clone, Copy)]
pub struct ConfigArgs;

impl CliCommand for ConfigArgs {
  type Error = Report;
  /// Prints a reference config: every setting, its default, and the doc
  /// comment explaining it, so undiscovered settings surface here first.
  ///
  /// # Errors
  ///
  /// Returns an error when the config does not load.
  async fn run(self, cli: &Cli, _arkham_version: &str) -> Result<(), Self::Error> {
    let cli = cli.clone();
    tokio::task::spawn_blocking(move || load(&cli, None).map_err(Box::new))
      .await
      .map_err(|err| eyre!("config load task failed: {err}"))?
      .map_err(|err| eyre!("config load: {err}"))?;
    print!(
      "{}{}",
      confique::toml::template::<AppConfig>(FormatOptions::default()),
      reference_samples().map_err(Report::from)?
    );
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::ffi::OsString;

  use clap::Parser as _;

  use crate::{ArkhamCli, Command};

  #[test]
  fn agent_takes_a_command_after_the_separator_and_no_workspace() {
    let cli = ArkhamCli::try_parse_from(["arkham", "agent", "--", "claude", "--resume"]).unwrap();
    match cli.command {
      Some(Command::Agent(args)) => {
        assert_eq!(args.workspace, None);
        assert_eq!(args.command, vec![OsString::from("claude"), OsString::from("--resume")]);
      }
      other => panic!("expected agent, got {other:?}"),
    }
  }

  #[test]
  fn agent_defaults_to_the_configured_shell_without_a_command() {
    let cli = ArkhamCli::try_parse_from(["arkham", "agent", "/srv/project"]).unwrap();
    match cli.command {
      Some(Command::Agent(args)) => {
        assert_eq!(args.workspace, Some(PathBuf::from("/srv/project")));
        assert_eq!(args.command, [] as [std::ffi::OsString; 0]);
      }
      other => panic!("expected agent, got {other:?}"),
    }
  }
  #[test]
  fn obsolete_compose_commands_and_flags_are_rejected() {
    for command in ["init", "up", "down", "logs", "expose", "fwd"] {
      ArkhamCli::try_parse_from(["arkham", command]).unwrap_err();
    }
    for flag in ["--isolate", "--rm", "--build"] {
      ArkhamCli::try_parse_from(["arkham", "agent", flag]).unwrap_err();
    }
  }
}
