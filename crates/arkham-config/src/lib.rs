//! Arkham's shared vocabulary: the CLI surface, the config overlay, URI
//! grants, and the bundled host registry.
//!
//! Everything that talks to fnox lives in `arkham-fnox`; everything involving
//! certificates lives in `arkham-pki`.

mod cli;
mod config;
mod confine;
mod error;
mod grants;
mod import;
mod plugins;
mod registry;
pub use cli::{Cli, CliCommand, ProxyBackend};
pub use config::{
  AppConfig, FileRewrite, HostSshCfg, HostTlsCfg, IfMissing, ProxyCfg, RewriteFormat, RuleCfg, SHARED_PROFILE, ToolCfg, WorkspaceCfg,
  config_dir, cwd_project_rules_dir, fake_for, load, profile_chain, project_config_file, project_config_write_path, project_profiles_dir,
  project_rules_dir, reference_samples, rules_dir, user_config_dirs, user_config_file, user_state_dir, valid_profile, validate_pattern,
  workspace_root,
};
pub use confine::{FsPolicy, WriteProfile, choose_runner, fs_policy, is_fnox_config_name, is_fnox_config_path, require_loopback_listen};
pub use error::Error;
pub use grants::{
  AmqpScope, ConnectionRule, Credential, EndpointScope, FieldPresence, Grant, GuestTlsMode, HostPat, LdapScope, NatsAuth, NatsField,
  NatsPlain, NatsScope, NatsSeed, NatsTlsOrder, NatsTrust, NatsUpstream, ResolvedConfig, RootCert, Scheme, SmtpLeg, SmtpScope, SshScope,
  TlsRow, apply_guest_tls, check_user_jwt, decoy_for_rule, downstream_covers, resolve, uri_match,
};
pub use import::{flow_from_oidc, flows_from_openapi, to_toml_fragment};
pub use plugins::{PluginCfg, PluginDirection, ResolvedPlugin, resolve_plugins};
pub use registry::{FlowKind, OAuthFlow, Registry, authority_of};
pub use secrecy::ExposeSecret;
