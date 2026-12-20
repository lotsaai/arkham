//! Arkham's shared vocabulary: the CLI surface, the config overlay, URI
//! grants, and the bundled host registry.
//!
//! Everything that talks to fnox lives in `arkham-fnox`; everything involving
//! certificates lives in `arkham-pki`.

mod cli;
mod config;
mod confine;
mod decoys;
mod error;
mod escalation;
mod grants;
mod import;
mod material;
mod plugins;
mod registry;
mod sandboxes;
mod scope;
pub use cli::{Cli, CliCommand, ProxyBackend};
pub use config::{
  AppConfig, FileRewrite, HostSshCfg, HostTlsCfg, IfMissing, ProxyCfg, RewriteFormat, RuleCfg, SHARED_PROFILE, ToolCfg, WorkspaceCfg,
  config_dir, cwd_project_rules_dir, global_config_path, load, profile_chain, project_config_file, project_config_write_path,
  project_profiles_dir, project_rules_dir, reference_samples, render_template, rules_dir, user_config_dirs, user_config_file,
  user_state_dir, valid_profile, validate_pattern, workspace_root,
};
pub use confine::{FsPolicy, WriteProfile, choose_runner, fs_policy, is_fnox_config_name, is_fnox_config_path, require_loopback_listen};
pub use decoys::{Decoys, random_decoy};
pub use error::Error;
pub use escalation::{PENDING_CAP, Pending, RequestFault, ResolveRequest, project_target};
pub use grants::{
  ConnectionRule, Credential, EndpointScope, Grant, GuestTlsMode, HostPat, ResolvedConfig, RootCert, Scheme, SshScope, TlsRow,
  apply_guest_tls, downstream_covers, resolve, uri_match,
};
#[cfg(any(windows, test))]
pub use grants::{
  OperatorMaterialReader, decode_endpoint_snapshot, decode_grant_snapshot, encode_endpoint_snapshot, encode_grant_snapshot,
  encode_grant_snapshot_with,
};
pub use import::{FlowEntry, Imported, flow_from_oidc, flows_from_openapi, write_flow_rule};
pub use material::{Held, Material, MaterialAccess};
pub use plugins::{PluginCfg, PluginDirection, ResolvedPlugin, resolve_plugins};
pub use registry::{FlowKind, OAuthFlow, Registry, authority_of};
pub use sandboxes::{
  AgentRecord, MintedRecord, MintedSource, PROCESS_SANDBOX, ProjectEntry, ProjectRecord, Sandbox, SandboxDecoys, SandboxRecord,
  SandboxStore,
};
pub use scope::{Origin, Scope};
pub use secrecy::ExposeSecret;
