//! Crate error type: every fallible API returns `Result<T, Error>`.

use std::io::Error as IoError;
use std::path::PathBuf;

use confique::Error as ConfiqueError;
use serde_json::Error as JsonError;
use toml::de::Error as TomlError;
use toml::ser::Error as TomlSerializeError;
use toml_edit::TomlError as TomlEditError;
use url::ParseError as UrlError;
use validator::ValidationErrors;

use crate::escalation::{PENDING_CAP, RequestFault};

/// Every way config loading, validation, and grant resolution can fail.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// The working directory is unreadable.
  #[error(transparent)]
  CurrentDir(#[from] IoError),
  /// A config layer fails to load through confique.
  #[error(transparent)]
  LoadConfig(#[from] ConfiqueError),
  /// A file cannot be read.
  #[error("read {}: {source}", path.display())]
  ReadFile {
    /// File that could not be read.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The Windows IPC grant snapshot cannot be encoded.
  #[cfg(any(windows, test))]
  #[error("encode Windows IPC grant snapshot")]
  GrantSnapshotEncode(#[source] JsonError),
  /// The Windows IPC grant snapshot has invalid syntax or fields.
  #[cfg(any(windows, test))]
  #[error("invalid Windows IPC grant snapshot at line {line}, column {column}")]
  GrantSnapshotDecode {
    /// Line containing the error.
    line: usize,
    /// Column containing the error.
    column: usize,
  },
  /// A material reference does not name a member of the snapshot.
  #[cfg(any(windows, test))]
  #[error("invalid material reference {index} in Windows IPC grant snapshot")]
  GrantSnapshotMaterial {
    /// The invalid material index.
    index: usize,
  },
  /// A connection rule does not match a protocol enabled in the daemon.
  #[cfg(any(windows, test))]
  #[error("unclaimed connection scheme in Windows IPC grant snapshot")]
  GrantSnapshotScheme,
  /// A file does not parse as TOML.
  #[error("parse {}: {source}", path.display())]
  ParseFile {
    /// File that did not parse.
    path: PathBuf,
    /// Underlying parse failure.
    #[source]
    source: Box<TomlError>,
  },
  /// A rules file carries `rules` as something other than a table.
  #[error("{}: `rules` must be a table", path.display())]
  RulesNotTable {
    /// File carrying the bad `rules` value.
    path: PathBuf,
  },
  /// One rule entry does not deserialize.
  #[error("{}: rule `{label}`: {source}", path.display())]
  BadRule {
    /// File carrying the bad rule.
    path: PathBuf,
    /// Rule label.
    label: String,
    /// Underlying parse failure.
    #[source]
    source: Box<TomlError>,
  },
  /// Two rules share one env name.
  #[error("rules `{previous}` and `{label}` share env name `{env}`")]
  DuplicateEnv {
    /// First label claiming the name.
    previous: String,
    /// Second label claiming the name.
    label: String,
    /// Shared env name.
    env: String,
  },
  /// A rule fails the field checks on [`crate::RuleCfg`].
  #[error("rule `{label}`: {source}")]
  InvalidRule {
    /// Rule label.
    label: String,
    /// Field errors from the rule validator.
    #[source]
    source: ValidationErrors,
  },
  /// A rule states an empty inline value.
  #[error("rule `{label}`: `value` must not be empty")]
  EmptyValue {
    /// Rule label.
    label: String,
  },
  /// A connection-string rule states no fake `value` string; the connection
  /// string is the grant and one side cannot be missing.
  #[error("rule `{label}`: a connection-string rule states no `value` string")]
  ConnectionStringValueMissing {
    /// Rule label.
    label: String,
  },
  /// An `allow` entry does not parse as a URI grant.
  #[error("rule `{label}`: bad allow entry `{entry}`: {detail}")]
  BadAllow {
    /// Rule label.
    label: String,
    /// Offending entry.
    entry: String,
    /// Parse failure.
    detail: String,
  },
  /// A connection-string rule states `allow` entries; the connection string
  /// is the grant.
  #[error("rule `{label}`: a connection-string rule states no allow entries; the connection string is the grant")]
  ConnectionStringAllow {
    /// Rule label.
    label: String,
  },
  /// A `tls` entry carries only half of the client pair.
  #[error("rule `{label}`: entry `{entry}`: client_cert and client_key come together")]
  CertKeyPair {
    /// Rule label.
    label: String,
    /// Offending entry.
    entry: String,
  },
  /// A `tls` entry names an `allow` entry the rule does not grant.
  #[error("rule `{label}`: tls config names entry `{key}` the rule does not allow")]
  TlsUnknownEntry {
    /// Rule label.
    label: String,
    /// Offending key.
    key: String,
  },
  /// A plugin states no `allow` entries.
  #[error("plugin `{name}`: `allow` must not be empty")]
  PluginEmptyAllow {
    /// Plugin name.
    name: String,
  },
  /// A plugin `allow` entry does not parse as a URI grant.
  #[error("plugin `{name}`: invalid allow entry `{entry}`: {detail}")]
  PluginBadAllow {
    /// Plugin name.
    name: String,
    /// Offending entry.
    entry: String,
    /// Parse failure.
    detail: String,
  },
  /// An OIDC discovery document is not valid JSON.
  #[error("parse discovery document: {source}")]
  ParseDiscovery {
    /// Underlying parse failure.
    #[source]
    source: JsonError,
  },
  /// An OIDC discovery document is not a JSON object.
  #[error("discovery document is not a JSON object")]
  DiscoveryNotAnObject,
  /// An OIDC discovery document lacks `token_endpoint`.
  #[error("discovery document: missing `token_endpoint`")]
  DiscoveryMissingTokenEndpoint,
  /// An OIDC discovery document lacks `grant_types_supported`.
  #[error("discovery document: missing `grant_types_supported`")]
  DiscoveryMissingGrantTypes,
  /// An OIDC discovery document lists no supported grant type.
  #[error("discovery document: no supported grant type (need `authorization_code` or `client_credentials`)")]
  DiscoveryNoSupportedGrantType,
  /// An `OpenAPI` document is not valid JSON.
  #[error("parse openapi document: {source}")]
  ParseOpenapi {
    /// Underlying parse failure.
    #[source]
    source: JsonError,
  },
  /// An `OpenAPI` document has no `components.securitySchemes`.
  #[error("openapi document: no `components.securitySchemes`")]
  OpenapiNoSchemes,
  /// An imported rule's label already names a rule in the target config.
  #[error("{}: rule `{label}` already exists", path.display())]
  RuleExists {
    /// Config file that already declares the rule.
    path: PathBuf,
    /// Rule label.
    label: String,
  },
  /// A config file cannot be written.
  #[error("write {}: {source}", path.display())]
  WriteFile {
    /// File that could not be written.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The decoy table does not render as TOML.
  #[error("render the decoy table: {source}")]
  RenderDecoys {
    /// Underlying serialization failure.
    #[source]
    source: TomlSerializeError,
  },
  /// A sandbox or project record does not render as TOML.
  #[error("render {}: {source}", path.display())]
  RenderRecord {
    /// Record that could not be rendered.
    path: PathBuf,
    /// Underlying serialization failure.
    #[source]
    source: Box<TomlSerializeError>,
  },
  /// The sandbox store cannot be listed.
  #[error("list sandboxes in {}: {source}", path.display())]
  ListSandboxes {
    /// Store directory.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// A store entry is not named after a cgroup id.
  #[error("{}: a sandbox entry is named after its decimal cgroup id", path.display())]
  SandboxName {
    /// The misnamed entry.
    path: PathBuf,
  },
  /// A sandbox's projects cannot be listed.
  #[error("list projects in {}: {source}", path.display())]
  ListProjects {
    /// Projects directory.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// A project entry is not named after a cgroup id.
  #[error("{}: a project entry is named after its decimal cgroup id", path.display())]
  ProjectName {
    /// The misnamed entry.
    path: PathBuf,
  },
  /// No sandbox contains a project with this cgroup id.
  #[error("project cgroup {id} does not belong to a sandbox in the store")]
  ProjectNotFound {
    /// The project cgroup id.
    id: u64,
  },
  /// A project directory cannot be created or removed.
  #[error("project {}: {source}", path.display())]
  ProjectDir {
    /// The project directory.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// A sandbox's directory cannot be created or removed.
  #[error("sandbox {}: {source}", path.display())]
  SandboxDir {
    /// The sandbox's directory.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// No state directory is configured and the per-user state root does not
  /// resolve.
  #[error("no state directory: set `state_dir` or ARKHAM_STATE_DIR")]
  NoStateDir,
  /// A rule does not render as TOML.
  #[error("render rule `{label}`: {source}")]
  RenderRule {
    /// Rule label.
    label: String,
    /// Underlying serialization failure.
    #[source]
    source: TomlSerializeError,
  },
  /// One file claims one env name for two providers.
  #[error("{}: providers `{previous}` and `{provider}` both claim `{env}`", file.display())]
  ClaimConflict {
    /// File carrying the conflict.
    file: PathBuf,
    /// First provider claiming the name.
    previous: String,
    /// Second provider claiming the name.
    provider: String,
    /// Claimed env name.
    env: String,
  },
  /// A registry host entry does not parse.
  #[error("{}: {kind} `{name}`: bad host `{host}`: {detail}", file.display())]
  BadHost {
    /// File carrying the bad host.
    file: PathBuf,
    /// Entry kind (`provider` or `name`).
    kind: &'static str,
    /// Entry name.
    name: String,
    /// Offending host.
    host: String,
    /// Parse failure.
    detail: String,
  },
  /// A registry decoy template does not compile.
  #[error("{}: {kind} `{name}`: bad pattern `{pattern}`: {detail}", file.display())]
  BadRegistryPattern {
    /// File carrying the bad pattern.
    file: PathBuf,
    /// Entry kind (`provider` or `name`).
    kind: &'static str,
    /// Entry name.
    name: String,
    /// Offending pattern.
    pattern: String,
    /// Validation failure.
    detail: String,
  },
  /// A `contains` entry is empty.
  #[error("{}: provider `{provider}`: `contains` entries must not be empty", file.display())]
  EmptyContains {
    /// File carrying the bad entry.
    file: PathBuf,
    /// Provider name.
    provider: String,
  },
  /// A `contains` entry has no `pattern` to select.
  #[error("{}: provider `{provider}`: `contains` needs a `pattern`", file.display())]
  ContainsNeedsPattern {
    /// File carrying the bad entry.
    file: PathBuf,
    /// Provider name.
    provider: String,
  },
  /// A `send` placement or a signing signature placement is not one field.
  #[error("{}: {kind} `{name}`: {detail}", file.display())]
  BadCredentialPlace {
    /// File carrying the bad placement.
    file: PathBuf,
    /// Entry kind (`provider` or `name`).
    kind: String,
    /// Entry name.
    name: String,
    /// What is wrong with the placement.
    detail: String,
  },
  /// A signing secret still grants hosts after the layers merge.
  #[error("{}: `{name}`: signing secret declares hosts", file.display())]
  SigningHasHosts {
    /// File that produced the merged entry.
    file: PathBuf,
    /// Env name.
    name: String,
  },
  /// A signing secret also declares a wire placement for its own value.
  #[error("{}: `{name}`: signing secret also declares `send`", file.display())]
  SigningDeclaresSend {
    /// File that produced the merged entry.
    file: PathBuf,
    /// Env name.
    name: String,
  },
  /// `send` names a wire placement for a name that grants no host.
  #[error("{}: `{name}`: `send` declares a wire placement but the entry grants no host", file.display())]
  SendWithoutHosts {
    /// File that produced the merged entry.
    file: PathBuf,
    /// Env name.
    name: String,
  },
  /// An `oauth2` URL does not parse.
  #[error("{origin}: `{name}`: {source}")]
  BadOAuthUrl {
    /// Config origin.
    origin: String,
    /// Entry name.
    name: String,
    /// Why the URL is unusable.
    #[source]
    source: Box<Error>,
  },
  /// An `authorization_code` flow lacks its `authorize_url`.
  #[error("{origin}: `{name}`: `authorization_code` flow needs an `authorize_url`")]
  FlowNeedsAuthorize {
    /// Config origin.
    origin: String,
    /// Entry name.
    name: String,
  },
  /// A `token_fields` entry is empty.
  #[error("{origin}: `{name}`: `token_fields` entries must not be empty")]
  EmptyTokenField {
    /// Config origin.
    origin: String,
    /// Entry name.
    name: String,
  },
  /// A `token_fields` entry repeats.
  #[error("{origin}: `{name}`: duplicate `token_fields` entry `{field}`")]
  DuplicateTokenField {
    /// Config origin.
    origin: String,
    /// Entry name.
    name: String,
    /// Repeated field.
    field: String,
  },
  /// An `oauth2` URL does not parse.
  #[error("bad oauth2 url `{url}`: {source}")]
  BadUrlParse {
    /// Offending URL.
    url: String,
    /// Underlying parse failure.
    #[source]
    source: UrlError,
  },
  /// An `oauth2` URL carries no host.
  #[error("bad oauth2 url `{url}`: empty host")]
  BadUrlHost {
    /// Offending URL.
    url: String,
  },
  /// A file carries `tools` as something other than a table.
  #[error("{}: `tools` must be a table", path.display())]
  ToolsNotTable {
    /// File carrying the bad `tools` value.
    path: PathBuf,
  },
  /// A `[tools]` entry does not deserialize.
  #[error("{}: tool `{name}`: {source}", path.display())]
  BadTool {
    /// File carrying the bad tool.
    path: PathBuf,
    /// Tool name.
    name: String,
    /// Underlying parse failure.
    #[source]
    source: Box<TomlError>,
  },
  /// A profile cookie's parent is not a string.
  #[error("{}: `[profile] parent` must be a string", path.display())]
  ProfileParentNotString {
    /// Cookie carrying the bad parent.
    path: PathBuf,
  },
  /// The shared base profile names a parent.
  #[error("{}: the shared base profile takes no parent", path.display())]
  SharedProfileParent {
    /// Cookie carrying the parent.
    path: PathBuf,
  },
  /// A profile parent is not a plain directory name.
  #[error("{}: parent `{parent}` is not a plain directory name", path.display())]
  BadProfileParent {
    /// Cookie carrying the bad parent.
    path: PathBuf,
    /// Offending parent.
    parent: String,
  },
  /// A selected profile is not a plain directory name.
  #[error("profile `{name}` is not a plain directory name")]
  BadProfileName {
    /// Offending profile.
    name: String,
  },
  /// Profile inheritance cycles.
  #[error("profile inheritance cycle through `{parent}`")]
  ProfileCycle {
    /// Offending parent.
    parent: String,
  },
  /// A profile parent no layer holds.
  #[error("profile `{name}` inherits `{parent}`, which no layer holds")]
  ProfileParentMissing {
    /// Child profile.
    name: String,
    /// Missing parent.
    parent: String,
  },
  /// An ssh rule mixes `ssh://` entries with other schemes.
  #[error("rule `{label}`: ssh entries cannot mix with other schemes in one rule")]
  SshMixedSchemes {
    /// Rule label.
    label: String,
  },
  /// An `ssh` table sits on a rule whose allow entries are not ssh: the
  /// table would silently never apply, so resolution fails closed.
  #[error("rule `{label}`: ssh config on a rule with no ssh entry")]
  SshMisplaced {
    /// Rule label.
    label: String,
  },
  /// An ssh rule states a `value`, which nothing would swap.
  #[error("rule `{label}`: an ssh rule states no `value`; its secret is key material in the `ssh` config")]
  SshValue {
    /// Rule label.
    label: String,
  },
  /// An ssh entry carries `tls` config, which only endpoint entries take.
  #[error("rule `{label}`: ssh entry `{entry}` states no `tls` config; its trust is pinned host keys")]
  SshTls {
    /// Rule label.
    label: String,
    /// Offending entry.
    entry: String,
  },
  /// An ssh entry lacks its key material.
  #[error("rule `{label}`: ssh entry `{entry}`: {detail}")]
  SshIdentity {
    /// Rule label.
    label: String,
    /// Offending entry.
    entry: String,
    /// What is missing.
    detail: String,
  },
  /// An `ssh` entry names an `allow` entry the rule does not grant.
  #[error("rule `{label}`: ssh config names entry `{key}` the rule does not allow")]
  SshUnknownEntry {
    /// Rule label.
    label: String,
    /// Offending key.
    key: String,
  },
  /// The in-repo reference samples fail to serialize.
  #[error("serializing the reference samples: {source}")]
  SerializeSamples {
    /// Underlying serialization failure.
    #[source]
    source: TomlSerializeError,
  },
  /// Bubblewrap did not accept the profile. Landlock is not a runner.
  #[error("bubblewrap did not accept the profile")]
  NoRunner,
  /// A host backend was asked to listen on a non-loopback address.
  #[error("host backends refuse a non-loopback listen address {listen}")]
  HostListen {
    /// The refused address.
    listen: String,
  },
  /// An escalation request fails the request checks.
  #[error("request {fault}")]
  BadRequest {
    /// The check it fails.
    fault: RequestFault,
  },
  /// A sandbox's requests directory cannot be listed.
  #[error("list requests in {}: {source}; `arkham request` runs inside an arkham sandbox", path.display())]
  ListRequests {
    /// The requests directory.
    path: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The sandbox already holds the most pending requests it may.
  #[error("{} already holds {PENDING_CAP} pending requests; wait for the operator", dir.display())]
  TooManyRequests {
    /// The requests directory.
    dir: PathBuf,
  },
  /// A request does not render as TOML.
  #[error("render the request: {source}")]
  RenderRequest {
    /// Underlying serialization failure.
    #[source]
    source: TomlSerializeError,
  },
  /// A config file does not parse for editing.
  #[error("parse {}: {source}", path.display())]
  EditConfig {
    /// File that did not parse.
    path: PathBuf,
    /// Underlying parse failure.
    #[source]
    source: Box<TomlEditError>,
  },
  /// A config key that must hold a table holds something else.
  #[error("{}: `{key}` is not a table", path.display())]
  NotATable {
    /// File holding the key.
    path: PathBuf,
    /// The key.
    key: &'static str,
  },
  /// A rule's origin was never assigned, so its scope is unknown.
  #[error("a rule's declaring file was never recorded, so its scope is unknown")]
  OriginUnassigned,
  /// The declaring file belongs to a different project in this sandbox.
  #[error("{} belongs to project {}, not {}", file.display(), owner.display(), project.display())]
  DecoyProjectMismatch {
    /// The declaring file.
    file: PathBuf,
    /// The project that owns the secret.
    owner: PathBuf,
    /// The project being prepared.
    project: PathBuf,
  },
  /// No configuration directory is recorded as loading a declaring file.
  #[error("{}: no configuration directory is recorded as loading it", file.display())]
  OriginWithoutLoader {
    /// The declaring file.
    file: PathBuf,
  },
  /// The directory that loads a declaring file does not resolve.
  #[error("resolve {}: {source}", dir.display())]
  OriginDir {
    /// The loading directory.
    dir: PathBuf,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
}
