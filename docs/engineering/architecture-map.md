# arkham architecture map

Maps the code as it is on `main`. Locations are file paths and symbol names, not line numbers, so search for the symbol. `proxy/` means `crates/arkham-proxy/src/`, `transport/` means `crates/arkham-transport/src/`, and `grants/` means `crates/arkham-config/src/grants/`.

## 1. Crates

| Crate | Role | Key public items |
|---|---|---|
| `arkham` (bin, `src/`) | CLI with `serve`, `fake`, `schemes`, `ca`, `rules`, `config`, `registry`, `agent`, `daemon`. No subcommand means `serve`. | `Command` and `serve` in `main.rs`; `with_capture` in `main.rs`; `host::run`, `accept_loop`, `one_client` in `host.rs`; `daemon::systemd` |
| `arkham-proxy` | MITM core: ingress, protocol pick, TLS legs, substitution. Protocol verticals that have not moved to their own crate live here. It depends on `arkham-transport` and never on a protocol crate. | `ProxyState`, `serve`, `bind_explicit`, `serve_connect_stream`, `serve_transparent_stream`, `serve_captured_stream` (`lib.rs`); `bind_handoff`, `serve_handoff` (`handoff.rs`); `Projects` (`projects.rs`); `Snapshot` (`snapshot.rs`) |
| `arkham-transport` | Protocol-blind layer shared by the proxy and the protocol crates: contract, TLS legs, dial, relay, needle engine, mint guard. Every module is private; the crate root re-exports the public items. | `Protocol`, `Route`, `Conn` (`protocol.rs`); `TlsHalves`, `TlsCache`, `within` (`halves.rs`); `open_flagged`, `FlaggedScope`, `Settled`, `relay_settled!` (`legs.rs`); `relay_guarded`, `relay_stop` (`relay.rs`); `dial_marked`, `guest_tls_opening`, `Prefixed` (`connection.rs`); `MintBucket`, `MintStore` (`mint.rs`); `Wire`, `Raw`, `CredentialPair`, `Direction`, `Hit`, `Rewritten` (`engine/`) |
| `arkham-postgres` | Postgres protocol crate: libpq connection-string config, pgwire greeting and SCRAM swap, transport. It depends on `arkham-transport` and never on `arkham-proxy`. | `Postgres` (`lib.rs`); `PostgresScope`, `PostgresUrl` (`config.rs`) |
| `arkham-redis` | Redis protocol crate: connection-string config, RESP swap, transport. It depends on `arkham-transport` and never on `arkham-proxy`. | `Redis` (`lib.rs`); `RedisScope` (`config.rs`) |
| `arkham-smtp` | SMTP protocol crate: connection-string config, AUTH swap, the cleartext opening and its `STARTTLS` upgrade, transport. It depends on `arkham-transport` and never on `arkham-proxy`. | `Smtp` (`lib.rs`); `SmtpRoute`, `SmtpScope` (`config.rs`); `SmtpWire` (`machine.rs`); `Dialogue` (`session.rs`) |
| `arkham-config` | Config overlay, rule schema, grants, registry, decoys, the sandbox store, OAuth flows | `AppConfig`, `RuleCfg` (`config.rs`); `Decoys`, `random_decoy` (`decoys.rs`); `SandboxStore`, `Sandbox`, `SandboxDecoys`, `SandboxRecord`, `PROCESS_SANDBOX` (`sandboxes.rs`); `Material`, `Held` (`material.rs`); `Grant`, `resolve`, `uri_match` (`grants/resolve.rs`); `Scheme`, `HostPat`, `EndpointScope` (`grants/scope.rs`); `Registry`, `OAuthFlow` (`registry.rs`); `Cli`, `ProxyBackend` (`cli.rs`) |
| `arkham-fnox` | Resolves real values from fnox | `FnoxSource`, `resolve`, `export_provider_env` |
| `arkham-pki` | CA, leaf and client-pair minting, SSH keys | `CertAuthority`, `load_or_generate`, `generate_domain_pair`, `client_pair_pem` (`ca.rs`); `SshKey`, `load_or_generate_host_key`, `pinned_host_keys` (`ssh.rs`) |
| `arkham-plugin` | wasmtime component hosting for HTTP rewrite hooks | `RewriteHook`, `Registry::load`, `Registry::select` |
| `arkham-agent` | Wrapper side of `arkham agent` | `AgentArgs`; `agent` in `linux.rs` |
| `arkham-session-protocol` | Newline-framed control messages | `ControlRequest` (`Register`, `Reload`), `RegisterRequest`, `ReloadScope`, `RegisterResponse` (`Join`, `Ready`, `Rejected`, `Reloaded`), `connect_daemon`, `daemon_socket_path`, `trusted_socket` |
| `arkham-session` | Session preparation for the daemon and `serve` | `prepare_session`, `prepare_registration`, `prepare_process`, `PreparedSession`, `Registration` |
| `arkham-sandbox` | cgroups, bubblewrap, Landlock | `spawn`, `landlock_exec` (`linux.rs`); `session_cgroup`, `host_cgroup`, `join_session`, `SessionSlot` (`cgroup.rs`); `bwrap_argv` (`plan.rs`) |
| `arkham-launch-plan` | Launch data shared by preparation and confinement | `LaunchPlan`, `Bind` |
| `arkham-workspace` | Project discovery, secret selection, value expansion | `project_root` (`discover.rs`); `build_expander` (`expand.rs`) |
| `arkham-projection` | Forged twins and protected-path masks | `projection_files`, `protected_config_paths`, `projected_files` |
| `arkham-profiles` | Profile mount selection | `profile_mounts` |
| `arkham-paths` | Host and guest path operations | `Mount`, `translate`, `canonicalize_dir` |
| `arkham-tool-config` | Shared adapter output types | `RewriteAdapted`, `DerivedRule`, `DecoyFile`, `held_client_tls` |
| `arkham-tool-{git,jj,kube,talos}` | Per-tool config adapters (host config to guest decoy) | one `adapt` per crate |
| `arkham-git-config` | Git config discovery | `resolve` |
| `arkham-ebpf` | eBPF capture, userspace half | `run_ebpf` (`lib.rs`); `serve` (`tcp.rs`); `FlowTables` (`flow.rs`) |
| `arkham-ebpf-programs` | Kernel-side programs, bpf target only | `connect4` / `connect6` hooks and map ABI |
| `arkham-wfp` | WFP capture, userspace half | `Capture`, kernel-attributed redirect decoder |
| `arkham-wfp-driver` | Windows kernel driver, built with the WDK | WFP callouts, filesystem minifilter, device ABI |
| `arkham-test-support` | Test-only env isolation and the wire-machine split drivers | `IsolatedHome`; `run_split`, `run_split_parts`, `feed_parts`, `block_on`, `CutPend` (`wire.rs`) |

A protocol crate (`arkham-postgres`, `arkham-redis`, `arkham-smtp`, `arkham-ldap`, `arkham-amqp`, `arkham-nats`, `arkham-ssh`) holds its whole protocol, including its tool config adapter when it has one. HTTP, HTTPS and TCP stay in `proxy/transports/<p>/`.

The crate graph has one shared layer and no edge between the proxy and a protocol crate:

```mermaid
flowchart TD
  BIN["arkham (face)"] --> PROXY[arkham-proxy]
  BIN --> POSTGRES[arkham-postgres]
  BIN --> REDIS[arkham-redis]
  BIN --> SMTP[arkham-smtp]
  BIN --> TRANSPORT[arkham-transport]
  PROXY --> TRANSPORT
  POSTGRES --> TRANSPORT
  REDIS --> TRANSPORT
  SMTP --> TRANSPORT
  TRANSPORT --> CONFIG[arkham-config]
  TRANSPORT --> PKI[arkham-pki]
```

## 2. Shared base that protocols must reuse

### 2a. Transport traits: `transport/halves.rs`, `transport/legs.rs`, `proxy/transports/mod.rs`

`proxy/transports/mod.rs` holds what only the proxy's own verticals use:

| Item | Shape |
|---|---|
| `ServeStream<'a, G, S>` | `{ guest, params: CandidateParams, scope }` |
| `Transport` | `type Scope; fn serve(&self, ServeStream<…>) -> impl Future<Output = Result<()>>` |
| `PairCtx` | `{ grants, host, port, plugins, mint, known, leases }`, built by `PairCtx::new` |

`transport/halves.rs` holds the TLS leg every vertical shares:

| Item | Shape |
|---|---|
| `TlsHalves` | Required: `tls`, `tls_label`, `root_cert`, `client_paths`, `guest_tls`, `upstream_host`. Defaults: `guest_alpn`, `server_alpn`, `client_builder`, `client_config`, `accept_guest`, `connect_server`, `settle`. rustls only. |
| `TlsCache` | One per `ProxyState`: CA reread, guest leaf cache, upstream root cache |
| `within` | Bounds one handshake step by a budget |

`transport/legs.rs` holds the shared leg plumbing:

| Item | Role |
|---|---|
| `open_flagged` / `FlaggedScope` / `FlaggedOpen` | Guest TLS opening when the scope is TLS, then `dial_marked` upstream; reads a `Conn`. `FlaggedScope` is implemented by `arkham-redis`, `arkham-smtp`, `arkham-ldap` and `arkham-amqp`. |
| `Settled` | `Clear`, `GuestTls`, `ServerTls`, `Both` |
| `relay_settled!` | Relays whichever `Settled` combination came back |

**How a new protocol plugs in:** in the proxy, implement `Transport` and build its `(down, up)` pair from `PairCtx`. In a protocol crate, implement `Route` over the `Conn` it is handed. Either one implements `TlsHalves` if it has TLS legs, overriding ALPN or `client_builder` only when the wire law differs, and reuses `open_flagged` and `relay_settled!` if its opening fits (§2i).

### 2b. TLS caches and connection helpers

`transport/tls.rs`: `cached_leaf`, `cached_leaf_mtls` (client verifier on arkham's CA), and `cached_roots` (path or system store, fails closed when empty). The leaf key includes the ALPN offer.

`transport/connection.rs` and `transport/hello.rs`:

| Helper | What it does |
|---|---|
| `guest_tls_opening` | ClientHello, SNI and authority check, `MintBucket::allow` |
| `read_client_hello`, `Hello` | Reads a complete ClientHello under a budget, with its SNI when it has one |
| `client_identity` | Loads the upstream client cert and key |
| `dial_marked` | Upstream dial, 10 s budget, `SO_MARK` on Linux |
| `Prefixed` | Replays already-read bytes in front of a stream |

`proxy/connection.rs`:

| Helper | What it does |
|---|---|
| `client_auth_policy` | boring mTLS policy (HTTPS only) |
| `trust_anchors` | Extra `root_cert` bundles |
| `GuestIo` | Guest stream plus rama extensions for the HTTPS path |

### 2c. HTTPS stack (rama + boring)

- `ProxyState.relay` and `extra_relays` are rama `TlsMitmRelay`s built by `build_relays` in `projects.rs`: one global plus one per `root_cert` bundle.
- `HttpsTransport` (`proxy/transports/http/transport.rs`) reads the ClientHello, requires the SNI to match the CONNECT authority, takes a `MintBucket` token, dials, and hands both legs to `TlsMitmRelayService` with `SubstitutionService`.
- `SubstitutionService` picks the machine by negotiated ALPN: `https_h2_pair` for h2, `https_pair` otherwise, then calls `relay_guarded`.
- Only HTTP and HTTPS use boring. Every other TLS protocol uses rustls through `TlsHalves`.

### 2d. Engine and relay

| Piece | Location | Notes |
|---|---|---|
| `Wire` | `transport/engine/wire.rs` | `feed(chunk) -> (Rewritten, Vec<Hit>)` plus reply, peer-note, upgrade and handoff hooks |
| `Rewritten` | `transport/engine/wire.rs` | `Emit` / `Hold` / `Close` |
| `Direction` | `transport/engine/wire.rs` | `Downstream` swaps fake to real, `Upstream` real to fake |
| `CredentialPair` | `transport/engine/wire.rs` | `{ needle, replacement, label }` |
| `eligible_pairs` | `transport/engine/scan.rs` | Request pairs (fake to real) for a scheme, host and port |
| `scan_with_tail`, `replace_in`, `needle_safe_emit_len` | `transport/engine/scan.rs` | Hold-back scanning shared by machines |
| `Raw` | `transport/engine/raw.rs` | `new` (request leg, equal length), `from_pairs` (any length; empty for a pass-through response leg); holds back the longest needle minus one |
| `TcpTransport`, `splice` | `proxy/transports/tcp/transport.rs` | `splice` replays read bytes, then `copy_bidirectional` |
| `relay_guarded` / `relay_stop` | `transport/relay.rs` | `pump_requests` and `pump_responses` run together. `relay_stop` returns both sockets as `RelayEnd::Upgrade` for STARTTLS-style upgrades. |

**How a new protocol plugs in:** implement `Wire` for its framing and pass `(down, up)` to `relay_guarded`, or to `relay_stop` if it upgrades. Unframed bytes use `Raw`.

### 2e. Grants: `arkham-config/src/grants/`

- `scope.rs`: `HostPat` (`Exact`, `Wildcard`, `Any`), `Scheme` (4 variants; `arkham schemes` prints them plus the schemes protocol crates claim), `Credential`, `GuestTlsMode`, `EndpointScope` and its `FromStr`, `SshScope`, `RootCert`.
- `resolve.rs`: `Grant` (`Token`, `Ssh`); `Grant::matches` and `endpoint`; `uri_match`; `resolve` into `ResolvedConfig`; `GrantCollector` with `claimed_connection`, `ssh`, `token`; `ConnectionRule`; `decoy_for_rule` (the rule's shape fitted to the real value's length by `fit_template`; the session's `Selection::apply_rules` gives the agent's environment the same decoy). `SshScope::covers` in `scope.rs` is the ssh lookup.
- `RuleCfg::claimed_scheme` in `config.rs` routes the schemes protocol crates claim to `ConnectionRule`, unparsed; fnox reads the same split through `RuleCfg::is_connection_string`.
- `mod.rs` is module declarations and re-exports only.

**How a new protocol plugs in:** a protocol crate claims its schemes; config passes its rules through as `ConnectionRule`.

### 2f. Fakes, OAuth, leases

- `Decoys` (`decoys.rs`) stores decoy material. It renders a decoy from the name's template on first use and replaces it only when the real value's length changes. `material` and `pair` keep adapter keys, seeds, and guest client pairs the same way. `random_decoy` renders a decoy tied to no store (`MintStore::mint`, `arkham fake --pattern`). Named contexts (kube, talos, nats) take their label from `arkham_tool_config::context_label`.
- `SandboxStore` (`sandboxes.rs`) stores the sandbox record and global decoys under `<state_dir>/sandboxes/<sandbox-id>/`. Each project entry under `projects/<project-id>/` keeps `project.toml`, `decoys.toml`, `minted.toml`, and `requests/`. `MintedRecord` holds a decoy, grant label, and a fnox secret key or lease name and variable. It never holds the real value. `SandboxDecoys::table` selects the global or project table based on project roots and the fnox loaders for each file. `serve` and `arkham fake` share sandbox 0, project 0.
- `Material` (`material.rs`) is a rule's key or certificate material: `File` for a path the operator's config names, `Held` for bytes an adapter read from the operator's own source, kept in memory and never written. The TLS and SSH readers in the proxy, transport and `arkham-ssh` take either.
- `OAuthFlow` (`registry.rs`) rides on `Grant::Token.oauth2` for flows fnox has no lease for. The HTTP/1 and HTTP/2 response machines share `mint_and_redact` (`proxy/transports/http/mint.rs`). It writes issued access tokens to the explicit `access_key` and rotated refresh tokens to the rule's fnox secret through `Leases::store_secret`. `MintStore` (`transport/mint.rs`) records both sources. `flow_from_oidc` and `flows_from_openapi` in `import.rs` produce a fnox lease or a rule.
- `Leases` (`arkham-fnox/src/leases.rs`) lists and obtains fnox leases with issuing endpoints. `LeaseTarget` (`proxy/transports/http/lease.rs`) mints decoys when answering a lease request. `proxy/minted.rs` binds persisted decoys to the current fnox values before publication and atomically rewrites the records when pairs change or recovery drops an unavailable pair.
- `MintBucket` (`transport/mint.rs`, `ProxyState.mint`, `Conn.mint`) is the leaf-issuance burst guard (20 per 10 s), not OAuth.

### 2g. Plugins

`arkham_plugin::Registry::load` compiles the configured guests once. `select(scheme, host, port, Direction)` returns a fresh `Box<dyn RewriteHook>`. Only `http_pair` and `https_pair` call it; other protocols carry `PairCtx.plugins` and ignore it.

### 2h. Tool adapters (host config to guest decoy)

Each `arkham-tool-*` crate exposes one `adapt` returning `RewriteAdapted` (talos returns `TalosAdapted`). `arkham_nats::adapt` returns `AdaptedNats`; `arkham_ssh::adapt` returns `RewriteAdapted`. `arkham-session` calls them while preparing a session. Their derived rules hold real material as `Material::Held` and join the config before `grants::resolve`; their decoy material comes from the table selected by the rule's declaring file.

### 2i. Protocol crates: `transport/protocol.rs`

| Item | Role |
|---|---|
| `Protocol` | `schemes()` and `routes(&ResolvedConfig, &[&ConnectionRule])`: the scheme a rule's connection string states picks the crate, which builds one route per rule (`parse_each` parses each alone; NATS pools rules that share an endpoint). `arkham-ssh` claims no scheme and builds its routes from the config's `Grant::Ssh` entries |
| `Route` | `covers(host, port)` and `serve(guest, Conn) -> Result<(), arkham_transport::Error>`: one parsed rule, served by the crate that parsed it |
| `Conn<'a>` | `{ host, dial_host, port, initial, budget, mint, fwmark, tls }`: what a route reads of one guest stream. The proxy builds it from `CandidateParams::conn`; `open_flagged` and the protocol crate's TLS legs read it. |
| `Snapshot` | Resolved config plus its routes, built in `ProxyState::new` and `register_project` (`proxy/snapshot.rs`) |

The face lists the crates in `PROTOCOLS` (`src/main.rs`) and passes their schemes to `arkham_fnox::resolve`, `arkham_config::resolve`, and `prepare_session`, which classify a rule by them. `expect` checks the routes first, grouped by protocol in `PROTOCOLS` order and in rule order within each, then the proxy's own protocol lookups. The end-to-end tests that drive a protocol crate through the proxy live in the project's `tests/e2e/` target (one module per protocol, fixtures in `tests/e2e/support.rs`), because only the `arkham` package sees both. Property tests drive a machine through the `arkham-test-support` split drivers.

## 3. Per protocol

| Protocol | Proxy files | Path | Notes |
|---|---|---|---|
| http | `http/transport.rs`, `http/machine.rs` | `HttpTransport` → `http_pair` → `relay_guarded` | No grant: `raw_tcp_pair` |
| https | `http/transport.rs`, `http/machine.rs`, `http/h2.rs` | rama/boring, §2c | Leases and plugins |
| tcp | `tcp/` | `TcpTransport` → `Raw` → `relay_guarded` | Reference implementation |
| ssh | `crates/arkham-ssh` | `Route::serve` → SSH-2.0 banner or `splice` → russh on both legs | Own crate, with the ssh config adapter. No `TlsHalves`, no engine. Own `DashMap` key cache |
| postgres | `crates/arkham-postgres` | `Route::serve` → `read_guest_opening`, `request_upstream_tls` → `settle` → `auth::settle` → `relay_guarded` | Own crate. ALPN `postgresql`; `client_builder` uses `EgressCertVerifier` for libpq sslmodes |
| redis | `crates/arkham-redis` | `Route::serve` → `open_flagged` → `settle` → `relay_guarded` | Own crate |
| smtp | `crates/arkham-smtp` | `Route::serve` → `open_flagged` → `settle` → `Dialogue::open` (cleartext guest) or `Dialogue::relay` | Own crate. `STARTTLS` upgrades inside the opening; replies pass unchanged |
| ldap | `crates/arkham-ldap` | `Route::serve` → `open_flagged` → `relay_stop` → StartTLS, or `settle` → `relay_guarded` | Own crate. A cleartext opening reads only the first message to recognize `StartTLS` |
| amqp | `crates/arkham-amqp` | `Route::serve` → `open_flagged` → `settle` → `relay_guarded` | Own crate. No in-band upgrade; each string's scheme states its leg |
| nats | `crates/arkham-nats` | `Route::serve` → `after_info` (cleartext INFO, then `connect_server` on `tls://`) or `handshake_first` → `relay_guarded` | Own crate, with the NATS CLI context adapter. Not on `FlaggedScope`: the server speaks first |
| kube, talos | none | `Grant::Token` with an `https://` allow entry plus per-host mTLS | Adapter crates only |
| git, jj | none | HTTPS token grants plus SSH grants | Adapter crates only |

### Duplication

`arkham-nats/src/config.rs`, `arkham-postgres/src/config.rs`, `arkham-redis/src/config.rs`, `arkham-smtp/src/config.rs`, `arkham-ldap/src/config.rs`, and `arkham-amqp/src/config.rs` each define their own leg and scope struct with the same host, port, password, TLS flag, cert and `guest_tls` fields. No shared type exists.

### Protocol knowledge in shared files

A new protocol still edits these:

- `proxy/transports/engine/mod.rs` re-exports the proxy's protocol machines.
- `transport/engine/scan.rs` `grant_pattern` lists every `Grant` variant.
- `identity.rs` `Expect` has one arm per proxy-owned protocol, and `expect` and `Expect::serve` match on it.
- `lib.rs` `ProxyState` has one transport field per proxy-owned protocol.
- `grants/scope.rs` and `grants/resolve.rs`.

Cleartext swaps the same credential as TLS. `proxy/cleartext_guard.rs` is a test that fails if a cleartext-only refusal comes back.

## 4. One connection, guest to upstream

Three ingress paths build `CandidateParams` and call `identity::expect`. `Expect::serve` is the only `match` that picks a transport.

```mermaid
flowchart LR
  EXP["Explicit listener<br/>dispatch"] -->|CONNECT| CS[serve_connect_stream]
  EXP -->|"absolute http://"| FW["forward_arm<br/>http_pair or splice"]
  EBPF["arkham-ebpf tcp.rs"] --> CAP[serve_captured_stream]
  HO["handoff socket<br/>PROXY header"] --> TS[serve_transparent_stream]
  CS --> E{expect}
  CAP --> E
  TS --> E
  E -->|Splice| SPL[arkham_transport::splice]
  E -->|Raw| TCP[TcpTransport]
  E -->|Tls| HTTPS[HttpsTransport]
  E -->|Plain| HTTP[HttpTransport]
  E -->|Route| R["protocol crate Route"]
```

`expect` checks the protocol-crate routes first, then https, http and tcp endpoints, and otherwise splices. CONNECT with no grant is spliced in `dispatch` before `serve_connect_stream`. `serve_captured_stream` selects the session's snapshot with `ProxyState::attributed(cgroup)`, which also hands it a receiver that ends the connection when the project is unregistered; cgroup 0 or an unknown id uses the process-level snapshot and no receiver.

A granted HTTPS request captured by eBPF:

```mermaid
sequenceDiagram
  participant G as Guest
  participant K as eBPF connect hook
  participant T as arkham-ebpf tcp.rs
  participant P as arkham-proxy
  participant H as HttpsTransport
  participant R as rama TlsMitmRelay
  participant M as Http machine
  participant U as Upstream
  G->>K: connect(upstream)
  K->>T: redirect to loopback :15000
  T->>T: flows.original, live_cgroup, retained_cgroup
  T->>P: serve_captured_stream(cgroup, dest)
  P->>P: attributed(cgroup), expect → Tls
  P->>H: serve(ServeStream)
  H->>H: read_client_hello, mint.allow
  H->>U: dial_marked
  H->>R: guest and upstream legs
  R->>G: leaf for SNI (TLS handshake)
  R->>U: TLS handshake
  R->>M: SubstitutionService: ALPN → https_pair
  G->>M: request with decoy
  M->>U: Wire::feed Downstream: decoy → real
  U->>M: response with real
  M->>G: Wire::feed Upstream: real → decoy
```

The explicit path is the same from `expect` on, after `dispatch` reads the CONNECT head and replies 200.

## 5. Processes

`arkham serve` (`main.rs` `serve`) loads config, prepares its own project (`sandboxes/0/projects/0`) through `prepare_process`, which is the daemon's preparation, adapters included, run on the config it loaded, then builds `ProxyState`, binds the explicit listener and the handoff socket, and serves both. With `--proxy-backend ebpf` it runs `run_ebpf` beside them under `with_capture`, which ends the process if capture dies.

`arkham daemon` restores sandboxes with live recorded wrappers while they are frozen. `HostSandboxes` in `host/sandboxes.rs` prepares their project registrations, and `run_host_capture` attaches to the daemon's `arkham-host` subtree and any restored sandboxes in older scopes. Capture readiness allows prepared sandboxes to thaw. A sandbox whose preparation fails stays frozen until a successful reload. Clean shutdown freezes live sandboxes before capture detaches. The installed systemd unit also runs `arkham daemon freeze` after the daemon exits. The last wrapper's exit removes the subtree, its registrations, and its stored decoys.

## 6. `arkham agent`: registration and launch

```mermaid
sequenceDiagram
  participant W as arkham agent (wrapper)
  participant D as arkham daemon
  participant P as ProxyState
  participant S as bubblewrap + Landlock
  W->>D: connect control socket
  D->>D: check peer uid, pid, starttime, cgroup, refuse confined peers
  W->>D: RegisterRequest{cwd, profile, env}
  D->>D: Find a sandbox by scope or discover its project roots
  D->>D: On open, prepare and register every leaf sequentially
  D->>D: Pick the deepest project and record the wrapper
  D->>W: Join{project cgroup}
  W->>W: join_session
  W->>D: activate
  D->>W: Ready{plan}
  W->>S: spawn(plan): bwrap, then arkham --landlock-exec
  S->>S: Landlock fully enforced, exec agent
  S-->>W: agent exits
  W->>W: restore cgroup placement
  D->>P: Unregister all leaves on last wrapper exit
```

The daemon keeps real credentials in memory only and retrieves them from fnox. The store holds sandbox and project records, decoys, and fnox references. Project scratch directories hold projected decoy files. The launcher gets decoys, the CA certificate, and mount instructions. Protected paths hide daemon config and CA files from the guest.

## 7. Runtime and dependency notes

- The root `Dockerfile` (base `ghcr.io/casualjim/bare:libcxx-udev-ssl`) is shared by the shipped image and the SSH, protocol, and Talos fixtures. Fixtures copy the debug `target/debug/arkham`; release images package the CI-built dist binary.
- Linux builds and tests run in the `arkham-dev` smolvm machine ([smolvm.md](smolvm.md)). Its image and the runtime base both come from Ubuntu 26.04, so the fixtures copy the `target/debug/arkham` built there.
- `fnox-core` comes from the `lotsaai/fnox` `fix/rsa-0.10` branch and `rama` from its upstream `main` branch, both as git dependencies in the root `Cargo.toml`. Accepted advisories and their removal conditions live in `.cargo/audit.toml`.
- NATS user JWT metadata is decoded with `base64` and `serde_json`. Arkham checks the header and user public key; the NATS server verifies the account signature.
