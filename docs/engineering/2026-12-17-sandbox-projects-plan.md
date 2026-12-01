# SEC-7: sandbox as a namespace over projects (shape 1)

Goal: secrets belong to a project or are global. A sandbox spans several projects (BOX-1). A global secret has one decoy across the sandbox's projects. A project secret has a decoy only its project honours (SEC-7, SEC-12 to SEC-14, SEC-8).

What changes: the store goes from `sandboxes/<cgroup>/` (one project) to `sandboxes/<sandbox>/` holding a global decoy table and one entry per project cgroup. Each rule and adapter carries a scope. `arkham agent <scope>` registers every project found under the scope. The proxy stays flat: cgroup → project registration.

## Determining the project

Two questions, each answered by one rule.

Invariants: sandboxes are disjoint, so no cgroup, registration, decoy table or pair belongs to two sandboxes, and destroying one touches no other. A project secret is never shared: its decoy lives under its own project's key and is honoured only on its project's traffic.

Which project a connection belongs to: the cgroup of the process that owns the socket. A process gets its project's cgroup when the operator starts it, and its children inherit it. A process never changes project by changing directory.

Which project a secret belongs to: the deepest project root that contains the canonical path of the file declaring it, or, for an imported file, the scope of the file that imports it. No containing root means Global. A file imported more than once takes the broadest scope: an import from outside every project, or imports from two or more projects of the sandbox, make it Global (SEC-13). arkham's loader (`crates/arkham-fnox/src/layers.rs`) records the importer, because fnox sets an imported secret's `source_path` to the imported file and keeps no importer. Imports do not chain: `Config::load` ignores the imported file's own `import` list.

| Declared in | Owner |
|---|---|
| `<p1>/fnox.toml`, `<p1>/fnox.local.toml`, `<p1>/.config/arkham.toml` | p1 |
| `<p1>/sub/p2/fnox.toml` where `p2` is itself a project root | p2 (deepest root) |
| `~/.config/fnox/config.toml`, arkham's own fnox layer, global `arkham.toml` | Global |
| A file between the sandbox scope and the projects (`~/work/fnox.toml`) | Global |
| `~/shared/team.toml`, imported only by `<p1>/fnox.toml` | p1 (importer decides) |
| `~/shared/team.toml`, imported by `<p1>/fnox.toml` and by the global fnox config | Global (broadest wins) |
| `~/shared/team.toml`, imported by `<p1>/fnox.toml` and `<p2>/fnox.toml` | Global (two projects) |
| `~/.gitconfig`, `~/.ssh`, `KUBECONFIG`, `TALOSCONFIG`, nats contexts | Global |
| The same name declared in p1 and in p2 | two secrets, keyed by (root, name) |
| The same name declared globally and in p1 | p1 uses its own; every other project uses the global one (SEC-18) |

Landing order, each a jj change that ends in `mise run verify`:

```
U0 scope type ──> U2 decoy draw by scope ──> U3 multi-project open ──> U4 drivers
U1 store reshape ─┘
```

U0 and U1 are independent. U2 needs both. U3 needs U2. U4 needs U3.

## U0 Rule scope
- [ ] Depends on: nothing
- [ ] Files: `crates/arkham-config` (Scope enum `Global | Project(PathBuf)`, `RuleCfg.scope` set by the layer it came from: project `.config/arkham.toml` → Project, global config → Global), `crates/arkham-fnox` (`derive_catalog` sets scope from fnox `secret_sources`: file under the project root → Project, else Global)
- [ ] Builds: every rule knows its scope before resolve
- [ ] Result: a fnox secret declared in `<root>/fnox.toml` is Project(root); one in `~/.config/fnox/config.toml` is Global; a project rule overrides a global one of the same name for that project (SEC-18)
- [ ] Verify: unit tests on scope derivation; `mise run verify`

## U1 Store reshape
- [ ] Depends on: nothing
- [ ] Files: `crates/arkham-config/src/sandboxes.rs`, `crates/arkham-proxy/src/projects.rs` (`Projects::pending`, `unregister_project`), `src/host.rs` (`record_and_register`, `reregister`, `abandon`)
- [ ] Builds: `sandboxes/<sandbox>/decoys.toml` (global) + `sandboxes/<sandbox>/projects/<cgroup>/{sandbox.toml,decoys.toml,requests/}`; ids() still lists project cgroups; destroying the sandbox removes the whole directory
- [ ] Result: daemon restart finds every project of every sandbox (SEC-17); destroy drops global and project pairs together (SEC-8)
- [ ] Verify: store unit tests; restart tests in `projects.rs`; `mise run verify`

## U2 Decoy draw by scope
- [ ] Depends on: U0, U1
- [ ] Files: `Decoys` callers: `arkham-config` (`GrantCollector::token`, `Registry::decoy`), `arkham-fnox` (`Lease::reply`), `arkham-nats` (`NatsPlain::prepare`, `NatsScope::from_urls`, `context::guest_tls`), `arkham-amqp` (`amqp_tls`), `arkham-ssh` (`context::adapt`), `arkham-tool-git` (`ssh_mint`), `arkham-tool-kube` (`user_decoys`, `decoy_doc`), `arkham-tool-talos` (`adapt`), `arkham-workspace` (`Selection::decoy_for`, `Layout::guest_identity_mounts`), `arkham-session` (`prepare_material`, `resolve_session`), `src/commands` (`FakeArgs::run`)
- [ ] Builds: `SandboxDecoys { global: Decoys, project: Decoys }`; each draw names its scope; tool configs are Global unless the file sits under a project root (SEC-14)
- [ ] Result: two projects of one sandbox see the same decoy for a global secret and different decoys for same-named project secrets
- [ ] Verify: session tests with two roots sharing one sandbox; `mise run verify`

## U3 Multi-project open
- [ ] Depends on: U2
- [ ] Files: `crates/arkham-workspace/src/discover.rs` (project roots under a scope), `crates/arkham-sandbox/src/cgroup.rs` (one cgroup per project under the sandbox), `crates/arkham-agent`, `crates/arkham-session-protocol` (`RegisterRequest` names the sandbox to join), `src/host.rs` (`one_client`: open a sandbox, or place the agent in a project cgroup of an open one), `crates/arkham-session/src/prepare.rs` (all projects mounted writable in one launch plan)
- [ ] Builds: `arkham agent <scope>` opens a sandbox and fixes its projects (4 levels down, code-workspace roots), with one cgroup per project under the sandbox. The operator starts an agent in any project of an open sandbox from the host, as `session.qnt`'s `startAgent(q, x, p)` does; the agent runs in that project's cgroup and its children inherit it. A scope outside every project gets a global-only registration
- [ ] Result: agents in p1 and p2 of one sandbox each swap global secrets plus their own project's. An agent in p1 that runs p2's tests is still p1 on the network
- [ ] Verify (live, in the arkham-dev VM): two projects, one global `GITHUB_TOKEN`, one project secret each; pass = same global decoy in both projects' env, distinct project decoys, swap only on traffic from the owning project's cgroup; a nested project cgroup is attributed by its own id (extend `ebpf_live_cgroup_selects_the_project`); `mise run verify`

## U4 Replay drivers
- [ ] Depends on: U3
- [ ] Files: `crates/arkham-proxy/src/e2e/model.rs` (`tables` per registration for project secrets + one global table per sandbox; delete the first-text workaround at :607), `crates/arkham-proxy/src/e2e/session_model.rs`
- [ ] Builds: drivers draw decoys the way production does
- [ ] Result: connection replay can fail on SEC-7 if the code breaks it
- [ ] Verify: `mise run test:rust`; replays `follows_the_model` pass (trace 400 baseline failure tracked separately)

## Settled
- Nested project cgroups attribute by their own id. `ebpf_live_cgroup_selects_the_project` now puts its project cgroups under a `sandbox` cgroup below the attach point; `mise run test:ebpf --use-sudo` passed 12/12 (measured).
- fnox scope is available. `layers::set_source_paths` sets `SecretConfig.source_path` and `secret_sources` per secret, per profile; `merge_configs` keeps the winning layer's source, so a project file overriding a global secret reports the project file (SEC-18).
- Tool adapter scope is available. `AmbientDeriver` (`crates/arkham-session/src/ambient.rs`) hands each adapter the source path (`~/.gitconfig`, `KUBECONFIG`, `TALOSCONFIG`, ssh, nats contexts), all under the host home, so Global. Declared rewrites carry their path.
- No join path exists. `one_client` (`src/host.rs:124`) creates a fresh `session_cgroup` per registration and refuses confined peers, so nothing inside a sandbox can start a process in another project's cgroup, and the protocol (`RegisterRequest`) names no existing sandbox.
- No downward discovery exists. code-workspace 0.1.4 only walks up (`resolve_root`, `Workspace::discover`); `Workspace::packages` lists members of one workspace, not separate projects. `project_root` returns one root, capped by already registered roots.
- Shape 1 is decided: one sandbox spans its projects and holds one global decoy table.
- Discovery is decided: arkham walks the scope down to 4 levels deep, and a directory is a project when code-workspace resolves it as a workspace root.
- Joining is decided by the model: the operator starts agents in any project of a running sandbox (`session.qnt` `startAgent`). How the host command names the sandbox is a U3 design detail.
