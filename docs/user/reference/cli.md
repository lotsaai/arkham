# CLI reference

Every subcommand, flag, and environment variable, as the binary accepts them. `serve` is the default when no subcommand is given.

## Global flags

| Flag | Environment | Meaning |
| --- | --- | --- |
| `--config <FILE>` | `ARKHAM_CONFIG` | Config file replacing the project layer. |

## `arkham serve`

Serve the proxy. At startup it prepares the project the way the daemon prepares a sandbox: besides your rules, it grants the credentials in your git, ssh, NATS, kubectl and talosctl configs. Real key material it reads stays in memory; only decoys are kept in its state directory.

The Unix-socket handoff settings (`--handoff-socket`, `--handoff-uid`) are Unix only.

| Flag | Environment | Meaning |
| --- | --- | --- |
| `--listen <ADDR>` | `ARKHAM_LISTEN` | Explicit-proxy listen address. Default `127.0.0.1:8080`. |
| `--ca-file <PATH>` | `ARKHAM_CA_FILE` | CA PEM path (certificate followed by key). Default `<config-dir>/arkham/ca.pem`. |
| `--proxy-backend <BACKEND>` | `ARKHAM_PROXY_BACKEND` | Transparent capture backend: `none` (default) or `ebpf` (Linux). |
| `--ebpf-cgroup <PATH>` | `ARKHAM_EBPF_CGROUP` | With `--proxy-backend ebpf`, the cgroup v2 directory whose member processes get captured, or `enclosing` for the enclosing cgroup. Required for that backend; otherwise arkham itself must live outside the named cgroup. |
| `--ebpf-bypass <CIDR>` | `ARKHAM_EBPF_BYPASS` | With `--proxy-backend ebpf`, extra CIDRs that are never captured. Repeat the flag, or separate values with commas. Linux only. |
| `--ebpf-bypass-file <PATH>` | `ARKHAM_EBPF_BYPASS_FILE` | With `--proxy-backend ebpf`, a file of bypass CIDRs, one per line, re-read while capture runs. |

The eBPF backend uses cgroup v2 socket hooks to redirect traffic to arkham's loopback listeners. Connected UDP is relayed unchanged. Unconnected `sendto` traffic such as typical DNS is not captured. The process owns the attachment handles, so exit detaches the programs without leaving netfilter or routing state.

The kernel floor for `ebpf` is 5.15. It captures IPv4 and IPv6. Hosts without IPv6 support run IPv4-only and log that once; IPv6 listener or hook failures on a capable host stop startup. Capture is scoped to arkham's own network namespace. Containers the agent spawns with separate network namespaces are left alone, while egress through the agent's namespace stays captured. Loopback and configured bypass destinations are excluded.

With transparent capture, the `serving` log appears only after capture is active. A failed capture leg ends the process.

## `arkham fake <ENV> [--pattern <PATTERN>]`

Print the decoy `serve` uses for an env var name, from the decoys kept in its state directory; a name with none yet gets one. `--pattern` prints a random decoy in that shape for this invocation only and keeps nothing. See [decoy patterns](decoy-patterns.md).

## `arkham schemes`

Print each URL scheme the proxy serves, one per line. The list is every `Scheme` variant.

## `arkham ca`

Generate or load the CA, print its certificate PEM to stdout, and write `ca.crt` and `ca.key` beside the CA file. The printed PEM is the trust anchor to install into workload containers; the private key stays in the CA file and in `ca.key`.

## `arkham rules`

Print `[rules.*]` blocks for the secrets this workspace can get: the intersection of fnox declarations and the known-host registry. Values resolve from fnox at serve time; the output carries env names only. Names the registry knows but states no hosts for are printed commented out; fnox declarations no registry entry covers are listed at the end.

## `arkham config`

Print a reference config. Each setting appears with its default and its doc comment. Load errors surface first. Secrets never appear.

## `arkham registry from-oidc <FILE> <SLUG> <ENV> --client-id <ID>` / `arkham registry from-openapi <FILE> <SLUG> <ENV> --client-id <ID>`

Import an OAuth2 issuer from a saved discovery or OpenAPI document. A `client_credentials` issuer becomes an `oauth2-client-credentials` lease `<SLUG>` in the project's fnox config, producing `<ENV>`; store the client secret as the fnox secret `OAUTH2_CLIENT_SECRET`. An `authorization_code` issuer becomes a rule `<SLUG>` with an `oauth2` block in the project's arkham config. `from-openapi` imports every `type: oauth2` security scheme, each named by its scheme, and reports `openIdConnect` schemes as skipped. An existing lease or rule of the same name is an error. Neither command fetches anything.

## `arkham daemon`

On Linux, the daemon runs one loopback proxy and a per-user control socket for host-confined agents. It refuses a non-loopback `ARKHAM_LISTEN` and exits if another daemon is already listening. It prints `daemon: ready` on stderr once the socket is bound and capture is active.

With no subcommand, prints help without starting anything. `arkham daemon run`
runs in the foreground. The Linux service commands use
`systemctl --user` and the unit name `arkham-daemon.service`:

| Subcommand | Behaviour |
| --- | --- |
| `run [--background]` | Run in the foreground, or start the installed user service with `--background` |
| `unit` | Print a user unit using the current executable's absolute path |
| `install` | Write `$XDG_CONFIG_HOME/systemd/user/arkham-daemon.service` (normally `~/.config/systemd/user/`) and reload the user manager; does not start or enable it |
| `start`, `stop`, `restart` | Control the installed service |
| `status` | Show systemd status, preserving its exit code |
| `enable`, `disable` | Control startup with the user manager, without starting or stopping it |
| `logs` | Follow the service's user journal |

The installed service pauses active sandboxes when it stops, including after a crash. After a restart, it resumes sandboxes once their configuration loads and capture is active. A sandbox whose configuration fails to load stays paused until it reloads successfully.

When you run the daemon in the foreground, `SIGTERM` and `SIGINT` pause its sandboxes. An abrupt exit of a foreground daemon does not guarantee a pause.

`start` confirms process execution, not capture readiness. Check the journal for `daemon: ready`.

The user unit delegates its cgroup subtree. It does not grant privileges:
the installed executable still needs the Linux capabilities required for eBPF
capture (`CAP_BPF` and `CAP_NET_ADMIN`, and `CAP_PERFMON` where required by the
kernel). An administrator must provision these on a trusted installation.
Reinstalling the binary can clear file capabilities. Without them the daemon
fails closed. The unit does not use sudo.

Run `arkham daemon install`, then `arkham daemon enable` and
`arkham daemon start`. The user manager normally starts at login; running without
a login requires an administrator to enable lingering for the account.

On Windows, `arkham daemon install` requires an administrator and the signed Arkham driver package alongside `arkham.exe` in an administrator-protected installation directory. Start the installed service with `arkham daemon start` or `arkham daemon run --background`. No PID or proxy setting is required.

## `arkham agent [WORKSPACE] [--write-profile <PROFILE>] [-- <COMMAND>...]`

Runs the configured shell or `COMMAND` with a decoy environment and projected credential files. `WORKSPACE` defaults to the current directory. Without a running daemon or the required confinement, no command starts.

On Linux, the daemon runs under the same user. `--write-profile` is `workspace-write` (the default), `read-only`, or `danger-full-access`. Stderr reports `runner: bwrap` and `enforcement: full`. `danger-full-access` does not apply Landlock. A new sandbox includes workspace roots at its scope and up to four directory levels below it. An agent joining an open sandbox uses the deepest included project containing its starting directory, or global credentials only when outside every included project. The last agent to exit closes the sandbox.

On Windows, the installed Arkham service must be running. `workspace-write` (the default) and `read-only` are supported. `danger-full-access` is rejected. Stopping the service ends active workload trees.

See [how to secure your workspace](../how-to/confine-a-workspace.md).

## `arkham request resolve <NAME> <ADDR>... [--reason <TEXT>]`

Runs inside an `arkham agent` sandbox as `/arkham/bin/arkham`. Asks the operator to make `NAME` resolve to the given addresses for arkham's own upstream dials. Prints the request id; nothing changes until the operator approves it. `NAME` must be a DNS hostname, at least one address is required, and `--reason` is at most 500 characters on one line. Each project can hold at most 16 pending requests.

## `arkham approve [<ID>] [--scope <SCOPE>] [--reject]`

Linux only, on the host. With no `ID`, lists every pending request: its id (`<sandbox>/<request>`), the requesting project and sandbox profile, the name, the addresses and the reason. Files that are not valid requests are listed as invalid and can only be rejected.

With an `ID`, writes `[proxy.resolve]."<name>" = [<addresses>]` into the config `--scope` names, keeping the file's comments and formatting, and reports the value it replaced. `--scope project` (the default) writes the requesting project's config, creating `.config/arkham/config.toml` when needed; `--scope global` writes the global config. The request is removed and the running daemon reloads affected sandboxes. If reload fails, the command says which file it already wrote.

`--reject` removes the request without changing any config.

See [how to let an agent ask for a resolve override](../how-to/approve-a-resolve-override.md).

## Exit behaviour

Malformed client traffic closes the connection quietly; it never fails the process. Configuration errors, CA errors, and a failed capture leg fail startup or the process. Listening on a non-loopback address logs a warning: anyone reaching the port can trigger real-secret substitution.
