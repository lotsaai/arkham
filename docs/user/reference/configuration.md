# Configuration reference

Every configuration layer, file, and key. Values merge across layers; a higher layer wins.

## Layers

1. CLI flags: `--listen`, `--ca-file`, `--config`.
2. Environment variables: `ARKHAM_LISTEN`, `ARKHAM_CA_FILE`, `ARKHAM_CONFIG`, `ARKHAM_PROXY_BACKEND`, `ARKHAM_TPROXY_ALLOW_ROOT_NETNS`.
3. The project file at `<workspace root>/.config/arkham/config.toml` (legacy `.config/arkham.toml` still reads). The workspace root is found by walking up from the working directory.
4. The global file at `$ARKHAM_CONFIG` or `<config-dir>/arkham/config.toml`.

`--config <FILE>` replaces the project layer, it does not add a fifth one.

`[rules]` merges by label: a project `[rules.demo]` replaces a global `[rules.demo]` wholesale. Other sections merge per key.

## `[proxy]`

| Key | Default | Environment | Purpose |
| --- | --- | --- | --- |
| `listen` | `127.0.0.1:8080` | `ARKHAM_LISTEN` | Address the explicit proxy listens on. |
| `ca_file` | `/certs/ca.pem` when mounted there, else `<config-dir>/arkham/ca.pem` | `ARKHAM_CA_FILE` | Path to the CA file, which holds the certificate followed by the key. `arkham ca` also writes `ca.crt` and `ca.key` beside it. |
| `ssh_host_key` | `<config-dir>/arkham/ssh_host_ed25519` | `ARKHAM_SSH_HOST_KEY` | Host key the guest leg presents. Generated on first run. |
| `ssh_known_hosts` | `<config-dir>/arkham/ssh_known_hosts` | `ARKHAM_SSH_KNOWN_HOSTS` | Upstream `known_hosts`. First-seen keys are recorded. Arkham rejects a changed key on a known host. |
| `root_certs` | `[]` | — | Extra upstream CA bundles trusted on egress, additive to webpki roots. Config file only, one path per bundle. Entries extend this further with their own `root_cert`. |
| `handshake_timeout_secs` | `10` | `ARKHAM_HANDSHAKE_TIMEOUT_SECS` | Seconds the pre-auth or handshake reads may wait on a peer before the connection closes: the TLS `ClientHello`, the HTTP head, the Postgres greeting, the Redis command, the LDAP StartTLS reply, and the upstream `SSLRequest` answer all share this budget. The NATS server's INFO line is not on this budget. |
| `resolve` | `{}` | — | Where a hostname resolves for arkham's upstream connections, in place of DNS, for development. Config file only: `[proxy.resolve]` maps a name to its addresses, for example `"api.example.test" = ["127.0.0.1", "::1"]`. |

Arkham sends a real value only to the address its own resolution gives for the granted name, never to the address the agent dialled. If arkham cannot resolve or connect to a granted name, the request goes to the address the agent dialled unchanged, decoy and all. To point a granted name at a test server, add it to `[proxy.resolve]`.

## `[rules.<label>]`

A rule wires an environment name to the hosts it may reach, the decoy shape the client sees, and where the real value comes from. `[rules.<label>]` replaces the older `[secrets.<label>]` table; a leftover `[secrets]` table is ignored silently.

| Key | Required | Purpose |
| --- | --- | --- |
| `env` | yes | Environment variable name. Seeds the decoy, keys the registry lookup, and defaults the fnox key. |
| `value` | no | Inline real secret value. Wins over fnox. Never serialized. |
| `fnox_key` | no | fnox secret name. Defaults to `env`. |
| `allow` | no | List of `scheme://host[:port]` allow entries. Unions with the hosts the registry supplies. See [allow entries](allow-entries.md) for the grammar and host forms. A rule with no hosts is sent nowhere, but its real value is still redacted from HTTP responses. |
| `pattern` | no | Decoy pattern, overriding the registry. |
| `oauth2` | no | An `authorization_code` or `refresh` flow that overrides the registry's flow. Set `access_key` in this block to a writable fnox secret for issued access tokens. Rotated refresh tokens go back to the rule's fnox secret. See the [registry reference](registry.md). |
| `registry` | no | Whether this rule uses registry hosts. Default `true`; `false` keeps only `allow`. |
| `if_missing` | no | `error` (default), `warn`, or `ignore`. Governs a value the rule cannot resolve. |

`env = "GITHUB_TOKEN"` alone is a complete rule when the registry knows the name: registry supplies hosts and shape, fnox supplies the value.

The registry knows public API hosts, so services it cannot bundle need explicit `allow` entries. A self-hosted or internal TLS host:

```toml
[rules.internal-api]
env = "INTERNAL_API_TOKEN"
pattern = "internal_{hex:32}"
allow = ["https://api.internal.corp"]
```

A raw TCP service such as Postgres. There is no SNI on a raw TCP connection, so the entry names the literal dialled address and port; substitution is equal-length byte swap only:

```toml
[rules.db]
env = "PGPASSWORD"
allow = ["tcp://10.0.0.8:5432"]
```

A `tcp://` entry has no framing to rewrite, so the substitution is equal-length only, and arkham satisfies that by construction: every decoy is generated at the real value's length, keeping the registry shape's prefix when it fits. See [capture traffic transparently](../how-to/capture-traffic-transparently.md) for the capture side.

### Database rules

A rule whose `value` states a `postgres://` connection string is a database rule. The rule states the FAKE connection string in `value` (a proper URL, so the env var holds a URL the client can dial through arkham), and the REAL one resolves from the secret source under `env`/`fnox_key` into `real`. A hand-written rule's stated `real` is ignored. A generated grant fragment sets `generated = true` and may state `real`. Fnox still wins when it has the key. No `allow` entries: the connection string is the grant.

The connection strings carry the upstream TLS policy as libpq parameters: `sslmode` (`disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full`; default `prefer`), `sslnegotiation` (`postgres`, default, or `direct`), `sslrootcert` (upstream trust anchor, required for a verifying sslmode), and `sslcert`/`sslkey` (upstream client identity). These parameters belong on database connection strings only; endpoint rules state the same capabilities through `[rules.<label>.tls]`.

The guest chooses its own transport. Cleartext and TLS guests both get the real credential swapped in upstream. `guest_tls_mode = mtls` stays legal on `postgres://` and applies when the guest opens TLS: the guest then has to present a client certificate signed by the arkham CA. A guest that opens in cleartext, including a cleartext `CancelRequest`, still reaches the upstream.

```toml
[rules.db]
env = "DATABASE_URL"
value = "postgres://app:decoy@db.internal:5432/app"
```

### Redis rules

A rule whose `value` states a `redis://` or `rediss://` connection string is a Redis rule. The rule states the FAKE string in `value` (a proper URL, so the env var holds a URL the client can dial). The REAL string resolves from the secret source under `env`/`fnox_key` into `real`. No `allow` entries: the connection string is the grant, matched on the fake string's port.

`redis://` is cleartext. `rediss://` is TLS. The scheme states the transport; a `sslmode` or `sslnegotiation` query is rejected. The default port is `6379`. A real `redis://` or `rediss://` string may carry `sslrootcert` (a PEM path, or `system` for the platform store) and `sslcert`/`sslkey` together (the upstream client certificate). Arkham reads that query and removes it before dialing. The guest leg's mode is `[rules.<label>.tls."<env>"]`, keyed by the rule's env name: `guest_tls_mode` is `tls` (default) or `mtls`. `mtls` on a `redis://` fake loads. AUTH is rewritten on cleartext the same way as on TLS.

`AUTH` and `HELLO` carry the real password upstream. When the two strings name different users, the user swaps too.

```toml
[rules.cache]
env = "REDIS_URL"
value = "redis://app:decoy@cache.internal:6379/0"
```

```toml
[rules.cache_tls]
env = "REDIS_TLS_URL"
value = "rediss://app:decoy@cache.internal:6380/0"
```

The real `rediss://` value in fnox carries the trust anchor, for example `rediss://app:real@cache.internal:6380/0?sslrootcert=/path/ca.pem`.

### SMTP rules

A rule whose `value` states an `smtp://` or `smtps://` connection string is an SMTP rule. The rule states the FAKE string in `value`. The REAL string resolves from the secret source under `env`/`fnox_key` into `real`. No `allow` entries: the connection string is the grant, matched on the fake string's port.

`smtp://` is cleartext. `smtps://` is TLS from the first byte. The default ports are 587 (submission) and 465 (implicit TLS). Resend also publishes 25, 2465, and 2587; write the port in the string. 25 stays cleartext SMTP. 2465 is implicit TLS (`smtps://`). 2587 is STARTTLS (`smtp://` with `starttls=required`). An explicit port is never rewritten to the default, and the port does not change the scheme. The user and the password are both required, and the user is percent-encoded when it contains `@` (`agent%40demo.test`). A `%` that is not two hex digits stays as written; a sequence that is not UTF-8 is rejected. A path is rejected. `sslmode` and `sslnegotiation` are rejected: the scheme states the transport.

`starttls=required` is legal only on a real `smtp://` string. AUTH is rewritten on cleartext the same way as after STARTTLS and on `smtps://`. `sslrootcert` (a PEM path, or `system`) and `sslcert`/`sslkey` together belong on `smtps://` or on `smtp://` with `starttls=required`.

`guest_tls_mode = mtls` on an `smtp://` fake loads, including when the real string is `smtps://`. AUTH is rewritten on that session, including `AUTH` before `STARTTLS`. When the guest upgrades, `mtls` still demands a client certificate.

`AUTH PLAIN`, `AUTH LOGIN`, `AUTH XOAUTH2`, and `AUTH OAUTHBEARER` carry the real credential upstream. `AUTH CRAM-MD5` and `AUTH DIGEST-MD5` pass through unchanged, and mail bodies are never rewritten. The guest leg's mode is `[rules.<label>.tls."<env>"]`, keyed by the rule's env name.

```toml
[rules.smtp]
env = "SMTP_URL"
value = "smtp://agent%40demo.test:decoy@mail.internal:587"
```

```toml
[rules.smtps]
env = "SMTPS_URL"
value = "smtps://agent%40demo.test:decoy@mail.internal:465"
```

The real submission value in fnox carries the upgrade and the trust anchor, for example `smtp://agent%40demo.test:real@mail.internal:587?starttls=required&sslrootcert=/path/ca.pem`.

### LDAP rules

A rule whose `value` states an `ldap://` or `ldaps://` connection string is an LDAP rule. The rule states the FAKE string in `value`. The REAL string resolves from the secret source under `env`/`fnox_key`. No `allow` entries: the connection string is the grant, matched on the fake string's port. The bind DN is the URL user and the simple-bind password is the URL password; both are required, and the string has no path.

`ldap://` is cleartext and may upgrade with StartTLS. `ldaps://` is TLS from the first byte. The scheme states the transport. A `sslmode` or `sslnegotiation` query is rejected. The default port is `389` for `ldap://` and `636` for `ldaps://`. Both schemes may carry `sslrootcert` (a PEM path, or `system` for the platform store) and `sslcert`/`sslkey` together. `ldaps://` uses that material on connect. `ldap://` uses it after StartTLS, because the cleartext leg becomes TLS. Arkham reads the query off the real string and does not send it to the directory. The guest leg's mode is `[rules.<label>.tls."<env>"]`, keyed by the rule's env name: `guest_tls_mode` is `tls` (default) or `mtls`. `mtls` on an `ldap://` fake loads, including when the real string is `ldaps://`. A bind is rewritten on cleartext the same way as after StartTLS and on `ldaps://`. When the guest upgrades, `mtls` still demands a client certificate.

A simple bind whose password is the decoy carries the real password upstream, and the real DN when the strings name different DNs. Other binds, including SASL binds, pass through unchanged.

```toml
[rules.directory]
env = "LDAP_URL"
value = "ldap://cn%3DDirectory%20Manager:decoy@ldap.internal:389"
```

```toml
[rules.directory_tls]
env = "LDAP_TLS_URL"
value = "ldaps://cn%3DDirectory%20Manager:decoy@ldap.internal:636"
```

The real value in fnox carries the trust anchor on either scheme, for example `ldap://cn%3DDirectory%20Manager:real@ldap.internal:389?sslrootcert=/path/ca.pem`.

### NATS rules

A rule whose `value` states a `nats://` or `tls://` connection string is a NATS rule. The rule states the FAKE string in `value`. The REAL string resolves from the secret source under `env`/`fnox_key`, or from a generated grant fragment that sets `generated = true`. A hand-written stated `real` is ignored. No `allow` entries: the connection string is the grant, matched on the fake string's port. The default port is `4222`. `user:pass` userinfo maps CONNECT `user` and `pass`. `user:@host` is a user with an empty password. A lone userinfo value is a token and maps CONNECT `auth_token`, including the literal names `nkey` and `creds`. A username `nkey` with a user-seed password maps CONNECT `nkey` to that seed's public key, `nats://nkey:<user-seed>@host:port`. A username `creds` with password `<user-seed>:<user-jwt>` maps CONNECT `jwt`, `nats://creds:<user-seed>:<user-jwt>@host:port`. The user JWT is three non-empty base64url segments, and its payload `sub` is that seed's public key. Any other `user:pass` stays a user and password. Both strings must use the same kind. Userinfo is required, and the string has no path.

The fake string takes no query; its spelling does not matter, because the guest picks its own TLS after the server's INFO line. The real string states how arkham reaches the server. `nats://` is cleartext: the leg never upgrades, and CONNECT swaps the real credential the same way as on TLS. `tls_required` on that INFO line does not close the session. `tls://` reads the server's cleartext INFO line and upgrades the upstream leg before CONNECT. With `handshake_first=true`, both legs do TLS before any protocol byte. A real `tls://` string may carry `sslrootcert` (a PEM path, or `system` for the platform store) and `sslcert`/`sslkey` together. Arkham reads the query off the real string and does not send it to the server. The guest leg's mode is `[rules.<label>.tls."<env>"]`, keyed by the rule's env name: `guest_tls_mode` is `tls` (default) or `mtls`. That table rejects `root_cert`, `client_cert`, and `client_key`, because upstream trust and identity belong on the real string.

A CONNECT whose credential fields hold the decoy carries the real user and password, token, nkey, or user JWT upstream. Nkey and user-JWT CONNECTs also need the server's nonce, signed under the decoy. Any other CONNECT passes through unchanged. Messages are never rewritten. Server lines show the decoy instead of the real credential.

```toml
[rules.bus]
env = "NATS_URL"
value = "nats://app:decoy@nats.internal:4222"
```

The real value in fnox is `tls://` and carries the trust anchor, for example `tls://app:real@nats.internal:4222?sslrootcert=/path/ca.pem`.

### AMQP rules

A rule whose `value` states an `amqp://` or `amqps://` connection string is an AMQP rule. The rule states the FAKE string in `value`. The REAL string resolves from the secret source under `env`/`fnox_key`. No `allow` entries: the connection string is the grant, matched on the fake string's port. The SASL user is the URL user and the password is the URL password; both are required. The vhost is the path without its leading slash, percent-decoded; no path is `/`. Arkham does not rewrite the vhost.

`amqp://` is cleartext. `amqps://` is TLS from the first byte. There is no in-band upgrade: a 1.0 client that asks for TLS inside the stream (protocol id 2) is forwarded without a swap. The scheme states the transport. A `sslmode`, `ssl`, or `sslnegotiation` query is rejected, and so is any other unknown query key. The default port is `5672` for `amqp://` and `5671` for `amqps://`. Only `amqps://` may carry `sslrootcert` (a PEM path, or `system` for the platform store) and `sslcert`/`sslkey` together. Arkham reads the query off the real string and does not send it to the broker. The guest leg's mode is `[rules.<label>.tls."<env>"]`, keyed by the rule's env name: `guest_tls_mode` is `tls` (default) or `mtls`. `mtls` on an `amqp://` fake loads.

The PLAIN response is rewritten on cleartext the same way as on `amqps://`: a `PLAIN` login whose password is the decoy carries the real user and password upstream. Other mechanisms pass through unchanged.

```toml
[rules.broker]
env = "AMQP_URL"
value = "amqp://app:decoy@mq.internal:5672"
```

```toml
[rules.broker_tls]
env = "AMQP_TLS_URL"
value = "amqps://app:decoy@mq.internal:5671"
```

The real value in fnox is `amqps://` and carries the trust anchor, for example `amqps://app:real@mq.internal:5671?sslrootcert=/path/ca.pem`.

## `[rules.<label>.tls."<entry>"]`

Per-entry TLS, keyed by the exact `allow` entry string. All keys optional.

| Key | Purpose |
| --- | --- |
| `client_cert` / `client_key` | Upstream client identity the proxy presents to this entry. Come together. |
| `root_cert` | Upstream CA bundle trusting this entry's host, additive to webpki roots plus global `root_certs`. |
| `guest_tls_mode` | `tls` (default) or `mtls`: demand a guest client certificate signed by the arkham CA. On a connection-string rule, `mtls` loads whatever scheme either string states, and applies when the guest opens TLS. A cleartext guest still gets the real credential swapped in. |
| `guest_cert` / `guest_key` | Paths where the guest's minted certificate and key are made available. Set these when the client reads its pair from a fixed location. |

## `[workspace]`

Controls the host-confined agent session.

| Key | Default | Purpose |
| --- | --- | --- |
| `shell` | `sh` | Shell `arkham agent` runs when no command is given. |
| `include` | empty | Extra host paths made available to the agent. `~` expands, relative paths resolve against the workspace root, and `:ro` or `:rw` sets the mount mode. |
| `profile` | `__shared__` | Selects the tool-config profile. |
| `passthrough` | empty | Names of environment variables copied from the agent caller into the session. |

## Profiles

Isolated tool-config namespaces for host sessions. Global profiles live under `<config-dir>/arkham/profiles/<name>/`; project ones under `<workspace root>/.config/arkham/profiles/<name>/`. Each `<tool>/` directory inside a profile is mounted at the tool's default configuration location. The workspace selects its profile with `[workspace] profile`; unset selects `__shared__`.

```toml
[workspace]
profile = "work"
```

```toml
# profiles/work/profile.toml
[profile]
parent = "__shared__"
```

A profile mounts its own tool dirs plus every tool its cookie parent names that it does not override. The mounts are writable: what the tool writes lands beside the profile on the host. No cookie means `__shared__` directly, and when both layers hold a `profile.toml` the project one wins outright. Cycles, unknown parents, and non-segment names fail generation.

## Automatic sources

`arkham agent` derives a working, decoy-only development environment from the authentication sources a workspace already carries — no declaration, the same way fnox's own chain is read. Each source present on the host maps onto grants plus a decoy twin mounted at the tool's default path; an absent source derives nothing, and the pass is liberal: a source that does not map — an ssh config whose blocks carry `Include`/`Match`/`ProxyJump` or a second identity, a broken kubeconfig — is skipped with a warning, never a failure. Only a credential-shaped gitconfig value (an `Authorization` extra header, an insteadOf base with userinfo) skips its whole source, because mounting a twin would carry a real secret.

| Source | Resolution | Twin mounts at |
| --- | --- | --- |
| gitconfig | The chain `git` itself resolves from the workspace root: globals with their `include.path`/`includeIf` follows, the repository's own config (linked worktrees resolve to the common dir), and `GIT_CONFIG_*` environment overrides. | `{home}/.gitconfig` |
| jj config | jj's user chain: `JJ_CONFIG` (a file, a `*.toml` directory, or a path list; even empty it replaces the defaults), else `~/.jjconfig.toml`, then `<config-dir>/jj/config.toml` and `<config-dir>/jj/conf.d/*.toml` in name order. `user.name`/`user.email` fall back to the resolved git chain, as jj itself falls back. | `{home}/.config/jj/config.toml` |
| ssh config | `~/.ssh/config`, per exact-host `Host` block carrying exactly one `IdentityFile`. | `{home}/.ssh/config` plus the decoy key at the mirrored path and a fresh `known_hosts` |
| kubeconfig | `KUBECONFIG` when it names a single file, else `~/.kube/config`. Every derivable context is granted. A file-reference kubeconfig must be flattened first: `kubectl config view --flatten --minify`. | `{home}/.kube/config` (writable) |
| talosconfig | `TALOSCONFIG` when it names a single path. An empty value or a colon-separated list keeps `~/.talos/config`. | `{home}/.talos/config` (writable) |
| nats context | `~/.config/nats`. `context.txt` names the selected context; every `context/<name>.json` is a context. `creds`, `user_jwt`, `user_seed`, `cert`, `key`, and `ca` are paths or, for `user_jwt` and `user_seed`, inline text. `nkey` is a file path. | `{home}/.config/nats/context.txt`, every `{home}/.config/nats/context/<name>.json`, and the decoy credential and TLS files the contexts name |

The gitconfig is a per-forge-host authentication map, never a secret store: an `Authorization` extra header or an insteadOf base with embedded userinfo fails closed, because the agent's copy must carry decoys only. For each https remote (rewritten through `url.<base>.insteadOf`) and `credential.<url>` scope whose host a fnox-declared registry name covers, the twin mints an `http.<url>.extraHeader` holding basic auth over that name's decoy — the agent runs no credential helpers, and the proxy decodes, swaps decoy for the real value, and re-encodes. Remotes over git+ssh with a `core.sshCommand -i` identity mint the same per-host ssh grant the ssh config source mints; ssh remotes without one warn. A kubeconfig source grants every derivable context. Each granted user gets a distinct decoy bearer over TLS to arkham's CA, and the host presents that user's real token or client certificate upstream, including a token from an exec plugin or an auth-provider. A talosconfig gives every context that carries endpoints and a `ca`/`crt`/`key` pair its own mTLS grant. The label comes from the context helper. The `context` key is copied into the guest file and is not how a credential is chosen: the endpoint selects the grant. Two contexts that share a host and port fail closed. `TALOSCONFIG` is one path; talosctl does not split it on `:`, so a colon-separated list keeps `~/.talos/config`, and an empty value means that default too. A context without endpoints or a `ca`/`crt`/`key` pair, or with an `auth` block (Omni/SideroV1), gets no grant and keeps no real credential in the guest file. When that context is the active one, the file fails closed. Bare endpoints gain the Talos API port 50000; an `http://` endpoint is granted like an `https://` one. An endpoint that is an IP is the upstream TLS name. The decoy mounts writable so `talosctl config context` can change the active name. The host file stays unmounted. Every NATS context becomes `nats://` or `tls://` connection-string grants, one per server it lists, and the guest mounts every context beside `context.txt`. The decoy keeps every key and replaces each credential with a decoy of the same kind: password, token, nkey, creds, user JWT and seed, `ca` as arkham's CA, and a client `cert`/`key` pair arkham's CA signs. A creds or nkey path mounts at the path the context named when that path is lexically under the host home and has no `..` segment. A symlink is not canonicalized: the read follows it, and the decoy mounts at the named path. A path that escapes mounts under `{home}/.config/nats/decoy/`. A user with an empty password stays user and password. `nkey` has to be a file path. `guest_tls_mode` is not taken from the context; set it on the rule `tls` table. A context that cannot be rewritten fails closed with the file named. `$XDG_CONFIG_HOME` and `NATS_*` environment overrides are not the discovery root.

## `[[workspace.file_rewrite]]`

Host files rewritten with decoys and mounted read-only into the agent — the escape hatch for files outside the automatic sources above. Each listed env name's real value is byte-replaced by its decoy in the file, and the rewritten copy lands under the workspace state directory — the agent sees decoys only; arkham holds the real values.

| Key | Required | Purpose |
| --- | --- | --- |
| `source` | yes | Host file to read. `~` and `$VAR` expand; relative paths resolve against the workspace root. |
| `dest` | yes | Agent path where the rewritten file is mounted, read-only, except a kubeconfig or talos document, which is writable. `{home}` expands to the host home and `$VAR` expands first. |
| `envs` | no | Env names whose real values are replaced by their decoys in the file. Empty for the structural formats — `kubeconfig` (kubectl), `talos` (talosctl): the adapter knows where the secrets live. |
| `format` | no | Declared format, skipping detection. Known: `format = "kubeconfig"` and `format = "talos"`, each failing closed when the file does not parse as one. Absent, both are detected by content and other files keep the raw byte-swap. A source matching an automatic location stays with its declaration; the automatic pass skips it. A kubeconfig or talos document mounts writable so `kubectl config use-context` and `talosctl config context` can update the active context. Other rewrites stay read-only. |

```toml
[[workspace.file_rewrite]]
source = "~/.kube/other-cluster.yaml"
dest = "{home}/.kube/other-config"
format = "kubeconfig"
```

```toml
[[workspace.file_rewrite]]
source = ".npmrc"
dest = "{home}/.npmrc"
envs = ["NPM_TOKEN"]
```

## `[plugins.<name>]`

WASM rewrite plugins, loaded at startup; load failures fail closed. Plugins match on scheme, host and port like rule grants.

| Key | Required | Purpose |
| --- | --- | --- |
| `path` | yes | Filesystem path to the component (`.wasm`). |
| `allow` | no | Raw `scheme://host[:port]` allow entries scoping where the plugin runs. |
| `direction` | no | `both` (default), `request`, or `response`. |

```toml
[plugins.marker-request]
path = "target/plugins/marker_request.wasm"
allow = ["https://api.github.com"]
direction = "request"
```

## `[tools.<name>]`

Tool config mounts for host sessions, by tool name.

| Key | Required | Purpose |
| --- | --- | --- |
| `config_dir` | yes | Agent path the directory mounts at. `{home}` expands to the host home. Must expand to an absolute path. |

```toml
[tools.trae]
config_dir = "{home}/.trae"
```

An entry overrides a built-in path for that name or adds a name the table does not carry; a named tool found nowhere is created under the selected profile. The built-in table covers the agent CLIs plus `gh` at `{home}/.config/gh`.

## Environment variables

| Variable | Effect |
| --- | --- |
| `ARKHAM_LISTEN` | Sets `[proxy] listen`. |
| `ARKHAM_CA_FILE` | Sets `[proxy] ca_file`. |
| `ARKHAM_CONFIG` | Sets the global config file path. |
| `ARKHAM_PROXY_BACKEND` | Same as `--proxy-backend`. |
| `ARKHAM_EBPF_CGROUP` | Same as `--ebpf-cgroup`. |

## Validation

Startup rejects:

- two rules that share an env name,
- an empty `env` or `value`,
- a malformed allow entry,
- a malformed pattern.

A `*` host in an allow entry logs a warning that the grant matches any host and the secret is at risk of exfiltration.
