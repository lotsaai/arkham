# Per-context grant identity

Several contexts in one kubeconfig, Talos config, or NATS directory can share a destination and still be different subjects. Each one gets its own grant label, env name, and decoy. The proxy picks the grant from the destination, the client identity, and the decoy bytes. No config key is involved. Real credentials stay on the upstream leg.

`current-context`, the Talos `context` key, and NATS `context.txt` are copied into the guest unchanged. The proxy does not read them. `kubectl --context`, `talosctl --context`, and `nats --context` work because every context is in the decoy file with its own decoy.

## Labels

`arkham_tool_config::context_label(source, tag, name)` is the one label function for named contexts. The label is the tag, `-`, and the first 16 bytes of SHA-256 over the tag, the path, and the name joined by U+001F, in hex. The env name is the label with `-` replaced by `_`, uppercased. The decoy is `fake_for` of that env.

`prod`, `Prod`, and `prod!` get three labels, because the original spelling is hashed. An empty path or name, a path that is not Unicode, and a path or name that contains U+001F fail with `SourceInvalid`. A long name, such as an EKS cluster ARN, still gets a fixed-length label that does not contain the home directory.

For source `/home/ivan/.ssh/config`, tag `ssh`, and name `git`, the label is `ssh-13786934f8941a5f07bb7b5b084cc9e8`.

Each adapter owns its tag and its own distinctness rule:

| Adapter | Tag | Subjects | Distinctness |
| --- | --- | --- | --- |
| `arkham-tool-kube` | `kube-user`, `kube-cluster` | One per distinct user, one per distinct cluster | By construction. Each user's bearer decoy is `fake_for` of its own env. |
| `arkham-tool-talos` | `talos` | One per context with endpoints and a client pair | Two contexts on one host and port fail the file. The endpoint selects the grant. |
| `arkham-nats` | `nats` | One per `context/<name>.json` | By construction. Each context's decoy is derived from its own env. |

SSH and git label with `rewrite_label` (`{path-slug}-{file-stem}-{name}`), which lowercases and replaces punctuation.

## Kubernetes

Contexts that share a user share that user's label. Contexts that share a cluster share the cluster label for the CA file. One user is one rule, and the allow list is every server that user talks to. A client certificate on the handshake selects the grant whose pair matches. No certificate selects the grant whose decoy matches the bearer. A grant with `guest_tls_mode = mtls` never matches a request that presents no certificate.

## Talos

One grant per context. The allow entry is the context's endpoint. In `/home/ivan/.talos/config`, contexts `prod` and `staging` that dial `10.5.0.6` and `10.6.0.7` are two grants. When both dial `10.5.0.6:50000`, the file fails and the error names both contexts and the endpoint.

## NATS

Every `context/<name>.json` is rewritten and granted. A context that lists several servers gets one rule per server. CONNECT selects the context whose decoy fields it carries. A CONNECT that matches no grant is forwarded unchanged.

## Material

The real key and certificate material an adapter reads stays in memory under a name derived from the label; nothing is written. A label's guest pair and decoy keys live in the sandbox's decoy table, so preparing the sandbox again hands it the same ones, and a label that is gone stops granting with the next preparation.
