# The security model

What arkham defends against, what it does not, and the edges you are choosing to accept. Read this before relying on it for anything that matters.

## The property arkham buys you

A credential that leaves the agent is the decoy. The agent holds only a format-valid fake and works unchanged — the swap is transparent. Concretely:

- **Exfiltration to a third party.** A prompt-injected tool, a curious dependency, or a log sink receives the decoy. Any host outside the allow entries gets the decoy and rejects it. The real value never travels there.
- **Leaked environment or config.** An agent environment dump, a screenshot, or a paste of `env` carries decoys, which are random and reveal nothing about the real values.
- **The token-issuance path.** Freshly issued tokens never reach the agent. For a fnox lease, arkham answers the token request from fnox; for a rule's `oauth2` flow, the agent's own exchange goes to the issuer and arkham replaces the issued tokens in the response with decoys. Later requests swap the decoys back.
- **The response path.** In HTTP responses arkham redacts every real value the project holds back to its decoy, whatever host its rule names, so even output from a granted host shows the client the fake. Other protocols are not rewritten on the way back: arkham only swaps the credential so the login works.

## Leases and flows

An access-token decoy is random and has the issued value's length. Arkham writes the real access token to the flow's `access_key` in fnox. A refresh-token decoy is the rule's own decoy, and its real value goes into the rule's fnox secret. Issued decoys last for the life of the sandbox, including across daemon restarts, as long as fnox can provide their current values. A decoy works only on requests to hosts covered by the grant that issued it.

The trigger is a granted connection to the endpoint a fnox lease or an `oauth2` flow names. A token request that asks for more than a lease gives goes to the issuer unchanged, decoy and all. If arkham cannot keep a rotated refresh token, it does not send the token request. If arkham cannot obtain a lease, inspect a token response, or write an issued token to fnox, it closes the connection.

### Edges you accept

| Edge | Consequence |
| --- | --- |
| Missing fnox value after restart | The old decoy no longer swaps. Obtain a new token after restoring the fnox configuration. |
| Authorization-code browser leg | The redirect `code` reaches the agent unchanged. A human login on their own machine is outside the model. |

The grant list is the blast radius. `https://api.anthropic.com` means the real key reaches exactly that authority (any path on it, see below) and nowhere else.

## What arkham is not

- **Proxy use alone is not a sandbox.** The proxy constrains where a real credential travels on the wire. Host-confined agents also use bubblewrap and Landlock, subject to the selected write profile and host limitations.
- **Not path authorisation.** Grants match the authority. A grant to `https://api.example.com` permits `/admin` as much as `/v1/models`. If an API's paths differ in sensitivity, treat the credential as granted to all of them.
- **Not protection against credential-derived payloads.** arkham swaps the decoy where it appears verbatim, in headers, basic auth, and bodies, over HTTP/1 and HTTP/2. A workload that hashes, signs, or re-encodes the credential before sending sends a decoy-derived value, and the upstream rejects the request. That rejection is the system working; it is also a workload arkham cannot help.
- **Not anonymous.** arkham terminates TLS on granted hosts, which means it reads that traffic. You are moving trust from the API's certificate to your CA, deliberately, for a scoped set of hosts.

## Edges you accept

| Edge | Consequence |
| --- | --- |
| `*` as a grant host | Matches any destination. arkham warns at startup; the exposure is yours to accept. |
| A non-loopback listen address | Anyone reaching the port triggers real-secret substitution. Warned at startup. |
| CA key distribution | Whoever holds `ca.key` or `ca.pem` can mint leaf certificates and intercept granted traffic. Distribute `ca.crt` only. |
| Compromised arkham process | The daemon holds real values and the CA. Treat it and its host as trusted. |
| Workload trusts extra CAs | A workload with its own MITM proxy in front of arkham sees pre-substitution traffic only if it holds the real credential, which it does not; but it can still see decoy traffic and everything else in the namespace. |
| UDP | Connected UDP is relayed unchanged without substitution. Unconnected `sendto` traffic, including typical DNS, is not captured. |
| Non-HTTP responses | On PostgreSQL, Redis, SMTP, LDAP, NATS, AMQP, and raw TCP, whatever the server sends back reaches the agent unchanged: a managed secret stored there, or the injected password echoed by a command such as Redis `MONITOR`. Keep managed secrets out of those systems. |

Capture is scoped by cgroup membership, so a process that escapes the cgroup leaves capture. Normally arkham runs outside that cgroup. With `--ebpf-cgroup enclosing`, the PID check excludes arkham's own connections.

## Fail-closed defaults

The design prefers refusal over degradation:

- A fnox-declared key that cannot resolve fails startup, whatever `if_missing` says. Only an undeclared key honours `warn`/`ignore`.
- A capture leg that dies ends the process rather than silently serving explicit-proxy only.
- Malformed traffic closes the connection quietly; framing uncertainty degrades to opaque byte forwarding, never to skipping substitution.
- Two rules sharing an env name, an empty value, a malformed grant or pattern: startup refuses.

## Residual trust

You still trust, in order: the arkham binary and its config path (anyone who edits the config can add a grant), the host running it, and the CA file's location. arkham shrinks the trusted surface from "every process in the workload" to "one process whose only job is not to leak".
