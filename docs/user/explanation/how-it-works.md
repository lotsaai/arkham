# How arkham works

The machinery behind the credential swap, and why each piece is shaped the way it is. Nothing on this page is needed to run arkham; it is for the person asking what actually happens to a packet.

## The problem arkham solves

A coding agent needs credentials to talk to APIs. The moment the agent holds the real credential, every path it has to exfiltration (a prompt-injected `curl`, a dependency that phones home, a log line, a paste) carries the real value. You cannot fix this with a secret manager, because the manager hands the real value to exactly the party you do not fully trust.

arkham inverts who holds what. The agent holds a decoy: random, format-valid, and useless everywhere except the hosts you granted. The real value lives in fnox, resolved by arkham at serve time, and appears on the wire only to a granted authority. The agent never sees it, not even in memory — and because the swap happens in the proxy, the agent works unchanged.

## The life of a connection

Two capture paths feed the same machinery.

**Explicit proxy.** The client points `HTTP(S)_PROXY` at arkham's listener. Every connection arrives labelled with its destination host and port.

**Transparent capture (Linux).** `--proxy-backend ebpf` captures IPv4 and IPv6 TCP and connected UDP from the selected cgroup in arkham's network namespace. It restores the original source on UDP replies and removes closed-socket records. Hosts without IPv6 support run IPv4-only. Capture does not require client proxy settings, but has exclusions. The cgroup and a PID check exclude arkham's own upstream connections.

Then, per connection:

1. **Gate.** arkham checks the destination against the rules' allow entries. A match selects the protocol that swaps the credential. No match means nothing is swapped toward the server: a TLS connection is still terminated and an HTTP request still framed, so the response can be redacted, and anything else is copied byte for byte. The decoy travels untouched.
2. **Terminate.** arkham terminates TLS on an `https://` grant and on every connection no grant covers, with a leaf signed by its own CA, so clients must trust the CA. A granted host's certificate is verified upstream; an ungranted host's is not, because no real value goes there.
3. **Sniff.** arkham peeks at the plaintext stream to tell HTTP/1 from HTTP/2 (h2 preface) from raw bytes.
4. **Substitute.** Guest-to-server chunks pass through a request machine that swaps decoy for real. On HTTP, server-to-guest chunks pass through a response machine that redacts every real value the project holds back to its decoy. TLS on an `https://` grant counts as HTTP even when the connection negotiates no ALPN. Every other protocol forwards server bytes unchanged. The substitution engine walks HTTP/1 headers and bodies, and HTTP/2 headers via an hpack frame walker. Raw TCP (a `tcp://` grant) gets a byte-level scan-and-forward: framing uncertainty degrades to opaque scanning, never blocks.
5. **Token issuers.** When a request matches a fnox lease, arkham obtains the lease from fnox and replies with decoys. When a rule declares an `oauth2` flow instead, the agent's request goes to the issuer with its decoys swapped. Arkham stores the issued tokens in fnox before replacing them with decoys in the response. Later requests to granted hosts swap the decoys back, including after a restart if fnox still supplies the tokens.
6. **Log.** A substitution logs its rule label and the location (`Header`, `BasicAuth`, `Body`), never a value.

## Why the pieces are shaped this way

**Grant by authority, not URL.** The client dials a host:port; the grant names a host:port. Path-level authorisation would require arkham to understand every API's semantics, and a workload that re-encodes or signs the credential defeats substitution anyway. Authority-level grants keep the model honest about what is enforceable.

**Decoys are random and kept.** Each sandbox, and each `serve` state directory, keeps its own decoys, so they stay the same across restarts while nobody can compute one from a secret's name. A decoy is replaced when the real value's length changes.

**Every HTTP response is redacted.** A real value the server sends back is replaced by its decoy whether or not the connection is granted, so a secret the agent cannot use never reaches it through an ungranted host either. Bytes that are neither TLS nor HTTP are not re-serialised or re-framed.

**Fnox changes reload in the background.** The daemon watches the fnox files each sandbox's project reads. When one changes, it prepares those sandboxes again and replaces their values in place. An open HTTP connection uses the new values from its next request or response; other protocols use them from their next connection. Nothing waits on fnox while traffic flows. A per-connection `tokio::spawn` carries a 10-second budget on pre-auth and dial phases.

**Capture opts in at the CLI only.** arkham requires an explicit flag to attach eBPF programs. It binds its listener before attaching them, and the programs detach on exit.

## Where the secrets live

Real values come from an inline `value` (wins) or from fnox, whose discovery chain arkham extends with one level of its own (`<config-dir>/arkham/fnox.toml`). arkham logs label and location only. Environment redactions (`*_TOKEN`, `*_SECRET`, `*_KEY`, `*_PASSWORD`) keep values out of its own environment dumps.

The CA is a file pair: certificate plus key in `ca.pem` for arkham, certificate alone in `ca.crt` for clients. Whoever holds the key can mint leaves, so `ca.key` goes nowhere.
