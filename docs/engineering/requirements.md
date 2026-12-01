# Arkham requirements

What arkham must do, stated so that each line can be checked. This document is the input to the formal model. It is compiled from Ivan's decisions of 2026-12-01.

Every requirement ends with its state:

- **Decided**: Ivan stated or confirmed it. A line marked "Follows from" is settled too: it is a consequence of the requirements it names.
- **Draft**: a detail added while drafting that Ivan has not stated and that does not follow from a decision.

Where an existing document or the code disagrees with a decided requirement, the document or the code is wrong.

## 1. Terms

| Term | Meaning |
|---|---|
| Operator | The person who runs arkham and whose secrets it protects. |
| Agent | Any process running inside a sandbox. It is treated as hostile. |
| Sandbox | The environment agents run in. It holds several projects and outlives any single agent process. |
| Project | A code workspace root and everything contained within it, as the `code-workspace` library identifies the root. It has its own secrets and grants. |
| Managed secret | A credential arkham knows as a value: one fnox gives it for a project, one it read from a credential file it recognises, or a value of a lease arkham obtained (SEC-2). |
| Real value | A managed secret in any representation from which it can be recovered without a key. |
| Decoy | A random value that stands in for one managed secret in one sandbox. |
| Pair | A decoy and the real value it stands for. |
| Grant | Permission for one managed secret to be used toward one host, scheme and port. |
| Granted host | A server arkham itself has established to be the host a grant names. |
| Interception | The platform redirecting a sandbox's connections to arkham without the tool taking part. |
| Attribution | The sandbox and project a connection belongs to. |
| Recognised message | A message in a format arkham implements, so that it knows where a credential sits. |
| Representation | The form a value takes under an encoding. |
| Codec | The component that encodes and decodes one representation. |
| Northbound | Toward the server. |
| Southbound | Toward the agent. |
| Rewritten | Northbound, a decoy is substituted with its real value (unredact). Southbound, a real value is substituted with its decoy (redact). |

## 2. Parties and trust

- **TRUST-1.** The adversary is the agent and whoever steers it. It chooses every byte it sends, every address it dials, every name it claims and every file it writes inside the sandbox. It may control servers on the internet. *Follows from the definition of Agent and GRANT-2.*
- **TRUST-2.** Trusted: the operator, the host, arkham's own process, and arkham's configuration outside the sandbox. For a container sandbox the host kernel is trusted as well. *Decided.*

## 3. Invariants

The invariants are a hierarchy, not peers. It is not one or the other: within INV-1 arkham applies INV-2, within those INV-3, and so on. Everything else in this document exists to uphold INV-1.

- **INV-1, primary.** The agent never sees a real secret value. It holds always. The one accepted edge is what a server returns over a protocol other than HTTP, stated below this list. Where arkham cannot make something safe, that thing does not reach the agent. *Decided.*
- **INV-2, secondary.** Arkham is transparent: it rewrites what it knows and forwards what it does not. *Decided.*
- **INV-3.** With arkham in between, a granted server sees what it would see from a tool holding the real credentials, and the agent sees what that tool would see with every real value GRANT-6 redacts replaced by its decoy. Arkham cuts a connection short only where continuing would break INV-1. "Sees the same" concerns content: arkham may change framing (WIRE-8) and may decline encodings it cannot inspect (WIRE-15). *Decided.*
- **INV-4.** Every official connection string is supported in full, with its secrets rewritten. Every variant of a protocol's connection configuration is supported. *Decided.*
- **INV-5.** Arkham always inspects toward the server, and inspects and redacts HTTP responses toward the agent (GRANT-6). *Decided.*
- **INV-6, sandbox.** An agent can never write a secret to a file, not a decoy and not a real value. It holds always. An agent may modify other content in a file that holds a secret, where it sees the decoy, but it can never update the secret. A write that updates a secret is rejected. A file that holds a secret cannot be deleted or renamed by the agent. *Decided.*

A real value can reach the agent by two paths, and INV-1 is checked on each: what the sandbox exposes at rest (sections 5 and 6); what a server sends back (section 9).

Arkham rewrites responses only on HTTP (GRANT-6). On every other protocol it only makes authentication work: whatever the server sends reaches the agent unchanged, including a managed secret stored in that system and an echo of the credential arkham injected, such as Redis `MONITOR`. On any protocol a granted system can also return a form of a secret arkham does not recognise, such as a substring. The operator keeps managed secrets out of systems the agent is granted.

## 4. Secrets and decoys

- **SEC-2.** Credentials issued at runtime are leases the operator declares in fnox. A request to a known issuing flow that a grant matches, and that asks for what a declared lease gives, is not forwarded: arkham obtains that lease from fnox and answers in the flow's own format with decoys in place of the lease's values. A request that asks for anything no declared lease gives is forwarded unchanged, decoy and all. A lease's values are used only where its grant matches. *Decided.*
- **SEC-3.** A lease may hold tokens, authorisation codes or temporary signing keys; each value is a managed secret. *Follows from SEC-2.*
- **SEC-4.** A decoy is a random value. It is not computed from the secret's name, from the real value, or from anything else. *Decided.*
- **SEC-5.** A decoy has the format and the length of the real value. *Decided.*
- **SEC-6.** A decoy passes every check on shape the real value passes: prefix, alphabet, length, internal structure, and for key material cryptographic validity. It reveals nothing about the real value beyond that shape. *Decided as "as realistic as possible".*
- **SEC-7.** A decoy only stands in for a value; it carries no meaning of its own. It need not be unique: one decoy may stand for a secret in every project and every sandbox. A decoy is honoured only on the traffic of a project that manages that secret and holds a grant for it. Presented anywhere else it is ordinary bytes. *Decided.*
- **SEC-8.** A decoy has no lifecycle of its own. *Decided.*
- **SEC-9.** Decoys need not be the same on two machines, in two sandboxes or in two projects. *Decided.*
- **SEC-10.** The operator writes no decoy and no decoy configuration. Arkham derives the agent's configuration from the secrets the operator has already declared (SEC-12 to SEC-14). *Decided.*
- **SEC-11.** The agent's copy of a configuration differs from the real one only in its secrets. *Decided.* The secret parts are what the protocol treats as a credential (password, token, key material); an identity such as a user name stays as it is. *Decided.*
- **SEC-12.** A managed secret is either global or belongs to one project. *Decided.*
- **SEC-13.** A secret declared in a file that resides inside a project's workspace root belongs to that project. *Decided.* A file another file imports takes its scope from the importing file, not from where it resides. When one file is imported more than once, the broadest scope wins: imported from outside every project, or by two or more projects of a sandbox, it is global. *Decided.*
- **SEC-14.** A secret declared outside every project is global, unless only one project imports the file that declares it (SEC-13). That includes fnox's configuration outside any project and the operator's own tool configuration (ssh, git, kubeconfig and the like). A global secret can be used by every project in a sandbox. *Decided.*
- **SEC-15.** Where a file that declares secrets is encrypted, arkham presents the agent an encrypted file with bogus values inside. The agent is free to run fnox or sops and sees only decoys. *Decided.*
- **SEC-16.** Over the network, a decoy that is not in a credential position travels as the decoy, and a server that stores it holds a dead value. That is intended. It is the one intended difference from what a tool holding the real credentials would have sent (INV-3). *Decided.*
- **SEC-17.** State is durable, not in-memory. It survives restarts. *Decided.*
- **SEC-18.** The secrets and grants a project can use are the global ones together with its own. Where the project defines a secret the global configuration also defines, the project's definition wins for that project. *Decided.*
- **SEC-19.** Arkham takes an operator's real value from fnox when it needs it and keeps no copy of it. A value fnox has replaced is no longer a managed secret. *Decided.*

## 5. Sandbox

- **BOX-1.** A sandbox is one environment for several projects. *Decided.*
- **BOX-2.** There are two kinds: a container, which shares the host kernel, and an isolated sandbox, which is a hypervisor guest with its own kernel. *Decided.*
- **BOX-3.** An isolated sandbox lives as long as the daemon. A container is created and entered by the operator. *Decided.* A sandbox is not functional while the daemon is not running, because that takes away its network path and its file mounts. A sandbox may be started after the daemon, and may be destroyed while the daemon runs. If the daemon dies, a sandbox is at least paused until the daemon is back. *Decided.*
- **BOX-4.** Each project has its own managed secrets and grants. A connection is attributed to exactly one project and can use only the secrets and grants of that project, and the global ones (SEC-14). A decoy shared between projects (SEC-7) does not share the permission to use it. *Decided.*
- **BOX-5.** The requirements hold whatever builds the sandbox. Interception and the proxy uphold sections 7 to 9 without relying on the sandbox's own confinement. *Decided.*
- **BOX-6.** Arkham's configuration, project-level configuration included, can be changed only from outside the sandbox. Inside the sandbox it is read-only. An agent can never give itself a grant without the operator acting. *Decided.*
- **BOX-7.** Agent tools run unmodified: no proxy settings, no certificate flags, no code changes. Arkham controls the sandbox's trust store. Beyond grant configuration the operator sets nothing up. *Decided.*
- **BOX-8.** A project is a workspace root, as the `code-workspace` library resolves it, and everything contained within that root. *Decided.* A secrets file does not make a directory a project, and the operator's home directory is never a project. *Decided.*

## 6. Files and environment

- **FS-1.** Arkham serves the sandbox's files, so every read passes through it. *Decided.*
- **FS-2.** In every file it serves, arkham replaces every occurrence of a managed secret with its decoy, in every representation of section 10, without needing to know the file's format. *Decided.*
- **FS-3.** Where a file is in a format arkham implements, that format's adapter does the replacement. *Decided.* The adapter accounts for every occurrence in the file, not only the fields it knows. *Decided.*
- **FS-4.** No operator setting switches FS-2 off. *Decided.*
- **FS-5.** Scan results may be kept. A read is never served under a result that is out of date: after the file changed, by any writer including one outside the sandbox, or after the set of managed secrets changed. *Decided; the second condition follows from INV-1.*
- **FS-6.** A valid file in a format arkham implements is always converted. There is no class of valid file arkham declines. *Decided.*
- **FS-7.** A broken file stops arkham. The daemon does not start with one, and an agent cannot be created with one. *Decided.* A broken file here is a credential or configuration file in a format arkham implements, at a place arkham reads, that does not parse; a file that is merely the agent's work material is not one. The error names the file and, where possible, is the error the host's tool would give for it. If such a file breaks while a sandbox is running, reads of it fail until it is fixed. *Decided.*
- **FS-8.** Replacement leaves file sizes and offsets unchanged. *Follows from SEC-5.*
- **FS-9.** The sandbox's environment variables hold decoys and never a real value. *Decided.*
- **FS-14.** What a file contains, as served, does not depend on which project or directory it is read from. *Decided.*

## 7. Interception and attribution

- **NET-1.** Interception is the only way traffic reaches arkham. There is no proxy that tools are pointed at. *Decided.*
- **NET-2.** Only a sandbox's traffic is intercepted. The operator's other traffic is never redirected or changed. *Decided.*
- **NET-3.** Every intercepted connection is attributed to exactly one sandbox and one project. *Decided.* The attribution cannot be forged, raced or taken over by another process. *Follows from BOX-4.*
- **NET-4.** Traffic that is not intercepted carries decoys only. A failure of interception breaks tools and leaks nothing. *Decided.*
- **NET-5.** Traffic between processes inside the sandbox is not intercepted. *Decided.*

## 8. Where a real value may go

- **GRANT-1.** Arkham writes a real value only on a connection attributed to the project that holds both the grant and the pair. *Decided.*
- **GRANT-2.** A real value is written only to a server arkham itself has established to be the granted host, never on the agent's word. Arkham does not trust what the agent sends, and it does not use the agent's IP resolution. That applies to every connection, not only cleartext. Arkham establishes the host by dialling only an address its own resolution gives for the granted name, never the address the agent dialled. A connection whose host arkham cannot establish this way is forwarded unchanged, decoy and all. Certificate verification toward the upstream is a separate check (WIRE-12): when it fails, nothing is sent upstream and the agent sees the failure. *Decided.*
- **GRANT-3.** Arkham writes a real value only into a recognised message. *Decided; it follows from GRANT-7.*
- **GRANT-4.** A grant names a host exactly or by a suffix pattern such as `*.example.com`. A bare `*` is not a grant. *Decided.*
- **GRANT-5.** For a pattern grant, the name the agent asks for is checked against the pattern, and arkham's certificate toward the agent is issued for that name. *Decided.*
- **GRANT-6.** Northbound, only credentials with a grant are rewritten. Southbound, only HTTP responses are rewritten: an HTTP response is redacted of every known secret. On other protocols arkham only authenticates; it rewrites nothing the server sends and never closes a connection because of it. *Decided.*
- **GRANT-7.** On a connection, arkham writes a real value only where the message carries a credential: an authentication field. A decoy that appears anywhere else in a message, for example in content the server stores or displays, is sent as the decoy. Arkham therefore has to know, for each API, which field is the credential; replacing the decoy wherever its bytes appear is not allowed toward the server. *Decided.*
- **GRANT-8.** The operator can override where a hostname resolves, to a list of IPv4 and IPv6 addresses, for development. An override is arkham configuration (BOX-6); the agent cannot set one. *Decided.*

## 9. Behaviour on a connection

- **WIRE-1.** With no grant, arkham substitutes nothing northbound: a decoy stays a decoy. Southbound it still inspects HTTP responses and redacts known secrets. *Decided.*
- **WIRE-2.** On a granted connection, a message arkham does not recognise passes unchanged, decoy included. *Decided.*
- **WIRE-3.** A recognised message carrying a decoy in a credential position toward a granted host arrives carrying the real value there. *Decided.* A message's headers can be known while its body is not. Arkham still authenticates when the grant matches. *Decided.*
- **WIRE-4.** Every HTTP response travelling toward the agent is inspected under section 10. A real value found there is replaced by its decoy. Where it cannot be replaced, the message does not reach the agent. It is never passed through. *Decided.*
- **WIRE-5.** Bytes arkham does not recognise toward the server, and in HTTP responses, are still inspected, then forwarded. *Follows from INV-1 and INV-2.*
- **WIRE-6.** Everything is streamed. What arkham holds back is bounded by the longest representation of a value it is replacing, never by the size of the message. *Decided.* Arkham inspects through a sliding window and matches against every secret GRANT-6 redacts on that connection. A secret is found anywhere in the window, as part of a longer string, not only as the whole buffer. The leftmost match wins; among the secrets that start there, the longest wins, then the next longest. *Decided.*
- **WIRE-7.** A value arkham has not seen before, such as an issued token, is located by a streaming parser and held only for the length of that value. *Decided.*
- **WIRE-9.** Where a protocol makes a value depend on a whole message, as a signature over a body does, arkham holds what the computation needs. *Decided.*
- **WIRE-10.** Arkham's handshake toward the agent matches the upstream's: the same transport security, the same demand for client authentication, the same mechanisms. An agent that offers less than the upstream requires is refused as the upstream would refuse it. The one exception is the server name (GRANT-5). *Decided.*
- **WIRE-11.** Arkham creates its own certificate authority and issues one certificate per host name it terminates. *Decided.*
- **WIRE-12.** Toward the upstream, arkham verifies as the official client would under the real configuration. *Decided.*
- **WIRE-13.** Arkham adds no behaviour of its own: it starts no exchange, does not retry, and holds no timer beyond a fixed failsafe. *Follows from INV-2 and INV-3.* If the southbound connection stops waiting, so does arkham. If the northbound connection stops, so does arkham. Arkham does nothing to shape traffic. *Decided.*
- **WIRE-14.** Arkham ends a connection only where continuing would break INV-1. *Decided.*

## 10. Representations

The requirements in this section are not stand-alone. They all belong together and are read as one. *Decided.*

- **REP-1.** Any form from which a value can be recovered without a key is the value, and INV-1 covers it.
- **REP-2.** Arkham recognises as many representations as possible.
- **REP-3.** Arkham does not need to know which format a stream or file is in. It tests every listed representation at once; a hit under any of them is a hit.
- **REP-4.** A representation is on the list only when a test proves it: the test writes a document holding a real value in that form, passes it through arkham, decodes what the agent would receive, and finds no real value.
- **REP-5.** Encodings nest. Arkham follows them to a stated depth. The depth is ten. Past that depth arkham fails.
- **REP-6.** Replacing an encoded occurrence rewrites the characters it shares with neighbouring bytes, so that no bit of the value survives.
- **WIRE-8.** Arkham may change a message's framing (length, chunking, content encoding) so that a replacement needs no look-ahead.
- **WIRE-15.** Arkham steers negotiation so that content it cannot inspect is not offered. Content declared to be in an encoding arkham does not implement does not reach the agent.

| Class | How the value appears | What arkham does | Starting list |
|---|---|---|---|
| Fixed transforms | Re-coded deterministically; one form per alignment when embedded | Match the computed forms at every alignment | Hex; base64 and base64url; base32; base85; UTF-16 and UTF-32 |
| Per-character escapes | Any character may or may not be escaped | Unescape while scanning | Percent-encoding; JSON, YAML, TOML, C-style and properties escapes; XML and HTML references; quoted-printable |
| Text layout | Continued across lines | Match through the continuation rule | Wrapped base64; YAML and TOML continuation; properties and `.env` continuation |
| Binary serialisations | Raw bytes behind a length prefix | The raw match already hits; SEC-5 keeps length prefixes valid | Protobuf and gRPC, MessagePack, CBOR, bincode, BSON, Avro, Thrift, BER and DER. Exceptions to handle: strings split into chunks; compression inside the format |
| Compression and containers | No fixed form | Decode as a stream, scan, re-encode or send decoded | gzip, deflate, brotli, zstd, lz4, snappy, xz, bzip2; zip and tar members |

## 11. Codecs and extension

- **CODEC-1.** Every encoding is implemented as a plugin. Arkham ships a standard pack; others can be added. *Decided.*
- **CODEC-2.** The earlier plugin model, rewrite hooks on HTTP messages, is removed. *Decided.*
- **CODEC-3.** Arkham does not serve without its standard pack. A codec that fails to load stops startup. Arkham can report the active set. *Decided.*
- **CODEC-4.** A codec is a pure function. *Decided.*
- **CODEC-5.** It must be possible for a user-provided plugin to override a built-in one. *Decided.*
- **CODEC-7.** The agent cannot change the codec set (BOX-6). *Follows from BOX-6.*
- **CODEC-8.** One acceptance suite applies to the standard pack and to any added codec. It checks the laws below. *Decided.* A codec that fails the suite does not load. *Decided.*

| Codec law | Statement |
|---|---|
| Round trip | Decoding an encoding of `x` gives `x`. |
| Every spelling | It decodes every form its format allows for `x`, not only the one it emits. |
| Split independence | The result is the same however the input is cut into chunks. |
| Bounded | Memory use is bounded whatever the input. |
| Length, where claimed | Inputs of equal length give outputs of equal length. |

## 12. Protocols, connection configuration and authentication

- **CONN-1.** Arkham accepts every string a protocol's official grammar accepts. It rejects none because it has no use for an option. *Follows from INV-4.*
- **CONN-2.** Arkham's upstream leg does what the official client would do with the real configuration: the same defaults, the same TLS behaviour, the same authentication. Every TLS option the configuration can express, optional or required, is handled. *Decided.*
- **CONN-3.** Every place a configuration can hold a credential is rewritten, including credentials in files it points to. *Follows from INV-4 and INV-1.*
- **CONN-4.** Every variant of a protocol's connection configuration is supported, including the forms that are not a URL. *Decided.* The variants per protocol are still to be enumerated.
- **CONN-5.** "Official" means the grammar the protocol defines. For a generic protocol with none, such as SMTP and LDAP, it means everything the protocol itself supports. Vendor-specific forms are provided by plugins. *Decided.*
- **CONN-6.** Protocols: TCP, TLS, QUIC, HTTP/1, HTTP/2, SSH, PostgreSQL, Redis, SMTP, LDAP, NATS, AMQP. The list is not closed. *Decided.*
- **CONN-7.** Credential and configuration file formats: git, GitHub CLI, fnox, SOPS, jj, ssh, kubeconfig, talosconfig, NATS contexts. The list is not closed. *Decided.*
- **CONN-8.** A protocol arkham supports fully supports the connection string formats and the file formats arkham supports for it. The definition of done for adding a protocol includes that. *Decided.*
- **AUTH-1.** Request signing is supported. Access to the AWS API is the leading case. *Decided.*
- **AUTH-2.** The agent signs with a decoy key. Arkham re-signs with the real key only when the agent's signature verifies under the decoy; otherwise the request is forwarded unchanged. *Decided.*
- **AUTH-3.** A real signing key is never written anywhere. Only the result of computing with it goes upstream. *Follows from INV-1.*
- **AUTH-4.** Every authentication mechanism a protocol defines is supported, including those where the client computes with the secret instead of sending it. A mechanism not yet implemented is forwarded unchanged (WIRE-2). Vendor-specific mechanisms are provided by plugins. *Decided.*

## 13. Staging, and what is not required

- **STAGE-1.** Not everything exists on day one. Protocols, authentication mechanisms, file formats and representations are delivered in stages. *Decided.*
- **STAGE-2.** A protocol feature or mechanism that is not yet implemented is forwarded with the decoy, so INV-1 holds at every stage. *Follows from INV-1 and INV-2.*
- **STAGE-3.** Intercepting QUIC is not optional. *Decided.*
- **NOT-1.** An exclusion list for the file scan is not required. *Decided.*
- **NOT-3.** Authorisation by path within a host is not required: a grant covers the whole host. *Decided.*

