---
name: add-protocol
description: >
  Checklist for adding a credential-rewriting protocol to arkham. Use when
  adding a wire protocol or connection-string grant (Redis, Postgres, MySQL,
  MQTT, AMQP, and the like), capture for a new port, or an integration
  end-to-end scenario.
---

# Add a credential-rewriting protocol

Grant matching stays in `arkham-config`. Substitution stays in `arkham-proxy` (`transports/`). Capture backends hand the stream to `serve_transparent_stream`. Only HTTP rewrites responses: a new protocol swaps the credential so authentication works and forwards server bytes to the client unchanged.

`PROTO` is the transport directory (`redis`). `VARIANT` is the `Scheme` variant you write out (`Redis`, `Rediss`); do not derive it by capitalizing `PROTO`. Redis, as one finished protocol, is [reference/redis.md](reference/redis.md).

## Checklist

1. **Transport.** Add `crates/arkham-proxy/src/transports/$PROTO/` and `pub(crate) mod` it from `crates/arkham-proxy/src/transports/mod.rs`. `engine` is the shared substitution machine, not a protocol. Add the field and build it in `ProxyState::new` (`crates/arkham-proxy/src/lib.rs`). Add an `Expect::$VARIANT` arm in `Expect::serve` (`crates/arkham-proxy/src/identity.rs`). Reuse `relay_guarded` and the existing streaming path. The only protocol-specific buffer is the per-command credential line, capped like Redis `MAX_COMMAND`. Do not add a session loop or a payload buffer.

2. **Scheme.** Add `VARIANT`. `Scheme::as_str` is an exhaustive match. `Scheme::all` is `strum::EnumIter`, so `arkham schemes` lists the variant without a second array. When a URL omits a port, add an arm in `EndpointScope`'s port match (`crates/arkham-config/src/grants/mod.rs`). `tcp` stays explicit.

3. **Grant.** Add the URL prefix in `RuleCfg::value_scheme` (`crates/arkham-config/src/config.rs`). Without that prefix the rule is never a connection string. `GrantCollector::connection_string` (`crates/arkham-config/src/grants/mod.rs`) then dispatches it to the parser in `crates/arkham-config/src/grants/$PROTO.rs`. A connection-string rule has no `allow` entries; the string is the grant. A missing secret fails startup (`IfMissing::Error`): an undeclared secret makes arkham exit at boot. Require the real value in `integration/gen-secrets.sh`, `integration/.env.example`, and a `${VAR:?}` in `integration/compose.yaml`.

4. **Decoy.** The decoy is format-valid and has the real value's length: `decoy_for_rule` fits the shape to it, so a raw TCP swap, which is equal-length only, always applies. A protocol that reframes may change length.

5. **`expect`.** Add the grant lookup in `expect` (`crates/arkham-proxy/src/identity.rs`). That order is the tie-break: one port matching more than one family is ambiguous until bytes arrive, the first arm wins, and an arm whose framing does not arrive closes instead of trying another. Protocols that cannot share a port use different ports. Add the `Expect` `PartialEq` arm in the same file. `Expect::serve` is not the only match. A scope arm compares by pointer; a unit arm compares by kind.

6. **Transparent host.** Capture has a destination address and a port, not a URL host, and some clients send no SNI. Mint the leaf and key the swap on the host of the scope `expect` already selected, not on the captured address.

7. **Mid-stream TLS.** A protocol that upgrades after a cleartext greeting keeps the same framing machines across the upgrade. Handle only that cleartext opening lockstep (the greeting, the client command, and the server's acceptance). Then terminate guest TLS, handshake upstream on the same sockets, and hand both sockets to `relay_guarded`. Do not read past the acceptance line: the next bytes are a handshake. Acceptance is whatever the protocol defines (an SMTP `220`, an LDAP StartTLS extended-response success). Implicit TLS stays a separate scheme, settles both legs before the machines run, and goes straight to `relay_guarded`. A session that never upgrades also goes to `relay_guarded` with swapping on, because cleartext swaps the real credential exactly like TLS. A later protocol with the same upgrade folds into this step.

8. **Client certificates.** Support an upstream client certificate, or document in `integration/README.md` why the compose demo disables client auth. A CA file on the server can make it demand one.

9. **Registry.** A connection-string protocol does not get a `[providers.*]` host list. Add a provider only for an HTTP API with allow-list hosts.

10. **Capture.** nft, tun, and eBPF do not special-case a protocol port. The only special case is UDP/443 (QUIC). Leave this protocol's port out of those crates.

11. **Tests.** Unit tests sit next to the machine and the grant parser. In-process tests go in `crates/arkham-proxy/src/e2e/`, including a no-SNI case, as `redis_tls_without_sni_mints_for_the_grant_host` does. Property tests for a new protocol live in that protocol's `props.rs` (`#[cfg(test)]`), driven by the shared harness in `crates/arkham-proxy/src/transports/engine/harness.rs` (`block_on`, `run_split_parts`, and the empty `feed(&[])` EOF flush). Keep 256 cases: chunking invariance through `run_split`, server bytes reaching the client unchanged across any split, and reply cuts at any offset. HTTP, SMTP, and LDAP still live in `crates/arkham-proxy/src/transports/engine/fuzz_props.rs` until #56. Its LDAP examples are `prop_ldap_split_output_is_identical` (any cut, including one byte, matches one shot), `prop_ldap_wide_id_starttls_and_password_prefix` (a fragmented StartTLS reply, a held password prefix, and wide message ids), and `prop_ldap_arbitrary_no_panic`. The NATS examples are `prop_nats_split_output_is_identical`, `prop_nats_info_cut_leaves_the_rest_unread`, `prop_nats_truncated_prefix_at_eof`, `prop_nats_oversize_connect_is_forwarded`, and `prop_nats_arbitrary_no_panic`. The compose scenario uses the official server image and a maintained client. Compose scenarios and in-process end-to-end guests must use an independent, well-tested client library or CLI, never hand-written protocol framing, auth handshakes, or raw sockets. A byte sequence no maintained client can produce, such as a split frame, BDAT, pipelining, or a connection with no SNI, stays a byte-level test with a comment that says why. `retry`'s first argument is the scheme; a scenario that covers none passes `""` and is not recorded. Put the scenarios in `integration/client/$PROTO.ts` (helpers from `integration/client/lib.ts`) and add a `.mise/tasks/test/$PROTO` task modeled on `.mise/tasks/test/redis`: `e2e_up` names only this protocol's servers, and `e2e_covered` names its schemes. Call the task from `.mise/tasks/test/_default`.

12. **Docs.** Add a row to the protocol table in `README.md` and the scenario list in `integration/README.md`. Document the rule in `docs/user/reference/configuration.md` and add a fake rule to `integration/arkham.toml`. The existing `rust` jobs already run `mise run test` on x86_64 and ARM. Do not add a job per protocol.

13. **Pull request.** The PR body says `Closes #N`.

## Done

From the repo root:

```bash
mise run test:rust && mise run test:$PROTO
```

`mise run test:rust` runs the unit and property tests. `test:$PROTO` fails when there is no docker daemon, when a scenario fails, or when a scheme it names has no passing scenario. Every task also fails when a scheme `arkham schemes` lists is named by no test task.

Confirm the new protocol has an in-process test showing the credential before the upgrade is the real secret and the credential after the upgrade is the real secret, and a reader test showing the acceptance reply leaves the handshake bytes unread. SMTP examples: `smtp_auth_swaps_before_and_after_starttls` and `acceptance_line_leaves_the_handshake_bytes`. LDAP examples: `ldap_cleartext_bind_swaps_the_password` and `ldap_starttls_then_bind_swaps_the_password`.

Confirm the new protocol fully supports the connection string formats and the file formats arkham supports for it (`docs/engineering/requirements.md`, CONN-8).
