// connection_mbt.qnt: the actions of connection.qnt that the model-based test
// replays against the proxy (crates/arkham-proxy/src/e2e/model.rs). It
// replays every action of `step`: none is left out.
//
// Compared state, from arkham's code:
// - `alive`: the sandboxes with a live registration
//   (`ProxyState::attributed`).
// - `issued`: the leases with a minted pair or a retained value.
// - `conn`: whether the guest's connection is still open, and `wrote`: the
//   real values the honest server received in a request head.
// - `adversaryKnows`: what the guest and the hostile server received. A
//   decoy text from a registration or minted pair stands for the secret it
//   represents regardless of the registration.
// - `last`: `Redacted` when the guest received exactly a decoy text arkham
//   issued, `Quiet` when it received what the server sent. If the connection
//   closed first, the driver reports `Cut`; another outcome stops the replay
//   with an error naming the step.
//
// Compared state the driver supplies, because it is the environment's:
// - `config`: the checker's pick in `init`, with scope derived from the
//   declaring file and its importers.
// - `gen`: the value fnox holds. `replace` switches it, and the issuer and
//   the honest servers use the new value from then on. The driver then
//   registers every live project again with the new value, as the daemon
//   does when a fnox file changes (src/host/watch.rs); the proxy updates
//   each registration in place.
// - `requestLease`: a lease the model grants a project is declared in that
//   project's `fnox.toml`, issued at `/token/<name>` on the granted host, and
//   handed to arkham with the registration. fnox obtains it from that
//   host's stub, which gives the lease's current value, through a proxy that
//   resolves the host as arkham's own resolution does.
//
// Assumes:
// - Which secrets a project uses and which grants it holds is decided
//   outside this crate: fnox merges the global and the project
//   configuration (crates/arkham-fnox/src/layers.rs:337 `merge_configs`),
//   and the session selects a project's rules from it
//   (crates/arkham-workspace/src/workspace.rs:69,
//   crates/arkham-workspace/src/selection.rs:104). arkham-proxy depends on
//   neither crate, so the driver applies the model's `projectSecrets` and
//   grant holders to build each project's rules, and the proxy receives
//   them through arkham's own `resolve`.
// - Each sandbox's agent connects through `serve_captured_stream` with the
//   address it dialled, as capture delivers it
//   (crates/arkham-ebpf/src/tcp.rs:60).
// - Arkham's own resolution of a host answers on the proven path only. On
//   the unproven and hostile paths arkham cannot reach the granted name and
//   forwards to the address the agent dialled
//   (crates/arkham-proxy/src/transports/http/transport.rs:100): the named
//   host's other address, or the adversary's.
module connection_mbt {
  import vocabulary.* from "./vocabulary"
  import connection.* from "./connection"

  // The branches that open and use a connection appear more than once:
  // quint picks among the enabled branches alike, and two `destroy` steps end
  // a trace, so with one copy each few traces reach a substitution or a lease.
  action implemented: bool = any {
    {
      nondet x = SANDBOXES.oneOf()
      destroy(x)
    },
    {
      nondet k = SECRET_IDS.oneOf()
      replace(k)
    },
    {
      nondet x = SANDBOXES.oneOf()
      nondet p = PROJECTS.oneOf()
      nondet h = HOSTS.oneOf()
      nondet path = PATHS.oneOf()
      open(x, p, h, path)
    },
    {
      nondet x = SANDBOXES.oneOf()
      nondet p = PROJECTS.oneOf()
      nondet h = HOSTS.oneOf()
      nondet path = PATHS.oneOf()
      open(x, p, h, path)
    },
    {
      nondet c = openLinks(s.conn).oneOf()
      nondet v = VALUES.oneOf()
      any {
        present(c, v),
        respond(c, v),
      }
    },
    {
      nondet c = openLinks(s.conn).oneOf()
      nondet v = VALUES.oneOf()
      any {
        present(c, v),
        respond(c, v),
      }
    },
    {
      nondet c = openLinks(s.conn).oneOf()
      nondet v = VALUES.oneOf()
      any {
        present(c, v),
        respond(c, v),
      }
    },
    {
      nondet c = openLinks(s.conn).oneOf()
      nondet n = NAMES.oneOf()
      requestLease(c, n)
    },
    {
      nondet c = openLinks(s.conn).oneOf()
      nondet n = NAMES.oneOf()
      requestLease(c, n)
    },
    close,
  }
}
