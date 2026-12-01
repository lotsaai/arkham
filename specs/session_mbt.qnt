// session_mbt.qnt: the actions of session.qnt that the model-based test
// replays against the proxy's registry
// (crates/arkham-proxy/src/e2e/session_model.rs).
//
// The replay's daemon is a `ProxyState`: `daemonStarts` builds one the way
// the daemon does (src/host.rs:48-57, an empty process snapshot),
// `daemonStops` drops it. A sandbox is the pair of session registrations
// BOX-1 gives it, one per project (`register_project` / `unregister_project`,
// crates/arkham-proxy/src/projects.rs:83-106); `create` registers both,
// `destroy` unregisters both. A process is in the session cgroup of its
// sandbox and project. A TCP connection reaches the proxy tagged with that
// cgroup, and the project `ProxyState::attributed` selects for it, the first
// thing `serve_captured_stream` does (crates/arkham-proxy/src/lib.rs:385), is
// its attribution.
//
// Compared state, from arkham's code:
// - `registry`: the registration `attributed` finds for the cgroup the
//   process is in; a free or host process is in none.
// - `last.attribution` of a TCP connection: `attributed` for the opener's
//   cgroup.
//
// Compared state the driver supplies, because session.qnt assumes it is the
// platform's:
// - `daemonUp`, `life`, `procs`: which daemon runs, which sandboxes run and
//   which process is where. `pause` and `resume` freeze and thaw a sandbox,
//   `spawn` puts a child in its parent's cgroup, `processExits` takes a
//   process out of its cgroup, `hostStarts` and `hostExits` start and end an
//   operator process; nothing tells arkham of any of them. `daemonStops`
//   ends every isolated sandbox and pauses every running container.
// - `last.intercepted`, `transport`, `inside`, `opener`: interception takes
//   the connections of a running sandbox's processes while the daemon is up.
// - `restarted`: the daemon came back after a sandbox existed.
// `kinds` is not compared.
//
// Divergences the replay cannot drive:
// - A connection to a process inside the opener's sandbox (`connect` with
//   `inside`). Whether capture takes it is decided by the BPF connect hook,
//   which needs root to load. The hook skips only loopback and bypassed
//   destinations (crates/arkham-ebpf-programs/src/main.rs:370) and has no
//   notion of a peer in the same sandbox, so it captures the connection,
//   where NET-5 says it is not intercepted.
// - A QUIC connection (`connect` with `Quic`). Captured UDP goes to the eBPF
//   UDP relay, which needs root to load and relays each datagram to its
//   captured destination without looking up a registration
//   (crates/arkham-ebpf/src/udp.rs:153-180), so no project is attributed;
//   NET-3 and STAGE-3 say it is attributed like any intercepted connection.
module session_mbt {
  import vocabulary.* from "./vocabulary"
  import session.* from "./session"

  action implemented: bool = any {
    daemonStarts,
    daemonStops,
    {
      nondet x = SANDBOXES.oneOf()
      any { create(x), pause(x), resume(x), destroy(x) }
    },
    {
      nondet q = PROC_IDS.oneOf()
      nondet x = SANDBOXES.oneOf()
      nondet p = PROJECTS.oneOf()
      startAgent(q, x, p)
    },
    {
      nondet parent = PROC_IDS.oneOf()
      nondet child = PROC_IDS.oneOf()
      spawn(parent, child)
    },
    {
      nondet q = PROC_IDS.oneOf()
      any { processExits(q), hostStarts(q), hostExits(q) }
    },
    {
      nondet q = PROC_IDS.oneOf()
      connect(q, Tcp, false)
    },
  }
}
