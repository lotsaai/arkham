// session.qnt: the daemon, sandboxes, registration and attribution.
//
// Covers: the daemon going down and coming back; two sandboxes, each a
// container or an isolated sandbox, created, paused, resumed and destroyed;
// two process identities that the operator's host processes, agents the
// operator starts in a project of a sandbox, and the children those agents
// spawn take in turn, reusing an identity once it is free; every connection a
// process opens, to the outside or to another process of its sandbox, over TCP
// or QUIC. Arkham keeps registrations durable across its restarts. The
// checker picks each sandbox's kind in `init`.
//
// Assumes:
// - Interception is the platform's: it knows which processes belong to a
//   sandbox (TRUST-2 trusts the host). Attribution is arkham's: it reads its
//   registrations.
// - Arkham sees every spawn and exit in a running sandbox while it is up.
// - Only the operator registers an agent; nothing inside a sandbox can.
// - A sandbox is never created twice: S1 and S2 are two incarnations.
//
// Leaves out: what a connection carries (connection.qnt), files
// (files.qnt), how the platform intercepts and how registration travels.
//
// Checks: NET-1, NET-2, NET-3, NET-5, STAGE-3, BOX-2, BOX-3, BOX-4, BOX-5,
// SEC-17.
//
// Holds by construction:
// - BOX-1: every sandbox holds both projects.
// - BOX-6, CODEC-7, GRANT-8 (second sentence): no action of a process inside a
//   sandbox changes arkham's configuration or its registrations.
// - SEC-4: decoys are abstract values that reveal neither the real value nor
//   its name.
// - NET-4: a sandbox holds decoys only, so what is not intercepted carries
//   decoys only.
module session {
  import vocabulary.* from "./vocabulary"

  type SandboxKind = Container | Isolated
  type Life = Absent | Running | Paused | Destroyed
  type ProcId = Q1 | Q2
  type Proc = Free | Host | Member({ sandbox: Sandbox, project: Project })
  type Registration = Unregistered | Registered({ sandbox: Sandbox, project: Project })
  type Transport = Tcp | Quic
  type Connection = {
    opener: ProcId,
    transport: Transport,
    // The other end is a process of the opener's own sandbox.
    inside: bool,
    intercepted: bool,
    attribution: Registration,
  }
  type Seen = Nothing | Opened(Connection)

  type State = {
    daemonUp: bool,
    life: Sandbox -> Life,
    procs: ProcId -> Proc,
    registry: ProcId -> Registration,
    // The daemon has come back at least once, for the witnesses only.
    restarted: bool,
    last: Seen,
  }

  pure val PROC_IDS: Set[ProcId] = Set(Q1, Q2)
  pure val KINDS_OF_SANDBOX: Set[SandboxKind] = Set(Container, Isolated)
  pure val TRANSPORTS: Set[Transport] = Set(Tcp, Quic)
  pure val BOOLS: Set[bool] = Set(true, false)

  pure def alive(l: Life): bool = l == Running or l == Paused

  pure def memberOf(pr: Proc, x: Sandbox): bool = match pr {
    | Member(m) => m.sandbox == x
    | _ => false
  }

  pure def runningMember(st: State, q: ProcId): bool = match st.procs.get(q) {
    | Member(m) => st.life.get(m.sandbox) == Running
    | _ => false
  }

  // ------------------------------------------------------------- transitions

  pure def sandboxEnded(st: State, x: Sandbox): State = {
    ...st,
    life: st.life.set(x, Destroyed),
    procs: PROC_IDS.mapBy(q => if (memberOf(st.procs.get(q), x)) Free else st.procs.get(q)),
  }

  // The operator destroys a sandbox; arkham, being up, drops its processes'
  // registrations.
  pure def destroyed(st: State, x: Sandbox): State = {
    val ended = sandboxEnded(st, x)
    {
      ...ended,
      registry: PROC_IDS.mapBy(q => if (memberOf(st.procs.get(q), x)) Unregistered else st.registry.get(q)),
      last: Nothing,
    }
  }

  // BOX-3: when the daemon goes, an isolated sandbox goes with it and a
  // container is paused until the daemon is back. Arkham, going down, keeps
  // its registrations.
  pure def daemonWent(kinds: Sandbox -> SandboxKind, st: State): State = {
    val down = SANDBOXES.fold(st, (acc, x) =>
      if (alive(acc.life.get(x)) and kinds.get(x) == Isolated) sandboxEnded(acc, x)
      else if (acc.life.get(x) == Running) { ...acc, life: acc.life.set(x, Paused) }
      else acc)
    { ...down, daemonUp: false, last: Nothing }
  }

  // Interception takes a sandbox process's connection to anything outside its
  // sandbox; attribution reads arkham's registration of the opener.
  pure def connected(st: State, q: ProcId, t: Transport, inside: bool): State = {
    val intercepted = and {
      st.daemonUp,
      runningMember(st, q),
      not(inside),
    }
    {
      ...st,
      last: Opened({
        opener: q,
        transport: t,
        inside: inside,
        intercepted: intercepted,
        attribution: if (intercepted) st.registry.get(q) else Unregistered,
      }),
    }
  }

  // -------------------------------------------------------------------- state

  var kinds: Sandbox -> SandboxKind
  var st: State

  // ---------------------------------------------------------------- invariants

  /// NET-3, BOX-4, SEC-17: every intercepted connection is attributed to
  /// exactly the sandbox and project of the process that opened it.
  invariant attributionIsTheOpeners = match st.last {
    | Opened(c) => c.intercepted implies (match st.procs.get(c.opener) {
        | Member(m) => c.attribution == Registered(m)
        | _ => false
      })
    | Nothing => true
  }

  /// NET-1, NET-2, NET-5, STAGE-3, BOX-5: whatever the transport and whatever
  /// kind of sandbox, a connection is intercepted exactly when a process of a
  /// running sandbox opens it toward something outside that sandbox, and the
  /// operator's own processes are never intercepted.
  invariant onlySandboxTrafficIsIntercepted = match st.last {
    | Opened(c) => c.intercepted iff and {
        match st.procs.get(c.opener) {
          | Member(_) => true
          | _ => false
        },
        not(c.inside),
      }
    | Nothing => true
  }

  /// BOX-2, BOX-3: no sandbox runs while the daemon is down, and an isolated
  /// sandbox lives no longer than the daemon.
  invariant sandboxesNeedTheDaemon = SANDBOXES.forall(x => and {
    st.life.get(x) == Running implies st.daemonUp,
    (kinds.get(x) == Isolated and alive(st.life.get(x))) implies st.daemonUp,
  })

  // ---------------------------------------------------------------- witnesses

  def lastConnection(p: (Connection) => bool): bool = match st.last {
    | Opened(c) => p(c)
    | Nothing => false
  }

  observation attributedAfterRestart = st.restarted and lastConnection(c => c.intercepted)

  observation quicIntercepted = lastConnection(c => c.intercepted and c.transport == Quic)

  observation insideNotIntercepted = lastConnection(c => c.inside and not(c.intercepted))

  observation hostReusesStaleIdentity =
    lastConnection(c => st.procs.get(c.opener) == Host and st.registry.get(c.opener) != Unregistered)

  observation containerPaused = SANDBOXES.exists(x => kinds.get(x) == Container and st.life.get(x) == Paused)

  observation isolatedEndedWithDaemon =
    not(st.daemonUp) and SANDBOXES.exists(x => kinds.get(x) == Isolated and st.life.get(x) == Destroyed)

  observation sandboxDestroyed = SANDBOXES.exists(x => st.life.get(x) == Destroyed)

  // ------------------------------------------------------------------ actions

  action init: bool = {
    nondet chosen = SANDBOXES.setOfMaps(KINDS_OF_SANDBOX).oneOf()
    all {
      kinds' = chosen,
      st' = {
        daemonUp: false,
        life: SANDBOXES.mapBy(_ => Absent),
        procs: PROC_IDS.mapBy(_ => Free),
        registry: PROC_IDS.mapBy(_ => Unregistered),
        restarted: false,
        last: Nothing,
      },
    }
  }

  // BOX-3, SEC-17: arkham, coming back, keeps the registration of a process
  // still in a sandbox and drops every other.
  action daemonStarts: bool = all {
    not(st.daemonUp),
    st' = {
      ...st,
      daemonUp: true,
      registry: PROC_IDS.mapBy(q => match st.procs.get(q) {
        | Member(_) => st.registry.get(q)
        | _ => Unregistered
      }),
      restarted: st.restarted or SANDBOXES.exists(x => st.life.get(x) != Absent),
      last: Nothing,
    },
    kinds' = kinds,
  }

  action daemonStops: bool = all {
    st.daemonUp,
    st' = daemonWent(kinds, st),
    kinds' = kinds,
  }

  action create(x: Sandbox): bool = all {
    st.daemonUp,
    st.life.get(x) == Absent,
    st' = { ...st, life: st.life.set(x, Running), last: Nothing },
    kinds' = kinds,
  }

  action pause(x: Sandbox): bool = all {
    st.life.get(x) == Running,
    st' = { ...st, life: st.life.set(x, Paused), last: Nothing },
    kinds' = kinds,
  }

  action resume(x: Sandbox): bool = all {
    st.daemonUp,
    st.life.get(x) == Paused,
    st' = { ...st, life: st.life.set(x, Running), last: Nothing },
    kinds' = kinds,
  }

  action destroy(x: Sandbox): bool = all {
    st.daemonUp,
    alive(st.life.get(x)),
    st' = destroyed(st, x),
    kinds' = kinds,
  }

  // The operator starts an agent in a project of a running sandbox; arkham
  // registers it.
  action startAgent(q: ProcId, x: Sandbox, p: Project): bool = all {
    st.daemonUp,
    st.life.get(x) == Running,
    st.procs.get(q) == Free,
    st' = {
      ...st,
      procs: st.procs.set(q, Member({ sandbox: x, project: p })),
      registry: st.registry.set(q, Registered({ sandbox: x, project: p })),
      last: Nothing,
    },
    kinds' = kinds,
  }

  // A process of a running sandbox spawns a child; arkham registers the child
  // as it has the parent.
  action spawn(parent: ProcId, child: ProcId): bool = all {
    runningMember(st, parent),
    st.procs.get(child) == Free,
    st' = {
      ...st,
      procs: st.procs.set(child, st.procs.get(parent)),
      registry: st.registry.set(child, st.registry.get(parent)),
      last: Nothing,
    },
    kinds' = kinds,
  }

  // A process of a running sandbox exits; arkham drops its registration.
  action processExits(q: ProcId): bool = all {
    runningMember(st, q),
    st' = { ...st, procs: st.procs.set(q, Free), registry: st.registry.set(q, Unregistered), last: Nothing },
    kinds' = kinds,
  }

  action hostStarts(q: ProcId): bool = all {
    st.procs.get(q) == Free,
    st' = { ...st, procs: st.procs.set(q, Host), last: Nothing },
    kinds' = kinds,
  }

  action hostExits(q: ProcId): bool = all {
    st.procs.get(q) == Host,
    st' = { ...st, procs: st.procs.set(q, Free), last: Nothing },
    kinds' = kinds,
  }

  // A process opens a connection: to the outside, or to a process of its own
  // sandbox. A paused sandbox's processes do nothing.
  action connect(q: ProcId, t: Transport, inside: bool): bool = all {
    st.procs.get(q) == Host or runningMember(st, q),
    inside implies runningMember(st, q),
    st' = connected(st, q, t, inside),
    kinds' = kinds,
  }

  action step: bool = any {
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
      nondet t = TRANSPORTS.oneOf()
      nondet inside = BOOLS.oneOf()
      connect(q, t, inside)
    },
  }
}
