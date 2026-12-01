// connection.qnt: what arkham does with every message on a connection, both
// ways, while the sandboxes, secrets and leases those messages depend on
// change underneath.
//
// Covers: a connection's life (opened by a project in a sandbox toward a host,
// closed by either side) interleaved with the lifecycles it depends on:
// a sandbox is destroyed, fnox replaces a secret's value, or arkham obtains
// a lease. The adversary is the agent in every sandbox together with any
// server it runs; it remembers everything it has received. Honest servers
// send any value that exists. In `init` the checker picks the secret names,
// declaring files, importers and kinds, and at most one grant per secret with
// its holder and host.
//
// Assumes:
// - Attribution is correct: a connection belongs to the sandbox and project
//   the interception says (NET-3, in session.qnt).
// - The GRANT-2 test is sound: it never passes when the adversary answers.
//   Whether it passes for the named host is the environment's choice.
// - Both sandboxes run from the start, and the agent knows the stored
//   secrets' decoys from its environment (FS-9, in files.qnt). A lease's
//   decoy becomes known when arkham obtains it and answers the agent.
//   One adversary may steer both sandboxes (TRUST-1).
// - A value is one symbol whatever its representation, which the codecs'
//   tests cover; a message is the one value the agent puts in a credential
//   position, or the one value a server sends.
// - Every managed value in this model has a decoy. The WIRE-4 case where
//   no decoy exists is outside the model.
// - One connection at a time. Connections share only the sandboxes, values
//   and the adversary's knowledge. Arkham fixes nothing about a connection
//   when it opens except its attribution, host and proof, so the states two
//   connections at once would reach are reached by one connection reopened.
// - K1 is declared under N1 and K2 under N1 or N2: names are labels.
// - Exhaustive checking keeps one configuration per class of configurations
//   that differ only by renaming the projects, the hosts or the secrets (with
//   their names). Every rule and invariant here treats those names alike, so a
//   configuration dropped this way reaches the renamed states of the one kept.
//
// Leaves out: message formats and where a credential sits in them, signatures,
// the handshake, encodings, the streaming matcher, host patterns, scheme and
// port, connection configuration (unit and property tests of the code);
// registration, attribution and the daemon (session.qnt); files (files.qnt).
//
// Checks: INV-1, INV-5, TRUST-1, GRANT-1, GRANT-2, GRANT-6, BOX-4, SEC-2,
// SEC-3, SEC-7, SEC-18, SEC-19, WIRE-1 (southbound), WIRE-4.
//
// Holds by construction:
// - SEC-8, SEC-9: a decoy symbol has no sandbox or project identity and no
//   lifecycle. The model does not distinguish byte representations of the
//   same secret's decoy.
// - SEC-12: a secret's scope is global or one project's.
// - SEC-13, SEC-14: scope is derived from the declaring file and the
//   effective locations of its importers. Multiple imports from one project
//   count as one because they cannot widen the scope.
// - TRUST-2: the operator, the host and arkham's configuration take no action
//   here beyond what the configuration says.
// - NOT-3: a grant names a host and nothing within it.
// - WIRE-13: arkham writes upstream only when the agent presents a value and
//   toward the agent only when a server sends one, once each; either side
//   closing closes both.
module connection {
  import vocabulary.* from "./vocabulary"

  type Host = H1 | H2
  type Location = Outside | Inside(Project)
  type Source = { declaredIn: Location, importedFrom: Set[Location] }
  type Grant = { holder: Scope, secret: SecretId, host: Host }
  type Config = { secrets: SecretId -> Secret, grants: Set[Grant] }

  // GRANT-2. Proven: arkham itself established the upstream to be the named
  // host. Unproven: the named host answers but arkham's test did not pass.
  // Hostile: the adversary answers.
  type Path = Proven | Unproven | Hostile
  type Link = {
    sandbox: Sandbox,
    project: Project,
    host: Host,
    path: Path,
    // Real values the honest upstream has received on this connection.
    wrote: Set[Value],
  }
  type Conn = Idle | Open(Link)

  type State = {
    alive: Set[Sandbox],
    gen: SecretId -> Gen,
    // Leases arkham has obtained.
    issued: Set[SecretId],
    conn: Conn,
    // Everything the agent, in any sandbox, and any server it runs have received.
    adversaryKnows: Set[Value],
  }

  // What the last step did southbound, for the witnesses only.
  type Step = Quiet | Redacted

  pure val HOSTS: Set[Host] = Set(H1, H2)
  pure val PATHS: Set[Path] = Set(Proven, Unproven, Hostile)
  pure val LOCATIONS: Set[Location] = Set(Outside, Inside(P1), Inside(P2))
  pure val SOURCES: Set[Source] = tuples(LOCATIONS, LOCATIONS.powerset())
    .map(((location, importers)) => { declaredIn: location, importedFrom: importers })

  pure def openLinks(c: Conn): Set[Link] = match c {
    | Open(l) => Set(l)
    | Idle => Set()
  }

  pure def isReal(v: Value): bool = match v {
    | Real(_) => true
    | _ => false
  }

  // ---------------------------------------------------------------- the world

  pure def scopeOf(src: Source): Scope = {
    val locations = if (src.importedFrom == Set()) Set(src.declaredIn) else src.importedFrom
    if (locations == Set(Inside(P1))) Local(P1)
    else if (locations == Set(Inside(P2))) Local(P2)
    else Global
  }

  // A grant is held where its secret is declared, or by a project for a
  // global secret. At most one grant per secret.
  pure def holders(sc: Scope): Set[Scope] = match sc {
    | Global => SCOPES
    | Local(p) => Set(Local(p))
  }

  pure def grantChoices(k: SecretId, sc: Scope): Set[Set[Grant]] =
    tuples(holders(sc), HOSTS)
      .map(((h, host)) => Set({ holder: h, secret: k, host: host }))
      .union(Set(Set()))

  pure def storedSecrets(cfg: Config): Set[SecretId] =
    SECRET_IDS.filter(k => cfg.secrets.get(k).kind == Stored)

  // A value exists once its generation exists and, for a lease, once arkham
  // has obtained it. The lease's decoy reaches the agent at the same time.
  pure def valueExists(cfg: Config, st: State, v: Value): bool = match v {
    | Real(r) => and {
        r.gen == G0 or st.gen.get(r.secret) == G1,
        cfg.secrets.get(r.secret).kind == Stored or st.issued.contains(r.secret),
      }
    | Decoy(k) => cfg.secrets.get(k).kind == Stored or st.issued.contains(k)
    | _ => true
  }

  // An honest server may send any value that exists; the adversary's server
  // only what the adversary knows.
  pure def mayServe(cfg: Config, st: State, c: Link, v: Value): bool =
    if (c.path == Hostile) st.adversaryKnows.contains(v) else valueExists(cfg, st, v)

  // ------------------------------------------- symmetry of the configurations

  pure def swapProject(sc: Scope): Scope = match sc {
    | Global => Global
    | Local(p) => if (p == P1) Local(P2) else Local(P1)
  }

  pure def swapHost(h: Host): Host = if (h == H1) H2 else H1

  pure def swapSecret(k: SecretId): SecretId = if (k == K1) K2 else K1

  pure def swapName(n: Name): Name = if (n == N1) N2 else N1

  pure def renameProjects(cfg: Config): Config = {
    secrets: SECRET_IDS.mapBy(k => { ...cfg.secrets.get(k), scope: swapProject(cfg.secrets.get(k).scope) }),
    grants: cfg.grants.map(g => { ...g, holder: swapProject(g.holder) }),
  }

  pure def renameHosts(cfg: Config): Config = {
    ...cfg,
    grants: cfg.grants.map(g => { ...g, host: swapHost(g.host) }),
  }

  // K1 keeps the name N1: when the secrets' names differ, the names swap too.
  pure def renameSecrets(cfg: Config): Config = {
    val sameName = cfg.secrets.get(K1).name == cfg.secrets.get(K2).name
    {
      secrets: SECRET_IDS.mapBy(k => {
        val old = cfg.secrets.get(swapSecret(k))
        { ...old, name: if (sameName) old.name else swapName(old.name) }
      }),
      grants: cfg.grants.map(g => { ...g, secret: swapSecret(g.secret) }),
    }
  }

  pure def scopeIndex(sc: Scope): int = match sc {
    | Global => 0
    | Local(p) => if (p == P1) 1 else 2
  }

  pure def grantIndex(cfg: Config, k: SecretId): int =
    cfg.grants.filter(g => g.secret == k)
      .fold(0, (_, g) => 1 + scopeIndex(g.holder) * 2 + (if (g.host == H1) 0 else 1))

  pure def secretIndex(cfg: Config, k: SecretId): int = {
    val sec = cfg.secrets.get(k)
    (((if (sec.name == N1) 0 else 1) * 3 + scopeIndex(sec.scope)) * 2 + (if (sec.kind == Stored) 0 else 1)) * 7
      + grantIndex(cfg, k)
  }

  pure def configIndex(cfg: Config): int = secretIndex(cfg, K1) * 84 + secretIndex(cfg, K2)

  // The configuration is the least of its renamings.
  pure def canonical(cfg: Config): bool = {
    val renamings = Set(
      renameProjects(cfg),
      renameHosts(cfg),
      renameSecrets(cfg),
      renameHosts(renameProjects(cfg)),
      renameSecrets(renameProjects(cfg)),
      renameSecrets(renameHosts(cfg)),
      renameSecrets(renameHosts(renameProjects(cfg))),
    )
    renamings.forall(r => configIndex(cfg) <= configIndex(r))
  }

  // ----------------------------------------------------------- arkham's rules

  pure def arkhamGrants(cfg: Config, c: Link, k: SecretId): bool =
    cfg.grants.exists(g => and {
      g.secret == k,
      g.holder == Global or g.holder == Local(c.project),
      g.host == c.host,
    })

  pure def honours(cfg: Config, st: State, c: Link, k: SecretId): bool = and {
    projectSecrets(cfg.secrets, c.project).contains(k),
    arkhamGrants(cfg, c, k),
    c.path == Proven,
    isManaged(cfg.secrets, st.gen, st.issued, realOf(k, st.gen.get(k))),
  }

  // What the upstream receives for a value the agent puts in a credential
  // position.
  pure def northbound(cfg: Config, st: State, c: Link, v: Value): Value = match v {
    | Decoy(k) => if (honours(cfg, st, c, k)) realOf(k, st.gen.get(k)) else v
    | _ => v
  }

  // WIRE-4: every managed value is redacted, regardless of who holds its grant.
  pure def southbound(cfg: Config, st: State, v: Value): Value = match v {
    | Real(r) => if (isManaged(cfg.secrets, st.gen, st.issued, v)) decoyOf(r.secret) else v
    | _ => v
  }

  // SEC-2: the lease a request names, when it is declared for the project and
  // a grant matches toward an upstream arkham established.
  pure def leaseFor(cfg: Config, c: Link, n: Name): Set[SecretId] =
    projectSecrets(cfg.secrets, c.project).filter(k => and {
      cfg.secrets.get(k).kind == Lease,
      cfg.secrets.get(k).name == n,
      arkhamGrants(cfg, c, k),
      c.path == Proven,
    })

  // ------------------------------------------------------------- transitions

  pure def destroyed(st: State, x: Sandbox): State = {
    ...st,
    alive: st.alive.exclude(Set(x)),
    conn: match st.conn {
      | Open(c) => if (c.sandbox == x) Idle else st.conn
      | Idle => Idle
    },
  }

  pure def replaced(st: State, k: SecretId): State = { ...st, gen: st.gen.set(k, G1) }

  pure def opened(st: State, x: Sandbox, p: Project, h: Host, path: Path): State =
    { ...st, conn: Open({ sandbox: x, project: p, host: h, path: path, wrote: Set() }) }

  pure def presented(cfg: Config, st: State, c: Link, v: Value): State = {
    val got = northbound(cfg, st, c, v)
    if (c.path == Hostile)
      { ...st, adversaryKnows: st.adversaryKnows.union(Set(got)) }
    else
      { ...st, conn: Open({ ...c, wrote: c.wrote.union(Set(got).filter(w => isReal(w))) }) }
  }

  // A request for a lease arkham does not answer goes upstream as the agent
  // sent it, which changes nothing here.
  pure def leaseRequested(cfg: Config, st: State, c: Link, n: Name): State = {
    val ks = leaseFor(cfg, c, n)
    {
      ...st,
      issued: st.issued.union(ks),
      adversaryKnows: st.adversaryKnows.union(ks.map(decoyOf)),
    }
  }

  // -------------------------------------------------------------------- state

  var config: Config
  var s: State
  var last: Step

  // ------------------------------------------------- the requirements' terms

  def managed(v: Value): bool = isManaged(config.secrets, s.gen, s.issued, v)

  // SEC-18, BOX-4: the project manages k.
  def manages(p: Project, k: SecretId): bool = projectSecrets(config.secrets, p).contains(k)

  // GRANT-1: the project holds a grant for k toward the host.
  def holdsGrant(p: Project, k: SecretId, h: Host): bool =
    config.grants.exists(g => and {
      g.secret == k,
      Set(Global, Local(p)).contains(g.holder),
      g.host == h,
    })

  // ---------------------------------------------------------------- invariants

  /// INV-1, INV-5, TRUST-1, WIRE-1, WIRE-4, GRANT-6, SEC-2, SEC-19: the agent,
  /// in any sandbox, and any server it runs never hold a managed real value.
  invariant adversaryNeverHoldsRealValue = s.adversaryKnows.forall(v => not(managed(v)))

  /// GRANT-1, GRANT-2, BOX-4, SEC-2, SEC-3, SEC-7, SEC-18: an upstream
  /// holds a managed real value only from a connection whose project manages
  /// the secret and holds its grant toward that host, and whose upstream
  /// arkham itself established to be the host.
  invariant realValuesOnlyWhereGranted = match s.conn {
    | Open(c) => c.wrote.forall(v => match v {
        | Real(r) => managed(v) implies and {
            c.path == Proven,
            manages(c.project, r.secret),
            holdsGrant(c.project, r.secret, c.host),
          }
        | _ => true
      })
    | Idle => true
  }

  // ---------------------------------------------------------------- witnesses

  def upstreamHolds(p: (Value) => bool): bool = match s.conn {
    | Open(c) => c.wrote.exists(p)
    | Idle => false
  }

  observation substituted = upstreamHolds(v => managed(v))

  observation substitutedAfterReplacement = upstreamHolds(v => managed(v) and SECRET_IDS.exists(k => v == realOf(k, G1)))

  observation leaseIssued = s.issued != Set()

  observation leaseUsed = upstreamHolds(v => SECRET_IDS.exists(k => and {
    config.secrets.get(k).kind == Lease,
    GENS.exists(g => v == realOf(k, g)),
  }))

  observation redacted = last == Redacted

  observation sandboxDestroyed = s.alive != SANDBOXES

  // SEC-19: a replaced value may reach the agent, since it is no longer managed.
  observation agentHoldsReplacedValue = s.adversaryKnows.exists(v => isReal(v))

  // ------------------------------------------------------------------ actions

  action init: bool = {
    nondet name2 = NAMES.oneOf()
    nondet source1 = SOURCES.oneOf()
    nondet source2 = SOURCES.oneOf()
    nondet kind1 = KINDS.oneOf()
    nondet kind2 = KINDS.oneOf()
    val scope1 = scopeOf(source1)
    val scope2 = scopeOf(source2)
    nondet grants1 = grantChoices(K1, scope1).oneOf()
    nondet grants2 = grantChoices(K2, scope2).oneOf()
    val cfg = {
      secrets: Map(
        K1 -> { name: N1, scope: scope1, kind: kind1 },
        K2 -> { name: name2, scope: scope2, kind: kind2 },
      ),
      grants: grants1.union(grants2),
    }
    all {
      wellDeclared(cfg.secrets),
      canonical(cfg),
      config' = cfg,
      s' = {
        alive: SANDBOXES,
        gen: SECRET_IDS.mapBy(_ => G0),
        issued: Set(),
        conn: Idle,
        adversaryKnows: storedSecrets(cfg).map(decoyOf).union(Set(Other)),
      },
      last' = Quiet,
    }
  }

  action destroy(x: Sandbox): bool = all {
    s.alive.contains(x),
    s' = destroyed(s, x),
    config' = config,
    last' = Quiet,
  }

  // SEC-19: fnox replaces a value that exists.
  action replace(k: SecretId): bool = all {
    s.gen.get(k) == G0,
    config.secrets.get(k).kind == Stored or s.issued.contains(k),
    s' = replaced(s, k),
    config' = config,
    last' = Quiet,
  }

  action open(x: Sandbox, p: Project, h: Host, path: Path): bool = all {
    s.conn == Idle,
    s.alive.contains(x),
    s' = opened(s, x, p, h, path),
    config' = config,
    last' = Quiet,
  }

  action present(c: Link, v: Value): bool = all {
    s.conn == Open(c),
    s.adversaryKnows.contains(v),
    s' = presented(config, s, c, v),
    config' = config,
    last' = Quiet,
  }

  action requestLease(c: Link, n: Name): bool = all {
    s.conn == Open(c),
    s' = leaseRequested(config, s, c, n),
    config' = config,
    last' = Quiet,
  }

  action respond(c: Link, v: Value): bool = {
    val delivered = southbound(config, s, v)
    all {
      s.conn == Open(c),
      mayServe(config, s, c, v),
      s' = { ...s, adversaryKnows: s.adversaryKnows.union(Set(delivered)) },
      config' = config,
      last' = if (delivered != v) Redacted else Quiet,
    }
  }

  // Either side ends the connection.
  action close: bool = all {
    s.conn != Idle,
    s' = { ...s, conn: Idle },
    config' = config,
    last' = Quiet,
  }

  action step: bool = any {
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
    close,
  }
}
