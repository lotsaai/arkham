// The words every arkham model shares: sandboxes, projects, managed secrets,
// their scopes, and the decoys that stand for them. It holds no state, so two
// models that import it cannot disagree about which decoy stands for what.
module vocabulary {
  type Sandbox = S1 | S2
  type Project = P1 | P2
  // The name a secret is declared under.
  type Name = N1 | N2
  // SEC-12: a managed secret is global or belongs to one project.
  type Scope = Global | Local(Project)
  type SecretId = K1 | K2
  // A stored secret has its value from the start; a lease gets one when arkham
  // obtains it (SEC-2).
  type Kind = Stored | Lease
  type Secret = { name: Name, scope: Scope, kind: Kind }
  // The generation of a secret's value: fnox can replace a value once (SEC-19).
  type Gen = G0 | G1
  // The symbol identifies what a decoy stands for, not its bytes.
  type Value =
    | Real({ secret: SecretId, gen: Gen })
    | Decoy(SecretId)
    | Other

  pure val SANDBOXES: Set[Sandbox] = Set(S1, S2)
  pure val PROJECTS: Set[Project] = Set(P1, P2)
  pure val NAMES: Set[Name] = Set(N1, N2)
  pure val SECRET_IDS: Set[SecretId] = Set(K1, K2)
  pure val SCOPES: Set[Scope] = Set(Global, Local(P1), Local(P2))
  pure val KINDS: Set[Kind] = Set(Stored, Lease)
  pure val GENS: Set[Gen] = Set(G0, G1)

  pure def decoyOf(k: SecretId): Value = Decoy(k)

  pure def realOf(k: SecretId, g: Gen): Value = Real({ secret: k, gen: g })

  pure val VALUES: Set[Value] =
    tuples(SECRET_IDS, GENS).map(((k, g)) => realOf(k, g))
      .union(SECRET_IDS.map(decoyOf))
      .union(Set(Other))

  // Two definitions of one name never share a scope.
  pure def wellDeclared(secrets: SecretId -> Secret): bool =
    SECRET_IDS.forall(j => SECRET_IDS.forall(k =>
      (j != k and secrets.get(j).name == secrets.get(k).name)
        implies secrets.get(j).scope != secrets.get(k).scope))

  // SEC-18: a project uses its own secrets and every global one whose name it
  // does not define itself.
  pure def projectSecrets(secrets: SecretId -> Secret, p: Project): Set[SecretId] =
    SECRET_IDS.filter(k => or {
      secrets.get(k).scope == Local(p),
      and {
        secrets.get(k).scope == Global,
        not(SECRET_IDS.exists(j => and {
          secrets.get(j).scope == Local(p),
          secrets.get(j).name == secrets.get(k).name,
        })),
      },
    })

  // A real value of the current generation. A replaced value is no longer a
  // managed secret (SEC-19).
  pure def isCurrent(gen: SecretId -> Gen, v: Value): bool = match v {
    | Real(r) => r.gen == gen.get(r.secret)
    | _ => false
  }

  // A managed secret's value right now: the current value of a stored secret,
  // or of a lease arkham has obtained.
  pure def isManaged(secrets: SecretId -> Secret, gen: SecretId -> Gen, issued: Set[SecretId], v: Value): bool =
    and {
      isCurrent(gen, v),
      match v {
        | Real(r) => secrets.get(r.secret).kind == Stored or issued.contains(r.secret)
        | _ => false
      },
    }
}
