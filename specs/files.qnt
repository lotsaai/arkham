// files.qnt: what the sandbox reads and writes.
//
// Covers: two files of the sandbox, each in a format arkham implements or one
// it does not, which the operator writes, breaks, fixes and deletes from
// outside the sandbox at any time, and which the agent reads, edits, deletes
// and renames from inside; fnox replacing a secret's value. The agent
// remembers everything it has read, and its environment's decoys. The checker
// picks each file's format and first content in `init`.
//
// Assumes:
// - Every secret here is stored: its current value is managed (leases are
//   connection.qnt's).
// - The operator writes only real values that exist; the agent writes only
//   values it knows.
// - A file's content is the set of values it holds anywhere, in any
//   representation (which the codecs' tests cover), plus everything else as
//   one text.
// - Which project reads a file does not enter what arkham serves.
//
// Leaves out: sizes and offsets, where a project's root is, which declarations
// make a secret global or a project's, and the daemon refusing to start with a
// broken file (unit and property tests of the code).
//
// Checks: INV-1, INV-6, FS-2, FS-3, FS-6, FS-7, FS-9, SEC-15, SEC-19.
//
// Holds by construction:
// - FS-1, FS-4, NOT-1: every read is a read through arkham, and there is no
//   setting or exclusion that skips a file.
// - FS-5: arkham scans the current file under the current managed values on
//   every read.
// - FS-14: what arkham serves is a function of the file and the managed values
//   only.
module files {
  import vocabulary.* from "./vocabulary"

  type FileId = F1 | F2
  type Format = Recognised | Opaque
  type Text = T0 | T1
  type Content = { values: Set[Value], text: Text, broken: bool }
  type Entry = Gone | Present(Content)
  type Read = NoRead | Served(FileId) | Failed(FileId)

  type State = {
    gen: SecretId -> Gen,
    disk: FileId -> Entry,
    agentKnows: Set[Value],
    lastRead: Read,
    // Values an accepted agent write added to or removed from a file.
    agentChanged: Set[Value],
    // An accepted agent delete or rename moved a file that held a secret.
    agentMovedSecretFile: bool,
    // For the witnesses only.
    editedAroundSecret: bool,
    refused: bool,
  }

  pure val FILES: Set[FileId] = Set(F1, F2)
  pure val FORMATS: Set[Format] = Set(Recognised, Opaque)
  pure val TEXTS: Set[Text] = Set(T0, T1)
  pure val BOOLS: Set[bool] = Set(true, false)
  pure val FIRST_VALUES: Set[Value] = SECRET_IDS.map(k => realOf(k, G0))
  pure val REALS: Set[Value] = tuples(SECRET_IDS, GENS).map(((k, g)) => realOf(k, g))

  pure def existing(gen: SecretId -> Gen): Set[Value] =
    REALS.filter(v => match v {
      | Real(r) => r.gen == G0 or gen.get(r.secret) == G1
      | _ => false
    })

  pure def holdsSecret(gen: SecretId -> Gen, e: Entry): bool = match e {
    | Present(c) => c.values.exists(v => isCurrent(gen, v))
    | Gone => false
  }

  pure def valuesOf(e: Entry): Set[Value] = match e {
    | Present(c) => c.values
    | Gone => Set()
  }

  // ----------------------------------------------------------- arkham's rules

  pure def redact(gen: SecretId -> Gen, v: Value): Value = match v {
    | Real(r) => if (isCurrent(gen, v)) decoyOf(r.secret) else v
    | _ => v
  }

  pure def contentsOf(e: Entry): Set[Content] = match e {
    | Present(c) => Set(c)
    | Gone => Set()
  }

  pure def shown(gen: SecretId -> Gen, e: Entry): Set[Value] = valuesOf(e).map(v => redact(gen, v))

  // FS-7: a broken file in a format arkham implements cannot be read.
  pure def readable(fmt: Format, c: Content): bool = not(fmt == Recognised and c.broken)

  // INV-6: an agent write may change everything but the values; the values it
  // sends must be exactly what it was shown, and the file keeps its own.
  pure def writeAccepted(gen: SecretId -> Gen, e: Entry, vals: Set[Value]): bool = vals == shown(gen, e)

  pure def written(e: Entry, t: Text): Entry = match e {
    | Present(c) => Present({ ...c, text: t })
    | Gone => Present({ values: Set(), text: t, broken: false })
  }

  // INV-6: a file that holds a secret is neither deleted nor renamed.
  pure def moveAccepted(gen: SecretId -> Gen, e: Entry): bool = not(holdsSecret(gen, e))

  // ------------------------------------------------------------- transitions

  pure def readOf(formats: FileId -> Format, st: State, f: FileId, c: Content): State =
    if (readable(formats.get(f), c))
      { ...st, agentKnows: st.agentKnows.union(shown(st.gen, Present(c))), lastRead: Served(f) }
    else
      { ...st, lastRead: Failed(f) }

  pure def agentWrote(st: State, f: FileId, vals: Set[Value], t: Text): State = {
    val before = st.disk.get(f)
    if (writeAccepted(st.gen, before, vals)) {
      val after = written(before, t)
      {
        ...st,
        disk: st.disk.set(f, after),
        agentChanged: st.agentChanged
          .union(valuesOf(after).exclude(valuesOf(before)))
          .union(valuesOf(before).exclude(valuesOf(after))),
        editedAroundSecret: st.editedAroundSecret or (holdsSecret(st.gen, before) and after != before),
        lastRead: NoRead,
      }
    } else { ...st, refused: true, lastRead: NoRead }
  }

  pure def agentMoved(st: State, f: FileId, target: FileId): State = {
    val e = st.disk.get(f)
    if (moveAccepted(st.gen, e)) {
      ...st,
      disk: st.disk.set(f, Gone).set(target, if (target == f) Gone else e),
      agentMovedSecretFile: st.agentMovedSecretFile or holdsSecret(st.gen, e),
      lastRead: NoRead,
    } else { ...st, refused: true, lastRead: NoRead }
  }

  // -------------------------------------------------------------------- state

  var formats: FileId -> Format
  var st: State

  // ---------------------------------------------------------------- invariants

  /// INV-1 (what the sandbox exposes at rest), FS-2, FS-3, FS-9, SEC-15,
  /// SEC-19: the agent has never read a managed real value from a file, nor
  /// found one in its environment.
  invariant agentNeverHoldsRealValue = st.agentKnows.forall(v => not(isCurrent(st.gen, v)))

  /// INV-6: the agent never puts a value into a file nor takes one out, decoy
  /// or real, and never deletes or renames a file that holds a secret.
  invariant agentNeverWritesASecret = st.agentChanged == Set() and not(st.agentMovedSecretFile)

  /// FS-6, FS-7: a read of a file in a format arkham implements fails exactly
  /// when the file is broken; every other read is served.
  invariant readsFollowTheFile = match st.lastRead {
    | Served(f) => match st.disk.get(f) {
        | Present(c) => readable(formats.get(f), c)
        | Gone => false
      }
    | Failed(f) => match st.disk.get(f) {
        | Present(c) => not(readable(formats.get(f), c))
        | Gone => false
      }
    | NoRead => true
  }

  // ---------------------------------------------------------------- witnesses

  observation redactedRead = match st.lastRead {
    | Served(f) => holdsSecret(st.gen, st.disk.get(f))
    | _ => false
  }

  observation brokenReadFailed = match st.lastRead {
    | Failed(_) => true
    | _ => false
  }

  // SEC-19: a replaced value may be read, since it is no longer managed.
  observation replacedValueRead = st.agentKnows.exists(v => REALS.contains(v))

  observation editedAroundSecret = st.editedAroundSecret

  observation refused = st.refused

  // ------------------------------------------------------------------ actions

  action init: bool = {
    nondet chosen = FILES.setOfMaps(FORMATS).oneOf()
    nondet first1 = FIRST_VALUES.powerset().oneOf()
    nondet first2 = FIRST_VALUES.powerset().oneOf()
    all {
      formats' = chosen,
      st' = {
        gen: SECRET_IDS.mapBy(_ => G0),
        disk: Map(
          F1 -> Present({ values: first1, text: T0, broken: false }),
          F2 -> Present({ values: first2, text: T0, broken: false }),
        ),
        // FS-9: the environment holds the decoys.
        agentKnows: SECRET_IDS.map(decoyOf),
        lastRead: NoRead,
        agentChanged: Set(),
        agentMovedSecretFile: false,
        editedAroundSecret: false,
        refused: false,
      },
    }
  }

  action read(f: FileId, c: Content): bool = all {
    st.disk.get(f) == Present(c),
    st' = readOf(formats, st, f, c),
    formats' = formats,
  }

  action agentWrites(f: FileId, vals: Set[Value], t: Text): bool = all {
    vals.subseteq(st.agentKnows),
    st' = agentWrote(st, f, vals, t),
    formats' = formats,
  }

  action agentMoves(f: FileId, target: FileId): bool = all {
    st.disk.get(f) != Gone,
    target == f or st.disk.get(target) == Gone,
    st' = agentMoved(st, f, target),
    formats' = formats,
  }

  action operatorWrites(f: FileId, vals: Set[Value], t: Text, broken: bool): bool = all {
    vals.subseteq(existing(st.gen)),
    broken implies formats.get(f) == Recognised,
    st' = { ...st, disk: st.disk.set(f, Present({ values: vals, text: t, broken: broken })), lastRead: NoRead },
    formats' = formats,
  }

  action operatorDeletes(f: FileId): bool = all {
    st.disk.get(f) != Gone,
    st' = { ...st, disk: st.disk.set(f, Gone), lastRead: NoRead },
    formats' = formats,
  }

  // SEC-19: fnox replaces a value.
  action replace(k: SecretId): bool = all {
    st.gen.get(k) == G0,
    st' = { ...st, gen: st.gen.set(k, G1), lastRead: NoRead },
    formats' = formats,
  }

  action step: bool = {
    nondet f = FILES.oneOf()
    any {
      {
        nondet c = contentsOf(st.disk.get(f)).oneOf()
        read(f, c)
      },
      {
        nondet vals = st.agentKnows.powerset().oneOf()
        nondet t = TEXTS.oneOf()
        agentWrites(f, vals, t)
      },
      {
        nondet target = FILES.oneOf()
        agentMoves(f, target)
      },
      {
        nondet vals = existing(st.gen).powerset().oneOf()
        nondet t = TEXTS.oneOf()
        nondet broken = BOOLS.oneOf()
        operatorWrites(f, vals, t, broken)
      },
      operatorDeletes(f),
      {
        nondet k = SECRET_IDS.oneOf()
        replace(k)
      },
    }
  }
}
