// files_mbt.qnt: the actions of files.qnt that the model-based test replays
// against the session's file rewrite (crates/arkham-session/src/files_model.rs).
//
// `init` writes the two host files in the formats the model chose and
// prepares them once, as a session does, through `write_rewrites`: a file in
// a format arkham recognises goes through the kubeconfig adapter, any other
// through the raw swap of managed values. The decoys handed to it are the
// ones arkham selects (`Registry::decoy`,
// crates/arkham-workspace/src/selection.rs:104-111), which the sandbox's
// environment holds.
//
// Compared state, from arkham's code:
// - `formats`: a file whose rewrite produced grants went through the adapter.
// - `agentKnows`: the values the prepared copy shows when the sandbox reads
//   it, on top of the environment's decoys.
// - `lastRead`: `Served` when the copy reads, `Failed` when it does not.
// - `agentChanged`, `editedAroundSecret`: what an agent write that went
//   through did to the copy.
// - `refused` for an agent write: it follows arkham's mount decision, a copy
//   arkham mounts read-only (`Mount::ro`,
//   crates/arkham-session/src/rewrites.rs:344-348) refuses the write. That
//   the kernel enforces a read-only bind is assumed, not observed.
//
// Compared state the driver supplies, because it is the environment's:
// - `gen`: the value fnox holds; `replace` switches it.
// - `disk`: the operator's host file, which `operatorWrites` and
//   `operatorDeletes` change. A broken file is a kubeconfig with an unclosed
//   flow sequence appended.
// - `agentMovedSecretFile` stays false: no move is replayed.
//
// What the replay cannot observe: a decoy the kubeconfig adapter writes with
// a text other than the environment's (its tokens derive from a per-file
// label, crates/arkham-tool-kube/src/lib.rs:334-336,365) stands for no value,
// so the replay cannot tell it from no decoy. Its absence from `agentKnows`
// changes nothing the model compares, since the environment's decoys are
// known from `init`.
//
// Divergences the replay cannot drive:
// - `agentMoves`: the agent deletes or renames its copy. The copy reaches the
//   sandbox as a bind mount (crates/arkham-session/src/rewrites.rs:344-348,
//   bound by crates/arkham-sandbox/src/plan.rs:79-87); what the kernel does
//   with an unlink or rename of a bind-mounted file inside the sandbox cannot
//   happen in-process. Nothing in arkham checks whether the file holds a
//   secret before a delete or rename, as INV-6 requires.
module files_mbt {
  import vocabulary.* from "./vocabulary"
  import files.* from "./files"

  action implemented: bool = {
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
