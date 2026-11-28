---
name: write-rust
description: >
  Use when writing, refactoring, or reviewing Rust in this repo family: new
  functions or modules, fallible APIs, error types, builders, async or streaming
  code, trait and type design, dependency placement, or module structure.
  Triggers on: .rs files, Cargo.toml changes, borrow checker or clippy questions,
  API-shape questions, pre-review authoring checks. Pure idioms defer to
  rust-design-patterns and rust-expert; the repo's AGENTS.md wins on conflict.
license: MIT
metadata:
  version: "1.0.0"
---

# Write Rust

Generative companion to the repo `rust-review` commands: write code that passes review the first time. Strict where the family is strict, silent where the repo decides. If this skill conflicts with the repo's `AGENTS.md`, the repo wins.

```
New code?
├── Fallible? → §1 Error boundaries (one Error + Result at crate root)
├── Tempted by unwrap/expect/panic/indexing? → §2 (return Result instead)
├── Threading a dependency through calls? → §3 (own it as a field)
├── 3+ params traveling together? → §4 (context struct + methods)
├── Public signature? → §5 (borrowed types, newtypes, builders)
├── Async or unbounded data? → §6 (Stream, no collect-before-sink, Send)
├── Validating input? → §7 (once, at the boundary that owns it)
├── New crate or module outgrowing its home? → §9 (single-responsibility crates, hakari at 2+)
├── Done? → §10 (mise format, then mise run --force test)
```

## 1. Error boundaries

- Each crate with a local error boundary exposes exactly one `Error` type and one `Result<T>` alias at the crate root (`lib.rs` or the binary root). Child modules import the crate-root `Error` and `Result`. Never define module-local `Result` aliases or second error enums in child modules.
- Libraries use `thiserror`. Only the top-level orchestration (binaries, faces) uses `eyre::Result`, converting library errors via `?` at the edge. `eyre`/`anyhow` never appear in library code.
- Preserve every source: `#[from]` for transparent conversions, `#[source]` for contextual variants. Never `to_string()` a source to fit an enum — box it (`Box<dyn Error + Send + Sync + 'static>`) or wrap the foreign type in a newtype that implements `std::error::Error`.
- Variants carry typed context from the boundary that knows the entity — paths, ids, names — plus the phase that failed. No stringly wrappers (`Other(String)`, `Database { message: String }`, operation-label-only enums): a labeled string is `anyhow` with extra steps and fails review.
- Never attach Rust call-site locations manually; backtraces own stack locations. The useful context is the domain operation and entity.

```rust
// Bad: stringly, source erased
#[error("{0}")]
Other(String),
let db = Database::create(path).map_err(|e| Error::Other(e.to_string()))?;

// Good: typed context, source preserved
#[error("opening the store at {}", path.display())]
OpenStore { path: PathBuf, #[source] source: redb::DatabaseError },
let db = Database::create(path).map_err(|source| Error::OpenStore { path: path.to_path_buf(), source })?;
```

## 2. No panics in production paths

A panic reaching a user is a bug. Forbidden in any non-test path: `panic!`, `unreachable!`, `todo!`, `unimplemented!`, `assert!*`, `.unwrap()`, `.expect()`, indexing/slicing that can go out of bounds or split a char boundary (use `get`/`get_mut`), arithmetic that can overflow or divide by zero (use `checked_*`/`saturating_*`).

```rust
// Bad: invariant enforced "somewhere else" is a comment, not a guarantee
let slot = slots[id].expect("validated at startup");

// Good: encode it in a type, or handle the failure
let slot = slots.get(id).ok_or_else(|| Error::NoSuchSlot { id: id.to_string() })?;
```

Narrow exceptions: test code, benchmarks, build scripts, `examples/`; poisoned-lock recovery via `.unwrap_or_else(PoisonError::into_inner)` (recovers, does not panic); `const` evaluation that fails at compile time. Anything else needs explicit justification.

## 3. Ownership and dependency shape

Hierarchy for API inputs, strongest first: **concrete types > generics > `dyn Trait` hidden behind a dedicated wrapper**. Never leak `Arc<dyn Trait>`, `Rc<T>`, `RefCell<T>`, `Mutex<T>` in public signatures without a strong, documented reason.

- Infrastructure dependencies are owned, not passed around: DB handles, clients, pools, caches, queues, embedders live as struct fields on the service that operates them. A function taking a client as an argument and then calling it is IO posing as a utility — make it a method on the owner.
- No getters that exist only to extract a raw dependency for someone else to use. If a caller must pull out the field to get work done, the operation belongs on the owning service or the dependency is owned by the wrong type.
- Layers orchestrate downward only: engines hold services, services hold infrastructure. Upper layers never bypass a service to manipulate raw infrastructure; lower layers never reach upward for orchestration.
- Borrow instead of clone. Before `.clone()` to satisfy the borrow checker, try: reordering operations, narrowing scopes, decomposing structs for independent field borrows, `mem::take`/`mem::replace`/`Option::take`. `Rc`/`Arc` only for genuine shared ownership, never as a bandage.

## 4. Cohesion: structs over parameter bags

Shared context → struct, variable behavior → method args. If a group of functions repeatedly takes the same parameters, those parameters are a struct waiting to be named. Per-call inputs that genuinely vary stay as arguments. Before accepting any function with 3+ parameters, ask: do they travel together, originate from one stage, describe one unit of context? If yes, they are a context struct and the function is its method. Partial application is still a finding — update every call site.

Placement rule: **referentially transparent and private → `impl` block; referentially transparent and shared → free-standing; IO → service method. Never the reverse.** A private pure helper called from one type's methods belongs as an associated function even without `&self`. Pure helpers shared across types stay module-level free functions. IO must be a method on the type owning the dependency as a field.

```rust
// Bad: context bag refused as a struct, IO as a free function
fn render_page(pool: &Pool, theme: &Theme, locale: &Locale, page: &Page) -> Result<String> { .. }

// Good: the traveling triple is a type; IO lives on its owner
impl Renderer {  // owns pool: Pool
  fn render(&self, ctx: &RenderCtx, page: &Page) -> Result<String> { ..}
}
```

## 5. API shape and types

- Borrowed views in signatures: `&str` not `&String`, `&[T]` not `&Vec<T>`, `&Path` not `&PathBuf`, `&T` not `&Box<T>`. Accept `impl AsRef<str/Path>/RangeBounds` where flexibility is real; don't infect structs with generic params for it.
- Newtypes for ids and validated values: `UserId(u64)`, never bare `u64`/`String` where mixups are possible. Parse, don't validate — validated types at boundaries, trusted downstream.
- Builders for complex construction: `typed-builder` for non-trivial request/config types. Builder named `FooBuilder`, chainable field methods (`timeout()`, not `set_timeout()`), finalizer `build()`, `Foo::builder(...)` convenience constructor. Required parameters up front, never hidden behind optional setters.
- Essential behavior is inherent; traits complement, never hide the API. Public types implement `Debug` at minimum, `Display` when user-read, plus `Clone`/`Default`/`FromStr`/`TryFrom`/`AsRef`/`IntoIterator` where the semantics are real (`Ord` only for true total orderings).
- No weasel-word names (`Manager`, `Service`, `Factory`) unless the role is exactly that. No glob re-exports without justification.

## 6. Async and streaming

- Unbounded or user-controlled result sets stream: `impl Stream<Item = Result<T, E>>` (or a cursor/limit stream for paging), never `Vec<T>`. Paging still streams — never allocate a full page by default. No `.collect()` on DB-backed or external streams before the sink. Routes/facades preserve streaming end-to-end; buffer only at a real sink (a write, a response, an owning in-memory model whose job is materialization) or when the result is provably small and bounded.
- No explicit `seq` fields in stream/event contracts; ordering comes from ordered IDs (UUIDv7).
- Futures in general-purpose async paths must be `Send`: no `Rc`/`RefCell`/`!Send` state held across `.await`. Never hold `Mutex`/`RwLock` across `.await`. Long CPU-bound async work gets yield points. Prefer `join!`/`try_join!` for independent futures, `JoinSet` for dynamic sets, bounded channels for backpressure.

```rust
// Bad: unbounded Vec, buffered before the sink
async fn history(&self, session: &Session) -> Result<Vec<Message>> {
  Ok(self.store.scan(session).try_collect().await?)
}

// Good: streams until the caller's sink
fn history(&self, session: &Session) -> impl Stream<Item = Result<Message>> + '_ {
  self.store.scan(session)
}
```

## 7. Validate once, in the layer that owns it

- Faces/interfaces: syntactic parsing only. No business rules, no runtime inspection.
- Facade/application boundary: semantic validation and normalization where untrusted input becomes domain types. Exactly once.
- Domain/harness layers: trust typed inputs; never re-validate defensively. Storage/infra: no validation, no normalization, no repair.
- Config file/env loading, merge precedence, and `clap` mechanics belong to the interface crate that owns the entrypoint; the core consumes typed settings. New entrypoints become subcommands, not new binaries with new loaders.
- Absence that is not a real domain concept is an error, not an `Option`. Never introduce optionality, silent defaults, early `Ok(())`, or feature/env/`#[ignore]` gates to make code pass.

## 8. Documentation

- Every public item gets a doc comment; every public module gets `//!` docs explaining why it exists. First sentence short and skimmable.
- Fallible public APIs document `# Errors` (what fails, which variant). `unsafe` gets `# Safety`. Explain why the code is shaped the way it is and what trap it avoids — never restate the signature.
- No spec/invariant ids from planning docs in code comments, test names, assert messages, or error strings. Code stands on its own.
- Standard vocabulary only. Architectural metaphors are banned: never "load-bearing", "spine", "seam", "pillar", "streak" — say the boundary, dependency, or failure mode directly. Banned domain terms with replacements: "birth"/"born" → "join"/"membership".

## 9. Crates as compiler-enforced boundaries

- Crates are the strongest boundary: single responsibility each, dependencies pointing one way, the compiler rejecting drift. Prefer splitting a module with two reasons to change into its own crate over growing it sideways.
- Each new crate gets its own `Error` + `Result` boundary at its root (§1), its own row in the repo's `AGENTS.md` roles table, and no dependency upward toward faces or sideways toward siblings it does not own.
- At two or more workspace crates, unify features with `cargo hakari`: a `<name>-workspace-hack` crate (`.config/hakari.toml` with `hakari-package`, `dep-format-version = "4"`, `resolver = "2"`, dev platforms), members referencing it as `<name>-workspace-hack.workspace = true`, regenerated via `cargo hakari generate && cargo hakari manage-deps -y` behind a `mise hakari` task. The hack crate is build-only: no imports from it, no logic in it, only hakari touches its manifest block. One-crate workspaces don't need it — YAGNI.

## 10. Verification

After changes, always run the repo's mise tasks (never bare toolchain commands when a wrapper exists):

1. `mise format` (check, clippy `-D warnings`, rustfmt, sort — warnings deny the build; fix, never `allow`)
2. If Rust changed: `mise run --force test` (full suite; never targeted tests)

Read each step's output, not the wrapper's exit code: a green fix pass can mask report-pass findings `--fix` cannot resolve. `dbg!`/debug `println!` never land.
