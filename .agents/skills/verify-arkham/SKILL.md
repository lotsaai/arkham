---
name: verify-arkham
description: Verify Arkham's behaviour through the repository's Mise tasks. Use for workspace regressions and user-path checks covering substitution, grants, TLS, CLI, and confinement.
---

# Verify arkham

Every drive is a mise task. Never run arkham, its helpers, docker fixtures, or test scripts directly. On the Arch workstation `mise.arch.toml` attaches each task to the `sandbox` daemon, which brings the `arkham-dev` machine up when it is down.

## Launch

Nothing to launch by hand. Each `verify:*` task depends on `build:debug` and stops what it started on exit. Upstreams are `python:3-alpine` containers on docker-assigned ports; `arkham serve` and `arkham daemon run` run natively on `127.0.0.1:0` and the task reads the bound port from their `serving` / `host daemon ready` line. No port is chosen ahead of time.

## Doctor

`mise tasks ls` lists `verify` and `verify:*`. A task that fails before its first `expect` (`verify fail: …`) is an environment problem: stop and report it to the user; never work around it.

## Drive

```sh
mise run verify
```

This runs `check`, the full workspace test suite, then the user-path checks below. Do not invoke the subtasks separately for this gate.

| Subtask | Feature | Proves |
|---|---|---|
| `test` | [protocol-swaps](features/protocol-swaps.md) | workspace regressions and protocol integration tests |
| `verify:fake` | [fake](features/fake.md) | stable, distinct, `--pattern` |
| `verify:schemes` | [schemes](features/schemes.md) | every served scheme listed |
| `verify:ca` | [ca](features/ca.md) | `ca.pem`/`ca.crt`/`ca.key`, key never on stdout |
| `verify:rules` | [rules](features/rules.md) | derived and uncovered fnox names |
| `verify:config` | [config](features/config.md) | reference config |
| `verify:registry` | [registry](features/registry.md) | `from-oidc` / `from-openapi` write fnox leases and arkham rules |
| `verify:http-swap` | [credential-swap](features/credential-swap.md), [grant-gate](features/grant-gate.md) | tutorial §1–6 |
| `verify:https-swap` | [https-swap](features/https-swap.md) | tutorial §7, offline |
| `verify:agent` | [confine-agent](features/confine-agent.md) | daemon + agent, eBPF capture |

The tasks live in `.mise/tasks/verify/`; their shared code and fixtures in `integration/verify/`.

## Workspace behaviour checks

Both regressions run in the workspace test suite. Do not build or run them separately. Never use `cargo test` or package selection (`-p` or `--package`) in Cargo commands.

- **Grant hosts:** [grant_host.rs](../../../crates/arkham-config/tests/grant_host.rs) compares `HostPat` and parsed Token allow endpoints on a fixed host, pattern, scheme, and port grid against an independent [Python oracle](../../../crates/arkham-config/tests/grant_host_oracle.py). Mismatches report the case ID and both results. Update the grid and oracle together when matching rules change. The grid does not exercise grant selection or TLS.
- **Raw response redaction:** [raw_redaction.rs](../../../crates/arkham-transport/tests/raw_redaction.rs) feeds `Raw` every split of bounded ASCII responses and flushes EOF. For one credential pair it compares the emitted bytes with whole-response replacement. Failure output identifies the pair, response, and split mask. This does not cover multiple pairs or protocol negotiation.

These checks are not formal proofs or substitutes for a user-path check.

## Evidence

Each `verify:*` writes `.agents/skills/verify-arkham/artifacts/<feature>-<runid>/` (gitignored): `command.txt`, `stdout.txt`, `stderr.txt`, `exit.txt`, `workspace-files.txt` for CLI features; client body, upstream record, and logs for swaps; `SUMMARY.txt` on pass. A failing `expect` prints `proof fail: <what>; see <dir>`.

Proof standards: the real user path (CLI, `curl -x`, `arkham agent --`); both sides of the wire; off-grant upstream records the decoy. `mise run test` green alone is not a user-path proof.

## Cleanup

Tasks remove their own processes, containers (`arkham-verify-*`), temp work dirs, and the temporary file capabilities `verify:agent` grants. Evidence stays.

## Feature map

See [features/README.md](features/README.md). After product changes, refresh it with `/skill:maintain-verification-skill`.
