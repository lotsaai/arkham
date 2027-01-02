#!/usr/bin/env bash

set -euo pipefail

# BoringSSL selects its platform runtime unless the Unix build overrides it.
if [[ -n "${CXXSTDLIB:-}" ]]; then
  export BORING_BSSL_RUST_CPPLIB="$CXXSTDLIB"
fi

# Kernel crates and generated WDK bindings are not part of host builds.
workspace_args=(--workspace --exclude arkham-ebpf-programs --exclude arkham-wfp-driver --exclude arkham-wdk-sys)
if [[ "$(uname -s)" != Linux ]]; then
  workspace_args+=(--exclude arkham-ebpf)
fi

# Nextest takes a subcommand before its workspace selection flags.
cargo_command=("$1")
shift
if [[ "${cargo_command[0]}" == nextest ]]; then
  cargo_command+=("$1")
  shift
fi

exec cargo "${cargo_command[@]}" "${workspace_args[@]}" "$@"
