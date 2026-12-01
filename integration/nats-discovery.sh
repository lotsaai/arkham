#!/usr/bin/env bash
# Prepare NATS discovery through the host session pipeline into the discovery
# home arkham mounts, then restart arkham so its own preparation of that home
# derives the grant. Compose provisions protocol servers only; it does not
# generate the agent environment. Run by test:nats after the stack is healthy.
set -euo pipefail
source integration/e2e.sh

nats_env_value() {
  local line value
  line=$(grep -E "^$1=" target/integration/nats/nats.env) || return
  value=${line#*=}
  value=${value#\'}
  value=${value%\'}
  printf '%s' "$value"
}

fail() {
  echo "$*" >&2
  exit 1
}

real_seed=$(nats_env_value NATS_NKEY_REAL_SEED) || fail "missing NATS_NKEY_REAL_SEED in target/integration/nats/nats.env"
[ -n "$real_seed" ] || fail "missing NATS_NKEY_REAL_SEED in target/integration/nats/nats.env"
if grep -q 'generated = true' integration/arkham.toml target/integration/arkham.toml; then
  fail "a hand-written nats rule is marked generated"
fi

# Certs already exited successfully: `up --wait` started its dependents.
# Starting it again would rerun gen-secrets.sh and truncate the config.
certs_cid=$($compose ps -aq certs)
certs_cid=${certs_cid%%$'\n'*}
[ -n "$certs_cid" ] || fail "certs container is absent"

isolate=$(mktemp -d /tmp/arkham-nats-discovery.XXXXXX)
trap 'rm -rf "$isolate"' EXIT
home=$(nats_env_value NATS_DISCOVERY_HOME)
if [ -z "$home" ]; then
  fail "missing NATS_DISCOVERY_HOME in target/integration/nats/nats.env"
fi
# The home is bind-mounted into arkham: clear contents, not the mount.
find "$home" -mindepth 1 -delete
mkdir -p "$home/.config/nats/context" "$isolate/workspace" "$isolate/xdg-config" "$isolate/xdg-state" "$isolate/xdg-data"
docker cp "$certs_cid":/certs/ca.crt "$home/.config/nats/ca.crt"
# Arkham signs with this CA; the example mints the guest files from it too.
docker cp "$certs_cid":/certs/ca.pem "$isolate/ca.pem"
printf '%s\n' "$real_seed" >"$home/.config/nats/user.nk"
chmod 600 "$home/.config/nats/user.nk"
printf 'discovered\n' >"$home/.config/nats/context.txt"
cat >"$home/.config/nats/context/discovered.json" <<EOF
{
  "description": "integration discovery",
  "url": "tls://nats:4222",
  "nkey": "${home}/.config/nats/user.nk",
  "ca": "${home}/.config/nats/ca.crt"
}
EOF

# The example starts from the decoy table arkham serves, so the guest tree it
# writes and arkham's own preparation hand out the same decoys.
arkham_cid=$($compose ps -q arkham)
arkham_cid=${arkham_cid%%$'\n'*}
if [ -z "$arkham_cid" ]; then
  fail "arkham container is absent"
fi
tables=(sandboxes/0/decoys.toml sandboxes/0/projects/0/decoys.toml)
for relative in "${tables[@]}"; do
  table=/var/lib/arkham-state/$relative
  session_table=$isolate/session/$relative
  mkdir -p "$(dirname "$session_table")"
  for _ in $(seq 1 30); do
    if docker cp "$arkham_cid:$table" "$session_table"; then
      break
    fi
    sleep 1
  done
  if [ ! -f "$session_table" ]; then
    fail "arkham kept no decoy table at $relative"
  fi
done

echo "=== nats discovery: host session preparation ==="
env -u ARKHAM_CONFIG -u KUBECONFIG -u TALOSCONFIG \
  HOME="$home" \
  XDG_CONFIG_HOME="$isolate/xdg-config" \
  XDG_STATE_HOME="$isolate/xdg-state" \
  XDG_DATA_HOME="$isolate/xdg-data" \
  GIT_CONFIG_GLOBAL=/dev/null \
  GIT_CONFIG_SYSTEM=/dev/null \
  target/debug/examples/prepare-session "$isolate/workspace" "$isolate/session" "$isolate/ca.pem"

plan_file=$isolate/session/plan.json
if [ ! -f "$plan_file" ]; then
  fail "host preparation did not produce a launch plan"
fi
for relative in "${tables[@]}"; do
  if grep -F -q -- "$real_seed" "$isolate/session/$relative"; then
    fail "the decoy table $relative holds the real nkey"
  fi
done

dest=target/integration/nats-discovery
# The guest directory is bind-mounted into the client: clear contents, not the mount.
find "$dest/guest" -mindepth 1 -delete
python3 integration/copy-nats-plan.py "$plan_file" "$home/.config/nats" "$dest/guest"
[ -f "$dest/guest/context.txt" ] || fail "discovery did not mount a nats context into the guest"
if grep -R -F -q -- "$real_seed" "$dest/guest"; then
  fail "discovered guest tree contains the real nkey"
fi

for relative in "${tables[@]}"; do
  docker cp "$isolate/session/$relative" "$arkham_cid:/var/lib/arkham-state/$relative"
done
# Restart arkham so its own preparation derives the grant from the discovery
# home; --no-deps leaves certs alone.
$compose up -d --no-deps --force-recreate arkham
