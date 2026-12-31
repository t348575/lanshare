#!/bin/sh
set -eu

: "${MESH_AUTHKEY:?must be set}"
: "${LANSHARE_GATEWAY_TOKEN:?must be set}"
: "${LANSHARE_CONFIG_URL:?must be set}"
: "${LANSHARE_AUDIT_URL:?must be set}"
SOCKS_PORT="${MESH_SOCKS_PORT:-1055}"
RELOAD_PORT="${RELOAD_PORT:-8080}"
STATE_DIR="${MESH_STATE_DIR:-/var/lib/tailscale}"

wait_for() {
  for _ in $(seq 30); do
    "$@" && return 0
    sleep 1
  done
  echo "entrypoint: gave up waiting for: $*" >&2
  exit 1
}

# ---- mesh-specific: the only block in the repo that names a mesh client ----
SOCKET="$STATE_DIR/tailscaled.sock"
tailscaled --tun=userspace-networking \
           --socks5-server="127.0.0.1:$SOCKS_PORT" \
           --state=mem: \
           --statedir="$STATE_DIR" \
           --socket="$SOCKET" &
wait_for test -S "$SOCKET"
tailscale --socket="$SOCKET" up \
          --auth-key="$MESH_AUTHKEY" \
          ${MESH_TAGS:+"--advertise-tags=$MESH_TAGS"} \
          --hostname="${MESH_HOSTNAME:-lanshare-gw}" \
          --accept-routes=false \
          --accept-dns=true \
          --advertise-exit-node=false \
          --exit-node= \
          --ssh=false
unset MESH_AUTHKEY
wait_for nc -z 127.0.0.1 "$SOCKS_PORT"
tailscale --socket="$SOCKET" serve --bg --http="$RELOAD_PORT" "http://127.0.0.1:$RELOAD_PORT"
leave_mesh() {
  timeout 5 tailscale --socket="$SOCKET" logout || true
}
# -----------------------------------------------------------------------------

lanshare serve \
  --socks5 "127.0.0.1:$SOCKS_PORT" \
  --internal-listen "127.0.0.1:$RELOAD_PORT" \
  "$@" &
GATEWAY=$!
trap 'kill -TERM "$GATEWAY" 2>/dev/null || true' TERM INT
STATUS=0
while kill -0 "$GATEWAY" 2>/dev/null; do
  STATUS=0
  wait "$GATEWAY" || STATUS=$?
done
leave_mesh
exit "$STATUS"
