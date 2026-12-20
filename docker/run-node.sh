#!/bin/bash
# Combined node entrypoint.
# The start script chooses the mode through RATLS_MODE:
#   sgx (default)  gramine-sgx, requires SGX hardware and the
#                  signed manifest baked in by the finalize step
#   direct         gramine-direct test mode, entered only through
#                  the start-node-direct.sh script; for development
#                  testing, with no SGX protection of any kind
set -e
cd /app
# Per-node addressing: the manifest declares RATLS_RAFT_ADV as
# a passthrough environment variable, so the value comes from
# the container's environment at start time and never enters
# the signed manifest. RAFT_ADV is accepted as the
# operator-facing name for the same value. The node ID is not
# an input: the node resolves it from its own data directory.
RATLS_RAFT_ADV="${RATLS_RAFT_ADV:-${RAFT_ADV:-}}"
export RATLS_RAFT_ADV
# The manifest mounts a dedicated directory of the data
# volume at the system CA location (the node's merged CA
# bundle lives there; see the manifest's CA layout note). The
# backing directory must exist before the loader starts, in
# both modes.
mkdir -p /data/ca
if [ "${RATLS_MODE:-sgx}" = "direct" ]; then
  echo "ratls-node: DIRECT test mode (no SGX protection)"
  PLUGIN_FILE="${PLUGIN:-/app/business.so}"
  # The trusted files are the exact set generated at build time
  # (docker/gen-trusted-files.py) and packaged into the image;
  # the direct manifest trusts the same set as the SGX one.
  TRUSTED_FILES=$(cat /app/trusted-files.txt)
  PLUGIN_DEPS=$(for f in /app/*.so; do
    [ -e "$f" ] || continue
    [ "$f" = "$PLUGIN_FILE" ] && continue
    printf '%s,' "$(basename "$f")"
  done)
  DIRECT=1 DATA_KEY_MODE=plain gramine-manifest \
    -Dregistry_rpc="${REGISTRY_RPC:-http://127.0.0.1:8545}" \
    -Dcontract_addr="${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}" \
    -Dchain_id="${CHAIN_ID:-31337}" \
    -Dgoogle_ids="${GOOGLE_IDS:-}" -Dapple_ids="${APPLE_IDS:-}" \
    -Dgoogle_jwks_url="${GOOGLE_JWKS_URL:-}" -Dapple_jwks_url="${APPLE_JWKS_URL:-}" \
    -Ddemo_ids="${DEMO_IDS:-}" -Ddemo_jwks_url="${DEMO_JWKS_URL:-}" -Ddemo_issuer="${DEMO_ISSUER:-}" \
    -Dtcb_policy="${TCB_POLICY:-}" -Dcollateral_url="${COLLATERAL_URL:-}" \
    -Dpccs_url="${PCCS_URL:-}" \
    -Dntp_servers="${NTP_SERVERS:-}" \
    -Dnodes="${NODES:-}" \
    -Dplugin="$PLUGIN_FILE" \
    -Dplugin_deps="$PLUGIN_DEPS" -Dplugin_mechanism="${RATLS_HOST_PLUGIN_MECHANISM:-capi}" \
    -Dtrusted_files="$TRUSTED_FILES" \
    -Darch_libdir=/lib/x86_64-linux-gnu \
    /app/node.manifest.template /app/node.direct.manifest
  exec gramine-direct /app/node.direct
fi
if [ ! -e /dev/sgx_enclave ]; then
  echo "ratls-node: /dev/sgx_enclave is not present; SGX mode requires SGX hardware (for testing without it, use start-node-direct.sh)" >&2
  exit 1
fi
if [ ! -f /app/node.manifest.sgx ]; then
  echo "ratls-node: /app/node.manifest.sgx is missing; this is an unfinalized image, run docker/finalize.sh to produce the finalized one" >&2
  exit 1
fi
# The AESM service ships inside this image and runs in this
# container, outside the enclave: the enclave loader reaches
# it through its socket. The entrypoint starts it before the
# node and supervises both for the container's lifetime; no
# host AESM service is involved.
AESM_DIR=/opt/intel/sgx-aesm-service/aesm
if [ ! -x "$AESM_DIR/aesm_service" ]; then
  echo "ratls-node: $AESM_DIR/aesm_service is missing; the image does not carry the AESM service" >&2
  exit 1
fi

# The QCNL configuration names the PCCS URL the quote
# provider fetches the PCK certificate chain from, and the
# AESM service reads it only when it starts: changing the
# endpoint means rewriting these files and restarting the
# service. The value in force comes from three sources, in
# order: the Intel PCS endpoint baked into the image's files
# at build time; the deployment's initial PCCS_URL, rendered
# in below before the service first starts; and the contract's
# PCCS URL entry, which the node publishes over the /qcnl
# control channel once adopted and the watcher below applies
# for the rest of the container's life.
QCNL_CONF=/etc/sgx_default_qcnl.conf
QPL_CONF=/etc/sgx_default_qpl.conf
# The value the Dockerfile bakes into both files; the three
# must agree (see DefaultPCCSURL in internal/ratlsboot).
DEFAULT_PCCS_URL="https://api.trustedservices.intel.com/sgx/certification/v4/"
PCCS_APPLIED="${PCCS_URL:-$DEFAULT_PCCS_URL}"
QCNL_DIR=/qcnl
QCNL_REQUEST="$QCNL_DIR/pccs_url"
QCNL_APPLIED="$QCNL_DIR/pccs_url.applied"
AESM_PID_FILE="$QCNL_DIR/.aesm-pid"

render_qcnl() {
  _esc=$(printf '%s' "$1" | sed 's/[&|\\]/\\&/g')
  sed -i -E "s|\"pccs_url\": \"[^\"]*\"|\"pccs_url\": \"$_esc\"|" "$QCNL_CONF" "$QPL_CONF"
}

start_aesm() {
  NAME=aesm_service AESM_PATH="$AESM_DIR" LD_LIBRARY_PATH="$AESM_DIR" \
    "$AESM_DIR/aesm_service" &
  AESM_PID=$!
  printf '%s\n' "$AESM_PID" > "$AESM_PID_FILE"
  waited=0
  while [ ! -S /var/run/aesmd/aesm.socket ]; do
    waited=$((waited + 1))
    if [ "$waited" -gt 30 ]; then
      echo "ratls-node: the AESM service did not create /var/run/aesmd/aesm.socket within 30 seconds" >&2
      return 1
    fi
    sleep 1
  done
}

stop_aesm() {
  _pid=""
  if [ -f "$AESM_PID_FILE" ]; then
    _pid=$(cat "$AESM_PID_FILE" 2>/dev/null || true)
  fi
  if [ -n "$_pid" ]; then
    kill "$_pid" 2>/dev/null || true
    wait "$_pid" 2>/dev/null || true
  fi
  rm -f /var/run/aesmd/aesm.socket
}

# pccs_watcher applies the PCCS URLs the node publishes: on a
# change it rewrites the QCNL configuration, restarts the AESM
# service, and only then records the value in the applied
# marker the node waits on. The marker is seeded with the
# value the service was first started with, so a publish of
# that same value is confirmed without a restart.
pccs_watcher() {
  set +e
  printf '%s\n' "$PCCS_APPLIED" > "$QCNL_APPLIED"
  while :; do
    if [ -f "$QCNL_REQUEST" ]; then
      _want=$(head -n 1 "$QCNL_REQUEST" | tr -d ' \t\r\n')
      if [ -n "$_want" ] && [ "$_want" != "$PCCS_APPLIED" ]; then
        echo "ratls-node: applying the PCCS URL the node published ($_want): rewriting the QCNL configuration and restarting the AESM service"
        render_qcnl "$_want"
        stop_aesm
        if start_aesm; then
          PCCS_APPLIED="$_want"
          printf '%s\n' "$PCCS_APPLIED" > "$QCNL_APPLIED"
          echo "ratls-node: the AESM service is back on the published PCCS URL ($_want)"
        else
          echo "ratls-node: the AESM service did not come back after the PCCS URL change; the published value stays unapplied and the watcher retries" >&2
        fi
      fi
    fi
    sleep 1
  done
}

mkdir -p /var/run/aesmd /var/opt/aesmd "$QCNL_DIR"
"$AESM_DIR/linksgx.sh" >/dev/null 2>&1 || true
if [ -n "${PCCS_URL:-}" ]; then
  render_qcnl "$PCCS_URL"
fi
if ! start_aesm; then
  exit 1
fi
pccs_watcher &
WATCH_PID=$!
gramine-sgx node &
NODE_PID=$!
trap 'kill "$NODE_PID" "$WATCH_PID" 2>/dev/null; stop_aesm; exit 143' TERM INT
NODE_STATUS=0
wait "$NODE_PID" || NODE_STATUS=$?
kill "$WATCH_PID" 2>/dev/null || true
stop_aesm
exit "$NODE_STATUS"
