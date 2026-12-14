#!/bin/sh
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
    -Dtcb_policy="${TCB_POLICY:-}" -Dcollateral_url="${COLLATERAL_URL:-}" \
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
# it through its socket. Start it and wait for the socket
# before the node starts; no host AESM service is involved.
AESM_DIR=/opt/intel/sgx-aesm-service/aesm
if [ ! -x "$AESM_DIR/aesm_service" ]; then
  echo "ratls-node: $AESM_DIR/aesm_service is missing; the image does not carry the AESM service" >&2
  exit 1
fi
mkdir -p /var/run/aesmd /var/opt/aesmd
"$AESM_DIR/linksgx.sh" >/dev/null 2>&1 || true
NAME=aesm_service AESM_PATH="$AESM_DIR" LD_LIBRARY_PATH="$AESM_DIR" \
  "$AESM_DIR/aesm_service" &
waited=0
while [ ! -S /var/run/aesmd/aesm.socket ]; do
  waited=$((waited + 1))
  if [ "$waited" -gt 30 ]; then
    echo "ratls-node: the AESM service did not create /var/run/aesmd/aesm.socket within 30 seconds" >&2
    exit 1
  fi
  sleep 1
done
exec gramine-sgx node
