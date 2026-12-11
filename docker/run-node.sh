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
if [ "${RATLS_MODE:-sgx}" = "direct" ]; then
  echo "ratls-node: DIRECT test mode (no SGX protection)"
  PLUGIN_FILE="${PLUGIN:-/app/business.so}"
  # Dependency libraries packaged next to the business library are
  # trusted files too; system libraries resolve at enclave paths.
  PLUGIN_TRUSTED=$(for f in /app/*.so; do
    [ -e "$f" ] || continue
    [ "$f" = "$PLUGIN_FILE" ] && continue
    printf '"file:%s",\n' "$f"
  done)
  PLUGIN_DEPS=$(for f in /app/*.so; do
    [ -e "$f" ] || continue
    [ "$f" = "$PLUGIN_FILE" ] && continue
    printf '%s,' "$(basename "$f")"
  done)
  DIRECT=1 DATA_KEY_MODE=plain gramine-manifest \
    -Dnode_id="${NODE_ID:-db1}" -Draft_adv="${RAFT_ADV:-localhost:4002}" \
    -Dregistry_rpc="${REGISTRY_RPC:-http://127.0.0.1:8545}" \
    -Dcontract_addr="${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}" \
    -Dchain_id="${CHAIN_ID:-31337}" \
    -Dgoogle_ids="${GOOGLE_IDS:-}" -Dapple_ids="${APPLE_IDS:-}" \
    -Dgoogle_jwks_url="${GOOGLE_JWKS_URL:-}" -Dapple_jwks_url="${APPLE_JWKS_URL:-}" \
    -Dtcb_policy="${TCB_POLICY:-}" -Dcollateral_url="${COLLATERAL_URL:-}" \
    -Dntp_servers="${NTP_SERVERS:-}" \
    -Dplugin="$PLUGIN_FILE" \
    -Dplugin_deps="$PLUGIN_DEPS" -Dplugin_trusted="$PLUGIN_TRUSTED" \
    -Darch_libdir=/lib/x86_64-linux-gnu \
    /app/node.manifest.template /app/node.direct.manifest
  exec gramine-direct /app/node.direct.manifest
fi
if [ ! -e /dev/sgx_enclave ]; then
  echo "ratls-node: /dev/sgx_enclave is not present; SGX mode requires SGX hardware (for testing without it, use start-node-direct.sh)" >&2
  exit 1
fi
if [ ! -f /app/node.manifest.sgx ]; then
  echo "ratls-node: /app/node.manifest.sgx is missing; this is an unfinalized image, run docker/finalize.sh to produce the finalized one" >&2
  exit 1
fi
exec gramine-sgx node
