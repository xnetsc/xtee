#!/bin/sh
# Database service entrypoint.
# The start script chooses the mode through RATLS_MODE:
#   sgx (default)  gramine-sgx, requires SGX hardware and the
#                  signed manifest baked in by the finalize step
#   direct         gramine-direct test mode, entered only through
#                  the start-db-direct.sh script; for development
#                  testing, with no SGX protection of any kind
set -e
cd /app
if [ "${RATLS_MODE:-sgx}" = "direct" ]; then
  echo "ratls-db: DIRECT test mode (no SGX protection)"
  DIRECT=1 DATA_KEY_MODE=plain gramine-manifest \
    -Dnode_id="${NODE_ID:-db1}" -Dhttp_adv="${HTTP_ADV:-localhost:4001}" \
    -Draft_adv="${RAFT_ADV:-localhost:4002}" \
    -Dregistry_rpc="${REGISTRY_RPC:-http://127.0.0.1:8545}" \
    -Dcontract_addr="${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}" \
    -Dchain_id="${CHAIN_ID:-31337}" \
    -Dtcb_policy="${TCB_POLICY:-}" -Dcollateral_url="${COLLATERAL_URL:-}" \
    -Dntp_servers="${NTP_SERVERS:-}" \
    -Darch_libdir=/lib/x86_64-linux-gnu \
    /app/rqlited.manifest.template /app/rqlited.direct.manifest
  exec gramine-direct /app/rqlited.direct.manifest
fi
if [ ! -e /dev/sgx_enclave ]; then
  echo "ratls-db: /dev/sgx_enclave is not present; SGX mode requires SGX hardware (for testing without it, use start-db-direct.sh)" >&2
  exit 1
fi
if [ ! -f /app/rqlited.manifest.sgx ]; then
  echo "ratls-db: /app/rqlited.manifest.sgx is missing; this is an unfinalized image, run docker/finalize.sh to produce the finalized one" >&2
  exit 1
fi
exec gramine-sgx rqlited
