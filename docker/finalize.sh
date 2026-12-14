#!/usr/bin/env bash
# Finalize the deployment after the registry contract is deployed.
#
# The generic build (docker/build.sh) produces all artifacts in
# docker/dist with placeholder contract parameters. Once the
# contract from docker/dist/MeasurementRegistry.json is deployed,
# run this script with the deployed contract's parameters:
#
#   bash docker/finalize.sh --contract-addr 0x... --rpc https://... --chain-id 1
#
# It writes the parameters into .env and rebuilds with FINALIZE=1:
# only this run signs the manifest and produces the measurement, so
# every image and manifest in docker/dist is regenerated with the
# real contract address, RPC endpoint and chain id baked in, and
# measurements.json carries the final measurement. The run also
# produces docker/dist/contract-calls.json: the ordered setup
# calls that register the measurement in the contract's node list
# and write the deployment configuration, annotated for review.
# Sign and broadcast those calls in order with the contract
# owner's key (no build step uses a private key), then start the
# node with the script in docker/dist:
#
#   ./start-node.sh     the combined node
#
# Optional parameters mirror the .env keys: --raft-adv,
# --google-ids, --apple-ids, --plugin-sha256. Any parameter not
# given keeps its current .env value.
set -euo pipefail
cd "$(dirname "$0")/.."

set_env() {
  local key="$1" value="$2"
  if grep -q "^${key}=" .env 2>/dev/null; then
    sed -i "s|^${key}=.*|${key}=${value}|" .env
  else
    echo "${key}=${value}" >> .env
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --contract-addr) set_env CONTRACT_ADDR "$2"; shift 2 ;;
    --rpc)           set_env REGISTRY_RPC "$2"; shift 2 ;;
    --chain-id)      set_env CHAIN_ID "$2"; shift 2 ;;
    --raft-adv)      set_env RAFT_ADV "$2"; shift 2 ;;
    --google-ids)    set_env GOOGLE_IDS "$2"; shift 2 ;;
    --apple-ids)     set_env APPLE_IDS "$2"; shift 2 ;;
    --plugin-sha256) set_env PLUGIN_SHA256 "$2"; shift 2 ;;
    *) echo "finalize: unknown argument $1" >&2; exit 1 ;;
  esac
done

if ! grep -q '^CONTRACT_ADDR=0x' .env || grep -q '^CONTRACT_ADDR=0x0000000000000000000000000000000000000001$' .env; then
  echo "finalize: CONTRACT_ADDR in .env is still the placeholder." >&2
  echo "  Deploy docker/dist/MeasurementRegistry.json first, then pass" >&2
  echo "  the deployed address: bash docker/finalize.sh --contract-addr 0x..." >&2
  exit 1
fi

FINALIZE=1 bash docker/build.sh

echo
echo "=== finalized ==="
echo "Artifacts in docker/dist are now built against the contract in .env."
echo "Final measurement:"
cat docker/dist/measurements.json
echo "Next: sign and broadcast the setup calls in docker/dist/contract-calls.json"
echo "in order, with the contract owner's key, then start the node from docker/dist:"
echo "  ./start-node.sh"
