#!/usr/bin/env bash
# Finalize the deployment after the registry contract is deployed.
#
# The generic build (docker/build.sh) produces all artifacts in
# docker/dist with placeholder contract parameters. Once the
# contract is deployed (the contract-deploy tool in docker/dist
# does it and writes the deployed address, RPC endpoint and
# chain id back into .env), run this script:
#
#   bash docker/finalize.sh
#
# Parameters may still be passed to override .env values:
#
#   bash docker/finalize.sh --contract-addr 0x... --rpc https://... --chain-id 1
#
# It writes the parameters into .env and rebuilds with FINALIZE=1:
# only this run signs the manifest and produces the measurement, so
# every image and manifest in docker/dist is regenerated with the
# real contract address, RPC endpoint and chain id baked in, and
# measurements.json carries the final measurement. The run also
# produces docker/dist/contract-calls.json (the ordered setup calls
# that register the measurement and write the deployment
# configuration, for the contract-deploy tool to broadcast) and the
# delivery bundle docker/dist/ratls-node-bundle.tar.gz, the one
# file a run machine receives.
#
# Optional parameters mirror the .env keys: --google-ids,
# --apple-ids, --demo-ids, --demo-jwks-url, --demo-issuer,
# --plugin-sha256, --nodes. Any parameter not given
# keeps its current .env value.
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
    --google-ids)    set_env GOOGLE_IDS "$2"; shift 2 ;;
    --apple-ids)     set_env APPLE_IDS "$2"; shift 2 ;;
    --demo-ids)      set_env DEMO_IDS "$2"; shift 2 ;;
    --demo-jwks-url) set_env DEMO_JWKS_URL "$2"; shift 2 ;;
    --demo-issuer)   set_env DEMO_ISSUER "$2"; shift 2 ;;
    --plugin-sha256) set_env PLUGIN_SHA256 "$2"; shift 2 ;;
    --nodes)         set_env NODES "$(printf '%s' "$2" | sed 's/"/\\"/g')"; shift 2 ;;
    *) echo "finalize: unknown argument $1" >&2; exit 1 ;;
  esac
done

if ! grep -q '^CONTRACT_ADDR=0x' .env || grep -q '^CONTRACT_ADDR=0x0000000000000000000000000000000000000001$' .env; then
  echo "finalize: CONTRACT_ADDR in .env is still the placeholder." >&2
  echo "  Deploy the contract first (docker/dist/contract-deploy deploy writes" >&2
  echo "  the address back into .env), or pass it here:" >&2
  echo "  bash docker/finalize.sh --contract-addr 0x..." >&2
  exit 1
fi

FINALIZE=1 bash docker/build.sh
bash docker/release-proof.sh docker/dist/measurements.json

# Assemble the delivery bundle: the one file a run machine
# receives. It carries exactly the finalized image file and its
# checksum, the start script that runs it, the kernel step the
# start script runs on the host first, and the measurement
# record; no sources, no build scripts, nothing that refers
# back to this repository.
BUNDLE_STAGE=$(mktemp -d)
mkdir -p "$BUNDLE_STAGE/ratls-node-bundle"
cp docker/dist/ratls-node.tar \
   docker/dist/ratls-node.tar.sha256 \
   docker/dist/start-node.sh \
   docker/dist/update-kernel.sh \
   docker/dist/measurements.json \
   "$BUNDLE_STAGE/ratls-node-bundle/"
chmod +x "$BUNDLE_STAGE/ratls-node-bundle/start-node.sh" \
         "$BUNDLE_STAGE/ratls-node-bundle/update-kernel.sh"
tar -czf docker/dist/ratls-node-bundle.tar.gz -C "$BUNDLE_STAGE" ratls-node-bundle
rm -rf "$BUNDLE_STAGE"
(cd docker/dist && sha256sum ratls-node-bundle.tar.gz > ratls-node-bundle.tar.gz.sha256)

RPC=$(grep '^REGISTRY_RPC=' .env | tail -1 | cut -d= -f2-)
CHAIN=$(grep '^CHAIN_ID=' .env | tail -1 | cut -d= -f2-)

echo
echo "=== finalized ==="
echo "Artifacts in docker/dist are now built against the contract in .env."
echo "Final measurement:"
cat docker/dist/measurements.json
echo "Delivery bundle: docker/dist/ratls-node-bundle.tar.gz"
cat docker/dist/ratls-node-bundle.tar.gz.sha256
echo "Next: broadcast the setup calls with the deployment tool:"
echo "  docker/dist/contract-deploy apply --rpc $RPC --chain-id $CHAIN \\"
echo "      --calls docker/dist/contract-calls.json --key-file /path/to/owner-key"
echo "Then give each run machine the bundle and start its node from it:"
echo "  ./start-node.sh --raft-adv HOST:PORT --data-dir DIR"
