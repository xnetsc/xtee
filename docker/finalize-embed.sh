#!/usr/bin/env bash
# Finalize the embedded form's deployment after the registry
# contract is deployed.
#
# The generic build (docker/build-embed.sh) produces all
# artifacts in docker/dist-embed with placeholder contract
# parameters. Once the contract is deployed and its address
# and RPC endpoint are known, run this script:
#
#   bash docker/finalize-embed.sh
#
# Parameters may still be passed to override .env values:
#
#   bash docker/finalize-embed.sh --contract-addr 0x... --rpc https://...
#
# It writes the parameters into .env and rebuilds with
# FINALIZE=1: only this run signs the manifest and produces
# the measurement, so the image and manifest in
# docker/dist-embed are regenerated with the real contract
# address and RPC endpoint baked in, and measurements.json
# carries the final measurement. The run also produces the
# delivery bundle docker/dist-embed/ratls-embed-bundle.tar.gz,
# the one file a run machine receives. EMBED_DIST and
# EMBED_MECHANISM are honoured exactly as in
# docker/build-embed.sh.
#
# This form has no contract setup calls of its own: the
# measurement this finalize produces is registered in the
# contract through the same contract tooling the combined
# node's finalize produces its calls with, by the operator,
# as part of the deployment's overall setup.
set -euo pipefail
cd "$(dirname "$0")/.."
DIST=${EMBED_DIST:-docker/dist-embed}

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
    *) echo "finalize-embed: unknown argument $1" >&2; exit 1 ;;
  esac
done

FINALIZE=1 bash docker/build-embed.sh
bash docker/release-proof.sh "$DIST/measurements.json"

# Assemble the delivery bundle: the one file a run machine
# receives. It carries exactly the finalized image file and
# its checksum, the start script that runs it, the kernel
# step the start script runs on the host first, and the
# measurement record; no sources, no build scripts, nothing
# that refers back to this repository.
BUNDLE_STAGE=$(mktemp -d)
mkdir -p "$BUNDLE_STAGE/ratls-embed-bundle"
cp "$DIST/ratls-embed.tar" \
   "$DIST/ratls-embed.tar.sha256" \
   "$DIST/start-embed.sh" \
   "$DIST/update-kernel.sh" \
   "$DIST/measurements.json" \
   "$BUNDLE_STAGE/ratls-embed-bundle/"
chmod +x "$BUNDLE_STAGE/ratls-embed-bundle/start-embed.sh" \
         "$BUNDLE_STAGE/ratls-embed-bundle/update-kernel.sh"
tar -czf "$DIST/ratls-embed-bundle.tar.gz" -C "$BUNDLE_STAGE" ratls-embed-bundle
rm -rf "$BUNDLE_STAGE"
(cd "$DIST" && sha256sum ratls-embed-bundle.tar.gz > ratls-embed-bundle.tar.gz.sha256)

echo
echo "=== finalized ==="
echo "Artifacts in $DIST are now built against the contract in .env."
echo "Final measurement:"
cat "$DIST/measurements.json"
echo "Delivery bundle: $DIST/ratls-embed-bundle.tar.gz"
cat "$DIST/ratls-embed-bundle.tar.gz.sha256"
echo "Next: register the measurement in the contract (the deployment's"
echo "setup step), then give each run machine the bundle and start its"
echo "host program from it:"
echo "  ./start-embed.sh --data-dir DIR"
