#!/usr/bin/env bash
# Build all deployment artifacts into docker/dist/:
#   ratls-node.tar            combined node image (docker save format)
#   MeasurementRegistry.json  deployable contract artifact (ABI + bytecode)
#   contract-deploy.json      the contract deployment payload (bytecode
#                             with the ABI-encoded constructor argument
#                             appended), annotated for review; the
#                             operator signs and broadcasts it with
#                             their own wallet
#   start-*.sh                paired start scripts, copied into docker/dist
#   .env                      the configuration this build used
#
# No build step uses a private key. Contract deployment and
# contract setup are unsigned payloads in these JSON artifacts;
# signing and broadcasting them is the operator's step, with the
# operator's own wallet.
#
# This build does not sign the manifest and produces no
# measurement: the contract parameters in .env are placeholders
# until the contract is deployed. Signing, the measurement and
# the final image are produced by docker/finalize.sh, which reruns
# this script with FINALIZE=1 once the real contract address, RPC
# endpoint and chain id are written into .env. Only a FINALIZE=1
# run additionally produces:
#   measurements.json         the node's one MRENCLAVE
#   *.manifest.sgx, *.sig     signed SGX manifest used for the measurement
#   enclave-key.pem           enclave signing key generated on first
#                             finalize (production: replace with your
#                             own key and finalize again)
#   contract-calls.json       the ordered contract setup calls
#                             (register the measurement, then write
#                             the deployment configuration), annotated
#                             for review, for the operator to sign
#                             and broadcast in order; produced only
#                             when the finalize was given a real
#                             contract address, never for the
#                             placeholder address
#
# Builds run through buildah with chroot isolation and the vfs
# storage driver, so they work in environments where a Docker
# daemon cannot create containers; the resulting images are
# standard Docker images. With a working Docker daemon,
# `docker buildx build` over the same Dockerfile works too.
#
# Deployment configuration is baked into the manifest at build
# time. Values come from .env in the repository root when it
# exists (an example with unsafe local values is committed), or
# from the environment:
#   CONTRACT_ADDR   registry contract address (deploy the contract first)
#   REGISTRY_RPC    chain RPC endpoint written into the manifest
#   CHAIN_ID        chain id
#   GOOGLE_IDS/APPLE_IDS  accepted OAuth audiences (comma-separated)
#
# The per-node values are not build inputs: NODE_ID and
# RAFT_ADV (or RATLS_NODE_ID and RATLS_RAFT_ADV directly) are
# supplied in the container's environment at start time and
# reach the node through the manifest's passthrough variables,
# so one built image serves every node of a deployment with a
# single measurement.
#
# One command from a fresh clone:  bash docker/build.sh
# The output directory docker/dist is self-contained: the image
# tar, the start-node.sh script that runs it, the deployable
# contract artifact, measurements.json, and a copy of .env.
set -euo pipefail
cd "$(dirname "$0")/.."
DIST=docker/dist
mkdir -p "$DIST"
B="buildah --storage-driver vfs"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

CONTRACT_ADDR=${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}
REGISTRY_RPC=${REGISTRY_RPC:-http://127.0.0.1:8545}
CHAIN_ID=${CHAIN_ID:-31337}

SECRET_FLAGS=()
if [ "${FINALIZE:-0}" = "1" ]; then
  if [ ! -f "$DIST/enclave-key.pem" ]; then
    openssl genrsa -3 -out "$DIST/enclave-key.pem" 3072 2>/dev/null
    echo "generated $DIST/enclave-key.pem"
  fi
  mkdir -p "$DIST/secrets"
  cp "$DIST/enclave-key.pem" "$DIST/secrets/enclave_key"
  SECRET_FLAGS=(--secret id=enclave_key,src="$DIST/secrets/enclave_key")
fi
ARGS=(--build-arg CONTRACT_ADDR="$CONTRACT_ADDR"
      --build-arg REGISTRY_RPC="$REGISTRY_RPC"
      --build-arg CHAIN_ID="$CHAIN_ID"
      --build-arg GOOGLE_IDS="${GOOGLE_IDS:-}"
      --build-arg APPLE_IDS="${APPLE_IDS:-}"
      --build-arg TCB_POLICY="${TCB_POLICY:-}"
      --build-arg COLLATERAL_URL="${COLLATERAL_URL:-}"
      --build-arg GOOGLE_JWKS_URL="${GOOGLE_JWKS_URL:-}"
      --build-arg APPLE_JWKS_URL="${APPLE_JWKS_URL:-}"
      --build-arg NTP_SERVERS="${NTP_SERVERS:-}"
      --build-arg PLUGIN_SHA256="${PLUGIN_SHA256:-}"
      --build-arg PLUGIN_DEPS="${PLUGIN_DEPS:-}"
      --build-arg INITIAL_CONFIG_VERSION="${INITIAL_CONFIG_VERSION:-0}")

# Vendor the Go modules and stage the host CA bundle so the image
# build needs no module downloads and can verify TLS through the
# host's egress proxy. Both are removed again when the build ends.
GO_BIN=$(command -v go || echo "$HOME/workspace/envs/go/bin/go")
"$GO_BIN" mod vendor
mkdir -p docker/.ca
cp /etc/ssl/certs/ca-certificates.crt docker/.ca/ca-certificates.crt
trap 'rm -rf vendor docker/.ca' EXIT

# Contract dependencies are build-time only and never enter the
# repository; install them on a fresh clone, then compile.
(cd contracts && { [ -d node_modules ] || npm install --no-audit --no-fund; } && npx hardhat compile)
cp contracts/artifacts/contracts/MeasurementRegistry.sol/MeasurementRegistry.json \
   "$DIST/MeasurementRegistry.json"

# Render the contract deployment payload from the compiled
# artifact, inside the build like every other generated artifact.
$B bud --isolation chroot --network host -f docker/Dockerfile \
  --target deploy-out "${ARGS[@]}" -t ratls-deploy:tmp .
cid=$($B from ratls-deploy:tmp)
mnt=$($B mount "$cid")
cp "$mnt/contract-deploy.json" "$DIST/contract-deploy.json"
$B umount "$cid" || true
$B rm "$cid" || true

$B bud --isolation chroot --network host -f docker/Dockerfile \
  "${SECRET_FLAGS[@]}" \
  --target node "${ARGS[@]}" -t ratls-node:latest .
# Gate the node image on its packaged business library set and
# its entrypoint binary: in a stage derived from the node image
# itself (its own loader and system libraries), simulate the
# gateway's load of the library, audit the library's dependency
# closure against the rendered manifest's trusted files, and
# audit the dependency closure of ratls-node the same way. If
# the packaged set cannot be loaded, or a dependency resolves
# outside the trusted files, this step fails and aborts the
# build with the specific reason.
$B bud --isolation chroot --network host -f docker/Dockerfile \
  --target node-loadcheck "${ARGS[@]}" -t ratls-node-loadcheck:tmp .
echo "plugin load check passed: the packaged business library set loads and its dependency closure is in the manifest trusted files"
echo "binary checks passed: the dependency closure of ratls-node is in the manifest trusted files"
rm -f "$DIST/ratls-node.tar"
$B push ratls-node:latest "docker-archive:$DIST/ratls-node.tar:ratls-node:latest"

if [ "${FINALIZE:-0}" = "1" ]; then
  $B bud --isolation chroot --network host -f docker/Dockerfile \
    "${SECRET_FLAGS[@]}" \
    --target artifacts "${ARGS[@]}" -t ratls-artifacts:tmp .
  cid=$($B from ratls-artifacts:tmp)
  mnt=$($B mount "$cid")
  cp "$mnt/measurements.json" "$DIST/measurements.json"
  cp "$mnt/"*.manifest.sgx "$mnt/"*.sig "$DIST/"
  cp "$mnt/MeasurementRegistry.json" "$DIST/MeasurementRegistry.json"
  # The setup calls exist only when this finalize was given a
  # real contract address; remove any stale file so the dist
  # never carries calls for a contract this run did not finalize.
  rm -f "$DIST/contract-calls.json"
  if [ -f "$mnt/contract-calls.json" ]; then
    cp "$mnt/contract-calls.json" "$DIST/contract-calls.json"
  fi
  $B umount "$cid" || true
  $B rm "$cid" || true
fi

cp docker/start-node.sh docker/start-node-direct.sh "$DIST/"
chmod +x "$DIST/"start-*.sh
[ -f .env ] && cp .env "$DIST/.env"

if [ "${FINALIZE:-0}" = "1" ]; then
  echo "=== measurement ==="
  cat "$DIST/measurements.json"
fi
echo "=== dist ==="
ls -la "$DIST"
