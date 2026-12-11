#!/usr/bin/env bash
# Build all deployment artifacts into docker/dist/:
#   ratls-db.tar              database service image (docker save format)
#   ratls-host.tar            framework host / HTTP service image
#   MeasurementRegistry.json  deployable contract artifact (ABI + bytecode)
#   start-*.sh                paired start scripts, copied into docker/dist
#   .env                      the configuration this build used
#
# This build does not sign the manifests and produces no
# measurements: the contract parameters in .env are placeholders
# until the contract is deployed. Signing, measurements and the
# final images are produced by docker/finalize.sh, which reruns
# this script with FINALIZE=1 once the real contract address, RPC
# endpoint and chain id are written into .env. Only a FINALIZE=1
# run additionally produces:
#   measurements.json         MRENCLAVE of both services
#   *.manifest.sgx, *.sig     signed SGX manifests used for the measurements
#   enclave-key.pem           enclave signing key generated on first
#                             finalize (production: replace with your
#                             own key and finalize again)
#
# Builds run through buildah with chroot isolation and the vfs
# storage driver, so they work in environments where a Docker
# daemon cannot create containers; the resulting images are
# standard Docker images. With a working Docker daemon,
# `docker buildx build` over the same Dockerfile works too.
#
# Configuration is baked into the manifests at build time. Values
# come from .env in the repository root when it exists (an example
# with unsafe local values is committed), or from the environment:
#   CONTRACT_ADDR   registry contract address (deploy the contract first)
#   REGISTRY_RPC    chain RPC endpoint written into the manifests
#   CHAIN_ID        chain id
#   HTTP_ADV/RAFT_ADV  advertised addresses of the database service
#   DB_ADDRS        database nodes the host connects to (bare host:port)
#   GOOGLE_IDS/APPLE_IDS  accepted OAuth audiences (comma-separated)
#
# One command from a fresh clone:  bash docker/build.sh
# The output directory docker/dist is self-contained: image tars,
# the start-db.sh / start-host.sh scripts that run them, the
# deployable contract artifact, measurements.json, and a copy of
# .env.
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
      --build-arg HTTP_ADV="${HTTP_ADV:-ratls-db:4001}"
      --build-arg RAFT_ADV="${RAFT_ADV:-ratls-db:4002}"
      --build-arg DB_ADDRS="${DB_ADDRS:-ratls-db:4001}"
      --build-arg GOOGLE_IDS="${GOOGLE_IDS:-}"
      --build-arg APPLE_IDS="${APPLE_IDS:-}"
      --build-arg TCB_POLICY="${TCB_POLICY:-}"
      --build-arg COLLATERAL_URL="${COLLATERAL_URL:-}"
      --build-arg NTP_SERVERS="${NTP_SERVERS:-}"
      --build-arg PLUGIN_SHA256="${PLUGIN_SHA256:-}"
      --build-arg PLUGIN_DEPS="${PLUGIN_DEPS:-}")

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

$B bud --isolation chroot --network host -f docker/Dockerfile \
  "${SECRET_FLAGS[@]}" \
  --target db "${ARGS[@]}" -t ratls-db:latest .
# Gate the database image on its framework binary: in a stage
# derived from the database image itself, audit rqlited's
# dependency closure against the rendered database manifest's
# trusted files. A closure member that cannot be resolved, or
# resolves outside the trusted files, fails the build here with
# the audit's specific reason.
$B bud --isolation chroot --network host -f docker/Dockerfile \
  --target db-loadcheck "${ARGS[@]}" -t ratls-db-loadcheck:tmp .
echo "database binary check passed: the dependency closure of rqlited is in the database manifest trusted files"
$B bud --isolation chroot --network host -f docker/Dockerfile \
  "${SECRET_FLAGS[@]}" \
  --target host "${ARGS[@]}" -t ratls-host:latest .
# Gate the host image on its packaged business library set and
# its framework binary: in a stage derived from the host image
# itself (its own loader and system libraries), simulate the
# host's load of the library, audit the library's dependency
# closure against the rendered manifest's trusted files, and
# audit ratls-host's dependency closure the same way. If the
# packaged set cannot be loaded, or a dependency resolves
# outside the trusted files, this step fails and aborts the
# build with the specific reason.
$B bud --isolation chroot --network host -f docker/Dockerfile \
  --target host-loadcheck "${ARGS[@]}" -t ratls-host-loadcheck:tmp .
echo "plugin load check passed: the packaged business library set loads and its dependency closure is in the manifest trusted files"
echo "host binary check passed: the dependency closure of ratls-host is in the host manifest trusted files"
rm -f "$DIST/ratls-db.tar"
$B push ratls-db:latest "docker-archive:$DIST/ratls-db.tar:ratls-db:latest"
rm -f "$DIST/ratls-host.tar"
$B push ratls-host:latest "docker-archive:$DIST/ratls-host.tar:ratls-host:latest"

if [ "${FINALIZE:-0}" = "1" ]; then
  $B bud --isolation chroot --network host -f docker/Dockerfile \
    "${SECRET_FLAGS[@]}" \
    --target artifacts "${ARGS[@]}" -t ratls-artifacts:tmp .
  cid=$($B from ratls-artifacts:tmp)
  mnt=$($B mount "$cid")
  cp "$mnt/measurements.json" "$DIST/measurements.json"
  cp "$mnt/"*.manifest.sgx "$mnt/"*.sig "$DIST/"
  cp "$mnt/MeasurementRegistry.json" "$DIST/MeasurementRegistry.json"
  $B umount "$cid" || true
  $B rm "$cid" || true
fi

cp docker/start-db.sh docker/start-host.sh docker/start-all.sh \
   docker/start-db-direct.sh docker/start-host-direct.sh docker/start-all-direct.sh "$DIST/"
chmod +x "$DIST/"start-*.sh
[ -f .env ] && cp .env "$DIST/.env"

if [ "${FINALIZE:-0}" = "1" ]; then
  echo "=== measurements ==="
  cat "$DIST/measurements.json"
fi
echo "=== dist ==="
ls -la "$DIST"
