#!/usr/bin/env bash
# Build all deployment artifacts into docker/dist/:
#   ratls-node.tar            combined node image (docker save format)
#   MeasurementRegistry.json  deployable contract artifact (ABI + bytecode)
#   start-*.sh                paired start scripts, copied into docker/dist
#   .env                      the configuration this build used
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
# The per-node value is not a build input: RAFT_ADV (or
# RATLS_RAFT_ADV directly) is supplied in the container's
# environment at start time and reaches the node through the
# manifest's passthrough variable, so one built image serves
# every node of a deployment with a single measurement. The
# node ID is not an input at all: each node resolves it from
# its own data directory.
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

# The plugin loading mechanism is declared once, by
# RATLS_HOST_PLUGIN_MECHANISM (default capi), and the one
# declaration drives both sides: this build produces the
# packaged business library in the named form, and the same
# value is rendered into the manifest, where the host reads
# it to choose its loader. The goplugin form additionally
# requires RATLS_HOST_PLUGIN_SOURCE to name the plugin
# project's source directory (relative to the repository
# root): the build compiles that project with the image
# builder's Go toolchain, the same one that builds the host,
# which is the toolchain plugin.Open's build-identity check
# requires. A directory's contents never select the
# mechanism: the source directory is consulted only after
# the declaration has named the goplugin mechanism.
RATLS_HOST_PLUGIN_MECHANISM=${RATLS_HOST_PLUGIN_MECHANISM:-capi}
case "$RATLS_HOST_PLUGIN_MECHANISM" in
  capi) ;;
  goplugin)
    if [ -z "${RATLS_HOST_PLUGIN_SOURCE:-}" ]; then
      echo "error: RATLS_HOST_PLUGIN_MECHANISM=goplugin requires RATLS_HOST_PLUGIN_SOURCE to name the plugin source directory" >&2
      exit 1
    fi
    if [ ! -d "$RATLS_HOST_PLUGIN_SOURCE" ]; then
      echo "error: plugin source directory $RATLS_HOST_PLUGIN_SOURCE (named by RATLS_HOST_PLUGIN_SOURCE) does not exist" >&2
      exit 1
    fi
    ;;
  *)
    echo "error: unknown RATLS_HOST_PLUGIN_MECHANISM \"$RATLS_HOST_PLUGIN_MECHANISM\" (accepted values: capi, goplugin)" >&2
    exit 1
    ;;
esac

# ---------------------------------------------------------------------------
# Patched Gramine: download the compiled tree published for
# this repository's patch state and stage it for the
# Dockerfile's gramine-base stage. The compiled Gramine is a
# GitHub Release asset of this repository, published by the
# gramine-release workflow whenever gramine-patches/ changes;
# its identity (release tag and asset name) is computed from
# the patch state alone by gramine-patches/asset-identity.sh
# (see gramine-patches/README.md). This build never compiles
# Gramine and contains no patch handling: if the asset for
# the current patch state is not published, the build stops
# here, naming the missing asset.
# ---------------------------------------------------------------------------
GRAMINE_IDENTITY=$(sh gramine-patches/asset-identity.sh)
GRAMINE_TAG=$(printf '%s\n' "$GRAMINE_IDENTITY" | sed -n 's/^tag=//p')
GRAMINE_ASSET=$(printf '%s\n' "$GRAMINE_IDENTITY" | sed -n 's/^asset=//p')
GRAMINE_REPO=${GRAMINE_RELEASE_REPO:-xnetsc/xtee}
GRAMINE_URL="https://github.com/$GRAMINE_REPO/releases/download/$GRAMINE_TAG/$GRAMINE_ASSET"
GRAMINE_TMP=$(mktemp -d)
if ! curl -fsSL -o "$GRAMINE_TMP/$GRAMINE_ASSET" "$GRAMINE_URL" \
   || ! curl -fsSL -o "$GRAMINE_TMP/$GRAMINE_ASSET.sha256" "$GRAMINE_URL.sha256"; then
  echo "error: the patched Gramine asset $GRAMINE_ASSET (release $GRAMINE_TAG) is not published in the $GRAMINE_REPO releases." >&2
  echo "This build never compiles Gramine. The gramine-release workflow publishes the asset when gramine-patches/ changes; publish it first, then rerun this build." >&2
  rm -rf "$GRAMINE_TMP"
  exit 1
fi
(cd "$GRAMINE_TMP" && sha256sum -c "$GRAMINE_ASSET.sha256")
rm -rf docker/.gramine
mkdir -p docker/.gramine
tar -xzf "$GRAMINE_TMP/$GRAMINE_ASSET" -C docker/.gramine
rm -rf "$GRAMINE_TMP"
echo "patched Gramine: staged release $GRAMINE_TAG ($GRAMINE_ASSET, checksum verified)"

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
      --build-arg RATLS_HOST_PLUGIN_MECHANISM="$RATLS_HOST_PLUGIN_MECHANISM"
      --build-arg RATLS_HOST_PLUGIN_SOURCE="${RATLS_HOST_PLUGIN_SOURCE:-}")

# Stage the Go module cache and the host CA bundle so the image
# build needs no module downloads and can verify TLS through the
# host's egress proxy. The staged inputs (the module cache, the
# CA bundle and the patched Gramine tree) are removed again when
# the build ends. The image build compiles in module mode from
# this cache, never from a vendor tree: a vendor tree build
# compiles the shared plugin contract package out of the vendor
# copy, and plugin.Open then refuses every Go plugin as built
# against a different version of that package (see the go-build
# stage of docker/Dockerfile).
GO_BIN=$(command -v go || echo "$HOME/workspace/envs/go/bin/go")
mkdir -p docker/.gomodcache
GOMODCACHE="$PWD/docker/.gomodcache" "$GO_BIN" mod download
mkdir -p docker/.ca
cp /etc/ssl/certs/ca-certificates.crt docker/.ca/ca-certificates.crt
trap 'rm -rf docker/.gomodcache docker/.ca docker/.gramine' EXIT

# Contract dependencies are build-time only and never enter the
# repository; install them on a fresh clone, then compile.
(cd contracts && { [ -d node_modules ] || npm install --no-audit --no-fund; } && npx hardhat compile)
cp contracts/artifacts/contracts/MeasurementRegistry.sol/MeasurementRegistry.json \
   "$DIST/MeasurementRegistry.json"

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
