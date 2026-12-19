#!/usr/bin/env bash
# Build all deployment artifacts into docker/dist/:
#   ratls-node.tar            combined node image (docker save format)
#   ratls-node.tar.sha256     checksum of the image file
#   MeasurementRegistry.json  deployable contract artifact (ABI + bytecode)
#   contract-deploy.json      the contract deployment payload (bytecode
#                             with the ABI-encoded constructor argument
#                             appended), annotated for review; the
#                             operator signs and broadcasts it with
#                             their own wallet, through contract-deploy
#   contract-deploy           the operator-side deployment tool binary
#   start-*.sh                paired start scripts, copied into docker/dist
#   update-kernel.sh          the host kernel step, copied from
#                             deploy/kernel/; start-node.sh runs it on
#                             the run machine's host before starting
#   .env                      the configuration this build used
#
# No build step uses a private key. Contract deployment and
# contract setup are unsigned payloads in these JSON artifacts;
# signing and broadcasting them is the operator's step, with the
# operator's own key, through the contract-deploy tool in this
# same directory.
#
# This build does not sign the manifest and produces no
# measurement: the contract parameters in .env are placeholders
# until the contract is deployed. Signing, the measurement and
# the final image are produced by docker/finalize.sh, which reruns
# this script with FINALIZE=1 once the real contract address, RPC
# endpoint and chain id are written into .env (the contract-deploy
# tool writes them there after a deployment). Only a FINALIZE=1
# run additionally produces:
#   measurements.json         the node's one MRENCLAVE
#   *.manifest.sgx, *.sig     signed SGX manifest used for the measurement
#   contract-calls.json       the ordered contract setup calls
#                             (register the measurement, then write
#                             the deployment configuration),
#                             annotated for review, for the operator
#                             to broadcast in order through
#                             contract-deploy; produced only when
#                             the finalize was given a real contract
#                             address, never for the placeholder
#   enclave-key.pem           enclave signing key generated on first
#                             finalize (production: replace with your
#                             own key and finalize again)
#
# The build is driven through Docker (docker buildx over the
# Dockerfile) when a Docker daemon answers; where none does but
# buildah is present, buildah runs the same stages with chroot
# isolation and the vfs storage driver. Either way the resulting
# images are standard Docker images. Everything else the build
# needs it arranges itself: the Go module tree is vendored and
# the contract is compiled inside the image build, and the
# patched Gramine tree is downloaded and checksum-verified
# below, so the build machine needs no Go or Node.js toolchain
# and no pre-fetched artifacts.
#
# Deployment configuration is baked into the manifest at build
# time. Values come from .env in the repository root when it
# exists (an example with unsafe local values is committed), or
# from the environment:
#   CONTRACT_ADDR   registry contract address (deploy the contract first)
#   REGISTRY_RPC    chain RPC endpoint written into the manifest
#   CHAIN_ID        chain id
#   GOOGLE_IDS/APPLE_IDS  accepted OAuth audiences (comma-separated)
#   NODES           the deployment's node list, a JSON array of
#                   raft address strings; the finalize run's setup
#                   calls write it into the contract as
#                   ratls.config.nodes, the one list every node
#                   reads and follows from the contract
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
# tar and its checksum, the start-node.sh script that runs it,
# the deployable contract artifact and deployment payload, the
# deployment tool, measurements.json, and a copy of .env.
set -euo pipefail
cd "$(dirname "$0")/.."
DIST=docker/dist
mkdir -p "$DIST"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

# The NODES value is a JSON list and is written in .env with
# its double quotes escaped (the template writes it that way,
# as it does for TCB_POLICY), because this file is sourced as
# shell: written bare, the quotes are consumed by the shell and
# the list is silently mangled before anything can parse it.
# Refuse that state by name instead of building on it.
if [ -n "${NODES:-}" ]; then
  case "$NODES" in
    *'"'*) ;;
    *)
      echo "error: the NODES value read from .env is not the JSON node list (no quoted address survived): $NODES" >&2
      echo "Write the value in .env with its double quotes escaped, as the template's NODES line shows." >&2
      exit 1
      ;;
  esac
fi

CONTRACT_ADDR=${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}
REGISTRY_RPC=${REGISTRY_RPC:-http://127.0.0.1:8545}
CHAIN_ID=${CHAIN_ID:-31337}

# The proof bundle inputs (Segment 55). The declared
# declassification list (DECLASSIFICATION) rides the packaging
# configuration (.env) like every other finalize input, and
# travels into the build verbatim. The business's own proof
# artifact, when BUSINESS_PROOF_FILE names one (a path
# relative to the repository root), is hashed here and only
# its hash travels into the build. The framework identity the
# bundle carries is this tree's commit. All of these are
# operator-side packaging inputs; the business author
# supplies nothing.
FRAMEWORK_COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown)
BUSINESS_PROOF_SHA256=""
if [ -n "${BUSINESS_PROOF_FILE:-}" ]; then
  if [ ! -f "$BUSINESS_PROOF_FILE" ]; then
    echo "error: BUSINESS_PROOF_FILE names $BUSINESS_PROOF_FILE, which does not exist" >&2
    exit 1
  fi
  BUSINESS_PROOF_SHA256=$(sha256sum "$BUSINESS_PROOF_FILE" | awk '{print $1}')
fi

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

# The image builder: Docker when a daemon answers (Docker is
# the one machine-level prerequisite of the build), buildah
# where no daemon does. Both drivers run the same Dockerfile
# stages and produce the same artifacts.
if docker info >/dev/null 2>&1; then
  DRIVER=docker
elif command -v buildah >/dev/null 2>&1; then
  DRIVER=buildah
  B="buildah --storage-driver vfs"
else
  echo "error: no image builder is available: this build needs Docker (see the README prerequisites) or buildah" >&2
  exit 1
fi
echo "image builder: $DRIVER"

if [ "$DRIVER" = buildah ]; then
  # buildah stages the layers it commits through the system
  # temp directory (TMPDIR, /var/tmp by default). Where that
  # directory is a small tmpfs, committing a large stage
  # fails with "no space left" even when the build's own
  # filesystem has room, so the buildah form stages through
  # a temp directory of the build's own, under the output
  # directory: that directory is outside the build context
  # (see .dockerignore), so the staging files cannot enter
  # a stage that copies the whole tree. The directory is
  # removed with the other staged inputs when the build
  # ends (see the trap below).
  mkdir -p "$DIST/.tmp"
  TMPDIR=$PWD/$DIST/.tmp
  export TMPDIR
fi

# build_target <stage> <tag>: build one Dockerfile stage into a
# tagged image. The build log goes to stderr in both drivers
# (buildx writes there itself; the buildah branch redirects),
# so no build output ever reaches this function's stdout.
build_target() {
  local target=$1 tag=$2
  if [ "$DRIVER" = docker ]; then
    docker buildx build --network host -f docker/Dockerfile \
      "${SECRET_FLAGS[@]}" \
      --target "$target" "${ARGS[@]}" -t "$tag" --load .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile \
      "${SECRET_FLAGS[@]}" \
      --target "$target" "${ARGS[@]}" -t "$tag" . >&2
  fi
}

# image_file <image> <path> <dest>: copy one file out of a built
# image into dest. Fails when the image does not carry the path.
image_file() {
  local image=$1 path=$2 dest=$3 cid mnt
  if [ "$DRIVER" = docker ]; then
    cid=$(docker create "$image" 2>/dev/null) || return 1
    if ! docker cp "$cid:$path" "$dest" >/dev/null 2>&1; then
      docker rm -f "$cid" >/dev/null 2>&1 || true
      return 1
    fi
    docker rm -f "$cid" >/dev/null 2>&1 || true
  else
    cid=$($B from "$image") || return 1
    mnt=$($B mount "$cid") || { $B rm "$cid" >/dev/null 2>&1 || true; return 1; }
    if [ -f "$mnt$path" ]; then
      cp "$mnt$path" "$dest"
    else
      $B umount "$cid" >/dev/null 2>&1 || true
      $B rm "$cid" >/dev/null 2>&1 || true
      return 1
    fi
    $B umount "$cid" >/dev/null 2>&1 || true
    $B rm "$cid" >/dev/null 2>&1 || true
  fi
}

# extract_stage <stage> <tag>: build one stage and materialise
# its root filesystem into a fresh temporary directory, whose
# path is printed. The caller copies what it needs out of it
# and removes it. The build log goes to stderr in both drivers
# (buildx writes there itself; the buildah branch redirects)
# and the buildah container cleanup is silenced (umount and rm
# echo the container id), so this function's stdout carries
# the path alone.
extract_stage() {
  local target=$1 tag=$2 tmp cid mnt
  tmp=$(mktemp -d)
  if [ "$DRIVER" = docker ]; then
    docker buildx build --network host -f docker/Dockerfile \
      "${SECRET_FLAGS[@]}" \
      --target "$target" "${ARGS[@]}" \
      --output "type=local,dest=$tmp" .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile \
      "${SECRET_FLAGS[@]}" \
      --target "$target" "${ARGS[@]}" -t "$tag" . >&2 || return 1
    cid=$($B from "$tag") || return 1
    mnt=$($B mount "$cid") || { $B rm "$cid" >/dev/null 2>&1 || true; return 1; }
    cp -a "$mnt/." "$tmp/"
    $B umount "$cid" >/dev/null 2>&1 || true
    $B rm "$cid" >/dev/null 2>&1 || true
  fi
  printf '%s\n' "$tmp"
}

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
# A fetched asset is kept in docker/.gramine-cache under its
# identity's name, together with its checksum file; a later
# build whose cache entry verifies against that checksum
# stages the cached copy and fetches nothing. A changed
# patch state computes a different asset name and misses
# the cache on its own.
# ---------------------------------------------------------------------------
GRAMINE_IDENTITY=$(sh gramine-patches/asset-identity.sh)
GRAMINE_TAG=$(printf '%s\n' "$GRAMINE_IDENTITY" | sed -n 's/^tag=//p')
GRAMINE_ASSET=$(printf '%s\n' "$GRAMINE_IDENTITY" | sed -n 's/^asset=//p')
GRAMINE_REPO=${GRAMINE_RELEASE_REPO:-xnetsc/xtee}
GRAMINE_URL="https://github.com/$GRAMINE_REPO/releases/download/$GRAMINE_TAG/$GRAMINE_ASSET"
GRAMINE_CACHE=docker/.gramine-cache
GRAMINE_TMP=$(mktemp -d)
GRAMINE_FROM_CACHE=0
if [ -f "$GRAMINE_CACHE/$GRAMINE_ASSET" ] && [ -f "$GRAMINE_CACHE/$GRAMINE_ASSET.sha256" ] \
   && (cd "$GRAMINE_CACHE" && sha256sum -c "$GRAMINE_ASSET.sha256" >/dev/null 2>&1); then
  cp "$GRAMINE_CACHE/$GRAMINE_ASSET" "$GRAMINE_CACHE/$GRAMINE_ASSET.sha256" "$GRAMINE_TMP/"
  GRAMINE_FROM_CACHE=1
  echo "patched Gramine: $GRAMINE_ASSET served from the local asset cache, checksum verified"
else
  if ! curl -fsSL -o "$GRAMINE_TMP/$GRAMINE_ASSET" "$GRAMINE_URL" \
     || ! curl -fsSL -o "$GRAMINE_TMP/$GRAMINE_ASSET.sha256" "$GRAMINE_URL.sha256"; then
    echo "error: the patched Gramine asset $GRAMINE_ASSET (release $GRAMINE_TAG) is not published in the $GRAMINE_REPO releases." >&2
    echo "This build never compiles Gramine. The gramine-release workflow publishes the asset when gramine-patches/ changes; publish it first, then rerun this build." >&2
    rm -rf "$GRAMINE_TMP"
    exit 1
  fi
fi
(cd "$GRAMINE_TMP" && sha256sum -c "$GRAMINE_ASSET.sha256")
if [ "$GRAMINE_FROM_CACHE" = "0" ]; then
  mkdir -p "$GRAMINE_CACHE"
  cp "$GRAMINE_TMP/$GRAMINE_ASSET" "$GRAMINE_TMP/$GRAMINE_ASSET.sha256" "$GRAMINE_CACHE/"
fi
rm -rf docker/.gramine
mkdir -p docker/.gramine
# The staged tree is a build input, consumed by content: its
# recorded file ownership is not part of the build, and
# restoring it also fails outright on filesystems that refuse
# ownership changes, so the extraction does not restore it.
# File modes are unaffected.
tar --no-same-owner -xzf "$GRAMINE_TMP/$GRAMINE_ASSET" -C docker/.gramine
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
      --build-arg PCCS_URL="${PCCS_URL:-}"
      --build-arg OIDC_SIGNING_ALG="${OIDC_SIGNING_ALG:-}"
      --build-arg GOOGLE_JWKS_URL="${GOOGLE_JWKS_URL:-}"
      --build-arg APPLE_JWKS_URL="${APPLE_JWKS_URL:-}"
      --build-arg DEMO_IDS="${DEMO_IDS:-}"
      --build-arg DEMO_JWKS_URL="${DEMO_JWKS_URL:-}"
      --build-arg DEMO_ISSUER="${DEMO_ISSUER:-}"
      --build-arg NTP_SERVERS="${NTP_SERVERS:-}"
      --build-arg PLUGIN_SHA256="${PLUGIN_SHA256:-}"
      --build-arg PLUGIN_DEPS="${PLUGIN_DEPS:-}"
      --build-arg NODES="${NODES:-}"
      --build-arg INITIAL_CONFIG_VERSION="${INITIAL_CONFIG_VERSION:-0}"
      --build-arg RATLS_HOST_PLUGIN_MECHANISM="$RATLS_HOST_PLUGIN_MECHANISM"
      --build-arg RATLS_HOST_PLUGIN_SOURCE="${RATLS_HOST_PLUGIN_SOURCE:-}"
      --build-arg DECLASSIFICATION="${DECLASSIFICATION:-}"
      --build-arg BUSINESS_PROOF_SHA256="$BUSINESS_PROOF_SHA256"
      --build-arg FRAMEWORK_COMMIT="$FRAMEWORK_COMMIT")

# Stage the host CA bundle so the image build can verify TLS
# through the host's egress proxy. The staged inputs (the CA
# bundle, the patched Gramine tree and the buildah temp
# directory) are removed again when the build ends.
mkdir -p docker/.ca
cp /etc/ssl/certs/ca-certificates.crt docker/.ca/ca-certificates.crt
trap 'rm -rf docker/.ca docker/.gramine docker/dist/.tmp' EXIT

# The contract artifact, the deployment payload and the
# deployment tool all come out of the image build; extract
# them into dist.
stage=$(extract_stage contracts-out ratls-contracts:tmp)
cp "$stage/MeasurementRegistry.json" "$DIST/MeasurementRegistry.json"
rm -rf "$stage"
stage=$(extract_stage deploy-out ratls-deploy:tmp)
cp "$stage/contract-deploy.json" "$DIST/contract-deploy.json"
rm -rf "$stage"
stage=$(extract_stage tools-out ratls-tools:tmp)
cp "$stage/contract-deploy" "$DIST/contract-deploy"
cp "$stage/contract-calls" "$DIST/contract-calls"
cp "$stage/ratls-softauth" "$DIST/ratls-softauth"
cp "$stage/e2e-jwks" "$DIST/e2e-jwks"
cp "$stage/e2e-appclient" "$DIST/e2e-appclient"
cp "$stage/demo-oauth" "$DIST/demo-oauth"
cp "$stage/demo-collateral" "$DIST/demo-collateral"
chmod +x "$DIST/contract-deploy" "$DIST/contract-calls" "$DIST/ratls-softauth" "$DIST/e2e-jwks" "$DIST/e2e-appclient" "$DIST/demo-oauth" "$DIST/demo-collateral"
rm -rf "$stage"

build_target node ratls-node:latest
if [ "${FINALIZE:-0}" = "1" ]; then
  # A finalize promises a signed node image, and the promise is
  # verified against the built image itself, never assumed from
  # the build having run: the node stage's signing step is a
  # no-op layer in an unsigned build (no key is mounted), and a
  # later finalize whose other inputs are unchanged can be
  # served that unsigned layer from the builder cache, because
  # the mounted key is not part of any cache key. Extract the
  # signed manifest back out of the image; its absence fails
  # the build here, before any artifact is taken from the
  # image. The artifacts block below additionally compares the
  # extracted manifest byte for byte with the one this run's
  # artifacts stage signed, so a stale signing fails too.
  SIGCHECK_TMP=$(mktemp -d)
  if ! image_file ratls-node:latest /app/node.manifest.sgx "$SIGCHECK_TMP/node.manifest.sgx"; then
    echo "error: the finalized node image does not contain /app/node.manifest.sgx: the manifest signing step did not run for this image (an unsigned build's cached layer was likely reused; the mounted signing key is not a cache input)." >&2
    echo "Clear the builder cache (docker buildx prune, or the buildah equivalent) and rerun the finalize; this check fails the build rather than let an unsigned image through." >&2
    rm -rf "$SIGCHECK_TMP"
    exit 1
  fi
  echo "finalized node image verified: /app/node.manifest.sgx is present in the image"
fi
# Gate the node image on its packaged business library set and
# its entrypoint binary: in a stage derived from the node image
# itself (its own loader and system libraries), simulate the
# gateway's load of the library, audit the library's dependency
# closure against the rendered manifest's trusted files, and
# audit the dependency closure of ratls-node the same way. If
# the packaged set cannot be loaded, or a dependency resolves
# outside the trusted files, this step fails and aborts the
# build with the specific reason.
build_target node-loadcheck ratls-node-loadcheck:tmp
echo "plugin load check passed: the packaged business library set loads and its dependency closure is in the manifest trusted files"
echo "binary checks passed: the dependency closure of ratls-node is in the manifest trusted files"
if [ "$DRIVER" = docker ]; then
  docker save -o "$DIST/ratls-node.tar" ratls-node:latest
else
  rm -f "$DIST/ratls-node.tar"
  $B push ratls-node:latest "docker-archive:$DIST/ratls-node.tar:ratls-node:latest"
fi
(cd "$DIST" && sha256sum ratls-node.tar > ratls-node.tar.sha256)

if [ "${FINALIZE:-0}" = "1" ]; then
  stage=$(extract_stage artifacts ratls-artifacts:tmp)
  cp "$stage/measurements.json" "$DIST/measurements.json"
  cp "$stage/"*.manifest.sgx "$stage/"*.sig "$DIST/"
  # The signed manifest inside the node image must be the one
  # this run's artifacts stage signed: the two are produced
  # from the same rendered manifest and the same key, so any
  # difference means the image carries a signing from another
  # state (see the cache hazard at the image check above).
  if ! cmp -s "$SIGCHECK_TMP/node.manifest.sgx" "$stage/"*.manifest.sgx; then
    echo "error: the signed manifest inside the node image differs from the one this finalize signed in its artifacts stage: the image carries a stale signing." >&2
    echo "Clear the builder cache (docker buildx prune, or the buildah equivalent) and rerun the finalize." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  # The proof bundle (Segment 55): the artifacts carry the
  # bundle this finalize generated, and the bundle inside the
  # node image must be that same bundle (the two stages
  # generate it from the same inputs, the same key and the
  # same measurement, so any difference is a stale layer).
  if [ ! -f "$stage/proof-bundle.json" ]; then
    echo "error: this finalize's artifacts carry no proof-bundle.json: the bundle generation step did not run in the artifacts stage." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  cp "$stage/proof-bundle.json" "$DIST/proof-bundle.json"
  if ! image_file ratls-node:latest /app/proof-bundle.json "$SIGCHECK_TMP/proof-bundle.json"; then
    echo "error: the finalized node image does not contain /app/proof-bundle.json: the bundle generation step did not run for this image." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  if ! cmp -s "$SIGCHECK_TMP/proof-bundle.json" "$stage/proof-bundle.json"; then
    echo "error: the proof bundle inside the node image differs from the one this finalize generated in its artifacts stage." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  rm -rf "$SIGCHECK_TMP"
  echo "finalized node image verified: its signed manifest matches this run's artifacts"
  echo "finalized node image verified: its proof bundle matches this run's artifacts"
  cp "$stage/MeasurementRegistry.json" "$DIST/MeasurementRegistry.json"
  # The setup calls exist only when this finalize was given a
  # real contract address; remove any stale file so the dist
  # never carries calls for a contract this run did not finalize.
  rm -f "$DIST/contract-calls.json"
  if [ -f "$stage/contract-calls.json" ]; then
    cp "$stage/contract-calls.json" "$DIST/contract-calls.json"
  fi
  rm -rf "$stage"
fi

cp docker/start-node.sh docker/start-node-direct.sh "$DIST/"
cp deploy/kernel/update-kernel.sh "$DIST/"
chmod +x "$DIST/"start-*.sh "$DIST/update-kernel.sh"
[ -f .env ] && cp .env "$DIST/.env"

if [ "${FINALIZE:-0}" = "1" ]; then
  echo "=== measurement ==="
  cat "$DIST/measurements.json"
fi
echo "=== dist ==="
ls -la "$DIST"
