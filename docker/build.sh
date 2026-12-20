#!/usr/bin/env bash
# Build all deployment artifacts into docker/dist/:
#   $PROGRAM.tar              combined node image (docker save format)
#   $PROGRAM.tar.sha256       checksum of the image file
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
# This build signs nothing and produces no measurement. The
# node image is the framework shell alone (the preparation
# entry, the start logic, the templates, the generator): the
# program set is supplied inside the container instance and
# rendered and signed there, so the measurement follows the
# prepared product of the instance and is read back from its
# state volume once it runs (see docker/start-node.sh and the
# README). What this build produces besides the image is the
# payload set the build compiled (dist/payload/: the main
# program, the business library and the dependency libraries
# PLUGIN_DEPS names), the operator tools, and the contract
# artifacts. The enclave signing key is the operator's: it is
# mounted into the instance at start time and never enters
# this build.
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
# Deployment configuration is not baked into anything at
# build time: it reaches the instance in its environment at
# start time and the entry renders with it there. Values come
# from .env in the repository root when it exists (an example
# with unsafe local values is committed), or from the
# environment; build.sh copies .env into dist, and
# start-node.sh passes the values on to the container:
#   CONTRACT_ADDR   registry contract address (deploy the contract first)
#   REGISTRY_RPC    chain RPC endpoint written into the manifest
#   CHAIN_ID        chain id
#   GOOGLE_IDS/APPLE_IDS  accepted OAuth audiences (comma-separated)
#   NODES           the deployment's node list, a JSON array of
#                   raft address strings; the operator's setup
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
# tar and its checksum, the payload set under payload/, the
# start-node.sh script that runs it, the deployable contract
# artifact and deployment payload, the deployment tools, and a
# copy of .env.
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

# No default values: the deployment parameters come from
# .env or the caller's environment, and a missing one fails
# the build, naming the parameter.
for _req in CONTRACT_ADDR REGISTRY_RPC CHAIN_ID INITIAL_CONFIG_VERSION \
    RATLS_HOST_PLUGIN_MECHANISM GRAMINE_RELEASE_REPO; do
  if [ -z "${!_req:-}" ]; then
    echo "build.sh: $_req is not set (in .env or the caller's environment); it is a parameter of the build and has no default" >&2
    exit 1
  fi
done
CONTRACT_ADDR=$CONTRACT_ADDR
REGISTRY_RPC=$REGISTRY_RPC
CHAIN_ID=$CHAIN_ID

# The payload set's designated main program and its business
# library are parameters of the deployment (PROGRAM and
# PLUGIN_FILE in .env): the packaging builds and stages the
# payload under those names, renders the manifest for that
# program, and names the artifacts after it. Neither has a
# default here: a build that does not name its main program
# has no designated main to render for, and fails by name.
if [ -z "${PROGRAM:-}" ]; then
  echo "error: PROGRAM is not set (in .env or the environment): it names the payload set's designated main program (the node program's file name inside the set)" >&2
  exit 1
fi
if [ -z "${PLUGIN_FILE:-}" ]; then
  echo "error: PLUGIN_FILE is not set (in .env or the environment): it names the business library's file name inside the payload set" >&2
  exit 1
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
RATLS_HOST_PLUGIN_MECHANISM=$RATLS_HOST_PLUGIN_MECHANISM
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
      --target "$target" "${ARGS[@]}" -t "$tag" --load .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile \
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
      --target "$target" "${ARGS[@]}" \
      --output "type=local,dest=$tmp" .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile \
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
GRAMINE_REPO=$GRAMINE_RELEASE_REPO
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

ARGS=(--build-arg PROGRAM="$PROGRAM"
      --build-arg PLUGIN_FILE="$PLUGIN_FILE"
      --build-arg INITIAL_CONFIG_VERSION="$INITIAL_CONFIG_VERSION"
      --build-arg RATLS_HOST_PLUGIN_MECHANISM="$RATLS_HOST_PLUGIN_MECHANISM"
      --build-arg RATLS_HOST_PLUGIN_SOURCE="${RATLS_HOST_PLUGIN_SOURCE:-}")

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

build_target node "$PROGRAM:latest"
if [ "$DRIVER" = docker ]; then
  docker save -o "$DIST/$PROGRAM.tar" "$PROGRAM:latest"
else
  rm -f "$DIST/$PROGRAM.tar"
  $B push "$PROGRAM:latest" "docker-archive:$DIST/$PROGRAM.tar:$PROGRAM:latest"
fi
(cd "$DIST" && sha256sum "$PROGRAM.tar" > "$PROGRAM.tar.sha256")

# The payload set this build produced, extracted for the flows
# that supply a set to an instance or a host: the main program,
# the business library, and the dependency libraries the
# configuration's PLUGIN_DEPS names (each must be one of the
# libraries the build resolved for the plugin, exactly as the
# packaged set was gated before).
stage=$(extract_stage payload-out ratls-payload:tmp)
rm -rf "$DIST/payload"
mkdir -p "$DIST/payload"
cp "$stage/$PROGRAM" "$stage/$PLUGIN_FILE" "$DIST/payload/"
if [ -n "${PLUGIN_DEPS:-}" ]; then
  for b in $(echo "$PLUGIN_DEPS" | tr ',' ' '); do
    if [ ! -e "$stage/deps/$b" ]; then
      echo "error: configured plugin dependency $b was not found among the business library's resolved dependencies; PLUGIN_DEPS may only name libraries the business library actually depends on" >&2
      rm -rf "$stage"
      exit 1
    fi
    cp "$stage/deps/$b" "$DIST/payload/$b"
  done
fi
chmod +x "$DIST/payload/$PROGRAM"
rm -rf "$stage"
echo "payload set extracted to $DIST/payload ($PROGRAM, $PLUGIN_FILE${PLUGIN_DEPS:+ , }$PLUGIN_DEPS)"

cp docker/start-node.sh docker/start-node-direct.sh "$DIST/"
cp deploy/kernel/update-kernel.sh "$DIST/"
chmod +x "$DIST/"start-*.sh "$DIST/update-kernel.sh"
[ -f .env ] && cp .env "$DIST/.env"

echo "=== dist ==="
ls -la "$DIST"
