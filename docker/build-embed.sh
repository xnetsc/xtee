#!/usr/bin/env bash
# Build the embedded form's deployment artifacts into
# docker/dist-embed/ (EMBED_DIST overrides the directory):
#   ratls-embed.tar           embedded-form image (docker save format)
#   ratls-embed.tar.sha256    checksum of the image file
#   start-*.sh                paired start scripts, copied in
#   update-kernel.sh          the host kernel step, copied from
#                             deploy/kernel/; start-embed.sh runs it
#                             on the run machine's host before starting
#   .env                      the configuration this build used
#
# This is the embedded form's own build. The combined node's
# docker/build.sh is a separate script for a separate form;
# neither drives the other.
#
# The build route is declared once, by EMBED_MECHANISM
# (default capi), and the one declaration drives both sides:
# this build produces the payload in the named form, staged
# in the image under the uniform names the manifest template
# names. On the dynamic routes (capi, goplugin) the payload
# is the pair: /app/embed-host and /app/ratls-embed.so beside
# it. On the import route the payload is the one host binary
# /app/embed-host alone: that host imports the framework
# package in its own source (examples/embed-host/importgo),
# so there is no library file, and the manifest renders
# with no library named.
#
# This build does not sign the manifest and produces no
# measurement: the contract parameters in .env are
# placeholders until the deployment's values are known.
# Signing, the measurement and the final image are produced
# by docker/finalize-embed.sh, which reruns this script with
# FINALIZE=1 once the real contract address and RPC endpoint
# are written into .env. Only a FINALIZE=1 run additionally
# produces:
#   measurements.json         this form's one MRENCLAVE
#   *.manifest.sgx, *.sig     signed SGX manifest used for the measurement
#   enclave-key.pem           enclave signing key generated on first
#                             finalize (production: replace with your
#                             own key and finalize again)
#
# The build is driven through Docker (docker buildx over the
# Dockerfile) when a Docker daemon answers; where none does
# but buildah is present, buildah runs the same stages with
# chroot isolation and the vfs storage driver. Either way the
# resulting images are standard Docker images. Everything
# else the build needs it arranges itself: the Go module tree
# is downloaded inside the image build, and the patched
# Gramine tree is downloaded and checksum-verified below, so
# the build machine needs no Go toolchain and no pre-fetched
# artifacts.
#
# Deployment configuration is baked into the manifest at
# build time. Values come from .env in the repository root
# when it exists, or from the environment:
#   CONTRACT_ADDR   registry contract address
#   REGISTRY_RPC    chain RPC endpoint written into the manifest
#
# One command from a fresh clone:  bash docker/build-embed.sh
set -euo pipefail
cd "$(dirname "$0")/.."
DIST=${EMBED_DIST:-docker/dist-embed}
mkdir -p "$DIST"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

CONTRACT_ADDR=${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}
REGISTRY_RPC=${REGISTRY_RPC:-http://127.0.0.1:8545}

# The build route is declared once, by EMBED_MECHANISM
# (default capi), and the one declaration drives both sides:
# this build produces the packaged payload in the named
# form, and the image's entrypoint and manifest are built
# around that same payload.
EMBED_MECHANISM=${EMBED_MECHANISM:-capi}
case "$EMBED_MECHANISM" in
  capi|goplugin|import) ;;
  *)
    echo "error: unknown EMBED_MECHANISM \"$EMBED_MECHANISM\" (accepted values: capi, goplugin, import)" >&2
    exit 1
    ;;
esac
echo "embedded form build route: $EMBED_MECHANISM"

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

# build_target <stage> <tag>: build one Dockerfile stage into
# a tagged image. The build log goes to stderr in both drivers
# (buildx writes there itself; the buildah branch redirects),
# so no build output ever reaches this function's stdout.
build_target() {
  local target=$1 tag=$2
  if [ "$DRIVER" = docker ]; then
    docker buildx build --network host -f docker/Dockerfile.embed \
      "${SECRET_FLAGS[@]}" \
      --target "$target" "${ARGS[@]}" -t "$tag" --load .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile.embed \
      "${SECRET_FLAGS[@]}" \
      --target "$target" "${ARGS[@]}" -t "$tag" . >&2
  fi
}

# image_file <image> <path> <dest>: copy one file out of a
# built image into dest. Fails when the image does not carry
# the path.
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
    docker buildx build --network host -f docker/Dockerfile.embed \
      "${SECRET_FLAGS[@]}" \
      --target "$target" "${ARGS[@]}" \
      --output "type=local,dest=$tmp" .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile.embed \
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
# The proof bundle inputs (Segment 55): the declared
# declassification list rides the packaging configuration
# (.env) verbatim; the business's own proof artifact, when
# BUSINESS_PROOF_FILE names one, is hashed here and only its
# hash travels into the build; the framework identity is this
# tree's commit. All operator-side packaging inputs.
FRAMEWORK_COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown)
BUSINESS_PROOF_SHA256=""
if [ -n "${BUSINESS_PROOF_FILE:-}" ]; then
  if [ ! -f "$BUSINESS_PROOF_FILE" ]; then
    echo "error: BUSINESS_PROOF_FILE names $BUSINESS_PROOF_FILE, which does not exist" >&2
    exit 1
  fi
  BUSINESS_PROOF_SHA256=$(sha256sum "$BUSINESS_PROOF_FILE" | awk '{print $1}')
fi
ARGS=(--build-arg CONTRACT_ADDR="$CONTRACT_ADDR"
      --build-arg REGISTRY_RPC="$REGISTRY_RPC"
      --build-arg EMBED_MECHANISM="$EMBED_MECHANISM"
      --build-arg DECLASSIFICATION="${DECLASSIFICATION:-}"
      --build-arg BUSINESS_PROOF_SHA256="$BUSINESS_PROOF_SHA256"
      --build-arg FRAMEWORK_COMMIT="$FRAMEWORK_COMMIT")

# Stage the host CA bundle so the image build can verify TLS
# through the host's egress proxy. The staged inputs (the CA
# bundle and the patched Gramine tree) are removed again when
# the build ends.
mkdir -p docker/.ca
cp /etc/ssl/certs/ca-certificates.crt docker/.ca/ca-certificates.crt
trap 'rm -rf docker/.ca docker/.gramine' EXIT

build_target embed ratls-embed:latest
if [ "${FINALIZE:-0}" = "1" ]; then
  # A finalize promises a signed image, and the promise is
  # verified against the built image itself, never assumed
  # from the build having run: the embed stage's signing step
  # is a no-op layer in an unsigned build (no key is mounted),
  # and a later finalize whose other inputs are unchanged can
  # be served that unsigned layer from the builder cache,
  # because the mounted key is not part of any cache key.
  # Extract the signed manifest back out of the image; its
  # absence fails the build here, before any artifact is
  # taken from the image. The artifacts block below
  # additionally compares the extracted manifest byte for byte
  # with the one this run's artifacts stage signed, so a
  # stale signing fails too.
  SIGCHECK_TMP=$(mktemp -d)
  if ! image_file ratls-embed:latest /app/embed.manifest.sgx "$SIGCHECK_TMP/embed.manifest.sgx"; then
    echo "error: the finalized embed image does not contain /app/embed.manifest.sgx: the manifest signing step did not run for this image (an unsigned build's cached layer was likely reused; the mounted signing key is not a cache input)." >&2
    echo "Clear the builder cache (docker buildx prune, or the buildah equivalent) and rerun the finalize; this check fails the build rather than let an unsigned image through." >&2
    rm -rf "$SIGCHECK_TMP"
    exit 1
  fi
  echo "finalized embed image verified: /app/embed.manifest.sgx is present in the image"
fi
if [ "$DRIVER" = docker ]; then
  docker save -o "$DIST/ratls-embed.tar" ratls-embed:latest
else
  rm -f "$DIST/ratls-embed.tar"
  $B push ratls-embed:latest "docker-archive:$DIST/ratls-embed.tar:ratls-embed:latest"
fi
(cd "$DIST" && sha256sum ratls-embed.tar > ratls-embed.tar.sha256)

if [ "${FINALIZE:-0}" = "1" ]; then
  stage=$(extract_stage artifacts ratls-embed-artifacts:tmp)
  cp "$stage/measurements.json" "$DIST/measurements.json"
  cp "$stage/"*.manifest.sgx "$stage/"*.sig "$DIST/"
  # The signed manifest inside the image must be the one this
  # run's artifacts stage signed: the two are produced from
  # the same rendered manifest and the same key, so any
  # difference means the image carries a signing from another
  # state (see the cache hazard at the image check above).
  if ! cmp -s "$SIGCHECK_TMP/embed.manifest.sgx" "$stage/"*.manifest.sgx; then
    echo "error: the signed manifest inside the image differs from the one this finalize signed in its artifacts stage: the image carries a stale signing." >&2
    echo "Clear the builder cache (docker buildx prune, or the buildah equivalent) and rerun the finalize." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  # The proof bundle (Segment 55): the artifacts carry the
  # bundle this finalize generated, and the bundle inside the
  # embed image must be that same bundle.
  if [ ! -f "$stage/proof-bundle.json" ]; then
    echo "error: this finalize's artifacts carry no proof-bundle.json: the bundle generation step did not run in the artifacts stage." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  cp "$stage/proof-bundle.json" "$DIST/proof-bundle.json"
  if ! image_file ratls-embed:latest /app/proof-bundle.json "$SIGCHECK_TMP/proof-bundle.json"; then
    echo "error: the finalized embed image does not contain /app/proof-bundle.json: the bundle generation step did not run for this image." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  if ! cmp -s "$SIGCHECK_TMP/proof-bundle.json" "$stage/proof-bundle.json"; then
    echo "error: the proof bundle inside the embed image differs from the one this finalize generated in its artifacts stage." >&2
    rm -rf "$SIGCHECK_TMP" "$stage"
    exit 1
  fi
  rm -rf "$SIGCHECK_TMP"
  echo "finalized embed image verified: its signed manifest matches this run's artifacts"
  echo "finalized embed image verified: its proof bundle matches this run's artifacts"
  rm -rf "$stage"
fi

cp docker/start-embed.sh docker/start-embed-direct.sh "$DIST/"
cp deploy/kernel/update-kernel.sh "$DIST/"
chmod +x "$DIST/"start-*.sh "$DIST/update-kernel.sh"
[ -f .env ] && cp .env "$DIST/.env"

if [ "${FINALIZE:-0}" = "1" ]; then
  echo "=== measurement ==="
  cat "$DIST/measurements.json"
fi
echo "=== dist ==="
ls -la "$DIST"
