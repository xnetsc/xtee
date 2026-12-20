#!/usr/bin/env bash
# Build the embedded form's deployment artifacts into
# docker/dist-embed/ (EMBED_DIST overrides the directory):
#   $PROGRAM.tar              embedded-form image (docker save format)
#   $PROGRAM.tar.sha256       checksum of the image file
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
# in the image under the names the deployment's parameters
# give it. The host program is named by PROGRAM (below); on
# the dynamic routes (capi, goplugin) the payload is the
# pair: that program and the framework library EMBED_LIBRARY
# names beside it. On the import route the payload is the
# one host binary alone: that host imports the framework
# package in its own source (examples/embed-host/importgo),
# so there is no library file, EMBED_LIBRARY is empty, and
# the manifest renders with no library named.
#
# This build signs nothing and produces no measurement. The
# embed image is the framework shell alone (the preparation
# entry, the start logic, the template, the generator): the
# program set is supplied inside the container instance and
# rendered and signed there, so the measurement follows the
# prepared product of the instance and is read back from its
# state volume once it runs (see docker/start-embed.sh and
# the README). What this build produces besides the image is
# the payload set the build compiled (dist-embed/payload/:
# the host program and, on the dynamic routes, the framework
# library). The enclave signing key is the operator's: it is
# mounted into the instance at start time and never enters
# this build.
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
# Deployment configuration is not baked into anything at
# build time: it reaches the instance in its environment at
# start time and the entry renders with it there. Values come
# from .env in the repository root when it exists, or from
# the environment:
#   CONTRACT_ADDR   registry contract address
#   REGISTRY_RPC    chain RPC endpoint written into the manifest
#
# One command from a fresh clone:  bash docker/build-embed.sh
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -z "${EMBED_DIST:-}" ]; then
  echo "build-embed.sh: EMBED_DIST is not set in the caller's environment; it names the output directory and has no default" >&2
  exit 1
fi
DIST=$EMBED_DIST
mkdir -p "$DIST"

# PROGRAM and EMBED_LIBRARY are this form's own parameters
# and are taken from the build command's environment, never
# from .env: the .env in the repository root is shared with
# the combined node's packaging, whose PROGRAM key names
# that form's program. The caller's values are captured
# before .env is sourced so the file cannot override them.
_CALLER_PROGRAM=${PROGRAM:-}
_CALLER_EMBED_LIBRARY=${EMBED_LIBRARY:-}
_CALLER_EMBED_LIBRARY_DECLARED=0
[ -n "${EMBED_LIBRARY+x}" ] && _CALLER_EMBED_LIBRARY_DECLARED=1

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

for _req in CONTRACT_ADDR REGISTRY_RPC GRAMINE_RELEASE_REPO; do
  if [ -z "${!_req:-}" ]; then
    echo "build-embed.sh: $_req is not set (in .env or the caller's environment); it is a parameter of the build and has no default" >&2
    exit 1
  fi
done
CONTRACT_ADDR=$CONTRACT_ADDR
REGISTRY_RPC=$REGISTRY_RPC

# The payload set's designated main program for this form is
# the embedding host program. Its name is the PROGRAM
# parameter of this build (the build command's environment);
# there is no default: an unset PROGRAM fails below, by
# name.
if [ -z "$_CALLER_PROGRAM" ]; then
  echo "error: PROGRAM is not set in the build command's environment: it names this form's payload set's designated main program (the embedding host program's file name)" >&2
  exit 1
fi
PROGRAM=$_CALLER_PROGRAM

# The build route is declared once, by EMBED_MECHANISM
# (default capi), and the one declaration drives both sides:
# this build produces the packaged payload in the named
# form, and the image's entrypoint and manifest are built
# around that same payload.
if [ -z "${EMBED_MECHANISM:-}" ]; then
  echo "build-embed.sh: EMBED_MECHANISM is not set in the caller's environment; it names the embedded route (capi, goplugin or import) and has no default" >&2
  exit 1
fi
EMBED_MECHANISM=$EMBED_MECHANISM
case "$EMBED_MECHANISM" in
  capi|goplugin|import) ;;
  *)
    echo "error: unknown EMBED_MECHANISM \"$EMBED_MECHANISM\" (accepted values: capi, goplugin, import)" >&2
    exit 1
    ;;
esac
echo "embedded form build route: $EMBED_MECHANISM"

# The framework library's file name is the EMBED_LIBRARY
# parameter of this build, and it must be declared: the
# library's file name on the dynamic routes, empty on the
# import route, where no library exists. There is no
# default: an undeclared EMBED_LIBRARY fails here, by name.
# The Dockerfile checks the declaration against the route
# and fails by name on a mismatch.
if [ "$_CALLER_EMBED_LIBRARY_DECLARED" != "1" ]; then
  echo "error: EMBED_LIBRARY is not declared in the build command's environment: declare it as the framework library's file name (dynamic routes) or as empty (the import route, which produces no library)" >&2
  exit 1
fi
EMBED_LIBRARY=$_CALLER_EMBED_LIBRARY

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
      --target "$target" "${ARGS[@]}" -t "$tag" --load .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile.embed \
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
      --target "$target" "${ARGS[@]}" \
      --output "type=local,dest=$tmp" .
  else
    $B bud --isolation chroot --network host -f docker/Dockerfile.embed \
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
tar --no-same-owner -xzf "$GRAMINE_TMP/$GRAMINE_ASSET" -C docker/.gramine
rm -rf "$GRAMINE_TMP"
echo "patched Gramine: staged release $GRAMINE_TAG ($GRAMINE_ASSET, checksum verified)"

ARGS=(--build-arg EMBED_MECHANISM="$EMBED_MECHANISM"
      --build-arg PROGRAM="$PROGRAM"
      --build-arg EMBED_LIBRARY="$EMBED_LIBRARY")

# Stage the host CA bundle so the image build can verify TLS
# through the host's egress proxy. The staged inputs (the CA
# bundle and the patched Gramine tree) are removed again when
# the build ends.
mkdir -p docker/.ca
cp /etc/ssl/certs/ca-certificates.crt docker/.ca/ca-certificates.crt
trap 'rm -rf docker/.ca docker/.gramine' EXIT

build_target embed "$PROGRAM:latest"
if [ "$DRIVER" = docker ]; then
  docker save -o "$DIST/$PROGRAM.tar" "$PROGRAM:latest"
else
  rm -f "$DIST/$PROGRAM.tar"
  $B push "$PROGRAM:latest" "docker-archive:$DIST/$PROGRAM.tar:$PROGRAM:latest"
fi
(cd "$DIST" && sha256sum "$PROGRAM.tar" > "$PROGRAM.tar.sha256")

# The payload set this build produced, extracted for the
# flows that supply a set to an instance or a host.
stage=$(extract_stage payload-out "$PROGRAM-payload:tmp")
rm -rf "$DIST/payload"
mkdir -p "$DIST/payload"
cp -a "$stage/." "$DIST/payload/"
chmod +x "$DIST/payload/$PROGRAM"
rm -rf "$stage"
echo "payload set extracted to $DIST/payload ($PROGRAM${EMBED_LIBRARY:+, $EMBED_LIBRARY})"

cp docker/start-embed.sh docker/start-embed-direct.sh "$DIST/"
cp deploy/kernel/update-kernel.sh "$DIST/"
chmod +x "$DIST/"start-*.sh "$DIST/update-kernel.sh"
[ -f .env ] && cp .env "$DIST/.env"

echo "=== dist ==="
ls -la "$DIST"
