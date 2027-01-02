#!/bin/sh
# Start one embedded-form deployment in DIRECT test mode
# from the framework shell image in this directory:
# gramine-direct, no SGX hardware involved and no SGX
# protection of any kind. For development testing only; its
# behaviour and performance say nothing about the SGX
# deployment.
#
# The parameters are the same as start-embed.sh (see its
# header), and the container's entrypoint runs in direct
# mode (RATLS_MODE=direct): it prepares the payload set
# without signing and runs it under gramine-direct.
#
# Usage:
#   ./start-embed-direct.sh --data-dir DIR --cache-dir DIR [--name NAME] \
#       [--payload-dir DIR] [--state-dir DIR]
#
#   --data-dir    host directory holding the deployment's
#                 data, mounted at /data and created when
#                 missing (required)
#   --name        container name (default: the deployment's
#                 PROGRAM value, taken from this command's
#                 environment as the build took it)
#   --payload-dir the payload set's directory (default:
#                 ./payload next to this script)
#   --state-dir   the framework state directory (default:
#                 ./state next to this script)
#
# The container runs with the seccomp profile unconfined:
# gramine-direct's PAL sets the process personality at load
# time, which the default profile denies (the SGX start
# script needs no such thing; this is a local testing
# container).
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-embed-direct.sh --data-dir DIR --cache-dir DIR [--name NAME] [--payload-dir DIR] [--state-dir DIR]" >&2
}

# The deployment's designated host program names the image
# and the default container name: the PROGRAM parameter of
# this command's environment, the same channel the build
# took it from; the fallback is the example host program's
# name, the value this form's builds use until a deployment
# names its host program otherwise.
if [ -z "${PROGRAM:-}" ]; then
  echo "start-embed-direct: PROGRAM is not set in this command's environment: it names the deployment's designated host program, after which the image and the default container name are named" >&2
  exit 2
fi

DATA_DIR=""
CACHE_DIR=""
NAME=""
PAYLOAD_DIR=""
STATE_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir)
      [ $# -ge 2 ] || { echo "start-embed-direct: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --cache-dir)
      [ $# -ge 2 ] || { echo "start-embed-direct: --cache-dir needs a value: the host directory holding this node's configuration cache area" >&2; exit 2; }
      CACHE_DIR=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-embed-direct: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    --payload-dir)
      [ $# -ge 2 ] || { echo "start-embed-direct: --payload-dir needs a value: the directory holding the payload set" >&2; exit 2; }
      PAYLOAD_DIR=$2; shift 2 ;;
    --state-dir)
      [ $# -ge 2 ] || { echo "start-embed-direct: --state-dir needs a value: the host directory holding the framework state" >&2; exit 2; }
      STATE_DIR=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *) echo "start-embed-direct: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$DATA_DIR" ] || { echo "start-embed-direct: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }
[ -n "$CACHE_DIR" ] || { echo "start-embed-direct: missing required parameter --cache-dir: the host directory holding this node's configuration cache area (created when missing)" >&2; usage; exit 2; }
[ -n "$NAME" ] || { echo "start-embed-direct: missing required parameter --name: the container name" >&2; usage; exit 2; }
[ -n "$PAYLOAD_DIR" ] || { echo "start-embed-direct: missing required parameter --payload-dir: the directory holding the payload set the packaging extracted" >&2; usage; exit 2; }
[ -n "$STATE_DIR" ] || { echo "start-embed-direct: missing required parameter --state-dir: the host directory holding the framework state" >&2; usage; exit 2; }

case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac
case "$CACHE_DIR" in
  /*) ;;
  *) CACHE_DIR="$PWD/$CACHE_DIR" ;;
esac
case "$PAYLOAD_DIR" in
  /*) ;;
  *) PAYLOAD_DIR="$PWD/$PAYLOAD_DIR" ;;
esac
case "$STATE_DIR" in
  /*) ;;
  *) STATE_DIR="$PWD/$STATE_DIR" ;;
esac

[ -d "$PAYLOAD_DIR" ] || { echo "start-embed-direct: the payload directory $PAYLOAD_DIR does not exist; the packaging extracts the set into ./payload (or name it with --payload-dir)" >&2; exit 1; }
[ -f "$PAYLOAD_DIR/$PROGRAM" ] || { echo "start-embed-direct: the payload directory $PAYLOAD_DIR does not carry the host program $PROGRAM the configuration names" >&2; exit 1; }

if [ -f "$PROGRAM.tar" ]; then
  if [ -f "$PROGRAM.tar.sha256" ]; then
    sha256sum -c "$PROGRAM.tar.sha256" >/dev/null 2>&1 || {
      echo "start-embed-direct: $PROGRAM.tar does not match $PROGRAM.tar.sha256; the image file is damaged or was replaced" >&2
      exit 1
    }
  fi
  docker load -i "$PROGRAM.tar" >/dev/null
elif ! docker image inspect "$PROGRAM:latest" >/dev/null 2>&1; then
  echo "start-embed-direct: no $PROGRAM.tar in this directory and no $PROGRAM:latest image is loaded; bring the shell image file here first" >&2
  exit 1
fi

mkdir -p "$DATA_DIR" "$CACHE_DIR" "$CACHE_DIR/oidc-publish" "$STATE_DIR"

echo "$PROGRAM: DIRECT test mode (no SGX protection)"
exec docker run --rm --name "$NAME" \
  --security-opt seccomp=unconfined \
  -e RATLS_MODE=direct \
  -e PROGRAM="${PROGRAM:-}" \
  -e EMBED_LIBRARY="${EMBED_LIBRARY:-}" \
  -e REGISTRY_RPC="${REGISTRY_RPC:-}" \
  -e CONTRACT_ADDR="${CONTRACT_ADDR:-}" \
  -v "$DATA_DIR:/data" \
  -v "$CACHE_DIR:/config" \
  -v "$CACHE_DIR/oidc-publish:/config-publish" \
  -v "$PAYLOAD_DIR:/payload:ro" \
  -v "$STATE_DIR:/var/lib/xtee" \
  "$PROGRAM:latest"
