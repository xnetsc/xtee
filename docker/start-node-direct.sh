#!/bin/sh
# Start one combined node in DIRECT test mode from the
# framework shell image in this directory: gramine-direct, no
# SGX hardware involved and no SGX protection of any kind.
# For development testing only; its behaviour and performance
# say nothing about the SGX deployment.
#
# The parameters are the same as start-node.sh (see its
# header for what each one is), plus --soft-node-file; every
# value that differs per node is a command line parameter,
# and a missing required parameter is reported by name
# before anything is started. The container's entrypoint
# runs in direct mode (RATLS_MODE=direct): it prepares the
# payload set without signing and runs it under
# gramine-direct.
#
# Usage:
#   ./start-node-direct.sh --raft-adv HOST:PORT \
#       --data-dir DIR --ca-dir DIR --cache-dir DIR \
#       [--port N] [--name NAME] \
#       [--payload-dir DIR] [--state-dir DIR] \
#       [--soft-node-file PATH]
#
# --soft-node-file names this node's software quote file
# (the node file a ratls-softauth run issued for the
# deployment's measurement). It is mounted into the
# container at /node/node.json and handed to the entrypoint
# as a payload operand, so it lands in the prepared set at
# the path the direct manifest's quote source reads
# (/app/node.json). Without it the node has no quote file
# and cannot attest.
#
# The container runs with the seccomp profile unconfined:
# gramine-direct's PAL sets the process personality at load
# time, which the default profile denies (the SGX start
# script needs no such thing; this is a local testing
# container).
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-node-direct.sh --raft-adv HOST:PORT --data-dir DIR --ca-dir DIR --cache-dir DIR [--port N] [--name NAME] [--payload-dir DIR] [--state-dir DIR] [--soft-node-file PATH]" >&2
}

# The deployment's designated main program names the image,
# its tar file and the default container name: the value is
# the PROGRAM key of the .env this script ships with (the
# packaging wrote it there), and the fallback is that file's
# own committed value for this form, used only when no .env
# is present at all.
PROGRAM=$(grep '^PROGRAM=' .env 2>/dev/null | tail -1 | cut -d= -f2-)
if [ -z "$PROGRAM" ]; then
  echo "start-node-direct: PROGRAM is not set in the .env next to this script: it names the deployment's designated main program, after which the image, its tar file and the default container name are named" >&2
  exit 1
fi

RAFT_ADV=""
DATA_DIR=""
CA_DIR=""
CACHE_DIR=""
PORT=""
NAME=""
PAYLOAD_DIR=""
STATE_DIR=""
SOFT_NODE_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --raft-adv)
      [ $# -ge 2 ] || { echo "start-node-direct: --raft-adv needs a value: this node's advertised node-to-node address, bare host:port" >&2; exit 2; }
      RAFT_ADV=$2; shift 2 ;;
    --data-dir)
      [ $# -ge 2 ] || { echo "start-node-direct: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --ca-dir)
      [ $# -ge 2 ] || { echo "start-node-direct: --ca-dir needs a value: the host directory holding this node's CA area" >&2; exit 2; }
      CA_DIR=$2; shift 2 ;;
    --cache-dir)
      [ $# -ge 2 ] || { echo "start-node-direct: --cache-dir needs a value: the host directory holding this node's configuration cache area" >&2; exit 2; }
      CACHE_DIR=$2; shift 2 ;;
    --port)
      [ $# -ge 2 ] || { echo "start-node-direct: --port needs a value: the host port for the node's gateway" >&2; exit 2; }
      PORT=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-node-direct: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    --payload-dir)
      [ $# -ge 2 ] || { echo "start-node-direct: --payload-dir needs a value: the directory holding the payload set" >&2; exit 2; }
      PAYLOAD_DIR=$2; shift 2 ;;
    --state-dir)
      [ $# -ge 2 ] || { echo "start-node-direct: --state-dir needs a value: the host directory holding the framework state" >&2; exit 2; }
      STATE_DIR=$2; shift 2 ;;
    --soft-node-file)
      [ $# -ge 2 ] || { echo "start-node-direct: --soft-node-file needs a value: the software quote file a ratls-softauth run issued" >&2; exit 2; }
      SOFT_NODE_FILE=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "start-node-direct: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$RAFT_ADV" ] || { echo "start-node-direct: missing required parameter --raft-adv: this node's advertised node-to-node address, bare host:port, reachable by the other nodes" >&2; usage; exit 2; }
[ -n "$DATA_DIR" ] || { echo "start-node-direct: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }
[ -n "$CA_DIR" ] || { echo "start-node-direct: missing required parameter --ca-dir: the host directory holding this node's CA area (created when missing)" >&2; usage; exit 2; }
[ -n "$CACHE_DIR" ] || { echo "start-node-direct: missing required parameter --cache-dir: the host directory holding this node's configuration cache area (created when missing)" >&2; usage; exit 2; }
[ -n "$PORT" ] || { echo "start-node-direct: missing required parameter --port: the host port for the node's gateway" >&2; usage; exit 2; }
[ -n "$NAME" ] || { echo "start-node-direct: missing required parameter --name: the container name" >&2; usage; exit 2; }
[ -n "$PAYLOAD_DIR" ] || { echo "start-node-direct: missing required parameter --payload-dir: the directory holding the payload set the packaging extracted" >&2; usage; exit 2; }
[ -n "$STATE_DIR" ] || { echo "start-node-direct: missing required parameter --state-dir: the host directory holding the framework state" >&2; usage; exit 2; }

RAFT_HOST=${RAFT_ADV%:*}
RAFT_PORT=${RAFT_ADV##*:}
if [ -z "$RAFT_HOST" ] || [ "$RAFT_PORT" = "$RAFT_ADV" ]; then
  echo "start-node-direct: --raft-adv \"$RAFT_ADV\" is not a bare host:port address" >&2
  exit 2
fi
case "$RAFT_PORT" in
  *[!0-9]*|"") echo "start-node-direct: --raft-adv \"$RAFT_ADV\": the port is not a number" >&2; exit 2 ;;
esac
case "$PORT" in
  *[!0-9]*|"") echo "start-node-direct: --port \"$PORT\" is not a number" >&2; exit 2 ;;
esac

case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac
case "$CA_DIR" in
  /*) ;;
  *) CA_DIR="$PWD/$CA_DIR" ;;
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

[ -d "$PAYLOAD_DIR" ] || { echo "start-node-direct: the payload directory $PAYLOAD_DIR does not exist; the packaging extracts the set into ./payload (or name it with --payload-dir)" >&2; exit 1; }
[ -f "$PAYLOAD_DIR/$PROGRAM" ] || { echo "start-node-direct: the payload directory $PAYLOAD_DIR does not carry the main program $PROGRAM the configuration names" >&2; exit 1; }

if [ -n "$SOFT_NODE_FILE" ]; then
  case "$SOFT_NODE_FILE" in
    /*) ;;
    *) SOFT_NODE_FILE="$PWD/$SOFT_NODE_FILE" ;;
  esac
  if [ ! -f "$SOFT_NODE_FILE" ]; then
    echo "start-node-direct: --soft-node-file \"$SOFT_NODE_FILE\" is not a file" >&2
    exit 1
  fi
fi

# The runner: Docker when a daemon answers, buildah where
# none does (the same selection docker/build.sh makes). In
# the buildah form the node runs as a chroot process on the
# host network, and the node's own raft host name is
# supplied in a hosts file, which the daemon writes into a
# container's hosts file itself in the Docker form.
if docker info >/dev/null 2>&1; then
  DRIVER=docker
elif command -v buildah >/dev/null 2>&1; then
  DRIVER=buildah
  B="buildah --storage-driver vfs"
else
  echo "start-node-direct: no Docker daemon answers and buildah is not available; one of the two is needed to run the node image" >&2
  exit 1
fi

if [ -f "$PROGRAM.tar" ]; then
  if [ -f "$PROGRAM.tar.sha256" ]; then
    sha256sum -c "$PROGRAM.tar.sha256" >/dev/null 2>&1 || {
      echo "start-node-direct: $PROGRAM.tar does not match $PROGRAM.tar.sha256; the image file is damaged or was replaced" >&2
      exit 1
    }
  fi
  if [ "$DRIVER" = docker ]; then
    docker load -i "$PROGRAM.tar" >/dev/null
  else
    $B pull "docker-archive:$PWD/$PROGRAM.tar" >/dev/null
  fi
elif [ "$DRIVER" = docker ]; then
  if ! docker image inspect "$PROGRAM:latest" >/dev/null 2>&1; then
    echo "start-node-direct: no $PROGRAM.tar in this directory and no $PROGRAM:latest image is loaded; bring the shell image file here first" >&2
    exit 1
  fi
elif ! $B inspect --type image "$PROGRAM:latest" >/dev/null 2>&1; then
  echo "start-node-direct: no $PROGRAM.tar in this directory and no $PROGRAM:latest image in buildah storage; bring the shell image file here first" >&2
  exit 1
fi

if [ "$DRIVER" = docker ]; then
  docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
fi

mkdir -p "$DATA_DIR" "$CA_DIR" "$CACHE_DIR" "$CACHE_DIR/oidc-publish" "$STATE_DIR"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

echo "$PROGRAM: DIRECT test mode (no SGX protection)"
if [ "$DRIVER" = buildah ]; then
  HOSTS_FILE=$(mktemp)
  {
    echo "127.0.0.1 localhost"
    echo "::1 localhost ip6-localhost ip6-loopback"
    case "$RAFT_HOST" in
      localhost|127.0.0.1) ;;
      *) echo "127.0.0.1 $RAFT_HOST" ;;
    esac
  } > "$HOSTS_FILE"
  $B rm "$NAME" >/dev/null 2>&1 || true
  CTR=$($B from --security-opt seccomp=unconfined --name "$NAME" "$PROGRAM:latest") || exit 1
  if [ -n "$SOFT_NODE_FILE" ]; then
    exec $B run --isolation chroot \
      -e RATLS_MODE=direct \
      -e RATLS_RAFT_ADV="$RAFT_ADV" \
      -e PROGRAM="${PROGRAM:-}" -e PLUGIN_FILE="${PLUGIN_FILE:-}" \
      -e REGISTRY_RPC="${REGISTRY_RPC:-}" -e CONTRACT_ADDR="${CONTRACT_ADDR:-}" \
      -e CHAIN_ID="${CHAIN_ID:-}" -e NODES="${NODES:-}" \
      -e GOOGLE_IDS="${GOOGLE_IDS:-}" -e APPLE_IDS="${APPLE_IDS:-}" \
      -e GOOGLE_JWKS_URL="${GOOGLE_JWKS_URL:-}" -e APPLE_JWKS_URL="${APPLE_JWKS_URL:-}" \
      -e DEMO_IDS="${DEMO_IDS:-}" -e DEMO_JWKS_URL="${DEMO_JWKS_URL:-}" -e DEMO_ISSUER="${DEMO_ISSUER:-}" \
      -e TCB_POLICY="${TCB_POLICY:-}" -e COLLATERAL_URL="${COLLATERAL_URL:-}" -e PCCS_URL="${PCCS_URL:-}" \
      -e NTP_SERVERS="${NTP_SERVERS:-}" -e PLUGIN_SHA256="${PLUGIN_SHA256:-}" \
      -e RATLS_HOST_PLUGIN_MECHANISM="${RATLS_HOST_PLUGIN_MECHANISM:-}" \
      -v "$DATA_DIR:/data" \
    -v "$CA_DIR:/ca" \
    -v "$CACHE_DIR:/config" \
    -v "$CACHE_DIR/oidc-publish:/config-publish" \
      -v "$PAYLOAD_DIR:/payload:ro" \
      -v "$STATE_DIR:/var/lib/xtee" \
      -v "$SOFT_NODE_FILE:/node/node.json:ro" \
      -v "$HOSTS_FILE:/etc/hosts" \
      "$CTR" /opt/xtee/bin/xtee serve "/payload/$PROGRAM" /node/node.json
  fi
  exec $B run --isolation chroot \
    -e RATLS_MODE=direct \
    -e RATLS_RAFT_ADV="$RAFT_ADV" \
    -e PROGRAM="${PROGRAM:-}" -e PLUGIN_FILE="${PLUGIN_FILE:-}" \
    -e REGISTRY_RPC="${REGISTRY_RPC:-}" -e CONTRACT_ADDR="${CONTRACT_ADDR:-}" \
    -e CHAIN_ID="${CHAIN_ID:-}" -e NODES="${NODES:-}" \
    -e GOOGLE_IDS="${GOOGLE_IDS:-}" -e APPLE_IDS="${APPLE_IDS:-}" \
    -e GOOGLE_JWKS_URL="${GOOGLE_JWKS_URL:-}" -e APPLE_JWKS_URL="${APPLE_JWKS_URL:-}" \
    -e DEMO_IDS="${DEMO_IDS:-}" -e DEMO_JWKS_URL="${DEMO_JWKS_URL:-}" -e DEMO_ISSUER="${DEMO_ISSUER:-}" \
    -e TCB_POLICY="${TCB_POLICY:-}" -e COLLATERAL_URL="${COLLATERAL_URL:-}" -e PCCS_URL="${PCCS_URL:-}" \
    -e NTP_SERVERS="${NTP_SERVERS:-}" -e PLUGIN_SHA256="${PLUGIN_SHA256:-}" \
    -e RATLS_HOST_PLUGIN_MECHANISM="${RATLS_HOST_PLUGIN_MECHANISM:-}" \
    -v "$DATA_DIR:/data" \
    -v "$CA_DIR:/ca" \
    -v "$CACHE_DIR:/config" \
    -v "$CACHE_DIR/oidc-publish:/config-publish" \
    -v "$PAYLOAD_DIR:/payload:ro" \
    -v "$STATE_DIR:/var/lib/xtee" \
    -v "$HOSTS_FILE:/etc/hosts" \
    "$CTR" /opt/xtee/bin/xtee serve
fi
if [ -n "$SOFT_NODE_FILE" ]; then
  exec docker run --rm --name "$NAME" --network ratls-net \
    --security-opt seccomp=unconfined \
    -e RATLS_MODE=direct \
    -e RATLS_RAFT_ADV="$RAFT_ADV" \
    -e PROGRAM="${PROGRAM:-}" \
    -e PLUGIN_FILE="${PLUGIN_FILE:-}" \
    -e REGISTRY_RPC="${REGISTRY_RPC:-}" \
    -e CONTRACT_ADDR="${CONTRACT_ADDR:-}" \
    -e CHAIN_ID="${CHAIN_ID:-}" \
    -e NODES="${NODES:-}" \
    -e GOOGLE_IDS="${GOOGLE_IDS:-}" \
    -e APPLE_IDS="${APPLE_IDS:-}" \
    -e GOOGLE_JWKS_URL="${GOOGLE_JWKS_URL:-}" \
    -e APPLE_JWKS_URL="${APPLE_JWKS_URL:-}" \
    -e DEMO_IDS="${DEMO_IDS:-}" \
    -e DEMO_JWKS_URL="${DEMO_JWKS_URL:-}" \
    -e DEMO_ISSUER="${DEMO_ISSUER:-}" \
    -e TCB_POLICY="${TCB_POLICY:-}" \
    -e COLLATERAL_URL="${COLLATERAL_URL:-}" \
    -e PCCS_URL="${PCCS_URL:-}" \
    -e NTP_SERVERS="${NTP_SERVERS:-}" \
    -e PLUGIN_SHA256="${PLUGIN_SHA256:-}" \
    -e RATLS_HOST_PLUGIN_MECHANISM="${RATLS_HOST_PLUGIN_MECHANISM:-}" \
    -p "$PORT:3000" -p "$RAFT_PORT:4002" \
    -v "$DATA_DIR:/data" \
    -v "$CA_DIR:/ca" \
    -v "$CACHE_DIR:/config" \
    -v "$CACHE_DIR/oidc-publish:/config-publish" \
    -v "$PAYLOAD_DIR:/payload:ro" \
    -v "$STATE_DIR:/var/lib/xtee" \
    -v "$SOFT_NODE_FILE:/node/node.json:ro" \
    "$PROGRAM:latest" "/payload/$PROGRAM" /node/node.json
fi
exec docker run --rm --name "$NAME" --network ratls-net \
  --security-opt seccomp=unconfined \
  -e RATLS_MODE=direct \
  -e RATLS_RAFT_ADV="$RAFT_ADV" \
  -e PROGRAM="${PROGRAM:-}" \
  -e PLUGIN_FILE="${PLUGIN_FILE:-}" \
  -e REGISTRY_RPC="${REGISTRY_RPC:-}" \
  -e CONTRACT_ADDR="${CONTRACT_ADDR:-}" \
  -e CHAIN_ID="${CHAIN_ID:-}" \
  -e NODES="${NODES:-}" \
  -e GOOGLE_IDS="${GOOGLE_IDS:-}" \
  -e APPLE_IDS="${APPLE_IDS:-}" \
  -e GOOGLE_JWKS_URL="${GOOGLE_JWKS_URL:-}" \
  -e APPLE_JWKS_URL="${APPLE_JWKS_URL:-}" \
  -e DEMO_IDS="${DEMO_IDS:-}" \
  -e DEMO_JWKS_URL="${DEMO_JWKS_URL:-}" \
  -e DEMO_ISSUER="${DEMO_ISSUER:-}" \
  -e TCB_POLICY="${TCB_POLICY:-}" \
  -e COLLATERAL_URL="${COLLATERAL_URL:-}" \
  -e PCCS_URL="${PCCS_URL:-}" \
  -e NTP_SERVERS="${NTP_SERVERS:-}" \
  -e PLUGIN_SHA256="${PLUGIN_SHA256:-}" \
  -e RATLS_HOST_PLUGIN_MECHANISM="${RATLS_HOST_PLUGIN_MECHANISM:-}" \
  -p "$PORT:3000" -p "$RAFT_PORT:4002" \
  -v "$DATA_DIR:/data" \
    -v "$CA_DIR:/ca" \
    -v "$CACHE_DIR:/config" \
    -v "$CACHE_DIR/oidc-publish:/config-publish" \
  -v "$PAYLOAD_DIR:/payload:ro" \
  -v "$STATE_DIR:/var/lib/xtee" \
  "$PROGRAM:latest"
