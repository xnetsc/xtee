#!/bin/sh
# Start one combined node in DIRECT test mode from the image in
# this directory: gramine-direct, no SGX hardware involved and
# no SGX protection of any kind. For development testing only;
# its behaviour and performance say nothing about the SGX
# deployment.
#
# The parameters are the same as start-node.sh (see its header
# for what each one is): every value that differs per node is a
# command line parameter, and a missing required parameter is
# reported by name before anything is started. There is no env
# file to edit.
#
# Usage:
#   ./start-node-direct.sh --raft-adv HOST:PORT \
#       --data-dir DIR [--port N] [--name NAME] \
#       [--soft-node-file PATH]
#
# --soft-node-file names this node's software quote file (the
# node file a ratls-softauth run issued for the deployment's
# measurement); it is mounted into the container at the path
# the manifest's quote source reads. The local test mode's
# driver supplies it. Without it the node has no quote file and
# cannot attest.
#
# The container runs with the seccomp profile unconfined:
# gramine-direct's PAL sets the process personality at load
# time, which the default profile denies (the SGX start script
# needs no such thing; this is a local testing container).
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-node-direct.sh --raft-adv HOST:PORT --data-dir DIR [--port N] [--name NAME] [--soft-node-file PATH]" >&2
}

RAFT_ADV=""
DATA_DIR=""
PORT=3000
NAME=ratls-node
SOFT_NODE_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --raft-adv)
      [ $# -ge 2 ] || { echo "start-node-direct: --raft-adv needs a value: this node's advertised node-to-node address, bare host:port" >&2; exit 2; }
      RAFT_ADV=$2; shift 2 ;;
    --data-dir)
      [ $# -ge 2 ] || { echo "start-node-direct: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --port)
      [ $# -ge 2 ] || { echo "start-node-direct: --port needs a value: the host port for the node's gateway" >&2; exit 2; }
      PORT=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-node-direct: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    --soft-node-file)
      [ $# -ge 2 ] || { echo "start-node-direct: --soft-node-file needs a value: the path of this node's software quote file (issued by ratls-softauth)" >&2; exit 2; }
      SOFT_NODE_FILE=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "start-node-direct: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$RAFT_ADV" ] || { echo "start-node-direct: missing required parameter --raft-adv: this node's advertised node-to-node address, bare host:port, reachable by the other nodes" >&2; usage; exit 2; }
[ -n "$DATA_DIR" ] || { echo "start-node-direct: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }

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

# The runner: Docker when a daemon answers, buildah where
# none does (the same selection docker/build.sh makes for the
# image builder), running the image under chroot isolation on
# the host network. The buildah form differs from the Docker
# form only where the missing daemon forces it: there is no
# container network, so the gateway serves on port 3000 and
# the raft listener on the advertised port, both directly on
# the host, and the --port value has no effect; the mounts
# are read-write, because a read-only bind mount cannot be
# remounted under chroot isolation; the unconfined seccomp
# profile the header describes is set as a security option
# when the working container is created, instead of as a
# docker run flag; and /etc/hosts is
# supplied with the node's own raft host name in it, which
# the daemon writes into a container's hosts file itself in
# the Docker form.
if docker info >/dev/null 2>&1; then
  DRIVER=docker
elif command -v buildah >/dev/null 2>&1; then
  DRIVER=buildah
  B="buildah --storage-driver vfs"
else
  echo "start-node-direct: no Docker daemon answers and buildah is not available; one of the two is needed to run the node image" >&2
  exit 1
fi

if [ "$DRIVER" = docker ]; then
  if [ -f ratls-node.tar ]; then
    if [ -f ratls-node.tar.sha256 ]; then
      sha256sum -c ratls-node.tar.sha256 >/dev/null 2>&1 || {
        echo "start-node-direct: ratls-node.tar does not match ratls-node.tar.sha256; the image file is damaged or was replaced" >&2
        exit 1
      }
    fi
    docker load -i ratls-node.tar >/dev/null
  elif ! docker image inspect ratls-node:latest >/dev/null 2>&1; then
    echo "start-node-direct: no ratls-node.tar in this directory and no ratls-node:latest image is loaded; bring the image file here first" >&2
    exit 1
  fi

  docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
else
  if [ -f ratls-node.tar ]; then
    if [ -f ratls-node.tar.sha256 ]; then
      sha256sum -c ratls-node.tar.sha256 >/dev/null 2>&1 || {
        echo "start-node-direct: ratls-node.tar does not match ratls-node.tar.sha256; the image file is damaged or was replaced" >&2
        exit 1
      }
    fi
    $B pull "docker-archive:$PWD/ratls-node.tar" >/dev/null
  elif ! $B inspect --type image ratls-node:latest >/dev/null 2>&1; then
    echo "start-node-direct: no ratls-node.tar in this directory and no ratls-node:latest image in buildah storage; bring the image file here first" >&2
    exit 1
  fi
fi

case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac
mkdir -p "$DATA_DIR"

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

echo "ratls-node: DIRECT test mode (no SGX protection)"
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
  CTR=$($B from --security-opt seccomp=unconfined --name "$NAME" ratls-node:latest) || exit 1
  if [ -n "$SOFT_NODE_FILE" ]; then
    exec $B run --isolation chroot \
      -e RATLS_MODE=direct \
      -e RATLS_RAFT_ADV="$RAFT_ADV" \
      -v "$DATA_DIR:/data" \
      -v "$SOFT_NODE_FILE:/app/node.json" \
      -v "$HOSTS_FILE:/etc/hosts" \
      "$CTR" /app/run.sh
  fi
  exec $B run --isolation chroot \
    -e RATLS_MODE=direct \
    -e RATLS_RAFT_ADV="$RAFT_ADV" \
    -v "$DATA_DIR:/data" \
    -v "$HOSTS_FILE:/etc/hosts" \
    "$CTR" /app/run.sh
fi
if [ -n "$SOFT_NODE_FILE" ]; then
  exec docker run --rm --name "$NAME" --network ratls-net \
    --security-opt seccomp=unconfined \
    -e RATLS_MODE=direct \
    -e RATLS_RAFT_ADV="$RAFT_ADV" \
    -p "$PORT:3000" -p "$RAFT_PORT:4002" \
    -v "$DATA_DIR:/data" \
    -v "$SOFT_NODE_FILE:/app/node.json:ro" \
    ratls-node:latest
fi
exec docker run --rm --name "$NAME" --network ratls-net \
  --security-opt seccomp=unconfined \
  -e RATLS_MODE=direct \
  -e RATLS_RAFT_ADV="$RAFT_ADV" \
  -p "$PORT:3000" -p "$RAFT_PORT:4002" \
  -v "$DATA_DIR:/data" \
  ratls-node:latest
