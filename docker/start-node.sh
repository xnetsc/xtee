#!/bin/sh
# Start one combined node from the finalized image in this
# directory, on SGX hardware. The image runs only under
# gramine-sgx; without SGX devices this script refuses to
# start it.
#
# Every value that differs per node is a command line parameter
# of this script. Almost nothing else is configurable at start
# time: the deployment configuration is baked into the signed
# manifest at finalize time and covered by the measurement, and
# the only values the manifest declares as passthrough are the
# node's id and its advertised address, because they must
# differ per node and baking them in would give every node a
# different measurement. There is no env file to edit.
#
# Usage:
#   ./start-node.sh --node-id ID --raft-adv HOST:PORT \
#       --data-dir DIR [--port N] [--name NAME]
#
#   --node-id   this node's unique id (required)
#   --raft-adv  this node's advertised node-to-node address,
#               bare host:port, reachable by the other nodes
#               (required); its port is published on this host
#               to the node's raft port
#   --data-dir  host directory holding this node's data,
#               mounted at /data and created when missing; a
#               relative path is taken relative to this
#               script's directory (required)
#   --port      host port published to the node's gateway
#               port 3000 (default: 3000)
#   --name      container name (default: ratls-node)
#
# The image comes from ratls-node.tar next to this script when
# that file is present: its .sha256 is verified first when
# present too, and the tar is loaded with docker load, so the
# node that starts is exactly the finalized image the tar
# carries. Nothing is built or derived at start time.
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-node.sh --node-id ID --raft-adv HOST:PORT --data-dir DIR [--port N] [--name NAME]" >&2
}

NODE_ID=""
RAFT_ADV=""
DATA_DIR=""
PORT=3000
NAME=ratls-node
while [ $# -gt 0 ]; do
  case "$1" in
    --node-id)
      [ $# -ge 2 ] || { echo "start-node: --node-id needs a value: this node's unique id" >&2; exit 2; }
      NODE_ID=$2; shift 2 ;;
    --raft-adv)
      [ $# -ge 2 ] || { echo "start-node: --raft-adv needs a value: this node's advertised node-to-node address, bare host:port" >&2; exit 2; }
      RAFT_ADV=$2; shift 2 ;;
    --data-dir)
      [ $# -ge 2 ] || { echo "start-node: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --port)
      [ $# -ge 2 ] || { echo "start-node: --port needs a value: the host port for the node's gateway" >&2; exit 2; }
      PORT=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-node: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "start-node: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

# Every required parameter is checked before anything is
# started; a missing one is named, with what it is for.
[ -n "$NODE_ID" ] || { echo "start-node: missing required parameter --node-id: this node's unique id" >&2; usage; exit 2; }
[ -n "$RAFT_ADV" ] || { echo "start-node: missing required parameter --raft-adv: this node's advertised node-to-node address, bare host:port, reachable by the other nodes" >&2; usage; exit 2; }
[ -n "$DATA_DIR" ] || { echo "start-node: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }

RAFT_HOST=${RAFT_ADV%:*}
RAFT_PORT=${RAFT_ADV##*:}
if [ -z "$RAFT_HOST" ] || [ "$RAFT_PORT" = "$RAFT_ADV" ]; then
  echo "start-node: --raft-adv \"$RAFT_ADV\" is not a bare host:port address" >&2
  exit 2
fi
case "$RAFT_PORT" in
  *[!0-9]*|"") echo "start-node: --raft-adv \"$RAFT_ADV\": the port is not a number" >&2; exit 2 ;;
esac
case "$PORT" in
  *[!0-9]*|"") echo "start-node: --port \"$PORT\" is not a number" >&2; exit 2 ;;
esac

if [ ! -e /dev/sgx_enclave ]; then
  echo "start-node: /dev/sgx_enclave is not present; the node runs only on SGX hardware" >&2
  exit 1
fi

if [ -f ratls-node.tar ]; then
  if [ -f ratls-node.tar.sha256 ]; then
    sha256sum -c ratls-node.tar.sha256 >/dev/null 2>&1 || {
      echo "start-node: ratls-node.tar does not match ratls-node.tar.sha256; the image file is damaged or was replaced" >&2
      exit 1
    }
  fi
  docker load -i ratls-node.tar >/dev/null
elif ! docker image inspect ratls-node:latest >/dev/null 2>&1; then
  echo "start-node: no ratls-node.tar in this directory and no ratls-node:latest image is loaded; bring the finalized image file here first" >&2
  exit 1
fi

docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null

case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac
mkdir -p "$DATA_DIR"

exec docker run --rm --name "$NAME" --network ratls-net \
  --device /dev/sgx_enclave --device /dev/sgx_provision \
  -e RATLS_NODE_ID="$NODE_ID" -e RATLS_RAFT_ADV="$RAFT_ADV" \
  -p "$PORT:3000" -p "$RAFT_PORT:4002" \
  -v "$DATA_DIR:/data" \
  ratls-node:latest
