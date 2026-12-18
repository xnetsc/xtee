#!/bin/sh
# Start one embedded-form deployment in DIRECT test mode from
# the image in this directory: gramine-direct, no SGX hardware
# involved and no SGX protection of any kind. For development
# testing only; its behaviour and performance say nothing
# about the SGX deployment.
#
# Usage:
#   ./start-embed-direct.sh --data-dir DIR [--name NAME]
#
#   --data-dir  host directory holding the node's data,
#               mounted at /data and created when missing
#               (required)
#   --name      container name (default: ratls-embed)
#
# The container runs with the seccomp profile unconfined:
# gramine-direct's PAL sets the process personality at load
# time, which the default profile denies (the SGX start
# script needs no such thing; this is a local testing
# container).
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-embed-direct.sh --data-dir DIR [--name NAME]" >&2
}

DATA_DIR=""
NAME=ratls-embed
while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir)
      [ $# -ge 2 ] || { echo "start-embed-direct: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-embed-direct: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *) echo "start-embed-direct: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$DATA_DIR" ] || { echo "start-embed-direct: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }

case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac
mkdir -p "$DATA_DIR"

echo "ratls-embed: DIRECT test mode (no SGX protection)"
exec docker run --rm --name "$NAME" \
  --security-opt seccomp=unconfined \
  -e RATLS_MODE=direct \
  -v "$DATA_DIR:/data" \
  ratls-embed:latest
