#!/bin/sh
# Start the combined node from the image tar in this directory.
# Loads .env next to this script when present. The image runs only
# on SGX hardware, under gramine-sgx; without SGX devices this
# script refuses to start it.
set -e
cd "$(dirname "$0")"
if [ ! -e /dev/sgx_enclave ]; then
  echo "start-node: /dev/sgx_enclave is not present; the node runs only on SGX hardware" >&2
  exit 1
fi
if ! docker image inspect ratls-node:latest >/dev/null 2>&1; then
  docker load -i ratls-node.tar
fi
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
ENV_FILE=""
[ -f .env ] && ENV_FILE="--env-file .env"
DEVICES="--device /dev/sgx_enclave --device /dev/sgx_provision"
mkdir -p ratls-node-data
exec docker run --rm --name ratls-node --network ratls-net $DEVICES $ENV_FILE \
  -p 3000:3000 -p 4002:4002 \
  -v "$PWD/ratls-node-data:/data" \
  ratls-node:latest
