#!/bin/sh
# Start the database service from the image tar in this directory.
# Loads .env next to this script when present. The image runs only
# on SGX hardware, under gramine-sgx; without SGX devices this
# script refuses to start it.
set -e
cd "$(dirname "$0")"
if [ ! -e /dev/sgx_enclave ]; then
  echo "start-db: /dev/sgx_enclave is not present; the database service runs only on SGX hardware" >&2
  exit 1
fi
if ! docker image inspect ratls-db:latest >/dev/null 2>&1; then
  docker load -i ratls-db.tar
fi
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
ENV_FILE=""
[ -f .env ] && ENV_FILE="--env-file .env"
DEVICES="--device /dev/sgx_enclave --device /dev/sgx_provision"
mkdir -p ratls-db-data
exec docker run --rm --name ratls-db --network ratls-net $DEVICES $ENV_FILE \
  -p 4001:4001 -p 4002:4002 \
  -v "$PWD/ratls-db-data:/data" \
  ratls-db:latest
