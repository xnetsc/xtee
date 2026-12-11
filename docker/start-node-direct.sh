#!/bin/sh
# Start the combined node in DIRECT test mode: gramine-direct,
# no SGX hardware involved and no SGX protection of any kind. For
# development testing only. Loads .env next to this script when
# present.
set -e
cd "$(dirname "$0")"
if ! docker image inspect ratls-node:latest >/dev/null 2>&1; then
  docker load -i ratls-node.tar
fi
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
ENV_FILE=""
[ -f .env ] && ENV_FILE="--env-file .env"
mkdir -p ratls-node-data
echo "ratls-node: DIRECT test mode (no SGX protection)"
exec docker run --rm --name ratls-node --network ratls-net $ENV_FILE \
  -e RATLS_MODE=direct \
  -p 3000:3000 -p 4002:4002 \
  -v "$PWD/ratls-node-data:/data" \
  ratls-node:latest
