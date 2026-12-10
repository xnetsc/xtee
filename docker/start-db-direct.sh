#!/bin/sh
# Start the database service in DIRECT test mode: gramine-direct,
# no SGX hardware involved and no SGX protection of any kind. For
# development testing only. Loads .env next to this script when
# present.
set -e
cd "$(dirname "$0")"
if ! docker image inspect ratls-db:latest >/dev/null 2>&1; then
  docker load -i ratls-db.tar
fi
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
ENV_FILE=""
[ -f .env ] && ENV_FILE="--env-file .env"
mkdir -p ratls-db-data
echo "ratls-db: DIRECT test mode (no SGX protection)"
exec docker run --rm --name ratls-db --network ratls-net $ENV_FILE \
  -e RATLS_MODE=direct \
  -p 4001:4001 -p 4002:4002 \
  -v "$PWD/ratls-db-data:/data" \
  ratls-db:latest
