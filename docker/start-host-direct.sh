#!/bin/sh
# Start the HTTP service (framework host) in DIRECT test mode:
# gramine-direct, no SGX hardware involved and no SGX protection
# of any kind. For development testing only. Run
# start-db-direct.sh first; both services share the ratls-net
# network. Loads .env next to this script when present.
set -e
cd "$(dirname "$0")"
if ! docker image inspect ratls-host:latest >/dev/null 2>&1; then
  docker load -i ratls-host.tar
fi
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
ENV_FILE=""
[ -f .env ] && ENV_FILE="--env-file .env"
echo "ratls-host: DIRECT test mode (no SGX protection)"
exec docker run --rm --name ratls-host --network ratls-net $ENV_FILE \
  -e RATLS_MODE=direct \
  -p 3000:3000 \
  ratls-host:latest
