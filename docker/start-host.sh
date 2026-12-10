#!/bin/sh
# Start the HTTP service (framework host) from the image tar in this
# directory. Loads .env next to this script when present. Run
# start-db.sh first; both services share the ratls-net network, so
# the database is reachable under the name ratls-db. The image runs
# only on SGX hardware, under gramine-sgx; without SGX devices
# this script refuses to start it.
set -e
cd "$(dirname "$0")"
if [ ! -e /dev/sgx_enclave ]; then
  echo "start-host: /dev/sgx_enclave is not present; the HTTP service runs only on SGX hardware" >&2
  exit 1
fi
if ! docker image inspect ratls-host:latest >/dev/null 2>&1; then
  docker load -i ratls-host.tar
fi
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
ENV_FILE=""
[ -f .env ] && ENV_FILE="--env-file .env"
DEVICES="--device /dev/sgx_enclave --device /dev/sgx_provision"
exec docker run --rm --name ratls-host --network ratls-net $DEVICES $ENV_FILE \
  -p 3000:3000 \
  ratls-host:latest
