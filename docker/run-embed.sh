#!/bin/bash
# Embedded-form image entrypoint.
# The start script chooses the mode through RATLS_MODE:
#   sgx (default)  gramine-sgx, requires SGX hardware and the
#                  signed manifest baked in by the finalize step
#   direct         gramine-direct test mode, entered only through
#                  the start-embed-direct.sh script; for development
#                  testing, with no SGX protection of any kind
#
# The process the enclave runs is the embedding host program
# (/app/embed-host); on the dynamic routes the framework
# library beside it (/app/ratls-embed.so) is the library the
# host loads, and on the import route the framework is
# compiled into the host program and no library file exists.
# This
# entrypoint's job is to run that pair under the loader the
# mode names, with the one service the loader itself needs
# beside it: the AESM service ships inside this image and
# runs in this container, outside the enclave, because the
# enclave loader reaches it through its socket when the
# enclave loads, whether or not the payload ever requests a
# quote. No host AESM service is involved (see
# docker/Dockerfile.embed).
set -e
cd /app
if [ "${RATLS_MODE:-sgx}" = "direct" ]; then
  echo "ratls-embed: DIRECT test mode (no SGX protection)"
  # The trusted files are the exact set generated at build time
  # (docker/gen-trusted-files.py) and packaged into the image;
  # the direct manifest trusts the same set as the SGX one.
  TRUSTED_FILES=$(cat /app/trusted-files.txt)
  EMBED_LIBRARY=""
  if [ -f /app/ratls-embed.so ]; then
    EMBED_LIBRARY=/app/ratls-embed.so
  fi
  DIRECT=1 DATA_KEY_MODE=plain gramine-manifest \
    -Dregistry_rpc="${REGISTRY_RPC:-http://127.0.0.1:8545}" \
    -Dcontract_addr="${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}" \
    -Dembed_library="$EMBED_LIBRARY" \
    -Dproof_bundle_sha256= -Dproof_bundle_path= -Dproof_bundle_mount= -Dproof_spec_mount=/tmp/proof-spec.json \
    -Dtrusted_files="$TRUSTED_FILES" \
    -Darch_libdir=/lib/x86_64-linux-gnu \
    /app/embed.manifest.template /app/embed.direct.manifest
  exec gramine-direct /app/embed.direct
fi
if [ ! -e /dev/sgx_enclave ]; then
  echo "ratls-embed: /dev/sgx_enclave is not present; SGX mode requires SGX hardware (for testing without it, use start-embed-direct.sh)" >&2
  exit 1
fi
if [ ! -f /app/embed.manifest.sgx ]; then
  echo "ratls-embed: /app/embed.manifest.sgx is missing; this is an unfinalized image, run docker/finalize-embed.sh to produce the finalized one" >&2
  exit 1
fi
AESM_DIR=/opt/intel/sgx-aesm-service/aesm
if [ ! -x "$AESM_DIR/aesm_service" ]; then
  echo "ratls-embed: $AESM_DIR/aesm_service is missing; the image does not carry the AESM service" >&2
  exit 1
fi
mkdir -p /var/run/aesmd /var/opt/aesmd
"$AESM_DIR/linksgx.sh" >/dev/null 2>&1 || true
NAME=aesm_service AESM_PATH="$AESM_DIR" LD_LIBRARY_PATH="$AESM_DIR" \
  "$AESM_DIR/aesm_service" &
waited=0
while [ ! -S /var/run/aesmd/aesm.socket ]; do
  waited=$((waited + 1))
  if [ "$waited" -gt 30 ]; then
    echo "ratls-embed: the AESM service did not create /var/run/aesmd/aesm.socket within 30 seconds" >&2
    exit 1
  fi
  sleep 1
done
exec gramine-sgx embed
