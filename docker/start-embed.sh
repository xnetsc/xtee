#!/bin/sh
# Start one embedded-form deployment from the finalized image
# in this directory, on SGX hardware. The image runs only
# under gramine-sgx; without SGX devices this script refuses
# to start it.
#
# The enclave's entrypoint is the embedding host program; the
# framework library it loads is beside it in the image. What
# the host program does with the network is the host
# program's own business: this script publishes no ports and
# joins no container network, because the form carries no
# listener of its own to publish (the example host program
# opens none at all).
#
# Every value that differs per deployment is a command line
# parameter of this script. The deployment configuration is
# baked into the signed manifest at finalize time and covered
# by the measurement. There is no env file to edit.
#
# Usage:
#   ./start-embed.sh --data-dir DIR [--name NAME]
#
#   --data-dir  host directory holding the node's data,
#               mounted at /data and created when missing; a
#               relative path is taken relative to this
#               script's directory (required)
#   --name      container name (default: ratls-embed)
#
# Before the deployment starts, this script runs the bundle's
# update-kernel.sh on this host: the kernel step. The enclave
# needs the host kernel to carry the SGX EAUG/EREMOVE race
# fix; the step checks the running kernel for the fix and
# replaces it only when the fix is absent. When it has just
# installed the fixed kernel, the fix is not in effect until
# the host reboots, so this script stops there, with the
# step's reboot demand as its last word, instead of starting
# the enclave on the unfixed kernel. Nothing asks anyone to
# run this script again by hand: after the reboot, the start
# flow is brought back by the deployment's own mechanism (the
# container's restart policy, or the host autostart that
# invokes this script), and on that entry the kernel step
# finds the running kernel fixed and the deployment starts.
# The step runs as root (it re-runs itself through sudo when
# needed).
#
# The image comes from ratls-embed.tar next to this script
# when that file is present: its .sha256 is verified first
# when present too, and the tar is loaded with docker load,
# so the deployment that starts is exactly the finalized
# image the tar carries. Nothing is built or derived at start
# time.
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-embed.sh --data-dir DIR [--name NAME]" >&2
}

DATA_DIR=""
NAME=ratls-embed
while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir)
      [ $# -ge 2 ] || { echo "start-embed: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-embed: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *) echo "start-embed: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$DATA_DIR" ] || { echo "start-embed: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }

if [ ! -e /dev/sgx_enclave ]; then
  echo "start-embed: /dev/sgx_enclave is not present; the deployment runs only on SGX hardware" >&2
  exit 1
fi

# The kernel step (see the header): a complete bundle always
# carries update-kernel.sh next to this script; its absence
# means the bundle is damaged, and the step's own failure
# stops the start, because the enclave must not run on a
# kernel the step could not check.
if [ ! -f update-kernel.sh ]; then
  echo "start-embed: update-kernel.sh is missing next to this script; the bundle is incomplete (rebuild it with docker/finalize-embed.sh)" >&2
  exit 1
fi
KOUT=$(bash update-kernel.sh 2>&1) && KRC=0 || KRC=$?
printf '%s\n' "$KOUT"
if [ "$KRC" != "0" ]; then
  echo "start-embed: the kernel step failed (see its output above); the deployment was not started" >&2
  exit 1
fi
case "$KOUT" in
  *KERNEL_STEP_RESULT=installed-reboot-required*)
    cat >&2 <<'EOF'

====================================================================
  KERNEL REPLACED: REBOOT THIS HOST

  start-embed: the fixed kernel is installed and set as the
  boot target, but this host is still RUNNING the unfixed
  kernel, so the deployment is not started in this run.
  Reboot the host. After the reboot, this start flow returns
  on its own through the deployment's restart mechanism (the
  container restart policy or the host autostart that invokes
  this script); the kernel step then finds the running kernel
  fixed and the deployment starts. No manual rerun is needed
  or asked for.
====================================================================

EOF
    exit 1 ;;
esac

if [ -f ratls-embed.tar ]; then
  if [ -f ratls-embed.tar.sha256 ]; then
    sha256sum -c ratls-embed.tar.sha256 >/dev/null 2>&1 || {
      echo "start-embed: ratls-embed.tar does not match ratls-embed.tar.sha256; the image file is damaged or was replaced" >&2
      exit 1
    }
  fi
  docker load -i ratls-embed.tar >/dev/null
elif ! docker image inspect ratls-embed:latest >/dev/null 2>&1; then
  echo "start-embed: no ratls-embed.tar in this directory and no ratls-embed:latest image is loaded; bring the finalized image file here first" >&2
  exit 1
fi

case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac
mkdir -p "$DATA_DIR"

exec docker run --rm --name "$NAME" \
  --device /dev/sgx_enclave --device /dev/sgx_provision \
  -v "$DATA_DIR:/data" \
  ratls-embed:latest
