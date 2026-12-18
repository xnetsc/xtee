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
# the only value the manifest declares as passthrough is the
# node's advertised address, because it must differ per node
# and baking it in would give every node a different
# measurement. A node's id is generated at startup and is not
# configured anywhere. There is no env file to edit.
#
# Usage:
#   ./start-node.sh --raft-adv HOST:PORT \
#       --data-dir DIR [--port N] [--name NAME]
#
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
# Before the node starts, this script runs the bundle's
# update-kernel.sh on this host: the kernel step. The node
# needs the host kernel to carry the SGX EAUG/EREMOVE race
# fix; the step checks the running kernel for the fix and
# replaces it only when the fix is absent. When it has just
# installed the fixed kernel, the fix is not in effect until
# the host reboots, so before it stops, this script
# registers a systemd unit, ratls-node-autostart.service,
# whose start command is this script with the same
# arguments this run was given, and enables it; the script
# then stops there, with the step's reboot demand as its
# last word, instead of starting the node on the unfixed
# kernel. Nothing asks anyone to run this script again by
# hand: after the reboot the unit runs this script, the
# kernel step finds the running kernel fixed, and the node
# starts; and the unit stays enabled, so every later reboot
# of the host brings the start flow back through the same
# unit with the same arguments. If registering the unit
# fails, the script says so by name, and says that running
# this script again by hand after the reboot is needed
# after all, rather than leaving the promise standing. The
# step runs as root (it re-runs itself through sudo when
# needed); the registration runs as root the same way.
#
# The image comes from ratls-node.tar next to this script when
# that file is present: its .sha256 is verified first when
# present too, and the tar is loaded with docker load, so the
# node that starts is exactly the finalized image the tar
# carries. Nothing is built or derived at start time.
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-node.sh --raft-adv HOST:PORT --data-dir DIR [--port N] [--name NAME]" >&2
}

RAFT_ADV=""
DATA_DIR=""
PORT=3000
NAME=ratls-node
while [ $# -gt 0 ]; do
  case "$1" in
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

# The data directory is resolved to an absolute path here,
# before the kernel step: the autostart registration below
# records this run's arguments, and the recorded set must
# be the very set the steady-state run further down uses.
case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac

# The boot autostart (see the header): a systemd unit that
# invokes this script with this run's arguments, registered
# when the kernel step has installed the fixed kernel and
# this run stops at the step's reboot demand, so the start
# flow returns on its own after the reboot and after every
# later one.
AUTOSTART_UNIT=/etc/systemd/system/ratls-node-autostart.service
SELF_PATH=$PWD/${0##*/}

# Run a command as root: directly when already root, and
# through sudo otherwise (the shape the kernel step itself
# uses). Returns non-zero when neither is possible.
run_root() {
  if [ "$(id -u)" = "0" ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    return 1
  fi
}

# Write the autostart unit carrying this run's arguments,
# reload systemd's configuration and enable the unit.
# Returns non-zero at the first step that fails; the
# caller reports the failure by name.
register_autostart() {
  unit_text="[Unit]
Description=ratls node start flow (registered by start-node.sh at the kernel step)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
ExecStart=$SELF_PATH --raft-adv \"$RAFT_ADV\" --data-dir \"$DATA_DIR\" --port \"$PORT\" --name \"$NAME\"

[Install]
WantedBy=multi-user.target
"
  printf '%s' "$unit_text" | run_root tee "$AUTOSTART_UNIT" >/dev/null || return 1
  run_root systemctl daemon-reload || return 1
  run_root systemctl enable ratls-node-autostart.service >/dev/null || return 1
  return 0
}

# The kernel step (see the header): a complete bundle always
# carries update-kernel.sh next to this script; its absence
# means the bundle is damaged, and the step's own failure
# stops the start, because the node must not run on a kernel
# the step could not check.
if [ ! -f update-kernel.sh ]; then
  echo "start-node: update-kernel.sh is missing next to this script; the bundle is incomplete (rebuild it with docker/finalize.sh)" >&2
  exit 1
fi
KOUT=$(bash update-kernel.sh 2>&1) && KRC=0 || KRC=$?
printf '%s\n' "$KOUT"
if [ "$KRC" != "0" ]; then
  echo "start-node: the kernel step failed (see its output above); the node was not started" >&2
  exit 1
fi
case "$KOUT" in
  *KERNEL_STEP_RESULT=installed-reboot-required*)
    if register_autostart; then
      cat >&2 <<'EOF'

====================================================================
  KERNEL REPLACED: REBOOT THIS HOST

  start-node: the fixed kernel is installed and set as the
  boot target, but this host is still RUNNING the unfixed
  kernel, so the node is not started in this run. Reboot
  the host. This run has registered the systemd unit
  ratls-node-autostart.service, enabled, whose start
  command is this script with the same arguments; after
  the reboot the unit runs it, the kernel step then finds
  the running kernel fixed, and the node starts. The unit
  stays enabled, so later reboots return the same way. No
  manual rerun is needed or asked for.
====================================================================

EOF
    else
      cat >&2 <<EOF

====================================================================
  KERNEL REPLACED: REBOOT THIS HOST, THEN RERUN THIS SCRIPT

  start-node: the fixed kernel is installed and set as the
  boot target, but this host is still RUNNING the unfixed
  kernel, so the node is not started in this run.
  Registering the boot autostart unit
  ratls-node-autostart.service FAILED (see the output
  above), so nothing will bring this start flow back on
  its own. Reboot the host, then run this script again by
  hand, with the same arguments:

    $SELF_PATH --raft-adv "$RAFT_ADV" --data-dir "$DATA_DIR" --port "$PORT" --name "$NAME"
====================================================================

EOF
    fi
    exit 1 ;;
esac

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

mkdir -p "$DATA_DIR"

exec docker run --rm --name "$NAME" --network ratls-net \
  --device /dev/sgx_enclave --device /dev/sgx_provision \
  -e RATLS_RAFT_ADV="$RAFT_ADV" \
  -p "$PORT:3000" -p "$RAFT_PORT:4002" \
  -v "$DATA_DIR:/data" \
  ratls-node:latest
