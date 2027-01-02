#!/bin/sh
# Start one combined node from the framework shell image in
# this directory, on SGX hardware. The image runs only under
# gramine-sgx; without SGX devices this script refuses to
# start it.
#
# The image is a shell: it carries the framework's entry and
# start logic and no payload, no rendered manifest and no
# key. Everything the instance runs with is supplied here:
#
#   the payload set     the directory --payload-dir names
#                       (default: ./payload, the set the
#                       packaging extracted), mounted at
#                       /payload; the entrypoint prepares
#                       the set inside the instance and the
#                       measurement follows the prepared
#                       product
#   the signing key     the file --key-file names (default:
#                       ./enclave-key.pem; generated once
#                       when absent, and then kept: it
#                       defines the signer of everything the
#                       instance seals), mounted at the
#                       entrypoint's key path
#   the configuration   the .env next to this script (the
#                       packaging wrote the deployment's
#                       values there), passed into the
#                       container's environment; the entry
#                       renders with it inside the instance
#   the framework state a host directory (--state-dir,
#                       default: ./state), mounted at
#                       /var/lib/xtee: the prepared record
#                       and the backups live there, so a
#                       restarted container with an
#                       unchanged payload set renders
#                       nothing and just starts, and the
#                       measurement is read back from
#                       state/measurement after the start
#
# Usage:
#   ./start-node.sh --raft-adv HOST:PORT \
#       --data-dir DIR --ca-dir DIR --cache-dir DIR \
#       [--port N] [--name NAME] \
#       [--payload-dir DIR] [--key-file FILE] [--state-dir DIR]
#
#   --raft-adv    this node's advertised node-to-node
#                 address, bare host:port, reachable by the
#                 other nodes (required); its port is
#                 published on this host to the node's raft
#                 port
#   --data-dir    host directory holding this node's data,
#                 mounted at /data and created when missing
#                 (required)
#   --ca-dir      host directory holding this node's CA
#                 area (the merged CA bundle's own area),
#                 mounted at /ca and created when missing
#                 (required)
#   --cache-dir   host directory holding this node's
#                 configuration cache area, mounted at
#                 /config and created when missing
#                 (required); its oidc-publish
#                 subdirectory is the issuer publish
#                 area, mounted plainly at
#                 /config-publish: the node's public
#                 issuer outputs (JWKS, registration,
#                 CSR) land there in plaintext, and
#                 the CA-issued certificate is placed
#                 there as issuer-cert.pem
#   --port        host port published to the node's gateway
#                 port 3000 (default: 3000)
#   --name        container name (default: the deployment's
#                 PROGRAM value from the .env next to this
#                 script)
#   --payload-dir the payload set's directory (default:
#                 ./payload next to this script)
#   --key-file    the enclave signing key file (default:
#                 ./enclave-key.pem next to this script)
#   --state-dir   the framework state directory (default:
#                 ./state next to this script)
#
# Swapping the executable needs no image rebuild: replace
# the payload set's files and run this script again; the
# entrypoint sees the changed set, backs the old enclave up
# (on the state volume), renders and signs the new set and
# runs it, and state/measurement then carries the new
# measurement.
#
# Before the node starts, this script runs the bundle's
# update-kernel.sh on this host: the kernel step. The node
# needs the host kernel to carry the SGX EAUG/EREMOVE race
# fix; the step checks the running kernel for the fix and
# replaces it only when the fix is absent. When it has just
# installed the fixed kernel, the fix is not in effect until
# the host reboots, so before it stops, this script
# registers a systemd unit, $PROGRAM-autostart.service,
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
# The image comes from $PROGRAM.tar next to this script when
# that file is present: its .sha256 is verified first when
# present too, and the tar is loaded with docker load.
# Nothing is built at start time; the render happens inside
# the instance, by design.
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-node.sh --raft-adv HOST:PORT --data-dir DIR --ca-dir DIR --cache-dir DIR --port N --name NAME --payload-dir DIR --key-file FILE --state-dir DIR" >&2
}

# The deployment's designated main program names the image
# and its tar file: the value is the PROGRAM key of the
# .env this script ships with (the packaging wrote it
# there); a missing value fails, naming the parameter.
# Every other value is a required parameter of this script:
# there are no defaults.
PROGRAM=$(grep '^PROGRAM=' .env 2>/dev/null | tail -1 | cut -d= -f2-)
if [ -z "$PROGRAM" ]; then
  echo "start-node: PROGRAM is not set in the .env next to this script: it names the deployment's designated main program, after which the image, its tar file and the default container name are named" >&2
  exit 1
fi

RAFT_ADV=""
DATA_DIR=""
CA_DIR=""
CACHE_DIR=""
PORT=""
NAME=""
PAYLOAD_DIR=""
KEY_FILE=""
STATE_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --raft-adv)
      [ $# -ge 2 ] || { echo "start-node: --raft-adv needs a value: this node's advertised node-to-node address, bare host:port" >&2; exit 2; }
      RAFT_ADV=$2; shift 2 ;;
    --data-dir)
      [ $# -ge 2 ] || { echo "start-node: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --ca-dir)
      [ $# -ge 2 ] || { echo "start-node: --ca-dir needs a value: the host directory holding this node's CA area" >&2; exit 2; }
      CA_DIR=$2; shift 2 ;;
    --cache-dir)
      [ $# -ge 2 ] || { echo "start-node: --cache-dir needs a value: the host directory holding this node's configuration cache area" >&2; exit 2; }
      CACHE_DIR=$2; shift 2 ;;
    --port)
      [ $# -ge 2 ] || { echo "start-node: --port needs a value: the host port for the node's gateway" >&2; exit 2; }
      PORT=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-node: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    --payload-dir)
      [ $# -ge 2 ] || { echo "start-node: --payload-dir needs a value: the directory holding the payload set" >&2; exit 2; }
      PAYLOAD_DIR=$2; shift 2 ;;
    --key-file)
      [ $# -ge 2 ] || { echo "start-node: --key-file needs a value: the enclave signing key file" >&2; exit 2; }
      KEY_FILE=$2; shift 2 ;;
    --state-dir)
      [ $# -ge 2 ] || { echo "start-node: --state-dir needs a value: the host directory holding the framework state" >&2; exit 2; }
      STATE_DIR=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "start-node: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$RAFT_ADV" ] || { echo "start-node: missing required parameter --raft-adv: this node's advertised node-to-node address, bare host:port, reachable by the other nodes" >&2; usage; exit 2; }
[ -n "$DATA_DIR" ] || { echo "start-node: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }
[ -n "$CA_DIR" ] || { echo "start-node: missing required parameter --ca-dir: the host directory holding this node's CA area (created when missing)" >&2; usage; exit 2; }
[ -n "$CACHE_DIR" ] || { echo "start-node: missing required parameter --cache-dir: the host directory holding this node's configuration cache area (created when missing)" >&2; usage; exit 2; }
[ -n "$PORT" ] || { echo "start-node: missing required parameter --port: the host port for the node's gateway" >&2; usage; exit 2; }
[ -n "$NAME" ] || { echo "start-node: missing required parameter --name: the container name" >&2; usage; exit 2; }
[ -n "$PAYLOAD_DIR" ] || { echo "start-node: missing required parameter --payload-dir: the directory holding the payload set the packaging extracted" >&2; usage; exit 2; }
[ -n "$KEY_FILE" ] || { echo "start-node: missing required parameter --key-file: the enclave signing key file" >&2; usage; exit 2; }
[ -n "$STATE_DIR" ] || { echo "start-node: missing required parameter --state-dir: the host directory holding the framework state" >&2; usage; exit 2; }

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

# Directories and the key file are resolved to absolute
# paths here, before the kernel step: the autostart
# registration below records this run's arguments, and the
# recorded set must be the very set the steady-state run
# further down uses.
case "$DATA_DIR" in
  /*) ;;
  *) DATA_DIR="$PWD/$DATA_DIR" ;;
esac
case "$CA_DIR" in
  /*) ;;
  *) CA_DIR="$PWD/$CA_DIR" ;;
esac
case "$CACHE_DIR" in
  /*) ;;
  *) CACHE_DIR="$PWD/$CACHE_DIR" ;;
esac
case "$PAYLOAD_DIR" in
  /*) ;;
  *) PAYLOAD_DIR="$PWD/$PAYLOAD_DIR" ;;
esac
case "$KEY_FILE" in
  /*) ;;
  *) KEY_FILE="$PWD/$KEY_FILE" ;;
esac
case "$STATE_DIR" in
  /*) ;;
  *) STATE_DIR="$PWD/$STATE_DIR" ;;
esac

[ -d "$PAYLOAD_DIR" ] || { echo "start-node: the payload directory $PAYLOAD_DIR does not exist; the packaging extracts the set into ./payload (or name it with --payload-dir)" >&2; exit 1; }
[ -f "$PAYLOAD_DIR/$PROGRAM" ] || { echo "start-node: the payload directory $PAYLOAD_DIR does not carry the main program $PROGRAM the configuration names" >&2; exit 1; }

if [ ! -f "$KEY_FILE" ]; then
  openssl genrsa -3 -out "$KEY_FILE" 3072 2>/dev/null
  chmod 600 "$KEY_FILE"
  echo "start-node: generated the enclave signing key at $KEY_FILE"
  echo "start-node: NOTE: this key defines the signer fingerprint (MRSIGNER) of every manifest signed for this instance. Keep it, back it up, and do not replace it: a different key is a different signer."
fi

AUTOSTART_UNIT=/etc/systemd/system/$PROGRAM-autostart.service
SELF_PATH=$PWD/${0##*/}

run_root() {
  if [ "$(id -u)" = "0" ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    return 1
  fi
}

register_autostart() {
  unit_text="[Unit]
Description=ratls node start flow (registered by start-node.sh at the kernel step)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
ExecStart=$SELF_PATH --raft-adv \"$RAFT_ADV\" --data-dir \"$DATA_DIR\" --ca-dir \"$CA_DIR\" --cache-dir \"$CACHE_DIR\" --port \"$PORT\" --name \"$NAME\" --payload-dir \"$PAYLOAD_DIR\" --key-file \"$KEY_FILE\" --state-dir \"$STATE_DIR\"

[Install]
WantedBy=multi-user.target
"
  printf '%s' "$unit_text" | run_root tee "$AUTOSTART_UNIT" >/dev/null || return 1
  run_root systemctl daemon-reload || return 1
  run_root systemctl enable "$PROGRAM-autostart.service" >/dev/null || return 1
  return 0
}

if [ ! -f update-kernel.sh ]; then
  echo "start-node: update-kernel.sh is missing next to this script; the bundle is incomplete (rebuild it with docker/build.sh)" >&2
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
  $PROGRAM-autostart.service, enabled, whose start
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
  $PROGRAM-autostart.service FAILED (see the output
  above), so nothing will bring this start flow back on
  its own. Reboot the host, then run this script again by
  hand, with the same arguments:

    $SELF_PATH --raft-adv "$RAFT_ADV" --data-dir "$DATA_DIR" --ca-dir "$CA_DIR" --cache-dir "$CACHE_DIR" --port "$PORT" --name "$NAME" --payload-dir "$PAYLOAD_DIR" --key-file "$KEY_FILE" --state-dir "$STATE_DIR"
====================================================================

EOF
    fi
    exit 1 ;;
esac

if [ -f "$PROGRAM.tar" ]; then
  if [ -f "$PROGRAM.tar.sha256" ]; then
    sha256sum -c "$PROGRAM.tar.sha256" >/dev/null 2>&1 || {
      echo "start-node: $PROGRAM.tar does not match $PROGRAM.tar.sha256; the image file is damaged or was replaced" >&2
      exit 1
    }
  fi
  docker load -i "$PROGRAM.tar" >/dev/null
elif ! docker image inspect "$PROGRAM:latest" >/dev/null 2>&1; then
  echo "start-node: no $PROGRAM.tar in this directory and no $PROGRAM:latest image is loaded; bring the shell image file here first" >&2
  exit 1
fi

docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null

mkdir -p "$DATA_DIR" "$CA_DIR" "$CACHE_DIR" "$CACHE_DIR/oidc-publish" "$STATE_DIR"

# The deployment configuration reaches the instance in its
# environment: the .env next to this script is the packaging's
# record of it, sourced here as shell (its values are written
# for that), and the named set is passed explicitly.
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

exec docker run --rm --name "$NAME" --network ratls-net \
  --device /dev/sgx_enclave --device /dev/sgx_provision \
  -e RATLS_RAFT_ADV="$RAFT_ADV" \
  -e RATLS_MODE=sgx \
  -e PROGRAM="${PROGRAM:-}" \
  -e PLUGIN_FILE="${PLUGIN_FILE:-}" \
  -e REGISTRY_RPC="${REGISTRY_RPC:-}" \
  -e CONTRACT_ADDR="${CONTRACT_ADDR:-}" \
  -e CHAIN_ID="${CHAIN_ID:-}" \
  -e NODES="${NODES:-}" \
  -e GOOGLE_IDS="${GOOGLE_IDS:-}" \
  -e APPLE_IDS="${APPLE_IDS:-}" \
  -e GOOGLE_JWKS_URL="${GOOGLE_JWKS_URL:-}" \
  -e APPLE_JWKS_URL="${APPLE_JWKS_URL:-}" \
  -e DEMO_IDS="${DEMO_IDS:-}" \
  -e DEMO_JWKS_URL="${DEMO_JWKS_URL:-}" \
  -e DEMO_ISSUER="${DEMO_ISSUER:-}" \
  -e TCB_POLICY="${TCB_POLICY:-}" \
  -e COLLATERAL_URL="${COLLATERAL_URL:-}" \
  -e PCCS_URL="${PCCS_URL:-}" \
  -e NTP_SERVERS="${NTP_SERVERS:-}" \
  -e PLUGIN_SHA256="${PLUGIN_SHA256:-}" \
  -e RATLS_HOST_PLUGIN_MECHANISM="${RATLS_HOST_PLUGIN_MECHANISM:-}" \
  -p "$PORT:3000" -p "$RAFT_PORT:4002" \
  -v "$DATA_DIR:/data" \
  -v "$CA_DIR:/ca" \
  -v "$CACHE_DIR:/config" \
  -v "$CACHE_DIR/oidc-publish:/config-publish" \
  -v "$PAYLOAD_DIR:/payload:ro" \
  -v "$KEY_FILE:/run/secrets/enclave-key:ro" \
  -v "$STATE_DIR:/var/lib/xtee" \
  "$PROGRAM:latest"
