#!/bin/sh
# Start one embedded-form deployment from the framework
# shell image in this directory, on SGX hardware. The image
# runs only under gramine-sgx; without SGX devices this
# script refuses to start it.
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
#                       when absent, and then kept), mounted
#                       at the entrypoint's key path
#   the configuration   PROGRAM, EMBED_LIBRARY, REGISTRY_RPC
#                       and CONTRACT_ADDR from this command's
#                       environment (the same channel the
#                       build took them from), passed into
#                       the container's environment; the
#                       entry renders with it inside the
#                       instance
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
# The enclave's entrypoint is the embedding host program.
# What the host program does with the network is the host
# program's own business: this script publishes no ports and
# joins no container network, because the form carries no
# listener of its own to publish (the example host program
# opens none at all).
#
# Usage:
#   ./start-embed.sh --data-dir DIR --cache-dir DIR [--name NAME] \
#       [--payload-dir DIR] [--key-file FILE] [--state-dir DIR]
#
#   --data-dir    host directory holding the deployment's
#                 data, mounted at /data and created when
#                 missing (required)
#   --name        container name (default: the deployment's
#                 PROGRAM value from this command's
#                 environment)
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
# Before the deployment starts, this script runs the bundle's
# update-kernel.sh on this host: the kernel step. The enclave
# needs the host kernel to carry the SGX EAUG/EREMOVE race
# fix; the step checks the running kernel for the fix and
# replaces it only when the fix is absent. When it has just
# installed the fixed kernel, the fix is not in effect until
# the host reboots, so before it stops, this script
# registers a systemd unit, $PROGRAM-autostart.service,
# whose start command is this script with the same
# arguments this run was given, and enables it; the script
# then stops there, with the step's reboot demand as its
# last word, instead of starting the enclave on the unfixed
# kernel. Nothing asks anyone to run this script again by
# hand: after the reboot the unit runs this script, the
# kernel step finds the running kernel fixed, and the
# deployment starts; and the unit stays enabled, so every
# later reboot of the host brings the start flow back
# through the same unit with the same arguments. If
# registering the unit fails, the script says so by name,
# and says that running this script again by hand after
# the reboot is needed after all, rather than leaving the
# promise standing. The step runs as root (it re-runs
# itself through sudo when needed); the registration runs
# as root the same way.
#
# The image comes from $PROGRAM.tar next to this script
# when that file is present: its .sha256 is verified first
# when present too, and the tar is loaded with docker load.
# Nothing is built at start time; the render happens inside
# the instance, by design.
set -e
cd "$(dirname "$0")"

usage() {
  echo "usage: ./start-embed.sh --data-dir DIR --cache-dir DIR [--name NAME] [--payload-dir DIR] [--key-file FILE] [--state-dir DIR]" >&2
}

# The deployment's designated host program names the image,
# its tar file and the default container name: the value is
# the PROGRAM parameter of this command's environment, the
# same channel the build took it from; the fallback is the
# example host program's name, the value this form's builds
# use until a deployment names its host program otherwise.
if [ -z "${PROGRAM:-}" ]; then
  echo "start-embed: PROGRAM is not set in this command's environment: it names the deployment's designated host program, after which the image and the default container name are named" >&2
  exit 2
fi

DATA_DIR=""
CACHE_DIR=""
NAME=""
PAYLOAD_DIR=""
KEY_FILE=""
STATE_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir)
      [ $# -ge 2 ] || { echo "start-embed: --data-dir needs a value: the host directory holding this node's data" >&2; exit 2; }
      DATA_DIR=$2; shift 2 ;;
    --cache-dir)
      [ $# -ge 2 ] || { echo "start-embed: --cache-dir needs a value: the host directory holding this node's configuration cache area" >&2; exit 2; }
      CACHE_DIR=$2; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { echo "start-embed: --name needs a value: the container name" >&2; exit 2; }
      NAME=$2; shift 2 ;;
    --payload-dir)
      [ $# -ge 2 ] || { echo "start-embed: --payload-dir needs a value: the directory holding the payload set" >&2; exit 2; }
      PAYLOAD_DIR=$2; shift 2 ;;
    --key-file)
      [ $# -ge 2 ] || { echo "start-embed: --key-file needs a value: the enclave signing key file" >&2; exit 2; }
      KEY_FILE=$2; shift 2 ;;
    --state-dir)
      [ $# -ge 2 ] || { echo "start-embed: --state-dir needs a value: the host directory holding the framework state" >&2; exit 2; }
      STATE_DIR=$2; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *) echo "start-embed: unknown argument $1" >&2; usage; exit 2 ;;
  esac
done

[ -n "$DATA_DIR" ] || { echo "start-embed: missing required parameter --data-dir: the host directory holding this node's data (created when missing)" >&2; usage; exit 2; }
[ -n "$CACHE_DIR" ] || { echo "start-embed: missing required parameter --cache-dir: the host directory holding this node's configuration cache area (created when missing)" >&2; usage; exit 2; }
[ -n "$NAME" ] || { echo "start-embed: missing required parameter --name: the container name" >&2; usage; exit 2; }
[ -n "$PAYLOAD_DIR" ] || { echo "start-embed: missing required parameter --payload-dir: the directory holding the payload set the packaging extracted" >&2; usage; exit 2; }
[ -n "$KEY_FILE" ] || { echo "start-embed: missing required parameter --key-file: the enclave signing key file" >&2; usage; exit 2; }
[ -n "$STATE_DIR" ] || { echo "start-embed: missing required parameter --state-dir: the host directory holding the framework state" >&2; usage; exit 2; }

if [ ! -e /dev/sgx_enclave ]; then
  echo "start-embed: /dev/sgx_enclave is not present; the deployment runs only on SGX hardware" >&2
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

[ -d "$PAYLOAD_DIR" ] || { echo "start-embed: the payload directory $PAYLOAD_DIR does not exist; the packaging extracts the set into ./payload (or name it with --payload-dir)" >&2; exit 1; }
[ -f "$PAYLOAD_DIR/$PROGRAM" ] || { echo "start-embed: the payload directory $PAYLOAD_DIR does not carry the host program $PROGRAM the configuration names" >&2; exit 1; }

if [ ! -f "$KEY_FILE" ]; then
  openssl genrsa -3 -out "$KEY_FILE" 3072 2>/dev/null
  chmod 600 "$KEY_FILE"
  echo "start-embed: generated the enclave signing key at $KEY_FILE"
  echo "start-embed: NOTE: this key defines the signer fingerprint (MRSIGNER) of every manifest signed for this instance. Keep it, back it up, and do not replace it: a different key is a different signer."
fi

# The boot autostart (see the header): a systemd unit that
# invokes this script with this run's arguments, registered
# when the kernel step has installed the fixed kernel and
# this run stops at the step's reboot demand, so the start
# flow returns on its own after the reboot and after every
# later one.
AUTOSTART_UNIT=/etc/systemd/system/$PROGRAM-autostart.service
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
Description=ratls embedded deployment start flow (registered by start-embed.sh at the kernel step)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=simple
ExecStart=$SELF_PATH --data-dir \"$DATA_DIR\" --cache-dir \"$CACHE_DIR\" --name \"$NAME\" --payload-dir \"$PAYLOAD_DIR\" --key-file \"$KEY_FILE\" --state-dir \"$STATE_DIR\"

[Install]
WantedBy=multi-user.target
"
  printf '%s' "$unit_text" | run_root tee "$AUTOSTART_UNIT" >/dev/null || return 1
  run_root systemctl daemon-reload || return 1
  run_root systemctl enable "$PROGRAM-autostart.service" >/dev/null || return 1
  return 0
}

# The kernel step (see the header): a complete bundle always
# carries update-kernel.sh next to this script; its absence
# means the bundle is damaged, and the step's own failure
# stops the start, because the enclave must not run on a
# kernel the step could not check.
if [ ! -f update-kernel.sh ]; then
  echo "start-embed: update-kernel.sh is missing next to this script; the bundle is incomplete (rebuild it with docker/build-embed.sh)" >&2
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
    if register_autostart; then
      cat >&2 <<'EOF'

====================================================================
  KERNEL REPLACED: REBOOT THIS HOST

  start-embed: the fixed kernel is installed and set as the
  boot target, but this host is still RUNNING the unfixed
  kernel, so the deployment is not started in this run.
  Reboot the host. This run has registered the systemd unit
  $PROGRAM-autostart.service, enabled, whose start
  command is this script with the same arguments; after
  the reboot the unit runs it, the kernel step then finds
  the running kernel fixed, and the deployment starts. The
  unit stays enabled, so later reboots return the same way.
  No manual rerun is needed or asked for.
====================================================================

EOF
    else
      cat >&2 <<EOF

====================================================================
  KERNEL REPLACED: REBOOT THIS HOST, THEN RERUN THIS SCRIPT

  start-embed: the fixed kernel is installed and set as the
  boot target, but this host is still RUNNING the unfixed
  kernel, so the deployment is not started in this run.
  Registering the boot autostart unit
  $PROGRAM-autostart.service FAILED (see the output
  above), so nothing will bring this start flow back on
  its own. Reboot the host, then run this script again by
  hand, with the same arguments:

    $SELF_PATH --data-dir "$DATA_DIR" --cache-dir "$CACHE_DIR" --name "$NAME" --payload-dir "$PAYLOAD_DIR" --key-file "$KEY_FILE" --state-dir "$STATE_DIR"
====================================================================

EOF
    fi
    exit 1 ;;
esac

if [ -f "$PROGRAM.tar" ]; then
  if [ -f "$PROGRAM.tar.sha256" ]; then
    sha256sum -c "$PROGRAM.tar.sha256" >/dev/null 2>&1 || {
      echo "start-embed: $PROGRAM.tar does not match $PROGRAM.tar.sha256; the image file is damaged or was replaced" >&2
      exit 1
    }
  fi
  docker load -i "$PROGRAM.tar" >/dev/null
elif ! docker image inspect "$PROGRAM:latest" >/dev/null 2>&1; then
  echo "start-embed: no $PROGRAM.tar in this directory and no $PROGRAM:latest image is loaded; bring the shell image file here first" >&2
  exit 1
fi

mkdir -p "$DATA_DIR" "$CACHE_DIR" "$CACHE_DIR/oidc-publish" "$STATE_DIR"

exec docker run --rm --name "$NAME" \
  --device /dev/sgx_enclave --device /dev/sgx_provision \
  -e RATLS_MODE=sgx \
  -e PROGRAM="${PROGRAM:-}" \
  -e EMBED_LIBRARY="${EMBED_LIBRARY:-}" \
  -e REGISTRY_RPC="${REGISTRY_RPC:-}" \
  -e CONTRACT_ADDR="${CONTRACT_ADDR:-}" \
  -v "$DATA_DIR:/data" \
  -v "$CACHE_DIR:/config" \
  -v "$CACHE_DIR/oidc-publish:/config-publish" \
  -v "$PAYLOAD_DIR:/payload:ro" \
  -v "$KEY_FILE:/run/secrets/enclave-key:ro" \
  -v "$STATE_DIR:/var/lib/xtee" \
  "$PROGRAM:latest"
