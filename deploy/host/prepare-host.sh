#!/usr/bin/env bash
# prepare-host.sh -- prepare an Ubuntu SGX host to run the
# combined ratls node natively, with no container.
#
# This is the environment layer of the host deployment form
# (deploy/host/): everything installed here belongs to the
# host and is versioned with the environment, never pushed by
# the deployment system. The deployment system (Spug) drops
# the application payload (the node binary and its
# accompanying files) at its own drop point and calls the
# entry program by its bare name; the entry copies the drop
# into the run location prepared here. See
# deploy/host/README.md.
#
# The script is idempotent: every step checks what is already
# in place and only does the missing work, so it can be rerun
# after a host change, a Gramine asset update, or an entry
# update, and it ends with a self-check that names anything
# still missing. It installs:
#
#   * the fixed host kernel, through the kernel step in
#     deploy/kernel/update-kernel.sh: the running kernel is
#     checked for the SGX EAUG/EREMOVE race fix and replaced
#     only when the fix is absent; when a replacement
#     happens, the fix takes effect only at the next reboot,
#     and the reboot notice is repeated as this script's
#     final output, after the self-check;
#   * the Intel SGX runtime: the PSW with the AESM service
#     (enabled and running as the system aesmd service), the
#     DCAP quote components and the QCNL configuration, with
#     the initial PCCS URL written into it;
#   * the patched Gramine release asset for this repository's
#     patch state (downloaded from the repository's GitHub
#     releases, SHA-256 verified, installed over /), the same
#     asset the container build consumes;
#   * the entry program ratls-node-host and the manifest
#     template, at the fixed location /opt/ratls-host, with
#     the entry linked into PATH at /usr/local/bin;
#   * the operator configuration file /etc/ratls-host/
#     config.env (written once; never overwritten afterwards)
#     and the enclave signing key (generated once when absent,
#     with a loud notice: it defines this host's signer
#     fingerprint);
#   * the runtime directories: the payload's run location,
#     the state directory, the data directory the manifest
#     mounts, and the PCCS channel directory.
#
# Environment knobs (all optional):
#   PCCS_URL            initial PCCS URL for the QCNL
#                       configuration (default: the Intel PCS
#                       endpoint, the container build's baked
#                       default)
#   GRAMINE_TAG         release tag of the patched Gramine
#                       asset (default: computed from this
#                       checkout's gramine-patches/ by
#                       gramine-patches/asset-identity.sh)
#   GRAMINE_RELEASE_REPO  repository publishing the asset
#                       (default: xnetsc/xtee)
#   GRAMINE_ASSET_BASE  base URL the asset and its .sha256
#                       are fetched from (default: the
#                       release's download URL in
#                       GRAMINE_RELEASE_REPO; point it at an
#                       internal mirror of the release assets
#                       on hosts whose egress cannot reach
#                       GitHub)
#   GRAMINE_INSTALL_ROOT  where the asset tree is installed
#                       (default: /)
#   INSTALL_DIR         entry installation (default:
#                       /opt/ratls-host)
#   CONFIG_DIR          configuration (default: /etc/ratls-host)
#   STATE_DIR           entry state (default: /var/lib/ratls-host)
#   DATA_DIR            node data (default: /data)
#   QCNL_DIR            PCCS channel (default: /qcnl)
#   SIGN_KEY            enclave signing key path (default:
#                       $CONFIG_DIR/enclave-key.pem)
#   KERNEL_RELEASE, KERNEL_ASSET_BASE, KERNEL_RELEASE_REPO,
#   KERNEL_RELEASE_TAG  passed through to the kernel step
#                       (deploy/kernel/update-kernel.sh); see
#                       that script for their meaning.
#
# Run it as root (or through sudo, which it re-execs).
set -euo pipefail
cd "$(dirname "$0")"
HOST_DIR=$PWD
REPO_DIR=$(cd "$HOST_DIR/../.." && pwd)

PCCS_URL=${PCCS_URL:-https://api.trustedservices.intel.com/sgx/certification/v4/}
GRAMINE_RELEASE_REPO=${GRAMINE_RELEASE_REPO:-xnetsc/xtee}
GRAMINE_INSTALL_ROOT=${GRAMINE_INSTALL_ROOT:-/}
INSTALL_DIR=${INSTALL_DIR:-/opt/ratls-host}
CONFIG_DIR=${CONFIG_DIR:-/etc/ratls-host}
STATE_DIR=${STATE_DIR:-/var/lib/ratls-host}
APP_DIR=${APP_DIR:-/app}
DATA_DIR=${DATA_DIR:-/data}
QCNL_DIR=${QCNL_DIR:-/qcnl}
SIGN_KEY=${SIGN_KEY:-$CONFIG_DIR/enclave-key.pem}
PATH_LINK=/usr/local/bin/ratls-node-host

if [ "$(id -u)" != "0" ]; then
  if command -v sudo >/dev/null 2>&1; then
    echo "prepare-host: not running as root; re-running through sudo" >&2
    exec sudo -E bash "$HOST_DIR/prepare-host.sh"
  fi
  echo "prepare-host: this script must run as root (it installs packages, the Gramine tree and system services)" >&2
  exit 1
fi

say() { printf 'prepare-host: %s\n' "$*"; }

# ---------------------------------------------------------------------------
# The kernel step: the one implementation is
# deploy/kernel/update-kernel.sh in this checkout. It checks
# the running kernel for the SGX EAUG/EREMOVE race fix by
# disassembly and replaces the kernel only when the fix is
# absent; a host whose kernel already carries the fix (this
# fixed kernel itself, or any other build of the same fix)
# makes the step a no-op. When it installs the fixed kernel,
# the fix is not in effect until the host reboots: remember
# that here and repeat the notice as this script's final
# output, after the self-check.
# ---------------------------------------------------------------------------
KERNEL_SCRIPT=$REPO_DIR/deploy/kernel/update-kernel.sh
[ -f "$KERNEL_SCRIPT" ] || {
  echo "prepare-host: $KERNEL_SCRIPT is missing; this checkout is incomplete (the kernel step is part of the preparation)" >&2
  exit 1
}
KERNEL_REBOOT=0
KERNEL_OUT=$(bash "$KERNEL_SCRIPT" 2>&1) || {
  printf '%s\n' "$KERNEL_OUT"
  echo "prepare-host: the kernel step failed (see its output above); the host is not prepared" >&2
  exit 1
}
printf '%s\n' "$KERNEL_OUT"
case "$KERNEL_OUT" in
  *KERNEL_STEP_RESULT=installed-reboot-required*) KERNEL_REBOOT=1 ;;
esac

# ---------------------------------------------------------------------------
# Packages: the SGX runtime and the Gramine tooling's needs.
# The package set mirrors the container image's gramine-base
# and node stages (the same Intel repository, the same
# packages), plus the DCAP quote provider library that
# carries the QCNL configuration and the SGX runtime
# libraries the tarball-installed Gramine links against.
# ---------------------------------------------------------------------------
SGX_REPO_LIST=/etc/apt/sources.list.d/intel-sgx.list
SGX_KEYRING=/etc/apt/keyrings/intel-sgx.gpg
# Bootstrap: the repository key fetch below needs curl and
# gpg, which a minimal base system does not necessarily
# carry yet (the official container base image carries
# neither). Both are in the package set installed further
# down; bring just the fetch tools forward when missing.
if ! command -v curl >/dev/null 2>&1 || ! command -v gpg >/dev/null 2>&1; then
  say "installing the bootstrap tools the repository setup needs (curl, gnupg, ca-certificates)"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl gnupg ca-certificates
fi
if [ ! -f "$SGX_KEYRING" ]; then
  say "installing the Intel SGX package repository key"
  mkdir -p /etc/apt/keyrings
  curl -fsSL https://download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key \
    | gpg --dearmor -o "$SGX_KEYRING"
fi
if [ ! -f "$SGX_REPO_LIST" ]; then
  say "adding the Intel SGX package repository"
  echo "deb [signed-by=$SGX_KEYRING] https://download.01.org/intel-sgx/sgx_repo/ubuntu noble main" \
    > "$SGX_REPO_LIST"
fi

PACKAGES=(
  curl gnupg ca-certificates lsb-release
  python3 python3-click python3-cryptography python3-jinja2
  python3-pyelftools python3-tomli python3-tomli-w python3-voluptuous
  libcurl4t64 libprotobuf-c1
  sgx-aesm-service libsgx-aesm-pce-plugin libsgx-aesm-ecdsa-plugin
  libsgx-aesm-quote-ex-plugin libsgx-dcap-default-qpl
  libsgx-urts libsgx-enclave-common
)
MISSING=()
for p in "${PACKAGES[@]}"; do
  dpkg -s "$p" >/dev/null 2>&1 || MISSING+=("$p")
done
if [ "${#MISSING[@]}" -gt 0 ]; then
  say "installing packages: ${MISSING[*]}"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${MISSING[@]}"
else
  say "all packages already installed"
fi

# ---------------------------------------------------------------------------
# QCNL configuration: the quote provider reads the PCCS URL
# from these files when the AESM service starts; the package's
# own default names a local PCCS that does not exist, so the
# initial URL is written in here, exactly as the container
# build bakes it. Later changes arrive over the node's PCCS
# channel and are applied by the entry's supervisor.
# ---------------------------------------------------------------------------
QCNL_CONF=/etc/sgx_default_qcnl.conf
QPL_CONF=/etc/sgx_default_qpl.conf
if [ ! -f "$QCNL_CONF" ]; then
  echo "prepare-host: $QCNL_CONF is missing after installing libsgx-dcap-default-qpl; the DCAP quote provider has no configuration to read" >&2
  exit 1
fi
CURRENT_PCCS=$(sed -n 's/.*"pccs_url": "\([^"]*\)".*/\1/p' "$QCNL_CONF" | head -n 1)
if [ "$CURRENT_PCCS" != "$PCCS_URL" ]; then
  say "writing the initial PCCS URL into the QCNL configuration ($PCCS_URL)"
  ESC=$(printf '%s' "$PCCS_URL" | sed 's/[&|\\]/\\&/g')
  sed -i -E "s|\"pccs_url\": \"[^\"]*\"|\"pccs_url\": \"$ESC\"|" "$QCNL_CONF"
  grep -q "\"pccs_url\": \"$ESC\"" "$QCNL_CONF" || {
    echo "prepare-host: rewriting the PCCS URL in $QCNL_CONF did not take; the file does not carry the expected pccs_url field" >&2
    exit 1
  }
fi
cp -f "$QCNL_CONF" "$QPL_CONF"

# ---------------------------------------------------------------------------
# The AESM service: the system's own service (the container
# form runs a private copy inside the image; the host form
# deliberately does not). Enabled and running here; the
# entry's supervisor restarts it when the node publishes a
# new PCCS URL, it does not start its own.
# ---------------------------------------------------------------------------
if [ -d /run/systemd/system ]; then
  systemctl enable aesmd >/dev/null 2>&1 || true
  systemctl is-active --quiet aesmd || systemctl start aesmd
else
  service aesmd start || true
fi
waited=0
while [ ! -S /var/run/aesmd/aesm.socket ]; do
  waited=$((waited + 1))
  if [ "$waited" -gt 30 ]; then
    echo "prepare-host: the AESM service did not create /var/run/aesmd/aesm.socket within 30 seconds; check the aesmd service state" >&2
    exit 1
  fi
  sleep 1
done
say "the AESM service is running (socket /var/run/aesmd/aesm.socket)"

# ---------------------------------------------------------------------------
# The patched Gramine asset: the same release asset the
# container build downloads (docker/build.sh), identified by
# gramine-patches/asset-identity.sh over this checkout's
# patch state, SHA-256 verified against the published
# checksum file, and installed over the install root. The
# marker records what was installed, so a rerun with the same
# patch state downloads nothing.
# ---------------------------------------------------------------------------
if [ -n "${GRAMINE_TAG:-}" ]; then
  TAG=$GRAMINE_TAG
else
  TAG=$(sh "$REPO_DIR/gramine-patches/asset-identity.sh" | sed -n 's/^tag=//p')
fi
ASSET=$TAG.tar.gz
MARKER=$INSTALL_DIR/gramine-release
mkdir -p "$INSTALL_DIR"
if [ -f "$MARKER" ] && grep -q "^tag=$TAG\$" "$MARKER" && command -v gramine-sgx >/dev/null 2>&1; then
  say "the patched Gramine $TAG is already installed (marker $MARKER)"
else
  URL="${GRAMINE_ASSET_BASE:-https://github.com/$GRAMINE_RELEASE_REPO/releases/download/$TAG}/$ASSET"
  TMP=$(mktemp -d)
  say "downloading the patched Gramine asset $ASSET from $URL"
  if ! curl -fsSL -o "$TMP/$ASSET" "$URL" || ! curl -fsSL -o "$TMP/$ASSET.sha256" "$URL.sha256"; then
    echo "prepare-host: downloading the patched Gramine asset $ASSET (release $TAG) from $URL failed (see the curl error above)." >&2
    echo "This script never compiles Gramine. Check this host's egress to github.com and rerun; the script is idempotent and resumes from this step." >&2
    echo "If the download succeeds elsewhere and only this host cannot reach it: the asset is published by the gramine-release workflow whenever gramine-patches/ changes, as release $TAG in $GRAMINE_RELEASE_REPO." >&2
    rm -rf "$TMP"
    exit 1
  fi
  (cd "$TMP" && sha256sum -c "$ASSET.sha256")
  say "installing $ASSET over $GRAMINE_INSTALL_ROOT (checksum verified)"
  mkdir -p "$GRAMINE_INSTALL_ROOT"
  tar -xzf "$TMP/$ASSET" -C "$GRAMINE_INSTALL_ROOT"
  if [ "$GRAMINE_INSTALL_ROOT" = "/" ]; then
    ldconfig
  fi
  {
    echo "tag=$TAG"
    echo "asset=$ASSET"
    echo "sha256=$(cut -d' ' -f1 "$TMP/$ASSET.sha256")"
    echo "repo=$GRAMINE_RELEASE_REPO"
  } > "$MARKER"
  rm -rf "$TMP"
fi

# ---------------------------------------------------------------------------
# The entry program and its environment assets: installed at
# the fixed location, the entry linked into PATH so the
# deployment system calls it by its bare name. The manifest
# template installed here is the environment-layer copy of
# the node's manifest template (deploy/host/ maintains it
# alongside this script); the trusted-file generator is
# installed from the repository's docker/ directory, its one
# source.
# ---------------------------------------------------------------------------
mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/lib"
install -m 0755 "$HOST_DIR/ratls-node-host" "$INSTALL_DIR/bin/ratls-node-host"
install -m 0644 "$HOST_DIR/node.manifest.template" "$INSTALL_DIR/lib/node.manifest.template"
install -m 0755 "$REPO_DIR/docker/gen-trusted-files.py" "$INSTALL_DIR/lib/gen-trusted-files.py"
ln -sfn "$INSTALL_DIR/bin/ratls-node-host" "$PATH_LINK"
say "installed the entry program at $INSTALL_DIR/bin/ratls-node-host (PATH link $PATH_LINK)"

# ---------------------------------------------------------------------------
# Operator configuration and the signing key: written once.
# The config file carries the finalize step's key names; the
# operator fills the deployment's values in. The signing key
# is generated on first preparation when absent, exactly as
# the finalize step generates one for a first deployment.
# ---------------------------------------------------------------------------
mkdir -p "$CONFIG_DIR"
if [ ! -f "$CONFIG_DIR/config.env" ]; then
  cat > "$CONFIG_DIR/config.env" <<'EOF'
# ratls node host configuration, read by ratls-node-host.
# Operator inputs: the values the manifest is rendered and
# signed with, under the same key names as the container
# build's .env. Changing a value here changes the next
# render, and with it the enclave measurement: after a
# change, start the node again (ratls-node-host start); it
# prints the new MEASUREMENT.
#
# REGISTRY_RPC is the chain RPC endpoint, CONTRACT_ADDR
# the registry address, CHAIN_ID the chain id.
REGISTRY_RPC=http://127.0.0.1:8545
CONTRACT_ADDR=
CHAIN_ID=31337
# The node list: a JSON array of advertised raft
# addresses. This file is read as shell: write the value
# with its double quotes escaped, exactly like the
# container build's .env, for example
#   NODES="[\"node1:4002\",\"node2:4002\"]"
NODES=
# This node's advertised raft address, host:port, reachable
# by the other nodes. It is passed through to the node at
# start time and never enters the signed manifest, so every
# node of a deployment shares one measurement.
RATLS_RAFT_ADV=
# OAuth audiences and endpoints (empty when unused).
GOOGLE_IDS=
APPLE_IDS=
GOOGLE_JWKS_URL=
APPLE_JWKS_URL=
DEMO_IDS=
DEMO_JWKS_URL=
DEMO_ISSUER=
# DCAP verification inputs (empty = the built-in defaults).
TCB_POLICY=
COLLATERAL_URL=
PCCS_URL=
# Coordinated-clock servers, comma-separated.
NTP_SERVERS=
# Optional: pin the business library's SHA-256; a payload
# whose library hashes differently is refused at render.
PLUGIN_SHA256=
# The business library loading mechanism: capi or goplugin.
RATLS_HOST_PLUGIN_MECHANISM=capi
EOF
  say "wrote $CONFIG_DIR/config.env (fill in the deployment's values before the first start)"
else
  say "$CONFIG_DIR/config.env already exists; leaving it untouched"
fi

if [ ! -f "$SIGN_KEY" ]; then
  openssl genrsa -3 -out "$SIGN_KEY" 3072 2>/dev/null
  chmod 600 "$SIGN_KEY"
  say "generated the enclave signing key at $SIGN_KEY"
  say "NOTE: this key defines the signer fingerprint (MRSIGNER) of every manifest signed on this host. Keep it, back it up, and do not replace it: a different key is a different signer."
else
  say "the enclave signing key $SIGN_KEY already exists; leaving it untouched"
fi

mkdir -p "$STATE_DIR" "$DATA_DIR/db" "$QCNL_DIR"
# The payload's run location: a real directory owned by the
# environment. The entry copies each delivered drop into it;
# the deployment system's own drop point is elsewhere.
if [ ! -e "$APP_DIR" ]; then
  mkdir -p "$APP_DIR"
fi
say "runtime directories ready: $STATE_DIR, $DATA_DIR/db, $QCNL_DIR, run location $APP_DIR"

# ---------------------------------------------------------------------------
# Self-check: name anything that is still missing, in the
# terms an operator can act on.
# ---------------------------------------------------------------------------
FAIL=0
check() {
  # check <ok:0/1> <what> <how-to-fix>
  if [ "$1" = "0" ]; then
    say "ok: $2"
  else
    say "MISSING: $2 -- $3"
    FAIL=1
  fi
}
[ -e /dev/sgx_enclave ]; check $? "SGX device /dev/sgx_enclave" "this host has no SGX device or the sgx kernel module is not loaded"
[ -e /dev/sgx_provision ]; check $? "SGX device /dev/sgx_provision" "the provisioning device is absent; quote generation needs it"
[ -S /var/run/aesmd/aesm.socket ]; check $? "AESM service socket /var/run/aesmd/aesm.socket" "check the aesmd service (systemctl status aesmd)"
command -v gramine-sgx >/dev/null 2>&1; check $? "gramine-sgx on PATH" "the patched Gramine asset is not installed; rerun this script"
gramine-sgx --version >/dev/null 2>&1; check $? "gramine-sgx runs" "the installed Gramine does not run; check its library dependencies (ldd on the loader)"
command -v gramine-manifest >/dev/null 2>&1 && command -v gramine-sgx-sign >/dev/null 2>&1; check $? "gramine-manifest and gramine-sgx-sign on PATH" "the patched Gramine asset is not installed; rerun this script"
[ -f "$QCNL_CONF" ] && grep -q '"pccs_url"' "$QCNL_CONF"; check $? "QCNL configuration $QCNL_CONF" "install libsgx-dcap-default-qpl"
[ -x "$PATH_LINK" ]; check $? "entry program callable by bare name ($PATH_LINK)" "rerun this script"
"$PATH_LINK" status >/dev/null 2>&1 || [ $? = "1" ]; check $? "entry program answers a bare-name status call" "run: ratls-node-host status"
[ -r "$SIGN_KEY" ]; check $? "signing key $SIGN_KEY readable" "point SIGN_KEY at the operator key"
[ -f "$INSTALL_DIR/lib/node.manifest.template" ]; check $? "manifest template installed at $INSTALL_DIR/lib/" "rerun this script"
[ -d "$APP_DIR" ] && [ ! -L "$APP_DIR" ]; check $? "payload run location $APP_DIR is a real directory" "the run location is the environment's own directory, not a symlink: remove the symlink and rerun"
if [ "$FAIL" != "0" ]; then
  echo "prepare-host: the self-check found missing pieces (above); the host is not ready" >&2
  exit 1
fi
say "self-check passed: the host is ready. Next: fill in $CONFIG_DIR/config.env, have the deployment system deliver the payload to its drop point, and call: ratls-node-host start"
if [ "$KERNEL_REBOOT" = "1" ]; then
  cat <<EOF

====================================================================
  KERNEL REPLACED: A REBOOT IS REQUIRED

  The kernel step installed the fixed kernel and set it as
  the boot target, but this host is still RUNNING the
  unfixed kernel. The EAUG/EREMOVE race fix is NOT in
  effect, and the node must not be started, until the host
  reboots into the new kernel.

  Reboot at the next maintenance moment, then rerun this
  script (it is idempotent and will report the kernel step
  as a no-op) before the first node start. The previous
  kernel remains installed and listed in the boot menu as
  the fallback entry.
====================================================================

EOF
fi
