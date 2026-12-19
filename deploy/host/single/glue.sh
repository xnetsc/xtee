#!/usr/bin/env bash
# ratls-node-host.sh -- the host-native environment
# preparation for the combined ratls node, as ONE
# self-contained file.
#
# This file is the whole delivery for the host (no-container)
# form. The operator receives this file and nothing else: no
# repository checkout, no configuration file, no companion
# scripts. Run it once on an Ubuntu SGX host:
#
#   sudo bash ratls-node-host.sh
#
# and it prepares the host completely, in this order:
#
#   1. Host preparation: the Intel SGX runtime (the PSW with
#      the system AESM service, the DCAP quote components
#      and the QCNL configuration with the initial PCCS
#      URL), and the patched Gramine release asset
#      (downloaded from this project's GitHub releases,
#      SHA-256 verified, installed over /).
#   2. The environment layer: the entry program
#      ratls-node-host, the manifest template and the
#      trusted-file generator, all embedded in this file and
#      written out under /opt/ratls-host, the entry linked
#      into PATH; the operator configuration file
#      /etc/ratls-host/config.env, seeded from this command's
#      own environment (below); the enclave signing key,
#      generated once when absent (it defines this host's
#      signer fingerprint; keep it and back it up); and the
#      runtime directories.
#   3. The kernel step, last. The node needs the host kernel
#      to carry the fix for the SGX driver's EAUG/EREMOVE
#      data race (a page removed while a fault on it is
#      being served can leave a dangling PTE to a freed EPC
#      page, after which the enclave thread that touches the
#      page never returns). The step checks the running
#      kernel for the fix by disassembly and replaces it
#      only when the fix is absent: it downloads the fixed
#      kernel's packages from this project's kernel release
#      (SHA-256 verified against values compiled into this
#      file), installs them, and sets the fixed kernel as
#      the boot target with the previous kernel kept as the
#      fallback. When it has installed the kernel, the run
#      ends there: its last output is a prominent demand to
#      reboot, because the fix is not in effect until the
#      host reboots. A kernel that already carries the fix
#      (including the fixed kernel itself) makes the step a
#      no-op, and the run ends with the readiness summary.
#
# That is the whole job, and its ending needs nothing from
# anyone afterwards. This file is environment preparation
# only: it neither carries nor starts the node, it leaves
# no process of this deployment running, and it registers
# no autostart. The deployment system (Spug) later pushes
# the payload (the node binary ratls-node and the business
# library business.so, plus any dependency libraries
# packaged with it) to its drop point and calls the entry
# by name with the drop point as its argument, once per
# push:
#
#   ratls-node-host start /path/to/the/pushed/payload
#
# The entry does that call's work (mirror the payload into
# the run location, render and sign the manifest, start or
# take over the node under its content-hash semantics,
# print the measurement block) and the call returns; the
# supervisor the first start launches stays with the node
# it started, supervising it from then on, and at that
# first launch, not before, the entry registers its own
# boot autostart (a systemd unit for its supervise
# command), so a later host reboot, including the one the
# kernel step demanded, brings the node back with no
# command from anyone. No flow in this deployment asks for
# this script, or any script, to be run again after a
# reboot or at any other time.
#
# Everything this file needs is either embedded in it (the
# entry program, the manifest template, the trusted-file
# generator, the kernel step) or downloaded by it from the
# project's releases with SHA-256 verification (the Gramine
# asset and the kernel packages). It never reads a
# repository checkout, and it takes no payload and no
# arguments.
#
# The deployment configuration can be seeded through this
# command's environment (there is no configuration file to
# prepare): REGISTRY_RPC, CONTRACT_ADDR, CHAIN_ID, NODES (a
# JSON array of raft addresses), RATLS_RAFT_ADV (this node's
# advertised raft address), the OAuth values (GOOGLE_IDS,
# APPLE_IDS, GOOGLE_JWKS_URL, APPLE_JWKS_URL, DEMO_IDS,
# DEMO_JWKS_URL, DEMO_ISSUER), TCB_POLICY, COLLATERAL_URL,
# PCCS_URL, NTP_SERVERS, PLUGIN_SHA256 and
# RATLS_HOST_PLUGIN_MECHANISM. Values given here are written
# into /etc/ratls-host/config.env, which the entry reads as
# its standing defaults; the deployment system passes the
# same set with each of its calls, and a value passed with a
# call wins over the file for that call. Seeding is optional:
# nothing in this run requires any of these values, because
# starting the node is not this run's business. Four values
# have built-in defaults when nothing sets them: NTP_SERVERS,
# TCB_POLICY, COLLATERAL_URL and PCCS_URL (see the entry).
#
# Other commands, once the preparation above has installed
# the entry (they forward to it and need nothing else here):
#   ratls-node-host.sh status | stop | rollback | check
#
# Location and release knobs (environment, all optional):
#   INSTALL_DIR (default /opt/ratls-host), CONFIG_DIR
#   (/etc/ratls-host), STATE_DIR (/var/lib/ratls-host),
#   APP_DIR (/app), DATA_DIR (/data), QCNL_DIR (/qcnl),
#   SIGN_KEY ($CONFIG_DIR/enclave-key.pem)
#   GRAMINE_TAG (default: the asset pinned below),
#   GRAMINE_RELEASE_REPO (xnetsc/xtee), GRAMINE_ASSET_BASE
#   (a mirror base URL for the asset), GRAMINE_INSTALL_ROOT (/)
#   KERNEL_RELEASE, KERNEL_RELEASE_REPO, KERNEL_RELEASE_TAG,
#   KERNEL_ASSET_BASE: the kernel step's knobs, as in its
#   own header section below.
#
# The configuration set and the layout, in one place. The
# entry this file installs points here for both, and this
# header is the only documentation the operator receives.
#
# The deployment configuration set is the keys the
# preparation seeds into /etc/ratls-host/config.env from
# this command's environment, and the same set the
# deployment system may pass with each of its calls (a
# value passed with a call wins over the file for that
# call): REGISTRY_RPC, CONTRACT_ADDR, CHAIN_ID, NODES (a
# JSON array of raft addresses), RATLS_RAFT_ADV (this
# node's advertised raft address), GOOGLE_IDS, APPLE_IDS,
# GOOGLE_JWKS_URL, APPLE_JWKS_URL, DEMO_IDS, DEMO_JWKS_URL,
# DEMO_ISSUER, TCB_POLICY, COLLATERAL_URL, PCCS_URL,
# NTP_SERVERS, PLUGIN_SHA256 and
# RATLS_HOST_PLUGIN_MECHANISM (the business library's
# form, capi or goplugin; capi is seeded when nothing sets
# it). Four of the set have built-in defaults when nothing
# sets them: NTP_SERVERS, TCB_POLICY, COLLATERAL_URL and
# PCCS_URL (the product's own values, listed in the
# entry). What each key controls is the top-level README's
# configuration table; the set itself is this list.
#
# The layout the preparation leaves on the host (each
# directory is the default of the location knob of the
# same name in the list above):
#   /opt/ratls-host (INSTALL_DIR): bin/ratls-node-host,
#     the entry program; lib/node.manifest.template and
#     lib/gen-trusted-files.py, the assets it runs with;
#     and the Gramine release marker.
#   /usr/local/bin/ratls-node-host: a symlink to the
#     entry, so the deployment system calls it by bare
#     name.
#   /etc/ratls-host (CONFIG_DIR): config.env, the
#     standing configuration file the entry reads, and
#     enclave-key.pem, the signing key generated once.
#   /var/lib/ratls-host (STATE_DIR): the entry's records:
#     the run directory with the node log, the supervisor
#     log and the process records, the payload hash and
#     measurement records, and the snapshot a rollback
#     restores.
#   /app (APP_DIR): the run location: the entry mirrors
#     the pushed payload here, and the render, the
#     signature and the enclave anchor on this location.
#   /data (DATA_DIR): the node's data directory (the
#     database under db/).
#   /qcnl (QCNL_DIR): the QCNL configuration for quote
#     generation, holding the PCCS URL exchange between
#     the entry and the quote provider.
#
# This file is generated by deploy/host/build-single.sh from
# the parts in the repository (the glue in deploy/host/
# single/, the entry in deploy/host/ratls-node-host, the
# manifest template, docker/gen-trusted-files.py and
# deploy/kernel/update-kernel.sh); the generated file is the
# deliverable, and the parts are its sources.
set -euo pipefail

PROG=$(basename "$0")
GRAMINE_TAG_PIN=gramine-1.9-b567f6580520

PCCS_URL=${PCCS_URL:-}
GRAMINE_TAG=${GRAMINE_TAG:-$GRAMINE_TAG_PIN}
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
ENTRY_BIN=$INSTALL_DIR/bin/ratls-node-host

say() { printf '%s: %s\n' "$PROG" "$*"; }

usage() {
  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
esac

if [ "$(id -u)" != "0" ]; then
  if command -v sudo >/dev/null 2>&1; then
    echo "$PROG: not running as root; re-running through sudo" >&2
    exec sudo -E bash "$0" "$@"
  fi
  echo "$PROG: this script must run as root (it installs packages, a kernel, the Gramine tree and system services)" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# Mode dispatch: the operational commands forward to the
# installed entry. They are the only modes that do not run
# the preparation, and they need the entry to exist already.
# The preparation itself takes no arguments: a payload path
# is the entry's argument (the deployment system's call),
# never this script's.
# ---------------------------------------------------------------------------
case "${1:-}" in
  status|stop|rollback|check|supervise)
    if [ ! -x "$ENTRY_BIN" ]; then
      echo "$PROG: $ENTRY_BIN is not installed; run the preparation first (this same file with no arguments)" >&2
      exit 1
    fi
    exec "$ENTRY_BIN" "$@"
    ;;
  "")
    ;;
  *)
    echo "$PROG: this script takes no arguments (it prepares the host; the payload is the entry's business, called by the deployment system). See the header of this file." >&2
    exit 2
    ;;
esac

EMBED_DIR=$(mktemp -d)
trap 'rm -rf "$EMBED_DIR"' EXIT

# ---------------------------------------------------------------------------
# Bootstrap tools: this run fetches a repository key with
# curl and gpg before anything else, downloads release
# assets with curl, and the kernel check at the end
# disassembles the running kernel. A clean Ubuntu does not
# necessarily carry the tools; install what is missing,
# naming it. (apt-get itself is the one tool every Ubuntu
# has.)
# ---------------------------------------------------------------------------
BOOTSTRAP_PKGS=()
command -v curl >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(curl ca-certificates)
command -v gpg >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(gnupg)
command -v objdump >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(binutils)
command -v readelf >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(binutils)
command -v zstd >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(zstd)
command -v xz >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(xz-utils)
command -v lz4 >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(lz4)
python3 -c "import cryptography" >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(python3-cryptography)
python3 -c "import elftools" >/dev/null 2>&1 || BOOTSTRAP_PKGS+=(python3-pyelftools)
if [ "${#BOOTSTRAP_PKGS[@]}" -gt 0 ]; then
  say "installing the bootstrap tools this script needs: ${BOOTSTRAP_PKGS[*]}"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${BOOTSTRAP_PKGS[@]}"
fi

# ---------------------------------------------------------------------------
# Embedded files. Each write_* function materializes one
# file embedded in this script (the entry program, the
# manifest template, the trusted-file generator, the kernel
# step) at the path given as its argument.
# ---------------------------------------------------------------------------
write_update_kernel() {
  cat > "$1" <<'RATLS_EOF_UPDATE_KERNEL'
@@CONTENT:update-kernel@@
RATLS_EOF_UPDATE_KERNEL
}

write_entry() {
  cat > "$1" <<'RATLS_EOF_ENTRY'
@@CONTENT:entry@@
RATLS_EOF_ENTRY
}

write_template() {
  cat > "$1" <<'RATLS_EOF_TEMPLATE'
@@CONTENT:template@@
RATLS_EOF_TEMPLATE
}

write_gen_trusted() {
  cat > "$1" <<'RATLS_EOF_GEN_TRUSTED'
@@CONTENT:gen-trusted@@
RATLS_EOF_GEN_TRUSTED
}

write_proof_bundle() {
  cat > "$1" <<'RATLS_EOF_PROOF_BUNDLE'
@@CONTENT:proof-bundle@@
RATLS_EOF_PROOF_BUNDLE
}

write_spec() {
  cat > "$1" <<'RATLS_EOF_SPEC'
@@CONTENT:spec@@
RATLS_EOF_SPEC
}

# ---------------------------------------------------------------------------
# Step 1, host preparation: the Intel SGX runtime. The
# package set mirrors the container image's gramine-base and
# node stages (the same Intel repository, the same
# packages), plus the DCAP quote provider library that
# carries the QCNL configuration.
# ---------------------------------------------------------------------------
SGX_REPO_LIST=/etc/apt/sources.list.d/intel-sgx.list
SGX_KEYRING=/etc/apt/keyrings/intel-sgx.gpg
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
  say "all SGX runtime packages already installed"
fi

# ---------------------------------------------------------------------------
# QCNL configuration: the quote provider reads the PCCS URL
# from these files when the AESM service starts; the
# package's own default names a local PCCS that does not
# exist, so the initial URL is written in here (the PCCS_URL
# of this command's environment, or the Intel PCS endpoint
# when it is unset), exactly as the container build bakes
# it. Later changes arrive over the node's PCCS channel and
# are applied by the entry's supervisor.
# ---------------------------------------------------------------------------
QCNL_CONF=/etc/sgx_default_qcnl.conf
QPL_CONF=/etc/sgx_default_qpl.conf
if [ ! -f "$QCNL_CONF" ]; then
  echo "$PROG: $QCNL_CONF is missing after installing libsgx-dcap-default-qpl; the DCAP quote provider has no configuration to read" >&2
  exit 1
fi
INITIAL_PCCS=${PCCS_URL:-https://api.trustedservices.intel.com/sgx/certification/v4/}
CURRENT_PCCS=$(sed -n 's/.*"pccs_url": "\([^"]*\)".*/\1/p' "$QCNL_CONF" | head -n 1)
if [ "$CURRENT_PCCS" != "$INITIAL_PCCS" ]; then
  say "writing the initial PCCS URL into the QCNL configuration ($INITIAL_PCCS)"
  ESC=$(printf '%s' "$INITIAL_PCCS" | sed 's/[&|\\]/\\&/g')
  sed -i -E "s|\"pccs_url\": \"[^\"]*\"|\"pccs_url\": \"$ESC\"|" "$QCNL_CONF"
  grep -q "\"pccs_url\": \"$ESC\"" "$QCNL_CONF" || {
    echo "$PROG: rewriting the PCCS URL in $QCNL_CONF did not take; the file does not carry the expected pccs_url field" >&2
    exit 1
  }
fi
cp -f "$QCNL_CONF" "$QPL_CONF"

# ---------------------------------------------------------------------------
# The AESM service: the system's own service (the container
# form runs a private copy inside the image; the host form
# deliberately does not). It is enabled here so the system
# brings it up at boot, and started now so the preparation
# can verify it; the entry does not run one of its own, its
# supervisor only restarts this service when the node
# publishes a new PCCS URL.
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
    echo "$PROG: the AESM service did not create /var/run/aesmd/aesm.socket within 30 seconds; check the aesmd service state" >&2
    exit 1
  fi
  sleep 1
done
say "the AESM service is running (socket /var/run/aesmd/aesm.socket)"

# ---------------------------------------------------------------------------
# The patched Gramine asset: the release asset this file
# pins (GRAMINE_TAG overrides it), the same asset the
# container build consumes, downloaded from this project's
# GitHub releases, SHA-256 verified against the published
# checksum file, and installed over the install root. The
# marker records what was installed, so a rerun with the
# same tag downloads nothing.
# ---------------------------------------------------------------------------
TAG=$GRAMINE_TAG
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
    echo "$PROG: downloading the patched Gramine asset $ASSET (release $TAG) from $URL failed (see the curl error above)." >&2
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
# Step 2, the environment layer: the entry program, the
# manifest template and the trusted-file generator are
# embedded in this file and written out at the fixed
# location, the entry linked into PATH so the deployment
# system can call it by its bare name.
# ---------------------------------------------------------------------------
mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/lib"
write_entry "$INSTALL_DIR/bin/ratls-node-host"
chmod 0755 "$INSTALL_DIR/bin/ratls-node-host"
write_template "$INSTALL_DIR/lib/node.manifest.template"
write_gen_trusted "$INSTALL_DIR/lib/gen-trusted-files.py"
chmod 0755 "$INSTALL_DIR/lib/gen-trusted-files.py"
write_proof_bundle "$INSTALL_DIR/lib/proof-bundle.py"
chmod 0755 "$INSTALL_DIR/lib/proof-bundle.py"
write_spec "$INSTALL_DIR/lib/proof-spec.json"
ln -sfn "$INSTALL_DIR/bin/ratls-node-host" "$PATH_LINK"
say "installed the entry program at $INSTALL_DIR/bin/ratls-node-host (PATH link $PATH_LINK)"

# ---------------------------------------------------------------------------
# The operator configuration: seeded from this command's
# environment. Every known key that this command's
# environment carries (non-empty) is written into
# $CONFIG_DIR/config.env; keys it does not carry keep the
# value the file already holds. The entry reads the file as
# its standing defaults, and a value passed with one of the
# deployment system's calls wins over the file for that
# call. Seeding is optional: no value is required here.
# ---------------------------------------------------------------------------
mkdir -p "$CONFIG_DIR"
CONFIG_FILE=$CONFIG_DIR/config.env
touch "$CONFIG_FILE"
CONFIG_KEYS=(
  REGISTRY_RPC CONTRACT_ADDR CHAIN_ID NODES RATLS_RAFT_ADV
  GOOGLE_IDS APPLE_IDS GOOGLE_JWKS_URL APPLE_JWKS_URL
  DEMO_IDS DEMO_JWKS_URL DEMO_ISSUER
  TCB_POLICY COLLATERAL_URL PCCS_URL NTP_SERVERS
  PLUGIN_SHA256 RATLS_HOST_PLUGIN_MECHANISM
  DECLASSIFICATION BUSINESS_PROOF_FILE
)
SEEDED=0
for key in "${CONFIG_KEYS[@]}"; do
  val=${!key:-}
  if [ -n "$val" ]; then
    esc=$(printf '%s' "$val" | sed 's/\\/\\\\/g; s/&/\\&/g')
    if grep -q "^$key=" "$CONFIG_FILE"; then
      sed -i "s|^$key=.*|$key=$esc|" "$CONFIG_FILE"
    else
      printf '%s=%s\n' "$key" "$val" >> "$CONFIG_FILE"
    fi
    SEEDED=$((SEEDED + 1))
  fi
done
if ! grep -q "^RATLS_HOST_PLUGIN_MECHANISM=" "$CONFIG_FILE"; then
  printf 'RATLS_HOST_PLUGIN_MECHANISM=capi\n' >> "$CONFIG_FILE"
fi
say "operator configuration at $CONFIG_FILE ($SEEDED value(s) seeded from this command's environment)"

if [ ! -f "$SIGN_KEY" ]; then
  openssl genrsa -3 -out "$SIGN_KEY" 3072 2>/dev/null
  chmod 600 "$SIGN_KEY"
  say "generated the enclave signing key at $SIGN_KEY"
  say "NOTE: this key defines the signer fingerprint (MRSIGNER) of every manifest signed on this host. Keep it, back it up, and do not replace it: a different key is a different signer."
else
  say "the enclave signing key $SIGN_KEY already exists; leaving it untouched"
fi

mkdir -p "$STATE_DIR" "$DATA_DIR/db" "$QCNL_DIR"
if [ ! -e "$APP_DIR" ]; then
  mkdir -p "$APP_DIR"
fi
say "runtime directories ready: $STATE_DIR, $DATA_DIR/db, $QCNL_DIR, run location $APP_DIR"

# ---------------------------------------------------------------------------
# Self-check: name anything that is still missing, in the
# terms an operator can act on. The environment only: no
# configuration value and no payload is this run's business.
# ---------------------------------------------------------------------------
FAIL=0
check() {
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
[ -r "$SIGN_KEY" ]; check $? "signing key $SIGN_KEY readable" "point SIGN_KEY at the operator key"
[ -f "$INSTALL_DIR/lib/node.manifest.template" ]; check $? "manifest template installed at $INSTALL_DIR/lib/" "rerun this script"
[ -f "$INSTALL_DIR/lib/proof-bundle.py" ]; check $? "proof bundle generator installed at $INSTALL_DIR/lib/" "rerun this script"
[ -f "$INSTALL_DIR/lib/proof-spec.json" ]; check $? "universal spec document installed at $INSTALL_DIR/lib/" "rerun this script"
python3 -c "import cryptography, elftools" >/dev/null 2>&1; check $? "python3 modules cryptography and pyelftools (the proof bundle generator's needs)" "install python3-cryptography and python3-pyelftools"
[ -d "$APP_DIR" ] && [ ! -L "$APP_DIR" ]; check $? "payload run location $APP_DIR is a real directory" "the run location is the environment's own directory, not a symlink: remove the symlink and rerun"
if [ "$FAIL" != "0" ]; then
  echo "$PROG: the self-check found missing pieces (above); the preparation is incomplete" >&2
  exit 1
fi
say "self-check passed"

# ---------------------------------------------------------------------------
# Step 3, the kernel step, last (its tools were installed
# with the bootstrap set at the top of this run): the embedded
# update-kernel.sh is the one implementation. It checks
# first and replaces only on failure. When it has just
# installed the fixed kernel, this run ends with the reboot
# demand as its last output: the preparation is already
# complete at that point, and after the reboot nothing
# needs this script again.
# ---------------------------------------------------------------------------
write_update_kernel "$EMBED_DIR/update-kernel.sh"
KERNEL_OUT=$(bash "$EMBED_DIR/update-kernel.sh" 2>&1) && KERNEL_RC=0 || KERNEL_RC=$?
printf '%s\n' "$KERNEL_OUT"
if [ "$KERNEL_RC" != "0" ]; then
  echo "$PROG: the kernel step failed (see its output above); the preparation above is in place, the kernel is unchanged" >&2
  exit "$KERNEL_RC"
fi
case "$KERNEL_OUT" in
  *KERNEL_STEP_RESULT=installed-reboot-required*)
    cat <<EOF

====================================================================
  KERNEL REPLACED: REBOOT THIS HOST

  The kernel step installed the fixed kernel and set it as
  the boot target, but this host is still RUNNING the
  unfixed kernel: the fix takes effect only at the reboot.
  Everything else in this preparation is already complete,
  and nothing needs to be run again after the reboot.
====================================================================

EOF
    exit 0
    ;;
esac

say "kernel step: the running kernel carries the fix (or is the fixed kernel); nothing to replace"
cat <<EOF

====================================================================
  HOST READY

  The environment for the host form is prepared: the SGX
  runtime and the AESM service, the QCNL configuration, the
  patched Gramine ($TAG), the entry program
  ($PATH_LINK), the manifest template, the signing key and
  the configuration at $CONFIG_FILE. No process of this
  deployment is running and no autostart is registered:
  the deployment system pushes the payload and calls
  ratls-node-host with the payload's path, and the node is
  brought up by that call.
====================================================================

EOF
