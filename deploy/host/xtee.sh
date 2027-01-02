#!/usr/bin/env bash
# xtee.sh -- the host-native environment
# preparation for the combined ratls node, as ONE
# self-contained file.
#
# This file is the whole delivery for the host (no-container)
# form. The operator receives this file and nothing else: no
# repository checkout, no configuration file, no companion
# scripts. Run it once on an Ubuntu SGX host:
#
#   sudo bash xtee.sh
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
#      xtee, the manifest template and the
#      trusted-file generator, all embedded in this file and
#      written out under /opt/xtee, the entry linked
#      into PATH; the operator configuration file
#      /etc/xtee/config.env, seeded from this command's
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
# the payload set (the node binary and the business
# library, plus any dependency libraries packaged with
# them) to its drop point and calls the entry by name with
# the set's main program as its argument, once per push:
#
#   xtee /path/to/the/pushed/payload/<main program> [more files or directories] [-- program arguments]
#
# The entry prepares the set (fold it into the run
# location, render and sign the manifest, write the
# prepared record; a push whose content matches the record
# renders nothing, and before a re-render the whole
# outgoing enclave is preserved as a backup under the
# state directory), hands the prepared record to the start
# logic (xtee-start, installed beside the entry: it owns
# the enclave's life, follows the prepared generations,
# and at its first launch, not before, registers the boot
# autostart, a systemd unit for its supervise command, so
# a later host reboot, including the one the kernel step
# demanded, brings the node back with no command from
# anyone), and then execs itself into a follower relaying
# the enclave's log, so the deployment system's session
# sees the node's output in one continuous process while
# the node itself is the start logic's and does not die
# with the session. No flow in this deployment asks for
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
# into $CONFIG_DIR/config.env, the prepared environment the
# entry and the start logic consume (they locate it through
# the record this file leaves in the install's lib
# directory, config.path); there are no default
# values anywhere in the logic, so a value no channel
# supplies fails the step that consumes it, naming the
# parameter. This run also seeds the deployment's standing
# values into the file when absent: the form, the run mode,
# the node program's and the plugin's names, and the
# locations (state, payload, data, QCNL, signing key, CA
# bundle, architecture library directory).
#
# Other commands, once the preparation above has installed
# the entry (they forward to it and need nothing else here):
#   xtee.sh status | stop | rollback | backups
#
# Location and release knobs (environment, all optional):
#   INSTALL_DIR (default /opt/xtee), CONFIG_DIR
#   (/etc/xtee), STATE_DIR (/var/lib/xtee),
#   APP_DIR (/app), DATA_DIR (/data), CA_DIR (/ca),
#   CACHE_DIR (/config), PUBLISH_DIR (/config-publish),
#   QCNL_DIR (/qcnl),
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
# preparation seeds into /etc/xtee/config.env from
# this command's environment: FORM (this install's form,
# node; seeded by the preparation), PROGRAM (the payload
# set's designated main program, the node program's name
# in this form), PLUGIN_FILE (the business plugin's file
# name), REGISTRY_RPC, CONTRACT_ADDR, CHAIN_ID, NODES (a
# JSON array of raft addresses), RATLS_RAFT_ADV (this
# node's advertised raft address), GOOGLE_IDS, APPLE_IDS,
# GOOGLE_JWKS_URL, APPLE_JWKS_URL, DEMO_IDS, DEMO_JWKS_URL,
# DEMO_ISSUER, TCB_POLICY, COLLATERAL_URL, PCCS_URL,
# NTP_SERVERS, PLUGIN_SHA256 and
# RATLS_HOST_PLUGIN_MECHANISM (the business library's
# form, capi or goplugin; capi is seeded when nothing sets
# it). No value in the set has a default anywhere in the
# logic: a value the prepared environment does not supply
# fails the step that consumes it, naming the parameter.
# What each key controls is the top-level README's
# configuration table; the set itself is this list.
#
# The layout the preparation leaves on the host (each
# directory is the default of the location knob of the
# same name in the list above):
#   /opt/xtee (INSTALL_DIR): bin/xtee,
#     the preparation entry, and bin/xtee-start, the start
#     logic; lib/node.manifest.template,
#     lib/program.manifest.template and
#     lib/gen-trusted-files.py, the assets they run with,
#     and lib/config.path, the record of this install's
#     configuration file location, through which the entry
#     and the start logic locate the file below; and the
#     Gramine release marker.
#   /usr/local/bin/xtee and /usr/local/bin/xtee-start:
#     symlinks to the two programs, so the deployment
#     system calls them by bare name.
#   /etc/xtee (CONFIG_DIR): config.env, the
#     standing configuration file the entry and the start
#     logic read, and enclave-key.pem, the signing key
#     generated once.
#   /var/lib/xtee (STATE_DIR): the framework state:
#     the prepared record and the records around it, the
#     run directory with the enclave log, the supervisor
#     log and the process records, and the backups a
#     rollback restores.
#   /app (APP_DIR): the run location: the entry installs
#     the pushed payload set here, and the render, the
#     signature and the enclave anchor on this location.
#   /data (DATA_DIR): the node's data directory (the
#     database under db/).
#   /ca (CA_DIR): the node's CA area (the merged CA bundle
#     the framework maintains, in its own area at the data
#     area's level).
#   /config (CACHE_DIR): the node's configuration cache
#     area (the local copy of the adopted contract
#     configuration, in its own area at the data area's
#     level).
#   /config-publish (PUBLISH_DIR): the issuer publish
#     area, a plain area in every mode: the node's
#     public issuer outputs (JWKS, registration, CSR)
#     land there in plaintext, and the CA-issued
#     certificate is placed there as issuer-cert.pem.
#   /qcnl (QCNL_DIR): the QCNL configuration for quote
#     generation, holding the PCCS URL exchange between
#     the start logic and the quote provider.
#
# This file is generated by deploy/host/build-single.sh from
# the parts in the repository (the glue in deploy/host/
# single/, the entry in deploy/host/xtee, the
# manifest template, docker/gen-trusted-files.py and
# deploy/kernel/update-kernel.sh); the generated file is the
# deliverable, and the parts are its sources.
set -euo pipefail

PROG=$(basename "$0")
GRAMINE_TAG_PIN=gramine-1.9-107f90133b79

PCCS_URL=${PCCS_URL:-}
GRAMINE_TAG=${GRAMINE_TAG:-$GRAMINE_TAG_PIN}
GRAMINE_RELEASE_REPO=${GRAMINE_RELEASE_REPO:-xnetsc/xtee}
GRAMINE_INSTALL_ROOT=${GRAMINE_INSTALL_ROOT:-/}
INSTALL_DIR=${INSTALL_DIR:-/opt/xtee}
CONFIG_DIR=${CONFIG_DIR:-/etc/xtee}
STATE_DIR=${STATE_DIR:-/var/lib/xtee}
APP_DIR=${APP_DIR:-/app}
DATA_DIR=${DATA_DIR:-/data}
CA_DIR=${CA_DIR:-/ca}
CACHE_DIR=${CACHE_DIR:-/config}
PUBLISH_DIR=${PUBLISH_DIR:-/config-publish}
QCNL_DIR=${QCNL_DIR:-/qcnl}
SIGN_KEY=${SIGN_KEY:-$CONFIG_DIR/enclave-key.pem}
PATH_LINK=/usr/local/bin/xtee
START_LINK=/usr/local/bin/xtee-start
ENTRY_BIN=$INSTALL_DIR/bin/xtee
START_BIN=$INSTALL_DIR/bin/xtee-start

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
  status|stop|supervise|ensure)
    if [ ! -x "$START_BIN" ]; then
      echo "$PROG: $START_BIN is not installed; run the preparation first (this same file with no arguments)" >&2
      exit 1
    fi
    exec "$START_BIN" "$@"
    ;;
  rollback|backups|follow)
    if [ ! -x "$START_BIN" ]; then
      echo "$PROG: $START_BIN is not installed; run the preparation first (this same file with no arguments)" >&2
      exit 1
    fi
    exec "$START_BIN" "$@"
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
if [ "${#BOOTSTRAP_PKGS[@]}" -gt 0 ]; then
  say "installing the bootstrap tools this script needs: ${BOOTSTRAP_PKGS[*]}"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${BOOTSTRAP_PKGS[@]}"
fi

# ---------------------------------------------------------------------------
# Embedded files. Each write_* function materializes one
# file embedded in this script (the entry program, the two
# manifest templates, the trusted-file generator, the
# kernel step) at the path given as its argument.
# ---------------------------------------------------------------------------
write_update_kernel() {
  cat > "$1" <<'RATLS_EOF_UPDATE_KERNEL'
#!/usr/bin/env bash
# update-kernel.sh -- switch an Ubuntu SGX host to the kernel
# that carries the EAUG/EREMOVE race fix, when (and only when)
# the running kernel does not already carry it.
#
# Why this exists. The SGX driver in every stock kernel has a
# data race in its EAUG/EREMOVE flows: when a page is removed
# (EREMOVE) while a fault on the same page is being served, the
# removal can complete under the fault and leave a dangling PTE
# to a freed EPC page. A later fault on that page is then
# answered by the hardware with an SGX fault the kernel cannot
# serve, and the enclave thread that touched the page never
# returns. Under Gramine this surfaces as enclave threads
# wedging permanently during the page churn of a busy startup
# (the page-cache fills of patch 0002 hit it at a few percent
# per start). The fix is Dmitrii Kuvaiskii's series "x86/sgx:
# Fix two data races in EAUG/EREMOVE flows" (v6, September
# 2024): it splits the page-busy state so the fault path can
# tell a page being reclaimed from a page being removed, and
# marks pages busy across the remove window. The series was
# never merged into the mainline kernel, so no stock or HWE
# kernel carries it; the kernel this script installs is the
# Ubuntu 6.8.0-151 source tree with exactly that series
# applied to arch/x86/kernel/cpu/sgx/ (four files), built as
# release 6.8.0-151-sgxfix.
#
# What the script does:
#   1. Checks the RUNNING kernel for the fix, by disassembly
#      (see kernel_carries_fix below for the two tests). If
#      the fix is already there, the script reports that and
#      does nothing.
#   2. Otherwise it downloads the two .deb packages of the
#      fixed kernel from the release named below, verifies
#      their SHA-256 sums against the values compiled into
#      this script, installs them, and sets the fixed kernel
#      as the default boot entry. The previously running
#      kernel stays installed and remains in the boot menu as
#      the fallback entry.
#   3. It ends with a prominent notice: a reboot is required,
#      and until the reboot the running kernel is still the
#      unfixed one.
#
# The script is idempotent: if the fixed kernel is already
# installed and already the boot default, it reports that the
# only outstanding step is the reboot and changes nothing.
#
# Environment knobs (all optional):
#   KERNEL_RELEASE       the fixed kernel's release string
#                        (default: 6.8.0-151-sgxfix)
#   KERNEL_ASSET_BASE    base URL the two .deb files are
#                        fetched from (default: the release's
#                        download URL in KERNEL_RELEASE_REPO;
#                        point it at an internal mirror on
#                        hosts whose egress cannot reach
#                        GitHub)
#   KERNEL_RELEASE_REPO  repository publishing the kernel
#                        release (default: xnetsc/xtee)
#   KERNEL_RELEASE_TAG   release tag holding the .deb files
#                        (default: kernel-6.8.0-151-sgxfix)
#
# Run it as root (or through sudo, which it re-execs).
set -euo pipefail

KERNEL_RELEASE=${KERNEL_RELEASE:-6.8.0-151-sgxfix}
KERNEL_RELEASE_REPO=${KERNEL_RELEASE_REPO:-xnetsc/xtee}
KERNEL_RELEASE_TAG=${KERNEL_RELEASE_TAG:-kernel-6.8.0-151-sgxfix}
IMAGE_DEB=linux-image-6.8.0-151-sgxfix_6.8.12-5_amd64.deb
IMAGE_DEB_SHA256=4d5f061c21822f724b4bf17029fd8cbb495a6ae7aa78b5a4990c38a92bd89280
HEADERS_DEB=linux-headers-6.8.0-151-sgxfix_6.8.12-5_amd64.deb
HEADERS_DEB_SHA256=d101cc8c1dd2fa82f59e7f416f7a8121983afbd77e82bd97091d14f9f3b3e540

if [ "$(id -u)" != "0" ]; then
  if command -v sudo >/dev/null 2>&1; then
    echo "update-kernel: not running as root; re-running through sudo" >&2
    exec sudo -E bash "$0" "$@"
  fi
  echo "update-kernel: this script must run as root (it installs kernel packages and changes the boot configuration)" >&2
  exit 1
fi

say() { printf 'update-kernel: %s\n' "$*"; }

# ---------------------------------------------------------------------------
# extract_vmlinux: write the uncompressed vmlinux ELF of the
# bzImage $1 to stdout. This is the kernel tree's own
# scripts/extract-vmlinux logic (GPL-2.0, (C) 2011 Linus
# Torvalds, Matthieu Castet, Andi Kleen), reduced to the
# compression formats Ubuntu kernels use.
# ---------------------------------------------------------------------------
extract_vmlinux() {
  local img=$1 magic pos
  check_vmlinux() { readelf -h "$1" >/dev/null 2>&1; }
  try_decomp() {
    # $1: magic hex (with \x escapes), $2..: decompressor
    magic=$(printf "$1")
    pos=$(LC_ALL=C grep -abo "$magic" "$img" | head -n 1 | cut -d: -f1)
    [ -n "$pos" ] || return 1
    tail -c +$((pos + 1)) "$img" | "${@:2}" 2>/dev/null
  }
  if check_vmlinux "$img"; then cat "$img"; return 0; fi
  local tmp; tmp=$(mktemp)
  # The decompressor's exit status is not the test: a stream
  # found inside a bzImage is followed by the rest of the
  # image, and some decompressors (zstd) report that trailing
  # data as an error after writing the complete output. The
  # ELF check on what was written decides, as in the kernel
  # tree's own script.
  try_decomp '\037\213\010' gzip -d > "$tmp" 2>/dev/null; check_vmlinux "$tmp" && { cat "$tmp"; rm -f "$tmp"; return 0; }
  try_decomp '\3757zXZ\000' xz -d > "$tmp" 2>/dev/null; check_vmlinux "$tmp" && { cat "$tmp"; rm -f "$tmp"; return 0; }
  try_decomp '(\265/\375' zstd -d > "$tmp" 2>/dev/null; check_vmlinux "$tmp" && { cat "$tmp"; rm -f "$tmp"; return 0; }
  try_decomp '\002\041\114\030' lz4 -d -l > "$tmp" 2>/dev/null; check_vmlinux "$tmp" && { cat "$tmp"; rm -f "$tmp"; return 0; }
  rm -f "$tmp"
  return 1
}

# ---------------------------------------------------------------------------
# kernel_carries_fix <release>: the two disassembly tests for
# the v6 series, run against /boot/vmlinuz-<release> at the
# link-time addresses in /boot/System.map-<release>:
#
#   D1  In __sgx_encl_load_page, the -EBUSY return is loaded
#       (mov $0xfffffffffffffff0 into %rax) and the page's
#       descriptor is then tested with the SGX_ENCL_PAGE_BUSY
#       bit, `testb $0x4`. The stock code tests only the
#       reclaim bit (0x8) there; the series moves the busy
#       test to the split BUSY flag (bit 2, value 0x4).
#   D2  Across the SGX driver's text, the remove paths set
#       that same BUSY bit on the page entry (`orq $0x4`,
#       present at least twice: in sgx_enclave_modify_types
#       and, inlined, in sgx_ioctl) and the reclaimer sets
#       BUSY|PCMD_BUSY together (`orq $0xc`). Stock kernels
#       have no `orq $0xc` there at all.
#
# Both must hold. Returns 0 when the fix is present, 1 when
# it is absent, 2 when the check itself cannot be performed.
# ---------------------------------------------------------------------------
kernel_carries_fix() {
  local rel=$1 map=/boot/System.map-$1 img=/boot/vmlinuz-$1
  [ -f "$map" ] && [ -f "$img" ] || return 2
  command -v objdump >/dev/null 2>&1 || return 2
  local tmp; tmp=$(mktemp -d)
  extract_vmlinux "$img" > "$tmp/vmlinux" 2>/dev/null || { rm -rf "$tmp"; return 2; }
  local text_lo text_hi lp lo hi
  text_lo=$(awk '$3=="_text"{print $1}' "$map")
  text_hi=$(awk '$3=="_etext"{print $1}' "$map")
  lp=$(awk '$3=="__sgx_encl_load_page"{print $1}' "$map")
  [ -n "$lp" ] || { rm -rf "$tmp"; return 2; }
  lo=$(awk -v a="$text_lo" -v b="$text_hi" '$2 ~ /^[tT]$/ && $3 ~ /^__?sgx_/ && $1 >= a && $1 <= b {print $1}' "$map" | sort | head -n 1)
  hi=$(awk -v a="$text_lo" -v b="$text_hi" '$2 ~ /^[tT]$/ && $3 ~ /^__?sgx_/ && $1 >= a && $1 <= b {print $1}' "$map" | sort | tail -n 1)
  [ -n "$lo" ] && [ -n "$hi" ] || { rm -rf "$tmp"; return 2; }
  objdump -d --start-address="0x$lp" --stop-address="$((0x$lp + 0x80))" "$tmp/vmlinux" > "$tmp/d1" 2>/dev/null
  objdump -d --start-address="0x$lo" --stop-address="$((0x$hi + 0x100))" "$tmp/vmlinux" > "$tmp/d2" 2>/dev/null
  local d1=1
  grep -A3 'mov.*\$0xfffffffffffffff0' "$tmp/d1" | grep -q 'testb.*\$0x4' && d1=0
  local o4 oc
  o4=$(grep -c 'orq.*\$0x4,(' "$tmp/d2" || true)
  oc=$(grep -c 'orq.*\$0xc,(' "$tmp/d2" || true)
  rm -rf "$tmp"
  [ "$d1" = "0" ] && [ "$o4" -ge 2 ] && [ "$oc" -ge 1 ]
}

reboot_block() {
  cat <<EOF

====================================================================
  KERNEL REPLACED: A REBOOT IS REQUIRED

  The fixed kernel ($KERNEL_RELEASE) is installed and set as
  the boot target, but this machine is still RUNNING the
  unfixed kernel ($(uname -r)). The EAUG/EREMOVE race fix is
  NOT in effect until the machine reboots into the new
  kernel.

  Reboot at the next maintenance moment. The previous kernel
  remains installed and listed in the boot menu as the
  fallback entry.
====================================================================

EOF
}

RUNNING=$(uname -r)
if [ "$RUNNING" = "$KERNEL_RELEASE" ]; then
  say "the running kernel is $KERNEL_RELEASE, the fixed kernel itself; nothing to do"
  echo "KERNEL_STEP_RESULT=already-fixed"
  exit 0
fi

rc=0
kernel_carries_fix "$RUNNING" || rc=$?
if [ "$rc" = "0" ]; then
  say "the running kernel $RUNNING already carries the EAUG/EREMOVE race fix (both disassembly tests pass); nothing to do"
  echo "KERNEL_STEP_RESULT=already-fixed"
  exit 0
fi
if [ "$rc" = "2" ]; then
  echo "update-kernel: cannot check the running kernel $RUNNING for the fix: /boot/System.map-$RUNNING, /boot/vmlinuz-$RUNNING or objdump is missing, so the script will not guess. Install binutils and the kernel's System.map, or verify the two tests in this script by hand, and rerun." >&2
  exit 1
fi
say "the running kernel $RUNNING does not carry the EAUG/EREMOVE race fix (disassembly tests fail); installing $KERNEL_RELEASE"

ENTRY_TITLE="Ubuntu, with Linux $KERNEL_RELEASE"
boot_target_is_fixed() {
  local saved
  saved=$(grub-editenv list 2>/dev/null | sed -n 's/^saved_entry=//p')
  [ "$saved" = "Advanced options for Ubuntu>$ENTRY_TITLE" ] || [ "$saved" = "$ENTRY_TITLE" ]
}

if dpkg -s "linux-image-$KERNEL_RELEASE" >/dev/null 2>&1 && [ -f "/boot/vmlinuz-$KERNEL_RELEASE" ] && boot_target_is_fixed; then
  say "$KERNEL_RELEASE is already installed and already the boot target; only the reboot is outstanding"
  reboot_block
  echo "KERNEL_STEP_RESULT=installed-reboot-required"
  exit 0
fi

BASE="${KERNEL_ASSET_BASE:-https://github.com/$KERNEL_RELEASE_REPO/releases/download/$KERNEL_RELEASE_TAG}"
TMP=$(mktemp -d)
for deb in "$IMAGE_DEB" "$HEADERS_DEB"; do
  say "downloading $deb from $BASE"
  if ! curl -fsSL -o "$TMP/$deb" "$BASE/$deb"; then
    echo "update-kernel: downloading $deb from $BASE failed (see the curl error above). Check this host's egress to github.com and rerun; nothing was installed. If the download succeeds elsewhere and only this host cannot reach it: the files are the assets of release $KERNEL_RELEASE_TAG in $KERNEL_RELEASE_REPO." >&2
    rm -rf "$TMP"
    exit 1
  fi
done
(cd "$TMP" && echo "$IMAGE_DEB_SHA256  $IMAGE_DEB" | sha256sum -c - && echo "$HEADERS_DEB_SHA256  $HEADERS_DEB" | sha256sum -c -) || {
  echo "update-kernel: a downloaded package does not match the SHA-256 compiled into this script; refusing to install it" >&2
  rm -rf "$TMP"
  exit 1
}
say "installing the fixed kernel packages (checksum verified)"
DEBIAN_FRONTEND=noninteractive dpkg -i "$TMP/$IMAGE_DEB" "$TMP/$HEADERS_DEB"
rm -rf "$TMP"

[ -f "/boot/vmlinuz-$KERNEL_RELEASE" ] || {
  echo "update-kernel: the install finished but /boot/vmlinuz-$KERNEL_RELEASE is missing; the boot target was not changed" >&2
  exit 1
}
update-grub >/dev/null 2>&1 || grub-mkconfig -o /boot/grub/grub.cfg >/dev/null 2>&1 || {
  echo "update-kernel: regenerating the boot menu failed; set the boot target by hand to the entry '$ENTRY_TITLE' and rerun" >&2
  exit 1
}
grub-set-default "Advanced options for Ubuntu>$ENTRY_TITLE"
if ! boot_target_is_fixed; then
  echo "update-kernel: setting the boot target to '$ENTRY_TITLE' did not take (saved_entry reads: $(grub-editenv list | sed -n 's/^saved_entry=//p')); set it by hand and rerun" >&2
  exit 1
fi
say "boot target set to '$ENTRY_TITLE'; the previous kernel remains in the boot menu as the fallback entry"
reboot_block
echo "KERNEL_STEP_RESULT=installed-reboot-required"
RATLS_EOF_UPDATE_KERNEL
}

write_entry() {
  cat > "$1" <<'RATLS_EOF_ENTRY'
#!/bin/bash
# xtee -- the framework's one-shot preparation entry, in one
# source for both forms (the combined node's form and the
# embedded form; the form is a value of the configuration
# the preparation seeded, FORM=node or FORM=embed).
#
# The command line is the whole operator surface:
#
#   xtee <main program> [files-or-directories...] [-- args...]
#
# The first operand designates the payload set's main
# program by its path. The operands after it are payload
# files or whole directories added to the set. Everything
# after the explicit -- is the main program's own arguments,
# recorded with the preparation and rendered verbatim into
# the manifest's loader.argv; the boundary is the -- alone,
# never a filesystem test. The prepared set is the main
# file, the listed files and directories, and the dependency
# closure the trusted-file analysis computes over them. The
# command:
#
#   1. prepares: it folds the set into the run location,
#      renders the form's manifest template against it and
#      signs with the host's operator key, and writes the
#      prepared record in the framework state. Preparation
#      is decided by content: when the set, the arguments and
#      the render-relevant configuration hash to what the
#      prepared record already carries, nothing is rendered
#      again. Before a re-render replaces a prepared set, the
#      whole outgoing enclave is preserved as a backup (see
#      below), because the new enclave cannot decrypt the old
#      one's data.
#   2. hands over to the start logic (xtee-start, a separate
#      program): it makes sure the start side serves the
#      prepared record, waiting until the enclave it names
#      is up. The start side owns the enclave's life from
#      here: this command does not supervise, and the
#      enclave does not die with this command's caller.
#   3. execs itself into the log follower: the caller (a
#      deployment system's session, Spug's window) is
#      replaced by a follower relaying the enclave's log, so
#      the caller sees one continuous process and the
#      enclave's output, while the enclave's life belongs to
#      the start side alone. Closing the caller kills only
#      the follower.
#
# The grammar is closed: the command takes no parameters
# beyond the operands above, no flags and no verbs. The
# follower of step 3 is the start logic's follow mode (this
# command execs into it); listing the backups and restoring
# one are the start logic's verbs (xtee-start backups,
# xtee-start rollback [ID]). In the container form the image
# marks this entry as its entrypoint through the prepared
# environment (XTEE_SERVE in the image's environment):
# the supplied set then comes from the environment
# (PAYLOAD_DIR and PROGRAM), preparation is the same, and
# the handover execs into the start logic's foreground mode
# (the container's life is the enclave's life; there is no
# follower and no autostart).
#
# Backups: before any re-render, the whole old enclave is
# preserved under the state directory's backups/, as one
# complete restore unit: the prepared payload set, the
# rendered and signed artifacts, the prepared record and the
# configuration it was rendered with, the entire data
# area as stored, and the CA area and the config cache area
# as stored (the node's own areas at the data area's level,
# preserved alongside it).
# Restoring one brings the old enclave back
# under its original measurement, able to decrypt its own
# data. Backups may coexist, several of the same enclave
# included: the decision to take a new one is made on the
# variable parts (the data area's contents and the allowed
# files' contents); a prospective backup whose measurement
# and variable parts are identical to an existing backup is
# not taken again.
#
# Configuration: every value this command consumes beyond
# its operands was established when the environment was
# prepared: the configuration file the preparation seeded
# (then operator-owned) is read when it exists and its
# values win; where that file lives is a fact of the
# installation, recorded by the preparation itself in the
# install's lib directory (config.path, beside the assets
# this entry runs with), and an entry with no such record
# (a repository checkout, the container form) reads no
# configuration file. The process environment, which in
# the container form is the image's prepared environment,
# supplies what the file does not set. There are no default
# values anywhere in this logic: a value a step consumes
# that no channel supplies fails the step, naming the
# parameter. The configuration keys are the deployment set
# listed in the header of xtee.sh, the single file that
# installed this entry, which also documents the layout.
set -u

# ---------------------------------------------------------------------------
# Locations and configuration
# ---------------------------------------------------------------------------
case $0 in
  */*) SELF_PATH=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0") ;;
  *)   SELF_PATH=$(readlink -f "$(command -v "$0" 2>/dev/null)" 2>/dev/null || printf '%s' "$0") ;;
esac
SELF_DIR=$(dirname "$SELF_PATH")

# The start logic is a separate program installed beside
# this entry (and, in a repository checkout, beside this
# source file).
if [ -x "$SELF_DIR/xtee-start" ]; then
  XTEE_START=$SELF_DIR/xtee-start
elif command -v xtee-start >/dev/null 2>&1; then
  XTEE_START=$(command -v xtee-start)
else
  XTEE_START=$SELF_DIR/xtee-start
fi

# The installed form is <install>/bin/xtee with the assets in
# <install>/lib; run from a repository checkout, the assets
# sit next to this script (and the trusted-file generator in
# docker/). Both forms are located here, once. Which
# templates the lib directory carries is the form's: the
# node form's carries the node and program templates, the
# embedded form's the embed template.
if [ -f "$SELF_DIR/../lib/gen-trusted-files.py" ]; then
  LIB_DIR=$(cd "$SELF_DIR/../lib" && pwd)
elif [ -f "$SELF_DIR/gen-trusted-files.py" ]; then
  LIB_DIR=$SELF_DIR
else
  LIB_DIR=$SELF_DIR
fi
GEN_TRUSTED=$LIB_DIR/gen-trusted-files.py
NODE_TEMPLATE=$LIB_DIR/node.manifest.template
PROG_TEMPLATE=$LIB_DIR/program.manifest.template
EMBED_TEMPLATE=$LIB_DIR/embed.manifest.template
# In a repository checkout the templates live in the form's
# own directories; fall back to them when the lib directory
# carries none.
if [ ! -f "$NODE_TEMPLATE" ] && [ -f "$SELF_DIR/node.manifest.template" ]; then
  NODE_TEMPLATE=$SELF_DIR/node.manifest.template
fi
if [ ! -f "$PROG_TEMPLATE" ] && [ -f "$SELF_DIR/program.manifest.template" ]; then
  PROG_TEMPLATE=$SELF_DIR/program.manifest.template
fi
if [ ! -f "$EMBED_TEMPLATE" ] && [ -f "$SELF_DIR/../../docker/manifests/embed.manifest.template" ]; then
  EMBED_TEMPLATE=$SELF_DIR/../../docker/manifests/embed.manifest.template
fi
if [ ! -f "$GEN_TRUSTED" ] && [ -f "$SELF_DIR/../../docker/gen-trusted-files.py" ]; then
  GEN_TRUSTED=$SELF_DIR/../../docker/gen-trusted-files.py
fi

# The configuration file's location is a fact of the
# installation, established when the environment was
# prepared: the preparation recorded the path of the file
# it seeded in the install's lib directory (config.path,
# beside the assets located above). An entry with no such
# record (a repository checkout, the container form, whose
# prepared environment is the image's environment) reads
# no configuration file.
CONFIG_FILE=
if [ -f "$SELF_DIR/../lib/config.path" ]; then
  CONFIG_FILE=$(head -n 1 "$SELF_DIR/../lib/config.path" | tr -d ' \t\r')
elif [ -f "$SELF_DIR/config.path" ]; then
  CONFIG_FILE=$(head -n 1 "$SELF_DIR/config.path" | tr -d ' \t\r')
fi
# The prepared environment is the only parameter channel
# besides the operands: the configuration file the
# preparation wrote (read when it exists; its values win),
# and the process environment for what the file does not
# set, which in the container form is the image's prepared
# environment. Nothing is taken from the caller's ad-hoc
# environment over the file, and no value is defaulted.
# How the messages below name the file channel: the file
# itself when this install has one, the channel otherwise.
CONFIG_NAME=${CONFIG_FILE:-the configuration file}
CONFIG_KEYS="FORM REGISTRY_RPC CONTRACT_ADDR CHAIN_ID NODES RATLS_RAFT_ADV GOOGLE_IDS APPLE_IDS GOOGLE_JWKS_URL APPLE_JWKS_URL DEMO_IDS DEMO_JWKS_URL DEMO_ISSUER TCB_POLICY COLLATERAL_URL PCCS_URL NTP_SERVERS PLUGIN_SHA256 RATLS_HOST_PLUGIN_MECHANISM PROGRAM PLUGIN_FILE EMBED_LIBRARY STATE_DIR APP_DIR DATA_DIR CA_DIR CACHE_DIR QCNL_DIR SIGN_KEY CA_BUNDLE ARCH_LIBDIR RATLS_MODE PAYLOAD_DIR XTEE_SERVE"
declare -A ENV_ENV=()
for k in $CONFIG_KEYS; do
  if [ -n "${!k:-}" ]; then ENV_ENV[$k]=${!k}; fi
done
if [ -f "$CONFIG_FILE" ]; then
  # The config file is operator-owned shell assignments in
  # the .env key style; it is read, never written, by this
  # entry.
  set -a
  # shellcheck disable=SC1090
  . "$CONFIG_FILE"
  set +a
  # A key the file does not set keeps the environment's
  # value; a key the file sets wins over the environment.
  FILE_KEYS=$(grep -o '^[A-Za-z_][A-Za-z0-9_]*=' "$CONFIG_FILE" | tr -d '=' || true)
  for k in "${!ENV_ENV[@]}"; do
    case " $FILE_KEYS " in
      *" $k "*) ;;
      *) export "$k=${ENV_ENV[$k]}" ;;
    esac
  done
fi

# The locations and the remaining channels carry no values
# here: each is read from the prepared environment (the
# configuration file or the image's environment), and the
# step that consumes one fails, naming it, when it is unset.
FORM=${FORM-}
APP_DIR=${APP_DIR-}
STATE_DIR=${STATE_DIR-}
DATA_DIR=${DATA_DIR-}
CA_DIR=${CA_DIR-}
CACHE_DIR=${CACHE_DIR-}
QCNL_DIR=${QCNL_DIR-}
SIGN_KEY=${SIGN_KEY-}
CA_BUNDLE=${CA_BUNDLE-}
ARCH_LIBDIR=${ARCH_LIBDIR-}
# The payload designation defaults: the configuration's
# PROGRAM names the deployment's main program (the node
# program in the node form, the embedding host program in
# the embedded form); a call's own <program> argument is the
# designation for that call and wins over these.
PROGRAM=${PROGRAM:-}
PLUGIN_FILE=${PLUGIN_FILE:-}
PLUGIN_MECHANISM=${RATLS_HOST_PLUGIN_MECHANISM-}
# EMBED_LIBRARY is a declared parameter: its declaration is
# the parameter (the framework library's file name, or empty
# for the import route, which produces no library). An
# undeclared EMBED_LIBRARY is not a default: the render
# refuses it by name. There are no defaults for it, for
# PROGRAM or for PLUGIN_FILE in this logic: the values live
# in the parameter files (.env, the seeded configuration),
# and a consumer that finds its parameter unset fails,
# naming it.
EMBED_LIBRARY_DECLARED=0
[ -n "${EMBED_LIBRARY+x}" ] && EMBED_LIBRARY_DECLARED=1
EMBED_LIBRARY=${EMBED_LIBRARY-}
# The run mode: sgx on hardware, direct for gramine-direct
# test runs; a value of the prepared environment, recorded
# with the preparation and read back by the start logic.
RATLS_MODE=${RATLS_MODE-}

RUN_DIR=$STATE_DIR/run
PROG_DIR=$STATE_DIR/program
BACKUPS_DIR=$STATE_DIR/backups
F_PREPARED=$STATE_DIR/prepared
F_ARGS=$STATE_DIR/prepared.args
F_HASH=$STATE_DIR/payload.hash
F_MEAS=$STATE_DIR/measurement
F_MEAS_TIME=$STATE_DIR/measurement.time
F_SOURCE=$STATE_DIR/source
F_CONFIG=$STATE_DIR/config.inforce

# The run verb's default allow set (the program target's
# manifest carries it verbatim): the resolver and clock files
# an arbitrary program needs for working DNS, readable inside
# the enclave but never measured. The CA root bundle is
# deliberately absent: it is the trust root, and a bundle the
# host could swap would let a fake site pass, so it goes into
# the trusted files instead (see render_program).
RUN_DEFAULT_ALLOWED=(
  /etc/resolv.conf
  /etc/hosts
  /etc/nsswitch.conf
  /etc/localtime
)

# The product's own defaults for the four bootstrap values a
# call may omit (the repository .env's NTP list, the node's
# DefaultTCBPolicy, DefaultCollateralBaseURL and
# DefaultPCCSURL): an omitted value renders with its default,
# and the default is what the measurement block reports as in
# force.

log() {
  printf '%s xtee: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*" >&2
}

die() {
  log "error: $*"
  exit 1
}

# require_params KEY...: every value the logic consumes
# comes from the prepared environment or the invocation;
# a parameter no channel supplied is a hard failure naming
# the parameter, never a silent default.
require_params() {
  local k
  for k in "$@"; do
    [ -n "${!k:-}" ] || die "$k is not set: it is a parameter of the prepared environment (the configuration file or the image's environment) and has no default"
  done
}

# ---------------------------------------------------------------------------
# Records and content hashes
# ---------------------------------------------------------------------------
read_rec() {
  # read_rec <file>: print contents, empty when absent
  [ -f "$1" ] && tr -d ' \t\r\n' < "$1" || true
}

write_rec() {
  # write_rec <file> <value>: atomic record write
  local tmp="$1.tmp.$$"
  printf '%s\n' "$2" > "$tmp" && mv -f "$tmp" "$1"
}

prec_get() {
  # prec_get <key>: one value from the prepared record,
  # empty when the record or the key is absent.
  [ -f "$F_PREPARED" ] || return 0
  sed -n "s/^$1=//p" "$F_PREPARED" | head -n 1
}

dir_file_hashes() {
  # dir_file_hashes <dir>: the sha256sum lines of the
  # directory's regular files, in sorted relative-path
  # order: the exact stream payload_hash hashes.
  local target
  target=$(readlink -f "$1" 2>/dev/null) || return 1
  [ -d "$target" ] || return 1
  ( cd "$target" && \
    find . -type f -print0 | LC_ALL=C sort -z | \
    while IFS= read -r -d '' f; do sha256sum "$f"; done )
}

payload_hash() {
  # payload_hash [dir]: content hash of a payload directory.
  dir_file_hashes "$1" | sha256sum | cut -d' ' -f1
}

overlay_dir() {
  # overlay_dir <from> <onto>: copy every regular file of
  # the source tree over the destination tree, replacing
  # same-path files and leaving the rest in place.
  local from=$1 onto=$2 f
  ( cd "$from" && find . -type f -print0 | LC_ALL=C sort -z ) | \
  while IFS= read -r -d '' f; do
    mkdir -p "$onto/$(dirname "$f")"
    cp -a "$from/$f" "$onto/$f" || exit 1
  done
}

copy_tree() {
  # copy_tree <from> <onto>: copy a tree's regular files
  # and symlinks (special files, such as the node's Unix
  # socket in the data directory, are not content and are
  # skipped: the node recreates them).
  local from=$1 onto=$2 f
  mkdir -p "$onto"
  ( cd "$from" && find . \( -type f -o -type l \) -print0 | LC_ALL=C sort -z ) | \
  while IFS= read -r -d '' f; do
    mkdir -p "$onto/$(dirname "$f")"
    cp -a "$from/$f" "$onto/$f" || exit 1
  done
}

restore_tree() {
  # restore_tree <from> <target>: make the target tree's
  # regular files exactly the source's (copy over, remove
  # what the source does not carry).
  local from=$1 onto=$2 f
  mkdir -p "$onto"
  ( cd "$onto" && find . -type f -print0 | LC_ALL=C sort -z ) | \
  while IFS= read -r -d '' f; do
    [ -f "$from/$f" ] || rm -f "$onto/$f"
  done
  copy_tree "$from" "$onto"
}

toml_str() {
  # toml_str <string>: print the string as a TOML basic
  # string (quoted and escaped), for the rendered argv
  # array. JSON string escaping is a subset of TOML's.
  python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$1"
}

runtime_dir() {
  local ld
  ld=$(find /usr -path '*gramine/runtime*' -name 'ld-linux-x86-64.so.2' 2>/dev/null | head -n 1)
  [ -n "$ld" ] || return 1
  dirname "$ld"
}

measurement_of() {
  # measurement_of <sig-file>: the MRENCLAVE in a Gramine
  # SIGSTRUCT (offset 960 of 1808), printed as 0x-hex. The
  # same extraction docker/measure.py performs.
  python3 - "$1" <<'PYEOF'
import sys
data = open(sys.argv[1], "rb").read()
if len(data) != 1808:
    raise SystemExit("sigstruct has %d bytes, expected 1808" % len(data))
print("0x" + data[960:992].hex())
PYEOF
}

# ---------------------------------------------------------------------------
# Render and sign. The manifest is rendered from the form's
# template against the payload set as installed in the run
# location, with the deployment configuration set the
# container build uses (same names, same defines), and signed
# with the operator key. The rendered and signed files live
# in the state run directory, never in the payload directory:
# the payload is the deployment system's, the render is the
# framework's. In direct mode the render carries the direct
# defines and there is no signature: gramine-direct runs the
# unsigned manifest, and no measurement exists to record.
# ---------------------------------------------------------------------------
argv_fragment() {
  # argv_fragment [args...]: the TOML lines of an argv
  # array's tail, one quoted argument per line.
  local a
  for a in "$@"; do
    printf '  %s,\n' "$(toml_str "$a")"
  done
}

sign_rendered() {
  # sign_rendered <main>: sign $RUN_DIR/<main>.manifest into
  # the run directory and print the measurement. In direct
  # mode there is nothing to sign and nothing to print.
  local main=$1
  [ "$RATLS_MODE" = "direct" ] && return 0
  gramine-sgx-sign --manifest "$RUN_DIR/$main.manifest" \
    --output "$RUN_DIR/$main.manifest.sgx" \
    --key "$SIGN_KEY" >/dev/null || die "gramine-sgx-sign failed for $main"
  measurement_of "$RUN_DIR/$main.sig"
}

render_node() {
  # render_node <main> [args...]: the node form's render.
  # The caller has installed the set in the run location.
  # The arguments are the call's own (after --), appended
  # verbatim to the template's fixed loader.argv.
  require_params REGISTRY_RPC CONTRACT_ADDR CHAIN_ID NODES \
    TCB_POLICY COLLATERAL_URL PCCS_URL NTP_SERVERS \
    PLUGIN_MECHANISM SIGN_KEY CA_BUNDLE ARCH_LIBDIR QCNL_DIR
  local main=$1; shift
  local rt deps frag
  frag=$(argv_fragment "$@")
  [ "$RATLS_MODE" = "direct" ] || [ -e /dev/sgx_enclave ] || \
    die "no SGX device at /dev/sgx_enclave; the node form needs SGX hardware (or RATLS_MODE=direct for a test run)"
  [ -f "$APP_DIR/$main" ] || die "the designated main program $main is not in the payload set at $APP_DIR; the set must carry the main program its designation names"
  [ -n "${PLUGIN_FILE:-}" ] || die "PLUGIN_FILE is not set (neither with the call nor in $CONFIG_NAME); it names the business plugin's file inside the payload set"
  [ -f "$APP_DIR/$PLUGIN_FILE" ] || die "the payload set at $APP_DIR does not carry the configured plugin file $PLUGIN_FILE (PLUGIN_FILE); the node cannot start without its business plugin"
  if [ -n "${PLUGIN_SHA256:-}" ]; then
    local actual
    actual=$(sha256sum "$APP_DIR/$PLUGIN_FILE" | cut -d' ' -f1)
    [ "$actual" = "$PLUGIN_SHA256" ] || die "the plugin file $PLUGIN_FILE hashes to $actual, not the configured PLUGIN_SHA256 $PLUGIN_SHA256; refusing to render a set whose plugin is not the pinned one"
  fi
  [ "$RATLS_MODE" = "direct" ] || [ -f "$SIGN_KEY" ] || \
    die "the signing key $SIGN_KEY does not exist; run the preparation (xtee.sh) first, and keep the key: losing it loses the enclave's sealed data"
  [ -f "$NODE_TEMPLATE" ] || die "the node manifest template $NODE_TEMPLATE does not exist; run the preparation (xtee.sh) first"
  [ -f "$GEN_TRUSTED" ] || die "the trusted-file generator $GEN_TRUSTED does not exist; run the preparation (xtee.sh) first"
  [ -f "$CA_BUNDLE" ] || die "the host CA bundle $CA_BUNDLE does not exist; the node form's render trusts the host's CA roots as its local bundle"
  rt=$(runtime_dir) || die "no Gramine runtime found under /usr; install the patched Gramine build first"
  # The pristine local bundle rides in the payload directory
  # under a fixed name, outside the measured set: the
  # manifest trusts this exact file, and the node's
  # framework code reads it from the same path.
  cp -a "$CA_BUNDLE" "$APP_DIR/ca-bundle.local.pem" || \
    die "cannot stage the local CA bundle into $APP_DIR"
  local trusted
  trusted=$(python3 "$GEN_TRUSTED" --app-dir "$APP_DIR" --runtime-dir "$rt" \
    --program "$main" --ca-bundle "$APP_DIR/ca-bundle.local.pem") || \
    die "the trusted-file analysis failed for the set at $APP_DIR (the main program is $main)"
  # The single-file mounts for the same set, derived by the
  # same generator from the same set: one mount per trusted
  # file outside the payload directory, naming that exact
  # file. No directory is mounted whole to cover a file.
  local file_mounts
  file_mounts=$(python3 "$GEN_TRUSTED" --app-dir "$APP_DIR" --runtime-dir "$rt" \
    --program "$main" --ca-bundle "$APP_DIR/ca-bundle.local.pem" \
    --file-mounts) || \
    die "the file-mount derivation failed for the set at $APP_DIR (the main program is $main)"
  # The resolver file's mount and allowed entry, present
  # only when the render environment has the file: a file
  # that does not exist is neither mounted nor listed.
  local resolv_mount="" resolv_allowed=""
  if [ -f /etc/resolv.conf ]; then
    resolv_mount='  { path = "/etc/resolv.conf", uri = "file:/etc/resolv.conf" },'
    resolv_allowed='  "file:/etc/resolv.conf",'
  fi
  # The plugin dependency set is the plugin's own dependency
  # closure that the enclave loader cannot reach by its own
  # search, computed by the same generator that computes the
  # trusted files: exactly the libraries the plugin's
  # DT_NEEDED closure resolves to outside the Gramine runtime
  # directory, each before the library that needs it, and the
  # node's loader opens these by path before the plugin. The
  # generator prints the value in its own format: a library
  # packaged beside the plugin as its name, a library
  # anywhere else as its full path, which is also its path
  # inside the enclave; the value passes through as printed.
  # A library merely present in the set is not a dependency
  # and is never loaded: loading one would start whatever
  # runtime it carries inside the enclave, beside the node,
  # unasked.
  local deps
  deps=$(python3 "$GEN_TRUSTED" --app-dir "$APP_DIR" --runtime-dir "$rt" \
    --plugin-deps "$PLUGIN_FILE") || \
    die "computing the dependency libraries of the plugin $PLUGIN_FILE failed for the set at $APP_DIR"
  mkdir -p "$RUN_DIR"
  local out=$RUN_DIR/$main.manifest
  [ "$RATLS_MODE" = "direct" ] && out=$RUN_DIR/$main.direct.manifest
  if [ "$RATLS_MODE" = "direct" ]; then
    DIRECT=1 DATA_KEY_MODE=plain gramine-manifest \
      -Dprogram="$main" \
      -Dregistry_rpc="${REGISTRY_RPC:-}" \
      -Dcontract_addr="${CONTRACT_ADDR:-}" \
      -Dchain_id="${CHAIN_ID:-}" \
      -Dgoogle_ids="${GOOGLE_IDS:-}" -Dapple_ids="${APPLE_IDS:-}" \
      -Dgoogle_jwks_url="${GOOGLE_JWKS_URL:-}" -Dapple_jwks_url="${APPLE_JWKS_URL:-}" \
      -Ddemo_ids="${DEMO_IDS:-}" -Ddemo_jwks_url="${DEMO_JWKS_URL:-}" -Ddemo_issuer="${DEMO_ISSUER:-}" \
      -Dtcb_policy="$TCB_POLICY" \
      -Dcollateral_url="$COLLATERAL_URL" \
      -Dpccs_url="$PCCS_URL" \
      -Dntp_servers="$NTP_SERVERS" \
      -Dnodes="${NODES:-}" \
      -Dplugin="/app/$PLUGIN_FILE" \
      -Dplugin_deps="$deps" \
      -Dplugin_mechanism="$PLUGIN_MECHANISM" \
      -Dextra_argv="$frag" \
      -Dtrusted_files="$trusted" \
      -Dfile_mounts="$file_mounts" \
      -Dresolv_conf_mount="$resolv_mount" \
      -Dresolv_conf_allowed="$resolv_allowed" \
      -Darch_libdir="$ARCH_LIBDIR" \
      "$NODE_TEMPLATE" "$out" || die "gramine-manifest failed for the node template"
  else
    gramine-manifest \
      -Dprogram="$main" \
      -Dregistry_rpc="${REGISTRY_RPC:-}" \
      -Dcontract_addr="${CONTRACT_ADDR:-}" \
      -Dchain_id="${CHAIN_ID:-}" \
      -Dgoogle_ids="${GOOGLE_IDS:-}" -Dapple_ids="${APPLE_IDS:-}" \
      -Dgoogle_jwks_url="${GOOGLE_JWKS_URL:-}" -Dapple_jwks_url="${APPLE_JWKS_URL:-}" \
      -Ddemo_ids="${DEMO_IDS:-}" -Ddemo_jwks_url="${DEMO_JWKS_URL:-}" -Ddemo_issuer="${DEMO_ISSUER:-}" \
      -Dtcb_policy="$TCB_POLICY" \
      -Dcollateral_url="$COLLATERAL_URL" \
      -Dpccs_url="$PCCS_URL" \
      -Dntp_servers="$NTP_SERVERS" \
      -Dnodes="${NODES:-}" \
      -Dplugin="/app/$PLUGIN_FILE" \
      -Dplugin_deps="$deps" \
      -Dplugin_mechanism="$PLUGIN_MECHANISM" \
      -Dextra_argv="$frag" \
      -Dtrusted_files="$trusted" \
      -Dfile_mounts="$file_mounts" \
      -Dresolv_conf_mount="$resolv_mount" \
      -Dresolv_conf_allowed="$resolv_allowed" \
      -Darch_libdir="$ARCH_LIBDIR" \
      "$NODE_TEMPLATE" "$out" || die "gramine-manifest failed for the node template"
  fi
  # The render invariant, checked over the finished
  # manifest: every listed file is covered by a mount naming
  # that exact file or by an excepted directory mount, and
  # no other directory is mounted whole. A violation stops
  # the render here, before anything signs or starts.
  python3 "$GEN_TRUSTED" --check-manifest "$out" --app-dir "$APP_DIR" \
    --runtime-dir "$rt" || \
    die "the rendered manifest $out fails the per-file mount check (the violations are named above)"
}

render_embed() {
  # render_embed <main> [args...]: the embedded form's
  # render against the set installed in the run location.
  require_params SIGN_KEY CA_BUNDLE ARCH_LIBDIR
  local main=$1; shift
  [ "$RATLS_MODE" = "direct" ] || [ -e /dev/sgx_enclave ] || \
    die "no SGX device at /dev/sgx_enclave; the embedded form needs SGX hardware (or RATLS_MODE=direct for a test run)"
  [ -f "$APP_DIR/$main" ] || die "the designated main program $main is not in the payload set at $APP_DIR; the set must carry the main program its designation names"
  [ -n "${REGISTRY_RPC:-}" ] || die "REGISTRY_RPC is not set (neither with the call nor in $CONFIG_NAME); the embedded form's framework reads its chain endpoint from the rendered manifest"
  [ -n "${CONTRACT_ADDR:-}" ] || die "CONTRACT_ADDR is not set (neither with the call nor in $CONFIG_NAME); the embedded form's framework reads its registry contract from the rendered manifest"
  [ "$EMBED_LIBRARY_DECLARED" = "1" ] || die "EMBED_LIBRARY is not declared (neither with the call nor in $CONFIG_NAME); declare it: the framework library's file name for the dynamic routes, or empty for the import route, which produces no library"
  if [ -n "$EMBED_LIBRARY" ]; then
    [ -f "$APP_DIR/$EMBED_LIBRARY" ] || die "the payload set at $APP_DIR does not carry the declared framework library $EMBED_LIBRARY (EMBED_LIBRARY); a dynamic route's set carries the library beside the host program, and the import route declares EMBED_LIBRARY empty"
  fi
  [ "$RATLS_MODE" = "direct" ] || [ -f "$SIGN_KEY" ] || \
    die "the signing key $SIGN_KEY does not exist; run the preparation (xtee.sh) first, and keep the key: losing it loses the enclave's sealed data"
  [ -f "$EMBED_TEMPLATE" ] || die "the embed manifest template $EMBED_TEMPLATE does not exist; run the preparation (xtee.sh) first"
  [ -f "$GEN_TRUSTED" ] || die "the trusted-file generator $GEN_TRUSTED does not exist; run the preparation (xtee.sh) first"
  [ -f "$CA_BUNDLE" ] || die "the host CA bundle $CA_BUNDLE does not exist; the embedded form's render trusts the host's CA roots"
  local rt libpath frag trusted
  rt=$(runtime_dir) || die "no Gramine runtime found under /usr; install the patched Gramine build first"
  trusted=$(python3 "$GEN_TRUSTED" --app-dir "$APP_DIR" --runtime-dir "$rt" \
    --program "$main" --ca-bundle "$CA_BUNDLE") || \
    die "the trusted-file analysis failed for the set at $APP_DIR (the main program is $main)"
  # The single-file mounts for the same set, derived by the
  # same generator from the same set: one mount per trusted
  # file outside the payload directory, naming that exact
  # file. No directory is mounted whole to cover a file.
  local file_mounts
  file_mounts=$(python3 "$GEN_TRUSTED" --app-dir "$APP_DIR" --runtime-dir "$rt" \
    --program "$main" --ca-bundle "$CA_BUNDLE" --file-mounts) || \
    die "the file-mount derivation failed for the set at $APP_DIR (the main program is $main)"
  # The resolver file's mount and allowed entry, present
  # only when the render environment has the file: a file
  # that does not exist is neither mounted nor listed.
  local resolv_mount="" resolv_allowed=""
  if [ -f /etc/resolv.conf ]; then
    resolv_mount='  { path = "/etc/resolv.conf", uri = "file:/etc/resolv.conf" },'
    resolv_allowed='  "file:/etc/resolv.conf",'
  fi
  libpath=""
  [ -n "$EMBED_LIBRARY" ] && libpath="/app/$EMBED_LIBRARY"
  frag=$(argv_fragment "$@")
  mkdir -p "$RUN_DIR"
  local out=$RUN_DIR/$main.manifest
  [ "$RATLS_MODE" = "direct" ] && out=$RUN_DIR/$main.direct.manifest
  if [ "$RATLS_MODE" = "direct" ]; then
    DIRECT=1 DATA_KEY_MODE=plain gramine-manifest \
      -Dprogram="$main" \
      -Dregistry_rpc="$REGISTRY_RPC" \
      -Dcontract_addr="$CONTRACT_ADDR" \
      -Dembed_library="$libpath" \
      -Dextra_argv="$frag" \
      -Dtrusted_files="$trusted" \
      -Dfile_mounts="$file_mounts" \
      -Dresolv_conf_mount="$resolv_mount" \
      -Dresolv_conf_allowed="$resolv_allowed" \
      -Darch_libdir="$ARCH_LIBDIR" \
      "$EMBED_TEMPLATE" "$out" || die "gramine-manifest failed for the embed template"
  else
    gramine-manifest \
      -Dprogram="$main" \
      -Dregistry_rpc="$REGISTRY_RPC" \
      -Dcontract_addr="$CONTRACT_ADDR" \
      -Dembed_library="$libpath" \
      -Dextra_argv="$frag" \
      -Dtrusted_files="$trusted" \
      -Dfile_mounts="$file_mounts" \
      -Dresolv_conf_mount="$resolv_mount" \
      -Dresolv_conf_allowed="$resolv_allowed" \
      -Darch_libdir="$ARCH_LIBDIR" \
      "$EMBED_TEMPLATE" "$out" || die "gramine-manifest failed for the embed template"
  fi
  # The render invariant, checked over the finished
  # manifest: every listed file is covered by a mount naming
  # that exact file or by an excepted directory mount, and
  # no other directory is mounted whole. A violation stops
  # the render here, before anything signs or starts.
  python3 "$GEN_TRUSTED" --check-manifest "$out" --app-dir "$APP_DIR" \
    --runtime-dir "$rt" || \
    die "the rendered manifest $out fails the per-file mount check (the violations are named above)"
}

render_program() {
  # render_program <main> [args...]: the program target's
  # render against the closure mirrored at $PROG_DIR. The
  # mirror is the run location; the manifest mounts it at
  # /app inside the enclave.
  require_params SIGN_KEY CA_BUNDLE ARCH_LIBDIR
  local main=$1; shift
  [ "$RATLS_MODE" = "direct" ] || [ -e /dev/sgx_enclave ] || \
    die "no SGX device at /dev/sgx_enclave; a program run needs SGX hardware (or RATLS_MODE=direct for a test run)"
  [ -f "$PROG_DIR/$main" ] || die "the designated main program $main is not in the program set at $PROG_DIR"
  [ -x "$PROG_DIR/$main" ] || die "the main program $PROG_DIR/$main is not executable"
  [ "$RATLS_MODE" = "direct" ] || [ -f "$SIGN_KEY" ] || \
    die "the signing key $SIGN_KEY does not exist; run the preparation (xtee.sh) first"
  [ -f "$PROG_TEMPLATE" ] || die "the program manifest template $PROG_TEMPLATE does not exist; run the preparation (xtee.sh) first"
  [ -f "$GEN_TRUSTED" ] || die "the trusted-file generator $GEN_TRUSTED does not exist; run the preparation (xtee.sh) first"
  local rt bundle argv allowed a trusted
  rt=$(runtime_dir) || die "no Gramine runtime found under /usr; install the patched Gramine build first"
  # The bundle the enclave trusts: the closure's own root
  # bundle when it carries one at its root, else the host's.
  # It is copied next to the rendered manifest and mounted as
  # a single file, so no host directory is ever exposed.
  mkdir -p "$RUN_DIR"
  if [ -f "$PROG_DIR/ca-certificates.crt" ]; then
    bundle=$PROG_DIR/ca-certificates.crt
  elif [ -f "$CA_BUNDLE" ]; then
    bundle=$CA_BUNDLE
  else
    die "no CA bundle: neither the program set's own ca-certificates.crt nor the host bundle $CA_BUNDLE exists"
  fi
  cp -a "$bundle" "$RUN_DIR/ca-certificates.crt" || die "cannot stage the CA bundle into $RUN_DIR"
  local extra_args=()
  local f
  while IFS= read -r -d '' f; do
    extra_args+=(--extra "$PROG_DIR/${f#./}")
  done < <(cd "$PROG_DIR" && find . \( -type f -o -type l \) -print0 | LC_ALL=C sort -z)
  trusted=$(python3 "$GEN_TRUSTED" --app-dir "$PROG_DIR" --runtime-dir "$rt" \
    --program "$main" --ca-bundle "$RUN_DIR/ca-certificates.crt" \
    "${extra_args[@]}") || \
    die "the trusted-file analysis failed for the program set at $PROG_DIR (the main program is $main)"
  # The single-file mounts for the same set, derived by the
  # same generator from the same set: one mount per trusted
  # file outside the staged directory, naming that exact
  # file; the staged bundle's mount names the standard
  # bundle path inside, by the alias the generator is given.
  # No directory is mounted whole to cover a file.
  local file_mounts
  file_mounts=$(python3 "$GEN_TRUSTED" --app-dir "$PROG_DIR" --runtime-dir "$rt" \
    --program "$main" --ca-bundle "$RUN_DIR/ca-certificates.crt" \
    "${extra_args[@]}" --file-mounts \
    --file-mount-alias "$RUN_DIR/ca-certificates.crt=/etc/ssl/certs/ca-certificates.crt") || \
    die "the file-mount derivation failed for the program set at $PROG_DIR (the main program is $main)"
  # The default allow set's mounts: one single-file mount
  # per listed file that exists in this environment; a file
  # that does not exist is neither mounted nor listed (the
  # allowed entries below are built under the same rule).
  local etc_mounts=""
  for a in "${RUN_DEFAULT_ALLOWED[@]}"; do
    [ -f "$a" ] || continue
    etc_mounts="${etc_mounts}  { path = \"$a\", uri = \"file:$a\" },
"
  done
  argv=$(toml_str "/app/$main")
  local arg
  for arg in "$@"; do
    argv="$argv, $(toml_str "$arg")"
  done
  allowed=""
  for a in "${RUN_DEFAULT_ALLOWED[@]}"; do
    [ -e "$a" ] || continue
    allowed="${allowed:+$allowed, }\"file:$a\""
  done
  local out=$RUN_DIR/$main.manifest
  [ "$RATLS_MODE" = "direct" ] && out=$RUN_DIR/$main.direct.manifest
  if [ "$RATLS_MODE" = "direct" ]; then
    DIRECT=1 DATA_KEY_MODE=plain gramine-manifest \
      -Dentrypoint="/app/$main" \
      -Dargv="$argv" \
      -Dapp_dir="$PROG_DIR" \
      -Dbundle_file="$RUN_DIR/ca-certificates.crt" \
      -Dtrusted_files="$trusted" \
      -Dallowed_files="$allowed" \
      -Dfile_mounts="$file_mounts" \
      -Detc_mounts="$etc_mounts" \
      -Darch_libdir="$ARCH_LIBDIR" \
      "$PROG_TEMPLATE" "$out" || die "gramine-manifest failed for the program template"
  else
    gramine-manifest \
      -Dentrypoint="/app/$main" \
      -Dargv="$argv" \
      -Dapp_dir="$PROG_DIR" \
      -Dbundle_file="$RUN_DIR/ca-certificates.crt" \
      -Dtrusted_files="$trusted" \
      -Dallowed_files="$allowed" \
      -Dfile_mounts="$file_mounts" \
      -Detc_mounts="$etc_mounts" \
      -Darch_libdir="$ARCH_LIBDIR" \
      "$PROG_TEMPLATE" "$out" || die "gramine-manifest failed for the program template"
  fi
  # The render invariant, checked over the finished
  # manifest: every listed file is covered by a mount naming
  # that exact file or by an excepted directory mount, and
  # no other directory is mounted whole. A violation stops
  # the render here, before anything signs or starts.
  python3 "$GEN_TRUSTED" --check-manifest "$out" --app-dir "$PROG_DIR" \
    --runtime-dir "$rt" || \
    die "the rendered manifest $out fails the per-file mount check (the violations are named above)"
}

# ---------------------------------------------------------------------------
# The configuration in force. One canonical rendering of the
# values a target's render consumes: the prepare decision
# hashes it, and after a render it is written to the in-force
# record the start logic and the operator read.
# ---------------------------------------------------------------------------
config_lines() {
  # config_lines <target> <main>
  local target=$1 main=$2
  case $target in
    node)
      printf 'PROGRAM=%s\n' "$main"
      printf 'REGISTRY_RPC=%s\n' "${REGISTRY_RPC:-}"
      printf 'CONTRACT_ADDR=%s\n' "${CONTRACT_ADDR:-}"
      printf 'CHAIN_ID=%s\n' "${CHAIN_ID:-}"
      printf 'NODES=%s\n' "${NODES:-}"
      printf 'GOOGLE_IDS=%s\n' "${GOOGLE_IDS:-}"
      printf 'APPLE_IDS=%s\n' "${APPLE_IDS:-}"
      printf 'GOOGLE_JWKS_URL=%s\n' "${GOOGLE_JWKS_URL:-}"
      printf 'APPLE_JWKS_URL=%s\n' "${APPLE_JWKS_URL:-}"
      printf 'DEMO_IDS=%s\n' "${DEMO_IDS:-}"
      printf 'DEMO_JWKS_URL=%s\n' "${DEMO_JWKS_URL:-}"
      printf 'DEMO_ISSUER=%s\n' "${DEMO_ISSUER:-}"
      printf 'TCB_POLICY=%s\n' "$TCB_POLICY"
      printf 'COLLATERAL_URL=%s\n' "$COLLATERAL_URL"
      printf 'PCCS_URL=%s\n' "$PCCS_URL"
      printf 'NTP_SERVERS=%s\n' "$NTP_SERVERS"
      printf 'PLUGIN_FILE=%s\n' "$PLUGIN_FILE"
      printf 'PLUGIN_MECHANISM=%s\n' "$PLUGIN_MECHANISM"
      ;;
    embed)
      printf 'PROGRAM=%s\n' "$main"
      printf 'REGISTRY_RPC=%s\n' "${REGISTRY_RPC:-}"
      printf 'CONTRACT_ADDR=%s\n' "${CONTRACT_ADDR:-}"
      printf 'EMBED_LIBRARY=%s\n' "$EMBED_LIBRARY"
      ;;
    program)
      printf 'PROGRAM=%s\n' "$main"
      ;;
  esac
}

write_config_inforce() {
  config_lines "$1" "$2" > "$F_CONFIG.tmp.$$" && mv -f "$F_CONFIG.tmp.$$" "$F_CONFIG"
}

# ---------------------------------------------------------------------------
# Process liveness against the start logic's records. The
# records live in the shared state; this entry only reads
# them (the start logic writes them).
# ---------------------------------------------------------------------------
F_ENC_PID=$RUN_DIR/enclave.pid
F_ENC_START=$RUN_DIR/enclave.start

proc_start() {
  # print the start-time field (22) of /proc/<pid>/stat
  local stat
  stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
  stat=${stat##*) }
  set -- $stat
  # after the comm field, $1 is field 3 (state); field 22 is $20
  printf '%s' "${20:-}"
}

pid_alive() {
  # pid_alive <pid> [start]
  [ -n "${1:-}" ] || return 1
  kill -0 "$1" 2>/dev/null || return 1
  if [ -n "${2:-}" ]; then
    [ "$(proc_start "$1")" = "$2" ] || return 1
  fi
  return 0
}

enclave_alive() {
  pid_alive "$(read_rec "$F_ENC_PID")" "$(read_rec "$F_ENC_START")"
}

# ---------------------------------------------------------------------------
# Backups. Before a re-render replaces the prepared set, the
# whole outgoing enclave is preserved as one complete
# restore unit under $BACKUPS_DIR/<id>: the payload set as
# installed, the rendered and signed artifacts, the prepared
# record and the configuration it was rendered with, and the
# entire data area as stored, plus the CA area and the
# config cache area as stored and
# the host files the rendered manifest allows. Restoring one
# brings the old enclave back under its original measurement,
# able to decrypt its own data.
#
# Coexistence and dedup: backups are never overwritten. The
# decision to take a new one compares the variable parts:
# the data area's contents and the allowed files' contents,
# fingerprinted below. A prospective backup whose
# measurement and variable fingerprint match an existing
# backup is not taken again.
# ---------------------------------------------------------------------------
allowed_targets() {
  # allowed_targets <manifest>: print the host paths the
  # manifest's sgx.allowed_files entries name (file: URIs).
  [ -f "$1" ] || return 1
  awk '/^sgx\.allowed_files = \[/{inb=1; next} inb && /^\]/{inb=0} inb{print}' \
    "$1" | sed -n 's/.*"file:\([^"]*\)".*/\1/p'
}

variable_fingerprint() {
  # variable_fingerprint <target> <main>: a hash over the
  # variable parts of the currently prepared enclave: the
  # data area's file contents and the CA area's (the program
  # target has neither area) and the allowed files' contents.
  local target=$1 main=$2 manifest=$RUN_DIR/$main.manifest t
  {
    if [ "$target" != "program" ] && [ -d "$DATA_DIR" ]; then
      dir_file_hashes "$DATA_DIR" || true
    fi
    if [ "$target" = "node" ] && [ -n "$CA_DIR" ] && [ -d "$CA_DIR" ]; then
      dir_file_hashes "$CA_DIR" || true
    fi
    if [ "$target" = "node" ] && [ -n "$CACHE_DIR" ] && [ -d "$CACHE_DIR" ]; then
      dir_file_hashes "$CACHE_DIR" || true
    fi
    if [ -f "$manifest" ]; then
      while IFS= read -r t; do
        [ -n "$t" ] || continue
        if [ -d "$t" ]; then dir_file_hashes "$t" || true
        elif [ -f "$t" ]; then sha256sum "$t" || true; fi
      done <<EOF_ALLOWED
$(allowed_targets "$manifest")
EOF_ALLOWED
    fi
  } | sha256sum | cut -d' ' -f1
}

backup_take() {
  # backup_take: preserve the currently prepared set as a
  # new backup, unless an existing backup already carries
  # the same measurement and variable parts. The caller has
  # stopped the enclave: the data area is copied quiescent.
  local target main varfp id tmp a i t existing
  target=$(prec_get TARGET); main=$(prec_get PROGRAM)
  [ -n "$target" ] && [ -n "$main" ] || return 0
  varfp=$(variable_fingerprint "$target" "$main")
  for existing in "$BACKUPS_DIR"/*/meta; do
    [ -f "$existing" ] || continue
    if [ "$(sed -n 's/^MEASUREMENT=//p' "$existing" | head -n 1)" = "$(prec_get MEASUREMENT)" ] && \
       [ "$(sed -n 's/^VAR_FP=//p' "$existing" | head -n 1)" = "$varfp" ]; then
      log "backup: an existing backup ($(basename "$(dirname "$existing")")) already carries this enclave's measurement and variable parts; not backing up again"
      return 0
    fi
  done
  id="$(date -u +%Y%m%dT%H%M%SZ)-g$(prec_get GENERATION)"
  tmp=$BACKUPS_DIR/.tmp.$$
  rm -rf "$tmp"
  mkdir -p "$tmp/payload" "$tmp/artifacts"
  case $target in
    program) copy_tree "$PROG_DIR" "$tmp/payload" || { rm -rf "$tmp"; return 1; } ;;
    *)       copy_tree "$APP_DIR" "$tmp/payload" || { rm -rf "$tmp"; return 1; } ;;
  esac
  for a in "$main.manifest" "$main.manifest.sgx" "$main.sig" "$main.pagelist" "$main.direct.manifest"; do
    if [ -f "$RUN_DIR/$a" ]; then
      cp -a "$RUN_DIR/$a" "$tmp/artifacts/" || { rm -rf "$tmp"; return 1; }
    fi
  done
  [ -f "$RUN_DIR/$main.manifest.sgx" ] || [ -f "$RUN_DIR/$main.direct.manifest" ] || {
    log "error: backup: there is no rendered manifest for $main in $RUN_DIR; no coherent set to preserve"
    rm -rf "$tmp"; return 1
  }
  if [ "$target" != "program" ]; then
    mkdir -p "$tmp/data"
    copy_tree "$DATA_DIR" "$tmp/data" || { rm -rf "$tmp"; return 1; }
  fi
  if [ "$target" = "node" ] && [ -n "$CA_DIR" ] && [ -d "$CA_DIR" ]; then
    mkdir -p "$tmp/ca"
    copy_tree "$CA_DIR" "$tmp/ca" || { rm -rf "$tmp"; return 1; }
  fi
  if [ "$target" = "node" ] && [ -n "$CACHE_DIR" ] && [ -d "$CACHE_DIR" ]; then
    mkdir -p "$tmp/cache"
    copy_tree "$CACHE_DIR" "$tmp/cache" || { rm -rf "$tmp"; return 1; }
  fi
  mkdir -p "$tmp/allowed"
  : > "$tmp/allowed.list"
  i=0
  while IFS= read -r t; do
    [ -n "$t" ] || continue
    i=$((i + 1))
    printf '%s\t%s\n' "$i" "$t" >> "$tmp/allowed.list"
    if [ -d "$t" ]; then
      mkdir -p "$tmp/allowed/$i"
      copy_tree "$t" "$tmp/allowed/$i" || { rm -rf "$tmp"; return 1; }
    elif [ -e "$t" ]; then
      cp -a "$t" "$tmp/allowed/$i" || { rm -rf "$tmp"; return 1; }
    else
      log "error: backup: the allowed target $t does not exist; the backup would be incomplete"
      rm -rf "$tmp"; return 1
    fi
  done <<EOF_ALLOWED
$(allowed_targets "$RUN_DIR/$main.manifest")
EOF_ALLOWED
  {
    printf 'ID=%s\n' "$id"
    printf 'FORM=%s\n' "$(prec_get FORM)"
    printf 'TARGET=%s\n' "$target"
    printf 'PROGRAM=%s\n' "$main"
    printf 'PAYLOAD_HASH=%s\n' "$(prec_get PAYLOAD_HASH)"
    printf 'MEASUREMENT=%s\n' "$(prec_get MEASUREMENT)"
    printf 'VAR_FP=%s\n' "$varfp"
    printf 'GENERATION=%s\n' "$(prec_get GENERATION)"
    printf 'TIME=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$tmp/meta"
  [ -f "$F_CONFIG" ] && cp -a "$F_CONFIG" "$tmp/config"
  [ -f "$F_PREPARED" ] && cp -a "$F_PREPARED" "$tmp/prepared"
  [ -f "$F_ARGS" ] && cp -a "$F_ARGS" "$tmp/prepared.args"
  ( cd "$tmp" && find . -type f ! -name checklist.sha256 -print0 | LC_ALL=C sort -z | \
    while IFS= read -r -d '' f; do sha256sum "$f"; done ) > "$tmp/checklist.sha256"
  if ! ( cd "$tmp" && sha256sum -c --quiet checklist.sha256 ); then
    log "error: backup: the preserved set failed its checklist verification; discarding it"
    rm -rf "$tmp"; return 1
  fi
  mkdir -p "$BACKUPS_DIR"
  mv "$tmp" "$BACKUPS_DIR/$id"
  log "backup: preserved the outgoing enclave as $id (measurement $(prec_get MEASUREMENT)) in $BACKUPS_DIR/$id"
  return 0
}

# ---------------------------------------------------------------------------
# Prepare. One pass folds the named set into the run
# location, renders and signs, and writes the prepared
# record. The decision to render is content-based: the
# prepared hash covers the form, the target, the main
# program, the set's content hash, the recorded arguments
# and the configuration in force; a call whose hash matches
# the record renders nothing.
# ---------------------------------------------------------------------------
PREPARED_TARGET=""

prepare_set() {
  # prepare_set <main-program> [files-or-directories...] [-- args...]
  #
  # The command-line grammar, as ruled: the first operand
  # designates the main program by its path; the operands
  # after it are payload files or whole directories added to
  # the set; everything after the explicit -- is the main
  # program's arguments, rendered verbatim into the
  # manifest's loader.argv. The boundary is the -- alone,
  # never a filesystem test. The prepared set is the main
  # file, the listed files and directories, and the
  # dependency closure the trusted-file analysis computes
  # over them.
  require_params STATE_DIR RATLS_MODE
  local main_path=$1; shift
  [ -n "$FORM" ] || die "FORM is not set (neither with the call nor in $CONFIG_NAME); the preparation seeds it (node or embed), and this entry serves one form per install"
  local set_ops=() prog_args=() seen_dd=0 a
  for a in "$@"; do
    if [ "$seen_dd" = "1" ]; then
      prog_args+=("$a")
    elif [ "$a" = "--" ]; then
      seen_dd=1
    else
      set_ops+=("$a")
    fi
  done
  local main main_abs
  main=$(basename "$main_path")
  main_abs=$(readlink -f "$main_path" 2>/dev/null || printf '%s' "$main_path")
  [ -f "$main_abs" ] || die "the designated main program $main_path does not exist; the first operand names the payload set's main program by its path"
  [ -x "$main_abs" ] || die "the designated main program $main_path is not executable"
  local target
  case $FORM in
    node)
      [ -n "${PROGRAM:-}" ] || die "PROGRAM is not set (neither with the call nor in $CONFIG_NAME); it names the deployment's designated main program, against which this call's main program is classified (the node target or a program target)"
      if [ "$main" = "$PROGRAM" ]; then target=node; else target=program; fi
      ;;
    embed) target=embed ;;
    *) die "FORM=$FORM is not a form this entry serves (node or embed)" ;;
  esac
  # Stage the set: the main file, then each listed file (by
  # its basename) and each listed directory (its whole
  # tree), into one staging tree whose content is the set.
  local stage=$STATE_DIR/set-stage.tmp.$$
  rm -rf "$stage"
  mkdir -p "$stage"
  cp -a "$main_abs" "$stage/$main" || { rm -rf "$stage"; die "cannot stage the main program $main_path"; }
  local op op_abs
  for op in ${set_ops[@]+"${set_ops[@]}"}; do
    op_abs=$(readlink -f "$op" 2>/dev/null || printf '%s' "$op")
    if [ -d "$op_abs" ]; then
      copy_tree "$op_abs" "$stage" || { rm -rf "$stage"; die "cannot stage the payload directory $op"; }
    elif [ -f "$op_abs" ]; then
      cp -a "$op_abs" "$stage/$(basename "$op_abs")" || { rm -rf "$stage"; die "cannot stage the payload file $op"; }
    else
      rm -rf "$stage"
      die "the payload operand $op is neither a file nor a directory; operands before -- name payload files or directories, and the main program's arguments go after --"
    fi
  done
  local set_hash args_hash cfg_hash prepare_hash
  set_hash=$(payload_hash "$stage") || { rm -rf "$stage"; die "cannot hash the staged payload set"; }
  args_hash=$(printf '%s\n' ${prog_args[@]+"${prog_args[@]}"} | sha256sum | cut -d' ' -f1)
  cfg_hash=$(config_lines "$target" "$main" | sha256sum | cut -d' ' -f1)
  prepare_hash=$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
    "$FORM" "$target" "$main" "$set_hash" "$args_hash" "$cfg_hash" "$RATLS_MODE" | \
    sha256sum | cut -d' ' -f1)
  case $target in
    node) require_params APP_DIR DATA_DIR CA_DIR CACHE_DIR ;;
    embed) require_params APP_DIR DATA_DIR ;;
  esac
  mkdir -p "$STATE_DIR" "$RUN_DIR" "$BACKUPS_DIR"
  if [ "$(prec_get PREPARE_HASH)" = "$prepare_hash" ] && \
     [ -n "$(prec_get GENERATION)" ]; then
    # The render is skipped; the set's install is not the
    # render. A fresh container's application directory
    # starts empty (the image carries no payload), so a
    # restart that skips the render must still install the
    # staged set when the target directory does not hold
    # it. Where the set already sits (the host form's
    # persistent directory), nothing is touched.
    local install_dir=$APP_DIR
    [ "$target" = "program" ] && install_dir=$PROG_DIR
    if [ ! -f "$install_dir/$main" ]; then
      restore_tree "$stage" "$install_dir" || { rm -rf "$stage"; die "cannot install the payload set into $install_dir"; }
    fi
    # The node render also stages the local CA bundle into
    # the application directory, outside the measured set;
    # the install above restores the set only, so a fresh
    # container would hold the set without the bundle the
    # signed manifest trusts. Stage it as the render does,
    # only when missing: the manifest pins the rendered
    # bytes, and an existing staged copy is never
    # overwritten.
    if [ "$target" = "node" ]; then
      require_params CA_BUNDLE
      if [ ! -f "$APP_DIR/ca-bundle.local.pem" ]; then
        [ -f "$CA_BUNDLE" ] || die "the host CA bundle $CA_BUNDLE does not exist; the node form's render trusts the host's CA roots as its local bundle"
        cp -a "$CA_BUNDLE" "$APP_DIR/ca-bundle.local.pem" || \
          die "cannot stage the local CA bundle into $APP_DIR"
      fi
    fi
    rm -rf "$stage"
    log "prepare: the set (hash $set_hash), the arguments and the configuration match prepared generation $(prec_get GENERATION); nothing to render"
    PREPARED_TARGET=$target
    return 0
  fi
  # A re-render replaces a prepared set. The changeover
  # order: stop the running instance first (its data area
  # is copied quiescent, and two generations never run at
  # once), then preserve the whole outgoing enclave as a
  # backup, then install and render the new set.
  if [ -n "$(prec_get GENERATION)" ]; then
    if enclave_alive; then
      log "prepare: a new render replaces prepared generation $(prec_get GENERATION) while its enclave is running; stopping it first"
      "$XTEE_START" stop || { rm -rf "$stage"; die "the start logic could not stop the running enclave; the prepared set is untouched"; }
    fi
    backup_take || { rm -rf "$stage"; die "the backup of the outgoing enclave failed; the prepared set is untouched and nothing was rendered"; }
  fi
  case $target in
    program)
      restore_tree "$stage" "$PROG_DIR" || { rm -rf "$stage"; die "cannot install the program set into $PROG_DIR"; }
      render_program "$main" ${prog_args[@]+"${prog_args[@]}"}
      ;;
    embed)
      restore_tree "$stage" "$APP_DIR" || { rm -rf "$stage"; die "cannot install the payload set into $APP_DIR"; }
      render_embed "$main" ${prog_args[@]+"${prog_args[@]}"}
      ;;
    node)
      restore_tree "$stage" "$APP_DIR" || { rm -rf "$stage"; die "cannot install the payload set into $APP_DIR"; }
      render_node "$main" ${prog_args[@]+"${prog_args[@]}"}
      ;;
  esac
  rm -rf "$stage"
  local measurement=""
  if [ "$RATLS_MODE" != "direct" ]; then
    measurement=$(sign_rendered "$main") || die "signing failed for $main"
  fi
  local generation=1
  [ -n "$(prec_get GENERATION)" ] && generation=$(( $(prec_get GENERATION) + 1 ))
  write_rec "$F_HASH" "$set_hash"
  write_rec "$F_MEAS" "$measurement"
  write_rec "$F_MEAS_TIME" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  write_rec "$F_SOURCE" "$main_abs"
  : > "$F_ARGS.tmp.$$"
  for a in ${prog_args[@]+"${prog_args[@]}"}; do printf '%s\n' "$a" >> "$F_ARGS.tmp.$$"; done
  mv -f "$F_ARGS.tmp.$$" "$F_ARGS"
  write_config_inforce "$target" "$main"
  {
    printf 'FORM=%s\n' "$FORM"
    printf 'TARGET=%s\n' "$target"
    printf 'PROGRAM=%s\n' "$main"
    printf 'PAYLOAD_HASH=%s\n' "$set_hash"
    printf 'PREPARE_HASH=%s\n' "$prepare_hash"
    printf 'MEASUREMENT=%s\n' "$measurement"
    printf 'MODE=%s\n' "$RATLS_MODE"
    printf 'GENERATION=%s\n' "$generation"
    printf 'SOURCE=%s\n' "$main_abs"
    printf 'TIME=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$F_PREPARED.tmp.$$" && mv -f "$F_PREPARED.tmp.$$" "$F_PREPARED"
  PREPARED_TARGET=$target
  log "prepare: generation $generation prepared (target $target, main $main, payload hash $set_hash)"
  if [ "$target" = "node" ] && [ "$RATLS_MODE" != "direct" ]; then
    print_measurement_block "$measurement"
  elif [ -n "$measurement" ]; then
    log "prepare: measurement $measurement"
  fi
}


print_measurement_block() {
  # The block the operator registers: the measurement of the
  # prepared node and the bootstrap configuration in force.
  printf '\n'
  printf '  node measurement (register this value):\n'
  printf '    %s\n' "$1"
  printf '  rendered at %s with this configuration in force:\n' "$(read_rec "$F_MEAS_TIME")"
  sed 's/^/    /' "$F_CONFIG"
  printf '\n'
}

cmd_serve() {
  # The container entrypoint form, entered when the image's
  # prepared environment marks this entry as the entrypoint
  # (XTEE_SERVE). With operands, they are the grammar's set;
  # without, the supplied set comes from the environment:
  # PAYLOAD_DIR names the directory holding it, PROGRAM its
  # main program. Prepare (or skip), then exec into the
  # start logic's foreground mode: the container's life is
  # the enclave's life.
  if [ $# -gt 0 ]; then
    prepare_set "$@"
    log "serve: prepared; exec into the start logic's foreground mode"
    exec "$XTEE_START" foreground
  fi
  require_params PAYLOAD_DIR PROGRAM
  prepare_set "$PAYLOAD_DIR/$PROGRAM" "$PAYLOAD_DIR"
  log "serve: prepared; exec into the start logic's foreground mode"
  exec "$XTEE_START" foreground
}

usage() {
  cat >&2 <<'EOF'
usage:
  xtee <main> [files-or-directories...] [-- args...]
                             prepare the set the operands name
                             (the main program, then payload
                             files or directories; the main
                             program's arguments after --), hand
                             it to the start logic, and follow
                             the enclave log. The command takes
                             no other parameters: every other
                             value comes from the environment
                             prepared for it.
EOF
}

main() {
  if [ -n "${XTEE_SERVE:-}" ]; then
    cmd_serve "$@"
    exit $?
  fi
  [ $# -ge 1 ] || { usage; exit 2; }
  case $1 in
    -h|--help|help) usage; exit 2 ;;
  esac
  local prog=$1; shift
  prepare_set "$prog" "$@"
  "$XTEE_START" ensure
  exec "$XTEE_START" follow
}

main "$@"
RATLS_EOF_ENTRY
}

write_entry_start() {
  cat > "$1" <<'RATLS_EOF_ENTRY_START'
#!/bin/bash
# xtee-start -- the framework's start logic, a separate
# program from the preparation entry (xtee). It reads ONLY
# the prepared record the entry wrote into the framework
# state: which form, which target, which main program, which
# generation. It never renders, never signs, and knows no
# preparation parameters. Its whole contract:
#
#   supervise   own the prepared enclave: start it if it is
#               not running, follow the prepared record's
#               generation (a fresh preparation with the old
#               instance running stops the old before the
#               new starts; never two at once), apply the
#               node's PCCS channel, and register the host's
#               boot autostart (the xtee.service unit runs
#               this command). Exits on SIGTERM/SIGINT by
#               stopping its own enclave.
#   ensure      make sure a supervisor serves the current
#               prepared generation with its enclave up (or,
#               for a program target, run to its recorded
#               completion); spawn the supervisor detached
#               when none serves, and wait for the start.
#   stop        stop the supervisor and its enclave.
#   status      report the prepared set and its processes.
#   foreground  the container form: run the prepared enclave
#               in the foreground as this process's child,
#               output on this process's stdout, exit with
#               the enclave's exit code. The container's
#               life is the enclave's life; there is no
#               supervisor, no claim and no autostart here,
#               the container runtime owns restarts.
#   follow      relay the running enclave's log to this
#               process's stdout, forever; the preparation
#               entry execs into this mode as its last step,
#               so a caller (a deployment system's window)
#               sees one continuous process and the enclave's
#               output while the enclave's life belongs to
#               the supervisor alone.
#   backups     list the backups the preparation preserved.
#   rollback    restore one backup (the newest when no ID is
#               given): stop the running instance, put the
#               backup's payload, artifacts, data area and
#               records back, and hand it to ensure.
#
# Start-time values (the node's advertised raft address, the
# initial PCCS URL) are read here, from the prepared
# environment: the configuration file the preparation wrote
# or the image's environment. They never enter a manifest
# and are no preparation parameter. No value is defaulted
# anywhere in this logic.
set -u

# ---------------------------------------------------------------------------
# Locations and configuration
# ---------------------------------------------------------------------------
case $0 in
  */*) SELF_PATH=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0") ;;
  *)   SELF_PATH=$(readlink -f "$(command -v "$0" 2>/dev/null)" 2>/dev/null || printf '%s' "$0") ;;
esac
SELF_DIR=$(dirname "$SELF_PATH")

# The configuration file's location is a fact of the
# installation, established when the environment was
# prepared: the preparation recorded the path of the file
# it seeded in the install's lib directory (config.path,
# beside the entry this program is installed with). A
# start logic with no such record (a repository checkout,
# the container form, whose prepared environment is the
# image's environment) reads no configuration file.
CONFIG_FILE=
if [ -f "$SELF_DIR/../lib/config.path" ]; then
  CONFIG_FILE=$(head -n 1 "$SELF_DIR/../lib/config.path" | tr -d ' \t\r')
elif [ -f "$SELF_DIR/config.path" ]; then
  CONFIG_FILE=$(head -n 1 "$SELF_DIR/config.path" | tr -d ' \t\r')
fi
# The prepared environment is the only parameter channel:
# the configuration file the preparation wrote (read when
# it exists; its values win), and the process environment
# for what the file does not set, which in the container
# form is the image's prepared environment. No value is
# defaulted anywhere in this logic: a value a step consumes
# that no channel supplies fails the step, naming the
# parameter.
# How the messages below name the file channel: the file
# itself when this install has one, the channel otherwise.
CONFIG_NAME=${CONFIG_FILE:-the configuration file}
CONFIG_KEYS="RATLS_RAFT_ADV PCCS_URL STATE_DIR APP_DIR DATA_DIR CA_DIR CACHE_DIR QCNL_DIR"
declare -A ENV_ENV=()
for k in $CONFIG_KEYS; do
  if [ -n "${!k:-}" ]; then ENV_ENV[$k]=${!k}; fi
done
if [ -f "$CONFIG_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$CONFIG_FILE"
  set +a
  FILE_KEYS=$(grep -o '^[A-Za-z_][A-Za-z0-9_]*=' "$CONFIG_FILE" | tr -d '=' || true)
  for k in "${!ENV_ENV[@]}"; do
    case " $FILE_KEYS " in
      *" $k "*) ;;
      *) export "$k=${ENV_ENV[$k]}" ;;
    esac
  done
fi

APP_DIR=${APP_DIR-}
STATE_DIR=${STATE_DIR-}
DATA_DIR=${DATA_DIR-}
CA_DIR=${CA_DIR-}
CACHE_DIR=${CACHE_DIR-}
QCNL_DIR=${QCNL_DIR-}
QCNL_CONF=/etc/sgx_default_qcnl.conf
QPL_CONF=/etc/sgx_default_qpl.conf

RUN_DIR=$STATE_DIR/run
F_PREPARED=$STATE_DIR/prepared
F_CONFIG=$STATE_DIR/config.inforce
F_ENC_PID=$RUN_DIR/enclave.pid
F_ENC_START=$RUN_DIR/enclave.start
F_PROG_EXIT=$RUN_DIR/enclave.exit
F_SERVED=$RUN_DIR/served.generation
F_SUP_PID=$STATE_DIR/supervisor.pid
F_SUP_ID=$STATE_DIR/supervisor.id
F_SUP_START=$STATE_DIR/supervisor.start
F_CLAIM=$STATE_DIR/claim
ENC_LOG=$RUN_DIR/enclave.log
SUP_LOG=$RUN_DIR/supervisor.log
BACKUPS_DIR=$STATE_DIR/backups
PROG_DIR=$STATE_DIR/program
F_ARGS=$STATE_DIR/prepared.args
F_HASH=$STATE_DIR/payload.hash
F_MEAS=$STATE_DIR/measurement

START_SETTLE_SECONDS=5
CHECK_INTERVAL=5
START_TIMEOUT=180
PCCS_CHECK_TIMEOUT=10
BOOT_UNIT=/etc/systemd/system/xtee.service

log() {
  printf '%s xtee-start: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*" >&2
}

die() {
  log "error: $*"
  exit 1
}

require_params() {
  local k
  for k in "$@"; do
    [ -n "${!k:-}" ] || die "$k is not set: it is a parameter of the prepared environment (the configuration file or the image's environment) and has no default"
  done
}

# ---------------------------------------------------------------------------
# Records and process liveness
# ---------------------------------------------------------------------------
read_rec() {
  [ -f "$1" ] && tr -d ' \t\r\n' < "$1" || true
}

write_rec() {
  local tmp="$1.tmp.$$"
  printf '%s\n' "$2" > "$tmp" && mv -f "$tmp" "$1"
}

prec_get() {
  # prec_get <key>: one value from the prepared record.
  [ -f "$F_PREPARED" ] || return 0
  sed -n "s/^$1=//p" "$F_PREPARED" | head -n 1
}

cfg_get() {
  # cfg_get <key>: one value from the in-force configuration
  # record (what the prepared render consumed).
  [ -f "$F_CONFIG" ] || return 0
  sed -n "s/^$1=//p" "$F_CONFIG" | head -n 1
}

proc_start() {
  local stat
  stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
  stat=${stat##*) }
  set -- $stat
  printf '%s' "${20:-}"
}

pid_alive() {
  [ -n "${1:-}" ] || return 1
  kill -0 "$1" 2>/dev/null || return 1
  if [ -n "${2:-}" ]; then
    [ "$(proc_start "$1")" = "$2" ] || return 1
  fi
  return 0
}

supervisor_alive() {
  pid_alive "$(read_rec "$F_SUP_PID")" "$(read_rec "$F_SUP_START")"
}

enclave_alive() {
  pid_alive "$(read_rec "$F_ENC_PID")" "$(read_rec "$F_ENC_START")"
}

new_token() {
  printf '%s.%s.%s' "$(date +%s)" "$$" "${RANDOM:-0}"
}

copy_tree() {
  # copy_tree <from> <onto>: copy the source tree's content
  # over the target (creating it), preserving modes, times
  # and links.
  local from=$1 onto=$2
  [ -d "$from" ] || return 1
  mkdir -p "$onto"
  cp -a "$from/." "$onto/" || return 1
  return 0
}

restore_tree() {
  # restore_tree <from> <target>: make the target tree's
  # regular files exactly the source's (copy over, remove
  # what the source does not carry).
  local from=$1 onto=$2 f
  mkdir -p "$onto"
  ( cd "$onto" && find . -type f -print0 | LC_ALL=C sort -z ) | \
  while IFS= read -r -d '' f; do
    [ -f "$from/$f" ] || rm -f "$onto/$f"
  done
  copy_tree "$from" "$onto"
}

prepared_or_die() {
  [ -n "$(prec_get GENERATION)" ] || \
    die "nothing is prepared in $STATE_DIR; run xtee <program> first (the start logic serves only what a preparation recorded)"
}

# ---------------------------------------------------------------------------
# The PCCS control channel and the host AESM service (node
# target, SGX mode): the node publishes the PCCS URL in force
# on /qcnl, and the supervisor applies it by rewriting the
# QCNL configuration and restarting the AESM service; the
# applied marker is written only once the service is back,
# and the node waits on the marker. On the host the AESM
# service is the system's own aesmd service, prepared by the
# installation; the supervisor restarts it, it does not run a
# private copy.
# ---------------------------------------------------------------------------
QCNL_REQUEST=$QCNL_DIR/pccs_url
QCNL_APPLIED=$QCNL_DIR/pccs_url.applied
PCCS_APPLIED=""

qcnl_conf_value() {
  [ -f "$QCNL_CONF" ] || return 1
  sed -n 's/.*"pccs_url": "\([^"]*\)".*/\1/p' "$QCNL_CONF" | head -n 1
}

render_qcnl() {
  local esc
  esc=$(printf '%s' "$1" | sed 's/[&|\\]/\\&/g')
  sed -i -E "s|\"pccs_url\": \"[^\"]*\"|\"pccs_url\": \"$esc\"|" "$QCNL_CONF" "$QPL_CONF"
}

aesm_socket_wait() {
  local waited=0
  while [ ! -S /var/run/aesmd/aesm.socket ]; do
    waited=$((waited + 1))
    if [ "$waited" -gt 30 ]; then
      log "error: the AESM service did not create /var/run/aesmd/aesm.socket within 30 seconds"
      return 1
    fi
    sleep 1
  done
}

restart_aesm() {
  if [ -d /run/systemd/system ]; then
    systemctl restart aesmd 2>/dev/null || service aesmd restart
  else
    service aesmd restart
  fi
  aesm_socket_wait
}

pccs_seed() {
  local restart_fn=$1
  mkdir -p "$QCNL_DIR"
  PCCS_APPLIED=$(qcnl_conf_value || true)
  if [ -z "$PCCS_APPLIED" ]; then
    [ -n "${PCCS_URL:-}" ] || die "PCCS_URL is not set and $QCNL_CONF carries no pccs_url: the initial PCCS URL is a parameter of the prepared environment and has no default"
    PCCS_APPLIED=$PCCS_URL
  fi
  if [ -n "${PCCS_URL:-}" ] && [ "$PCCS_URL" != "$PCCS_APPLIED" ]; then
    if [ -f "$QCNL_CONF" ] && [ -f "$QPL_CONF" ]; then
      log "applying the configured initial PCCS URL ($PCCS_URL): rewriting the QCNL configuration and restarting the AESM service"
      render_qcnl "$PCCS_URL"
      if "$restart_fn"; then
        PCCS_APPLIED=$PCCS_URL
      else
        log "error: the AESM service did not come back after the initial PCCS URL change; the published channel keeps governing from here"
      fi
    else
      log "error: $QCNL_CONF or $QPL_CONF is missing; run the preparation (xtee.sh) to prepare the QCNL configuration"
    fi
  fi
  printf '%s\n' "$PCCS_APPLIED" > "$QCNL_APPLIED"
}

pccs_check() {
  # pccs_check: the startup reachability check on the PCCS
  # URL in force (the value pccs_seed applied, resolved
  # here from the same sources when the seed has not run
  # in this process). The AESM service fetches this
  # platform's PCK certificate chain from that address
  # when the enclave first attests; an address this host
  # cannot reach leaves the fetch retrying inside the
  # service and the enclave hung in the loader with no
  # diagnosable message, so the start logic tests the
  # address itself before any enclave starts: it names
  # the address, states the access it needs, and fails
  # the start when the address does not answer. The
  # probe runs with the proxy variables removed, the
  # same conditions the AESM service itself fetches
  # under. Any HTTP answer, of any status, proves the
  # address answers; only a failed connection, a name
  # that does not resolve, or the timeout counts as
  # unreachable.
  local addr=$PCCS_APPLIED
  if [ -z "$addr" ]; then
    addr=$(qcnl_conf_value || true)
  fi
  if [ -z "$addr" ]; then
    addr=${PCCS_URL:-}
  fi
  [ -n "$addr" ] || die "PCCS_URL is not set and $QCNL_CONF carries no pccs_url: the initial PCCS URL is a parameter of the prepared environment and has no default"
  log "the PCCS in force is $addr: network access to that address must be opened; the AESM service fetches this platform's PCK certificate chain from it when the enclave attests"
  if ! ( unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY; \
         curl -sS -o /dev/null --max-time "$PCCS_CHECK_TIMEOUT" "$addr" ); then
    log "warning: the PCCS at $addr did not answer (the probe is bounded at $PCCS_CHECK_TIMEOUT seconds)"
    die "the PCCS at $addr is unreachable; open network access to that address and start again (no enclave was started)"
  fi
  log "the PCCS at $addr answered"
}

pccs_watch_step() {
  [ -f "$QCNL_REQUEST" ] || return 0
  local want
  want=$(head -n 1 "$QCNL_REQUEST" | tr -d ' \t\r\n')
  [ -n "$want" ] || return 0
  [ "$want" != "$PCCS_APPLIED" ] || return 0
  log "applying the PCCS URL the node published ($want): rewriting the QCNL configuration and restarting the AESM service"
  render_qcnl "$want"
  if restart_aesm; then
    PCCS_APPLIED=$want
    printf '%s\n' "$PCCS_APPLIED" > "$QCNL_APPLIED"
    log "the AESM service is back on the published PCCS URL ($want)"
  else
    log "error: the AESM service did not come back after the PCCS URL change; the published value stays unapplied and the watcher retries"
  fi
}

# ---------------------------------------------------------------------------
# Enclave start and stop. The enclave is the Gramine loader
# process for the prepared record's manifest in the run
# directory; it is started detached in its own session so its
# process group can be signalled as a unit, and its output
# goes to the run directory's enclave log, the file the
# entry's follower relays.
# ---------------------------------------------------------------------------
stop_pid_group() {
  # stop_pid_group <pid> <start>: TERM the process group,
  # wait, escalate to KILL; succeeds only when gone.
  local pid=$1 start=${2:-} waited
  pid_alive "$pid" "$start" || return 0
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
  waited=0
  while [ "$waited" -lt 50 ]; do
    pid_alive "$pid" "$start" || return 0
    sleep 0.2
    waited=$((waited + 1))
  done
  kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
  waited=0
  while [ "$waited" -lt 25 ]; do
    pid_alive "$pid" "$start" || return 0
    sleep 0.2
    waited=$((waited + 1))
  done
  pid_alive "$pid" "$start" && return 1
  return 0
}

stop_enclave() {
  local pid start
  pid=$(read_rec "$F_ENC_PID")
  start=$(read_rec "$F_ENC_START")
  [ -n "$pid" ] || return 0
  if stop_pid_group "$pid" "$start"; then
    rm -f "$F_ENC_PID" "$F_ENC_START"
    return 0
  fi
  log "error: the recorded enclave process $pid did not exit"
  return 1
}

stop_enclave_rec() {
  # stop_enclave_rec <pid> <start>: stop only if the records
  # still name this exact process.
  local pid=$1 start=$2
  [ "$(read_rec "$F_ENC_PID")" = "$pid" ] || return 0
  [ "$(read_rec "$F_ENC_START")" = "$start" ] || return 0
  stop_pid_group "$pid" "$start" || return 1
  if [ "$(read_rec "$F_ENC_PID")" = "$pid" ]; then
    rm -f "$F_ENC_PID" "$F_ENC_START"
  fi
  return 0
}

launch_and_record() {
  # launch_and_record <command...>: run the command detached
  # in its own session from the run directory, output to the
  # enclave log, record the process, and settle-check it.
  # For a program target the command is the exit-recording
  # wrapper, and an exit 0 inside the settle window is a
  # completion, not a failure.
  local target=$1; shift
  mkdir -p "$RUN_DIR"
  ( cd "$RUN_DIR" || exit 1
    exec setsid "$@" >> "$ENC_LOG" 2>&1 ) &
  local pid=$!
  write_rec "$F_ENC_PID" "$pid"
  write_rec "$F_ENC_START" "$(proc_start "$pid")"
  local waited=0
  while [ "$waited" -lt "$START_SETTLE_SECONDS" ]; do
    if ! enclave_alive; then
      if [ "$target" = "program" ] && [ "$(read_rec "$F_PROG_EXIT")" = "0" ]; then
        log "the program ran to completion during its first $START_SETTLE_SECONDS seconds (exit 0)"
        rm -f "$F_ENC_PID" "$F_ENC_START"
        return 0
      fi
      log "error: the enclave exited during its first $START_SETTLE_SECONDS seconds; the last enclave log lines:"
      tail -n 20 "$ENC_LOG" >&2 2>/dev/null || true
      rm -f "$F_ENC_PID" "$F_ENC_START"
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "the enclave is up (loader pid $pid)"
  return 0
}

start_enclave_current() {
  # start_enclave_current: start the enclave the prepared
  # record names, in the mode the record carries.
  local target main mode
  target=$(prec_get TARGET); main=$(prec_get PROGRAM); mode=$(prec_get MODE)
  [ -n "$target" ] && [ -n "$main" ] || { log "error: the prepared record is incomplete (target or program missing)"; return 1; }
  case $target in
    node)
      local v
      for v in REGISTRY_RPC CONTRACT_ADDR CHAIN_ID NODES; do
        [ -n "$(cfg_get "$v")" ] || { log "error: $v is not in the prepared configuration ($F_CONFIG); the node cannot start without the configuration its manifest was rendered with"; return 1; }
      done
      [ -n "${RATLS_RAFT_ADV:-}" ] || { log "error: RATLS_RAFT_ADV is not configured; set it in $CONFIG_NAME (this node's advertised raft address, host:port; it is passed through to the node and never enters the signed manifest)"; return 1; }
      mkdir -p "$DATA_DIR/db" "$CA_DIR" "$CACHE_DIR" "$QCNL_DIR" "$RUN_DIR"
      if [ "$mode" = "direct" ]; then
        launch_and_record node env RATLS_RAFT_ADV="$RATLS_RAFT_ADV" \
          gramine-direct "$RUN_DIR/$main.direct"
      else
        [ -S /var/run/aesmd/aesm.socket ] || { log "error: /var/run/aesmd/aesm.socket is missing; the host AESM service is not running (the preparation enables it)"; return 1; }
        launch_and_record node env RATLS_RAFT_ADV="$RATLS_RAFT_ADV" \
          gramine-sgx "$main"
      fi
      ;;
    embed)
      mkdir -p "$RUN_DIR"
      if [ "$mode" = "direct" ]; then
        launch_and_record embed gramine-direct "$RUN_DIR/$main.direct"
      else
        [ -S /var/run/aesmd/aesm.socket ] || { log "error: /var/run/aesmd/aesm.socket is missing; the host AESM service is not running (the preparation enables it)"; return 1; }
        launch_and_record embed gramine-sgx "$main"
      fi
      ;;
    program)
      mkdir -p "$RUN_DIR"
      rm -f "$F_PROG_EXIT"
      if [ "$mode" = "direct" ]; then
        launch_and_record program env ENC_LOG="$ENC_LOG" PROG_EXIT="$F_PROG_EXIT" \
          bash -c 'gramine-direct "$1" >>"$ENC_LOG" 2>&1; echo $? >"$PROG_EXIT"' _ "$RUN_DIR/$main.direct"
      else
        [ -S /var/run/aesmd/aesm.socket ] || { log "error: /var/run/aesmd/aesm.socket is missing; the host AESM service is not running (the preparation enables it)"; return 1; }
        launch_and_record program env ENC_LOG="$ENC_LOG" PROG_EXIT="$F_PROG_EXIT" \
          bash -c 'gramine-sgx "$1" >>"$ENC_LOG" 2>&1; echo $? >"$PROG_EXIT"' _ "$main"
      fi
      ;;
    *)
      log "error: the prepared record names an unknown target $target"
      return 1
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Boot autostart: the first supervisor to run registers a
# systemd unit that runs this program's supervise command,
# so a host reboot brings the start logic (and with it the
# prepared enclave) back on its own. Registration is the
# supervisor's own act, at its first launch: the preparation
# installs no unit and starts no process, and a host that has
# never served an enclave has nothing to bring back.
# Idempotent, and best effort by design: a registration
# failure is logged and the supervisor runs on.
# ---------------------------------------------------------------------------
register_boot_autostart() {
  local unit_content
  unit_content="[Unit]
Description=xtee enclave (host form, start logic)
After=network.target aesmd.service
Wants=aesmd.service

[Service]
Type=simple
ExecStart=$SELF_PATH supervise
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
"
  if [ -f "$BOOT_UNIT" ] && [ "$(cat "$BOOT_UNIT" 2>/dev/null)" = "$unit_content" ] && \
     [ -L "/etc/systemd/system/multi-user.target.wants/xtee.service" ]; then
    return 0
  fi
  mkdir -p "$(dirname "$BOOT_UNIT")" || { log "boot autostart: cannot create $(dirname "$BOOT_UNIT"); the supervisor runs without a boot registration"; return 0; }
  printf '%s' "$unit_content" > "$BOOT_UNIT" || { log "boot autostart: cannot write $BOOT_UNIT; the supervisor runs without a boot registration"; return 0; }
  if command -v systemctl >/dev/null 2>&1 && systemctl enable xtee.service >/dev/null 2>&1; then
    log "boot autostart registered: $BOOT_UNIT (enabled with systemctl)"
  else
    mkdir -p /etc/systemd/system/multi-user.target.wants 2>/dev/null
    ln -sfn "$BOOT_UNIT" /etc/systemd/system/multi-user.target.wants/xtee.service 2>/dev/null || true
    log "boot autostart registered: $BOOT_UNIT (enablement laid down as the multi-user.target.wants symlink; systemctl was not usable here)"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  return 0
}

# ---------------------------------------------------------------------------
# The supervisor. It owns the enclave of the prepared record:
# it follows the record's generation, stops the old before
# starting the new, relaunches a node or embed enclave that
# died, and leaves a program target's recorded completion
# alone. It exits when stopped (SIGTERM/SIGINT) or when the
# claim record names a newer instance: a superseded
# supervisor stops its enclave and leaves, it never fights
# the takeover.
# ---------------------------------------------------------------------------
SUP_TOKEN=""
STOP=0
OWN_ENC_PID=""
OWN_ENC_START=""

supervise_pass() {
  # One reconciliation pass against the prepared record.
  local gen target served
  gen=$(prec_get GENERATION)
  target=$(prec_get TARGET)
  [ -n "$gen" ] || return 0
  served=$(read_rec "$F_SERVED")
  if [ "$gen" != "$served" ]; then
    if enclave_alive; then
      log "the prepared record moved to generation $gen; stopping the generation $served enclave before starting the new one"
      stop_enclave || { log "error: the old enclave did not stop; not starting a second one"; return 1; }
    fi
    rm -f "$F_PROG_EXIT"
    if start_enclave_current; then
      write_rec "$F_SERVED" "$gen"
      OWN_ENC_PID=$(read_rec "$F_ENC_PID")
      OWN_ENC_START=$(read_rec "$F_ENC_START")
    fi
    return 0
  fi
  if enclave_alive; then
    OWN_ENC_PID=$(read_rec "$F_ENC_PID")
    OWN_ENC_START=$(read_rec "$F_ENC_START")
    return 0
  fi
  # The served generation's enclave is not running.
  case $target in
    program)
      if [ -f "$F_PROG_EXIT" ]; then
        # It ran and its exit is recorded: a completion (0)
        # stays completed, a failure stays reported; the
        # supervisor does not relaunch a finished program.
        return 0
      fi
      log "the program enclave of generation $gen is not running and has no exit record; starting it"
      start_enclave_current || true
      ;;
    *)
      log "the enclave of generation $gen is not running; starting it"
      start_enclave_current || true
      ;;
  esac
  OWN_ENC_PID=$(read_rec "$F_ENC_PID")
  OWN_ENC_START=$(read_rec "$F_ENC_START")
  return 0
}

cmd_supervise() {
  local token=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --token) token=$2; shift 2 ;;
      *) log "error: supervise: unknown argument $1"; exit 2 ;;
    esac
  done
  prepared_or_die
  mkdir -p "$STATE_DIR" "$RUN_DIR"
  if [ -z "$token" ]; then
    token=$(new_token)
    write_rec "$F_CLAIM" "$token"
  else
    local claim
    claim=$(read_rec "$F_CLAIM")
    if [ -n "$claim" ] && [ "$claim" != "$token" ]; then
      log "instance $token was superseded by $claim before it started; exiting"
      exit 0
    fi
    [ -n "$claim" ] || write_rec "$F_CLAIM" "$token"
  fi
  SUP_TOKEN=$token
  write_rec "$F_SUP_PID" "$$"
  write_rec "$F_SUP_ID" "$token"
  write_rec "$F_SUP_START" "$(proc_start "$$")"
  log "supervisor $token running (pid $$), serving prepared generation $(prec_get GENERATION) (target $(prec_get TARGET), main $(prec_get PROGRAM)), state $STATE_DIR"
  register_boot_autostart
  if [ "$(prec_get TARGET)" = "node" ] && [ "$(prec_get MODE)" != "direct" ]; then
    pccs_seed restart_aesm
    pccs_check
  fi
  trap 'STOP=1' TERM INT
  while [ "$STOP" = "0" ]; do
    if [ "$(read_rec "$F_CLAIM")" != "$token" ]; then
      log "the claim record names a newer instance; this supervisor exits"
      break
    fi
    supervise_pass || log "the reconciliation pass failed; retrying next cycle"
    if [ "$(prec_get TARGET)" = "node" ] && [ "$(prec_get MODE)" != "direct" ]; then
      pccs_watch_step || true
    fi
    local slept=0
    while [ "$STOP" = "0" ] && [ "$slept" -lt "$CHECK_INTERVAL" ]; do
      [ "$(read_rec "$F_CLAIM")" != "$token" ] && break
      sleep 1
      slept=$((slept + 1))
    done
  done
  trap - TERM INT
  # Exit path: stop the enclave this supervisor itself owns
  # (the one it started or confirmed; a successor may already
  # have relaunched one of its own, which is not ours to
  # stop), and clear only our own records.
  local enc_pid enc_start
  enc_pid=${OWN_ENC_PID:-}
  enc_start=${OWN_ENC_START:-}
  if [ -z "$enc_pid" ]; then
    enc_pid=$(read_rec "$F_ENC_PID")
    enc_start=$(read_rec "$F_ENC_START")
  fi
  if [ -n "$enc_pid" ]; then
    stop_enclave_rec "$enc_pid" "$enc_start" || \
      log "error: the enclave process $enc_pid did not exit during supervisor shutdown"
  fi
  if [ "$(read_rec "$F_SUP_ID")" = "$token" ]; then
    rm -f "$F_SUP_PID" "$F_SUP_ID" "$F_SUP_START"
  fi
  if [ "$(read_rec "$F_CLAIM")" = "$token" ]; then
    rm -f "$F_CLAIM"
  fi
  log "supervisor $token exited"
}

# ---------------------------------------------------------------------------
# ensure, stop, status
# ---------------------------------------------------------------------------
serving_current() {
  # serving_current: the supervisor is alive, serves the
  # prepared generation, and its enclave is up (or, for a
  # program target, has run to a recorded exit 0).
  supervisor_alive || return 1
  [ "$(read_rec "$F_SERVED")" = "$(prec_get GENERATION)" ] || return 1
  if enclave_alive; then return 0; fi
  [ "$(prec_get TARGET)" = "program" ] && [ "$(read_rec "$F_PROG_EXIT")" = "0" ]
}

cmd_ensure() {
  prepared_or_die
  if serving_current; then
    log "the prepared generation $(prec_get GENERATION) is already served and its enclave is up; nothing to start"
    return 0
  fi
  if [ "$(prec_get TARGET)" = "program" ] && [ "$(read_rec "$F_PROG_EXIT")" = "0" ] && \
     [ "$(read_rec "$F_SERVED")" = "$(prec_get GENERATION)" ]; then
    log "the program of generation $(prec_get GENERATION) already ran to completion (exit 0)"
    return 0
  fi
  local token waited=0
  if ! supervisor_alive; then
    token=$(new_token)
    write_rec "$F_CLAIM" "$token"
    mkdir -p "$RUN_DIR"
    setsid nohup "$SELF_PATH" supervise --token "$token" >> "$SUP_LOG" 2>&1 &
    log "spawned the supervisor ($token); waiting for generation $(prec_get GENERATION) to serve"
  else
    token=$(read_rec "$F_SUP_ID")
    log "a supervisor is alive but not yet serving generation $(prec_get GENERATION); waiting for it to cycle"
  fi
  while [ "$waited" -lt "$START_TIMEOUT" ]; do
    if serving_current; then
      if [ "$(prec_get TARGET)" = "program" ] && ! enclave_alive; then
        log "the program ran to completion; measurement $(prec_get MEASUREMENT)"
      else
        log "the enclave is up; measurement $(prec_get MEASUREMENT) (generation $(prec_get GENERATION))"
      fi
      return 0
    fi
    if [ "$(read_rec "$F_SUP_ID")" = "$token" ] && ! supervisor_alive; then
      log "error: the supervisor exited before the enclave came up; the supervisor log tail:"
      tail -n 20 "$SUP_LOG" >&2 2>/dev/null || true
      return 1
    fi
    if [ "$(prec_get TARGET)" = "program" ] && [ -n "$(read_rec "$F_PROG_EXIT")" ] && \
       [ "$(read_rec "$F_PROG_EXIT")" != "0" ] && [ "$(read_rec "$F_SERVED")" = "$(prec_get GENERATION)" ]; then
      log "error: the program exited with code $(read_rec "$F_PROG_EXIT"); the enclave log tail:"
      tail -n 20 "$ENC_LOG" >&2 2>/dev/null || true
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "error: the enclave did not come up within $START_TIMEOUT seconds; the supervisor keeps reconciling in the background (see $SUP_LOG and $ENC_LOG)"
  return 1
}

cmd_stop() {
  local sup sup_start waited=0
  sup=$(read_rec "$F_SUP_PID"); sup_start=$(read_rec "$F_SUP_START")
  if pid_alive "$sup" "$sup_start"; then
    kill -TERM "$sup" 2>/dev/null || true
    while [ "$waited" -lt 100 ]; do
      pid_alive "$sup" "$sup_start" || break
      sleep 0.2
      waited=$((waited + 1))
    done
    if pid_alive "$sup" "$sup_start"; then
      log "error: the supervisor $sup did not exit; stopping the enclave directly"
    else
      log "the supervisor stopped"
    fi
  fi
  if enclave_alive; then
    stop_enclave || { log "error: the enclave did not stop"; return 1; }
    log "the enclave stopped"
  fi
  if [ "$(read_rec "$F_SUP_PID")" = "$sup" ] && ! pid_alive "$sup" "$sup_start"; then
    rm -f "$F_SUP_PID" "$F_SUP_ID" "$F_SUP_START" "$F_CLAIM"
  fi
  return 0
}

cmd_status() {
  printf 'form:        %s\n' "$(prec_get FORM)"
  printf 'target:      %s\n' "$(prec_get TARGET)"
  printf 'program:     %s\n' "$(prec_get PROGRAM)"
  printf 'generation:  %s (served: %s)\n' "$(prec_get GENERATION)" "$(read_rec "$F_SERVED")"
  printf 'measurement: %s\n' "$(prec_get MEASUREMENT)"
  if supervisor_alive; then
    printf 'supervisor:  running (pid %s)\n' "$(read_rec "$F_SUP_PID")"
  else
    printf 'supervisor:  not running\n'
  fi
  if enclave_alive; then
    printf 'enclave:     running (pid %s)\n' "$(read_rec "$F_ENC_PID")"
    return 0
  fi
  if [ "$(prec_get TARGET)" = "program" ] && [ "$(read_rec "$F_PROG_EXIT")" = "0" ]; then
    printf 'enclave:     completed (exit 0)\n'
    return 0
  fi
  printf 'enclave:     not running\n'
  return 1
}

# ---------------------------------------------------------------------------
# foreground: the container form. The prepared enclave runs
# as this process's child, its output on this process's
# stdout; signals are forwarded, and this process exits with
# the enclave's exit code. For the node target the in-container
# AESM service and the PCCS watcher run alongside, as the
# container entrypoint has always run them: the node
# publishes the PCCS URL in force on /qcnl, the watcher
# applies it by rewriting the QCNL configuration and
# restarting the AESM service, and the applied marker is
# written only once the service is back.
# ---------------------------------------------------------------------------
AESM_PID=""
FG_CHILD=""

fg_start_aesm() {
  if [ -S /var/run/aesmd/aesm.socket ]; then return 0; fi
  mkdir -p /var/run/aesmd /var/opt/aesmd
  # The service's one network duty is the deployment's PCCS named
  # in the QCNL configuration; proxy variables the container
  # runtime injects into the environment would divert that fetch
  # through an unrelated proxy, so the service starts with them
  # removed.
  if [ -x /opt/intel/sgx-aesm-service/aesm/aesm_service ]; then
    ( cd /opt/intel/sgx-aesm-service/aesm && unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY && NAME=aesm_service AESM_PATH=/opt/intel/sgx-aesm-service/aesm LD_LIBRARY_PATH=/opt/intel/sgx-aesm-service/aesm exec ./aesm_service --no-daemon ) >/dev/null 2>&1 &
    AESM_PID=$!
  elif command -v aesm_service >/dev/null 2>&1; then
    ( unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY; exec aesm_service --no-daemon ) >/dev/null 2>&1 &
    AESM_PID=$!
  else
    log "error: no AESM service found in this container (looked for /opt/intel/sgx-aesm-service/aesm/aesm_service); the enclave cannot attest"
    return 1
  fi
  aesm_socket_wait
}

fg_restart_aesm() {
  if [ -n "$AESM_PID" ]; then
    kill "$AESM_PID" 2>/dev/null || true
    wait "$AESM_PID" 2>/dev/null || true
    AESM_PID=""
  fi
  rm -f /var/run/aesmd/aesm.socket
  fg_start_aesm
}

fg_pccs_watch() {
  # The watcher loop, backgrounded beside the enclave for
  # the foreground run's whole life.
  pccs_seed fg_restart_aesm
  while :; do
    sleep 5
    if [ -f "$QCNL_REQUEST" ]; then
      local want
      want=$(head -n 1 "$QCNL_REQUEST" | tr -d ' \t\r\n')
      if [ -n "$want" ] && [ "$want" != "$PCCS_APPLIED" ]; then
        log "applying the PCCS URL the node published ($want): rewriting the QCNL configuration and restarting the AESM service"
        render_qcnl "$want"
        if fg_restart_aesm; then
          PCCS_APPLIED=$want
          printf '%s\n' "$PCCS_APPLIED" > "$QCNL_APPLIED"
          log "the AESM service is back on the published PCCS URL ($want)"
        else
          log "error: the AESM service did not come back after the PCCS URL change; the published value stays unapplied and the watcher retries"
        fi
      fi
    fi
  done
}

cmd_foreground() {
  prepared_or_die
  local target main mode
  target=$(prec_get TARGET); main=$(prec_get PROGRAM); mode=$(prec_get MODE)
  mkdir -p "$RUN_DIR"
  if [ "$mode" = "direct" ]; then
    log "foreground: running the prepared $target enclave under gramine-direct (main $main)"
    cd "$RUN_DIR" || die "cannot enter $RUN_DIR"
    exec gramine-direct "$RUN_DIR/$main.direct"
  fi
  case $target in
    node)
      mkdir -p "$DATA_DIR/db" "$CA_DIR" "$CACHE_DIR" "$QCNL_DIR"
      pccs_check
      fg_start_aesm || die "the AESM service did not come up"
      fg_pccs_watch &
      ;;
    embed)
      fg_start_aesm || die "the AESM service did not come up"
      ;;
    program)
      ;;
    *)
      die "the prepared record names an unknown target $target"
      ;;
  esac
  log "foreground: running the prepared $target enclave (main $main, generation $(prec_get GENERATION))"
  cd "$RUN_DIR" || die "cannot enter $RUN_DIR"
  if [ "$target" = "node" ]; then
    env RATLS_RAFT_ADV="${RATLS_RAFT_ADV:-}" gramine-sgx "$main" &
  else
    gramine-sgx "$main" &
  fi
  FG_CHILD=$!
  trap 'kill -TERM "$FG_CHILD" 2>/dev/null || true' TERM
  trap 'kill -INT "$FG_CHILD" 2>/dev/null || true' INT
  local rc=0
  wait "$FG_CHILD" || rc=$?
  if [ -n "$AESM_PID" ]; then kill "$AESM_PID" 2>/dev/null || true; fi
  log "foreground: the enclave exited with code $rc"
  exit "$rc"
}

cmd_follow() {
  local waited=0
  [ -n "$(prec_get PROGRAM)" ] || die "nothing is prepared; there is no enclave log to follow"
  while [ ! -f "$ENC_LOG" ]; do
    waited=$((waited + 1))
    [ "$waited" -le 60 ] || die "the enclave log $ENC_LOG did not appear within 60 seconds; the start logic has not launched an enclave"
    sleep 1
  done
  log "following the enclave log ($ENC_LOG); the enclave itself is supervised by the start logic and keeps running if this window closes"
  exec tail -n 100 -F "$ENC_LOG"
}

cmd_backups() {
  local bdir id
  for bdir in "$BACKUPS_DIR"/*/; do
    [ -f "$bdir/meta" ] || continue
    id=$(basename "$bdir")
    printf '%s  measurement %s  taken %s  (generation %s)\n' \
      "$id" \
      "$(sed -n 's/^MEASUREMENT=//p' "$bdir/meta" | head -n 1)" \
      "$(sed -n 's/^TIME=//p' "$bdir/meta" | head -n 1)" \
      "$(sed -n 's/^GENERATION=//p' "$bdir/meta" | head -n 1)"
  done
}

cmd_rollback() {
  local id=${1:-} bdir target main i t
  require_params STATE_DIR APP_DIR DATA_DIR
  if [ -z "$id" ]; then
    id=$(ls "$BACKUPS_DIR" 2>/dev/null | LC_ALL=C sort | tail -n 1)
    [ -n "$id" ] || die "there are no backups under $BACKUPS_DIR to roll back to"
  fi
  bdir=$BACKUPS_DIR/$id
  [ -d "$bdir" ] || die "there is no backup $id under $BACKUPS_DIR"
  ( cd "$bdir" && sha256sum -c --quiet checklist.sha256 ) || \
    die "the backup $id failed its checklist verification; it is not restored"
  target=$(sed -n 's/^TARGET=//p' "$bdir/meta" | head -n 1)
  main=$(sed -n 's/^PROGRAM=//p' "$bdir/meta" | head -n 1)
  [ -n "$target" ] && [ -n "$main" ] || die "the backup $id carries no target or program in its meta; it is not restored"
  if enclave_alive || supervisor_alive; then
    cmd_stop || die "the running instance could not be stopped; nothing was restored"
  fi
  case $target in
    program) restore_tree "$bdir/payload" "$PROG_DIR" || die "cannot restore the backup's payload into $PROG_DIR" ;;
    *)       restore_tree "$bdir/payload" "$APP_DIR" || die "cannot restore the backup's payload into $APP_DIR" ;;
  esac
  mkdir -p "$RUN_DIR"
  local a
  for a in "$bdir/artifacts"/*; do
    [ -f "$a" ] && cp -a "$a" "$RUN_DIR/" || true
  done
  if [ -d "$bdir/data" ]; then
    restore_tree "$bdir/data" "$DATA_DIR" || die "cannot restore the backup's data area into $DATA_DIR"
  fi
  if [ -d "$bdir/ca" ]; then
    [ -n "$CA_DIR" ] || die "the backup carries a CA area but CA_DIR is not configured; the CA area cannot be restored"
    restore_tree "$bdir/ca" "$CA_DIR" || die "cannot restore the backup's CA area into $CA_DIR"
  fi
  if [ -d "$bdir/cache" ]; then
    [ -n "$CACHE_DIR" ] || die "the backup carries a config cache area but CACHE_DIR is not configured; the config cache area cannot be restored"
    restore_tree "$bdir/cache" "$CACHE_DIR" || die "cannot restore the backup's config cache area into $CACHE_DIR"
  fi
  while IFS="$(printf '\t')" read -r i t; do
    [ -n "${i:-}" ] && [ -n "${t:-}" ] || continue
    if [ -d "$bdir/allowed/$i" ]; then
      restore_tree "$bdir/allowed/$i" "$t" || die "cannot restore the allowed target $t"
    elif [ -f "$bdir/allowed/$i" ]; then
      mkdir -p "$(dirname "$t")"
      cp -a "$bdir/allowed/$i" "$t" || die "cannot restore the allowed target $t"
    fi
  done < "$bdir/allowed.list"
  [ -f "$bdir/config" ] && cp -a "$bdir/config" "$F_CONFIG"
  [ -f "$bdir/prepared" ] && cp -a "$bdir/prepared" "$F_PREPARED"
  [ -f "$bdir/prepared.args" ] && cp -a "$bdir/prepared.args" "$F_ARGS"
  write_rec "$F_HASH" "$(sed -n 's/^PAYLOAD_HASH=//p' "$bdir/meta" | head -n 1)"
  write_rec "$F_MEAS" "$(sed -n 's/^MEASUREMENT=//p' "$bdir/meta" | head -n 1)"
  log "rollback: restored backup $id (target $target, main $main, measurement $(read_rec "$F_MEAS")); handing it to the start logic"
  cmd_ensure
}

usage() {
  cat >&2 <<'EOF'
usage:
  xtee-start supervise    own the prepared enclave (generation
                          following, PCCS channel, boot autostart)
  xtee-start ensure       make sure the prepared generation is
                          served and wait for its enclave
  xtee-start stop         stop the supervisor and its enclave
  xtee-start status       report the prepared set and its processes
  xtee-start foreground   container form: run the prepared enclave
                          in the foreground, exit with its code
  xtee-start follow       relay the prepared enclave's log
  xtee-start backups      list the backups
  xtee-start rollback [BACKUP_ID]
                          restore a backup (the newest by
                          default) and serve it again
EOF
}

main() {
  case ${1:-} in
    supervise|ensure|stop|status|foreground|follow|backups|rollback)
      require_params STATE_DIR ;;
  esac
  case ${1:-} in
    supervise) shift; cmd_supervise "$@" ;;
    ensure)    shift; cmd_ensure "$@" ;;
    stop)      shift; cmd_stop "$@" ;;
    status)    shift; cmd_status "$@" ;;
    foreground) shift; cmd_foreground "$@" ;;
    follow)    shift; cmd_follow "$@" ;;
    backups)   shift; cmd_backups "$@" ;;
    rollback)  shift; cmd_rollback "$@" ;;
    *) usage; exit 2 ;;
  esac
}

main "$@"
RATLS_EOF_ENTRY_START
}

write_template() {
  cat > "$1" <<'RATLS_EOF_TEMPLATE'
# Gramine manifest template for the combined node: one enclave
# running exactly one process, the ratls-node entrypoint, which
# assembles the node's two halves (the database and the gateway)
# in that single process and starts the gateway once the
# database is up.
#
# Filesystem layout, per the deployment rules:
#   - program files are integrity-protected by the manifest
#     (sgx.trusted_files below),
#   - a file the set needs from outside the payload directory
#     is mounted one by one, by a mount naming that exact
#     file (the generated file_mounts in fs.mounts below):
#     no host directory is mounted whole anywhere, except
#     /app, the payload's own directory, and the enclave's
#     own areas (the /data mount and the CA area below). The
#     render checks the finished manifest against this rule
#     and stops when a listed file has no covering mount,
#   - the node's TLS root set has two halves with two different
#     protections (see the CA layout note at the end of this
#     file): the pristine local bundle ships in trusted_files
#     under a renamed path no TLS library searches, measured
#     like the program files; the system CA directory
#     (/etc/ssl/certs) is its own encrypted mount, backed
#     by its own area outside the data volume and sealed
#     with the measurement key like the data area, mounted
#     over the image's own CA directory, holding the merged bundle
#     the framework writes there (the local roots plus the
#     contract's adopted bundle). What a program reading the
#     standard CA path sees is that merged bundle, never the
#     image's real CA directory,
#   - the writable paths are /data, an encrypted mount holding
#     the database data (in /data/db, which holds the
#     database state, the node's identity file and the
#     database Unix socket), sealed with the MRENCLAVE key,
#     and two further encrypted mounts at the same level,
#     each its own area outside the data volume and sealed
#     with the same MRENCLAVE key: the CA directory above,
#     holding the merged bundle, and the configuration cache
#     area (/config below), holding only the re-derivable
#     local copy of the adopted contract configuration. A
#     measurement changeover resets all three areas
#     together: the new generation starts from a fresh CA
#     area and a fresh cache area and re-derives both,
#   - there are no other writable or encrypted paths. Two
#     plain host mounts stand beyond the program files. /qcnl
#     (SGX form only) is a narrow control channel carrying a
#     single public value, the PCCS URL for quote generation,
#     from the node to the container entrypoint, which owns
#     the AESM service the quote provider runs in. The mount
#     is neither encrypted nor measured, and nothing the node
#     reads back from it is trusted as configuration: the URL
#     the node publishes always comes from its own adopted
#     configuration, and the entrypoint's applied marker on
#     the same mount is only a status signal (see
#     internal/ratlsboot/pccs.go). /publish is the issuer
#     publish area: the node's public issuer documents,
#     created and replaced at run time, and the certificate
#     the operator places back, none of it
#     integrity-protected and none of it trusted beyond the
#     checks the issuer itself applies to the placed
#     certificate.
#
# Deployment configuration is written here, in the manifest: the
# database takes its configuration from the entrypoint's argv
# (passed through to rqlited), the gateway from the loader.env
# entries below. The two per-node values, the node ID and the
# advertised Raft address, are the one exception: they are
# declared as passthrough environment variables below, so the
# operator supplies them in the container's environment at
# start time and they never enter the signed manifest. Every
# node of a deployment therefore runs the same signed manifest
# and presents the same measurement, which is what the
# identical-measurement peer rule requires. Which business
# libraries may be loaded is decided by RATLS_HOST_PLUGIN and
# RATLS_HOST_PLUGINS_ALLOWED, and by which mechanism
# (RATLS_HOST_PLUGIN_MECHANISM, rendered from the same
# declaration the deployment build used to produce the
# library), protected by this manifest.
# Rendered with gramine-manifest; defines: program (the
# payload set's designated main program, the PROGRAM
# parameter of the deployment), registry_rpc,
# contract_addr, chain_id, google_ids, apple_ids, plugin,
# plugin_deps, plugin_mechanism, extra_argv (the call's own
# arguments, appended verbatim to loader.argv), tcb_policy, collateral_url, pccs_url, ntp_servers, nodes,
# trusted_files (the exact trusted-file entries for this
# image, generated at build time by
# docker/gen-trusted-files.py: the entrypoint and the
# business library, their full DT_NEEDED closure as the
# enclave's loader resolves it, and the deployment's
# pristine local CA bundle under its renamed path, the one
# file the runtime opens beyond that closure; nothing
# else), file_mounts (the single-file mounts for the
# trusted files outside the payload directory, generated by
# the same tool from the same set), resolv_conf_mount and
# resolv_conf_allowed (the resolver file's mount and allowed
# entry, generated by the entry, and empty when the render
# environment has no resolver file). When
# rendered with DIRECT=1 in the environment, the software quote
# source file is named for both programs (used only when no
# SGX hardware is present) and, with DATA_KEY_MODE=plain, /data
# is a plain mount for direct-mode runs. When rendered with
# DEBUG=1 in the environment, the enclave is signed in debug
# mode (a test-build option; the delivered build never sets
# it, and the node's own quote verification rejects debug
# enclaves unless the deployment's TCB policy opts in).

libos.entrypoint = "/app/{{ program }}"
loader.log_level = "error"

# Gramine's flock returns ENOSYS unless this is set, and bbolt
# (the database's storage engine) cannot open its file without
# flock; with it, flock is emulated inside the enclave.
sys.experimental__enable_flock = true

loader.argv = [
  "{{ program }}",
  "-raft-addr", "0.0.0.0:4002",
  "-ratls",
  "-ratls-registry-rpc", "{{ registry_rpc }}",
  "-ratls-contract-addr", "{{ contract_addr }}",
  "-ratls-chain-id", "{{ chain_id }}",
  "-ratls-tcb-policy", '{{ tcb_policy }}',
  "-ratls-collateral-url", "{{ collateral_url }}",
  "-ratls-pccs-url", "{{ pccs_url }}",
  "-ratls-ntp-servers", "{{ ntp_servers }}",
  "-ratls-config-cache", "/config/ratls-config.json",
{% if env.get('DIRECT') == '1' %}
  "-ratls-soft-node-file", "/app/node.json",
{% endif %}
  "/data/db",
{{ extra_argv }}]

loader.env.HOME = "/data"
# The process library search path: the payload directory
# first, so a library packaged beside the main program is
# found by bare name, then the runtime directory. The
# enclave's dynamic linker consults exactly this list when
# one is set (an explicit list replaces its compiled-in
# default), so the runtime directory is named in it.
loader.env.LD_LIBRARY_PATH = "/app:/lib"
# The one per-node value, taken from the host (container)
# environment at start time rather than from this manifest, so
# it is not part of the measurement. The entrypoint turns it
# into the database's -raft-adv-addr flag. There is no node ID
# passthrough: the node ID is resolved by the database from its
# own data directory, never supplied at start time.
loader.env.RATLS_RAFT_ADV = { passthrough = true }
# The OIDC issuer feature's whole environment surface
# (Segment 27): the feature switch and the issuer address.
# Neither is security material (the issuer address is public
# by design), so both are declared as passthrough like the
# Raft address above: the operator supplies them in the
# start environment and they are never baked into this
# measured manifest (user rulings, 2026-12-17). Everything
# else the feature needs is fixed by the node, fixed by
# place, cluster state, or the business plugin's own
# configuration; there is no further OIDC configuration.
loader.env.RATLS_OIDC_KMS = { passthrough = true }
loader.env.RATLS_OIDC_ISSUER_URL = { passthrough = true }
loader.env.RATLS_HOST_PORT = "3000"
loader.env.RATLS_HOST_PLUGIN = "{{ plugin }}"
loader.env.RATLS_HOST_PLUGINS_ALLOWED = "{{ plugin }}"
loader.env.RATLS_HOST_PLUGIN_DEPS = "{{ plugin_deps }}"
loader.env.RATLS_HOST_PLUGIN_MECHANISM = "{{ plugin_mechanism }}"
loader.env.RATLS_HOST_DB_SOCKET = "/data/db/db.sock"
loader.env.RATLS_HOST_CONFIG_CACHE = "/config/ratls-config.json"
loader.env.RATLS_HOST_PUBLISH_DIR = "/publish"
loader.env.RATLS_REGISTRY_RPC = "{{ registry_rpc }}"
loader.env.RATLS_CONTRACT_ADDR = "{{ contract_addr }}"
loader.env.RATLS_CHAIN_ID = "{{ chain_id }}"
loader.env.RATLS_TCB_POLICY = '{{ tcb_policy }}'
loader.env.RATLS_COLLATERAL_URL = "{{ collateral_url }}"
loader.env.RATLS_PCCS_URL = "{{ pccs_url }}"
{% if env.get('DIRECT') != '1' %}
# The request file of the PCCS control channel (see the
# filesystem layout above): the node publishes the PCCS URL in
# force here, and the container entrypoint applies it to the
# AESM service. Direct mode has no AESM service and no channel:
# the variable is absent, and publishing is disabled.
loader.env.RATLS_PCCS_URL_FILE = "/qcnl/pccs_url"
{% endif %}
loader.env.RATLS_NTP_SERVERS = "{{ ntp_servers }}"
# The deployment's node list as this node's initial local list,
# the same value the deployment's setup calls write into the
# contract. It governs only until the node first adopts the
# contract's configuration; from then on the list comes from the
# contract alone.
loader.env.RATLS_NODES = '{{ nodes }}'
# The pristine local CA bundle's renamed path (see the CA
# layout note at the end of this file): a fixed place, named
# here once, that no TLS library searches.
loader.env.RATLS_CA_BUNDLE_LOCAL = "/app/ca-bundle.local.pem"
loader.env.RATLS_GOOGLE_CLIENT_IDS = "{{ google_ids }}"
loader.env.RATLS_APPLE_CLIENT_IDS = "{{ apple_ids }}"
loader.env.RATLS_GOOGLE_JWKS_URL = "{{ google_jwks_url }}"
loader.env.RATLS_APPLE_JWKS_URL = "{{ apple_jwks_url }}"
loader.env.RATLS_DEMO_CLIENT_IDS = "{{ demo_ids }}"
loader.env.RATLS_DEMO_JWKS_URL = "{{ demo_jwks_url }}"
loader.env.RATLS_DEMO_ISSUER = "{{ demo_issuer }}"
{% if env.get('DIRECT') == '1' %}
loader.env.RATLS_SOFT_NODE_FILE = "/app/node.json"
{% endif %}

fs.mounts = [
{{ file_mounts }}
  { path = "/app", uri = "file:/app" },
{% if env.get('DATA_KEY_MODE') == 'plain' %}
  { path = "/etc/ssl/certs", uri = "file:/ca" },
  { path = "/config", uri = "file:/config" },
{% else %}
  { type = "encrypted", path = "/etc/ssl/certs", uri = "file:/ca", key_name = "_sgx_mrenclave" },
  { type = "encrypted", path = "/config", uri = "file:/config", key_name = "_sgx_mrenclave" },
{% endif %}
  # the issuer publish area carries only public artifacts
  # (the JWKS, the discovery and registration documents, the
  # CSR) and the one file the operator places back, the
  # CA-issued certificate: a plain mount in every mode at
  # its own root-level path, a runtime-exchanged directory
  # of the /qcnl class (the manifest check names it beside
  # that channel), so the operator can pick the outputs up
  # and place the certificate on the host. It cannot sit
  # under /config: the encrypted configuration mount
  # cannot see a plain directory inside its own area.
  { path = "/publish", uri = "file:/config-publish" },
{{ resolv_conf_mount }}
{% if env.get('DIRECT') != '1' %}
  { path = "/qcnl", uri = "file:/qcnl" },
{% endif %}
{% if env.get('DATA_KEY_MODE') == 'plain' %}
  { path = "/data", uri = "file:/data" },
{% else %}
  { type = "encrypted", path = "/data", uri = "file:/data", key_name = "_sgx_mrenclave" },
{% endif %}
]

sgx.trusted_files = [
{{ trusted_files }}
]

# The container runtime's resolver configuration must be
# readable inside the enclave: it is mounted above, and SGX
# additionally requires every openable file to be listed here
# or in trusted_files. Without this entry the file cannot be
# opened, name resolution silently falls back to default
# nameservers ([::1]:53), and the node's NTP synchronisation
# and contract access fail. The file is passed through
# unmeasured on purpose: which resolver the deployment uses is
# a property of the container runtime, not of the node.
sgx.allowed_files = [
{{ resolv_conf_allowed }}
  # The issuer publish area: the node must be able to create
  # and replace its public issuer documents under the
  # /publish mount and read the certificate the operator
  # places there, none of which is integrity-protected, by
  # the area's design (see above). The entry names the
  # area's host directory, as the /qcnl entry names its.
  "file:/config-publish/",
{% if env.get('DIRECT') != '1' %}
  # The PCCS control channel: the node must be able to create
  # and replace the request file (and read the entrypoint's
  # applied marker) under the /qcnl mount, none of which is
  # integrity-protected, by the channel's design (see above).
  "file:/qcnl/",
{% endif %}
{% if env.get('DIRECT') == '1' %}
  # In direct mode the LibOS applies these lists too: without
  # the entries below the node can neither read its software
  # node file nor write under the plain data mount (in SGX
  # mode the data mount is the encrypted one and the node
  # file is unused).
  "file:/app/node.json",
  "file:/data/",
{% endif %}
]

# The CA layout, in full. The node's root set is the merge of
# two bundles, and the two halves are protected differently
# because they change differently:
#
#   - The local bundle is the deployment's floor: it ships in
#     the generated trusted_files, with its hash, under the
#     renamed path /app/ca-bundle.local.pem (named by
#     RATLS_CA_BUNDLE_LOCAL above). It is measured, and it is
#     not reachable at any standard CA path: no TLS library
#     searches that name, so nothing reads it as a root store.
#     It is a merge source, nothing more.
#   - The contract bundle is published by the registry
#     contract (ratls.config.caBundleUrl and
#     ratls.config.caBundleHash) and adopted at runtime
#     through the contract-following machinery, its bytes
#     verified against the contract's SHA-256 before use. It
#     never enters this manifest or the trusted files: changing
#     it changes no measurement.
#   - The merged bundle lives in the encrypted directory
#     mounted at /etc/ssl/certs above. That directory is its
#     own area, outside the data volume, sealed with the
#     measurement key like the data area: a generation whose
#     measurement differs from its predecessor's cannot read
#     it and starts from a fresh CA area. At startup the
#     framework merges the two pristine sources (the local
#     bundle alone until a contract bundle is adopted, and
#     alone on a first start, when the CA area is still
#     empty), deduplicated by certificate, writes the result
#     as /etc/ssl/certs/ca-certificates.crt inside that
#     directory, and records the adopted contract bundle's
#     hash beside it; when a newly adopted contract bundle's
#     hash differs from the record, it re-merges and rewrites
#     both. Programs reading the standard CA path — the
#     framework's own TLS clients included — therefore verify
#     against the merged set, and the host can neither read
#     nor rewrite that directory's content: it is encrypted
#     and authenticated under the node's own measurement key.

sgx.enclave_size = "1024G"
sgx.max_threads = 32
sgx.edmm_enable = true
sgx.remote_attestation = "dcap"
sgx.use_exinfo = true
{% if env.get('DEBUG') == '1' %}
sgx.debug = true
{% endif %}
RATLS_EOF_TEMPLATE
}

write_program_template() {
  cat > "$1" <<'RATLS_EOF_PROGRAM_TEMPLATE'
# Gramine manifest template for one arbitrary program run
# through the host entry's run verb: one enclave running
# exactly one process, the staged main program, with its
# dependency closure (the files the operator staged alongside
# it, in the same directory) mounted at /app and
# integrity-protected by sgx.trusted_files below.
#
# Filesystem layout:
#   - the closure is measured: the main program, the files
#     staged with it, and their full DT_NEEDED closure as the
#     enclave's loader resolves it (generated at launch by
#     docker/gen-trusted-files.py, with every regular file of
#     the closure added, so a library the program opens by
#     path is covered as well),
#   - the CA root bundle is measured with them: the entry
#     assembles the launch's bundle file (the closure's own
#     staged bundle when it carries one, else the host's),
#     mounts it as a single file at the standard path
#     /etc/ssl/certs/ca-certificates.crt below, and the
#     trusted-file generator hashes it into
#     sgx.trusted_files, so the trust root is pinned per
#     launch and a host whose bundle differs renders a
#     different measurement,
#   - the resolver and clock files are readable but NOT
#     measured (sgx.allowed_files below): they only steer
#     connections and the clock, they never decide whom to
#     trust, and a forged resolver answer still has to
#     present a certificate chaining to the pinned bundle.
#     The set is the entry's RUN_DEFAULT_ALLOWED list,
#     rendered verbatim; it is a fixed default, not a
#     per-launch choice. Each is mounted by its own
#     single-file mount, and only when it exists in the
#     render environment,
#   - a file the closure needs from outside the staged
#     directory is mounted one by one, by a mount naming
#     that exact file (the generated file_mounts below):
#     no host directory is mounted whole anywhere, except
#     /app, the staged closure's own directory. The render
#     checks the finished manifest against this rule and
#     stops when a listed file has no covering mount.
#   - there are no writable or encrypted mounts: a program
#     that needs persistent state of its own does not get it
#     from this template.
#
# Rendered with gramine-manifest by the entry at launch;
# defines: entrypoint (the main program's path inside the
# enclave), argv (the loader argument array's interior: the
# entrypoint, then the arguments the run call carried),
# app_dir (the host directory holding the staged closure,
# mounted at /app), bundle_file (the host path of the
# entry's assembled CA bundle file, mounted at the standard
# bundle path and hashed into the trusted files),
# file_mounts (the single-file mounts for the trusted files
# outside the staged closure, generated by the trusted-file
# generator from the same set; the bundle's own mount is
# among them, at the standard bundle path), etc_mounts (the
# single-file mounts of the default allow set's files that
# exist in the render environment, generated by the entry),
# trusted_files and allowed_files (the exact entries for
# this launch, generated by the entry).

libos.entrypoint = "{{ entrypoint }}"
loader.log_level = "error"

# The enclave's dynamic linker finds the runtime's own
# libraries (its libc above all) in the runtime directory,
# mounted at /lib; the directory must be named here, or a
# conventionally linked program starts with no libc. The
# payload directory stands first in the same list, so a
# library staged beside the launched program is found by
# bare name; an explicit list replaces the linker's
# compiled-in default, which is why the runtime directory
# stays named in it. (The combined node's entrypoint is a
# Go binary and never needs this; a plain C program does,
# as the Gramine patch tests' manifests show.)
loader.env.LD_LIBRARY_PATH = "/app:/lib"

loader.argv = [ {{ argv }} ]

fs.mounts = [
{{ file_mounts }}
  { path = "/app", uri = "file:{{ app_dir }}" },
{{ etc_mounts }}
]

sgx.trusted_files = [
{{ trusted_files }}
]

# The default allow set (the entry's RUN_DEFAULT_ALLOWED,
# rendered verbatim): the resolver and clock files, readable
# inside the enclave and deliberately unmeasured: they carry
# no trust, so no machine's view of them enters the
# measurement. The CA bundle is not here; it is in the
# trusted files above.
sgx.allowed_files = [
{{ allowed_files }}
]

sgx.enclave_size = "1024G"
sgx.max_threads = 32
sgx.edmm_enable = true
sgx.remote_attestation = "dcap"
sgx.use_exinfo = true
RATLS_EOF_PROGRAM_TEMPLATE
}

write_gen_trusted() {
  cat > "$1" <<'RATLS_EOF_GEN_TRUSTED'
#!/usr/bin/env python3
# gen-trusted-files.py -- compute the exact sgx.trusted_files set
# for the combined node image and print it as manifest entries,
# one `"file:<path>",` line per file, on stdout.
#
# The set is, by the deployment's protected-set rule, exactly
# the files the delivered runtime depends on, and nothing else:
# every file a shipped program depends on enters the set, and a
# dependency that cannot be found anywhere in the environment
# the enclave runs in fails the build by name; there is no
# partial set and no silent skip. The set is:
#   * the programs the node actually runs: the entrypoint the
#     manifest names, and the shared libraries packaged with it
#     (the business library and any dependency libraries packaged
#     next to it, which the host loads by full path). Programs
#     that are built but never executed or loaded by the
#     delivered node are not in the image and not in the set.
#   * the full transitive DT_NEEDED closure of those programs.
#     A needed name is resolved the way the build machine's own
#     dynamic loader resolves it, with two locations the enclave
#     arrangement itself puts first, in this order:
#       - a name containing a slash is a path, taken as it is;
#       - the app directory: a library packaged in the set wins
#         over every other copy (the operator's explicit set is
#         the deployment's first word on what runs);
#       - the Gramine runtime directory: the enclave loader's
#         one compiled-in default directory, whose copies the
#         enclave loader itself opens;
#       - the requiring object's RPATH chain (the object itself
#         first, then the objects that required it, nearest
#         first; an object's RPATH counts only when it carries
#         no RUNPATH, as the loader rules), with $ORIGIN
#         expanded against the directory of the object that
#         carries the entry;
#       - the packaging environment's LD_LIBRARY_PATH, when the
#         flow defines one;
#       - the requiring object's own RUNPATH (the loader
#         consults it only for that object's direct needs, which
#         is exactly the resolution performed here);
#       - the loader cache (/etc/ld.so.cache);
#       - the directories the loader configuration names
#         (/etc/ld.so.conf and its included files);
#       - the standard system directories: the multiarch
#         directories under /lib and /usr/lib, then /lib and
#         /usr/lib themselves.
#     The first locations keep the positions they have always
#     had in this tool, so a set that resolved before resolves
#     to the same copies now; the loader search behind them
#     reaches the copies a C-compiled program or library picks
#     up from the system it was built on, wherever they sit.
#     Only the one resolved copy is included, under its own
#     path: placement is identity, so the file sits inside the
#     enclave at the path it was found at, under protection. A
#     name that resolves nowhere after this whole search fails
#     the build, naming the name and its requirer; the failure
#     aborts the render, it does not widen or trim the set.
#   * the ELF interpreter of each shipped executable, resolved
#     the way Gramine's LibOS resolves it: by basename in the
#     library paths, whose defaults are /lib (the Gramine
#     runtime directory) and then /lib64, first hit only (see
#     find_interp in the LibOS runtime linker),
#   * any extra files named with --extra, which exist only for
#     files the runtime is measured to open beyond the dependency
#     closure (each such addition is justified by a diagnostic
#     run, never by guesswork),
#   * the runtime's own by-name files (RUNTIME_BY_NAME below):
#     files inside the Gramine runtime directory that the
#     runtime's own code opens by name at run time, in no
#     DT_NEEDED table, so no closure walk can find them. The
#     list is a measured fact about the shipped runtime,
#     established by running a battery of the affected calls
#     (name and address lookup above all) with only per-file
#     mounts in place and ablating candidates until the
#     battery's verdicts stop changing; a name on the list
#     that the runtime directory does not carry is a candidate
#     that this runtime does not have, and is omitted, never
#     an error (the depended-upon files above are the ones
#     whose absence fails the build).
#   * Classification of every file that comes in, by the
#     file's nature in its home environment, including its
#     mutability from outside the enclave: a file that is
#     executed is protected (it is in the trusted set above);
#     a file that is only read and is not rewritten in
#     normal operation is protected the same way; a file
#     enters the allowed list only when both halves of one
#     test hold: it is read-write in normal operation, by
#     either side (a file the outside may read and write
#     counts as read-write: the resolver configuration and
#     the hosts file are the standing examples, rewritten
#     by the environment the enclave runs in), and that
#     mutability does not affect security, because the
#     enclave consumes the file's content as untrusted
#     input and nothing the enclave's security rests on
#     has its content decided by that file. A file that is
#     mutable but whose mutability would affect security
#     does not enter the allowed list on this basis.
#     Whichever list a file is in, it is mounted by a
#     mount naming that exact file, never by its directory
#     (see --file-mounts and --check-manifest below, whose
#     check covers both lists).
#   * a CA root bundle, named with --ca-bundle: the one further
#     file the runtime opens beyond the closure. It is a trust
#     anchor, so it is measured like the programs themselves: a
#     bundle the host could swap would let the host substitute
#     verification results. The node's callers name the
#     deployment's pristine local bundle at its renamed path
#     (/app/ca-bundle.local.pem): the local half of the node's
#     root set, which the framework merges with the contract's
#     adopted bundle into the bundle served at the system CA
#     location (see the node manifest's CA layout note). The
#     host entry's run verb names the bundle file it assembled
#     for the launch the same way: a launched program's TLS
#     verification has the same trust anchor to protect, so its
#     bundle is pinned per launch rather than read from the
#     host unmeasured. A missing bundle fails the build, naming
#     the file.
#
# An ELF object whose dynamic section cannot be read (a
# DT_NEEDED or RPATH/RUNPATH string the file's own string table
# does not cover) fails the build by name: an object whose
# needs cannot be determined is not an object without needs.
#
# Paths are printed as image host paths, because the trusted-file
# check matches a file's host URI after mount translation; for
# the Gramine runtime directory (mounted at /lib in the enclave)
# the caller passes the image path of that directory.
#
# Usage:
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       --program NAME [--ca-bundle PATH] [--extra PATH ...]
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       --plugin-deps NAME
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       --program NAME --ca-bundle PATH --file-mounts \
#       [--file-mount-alias HOST=INSIDE ...]
#   gen-trusted-files.py --check-manifest MANIFEST \
#       --runtime-dir DIR --app-dir DIR
#
# --program is required and names the payload set's one
# designated main program (its basename inside --app-dir):
# the designation comes from the caller's parameter channel
# (the PROGRAM key of the deployment configuration), never
# from a default here, and a set whose designated main is
# absent fails the build, naming the file.
#
# --ca-bundle is required by the node's callers and by the
# host entry's run verb alike; it is optional only in form,
# for a caller with no bundle to pin.
#
# The --plugin-deps mode prints, for the one packaged library
# it names, the dependency libraries the host must load before
# that library itself: the library's transitive DT_NEEDED
# closure, resolved as above, restricted to the copies the
# enclave loader cannot reach by its own search. The enclave
# loader searches by bare name only in its runtime directory
# (and in the process library path the manifest renders, whose
# entries name the payload directory and that same runtime
# directory); a copy anywhere else, in the app directory or in
# any system location, is therefore printed, so the host loads
# it by path first and the library's needs resolve against it.
# A copy in the runtime directory is found by the loader itself
# and is not printed; a name that resolves nowhere fails, as
# in the trusted-set walk. The output is one comma-separated
# line, each dependency before the library that needs it: a
# copy in the app directory is printed as its basename (the
# host joins it onto the library's own directory, as it always
# has), and a copy anywhere else is printed as its full path,
# which is also its path inside the enclave (placement is
# identity). A library merely present in the app directory is
# not a dependency and is never printed: presence is not
# dependence, and loading such a library would start whatever
# it carries inside the enclave.
#
# The --file-mounts mode computes the same set and prints it
# as manifest mount lines instead of trusted entries: one
# single-file mount per set member that no directory mount
# covers, naming the exact file (the runtime directory's files
# at their /lib paths, every other file at its own path, which
# is its path inside the enclave as well; a file the caller
# places at a different inside path is declared with
# --file-mount-alias). The payload directory's own files get
# no line: the /app mount covers them, and it is the one
# directory mount the deployment keeps, because the directory
# is the deployment's own. No other directory is mounted
# whole, anywhere: a protected file is present inside the
# enclave through its own mount or through /app, never
# through its containing directory.
#
# The --check-manifest mode verifies a rendered manifest
# against that same rule, over the manifest's final lists:
# every trusted and allowed entry names one specific existing
# file (a directory entry is a violation), every listed file
# is covered by a single-file mount at its own path or by one
# of the excepted directory mounts (the payload directory
# /app, the enclave-produced data area at the /data mount,
# and the enclave-produced areas of their own: the CA
# area at the /etc/ssl/certs mount and the config cache
# area at the /config mount, each its own area outside the
# data volume, bound to the measurement like the data
# area), and no other host directory is
# mounted whole. A violation stops the render, naming the
# entry. The /qcnl control channel's directory mount and its
# directory entry in the node form are the standing exception
# the check names in its verdict: the channel's files are
# created and replaced at run time by design, so no per-file
# list can name them at prepare time. The issuer publish
# area's directory mount is an exception of the same class:
# its files (the JWKS, the discovery and registration
# documents, the CSR, and the certificate the operator
# places back) are created and replaced at run time by
# design, and every one of them is public, so the area is
# a plain mount at its own host path.
#
# Only the Python standard library is used, so the script runs in
# the packaging image, which carries python3 for Gramine's own
# tooling but no binutils.

import argparse
import glob
import os
import re
import struct
import sys


# The runtime's own by-name files: files inside the Gramine
# runtime directory that the runtime's code opens by name at
# run time, in no DT_NEEDED table. Measured on 2026-12-20
# against the pinned runtime (Gramine 1.9, glibc 2.40) with a
# direct-mode battery under per-file mounts only: the battery
# (getaddrinfo for a files name, a numeric address and a DNS
# name, getpwnam, getgrnam, getservbyname) fails every lookup
# with the dependency closure alone and passes in full with
# exactly this one file added, the /etc data files being
# mounted separately by the callers as before. Name service
# beyond the files database needed no module in the battery:
# the runtime's libc answers DNS through its internal path
# once /etc/resolv.conf is present (libnss_dns.so.2 and
# libresolv.so.2, mounted or not, changed no verdict), and
# the compat and db modules had no battery call. The list is
# a fact about this runtime, not a search result: a member
# the runtime directory does not carry is omitted from the
# set, and a runtime whose by-name behaviour differs must be
# re-measured, not assumed. The runtime tree carries no gconv
# module directory and no locale data at all, so charset
# conversion beyond the built-in set and named locales are
# unavailable in the enclave however the mounts are shaped;
# there is no file to name for them.
RUNTIME_BY_NAME = (
    "libnss_files.so.2",
)


class MalformedELF(Exception):
    """A file with a valid ELF header whose dynamic section
    cannot be read: its dependency names are undeterminable,
    which the protected-set rule treats as a build failure,
    never as an object without dependencies."""


def _elf_string(data, strtab_off, offset, path):
    if strtab_off + offset >= len(data):
        raise MalformedELF(
            "%s: a dynamic string at offset %d runs past the end of "
            "the file; the object's dependency names cannot be read"
            % (path, offset))
    end = data.index(b"\0", strtab_off + offset)
    return data[strtab_off + offset:end].decode("utf-8", "replace")


def parse_elf(path):
    """Return (needed, interp, rpath, runpath): the DT_NEEDED
    names, the PT_INTERP string, and the DT_RPATH / DT_RUNPATH
    directory lists (raw, unexpanded; None when the tag is
    absent) of a 64-bit little-endian ELF file, or (None, None,
    None, None) when the file is not one. A file that carries
    the ELF header but whose dynamic strings cannot be read
    raises MalformedELF."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None, None, None, None
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None, None, None, None
    e_phoff, = struct.unpack_from("<Q", data, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads = []
    dynamic = None
    interp = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        (p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz,
         _memsz, _align) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:  # PT_DYNAMIC
            dynamic = (p_offset, p_filesz)
        elif p_type == 3:  # PT_INTERP
            raw = data[p_offset:p_offset + p_filesz]
            interp = raw.split(b"\0")[0].decode("utf-8", "replace")

    def vaddr_to_offset(addr):
        for vaddr, offset, filesz in loads:
            if vaddr <= addr < vaddr + filesz:
                return offset + (addr - vaddr)
        return None

    needed = []
    rpath = None
    runpath = None
    if dynamic is not None:
        dyn_off, dyn_size = dynamic
        strtab_addr = None
        needed_offs = []
        rpath_off = None
        runpath_off = None
        for j in range(dyn_size // 16):
            if dyn_off + j * 16 + 16 > len(data):
                raise MalformedELF(
                    "%s: the dynamic section is truncated; the "
                    "object's dependency names cannot be read" % path)
            d_tag, d_val = struct.unpack_from("<qQ", data, dyn_off + j * 16)
            if d_tag == 0:  # DT_NULL
                break
            if d_tag == 1:  # DT_NEEDED
                needed_offs.append(d_val)
            elif d_tag == 5:  # DT_STRTAB
                strtab_addr = d_val
            elif d_tag == 15:  # DT_RPATH
                rpath_off = d_val
            elif d_tag == 29:  # DT_RUNPATH
                runpath_off = d_val
        if needed_offs or rpath_off is not None or runpath_off is not None:
            if strtab_addr is None:
                raise MalformedELF(
                    "%s: the dynamic section names dependencies but "
                    "carries no string table; the object's dependency "
                    "names cannot be read" % path)
            strtab_off = vaddr_to_offset(strtab_addr)
            if strtab_off is None:
                raise MalformedELF(
                    "%s: the dynamic string table lies outside the "
                    "file's loaded segments; the object's dependency "
                    "names cannot be read" % path)
            for o in needed_offs:
                needed.append(_elf_string(data, strtab_off, o, path))
            if rpath_off is not None:
                rpath = _elf_string(data, strtab_off, rpath_off, path).split(":")
            if runpath_off is not None:
                runpath = _elf_string(data, strtab_off, runpath_off, path).split(":")
    return needed, interp, rpath, runpath


def _expand_path_entry(entry, origin):
    """Expand one RPATH/RUNPATH entry against the directory of
    the object that carries it: $ORIGIN (and ${ORIGIN}) is that
    directory, $LIB is the loader's library directory name,
    $PLATFORM the machine name. An empty entry names the
    process's working directory, which a prepare-time analysis
    has no fixed value for; it is skipped."""
    if not entry:
        return None
    out = entry.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
    out = out.replace("${LIB}", "lib").replace("$LIB", "lib")
    machine = os.uname().machine
    out = out.replace("${PLATFORM}", machine).replace("$PLATFORM", machine)
    return out


def _load_cache_entries():
    """The loader cache's (soname, path) pairs, in cache order,
    from /etc/ld.so.cache in the current glibc format. A cache
    in any other state (absent, an older format) contributes no
    entries: the configuration and standard directories behind
    it are searched directly as well."""
    try:
        with open("/etc/ld.so.cache", "rb") as f:
            data = f.read()
    except OSError:
        return []
    if len(data) < 48 or data[:17] != b"glibc-ld.so.cache":
        return []
    nlibs, = struct.unpack_from("<I", data, 20)

    def cstr(off):
        if off >= len(data):
            return None
        end = data.index(b"\0", off)
        return data[off:end].decode("utf-8", "replace")

    entries = []
    for i in range(nlibs):
        off = 48 + i * 24
        if off + 24 > len(data):
            break
        _flags, key, value, _osversion = struct.unpack_from("<iIII", data, off)
        soname = cstr(key)
        path = cstr(value)
        if soname and path:
            entries.append((soname, path))
    return entries


def _load_conf_dirs():
    """The directories the loader configuration names, in
    order: /etc/ld.so.conf and the files its include lines pull
    in. Comments and blank lines carry no directory."""
    dirs = []

    def read_conf(path):
        try:
            with open(path, "r") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("include "):
                for inc in sorted(glob.glob(line[len("include "):].strip())):
                    read_conf(inc)
            elif line.startswith("/"):
                dirs.append(line)

    read_conf("/etc/ld.so.conf")
    return dirs


def _standard_dirs():
    """The standard system directories behind the cache: the
    multiarch directories that exist under /lib and /usr/lib,
    then /lib and /usr/lib themselves."""
    dirs = []
    for parent in ("/lib", "/usr/lib"):
        dirs.extend(sorted(glob.glob(parent + "/*-linux-gnu")))
    dirs.extend(["/lib", "/usr/lib"])
    return dirs


def _is_loader_elf(path):
    """True when the file can serve a 64-bit little-endian
    object's need: not an ELF at all (the loader opens it the
    same way), or an ELF of that class. A cache entry pointing
    at another class's copy is not the copy the loader would
    take for this walk, so the search moves on."""
    try:
        with open(path, "rb") as f:
            head = f.read(6)
    except OSError:
        return False
    if len(head) < 6 or head[:4] != b"\x7fELF":
        return True
    return head[4] == 2 and head[5] == 1


class Resolver:
    """Resolves DT_NEEDED names for the walk, in the order the
    header lays out. The search inputs come from the object
    files themselves, the packaging environment, and the
    machine's own loader configuration; nothing here carries a
    value of the tool's own."""

    def __init__(self, app_dir, runtime_dir):
        self.app_dir = app_dir
        self.runtime_dir = runtime_dir
        self.env_dirs = [d for d in
                         os.environ.get("LD_LIBRARY_PATH", "").split(":")
                         if d]
        self.cache_entries = _load_cache_entries()
        self.conf_dirs = _load_conf_dirs()
        self.std_dirs = _standard_dirs()

    def _in_dirs(self, dirs, name):
        for d in dirs:
            if d is None:
                continue
            cand = os.path.join(d, name)
            if os.path.isfile(cand):
                return cand
        return None

    def resolve(self, name, rpath_chain, own_runpath):
        """The one file the loader opens for a DT_NEEDED name
        required by an object whose RPATH chain (nearest first,
        each entry already expanded against its owner's
        directory) and own RUNPATH (likewise expanded) are
        given, or None when it resolves nowhere."""
        if "/" in name:
            return name if os.path.isfile(name) else None
        hit = self._in_dirs([self.app_dir, self.runtime_dir], name)
        if hit is not None:
            return hit
        for dirs in rpath_chain:
            hit = self._in_dirs(dirs, name)
            if hit is not None:
                return hit
        hit = self._in_dirs(self.env_dirs, name)
        if hit is not None:
            return hit
        if own_runpath:
            hit = self._in_dirs(own_runpath, name)
            if hit is not None:
                return hit
        for soname, path in self.cache_entries:
            if soname == name and os.path.isfile(path) \
                    and _is_loader_elf(path):
                return path
        hit = self._in_dirs(self.conf_dirs, name)
        if hit is not None:
            return hit
        return self._in_dirs(self.std_dirs, name)


def _path_lists(path):
    """(own_rpath, own_runpath) of one object: its RPATH and
    RUNPATH directory lists, each expanded against the
    object's own directory, None when the tag is absent. The
    RPATH list is the object's search contribution only when
    the object carries no RUNPATH; the caller applies that
    loader rule."""
    _needed, _interp, rpath, runpath = parse_elf(os.path.realpath(path))
    origin = os.path.dirname(os.path.realpath(path))

    def expand(entries):
        if entries is None:
            return None
        out = []
        for e in entries:
            d = _expand_path_entry(e, origin)
            if d is not None:
                out.append(d)
        return tuple(out)

    own_rpath = expand(rpath) if runpath is None else None
    return own_rpath, expand(runpath)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-dir", required=True,
                    help="image path of Gramine's runtime directory "
                         "(mounted at /lib in the enclave)")
    ap.add_argument("--app-dir", required=True,
                    help="directory holding the shipped programs; "
                         "a parameter of the render, with no "
                         "default")
    ap.add_argument("--program", default=None,
                    help="the payload set's designated main program "
                         "(its basename inside --app-dir): the only "
                         "executable root, alongside the shared "
                         "libraries packaged in the app directory. "
                         "Required by the trusted-set mode: the "
                         "designation is a parameter of the "
                         "deployment, and a set without its "
                         "designated main fails the build")
    ap.add_argument("--extra", action="append", default=None,
                    help="extra file to trust (repeatable); only for "
                         "files a diagnostic run measured the "
                         "runtime opening beyond the closure")
    ap.add_argument("--ca-bundle", default=None,
                    help="a CA root bundle to pin in the trusted "
                         "set (the file the program's TLS "
                         "verification reads as its roots); when "
                         "given, always part of the trusted set, "
                         "and the build fails when it is absent; "
                         "the node's callers name the deployment "
                         "bundle, the host entry's run verb names "
                         "the bundle file it assembled for the "
                         "launch")
    ap.add_argument("--plugin-deps", default=None,
                    help="print the named packaged library's own "
                         "dependency closure that the enclave "
                         "loader cannot reach by its own search "
                         "(one comma-separated line, dependencies "
                         "first) instead of the trusted set; see "
                         "the header")
    ap.add_argument("--file-mounts", action="store_true",
                    help="print the trusted set as single-file "
                         "manifest mount lines instead of "
                         "trusted entries; see the header")
    ap.add_argument("--file-mount-alias", action="append",
                    default=None, metavar="HOST=INSIDE",
                    help="in --file-mounts mode, the set member "
                         "at HOST is mounted at INSIDE instead "
                         "of at its own path (repeatable); for "
                         "a member the caller places at a fixed "
                         "inside path, such as a staged CA "
                         "bundle")
    ap.add_argument("--check-manifest", default=None,
                    metavar="MANIFEST",
                    help="verify the rendered manifest at this "
                         "path against the per-file mount rule "
                         "and print the verdict, instead of "
                         "computing a set; see the header")
    args = ap.parse_args()

    if args.check_manifest is not None:
        return check_manifest(args)

    if args.plugin_deps is None:
        # The trusted-set mode's parameters, required by name:
        # they are parameters of the deployment, and a call
        # without them has no set to compute.
        if args.program is None:
            print("gen-trusted-files: --program is required for "
                  "the trusted set; it names the payload set's "
                  "designated main program", file=sys.stderr)
            return 1
        if args.ca_bundle is None:
            print("gen-trusted-files: --ca-bundle is required for "
                  "the trusted set; it names the CA root bundle "
                  "the set pins", file=sys.stderr)
            return 1

    app_dir = args.app_dir
    resolver = Resolver(app_dir, args.runtime_dir)

    if args.plugin_deps is not None:
        return plugin_deps(args, resolver)

    try:
        trusted = compute_set(args, resolver)
    except BuildError as e:
        print("gen-trusted-files: %s" % e, file=sys.stderr)
        return 1

    if args.file_mounts:
        try:
            lines = file_mounts(args, trusted)
        except BuildError as e:
            print("gen-trusted-files: %s" % e, file=sys.stderr)
            return 1
        for line in lines:
            print(line)
        return 0

    total = 0
    for path in sorted(trusted):
        try:
            total += os.path.getsize(path)
        except OSError:
            pass
        print('"file:%s",' % path)
    print("gen-trusted-files: %d files, %d bytes" % (len(trusted), total),
          file=sys.stderr)
    return 0


class BuildError(Exception):
    """A named build failure: the message states what is
    wrong and what would make it right, and the caller prints
    it and stops the build."""


def compute_set(args, resolver):
    """The trusted set for the trusted-set parameters in
    args: the set of host paths (each resolved file under its
    own path, plus the realpath of a file reached through a
    symlink, which the manifest check matches the same way).
    Raises BuildError on every named failure the header
    describes; there is no partial set."""

    # The roots: the one entrypoint program the manifest runs,
    # and every shared library packaged in the app directory
    # (the business library and the dependency libraries the
    # packaging copies next to it, which the host loads by full
    # path). Any other file in the directory is not a root:
    # a program nothing executes or loads is not a runtime
    # dependency.
    app_dir = args.app_dir
    roots = []
    program = os.path.join(app_dir, args.program)
    if not os.path.isfile(program):
        raise BuildError(
            "the designated main program %s does not exist in %s; "
            "the payload set must carry the main program its "
            "parameter channel designates (PROGRAM=%s)"
            % (program, app_dir, args.program))
    roots.append(program)
    for name in sorted(os.listdir(app_dir)):
        path = os.path.join(app_dir, name)
        if not os.path.isfile(path):
            continue
        if name.endswith(".so") or ".so." in name:
            roots.append(path)
    if not roots:
        raise BuildError("no shipped programs found in %s" % app_dir)
    # The runtime's own by-name files (see RUNTIME_BY_NAME):
    # a member the runtime directory carries joins the set as
    # a walk root, so its own needs are covered like any other
    # member's; a member it does not carry is a candidate this
    # runtime does not have and is omitted.
    for name in RUNTIME_BY_NAME:
        path = os.path.join(args.runtime_dir, name)
        if os.path.isfile(path):
            roots.append(path)

    # Resolution follows the search the header lays out, and
    # only the resolved copy is included. For the ELF
    # interpreter, Gramine's LibOS searches by basename in /lib
    # (the runtime directory) and then /lib64. Directories are
    # image host paths.
    interp_dirs = [args.runtime_dir, "/lib64"]

    trusted = set()       # paths as printed (image host paths)
    walked = set()        # (realpath, RPATH chain) pairs walked
    unresolved = []

    def add(path):
        trusted.add(path)
        real = os.path.realpath(path)
        if real != path:
            trusted.add(real)
        return real

    def resolve_interp(basename):
        """The one interpreter file Gramine's LibOS opens: the
        first hit of the basename in /lib, then /lib64."""
        for d in interp_dirs:
            cand = os.path.join(d, basename)
            if os.path.isfile(cand):
                return cand
        return None

    def visit(path, chain):
        real = os.path.realpath(path)
        key = (real, chain)
        if key in walked:
            return
        walked.add(key)
        needed, interp, _rpath, _runpath = parse_elf(real)
        if needed is None:
            return
        own_rpath, own_runpath = _path_lists(real)
        full_chain = ((own_rpath,) if own_rpath is not None else ()) + chain
        for name in needed:
            hit = resolver.resolve(name, full_chain, own_runpath)
            if hit is None:
                unresolved.append((name, path))
                continue
            add(hit)
            visit(hit, full_chain)
        if interp:
            hit = resolve_interp(os.path.basename(interp))
            if hit is None:
                unresolved.append((interp, path))
            else:
                add(hit)
                visit(hit, full_chain)

    for path in roots:
        add(path)
    # The CA root bundle: trusted, but not an ELF root, so it
    # is added to the set without entering the closure walk.
    if args.ca_bundle is not None:
        if not os.path.isfile(args.ca_bundle):
            raise BuildError(
                "CA bundle %s does not exist; without it the "
                "node's TLS verification has no roots"
                % args.ca_bundle)
        add(args.ca_bundle)
    for extra in args.extra or []:
        if not os.path.isfile(extra):
            raise BuildError("--extra %s does not exist" % extra)
        add(extra)
        roots.append(extra)

    try:
        for path in roots:
            visit(path, ())
    except MalformedELF as e:
        raise BuildError(str(e))
    except RecursionError:
        raise BuildError(
            "the dependency closure of the set in %s does not "
            "terminate" % app_dir)

    if unresolved:
        raise BuildError("; ".join(
            "%s required by %s cannot be resolved to any file "
            "in this image" % (name, requirer)
            for name, requirer in unresolved))
    return trusted


def _canonical_spellings(app_dir, runtime_dir, paths):
    """Group paths by the file they name (its realpath) and
    pick, per file, the spelling the mount derivation and the
    coverage judgement use: the spelling under the app
    directory as passed first, then under the runtime
    directory as passed, then the first spelling in sorted
    order. Returns {realpath: spelling}."""
    app = os.path.normpath(app_dir)
    rt = os.path.normpath(runtime_dir)

    def rank(p):
        if p == app or p.startswith(app + "/"):
            return (0, p)
        if p == rt or p.startswith(rt + "/"):
            return (1, p)
        return (2, p)

    groups = {}
    for p in paths:
        groups.setdefault(os.path.realpath(p), []).append(p)
    return {real: sorted(spellings, key=rank)[0]
            for real, spellings in groups.items()}


def file_mounts(args, trusted):
    """The --file-mounts mode's lines: one single-file mount
    per distinct file of the trusted set that no directory
    mount covers, in inside-path order. A runtime directory
    file mounts at its /lib path, every other file at its own
    path (which is its inside path as well), and a file the
    caller declares an alias for mounts at the declared
    inside path. The payload directory's files get no line:
    the /app mount covers them."""
    aliases = {}
    for item in args.file_mount_alias or []:
        host, sep, inside = item.partition("=")
        if not sep or not host or not inside:
            raise BuildError(
                "--file-mount-alias %s is not of the form "
                "HOST=INSIDE" % item)
        aliases[os.path.realpath(host)] = inside
    app = os.path.normpath(args.app_dir)
    rt = os.path.normpath(args.runtime_dir)
    by_inside = {}
    for real, canon in _canonical_spellings(
            args.app_dir, args.runtime_dir, trusted).items():
        if real in aliases:
            inside = aliases[real]
        elif canon == app or canon.startswith(app + "/"):
            continue
        elif canon.startswith(rt + "/"):
            inside = "/lib/" + canon[len(rt) + 1:]
        else:
            inside = canon
        if inside in by_inside and by_inside[inside] != canon:
            raise BuildError(
                "two set members claim the inside path %s: %s "
                "and %s; the render cannot mount both"
                % (inside, by_inside[inside], canon))
        by_inside[inside] = canon
    return ['  { path = "%s", uri = "file:%s" },'
            % (inside, by_inside[inside])
            for inside in sorted(by_inside)]


def check_manifest(args):
    """The --check-manifest mode: verify a rendered manifest
    against the per-file mount rule, over its final trusted
    and allowed lists and its final mounts. Returns 0 with a
    one-line verdict, or 1 with every violation named. The
    rule, and its exceptions, are the header's: entries name
    specific existing files, each covered by a mount naming
    that exact file or by an excepted directory mount (the
    payload directory, the enclave-produced data area, the
    enclave-produced CA area, the /qcnl control channel and
    the issuer publish area, the two runtime-exchanged
    areas the verdict names); no other host directory is
    mounted whole."""
    path = args.check_manifest
    try:
        with open(path) as f:
            text = f.read()
    except OSError as e:
        print("gen-trusted-files: cannot read the rendered "
              "manifest %s: %s" % (path, e), file=sys.stderr)
        return 1

    # The mounts, in either shape a manifest carries them:
    # the [[fs.mounts]] blocks gramine-manifest renders, or
    # single-line inline tables.
    mounts = []  # (inside path, uri or None, type or None)

    def mount_of(block):
        pm = re.search(r'path\s*=\s*"([^"]+)"', block)
        if pm is None:
            return
        um = re.search(r'uri\s*=\s*"([^"]+)"', block)
        tm = re.search(r'type\s*=\s*"([^"]+)"', block)
        mounts.append((pm.group(1),
                       um.group(1) if um else None,
                       tm.group(1) if tm else None))

    for block in re.split(r"\[\[fs\.mounts\]\]", text)[1:]:
        mount_of(block.split("[[", 1)[0].split("\n[", 1)[0])
    for block in re.findall(r"\{([^{}]*)\}", text):
        mount_of(block)

    def entries(key):
        # The list form (a plain or sgx.-prefixed key holding
        # "file:..." strings) and the [[...]] table form
        # gramine-manifest renders, with a uri line per entry.
        short = key.split(".", 1)[1] if "." in key else key
        out = []
        m = re.search(r"(?:^|\n)\s*(?:" + re.escape(key) + "|" +
                      re.escape(short) + r")\s*=\s*\[(.*?)\]",
                      text, re.S)
        if m:
            out.extend(re.findall(r'"file:([^"]+)"', m.group(1)))
        out.extend(re.findall(
            r"\[\[" + re.escape(key) +
            r'\]\]\s*uri\s*=\s*"file:([^"]+)"', text))
        return out

    trusted = entries("sgx.trusted_files")
    allowed = entries("sgx.allowed_files")

    # The directory mounts, and which of them the rule
    # excepts. A mount is the data area when it is the /data
    # mount or an encrypted mount (an encrypted mount's host
    # directory holds only what the enclave itself sealed
    # there); the CA area is the /etc/ssl/certs mount, its
    # own area outside the data volume, and a directory
    # mounted from inside an excepted area shares that
    # area's exception.
    dir_mounts = []
    file_mount_hosts = set()  # realpaths of the file mounts' hosts
    for inside, uri, mtype in mounts:
        if uri is None or not uri.startswith("file:"):
            continue
        host = uri[len("file:"):]
        if os.path.isdir(host):
            dir_mounts.append((inside, host, mtype))
        elif os.path.exists(host):
            file_mount_hosts.add(os.path.realpath(host))
    permitted = []  # (inside, host, reason)
    for inside, host, mtype in dir_mounts:
        if inside == "/app":
            permitted.append((inside, host, "the payload directory"))
        elif inside == "/etc/ssl/certs":
            permitted.append((inside, host,
                              "the enclave-produced CA area"))
        elif inside == "/config":
            permitted.append((inside, host,
                              "the enclave-produced config "
                              "cache area"))
        elif inside == "/data" or mtype == "encrypted":
            permitted.append((inside, host,
                              "the enclave-produced data area"))
        elif inside == "/qcnl":
            permitted.append((inside, host,
                              "the /qcnl control channel"))
        elif inside == "/publish":
            permitted.append((inside, host,
                              "the issuer publish area"))
    for inside, host, mtype in dir_mounts:
        if any(inside == p[0] and host == p[1] for p in permitted):
            continue
        if any(host.startswith(p[1] + "/") for p in permitted):
            permitted.append((inside, host,
                              "a directory on the data area"))
    # The same extension for an excepted area's directory
    # that does not exist yet at render time (an area's
    # backing directory is created by the start logic, not
    # by the preparation): the CA area's mount is an area
    # mount by its inside path, and a mount whose host path
    # sits inside an already-permitted directory and does
    # not name an existing file is an area mount of that
    # area, not a file mount.
    for inside, uri, mtype in mounts:
        if uri is None or not uri.startswith("file:"):
            continue
        host = uri[len("file:"):]
        if os.path.isfile(host):
            continue
        if any(inside == p[0] and host == p[1] for p in permitted):
            continue
        if inside == "/etc/ssl/certs":
            permitted.append((inside, host,
                              "the enclave-produced CA area"))
        elif inside == "/config":
            permitted.append((inside, host,
                              "the enclave-produced config "
                              "cache area"))
        elif any(host == p[1] or host.startswith(p[1] + "/")
                 for p in permitted):
            permitted.append((inside, host,
                              "a directory inside an excepted area"))
    perm_hosts = [p[1] for p in permitted]
    perm_reals = [os.path.realpath(h) for h in perm_hosts]

    def under_permitted(real):
        return any(real == h or real.startswith(h + "/")
                   for h in perm_reals)

    violations = []
    for inside, host, mtype in dir_mounts:
        if not any(inside == p[0] and host == p[1]
                   for p in permitted):
            violations.append(
                "the directory %s is mounted whole at %s; only "
                "the files a set needs may be mounted, each by "
                "a mount naming that exact file" % (host, inside))
    for inside, uri, mtype in mounts:
        if uri is None or not uri.startswith("file:"):
            continue
        host = uri[len("file:"):]
        if os.path.isdir(host):
            continue
        if any(inside == p[0] and host == p[1] for p in permitted):
            # An excepted area mount whose directory the
            # deployment itself creates; its existence is the
            # preparation's own business, not this check's.
            continue
        if not os.path.exists(host):
            violations.append(
                "the mount at %s names %s, which does not "
                "exist in this environment; a mount is emitted "
                "only for a file that exists" % (inside, host))

    def check_entries(names, kind):
        groups = {}
        for name in names:
            if name.endswith("/") or os.path.isdir(name):
                if os.path.realpath(name.rstrip("/")) in perm_reals:
                    continue
                violations.append(
                    "the %s entry %s names a directory; the "
                    "lists name specific files only"
                    % (kind, name))
                continue
            groups.setdefault(os.path.realpath(name), []).append(name)
        canon = _canonical_spellings(args.app_dir,
                                     args.runtime_dir,
                                     [n for g in groups.values()
                                      for n in g])
        for real, spellings in groups.items():
            host = canon[real]
            if not os.path.isfile(real):
                if kind == "trusted" or not under_permitted(real):
                    violations.append(
                        "the %s entry %s does not name an "
                        "existing file in this environment; an "
                        "entry is emitted only for a file that "
                        "exists" % (kind, host))
                continue
            if real in file_mount_hosts or under_permitted(real):
                continue
            violations.append(
                "the %s entry %s has no covering mount; a "
                "listed file is present through a mount naming "
                "that exact file, or under an excepted "
                "directory mount" % (kind, host))
        return len(groups)

    n_trusted = check_entries(trusted, "trusted")
    n_allowed = check_entries(allowed, "allowed")
    if violations:
        for v in violations:
            print("gen-trusted-files: manifest check: %s" % v,
                  file=sys.stderr)
        return 1
    notes = sorted({p[2] for p in permitted
                    if p[2] != "the payload directory"})
    verdict = ("gen-trusted-files: manifest check: %d trusted "
               "files, %d allowed files, %d single-file mounts; "
               "every listed file is covered by its own mount "
               "or by the payload directory mount"
               % (n_trusted, n_allowed, len(file_mount_hosts)))
    if notes:
        verdict += "; excepted directory mounts present: " \
            + ", ".join(notes)
    print(verdict, file=sys.stderr)
    return 0


def plugin_deps(args, resolver):
    """The --plugin-deps mode: the named packaged library's
    dependency closure that the enclave loader cannot reach by
    its own search, dependencies before the libraries that need
    them. See the header for the print format."""
    app_dir = args.app_dir
    plugin_path = os.path.join(app_dir, args.plugin_deps)
    if not os.path.isfile(plugin_path):
        print("gen-trusted-files: plugin %s does not exist"
              % plugin_path, file=sys.stderr)
        return 1
    runtime_real = os.path.realpath(args.runtime_dir)
    app_real = os.path.realpath(app_dir)
    plugin_real = os.path.realpath(plugin_path)
    deps = []
    seen = set()
    unresolved = []

    def visit(path, chain):
        real = os.path.realpath(path)
        needed, _interp, _rpath, _runpath = parse_elf(real)
        if needed is None:
            return
        own_rpath, own_runpath = _path_lists(real)
        full_chain = ((own_rpath,) if own_rpath is not None else ()) + chain
        for name in needed:
            hit = resolver.resolve(name, full_chain, own_runpath)
            if hit is None:
                unresolved.append((name, path))
                continue
            hit_real = os.path.realpath(hit)
            if os.path.dirname(hit_real) == runtime_real:
                # The enclave loader reaches this copy by its
                # own search; the host does not load it.
                continue
            if hit_real == plugin_real:
                continue
            if os.path.dirname(hit_real) == app_real:
                printed = os.path.basename(hit)
            else:
                printed = hit
            if printed in seen:
                continue
            seen.add(printed)
            visit(hit, full_chain)
            deps.append(printed)

    try:
        visit(plugin_path, ())
    except MalformedELF as e:
        print("gen-trusted-files: %s" % e, file=sys.stderr)
        return 1
    except RecursionError:
        print("gen-trusted-files: the dependency closure of %s "
              "does not terminate" % plugin_path, file=sys.stderr)
        return 1
    if unresolved:
        for name, requirer in unresolved:
            print("gen-trusted-files: %s required by %s cannot be "
                  "resolved to any file in this image" % (name, requirer),
                  file=sys.stderr)
        return 1
    print(",".join(deps))
    return 0


if __name__ == "__main__":
    sys.exit(main())
RATLS_EOF_GEN_TRUSTED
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
if [ -z "${PCCS_URL:-}" ]; then
  say "PCCS_URL is not set in this command's environment; the initial PCCS URL is a parameter of the prepared environment and has no default"
  exit 1
fi
INITIAL_PCCS=$PCCS_URL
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
# manifest templates and the trusted-file generator are
# embedded in this file and written out at the fixed
# location, the entry linked into PATH so the deployment
# system can call it by its bare name.
# ---------------------------------------------------------------------------
mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/lib"
write_entry "$INSTALL_DIR/bin/xtee"
chmod 0755 "$INSTALL_DIR/bin/xtee"
write_entry_start "$INSTALL_DIR/bin/xtee-start"
chmod 0755 "$INSTALL_DIR/bin/xtee-start"
write_template "$INSTALL_DIR/lib/node.manifest.template"
write_program_template "$INSTALL_DIR/lib/program.manifest.template"
write_gen_trusted "$INSTALL_DIR/lib/gen-trusted-files.py"
chmod 0755 "$INSTALL_DIR/lib/gen-trusted-files.py"
printf '%s\n' "$CONFIG_DIR/config.env" > "$INSTALL_DIR/lib/config.path"
say "recorded this install's configuration file location in $INSTALL_DIR/lib/config.path ($CONFIG_DIR/config.env)"
ln -sfn "$INSTALL_DIR/bin/xtee" "$PATH_LINK"
ln -sfn "$INSTALL_DIR/bin/xtee-start" "$START_LINK"
say "installed the entry program at $INSTALL_DIR/bin/xtee and the start logic at $INSTALL_DIR/bin/xtee-start (PATH links $PATH_LINK, $START_LINK)"

# ---------------------------------------------------------------------------
# The operator configuration: seeded from this command's
# environment. Every known key that this command's
# environment carries (non-empty) is written into
# $CONFIG_DIR/config.env; keys it does not carry keep the
# value the file already holds. The file is the prepared
# environment the entry and the start logic consume. The
# deployment values come from this command's
# environment; the standing values below are seeded as
# values in the file itself.
# ---------------------------------------------------------------------------
mkdir -p "$CONFIG_DIR"
CONFIG_FILE=$CONFIG_DIR/config.env
touch "$CONFIG_FILE"
CONFIG_KEYS=(
  FORM REGISTRY_RPC CONTRACT_ADDR CHAIN_ID NODES RATLS_RAFT_ADV
  GOOGLE_IDS APPLE_IDS GOOGLE_JWKS_URL APPLE_JWKS_URL
  DEMO_IDS DEMO_JWKS_URL DEMO_ISSUER
  TCB_POLICY COLLATERAL_URL PCCS_URL NTP_SERVERS
  PLUGIN_SHA256 RATLS_HOST_PLUGIN_MECHANISM
  PROGRAM PLUGIN_FILE
)
SEEDED=0
for key in "${CONFIG_KEYS[@]}"; do
  val=${!key:-}
  if [ -n "$val" ]; then
    # The entry reads this file by sourcing it as shell, so
    # the value is written single-quoted (an embedded single
    # quote escaped): the value the entry reads back is then
    # exactly the value this command's environment carried.
    # Written bare, a value carrying shell syntax of its own
    # is reinterpreted on the read and reaches the program
    # altered: the node list's JSON double quotes were lost
    # that way, and the node refused the mangled list.
    quoted=${val//\'/\'\\\'\'}
    line="$key='$quoted'"
    esc=$(printf '%s' "$line" | sed 's/\\/\\\\/g; s/&/\\&/g')
    if grep -q "^$key=" "$CONFIG_FILE"; then
      sed -i "s|^$key=.*|$esc|" "$CONFIG_FILE"
    else
      printf '%s\n' "$line" >> "$CONFIG_FILE"
    fi
    SEEDED=$((SEEDED + 1))
  fi
done
if ! grep -q "^RATLS_HOST_PLUGIN_MECHANISM=" "$CONFIG_FILE"; then
  printf 'RATLS_HOST_PLUGIN_MECHANISM=capi\n' >> "$CONFIG_FILE"
fi
if ! grep -q "^FORM=" "$CONFIG_FILE"; then
  printf 'FORM=node\n' >> "$CONFIG_FILE"
fi
# seed_prepared KEY VALUE: write a value into the
# configuration file when the file does not carry the key
# yet. The configuration file is the prepared environment
# the entry and the start logic consume; the values seeded
# here are this deployment's parameter values, written as
# values in the parameter file, never as fallbacks inside
# the logic.
seed_prepared() {
  if ! grep -q "^$1=" "$CONFIG_FILE"; then
    printf "%s='%s'\n" "$1" "$2" >> "$CONFIG_FILE"
  fi
}
seed_prepared PROGRAM ratls-node
seed_prepared PLUGIN_FILE business.so
seed_prepared RATLS_MODE sgx
seed_prepared STATE_DIR "$STATE_DIR"
seed_prepared APP_DIR "$APP_DIR"
seed_prepared DATA_DIR "$DATA_DIR"
seed_prepared CA_DIR "$CA_DIR"
seed_prepared CACHE_DIR "$CACHE_DIR"
seed_prepared PUBLISH_DIR "$PUBLISH_DIR"
seed_prepared QCNL_DIR "$QCNL_DIR"
seed_prepared SIGN_KEY "$SIGN_KEY"
seed_prepared CA_BUNDLE /etc/ssl/certs/ca-certificates.crt
seed_prepared ARCH_LIBDIR /lib/x86_64-linux-gnu
say "operator configuration at $CONFIG_FILE ($SEEDED value(s) seeded from this command's environment)"

if [ ! -f "$SIGN_KEY" ]; then
  openssl genrsa -3 -out "$SIGN_KEY" 3072 2>/dev/null
  chmod 600 "$SIGN_KEY"
  say "generated the enclave signing key at $SIGN_KEY"
  say "NOTE: this key defines the signer fingerprint (MRSIGNER) of every manifest signed on this host. Keep it, back it up, and do not replace it: a different key is a different signer."
else
  say "the enclave signing key $SIGN_KEY already exists; leaving it untouched"
fi

mkdir -p "$STATE_DIR" "$DATA_DIR/db" "$CA_DIR" "$CACHE_DIR" "$PUBLISH_DIR" "$QCNL_DIR"
if [ ! -e "$APP_DIR" ]; then
  mkdir -p "$APP_DIR"
fi
say "runtime directories ready: $STATE_DIR, $DATA_DIR/db, $CA_DIR, $CACHE_DIR, $PUBLISH_DIR, $QCNL_DIR, run location $APP_DIR"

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
[ -x "$START_LINK" ]; check $? "start logic callable by bare name ($START_LINK)" "rerun this script"
[ -r "$SIGN_KEY" ]; check $? "signing key $SIGN_KEY readable" "point SIGN_KEY at the operator key"
[ -f "$INSTALL_DIR/lib/node.manifest.template" ]; check $? "manifest template installed at $INSTALL_DIR/lib/" "rerun this script"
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
  ($PATH_LINK) and the start logic ($START_LINK), the
  manifest templates, the signing key and
  the configuration at $CONFIG_FILE. No process of this
  deployment is running and no autostart is registered:
  the deployment system pushes the payload set and calls
  xtee with the set's main program path, and the node is
  brought up by that call.
====================================================================

EOF
