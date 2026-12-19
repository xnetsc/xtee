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
# ratls-node-host -- the host-native entry program for the
# combined ratls node: it runs the node directly on an SGX
# host, with no container. It is part of the host environment,
# not of the application payload: deploy/host/ratls-node-host.sh
# installs it (with the manifest template it renders) at a
# fixed location and links it into PATH, and the deployment
# system (Spug) only pushes the program binaries and calls
# this entry by its bare name.
#
# What the entry owns (the deployment system does none of
# this: it transfers files and runs one command that must
# return):
#   * the payload's run location: the deployment system drops
#     the binaries wherever it is configured to (its drop
#     point is only a staging input, named by start's source
#     argument or its SPUG_DST_DIR); the entry copies them
#     into the environment's fixed run location and watches
#     that location, deciding by content hash whether the
#     payload changed. The hash, the records, the render and
#     the enclave all anchor on the run location;
#   * rendering the installed manifest template against the
#     current payload and signing it with the host's operator
#     signing key;
#   * starting, stopping and supervising the enclave (the
#     gramine-sgx loader process), including the PCCS control
#     channel the node publishes on /qcnl, applied to the host
#     AESM service exactly as the container entrypoint applies
#     it to its in-container service;
#   * takeover: a new instance started while an old one is
#     recorded alive treats its own launch as a deployment
#     takeover (that is what a push followed by a launch
#     means), replaces the old instance, and never lets two
#     supervisors or two enclaves coexist.
#   * boot autostart: the first time a supervisor runs, it
#     registers a systemd unit for its own supervise command
#     (see register_boot_autostart), so a host reboot brings
#     the supervisor, and with it the node, back without any
#     further command. Registration happens at that moment
#     and not before: until a node has been started once
#     there is nothing to bring back, and the environment
#     preparation installs no unit and starts no process.
#
# Commands:
#   start      the deployment entry point:
#              start [SOURCE_DIR] takes over any live recorded
#              instance, makes sure a supervisor runs the
#              current payload, prints the resulting enclave
#              measurement as a delimited block (a
#              "MEASUREMENT=0x..." line and a "TIME=..." line
#              between separator lines) once the node is up,
#              and returns. The supervisor keeps running,
#              detached. SOURCE_DIR is the payload's drop
#              point; without it the entry uses SPUG_DST_DIR,
#              then the recorded source, then the run location
#              itself.
#   supervise  the supervisor loop in the foreground (this is
#              what start detaches; run it directly only for
#              debugging).
#   check      one synchronous reconciliation pass and exit:
#              when a supervisor is recorded alive it owns the
#              node and check only reports; otherwise check
#              renders, signs and starts as needed, prints the
#              measurement block when it (re)started the node,
#              and exits (a node started by check has no
#              supervisor until start or supervise runs).
#   rollback   restore the most recent snapshot (taken before
#              the last payload replacement: the whole runnable
#              set, payload, rendered artifacts, data and the
#              manifest's allowed files) and start the node
#              from it directly, with no re-render. Rollback
#              detaches the run location from the recorded
#              drop point: the restored set stays until the
#              next start names a source again.
#   stop       stop the supervisor and the enclave and clear
#              the process records (the payload hash and
#              measurement records are kept as history).
#   status     print the recorded state and what is alive.
#
# Configuration: values passed with the call itself (the
# start command's environment) win over /etc/ratls-host/
# config.env (written by the preparation script, then
# operator-owned), which is read when it exists; the process
# environment supplies the rest, and the defaults below fill
# what neither sets. The deployment system passes the
# bootstrap configuration set (registry RPC, contract
# address, chain ID, and the rest of the finalize set) with
# the call; of that set, the NTP servers, the TCB policy,
# the collateral URL and the PCCS URL have defaults (the
# product's own, below) and fall back to them when a call
# does not carry them. The configuration keys are the
# deployment set listed in the header of
# ratls-node-host.sh, the single file that installed this
# entry, which also documents the layout.
set -u

# ---------------------------------------------------------------------------
# Locations and configuration
# ---------------------------------------------------------------------------
case $0 in
  */*) SELF_PATH=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0") ;;
  *)   SELF_PATH=$(readlink -f "$(command -v "$0" 2>/dev/null)" 2>/dev/null || printf '%s' "$0") ;;
esac
SELF_DIR=$(dirname "$SELF_PATH")

# The installed form is <install>/bin/ratls-node-host with the
# assets in <install>/lib; run from a repository checkout, the
# assets sit next to this script (and the trusted-file
# generator in docker/). Both forms are located here, once.
if [ -n "${RATLS_HOST_LIB_DIR:-}" ]; then
  LIB_DIR=$RATLS_HOST_LIB_DIR
elif [ -f "$SELF_DIR/../lib/node.manifest.template" ]; then
  LIB_DIR=$(cd "$SELF_DIR/../lib" && pwd)
elif [ -f "$SELF_DIR/node.manifest.template" ]; then
  LIB_DIR=$SELF_DIR
else
  LIB_DIR=$SELF_DIR
fi
TEMPLATE=${RATLS_HOST_TEMPLATE:-$LIB_DIR/node.manifest.template}
if [ -f "$LIB_DIR/gen-trusted-files.py" ]; then
  GEN_TRUSTED=$LIB_DIR/gen-trusted-files.py
elif [ -f "$SELF_DIR/../../docker/gen-trusted-files.py" ]; then
  GEN_TRUSTED=$SELF_DIR/../../docker/gen-trusted-files.py
else
  GEN_TRUSTED=$LIB_DIR/gen-trusted-files.py
fi
# The proof bundle generator and the universal spec document
# (Segment 55), located exactly as the trusted-file generator
# above: installed beside the entry, or in the checkout's
# docker/ and docs/ directories.
if [ -f "$LIB_DIR/proof-bundle.py" ]; then
  PROOF_BUNDLE_TOOL=$LIB_DIR/proof-bundle.py
elif [ -f "$SELF_DIR/../../docker/proof-bundle.py" ]; then
  PROOF_BUNDLE_TOOL=$SELF_DIR/../../docker/proof-bundle.py
else
  PROOF_BUNDLE_TOOL=$LIB_DIR/proof-bundle.py
fi
if [ -f "$LIB_DIR/proof-spec.json" ]; then
  PROOF_SPEC=$LIB_DIR/proof-spec.json
elif [ -f "$SELF_DIR/../../docs/proof-spec.json" ]; then
  PROOF_SPEC=$SELF_DIR/../../docs/proof-spec.json
else
  PROOF_SPEC=$LIB_DIR/proof-spec.json
fi
# The framework identity the proof bundle carries: the
# installed single file has its tree commit stamped in at
# generation time (the assignment below is that stamp in the
# source); a repository checkout reads its own commit.
FRAMEWORK_COMMIT="ab75ffd3950ab8f211d0914714db54ae83b75eda"
case "$FRAMEWORK_COMMIT" in
  '@@'*) FRAMEWORK_COMMIT=$(git -C "$SELF_DIR" rev-parse HEAD 2>/dev/null || echo unknown) ;;
esac

CONFIG_FILE=${RATLS_HOST_CONFIG:-/etc/ratls-host/config.env}
# Call-time values win over the configuration file for the
# deployment set: the deployment system passes the bootstrap
# configuration with the start command (in its environment),
# and the file is the host's standing default for whatever a
# call does not carry. Snapshot the call's values first, read
# the file, then put the call's values back.
CALLTIME_KEYS="REGISTRY_RPC CONTRACT_ADDR CHAIN_ID NODES RATLS_RAFT_ADV GOOGLE_IDS APPLE_IDS GOOGLE_JWKS_URL APPLE_JWKS_URL DEMO_IDS DEMO_JWKS_URL DEMO_ISSUER TCB_POLICY COLLATERAL_URL PCCS_URL NTP_SERVERS PLUGIN_SHA256 RATLS_HOST_PLUGIN_MECHANISM DECLASSIFICATION BUSINESS_PROOF_FILE"
declare -A CALLTIME_ENV=()
for k in $CALLTIME_KEYS; do
  if [ -n "${!k:-}" ]; then CALLTIME_ENV[$k]=${!k}; fi
done
if [ -f "$CONFIG_FILE" ]; then
  # The config file is operator-owned shell assignments in the
  # .env key style; it is read, never written, by this entry.
  set -a
  # shellcheck disable=SC1090
  . "$CONFIG_FILE"
  set +a
fi
for k in "${!CALLTIME_ENV[@]}"; do
  export "$k=${CALLTIME_ENV[$k]}"
done

APP_DIR=${APP_DIR:-/app}
STATE_DIR=${STATE_DIR:-/var/lib/ratls-host}
DATA_DIR=${DATA_DIR:-/data}
QCNL_DIR=${QCNL_DIR:-/qcnl}
SIGN_KEY=${SIGN_KEY:-/etc/ratls-host/enclave-key.pem}
CHECK_INTERVAL=${CHECK_INTERVAL:-5}
START_SETTLE_SECONDS=${START_SETTLE_SECONDS:-5}
START_TIMEOUT=${START_TIMEOUT:-180}
CA_BUNDLE=${CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}
ARCH_LIBDIR=${ARCH_LIBDIR:-/lib/x86_64-linux-gnu}
PLUGIN_FILE=${PLUGIN_FILE:-business.so}
PLUGIN_MECHANISM=${RATLS_HOST_PLUGIN_MECHANISM:-capi}

RUN_DIR=$STATE_DIR/run
SUP_LOG=$STATE_DIR/supervisor.log
NODE_LOG=$RUN_DIR/node.log
F_SUP_PID=$STATE_DIR/supervisor.pid
F_SUP_ID=$STATE_DIR/supervisor.id
F_SUP_START=$STATE_DIR/supervisor.start
F_ENC_PID=$STATE_DIR/enclave.pid
F_ENC_START=$STATE_DIR/enclave.start
F_CLAIM=$STATE_DIR/claim
F_HASH=$STATE_DIR/payload.hash
F_MEAS=$STATE_DIR/measurement
F_MEAS_TIME=$STATE_DIR/measurement.time
F_SOURCE=$STATE_DIR/source
F_STARTED=$STATE_DIR/enclave.started
F_CONFIG=$STATE_DIR/config.inforce
SNAP_DIR=$STATE_DIR/snapshot

# The product's own defaults for the four bootstrap values a
# call may omit (the repository .env's NTP list, the node's
# DefaultTCBPolicy, DefaultCollateralBaseURL and
# DefaultPCCSURL): an omitted value renders with its default,
# and the default is what the measurement block reports as in
# force.
DEFAULT_PCCS_URL="https://api.trustedservices.intel.com/sgx/certification/v4/"
DEFAULT_COLLATERAL_URL="https://api.trustedservices.intel.com"
DEFAULT_NTP_SERVERS="time.google.com,time.cloudflare.com,time.apple.com,pool.ntp.org"
DEFAULT_TCB_POLICY='{"allowedStatuses":["UpToDate","ConfigurationAndSWHardeningNeeded"],"qeAllowedStatuses":["UpToDate","ConfigurationAndSWHardeningNeeded"]}'
QCNL_CONF=/etc/sgx_default_qcnl.conf
QPL_CONF=/etc/sgx_default_qpl.conf

log() {
  printf '%s ratls-node-host: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*" >&2
}

die() {
  log "error: $*"
  exit 1
}

# ---------------------------------------------------------------------------
# Process records. A recorded pid is only ever signalled when
# its /proc start time still matches the recorded one, so a
# recycled pid is never mistaken for our process. The entry
# signals only pids from its own state records, nobody else's.
# ---------------------------------------------------------------------------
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

read_rec() {
  # read_rec <file>: print contents, empty when absent
  [ -f "$1" ] && tr -d ' \t\r\n' < "$1" || true
}

write_rec() {
  # write_rec <file> <value>: atomic record write
  local tmp="$1.tmp.$$"
  printf '%s\n' "$2" > "$tmp" && mv -f "$tmp" "$1"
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

# ---------------------------------------------------------------------------
# Payload hash: the change criterion. The hash covers a
# payload directory's regular files, each named by its
# relative path and hashed, the sorted list hashed again.
# Identical content hashes identically, whatever directory
# holds it.
# ---------------------------------------------------------------------------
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
  # payload_hash [dir]: content hash of a payload directory
  # (default the run location).
  dir_file_hashes "${1:-$APP_DIR}" | sha256sum | cut -d' ' -f1
}

resolve_source() {
  # resolve_source [argument]: where the payload is dropped.
  # The explicit argument wins, then the deployment system's
  # injected SPUG_DST_DIR, then the recorded source, and
  # finally the run location itself (no staging step at all).
  if [ -n "${1:-}" ]; then printf '%s' "$1"; return 0; fi
  if [ -n "${SPUG_DST_DIR:-}" ]; then printf '%s' "$SPUG_DST_DIR"; return 0; fi
  local rec
  rec=$(read_rec "$F_SOURCE")
  if [ -n "$rec" ]; then printf '%s' "$rec"; return 0; fi
  printf '%s' "$APP_DIR"
}

prospective_hash() {
  # prospective_hash <drop>: the payload hash the run
  # location would have if the drop were overlaid onto it
  # now (files the drop carries replace their same-path
  # counterparts, files it does not carry stay), computed
  # without touching the run location.
  local drop=$1
  [ -d "$drop" ] || return 1
  { dir_file_hashes "$APP_DIR" && dir_file_hashes "$drop"; } | \
  awk '{ rel=$0; sub(/^[0-9a-f]+  \.\//, "", rel); h[rel]=$1 }
       END { for (rel in h) print h[rel] "  ./" rel }' | \
  LC_ALL=C sort -k 2 | sha256sum | cut -d' ' -f1
}

drop_state() {
  # drop_state <dir>: validate a drop directory and print
  # its own payload hash. The drop must be a directory, must
  # carry at least one file (an empty drop carries nothing
  # to overlay and is refused), and must be stable across
  # two reads (a drop still being transferred is not used
  # half way).
  local dir=$1 resolved count h1 h2
  resolved=$(readlink -f "$dir" 2>/dev/null || printf '%s' "$dir")
  [ -d "$resolved" ] || { log "error: the payload source $dir is not a directory"; return 1; }
  count=$(find "$resolved" -type f | wc -l)
  [ "$count" -gt 0 ] || { log "error: the payload source $dir is empty; an empty drop carries nothing to overlay"; return 1; }
  h1=$(payload_hash "$resolved") || { log "error: cannot hash the payload source $dir"; return 1; }
  h2=$(payload_hash "$resolved") || return 1
  [ "$h1" = "$h2" ] || { log "the payload source $dir is still changing; waiting for it to settle"; return 1; }
  printf '%s' "$h1"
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
  # restore_tree <snapshot-dir> <target>: make the target
  # tree's regular files exactly the snapshot's (copy over,
  # remove what the snapshot does not carry).
  local from=$1 onto=$2 f
  mkdir -p "$onto"
  ( cd "$onto" && find . -type f -print0 | LC_ALL=C sort -z ) | \
  while IFS= read -r -d '' f; do
    [ -f "$from/$f" ] || rm -f "$onto/$f"
  done
  copy_tree "$from" "$onto"
}

# ---------------------------------------------------------------------------
# The snapshot: before a replacement replaces the running
# set, the whole outgoing set is preserved as one snapshot
# that can be run as it stands: the run location's payload,
# the rendered artifacts (manifest, signed manifest, .sig,
# .pagelist when the stack produces one), the node's data
# directory, and the host files and directories the rendered
# manifest's allowed_files point at. The snapshot is built
# in full at the quiescent point (the old enclave stopped),
# verified against its checklist, and only then does the
# replacement proceed: all or nothing. A failed snapshot
# aborts the update with the old set untouched.
# ---------------------------------------------------------------------------
allowed_targets() {
  # allowed_targets: print the host paths the rendered
  # manifest's sgx.allowed_files entries name (file: URIs).
  [ -f "$RUN_DIR/node.manifest" ] || return 1
  awk '/^sgx\.allowed_files = \[/{inb=1; next} inb && /^\]/{inb=0} inb{print}' \
    "$RUN_DIR/node.manifest" | sed -n 's/.*"file:\([^"]*\)".*/\1/p'
}

snapshot_take() {
  # snapshot_take: preserve the current runnable set (the
  # one the records name) as $SNAP_DIR, replacing any older
  # snapshot. Callers guarantee the enclave is stopped and
  # the run location still holds exactly the recorded set.
  local tmp=$STATE_DIR/snapshot.tmp.$$ a i target
  rm -rf "$tmp"
  mkdir -p "$tmp/payload" "$tmp/artifacts" "$tmp/data" "$tmp/allowed"
  copy_tree "$APP_DIR" "$tmp/payload" || { rm -rf "$tmp"; return 1; }
  [ -f "$RUN_DIR/node.manifest.sgx" ] && [ -f "$RUN_DIR/node.manifest" ] || {
    log "error: snapshot: there is no rendered and signed manifest in $RUN_DIR; no coherent set to preserve"
    rm -rf "$tmp"; return 1
  }
  for a in node.manifest node.manifest.sgx node.sig node.pagelist; do
    if [ -f "$RUN_DIR/$a" ]; then
      cp -a "$RUN_DIR/$a" "$tmp/artifacts/" || { rm -rf "$tmp"; return 1; }
    fi
  done
  copy_tree "$DATA_DIR" "$tmp/data" || { rm -rf "$tmp"; return 1; }
  : > "$tmp/allowed.list"
  i=0
  while IFS= read -r target; do
    [ -n "$target" ] || continue
    i=$((i + 1))
    printf '%s\t%s\n' "$i" "$target" >> "$tmp/allowed.list"
    if [ -d "$target" ]; then
      mkdir -p "$tmp/allowed/$i"
      copy_tree "$target" "$tmp/allowed/$i" || { rm -rf "$tmp"; return 1; }
    elif [ -e "$target" ]; then
      cp -a "$target" "$tmp/allowed/$i" || { rm -rf "$tmp"; return 1; }
    else
      log "error: snapshot: the allowed target $target does not exist; the snapshot would be incomplete"
      rm -rf "$tmp"; return 1
    fi
  done <<EOF_ALLOWED
$(allowed_targets)
EOF_ALLOWED
  {
    printf 'PAYLOAD_HASH=%s\n' "$(read_rec "$F_HASH")"
    printf 'MEASUREMENT=%s\n' "$(read_rec "$F_MEAS")"
    printf 'TIME=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$tmp/meta"
  if [ -f "$F_CONFIG" ]; then cp -a "$F_CONFIG" "$tmp/config"; fi
  ( cd "$tmp" && find . -type f ! -name checklist.sha256 -print0 | LC_ALL=C sort -z | \
    while IFS= read -r -d '' f; do sha256sum "$f"; done ) > "$tmp/checklist.sha256"
  if ! ( cd "$tmp" && sha256sum -c --quiet checklist.sha256 ); then
    log "error: snapshot: the preserved set failed its checklist verification; discarding it"
    rm -rf "$tmp"; return 1
  fi
  rm -rf "$SNAP_DIR"
  mv "$tmp" "$SNAP_DIR"
  log "snapshot: preserved the outgoing set (payload hash $(read_rec "$F_HASH"), measurement $(read_rec "$F_MEAS")) in $SNAP_DIR"
  return 0
}

install_staged() {
  # install_staged <dir>: replace the run location's
  # contents with the staged set, by a rename swap where
  # the filesystem allows it, else by an in-place content
  # replacement. The caller has already snapshotted the
  # outgoing set when the rename path is not taken.
  local staged=$1 old=$STATE_DIR/appdir.outgoing
  rm -rf "$old"
  if mv "$APP_DIR" "$old" 2>/dev/null && mv "$staged" "$APP_DIR" 2>/dev/null; then
    rm -rf "$old"
    return 0
  fi
  if [ ! -d "$APP_DIR" ] && [ -d "$old" ]; then mv "$old" "$APP_DIR"; fi
  [ -d "$staged" ] || return 1
  restore_tree "$staged" "$APP_DIR"
}

# ---------------------------------------------------------------------------
# The PCCS control channel and the host AESM service. This is
# the container entrypoint's watcher, ported to the host form:
# the node publishes the PCCS URL in force on /qcnl, and the
# supervisor applies it by rewriting the QCNL configuration
# and restarting the AESM service; the applied marker is
# written only once the service is back, and the node waits
# on the marker. On the host the AESM service is the system's
# own aesmd service, prepared by ratls-node-host.sh; the
# supervisor restarts it, it does not run a private copy.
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

# Seed the applied marker with the value in force and apply a
# configured initial PCCS_URL that differs from it, once, at
# supervisor start: the same order the container entrypoint
# uses (initial value before the service first serves, the
# contract's value over the channel from then on).
pccs_seed() {
  mkdir -p "$QCNL_DIR"
  PCCS_APPLIED=$(qcnl_conf_value || true)
  [ -n "$PCCS_APPLIED" ] || PCCS_APPLIED=$DEFAULT_PCCS_URL
  if [ -n "${PCCS_URL:-}" ] && [ "$PCCS_URL" != "$PCCS_APPLIED" ]; then
    if [ -f "$QCNL_CONF" ] && [ -f "$QPL_CONF" ]; then
      log "applying the configured initial PCCS URL ($PCCS_URL): rewriting the QCNL configuration and restarting the AESM service"
      render_qcnl "$PCCS_URL"
      if restart_aesm; then
        PCCS_APPLIED=$PCCS_URL
      else
        log "error: the AESM service did not come back after the initial PCCS URL change; the published channel keeps governing from here"
      fi
    else
      log "error: $QCNL_CONF or $QPL_CONF is missing; run deploy/host/ratls-node-host.sh to prepare the QCNL configuration"
    fi
  fi
  printf '%s\n' "$PCCS_APPLIED" > "$QCNL_APPLIED"
}

# One watcher step: apply a newly published value, if any.
# Runs inside the supervisor loop; a failed application stays
# unapplied and is retried on a later pass.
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
# Render and sign. The manifest is rendered from the installed
# template against the payload as it currently stands, with
# the deployment configuration set the finalize step uses
# (same names, same defines as the container build), and
# signed with the host's operator key. The rendered and
# signed files live in the state run directory, never in the
# payload directory: the payload is the deployment system's,
# the render is the environment's.
# ---------------------------------------------------------------------------
runtime_dir() {
  local ld
  ld=$(find /usr -path '*gramine/runtime*' -name 'ld-linux-x86-64.so.2' 2>/dev/null | head -n 1)
  [ -n "$ld" ] || return 1
  dirname "$ld"
}

measurement_of() {
  # MRENCLAVE from a .sig file: offset 960 in the 1808-byte
  # SIGSTRUCT, the same extraction docker/measure.py performs.
  python3 - "$1" <<'PYEOF'
import sys
data = open(sys.argv[1], "rb").read()
if len(data) != 1808:
    raise SystemExit(f"{sys.argv[1]}: expected 1808 bytes, got {len(data)}")
print("0x" + data[960:992].hex())
PYEOF
}

print_measurement_block() {
  # The measurement report: a delimited block on the caller's
  # stdout, so in a deployment system's release log it stands
  # out at a glance and carries back what the enclave runs
  # with: the measurement, the time it was produced, and the
  # bootstrap configuration in force for the running render
  # (the values the render used, defaults included). The same
  # values are the state records $F_MEAS, $F_MEAS_TIME and
  # $F_CONFIG.
  printf '%s\n' '============================================================'
  printf 'MEASUREMENT=%s\n' "$(read_rec "$F_MEAS")"
  printf 'TIME=%s\n' "$(read_rec "$F_MEAS_TIME")"
  if [ -f "$F_CONFIG" ]; then cat "$F_CONFIG"; fi
  printf '%s\n' '============================================================'
}

render_and_sign() {
  local rt trusted plugin_deps f b
  [ -e /dev/sgx_enclave ] || { log "error: /dev/sgx_enclave is not present; this entry runs the node on SGX hardware only"; return 1; }
  [ -f "$APP_DIR/ratls-node" ] || { log "error: $APP_DIR/ratls-node is missing; the payload directory must hold the node binary and its accompanying files (the deployment system pushes them there)"; return 1; }
  [ -f "$APP_DIR/$PLUGIN_FILE" ] || { log "error: $APP_DIR/$PLUGIN_FILE is missing; the payload must carry the business library $PLUGIN_FILE"; return 1; }
  [ -r "$SIGN_KEY" ] || { log "error: the signing key $SIGN_KEY is not readable; ratls-node-host.sh installs one, or point SIGN_KEY at the operator key"; return 1; }
  [ -f "$TEMPLATE" ] || { log "error: the manifest template $TEMPLATE is missing; run deploy/host/ratls-node-host.sh to install the environment"; return 1; }
  [ -f "$GEN_TRUSTED" ] || { log "error: the trusted-file generator $GEN_TRUSTED is missing; run deploy/host/ratls-node-host.sh to install the environment"; return 1; }
  [ -f "$PROOF_BUNDLE_TOOL" ] || { log "error: the proof bundle generator $PROOF_BUNDLE_TOOL is missing; run deploy/host/ratls-node-host.sh to install the environment"; return 1; }
  [ -f "$PROOF_SPEC" ] || { log "error: the universal spec document $PROOF_SPEC is missing; run deploy/host/ratls-node-host.sh to install the environment"; return 1; }
  python3 -c "import cryptography, elftools" 2>/dev/null || { log "error: python3 lacks the cryptography or pyelftools module the proof bundle generator needs; install python3-cryptography and python3-pyelftools"; return 1; }
  [ -f "$CA_BUNDLE" ] || { log "error: the CA root bundle $CA_BUNDLE is missing; install the ca-certificates package"; return 1; }
  if [ "$APP_DIR" != "/app" ]; then
    log "warning: APP_DIR is $APP_DIR, but the installed manifest template mounts the payload at the host path /app; the deployment path must be /app for this template"
  fi
  if [ -n "${PLUGIN_SHA256:-}" ]; then
    local actual
    actual=$(sha256sum "$APP_DIR/$PLUGIN_FILE" | cut -d' ' -f1)
    if [ "$actual" != "$PLUGIN_SHA256" ]; then
      log "error: business library hash mismatch: configured PLUGIN_SHA256=$PLUGIN_SHA256, payload file has $actual"
      return 1
    fi
  fi
  rt=$(runtime_dir) || { log "error: no Gramine runtime directory found under /usr; run deploy/host/ratls-node-host.sh to install the patched Gramine"; return 1; }
  trusted=$(python3 "$GEN_TRUSTED" --runtime-dir "$rt" --app-dir "$APP_DIR" --ca-bundle "$CA_BUNDLE") || {
    log "error: computing the trusted files for the payload in $APP_DIR failed (see above)"
    return 1
  }
  plugin_deps=""
  for f in "$APP_DIR"/*.so; do
    [ -e "$f" ] || continue
    b=$(basename "$f")
    [ "$b" = "$PLUGIN_FILE" ] && continue
    plugin_deps="${plugin_deps:+$plugin_deps,}$b"
  done
  # The bootstrap configuration in force for this render:
  # the call's values where carried, the product's defaults
  # for the four a call may omit. These exact values are
  # what the signed manifest carries, and they are recorded
  # in $F_CONFIG for the measurement block to report back.
  local eff_registry_rpc=${REGISTRY_RPC:-http://127.0.0.1:8545}
  local eff_contract_addr=${CONTRACT_ADDR:-0x0000000000000000000000000000000000000001}
  local eff_chain_id=${CHAIN_ID:-31337}
  local eff_ntp_servers=${NTP_SERVERS:-$DEFAULT_NTP_SERVERS}
  local eff_tcb_policy=${TCB_POLICY:-$DEFAULT_TCB_POLICY}
  local eff_collateral_url=${COLLATERAL_URL:-$DEFAULT_COLLATERAL_URL}
  local eff_pccs_url=${PCCS_URL:-$DEFAULT_PCCS_URL}
  mkdir -p "$RUN_DIR"
  # The proof bundle (Segment 55): its core is hashed before
  # the render, and the hash is rendered into the manifest,
  # so the signed manifest binds the bundle to this
  # deployment's measurement. The business's own proof
  # artifact, when the configuration names one, is hashed
  # here and only its hash enters the bundle.
  local proof_hash=""
  if [ -n "${BUSINESS_PROOF_FILE:-}" ]; then
    [ -f "$BUSINESS_PROOF_FILE" ] || { log "error: BUSINESS_PROOF_FILE names $BUSINESS_PROOF_FILE, which does not exist"; return 1; }
    proof_hash=$(sha256sum "$BUSINESS_PROOF_FILE" | cut -d' ' -f1)
  fi
  local corehash
  corehash=$(python3 "$PROOF_BUNDLE_TOOL" corehash \
    --spec "$PROOF_SPEC" --declassification "${DECLASSIFICATION:-}" \
    --artifact "$APP_DIR/$PLUGIN_FILE" --form first \
    --mechanism "$PLUGIN_MECHANISM" \
    --framework-commit "$FRAMEWORK_COMMIT" \
    --business-proof-sha256 "$proof_hash" \
    --signer-key "$SIGN_KEY") || {
    log "error: generating the proof bundle core for the payload in $APP_DIR failed (see above)"
    return 1
  }
  gramine-manifest \
    -Dregistry_rpc="$eff_registry_rpc" \
    -Dcontract_addr="$eff_contract_addr" \
    -Dchain_id="$eff_chain_id" \
    -Dgoogle_ids="${GOOGLE_IDS:-}" -Dapple_ids="${APPLE_IDS:-}" \
    -Dgoogle_jwks_url="${GOOGLE_JWKS_URL:-}" -Dapple_jwks_url="${APPLE_JWKS_URL:-}" \
    -Ddemo_ids="${DEMO_IDS:-}" -Ddemo_jwks_url="${DEMO_JWKS_URL:-}" -Ddemo_issuer="${DEMO_ISSUER:-}" \
    -Dtcb_policy="$eff_tcb_policy" -Dcollateral_url="$eff_collateral_url" \
    -Dpccs_url="$eff_pccs_url" \
    -Dntp_servers="$eff_ntp_servers" \
    -Dnodes="${NODES:-}" \
    -Dplugin="/app/$PLUGIN_FILE" \
    -Dplugin_deps="$plugin_deps" -Dplugin_mechanism="$PLUGIN_MECHANISM" \
    -Dproof_bundle_sha256="$corehash" -Dproof_bundle_path=/proof-bundle.json \
    -Dproof_bundle_mount="$RUN_DIR/proof-bundle.json" \
    -Dtrusted_files="$trusted" \
    -Darch_libdir="$ARCH_LIBDIR" \
    "$TEMPLATE" "$RUN_DIR/node.manifest" || {
    log "error: rendering the manifest from $TEMPLATE failed (see above)"
    return 1
  }
  {
    printf 'REGISTRY_RPC=%s\n' "$eff_registry_rpc"
    printf 'CONTRACT_ADDR=%s\n' "$eff_contract_addr"
    printf 'CHAIN_ID=%s\n' "$eff_chain_id"
    printf 'NTP_SERVERS=%s\n' "$eff_ntp_servers"
    printf 'TCB_POLICY=%s\n' "$eff_tcb_policy"
    printf 'COLLATERAL_URL=%s\n' "$eff_collateral_url"
    printf 'PCCS_URL=%s\n' "$eff_pccs_url"
  } > "$F_CONFIG.tmp.$$" && mv -f "$F_CONFIG.tmp.$$" "$F_CONFIG"
  gramine-sgx-sign --manifest "$RUN_DIR/node.manifest" --key "$SIGN_KEY" \
    --output "$RUN_DIR/node.manifest.sgx" || {
    log "error: signing the rendered manifest failed (see above)"
    return 1
  }
  # The finished proof bundle: the core generated above,
  # completed with this render's measurement and signed with
  # the same key. It is written beside the signed manifest,
  # where the manifest's mount admits it into the enclave.
  python3 "$PROOF_BUNDLE_TOOL" sign \
    --spec "$PROOF_SPEC" --declassification "${DECLASSIFICATION:-}" \
    --artifact "$APP_DIR/$PLUGIN_FILE" --form first \
    --mechanism "$PLUGIN_MECHANISM" \
    --framework-commit "$FRAMEWORK_COMMIT" \
    --business-proof-sha256 "$proof_hash" \
    --signer-key "$SIGN_KEY" \
    --measurement "$(measurement_of "$RUN_DIR/node.sig")" \
    --out "$RUN_DIR/proof-bundle.json" || {
    log "error: generating the proof bundle for the payload in $APP_DIR failed (see above)"
    return 1
  }
  log "rendered and signed the manifest for the payload in $APP_DIR (measurement $(measurement_of "$RUN_DIR/node.sig")); proof bundle written to $RUN_DIR/proof-bundle.json"
}

# ---------------------------------------------------------------------------
# Enclave start and stop. The enclave is the gramine-sgx
# loader process for the signed manifest in the run directory;
# it is started detached in its own session so its process
# group can be signalled as a unit, and its output goes to the
# run directory's node.log.
# ---------------------------------------------------------------------------
start_enclave() {
  local pid waited
  [ -n "${REGISTRY_RPC:-}" ] || { log "error: REGISTRY_RPC is not configured; set it in $CONFIG_FILE (the chain RPC endpoint the manifest bakes in)"; return 1; }
  [ -n "${CONTRACT_ADDR:-}" ] || { log "error: CONTRACT_ADDR is not configured; set it in $CONFIG_FILE (the registry contract address the manifest bakes in)"; return 1; }
  [ -n "${CHAIN_ID:-}" ] || { log "error: CHAIN_ID is not configured; set it in $CONFIG_FILE"; return 1; }
  [ -n "${NODES:-}" ] || { log "error: NODES is not configured; set it in $CONFIG_FILE (the deployment's node list, a JSON array of raft addresses)"; return 1; }
  [ -n "${RATLS_RAFT_ADV:-}" ] || { log "error: RATLS_RAFT_ADV is not configured; set it in $CONFIG_FILE (this node's advertised raft address, host:port; it is passed through to the node and never enters the signed manifest)"; return 1; }
  if [ ! -S /var/run/aesmd/aesm.socket ]; then
    log "error: /var/run/aesmd/aesm.socket is missing; the host AESM service is not running (ratls-node-host.sh enables it)"
    return 1
  fi
  mkdir -p "$DATA_DIR/db" "$QCNL_DIR" "$RUN_DIR"
  # The enclave gets its own session (setsid, reached by exec
  # so one pid names the whole chain: this subshell, the
  # gramine-sgx launcher and the loader it execs), which makes
  # the recorded pid a process-group leader the stop path can
  # signal as a unit.
  ( cd "$RUN_DIR" || exit 1
    exec setsid env RATLS_RAFT_ADV="$RATLS_RAFT_ADV" \
      gramine-sgx node >> "$NODE_LOG" 2>&1 ) &
  pid=$!
  write_rec "$F_ENC_PID" "$pid"
  write_rec "$F_ENC_START" "$(proc_start "$pid")"
  waited=0
  while [ "$waited" -lt "$START_SETTLE_SECONDS" ]; do
    if ! enclave_alive; then
      log "error: the enclave exited during its first $START_SETTLE_SECONDS seconds; the last node log lines:"
      tail -n 20 "$NODE_LOG" >&2 2>/dev/null || true
      rm -f "$F_ENC_PID" "$F_ENC_START"
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "the enclave is up (loader pid $pid)"
  return 0
}

# stop_pid_group <pid> <start>: TERM the process group, wait,
# escalate to KILL; succeeds only when the process is gone.
stop_pid_group() {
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

# ---------------------------------------------------------------------------
# Applying a payload change. The replacement set is staged
# (the run location overlaid with the drop) and hash-verified
# before anything is touched, while the old node keeps
# serving. Only then is the old enclave stopped, the whole
# outgoing set snapshotted at that quiescent point, the
# staged set installed, rendered, signed and started. A
# failure before the snapshot leaves the old node serving; a
# failure after it leaves the outgoing set preserved in the
# snapshot for a human-triggered rollback, and says so.
# ---------------------------------------------------------------------------
apply_change() {
  # apply_change <drop> <prospective-hash> <running|stopped>
  local src=$1 want=$2 mode=$3 staged=$STATE_DIR/staging sh
  rm -rf "$staged"
  mkdir -p "$staged"
  copy_tree "$APP_DIR" "$staged" || { rm -rf "$staged"; log "error: staging the current payload failed; nothing was changed"; return 1; }
  overlay_dir "$src" "$staged" || { rm -rf "$staged"; log "error: overlaying the drop $src onto the staged payload failed; nothing was changed"; return 1; }
  sh=$(payload_hash "$staged") || { rm -rf "$staged"; return 1; }
  if [ "$sh" != "$want" ]; then
    rm -rf "$staged"
    log "error: the staged payload hashes to $sh, not the expected $want; nothing was changed"
    return 1
  fi
  if [ ! -f "$staged/ratls-node" ] || [ ! -f "$staged/$PLUGIN_FILE" ]; then
    rm -rf "$staged"
    log "error: the replacement set does not hold both ratls-node and $PLUGIN_FILE; refusing to install it, nothing was changed"
    return 1
  fi
  if [ "$mode" = running ]; then
    stop_enclave || { rm -rf "$staged"; return 1; }
  fi
  if [ -n "$(read_rec "$F_HASH")" ] && [ "$(payload_hash)" = "$(read_rec "$F_HASH")" ]; then
    if ! snapshot_take; then
      rm -rf "$staged"
      log "error: the update is aborted with the old set untouched; the snapshot could not be taken"
      if [ "$mode" = running ]; then start_enclave || true; fi
      return 1
    fi
  fi
  install_staged "$staged" || {
    rm -rf "$staged"
    log "error: installing the staged payload failed; the outgoing set is preserved in $SNAP_DIR (ratls-node-host rollback)"
    return 1
  }
  rm -rf "$staged"
  render_and_sign || { log "error: rendering the replacement set failed; the outgoing set is preserved in $SNAP_DIR (ratls-node-host rollback)"; return 1; }
  start_enclave || { log "error: starting the replacement set failed; the outgoing set is preserved in $SNAP_DIR (ratls-node-host rollback)"; return 1; }
  OWN_ENC_PID=$(read_rec "$F_ENC_PID")
  OWN_ENC_START=$(read_rec "$F_ENC_START")
  write_rec "$F_HASH" "$want"
  write_rec "$F_MEAS" "$(measurement_of "$RUN_DIR/node.sig")"
  write_rec "$F_MEAS_TIME" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  write_rec "$F_STARTED" "${SUP_TOKEN:-check}"
  log "the node is running the payload with hash $want, measurement $(read_rec "$F_MEAS")"
  return 0
}

# ---------------------------------------------------------------------------
# One reconciliation pass: make the enclave match the current
# payload. The hash decides: the prospective hash (the run
# location overlaid with the drop, computed without touching
# it) against the recorded one.
# ---------------------------------------------------------------------------
ensure_cycle() {
  local src recorded current prospective
  src=${SOURCE_DIR:-$APP_DIR}
  recorded=$(read_rec "$F_HASH")
  current=$(payload_hash) || { log "error: cannot hash the payload in $APP_DIR"; return 1; }
  if [ "$(readlink -f "$src" 2>/dev/null || printf '%s' "$src")" = "$(readlink -f "$APP_DIR" 2>/dev/null || printf '%s' "$APP_DIR")" ]; then
    prospective=$current
  else
    drop_state "$src" >/dev/null || return 1
    prospective=$(prospective_hash "$src") || { log "error: cannot compute the post-overlay payload hash for the source $src"; return 1; }
  fi
  if enclave_alive; then
    if [ "$prospective" = "$recorded" ]; then
      # The running enclave already runs the recorded
      # payload: publish that this instance confirms it, so a
      # start waiting on this supervisor (including one that
      # adopted a supervisor-less enclave) can complete, and
      # remember the enclave as this instance's own for the
      # supervisor exit path.
      OWN_ENC_PID=$(read_rec "$F_ENC_PID")
      OWN_ENC_START=$(read_rec "$F_ENC_START")
      write_rec "$F_STARTED" "${SUP_TOKEN:-check}"
      [ -n "$PCCS_APPLIED" ] && pccs_watch_step
      return 0
    fi
    log "the payload changed (recorded ${recorded:-none}, post-overlay $prospective); replacing it"
    apply_change "$src" "$prospective" running || return 1
    return 0
  fi
  # Nothing is running.
  if [ "$prospective" != "$current" ]; then
    apply_change "$src" "$prospective" stopped || return 1
    return 0
  fi
  if [ "$current" != "$recorded" ] || [ ! -f "$RUN_DIR/node.manifest.sgx" ]; then
    # The run location already holds a set that was never
    # started (an earlier attempt died after installing it):
    # render and start it. There is no coherent older set on
    # disk to snapshot.
    render_and_sign || return 1
  fi
  start_enclave || return 1
  OWN_ENC_PID=$(read_rec "$F_ENC_PID")
  OWN_ENC_START=$(read_rec "$F_ENC_START")
  write_rec "$F_HASH" "$current"
  write_rec "$F_MEAS" "$(measurement_of "$RUN_DIR/node.sig")"
  write_rec "$F_MEAS_TIME" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  write_rec "$F_STARTED" "${SUP_TOKEN:-check}"
  log "the node is running the payload with hash $current, measurement $(read_rec "$F_MEAS")"
  return 0
}

# Stop the enclave only if the records still name the process
# captured earlier: after a takeover the records may already
# belong to the new owner, whose enclave is not ours to stop.
stop_enclave_rec() {
  local pid=$1 start=$2
  [ "$(read_rec "$F_ENC_PID")" = "$pid" ] || return 0
  [ "$(read_rec "$F_ENC_START")" = "$start" ] || return 0
  stop_pid_group "$pid" "$start" || return 1
  if [ "$(read_rec "$F_ENC_PID")" = "$pid" ]; then
    rm -f "$F_ENC_PID" "$F_ENC_START"
  fi
  return 0
}

# ---------------------------------------------------------------------------
# The supervisor loop. The supervisor owns the enclave. It
# exits when it is stopped (SIGTERM/SIGINT) or when the claim
# record names a newer instance: a superseded supervisor
# stops its enclave and leaves, it never fights the takeover.
# ---------------------------------------------------------------------------
SUP_TOKEN=""
STOP=0
OWN_ENC_PID=""
OWN_ENC_START=""

# ---------------------------------------------------------------------------
# Boot autostart: the first supervisor to run registers a
# systemd unit that runs this entry's supervise command, so
# a host reboot brings the supervisor (and with it the
# node) back on its own. Registration is the supervisor's
# own act, at its first launch: the preparation of the host
# installs no unit and starts no process of this deployment,
# and a host that has never started a node has nothing to
# bring back. Idempotent: a unit already carrying exactly
# this content is left alone. Best effort by design: a
# registration failure is logged and the supervisor runs on;
# the node it protects matters more than its own return.
# ---------------------------------------------------------------------------
BOOT_UNIT=${RATLS_HOST_BOOT_UNIT:-/etc/systemd/system/ratls-node.service}

register_boot_autostart() {
  local unit_content
  unit_content="[Unit]
Description=ratls node (host form, entry supervisor)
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
     [ -L "/etc/systemd/system/multi-user.target.wants/ratls-node.service" ]; then
    return 0
  fi
  mkdir -p "$(dirname "$BOOT_UNIT")" || { log "boot autostart: cannot create $(dirname "$BOOT_UNIT"); the supervisor runs without a boot registration"; return 0; }
  printf '%s' "$unit_content" > "$BOOT_UNIT" || { log "boot autostart: cannot write $BOOT_UNIT; the supervisor runs without a boot registration"; return 0; }
  if command -v systemctl >/dev/null 2>&1 && systemctl enable ratls-node.service >/dev/null 2>&1; then
    log "boot autostart registered: $BOOT_UNIT (enabled with systemctl)"
  else
    mkdir -p /etc/systemd/system/multi-user.target.wants 2>/dev/null
    ln -sfn "$BOOT_UNIT" /etc/systemd/system/multi-user.target.wants/ratls-node.service 2>/dev/null || true
    log "boot autostart registered: $BOOT_UNIT (enablement laid down as the multi-user.target.wants symlink; systemctl was not usable here)"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  return 0
}

cmd_supervise() {
  local token="" source=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --token) token=$2; shift 2 ;;
      --source) source=$2; shift 2 ;;
      *) log "error: supervise: unknown argument $1"; exit 2 ;;
    esac
  done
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
  SOURCE_DIR=$(resolve_source "$source")
  write_rec "$F_SOURCE" "$SOURCE_DIR"
  write_rec "$F_SUP_PID" "$$"
  write_rec "$F_SUP_ID" "$token"
  write_rec "$F_SUP_START" "$(proc_start "$$")"
  rm -f "$F_STARTED"
  log "supervisor $token running (pid $$), source $SOURCE_DIR, run location $APP_DIR, state $STATE_DIR"
  register_boot_autostart
  pccs_seed
  trap 'STOP=1' TERM INT
  while [ "$STOP" = "0" ]; do
    if [ "$(read_rec "$F_CLAIM")" != "$token" ]; then
      log "the claim record names a newer instance; this supervisor exits"
      break
    fi
    ensure_cycle || log "the reconciliation pass failed; retrying next cycle"
    # interruptible sleep, one second at a time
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
# start: the deployment entry point. The launch first
# computes the post-overlay hash of the run location against
# the source, without applying anything; the hash decides
# what kind of launch this is:
#   * the recorded payload, already running and supervised:
#     the launch verifies the state and exits, the recorded
#     supervisor keeps its role (no re-render, no restart);
#   * the recorded payload, running without a supervisor: the
#     new supervisor adopts the enclave as it stands;
#   * the recorded payload, not running: the new supervisor
#     relaunches it from the existing render;
#   * a changed payload: a takeover. Claim the state, stop
#     the old supervisor and its enclave, and only start the
#     new enclave once both are confirmed gone. If they will
#     not stop, start fails loudly and no second enclave is
#     started.
# ---------------------------------------------------------------------------
wait_for_started() {
  # wait_for_started <token>: success once the supervisor has
  # published this token in the started record with the
  # enclave alive (freshly started, or adopted and confirmed).
  local token=$1 waited=0
  while [ "$waited" -lt "$START_TIMEOUT" ]; do
    if [ "$(read_rec "$F_STARTED")" = "$token" ] && enclave_alive; then
      print_measurement_block
      log "the node is up; measurement $(read_rec "$F_MEAS") (also recorded in $F_MEAS)"
      return 0
    fi
    # The supervisor is only declared exited once the process
    # record names THIS instance (the supervisor id record
    # carries the token) and the process is gone: before that
    # it is still starting, and a record still naming the
    # previous instance proves nothing.
    if [ "$(read_rec "$F_SUP_ID")" = "$token" ] && ! supervisor_alive; then
      log "error: the supervisor exited before the node came up; the supervisor log tail:"
      tail -n 20 "$SUP_LOG" >&2 2>/dev/null || true
      return 1
    fi
    if [ "$waited" -gt 20 ] && [ "$(read_rec "$F_SUP_ID")" != "$token" ]; then
      log "error: the supervisor never wrote its process record; the supervisor log tail:"
      tail -n 20 "$SUP_LOG" >&2 2>/dev/null || true
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "error: the node did not come up within $START_TIMEOUT seconds; the supervisor keeps reconciling in the background (see $SUP_LOG and $NODE_LOG)"
  tail -n 20 "$SUP_LOG" >&2 2>/dev/null || true
  return 1
}

# stop_recorded_instance: stop the recorded supervisor and
# enclave (the supervisor by SIGTERM first, so it can stop
# its own enclave, then directly); succeeds only when both
# are gone. The caller writes its claim first where a claim
# is in play, so the old supervisor also sees itself
# superseded. Used by start's takeover and by rollback.
stop_recorded_instance() {
  local sup sup_start enc enc_start waited
  sup=$(read_rec "$F_SUP_PID"); sup_start=$(read_rec "$F_SUP_START")
  enc=$(read_rec "$F_ENC_PID"); enc_start=$(read_rec "$F_ENC_START")
  if pid_alive "$sup" "$sup_start"; then
    kill -TERM "$sup" 2>/dev/null || true
    waited=0
    while pid_alive "$sup" "$sup_start" && [ "$waited" -lt 100 ]; do
      sleep 0.2; waited=$((waited + 1))
    done
    if pid_alive "$sup" "$sup_start"; then
      kill -KILL "$sup" 2>/dev/null || true
      sleep 1
    fi
    pid_alive "$sup" "$sup_start" && return 1
  fi
  if pid_alive "$enc" "$enc_start"; then
    stop_pid_group "$enc" "$enc_start" || return 1
    if [ "$(read_rec "$F_ENC_PID")" = "$enc" ]; then
      rm -f "$F_ENC_PID" "$F_ENC_START"
    fi
  fi
  return 0
}

cmd_start() {
  # start [SOURCE_DIR]: the payload's drop point (see
  # resolve_source for the fallbacks when it is omitted).
  mkdir -p "$STATE_DIR" "$RUN_DIR"
  local token old_sup old_sup_start old_enc old_enc_start source
  source=$(resolve_source "${1:-}")
  token=$(new_token)
  old_sup=$(read_rec "$F_SUP_PID"); old_sup_start=$(read_rec "$F_SUP_START")
  old_enc=$(read_rec "$F_ENC_PID"); old_enc_start=$(read_rec "$F_ENC_START")
  # The decision phase: compute the post-overlay payload
  # hash before any process is touched, without applying
  # anything. An unusable drop fails this launch and leaves
  # a running instance exactly as it was.
  SOURCE_DIR=$source
  local h recorded
  if [ "$(readlink -f "$source" 2>/dev/null || printf '%s' "$source")" = "$(readlink -f "$APP_DIR" 2>/dev/null || printf '%s' "$APP_DIR")" ]; then
    h=$(payload_hash) || die "cannot hash the payload in the run location $APP_DIR"
  else
    drop_state "$source" >/dev/null || die "the payload drop at $source is not usable (see above); any running instance was left untouched"
    h=$(prospective_hash "$source") || die "cannot compute the payload hash for the drop at $source; any running instance was left untouched"
  fi
  recorded=$(read_rec "$F_HASH")
  if [ -n "$recorded" ] && [ "$h" = "$recorded" ] && enclave_alive; then
    if supervisor_alive; then
      print_measurement_block
      log "the recorded payload is already running under supervisor $old_sup; verified, nothing to do"
      return 0
    fi
    log "the enclave (pid $old_enc) runs the recorded payload without a supervisor; the new supervisor adopts it as it stands"
    write_rec "$F_CLAIM" "$token"
    setsid nohup "$SELF_PATH" supervise --token "$token" --source "$source" >> "$SUP_LOG" 2>&1 < /dev/null &
    log "adopting supervisor $token launched (launcher pid $!); waiting for it to confirm the enclave"
    wait_for_started "$token"
    return $?
  fi
  if supervisor_alive || enclave_alive; then
    log "a recorded instance is alive (supervisor ${old_sup:-none}, enclave ${old_enc:-none}); this launch takes over"
  fi
  # The claim is the takeover signal: the old supervisor sees
  # a claim that is not its own and exits by itself; SIGTERM
  # hurries it. Both old processes must be gone before the new
  # supervisor starts anything.
  write_rec "$F_CLAIM" "$token"
  stop_recorded_instance || \
    die "the previous instance (supervisor ${old_sup:-none}, enclave ${old_enc:-none}) did not exit; refusing to start a second instance"
  # Detach the new supervisor: the caller's command returns,
  # the supervisor is the service from here.
  setsid nohup "$SELF_PATH" supervise --token "$token" --source "$source" >> "$SUP_LOG" 2>&1 < /dev/null &
  local sup_launcher=$!
  log "supervisor $token launched (launcher pid $sup_launcher); waiting for the node to come up"
  wait_for_started "$token"
  return $?
}

# ---------------------------------------------------------------------------
# check: one synchronous pass. A live supervisor owns the
# node, so check only reports then; without one, check runs a
# single reconciliation pass in the foreground.
# ---------------------------------------------------------------------------
cmd_check() {
  mkdir -p "$STATE_DIR" "$RUN_DIR"
  if supervisor_alive; then
    log "a supervisor (pid $(read_rec "$F_SUP_PID")) owns the node; nothing for check to do"
    cmd_status
    return 0
  fi
  SOURCE_DIR=$(resolve_source "${1:-}")
  write_rec "$F_SOURCE" "$SOURCE_DIR"
  local before
  before=$(read_rec "$F_ENC_PID")
  if ensure_cycle; then
    if [ "$(read_rec "$F_ENC_PID")" != "$before" ] || [ -n "$before" ]; then
      print_measurement_block
    fi
    return 0
  fi
  return 1
}

# ---------------------------------------------------------------------------
# rollback: restore the most recent snapshot (the whole
# runnable set preserved before the last replacement) and
# start the node from it directly, with no re-render. The
# snapshot is verified against its checklist first; an
# incomplete one is refused, never restored onto. Rollback
# is a human decision: nothing in this entry ever performs
# it on its own, and a failed start of a new set leaves the
# snapshot untouched for exactly this command.
# ---------------------------------------------------------------------------
cmd_rollback() {
  mkdir -p "$STATE_DIR" "$RUN_DIR"
  local snap=$SNAP_DIR
  [ -d "$snap" ] || die "there is no snapshot to roll back to (a snapshot is taken before a payload replacement)"
  [ -f "$snap/artifacts/node.manifest.sgx" ] && [ -f "$snap/meta" ] || \
    die "the snapshot in $snap is incomplete (no signed manifest or no records); refusing to roll back onto it"
  ( cd "$snap" && sha256sum -c --quiet checklist.sha256 ) || \
    die "the snapshot in $snap failed its checklist verification; refusing to roll back onto it"
  local token
  token=$(new_token)
  write_rec "$F_CLAIM" "$token"
  stop_recorded_instance || die "the running instance did not exit; the snapshot was not restored"
  log "rolling back to the snapshot of $(sed -n 's/^TIME=//p' "$snap/meta") (payload hash $(sed -n 's/^PAYLOAD_HASH=//p' "$snap/meta"), measurement $(sed -n 's/^MEASUREMENT=//p' "$snap/meta"))"
  restore_tree "$snap/payload" "$APP_DIR" || die "restoring the snapshot's payload into $APP_DIR failed"
  local a
  for a in node.manifest node.manifest.sgx node.sig node.pagelist; do
    if [ -f "$snap/artifacts/$a" ]; then
      cp -a "$snap/artifacts/$a" "$RUN_DIR/$a" || die "restoring the snapshot's artifact $a failed"
    else
      rm -f "$RUN_DIR/$a"
    fi
  done
  restore_tree "$snap/data" "$DATA_DIR" || die "restoring the snapshot's data into $DATA_DIR failed"
  local idx target
  while IFS="$(printf '\t')" read -r idx target; do
    [ -n "${idx:-}" ] || continue
    if [ -d "$snap/allowed/$idx" ]; then
      restore_tree "$snap/allowed/$idx" "$target" || die "restoring the snapshot's allowed directory $target failed"
    else
      mkdir -p "$(dirname "$target")"
      cp -a "$snap/allowed/$idx" "$target" || die "restoring the snapshot's allowed file $target failed"
    fi
  done < "$snap/allowed.list"
  write_rec "$F_HASH" "$(sed -n 's/^PAYLOAD_HASH=//p' "$snap/meta")"
  write_rec "$F_MEAS" "$(sed -n 's/^MEASUREMENT=//p' "$snap/meta")"
  write_rec "$F_MEAS_TIME" "$(sed -n 's/^TIME=//p' "$snap/meta")"
  if [ -f "$snap/config" ]; then cp -a "$snap/config" "$F_CONFIG"; fi
  # The restored set is detached from the recorded drop
  # point: the supervisor reconciles against the run
  # location itself, so the drop that was rolled away from
  # is not re-applied. The next start with a source takes
  # over from here.
  write_rec "$F_SOURCE" "$APP_DIR"
  setsid nohup "$SELF_PATH" supervise --token "$token" --source "$APP_DIR" >> "$SUP_LOG" 2>&1 < /dev/null &
  log "rollback supervisor $token launched (launcher pid $!); waiting for the node to come up on the restored set"
  wait_for_started "$token"
  return $?
}

# ---------------------------------------------------------------------------
# stop and status
# ---------------------------------------------------------------------------
cmd_stop() {
  mkdir -p "$STATE_DIR"
  local sup sup_start enc enc_start
  sup=$(read_rec "$F_SUP_PID"); sup_start=$(read_rec "$F_SUP_START")
  enc=$(read_rec "$F_ENC_PID"); enc_start=$(read_rec "$F_ENC_START")
  if pid_alive "$sup" "$sup_start"; then
    kill -TERM "$sup" 2>/dev/null || true
    local waited=0
    while pid_alive "$sup" "$sup_start" && [ "$waited" -lt 100 ]; do
      sleep 0.2; waited=$((waited + 1))
    done
    if pid_alive "$sup" "$sup_start"; then
      kill -KILL "$sup" 2>/dev/null || true
      sleep 1
    fi
    pid_alive "$sup" "$sup_start" && die "the supervisor (pid $sup) did not exit"
  fi
  if pid_alive "$enc" "$enc_start"; then
    stop_pid_group "$enc" "$enc_start" || die "the enclave (pid $enc) did not exit"
  fi
  rm -f "$F_SUP_PID" "$F_SUP_ID" "$F_SUP_START" "$F_ENC_PID" "$F_ENC_START" "$F_CLAIM" "$F_STARTED"
  log "stopped; the payload hash and measurement records are kept in $STATE_DIR"
}

cmd_status() {
  local sup enc h recorded
  sup=$(read_rec "$F_SUP_PID")
  enc=$(read_rec "$F_ENC_PID")
  recorded=$(read_rec "$F_HASH")
  h=$(payload_hash 2>/dev/null || echo unavailable)
  printf 'source dir:    %s\n' "$(read_rec "$F_SOURCE")"
  printf 'run location:  %s (resolved: %s)\n' "$APP_DIR" "$(readlink -f "$APP_DIR" 2>/dev/null || echo missing)"
  printf 'state dir:     %s\n' "$STATE_DIR"
  if supervisor_alive; then
    printf 'supervisor:    running (pid %s, instance %s)\n' "$sup" "$(read_rec "$F_SUP_ID")"
  else
    printf 'supervisor:    not running\n'
  fi
  if enclave_alive; then
    printf 'enclave:       running (loader pid %s)\n' "$enc"
  else
    printf 'enclave:       not running\n'
  fi
  printf 'payload hash:  recorded %s\n               current  %s\n' "${recorded:-none}" "$h"
  printf 'measurement:   %s (recorded %s)\n' "$(read_rec "$F_MEAS")" "$(read_rec "$F_MEAS_TIME")"
  if [ -f "$SNAP_DIR/meta" ]; then
    printf 'snapshot:      payload hash %s, measurement %s (taken %s)\n' \
      "$(sed -n 's/^PAYLOAD_HASH=//p' "$SNAP_DIR/meta")" \
      "$(sed -n 's/^MEASUREMENT=//p' "$SNAP_DIR/meta")" \
      "$(sed -n 's/^TIME=//p' "$SNAP_DIR/meta")"
  else
    printf 'snapshot:      none\n'
  fi
  enclave_alive
}

usage() {
  cat >&2 <<'EOF'
usage: ratls-node-host <command>

  start      take over any live recorded instance, start the
             supervisor detached, print the measurement block
             (MEASUREMENT=0x... and TIME=... between separator
             lines) once the node is up, and return (the
             deployment system's post-deploy command).
             start [SOURCE_DIR] names the payload's drop
             point; without it, SPUG_DST_DIR, then the
             recorded source, then the run location itself
  supervise  run the supervisor loop in the foreground
             [--token T] [--source DIR] (what start detaches)
  check      one synchronous reconciliation pass and exit
             ([SOURCE_DIR] as in start)
  rollback   restore the most recent snapshot (the whole
             runnable set preserved before the last payload
             replacement) and start the node from it
             directly, with no re-render
  stop       stop the supervisor and the enclave
  status     print the recorded state (exit 0 when the
             enclave is up, 1 otherwise)

Configuration is by environment, read from
/etc/ratls-host/config.env when present; the
configuration set and the layout are documented in the
header of ratls-node-host.sh, the single file that
installed this entry.
EOF
}

main() {
  local cmd=${1:-}
  case "$cmd" in
    start) shift; cmd_start "$@" ;;
    supervise) shift; cmd_supervise "$@" ;;
    check) shift; cmd_check "$@" ;;
    rollback) shift; cmd_rollback "$@" ;;
    stop) shift; cmd_stop "$@" ;;
    status) shift; cmd_status "$@" ;;
    -h|--help|help) usage ;;
    *) usage; exit 2 ;;
  esac
}

main "$@"
RATLS_EOF_ENTRY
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
#   - the CA root bundle the node's TLS verification reads is
#     mounted at its canonical path and is integrity-protected
#     the same way: it is a trust anchor, so it is measured,
#     never passed through (contrast the resolver configuration
#     below, which is deployment property and unmeasured),
#   - the only writable path is /data, an encrypted mount holding
#     the database data (in /data/db, which also holds the node's
#     one configuration cache file and the database Unix socket),
#     sealed with the MRENCLAVE key,
#   - there are no other writable or encrypted paths. The one
#     plain host mount beyond the program files is /qcnl (SGX
#     form only): a narrow control channel carrying a single
#     public value, the PCCS URL for quote generation, from the
#     node to the container entrypoint, which owns the AESM
#     service the quote provider runs in. The mount is neither
#     encrypted nor measured, and nothing the node reads back
#     from it is trusted as configuration: the URL the node
#     publishes always comes from its own adopted configuration,
#     and the entrypoint's applied marker on the same mount is
#     only a status signal (see internal/ratlsboot/pccs.go).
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
# Rendered with gramine-manifest; defines: registry_rpc,
# contract_addr, chain_id, google_ids, apple_ids, plugin,
# plugin_deps, plugin_mechanism, tcb_policy, collateral_url, pccs_url, ntp_servers, nodes,
# trusted_files (the exact trusted-file entries for this
# image, generated at build time by
# docker/gen-trusted-files.py: the entrypoint and the
# business library, their full DT_NEEDED closure as the
# enclave's loader resolves it, and the node's CA root
# bundle, the one file the runtime opens beyond that
# closure; nothing else). When
# rendered with DIRECT=1 in the environment, the software quote
# source file is named for both programs (used only when no
# SGX hardware is present) and, with DATA_KEY_MODE=plain, /data
# is a plain mount for direct-mode runs. When rendered with
# DEBUG=1 in the environment, the enclave is signed in debug
# mode (a test-build option; the delivered build never sets
# it, and the node's own quote verification rejects debug
# enclaves unless the deployment's TCB policy opts in).

libos.entrypoint = "/app/ratls-node"
loader.log_level = "error"

# Gramine's flock returns ENOSYS unless this is set, and bbolt
# (the database's storage engine) cannot open its file without
# flock; with it, flock is emulated inside the enclave.
sys.experimental__enable_flock = true

loader.argv = [
  "ratls-node",
  "-raft-addr", "0.0.0.0:4002",
  "-ratls",
  "-ratls-registry-rpc", "{{ registry_rpc }}",
  "-ratls-contract-addr", "{{ contract_addr }}",
  "-ratls-chain-id", "{{ chain_id }}",
  "-ratls-tcb-policy", '{{ tcb_policy }}',
  "-ratls-collateral-url", "{{ collateral_url }}",
  "-ratls-pccs-url", "{{ pccs_url }}",
  "-ratls-ntp-servers", "{{ ntp_servers }}",
{% if env.get('DIRECT') == '1' %}
  "-ratls-soft-node-file", "/app/node.json",
{% endif %}
  "/data/db",
]

loader.env.HOME = "/data"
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
loader.env.RATLS_HOST_CONFIG_CACHE = "/data/db/ratls-config.json"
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
loader.env.RATLS_GOOGLE_CLIENT_IDS = "{{ google_ids }}"
loader.env.RATLS_APPLE_CLIENT_IDS = "{{ apple_ids }}"
loader.env.RATLS_GOOGLE_JWKS_URL = "{{ google_jwks_url }}"
loader.env.RATLS_APPLE_JWKS_URL = "{{ apple_jwks_url }}"
loader.env.RATLS_DEMO_CLIENT_IDS = "{{ demo_ids }}"
loader.env.RATLS_DEMO_JWKS_URL = "{{ demo_jwks_url }}"
loader.env.RATLS_DEMO_ISSUER = "{{ demo_issuer }}"
# The proof bundle (Segment 55): the bundle core hash the
# finalize bound into this signed manifest, and the bundle
# file's path inside the enclave (the container form's bundle
# sits in /app; the host single-file form's bundle is mounted
# at /proof-bundle.json below). Both render empty when the
# package carries no bundle, and the node then behaves
# exactly as a node without one. The host refuses to start
# when a bundle file is named whose core hash differs from
# the bound value.
loader.env.RATLS_PROOF_BUNDLE_SHA256 = "{{ proof_bundle_sha256 }}"
loader.env.RATLS_HOST_PROOF_BUNDLE = "{{ proof_bundle_path }}"
{% if env.get('DIRECT') == '1' %}
loader.env.RATLS_SOFT_NODE_FILE = "/app/node.json"
{% endif %}

fs.mounts = [
  { path = "/lib", uri = "file:{{ gramine.runtimedir() }}" },
  { path = "{{ arch_libdir }}", uri = "file:{{ arch_libdir }}" },
  { path = "/lib64", uri = "file:/lib64" },
  { path = "/usr/lib", uri = "file:/usr/lib" },
  { path = "/app", uri = "file:/app" },
  { path = "/etc/ssl/certs/ca-certificates.crt", uri = "file:/etc/ssl/certs/ca-certificates.crt" },
  { path = "/etc/resolv.conf", uri = "file:/etc/resolv.conf" },
{% if env.get('DIRECT') != '1' %}
  { path = "/qcnl", uri = "file:/qcnl" },
{% endif %}
{% if env.get('DATA_KEY_MODE') == 'plain' %}
  { path = "/data", uri = "file:/data" },
{% else %}
  { type = "encrypted", path = "/data", uri = "file:/data", key_name = "_sgx_mrenclave" },
{% endif %}
{% if proof_bundle_mount %}
  # The proof bundle file of the host single-file form: it
  # lives beside the signed manifest on the host and is
  # mounted at its own path. The container form carries its
  # bundle inside /app (mounted above) and renders no such
  # mount.
  { path = "/proof-bundle.json", uri = "file:{{ proof_bundle_mount }}" },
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
  "file:/etc/resolv.conf",
{% if proof_bundle_sha256 %}
  # The proof bundle file: admitted for reading, and
  # deliberately not a trusted file. Its final form (with the
  # measurement and the signature) only exists after this
  # manifest is signed, so it cannot itself be measured; the
  # binding runs the other way: the RATLS_PROOF_BUNDLE_SHA256
  # value above, inside this signed manifest, covers the
  # bundle's core, and the node refuses a bundle whose core
  # hash differs from it. Both paths are listed because the
  # two forms place the file differently (see the env entries
  # above): the container form's bundle sits inside /app,
  # whose host path is /app itself; the host form's bundle is
  # opened through its mount, whose host path is the mount's
  # own value, so that entry names the mount variable rather
  # than the enclave path (allowed_files are matched against
  # host paths).
  "file:/app/proof-bundle.json",
{% if proof_bundle_mount %}
  "file:{{ proof_bundle_mount }}",
{% else %}
  "file:/proof-bundle.json",
{% endif %}
{% endif %}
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

# The CA root bundle mounted above is deliberately not in
# allowed_files: it is in the generated trusted_files, with
# its hash, because it decides which certificate authorities
# the node's TLS verification of the collateral and JWKS
# endpoints trusts. A bundle the host could replace without
# changing the measurement would let the host substitute the
# node's verification results, so the bundle is part of the
# measured set and any change to it changes the measurement.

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

write_gen_trusted() {
  cat > "$1" <<'RATLS_EOF_GEN_TRUSTED'
#!/usr/bin/env python3
# gen-trusted-files.py -- compute the exact sgx.trusted_files set
# for the combined node image and print it as manifest entries,
# one `"file:<path>",` line per file, on stdout.
#
# The set is, by the deployment's protected-set rule, exactly
# the files the delivered runtime depends on, and nothing else:
#   * the programs the node actually runs: the entrypoint the
#     manifest names, and the shared libraries packaged with it
#     (the business library and any dependency libraries packaged
#     next to it, which the host loads by full path). Programs
#     that are built but never executed or loaded by the
#     delivered node are not in the image and not in the set.
#   * the full transitive DT_NEEDED closure of those programs,
#     with each needed library resolved the way the enclave's
#     own loader resolves it, and only the resolved copy
#     included: the runtime's dynamic linker carries exactly
#     one compiled-in default directory, its own Gramine
#     runtime directory, so a needed library is the copy in
#     that directory (a library packaged in the app directory
#     is already a root, loaded by path, and satisfies the
#     name itself). Copies at other paths are never opened
#     and are not included; a name that resolves nowhere fails
#     the build, it does not widen the set.
#   * the ELF interpreter of each shipped executable, resolved
#     the way Gramine's LibOS resolves it: by basename in the
#     library paths, whose defaults are /lib (the Gramine
#     runtime directory) and then /lib64, first hit only (see
#     find_interp in the LibOS runtime linker),
#   * any extra files named with --extra, which exist only for
#     files the runtime is measured to open beyond the dependency
#     closure (each such addition is justified by a diagnostic
#     run, never by guesswork).
#   * the node's CA root bundle, named with --ca-bundle: the one
#     further file the runtime opens beyond the closure, read by
#     the node's TLS verification (the collateral fetch and the
#     JWKS fetch) through the Go system root pool. It is a trust
#     anchor, so it is measured like the programs themselves: a
#     bundle the host could swap would let the host substitute
#     the node's verification results. That the runtime opens it
#     was proven by a diagnostic run (inside the enclave the
#     root pool was empty and every certificate failed as an
#     unknown authority); a missing bundle fails the build,
#     naming the file.
#
# Paths are printed as image host paths, because the trusted-file
# check matches a file's host URI after mount translation; for
# the Gramine runtime directory (mounted at /lib in the enclave)
# the caller passes the image path of that directory.
#
# Usage:
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       --ca-bundle PATH [--extra PATH ...]
#
# Only the Python standard library is used, so the script runs in
# the packaging image, which carries python3 for Gramine's own
# tooling but no binutils.

import argparse
import os
import struct
import sys


def parse_elf(path):
    """Return (needed, interp): the DT_NEEDED names and the
    PT_INTERP string of a 64-bit little-endian ELF file, or
    (None, None) when the file is not one."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None, None
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None, None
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
    if dynamic is not None:
        dyn_off, dyn_size = dynamic
        strtab_addr = None
        needed_offs = []
        for j in range(dyn_size // 16):
            d_tag, d_val = struct.unpack_from("<qQ", data, dyn_off + j * 16)
            if d_tag == 0:  # DT_NULL
                break
            if d_tag == 1:  # DT_NEEDED
                needed_offs.append(d_val)
            elif d_tag == 5:  # DT_STRTAB
                strtab_addr = d_val
        if strtab_addr is not None:
            strtab_off = vaddr_to_offset(strtab_addr)
            if strtab_off is not None:
                for o in needed_offs:
                    end = data.index(b"\0", strtab_off + o)
                    needed.append(data[strtab_off + o:end].decode("utf-8", "replace"))
    return needed, interp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-dir", required=True,
                    help="image path of Gramine's runtime directory "
                         "(mounted at /lib in the enclave)")
    ap.add_argument("--app-dir", default="/app",
                    help="directory holding the shipped programs")
    ap.add_argument("--program", default="ratls-node",
                    help="the entrypoint program the manifest runs "
                         "(default: ratls-node); the only executable "
                         "root, alongside the shared libraries "
                         "packaged in the app directory")
    ap.add_argument("--extra", action="append", default=[],
                    help="extra file to trust (repeatable); only for "
                         "files a diagnostic run measured the "
                         "runtime opening beyond the closure")
    ap.add_argument("--ca-bundle", required=True,
                    help="the node's CA root bundle in the image "
                         "(the file the node's TLS verification "
                         "reads through the Go system root pool); "
                         "always part of the trusted set, and the "
                         "build fails when it is absent")
    args = ap.parse_args()

    app_dir = args.app_dir
    # The roots: the one entrypoint program the manifest runs,
    # and every shared library packaged in the app directory
    # (the business library and the dependency libraries the
    # packaging copies next to it, which the host loads by full
    # path). Any other file in the directory is not a root:
    # a program nothing executes or loads is not a runtime
    # dependency.
    roots = []
    program = os.path.join(app_dir, args.program)
    if os.path.isfile(program):
        roots.append(program)
    for name in sorted(os.listdir(app_dir)):
        path = os.path.join(app_dir, name)
        if not os.path.isfile(path):
            continue
        if name.endswith(".so") or ".so." in name:
            roots.append(path)
    if not roots:
        print("gen-trusted-files: no shipped programs found in %s" % app_dir,
              file=sys.stderr)
        return 1

    # Resolution follows the enclave's own loader, and only the
    # resolved copy is included. For a DT_NEEDED name, the
    # runtime's dynamic linker consults its one compiled-in
    # default directory, the Gramine runtime directory; a name
    # matching a library packaged in the app directory is
    # satisfied by that root (the host loads it by path before
    # the business library). For the ELF interpreter, Gramine's
    # LibOS searches by basename in /lib (the runtime directory)
    # and then /lib64. Directories are image host paths.
    interp_dirs = [args.runtime_dir, "/lib64"]

    trusted = set()       # paths as printed (image host paths)
    walked = set()        # realpaths whose DT_NEEDED were walked
    unresolved = []

    def add(path):
        trusted.add(path)
        real = os.path.realpath(path)
        if real != path:
            trusted.add(real)
        return real

    def resolve_needed(name):
        """The one file the enclave's loader opens for a
        DT_NEEDED name, or None when it resolves nowhere."""
        if "/" in name:
            return name if os.path.isfile(name) else None
        packaged = os.path.join(app_dir, name)
        if os.path.isfile(packaged):
            return packaged
        in_runtime = os.path.join(args.runtime_dir, name)
        if os.path.isfile(in_runtime):
            return in_runtime
        return None

    def resolve_interp(basename):
        """The one interpreter file Gramine's LibOS opens: the
        first hit of the basename in /lib, then /lib64."""
        for d in interp_dirs:
            cand = os.path.join(d, basename)
            if os.path.isfile(cand):
                return cand
        return None

    queue = list(roots)
    for path in roots:
        add(path)
    # The CA root bundle: trusted, but not an ELF root, so it
    # is added to the set without entering the closure walk.
    if not os.path.isfile(args.ca_bundle):
        print("gen-trusted-files: CA bundle %s does not exist; "
              "without it the node's TLS verification has no "
              "roots" % args.ca_bundle, file=sys.stderr)
        return 1
    add(args.ca_bundle)
    for extra in args.extra:
        if not os.path.isfile(extra):
            print("gen-trusted-files: --extra %s does not exist" % extra,
                  file=sys.stderr)
            return 1
        add(extra)
        queue.append(extra)

    while queue:
        path = queue.pop()
        real = os.path.realpath(path)
        if real in walked:
            continue
        walked.add(real)
        needed, interp = parse_elf(real)
        if needed is None:
            continue
        for name in needed:
            hit = resolve_needed(name)
            if hit is None:
                unresolved.append((name, path))
                continue
            add(hit)
            queue.append(hit)
        if interp:
            hit = resolve_interp(os.path.basename(interp))
            if hit is None:
                unresolved.append((interp, path))
                continue
            add(hit)
            queue.append(hit)

    if unresolved:
        for name, requirer in unresolved:
            print("gen-trusted-files: %s required by %s cannot be "
                  "resolved to any file in this image" % (name, requirer),
                  file=sys.stderr)
        return 1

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


if __name__ == "__main__":
    sys.exit(main())
RATLS_EOF_GEN_TRUSTED
}

write_proof_bundle() {
  cat > "$1" <<'RATLS_EOF_PROOF_BUNDLE'
#!/usr/bin/env python3
"""Generate the proof bundle of a proof-carrying deployment.

This is the generator the packaging paths run: the two
container builds' artifacts stages, and the two host
single-file entries (which carry this file as an embedded
part). The Go generator (tools/proof-bundle, over
internal/proofbundle) implements the same definitions for
the Go-side flows and tests; a conformance test keeps the
two producing identical bytes.

Modes:

  corehash   print the bundle core hash for the given
             packaging inputs: the SHA-256 of the canonical
             core form (the bundle object without its
             measurement and signature). A finalize computes
             it before the manifest is rendered and passes
             it to the render, so the signed manifest binds
             it.
  sign       write the finished bundle: the core inputs
             plus the measurement the finalize's signing
             produced, signed with the enclave signing key.
  evidence   print the capability evidence extracted from
             the named artifacts, as JSON.
  verify     verify a written bundle's signature under its
             carried signer key; prints OK.

Canonical JSON, the form every hash and signature here is
computed over: object keys sorted, no whitespace, arrays in
order, strings minimally escaped, non-ASCII as raw UTF-8,
integer numbers only. A string carrying a control character
cannot be canonicalised; the generator refuses it.
"""

import argparse
import base64
import hashlib
import json
import sys

EGRESS_PRIMITIVES = {"socket", "connect", "sendto", "sendmsg", "sendmmsg"}

FORMS = {
    "first": ("RatlsPluginStart", "github.com/rqlite/rqlite/v10/pluginapi"),
    "second": ("RatlsInit", "github.com/rqlite/rqlite/v10/initapi"),
}


def fail(msg):
    raise SystemExit(f"proof-bundle: {msg}")


def check_text(s, what):
    if not isinstance(s, str):
        fail(f"{what} is not a string")
    for ch in s:
        if ord(ch) < 0x20:
            fail(f"{what} carries a control character; canonical JSON refuses it")


def canonical(obj):
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                check_text(k, "a key")
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str):
            check_text(o, "a string")
        elif isinstance(o, float):
            fail("canonical JSON carries integers only")
    walk(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def load_spec(path):
    raw = open(path, "rb").read()
    # The host single-file forms install this file from a
    # heredoc, which terminates its last line: an installed
    # copy carries exactly one trailing newline the published
    # canonical bytes do not have. That one byte is a fact of
    # the installation channel, not of the spec; the spec
    # bytes are the canonical bytes without it, and the hash
    # is taken over those.
    if raw.endswith(b"\n") and not raw.endswith(b"\n\n"):
        raw = raw[:-1]
    try:
        obj = json.loads(raw)
    except Exception as e:
        fail(f"parse the spec {path}: {e}")
    if canonical(obj) != raw:
        fail(f"the spec {path} is not in canonical form; package the published canonical bytes")
    return obj, hashlib.sha256(raw).hexdigest()


def load_declassification(text):
    if text is None or text.strip() == "":
        return []
    try:
        obj = json.loads(text)
    except Exception as e:
        fail(f"parse the declassification declaration: {e}")
    if not isinstance(obj, list):
        fail("the declassification declaration is not a JSON array")
    out = []
    for entry in obj:
        if not isinstance(entry, dict) or set(entry) != {"data", "recipient", "trigger"}:
            fail("a declassification entry states exactly three fields: data, recipient, trigger")
        for field in ("data", "recipient", "trigger"):
            check_text(entry[field], f"declassification entry {field}")
            if entry[field] == "":
                fail(f"a declassification entry carries an empty {field}; an entry states what data, to whom, and on what trigger")
        out.append({"data": entry["data"], "recipient": entry["recipient"],
                    "trigger": entry["trigger"]})
    return out


def extract_evidence(path, entry_symbol, contract_pkg):
    from elftools.elf.elffile import ELFFile
    import os
    try:
        f = ELFFile(open(path, "rb"))
    except Exception as e:
        fail(f"inspect the business artifact {path}: {e}")
    ev = {"artifact": os.path.basename(path), "contractLinked": False,
          "egressPrimitives": [], "entryExported": False, "undefinedSymbols": []}
    undefined = set()
    dynsym = f.get_section_by_name(".dynsym")
    if dynsym is not None:
        for s in dynsym.iter_symbols():
            if not s.name:
                continue
            if s["st_shndx"] == "SHN_UNDEF":
                undefined.add(s.name)
            elif s.name == entry_symbol or s.name.endswith("." + entry_symbol):
                ev["entryExported"] = True
    symtab = f.get_section_by_name(".symtab")
    if symtab is not None:
        for s in symtab.iter_symbols():
            if not s.name:
                continue
            if s.name == entry_symbol or s.name.endswith("." + entry_symbol):
                ev["entryExported"] = True
            if s.name == "go:link.pkghash." + contract_pkg:
                ev["contractLinked"] = True
    ev["undefinedSymbols"] = sorted(undefined)
    ev["egressPrimitives"] = sorted(undefined & EGRESS_PRIMITIVES)
    return ev


def cross_check(evidence, declass):
    shown = [f"{ev['artifact']} imports {p}" for ev in evidence for p in ev["egressPrimitives"]]
    if shown and not declass:
        fail("the packaging declares no declassification entry, but the capability "
             "evidence shows direct network egress in the business artifact "
             f"({'; '.join(shown)}): declare the egress in the packaging "
             "configuration, or remove it from the artifact")


def load_key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        return load_pem_private_key(open(path, "rb").read(), password=None)
    except Exception as e:
        fail(f"read the enclave signing key {path}: {e}")


def public_der_b64(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return base64.b64encode(
        key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    ).decode()


def build_core(args):
    spec, spec_hash = load_spec(args.spec)
    declass = load_declassification(args.declassification)
    entry_symbol, contract_pkg = FORMS[args.form]
    evidence = [extract_evidence(p, entry_symbol, contract_pkg) for p in args.artifact]
    cross_check(evidence, declass)
    key = load_key(args.signer_key)
    core = {
        "businessProofHash": args.business_proof_sha256 or "",
        "capabilityEvidence": evidence,
        "declassification": declass,
        "form": args.form,
        "framework": {"commit": args.framework_commit or ""},
        "mechanism": args.mechanism or "",
        "signerPublicKey": public_der_b64(key),
        "specHash": spec_hash,
        "specId": spec["specId"],
        "specVersion": spec["specVersion"],
    }
    return core, key


def main():
    ap = argparse.ArgumentParser(prog="proof-bundle.py")
    ap.add_argument("mode", choices=["corehash", "sign", "evidence", "verify"])
    ap.add_argument("--spec")
    ap.add_argument("--declassification", default="")
    ap.add_argument("--artifact", action="append", default=[])
    ap.add_argument("--form", choices=["first", "second"])
    ap.add_argument("--mechanism", default="")
    ap.add_argument("--framework-commit", default="")
    ap.add_argument("--business-proof-sha256", default="")
    ap.add_argument("--signer-key")
    ap.add_argument("--measurement")
    ap.add_argument("--bundle")
    ap.add_argument("--out")
    args = ap.parse_args()

    if args.mode == "evidence":
        if not args.form or not args.artifact:
            fail("evidence mode needs --form and at least one --artifact")
        entry_symbol, contract_pkg = FORMS[args.form]
        out = [extract_evidence(p, entry_symbol, contract_pkg) for p in args.artifact]
        print(json.dumps(out, indent=2, sort_keys=True))
        return

    if args.mode == "verify":
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        raw = open(args.bundle, "rb").read()
        try:
            obj = json.loads(raw)
        except Exception as e:
            fail(f"parse the bundle: {e}")
        if canonical(obj) != raw:
            fail("the bundle is not in canonical form")
        sig = base64.b64decode(obj.pop("signature"))
        pub = load_der_public_key(base64.b64decode(obj["signerPublicKey"]))
        try:
            pub.verify(sig, canonical(obj), padding.PKCS1v15(), hashes.SHA256())
        except Exception:
            fail("the bundle's signature does not verify under its signer key")
        print("OK")
        return

    if not args.spec or not args.form or not args.artifact or not args.signer_key:
        fail(f"{args.mode} mode needs --spec, --form, --signer-key and at least one --artifact")
    core, key = build_core(args)

    if args.mode == "corehash":
        print(hashlib.sha256(canonical(core)).hexdigest())
        return

    # sign mode
    from cryptography.hazmat.primitives.asymmetric import padding, utils
    from cryptography.hazmat.primitives import hashes
    if not args.measurement or not args.out:
        fail("sign mode needs --measurement and --out")
    bundle = dict(core)
    bundle["measurement"] = args.measurement
    digest = hashlib.sha256(canonical(bundle)).digest()
    sig = key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    bundle["signature"] = base64.b64encode(sig).decode()
    with open(args.out, "wb") as fh:
        fh.write(canonical(bundle))
    print(f"proof-bundle: wrote {args.out}")


if __name__ == "__main__":
    main()
RATLS_EOF_PROOF_BUNDLE
}

write_spec() {
  cat > "$1" <<'RATLS_EOF_SPEC'
{"classes":[{"id":"user-bound","recipients":"the one user it belongs to; data about several users belongs to all of them together and may go to no single one of them","statement":"Data that belongs to a user may go back to that user and to no one else. Data that belongs to several users at once may go to none of them on its own; it can only go out under an exception listed for it."},{"id":"framework-common-secret","recipients":"no one","statement":"Some things belong to the framework itself and to no user: its own keys, and the small state a node keeps to know who it is and what it last agreed to run. They are given to no one and they never leave the node they belong to. Only things made with them may go out, and each thing made with them is judged on its own: a public document anyone may read is public, and a token signed for one identity belongs to that identity and is delivered only into that identity's hands."},{"id":"public","recipients":"anyone","statement":"Some things are public: documents published for anyone to read, what is written on the public chain for anyone to read, and this document itself. They may go to anyone."},{"id":"business-own","recipients":"the business itself","statement":"The business's own settings and its own keys belong to the business. What happens to them is the business's own affair. This document governs user data and the framework's own things."},{"id":"sealed-user-data","recipients":"The store that holds it, as unreadable bytes, while the key stays inside or is made from the owner's own password. If anyone outside holds the key, that holder is a recipient like any other, and the sending must be a declared exception.","statement":"Your things can be stored outside in sealed form. The key that opens them is not outside, so the copy outside can be read by nobody. What comes back is still yours."}],"clauses":[{"id":"first-principle","statement":"Things are never just given out. Whatever goes out goes through one of the exits written down here, and whatever goes through a written-down exit is within the rules. Outside the written-down exits there is nothing: a leak is a flow that goes any other way."},{"id":"whose-data","statement":"Whose data something is does not depend on what is written in it. It depends on where it came from: who it was made for, and in whose hands it was made."},{"id":"three-origins","statement":"Data counts as yours in three ways: what you hand over while you are signed in; what the service works out about you or makes for you while it serves you, such as a result it computes, or an address or a credential it makes for you; and what the framework itself makes for you while it serves you, such as your session record and the tokens it signs for you."},{"id":"produced-for-you","statement":"Data produced for you counts as your data too."},{"id":"made-secrets","statement":"A secret made for you, like a new key or a recovery phrase, counts as yours from the moment it is made. What decides whose it is is not the secret itself: it is whose work was being done when it was made, and where it is kept afterwards. When the framework itself makes it, as it does when it signs a token, the framework writes down that it is yours, and it only ever comes out into your own flow, or by a handle you hold."},{"id":"made-secrets-presumption","statement":"When business code makes a secret while working for you, it counts as yours because the work was yours. That counting is a presumption, not something anyone checked: what business code passes from hand to hand inside its own memory cannot be seen from outside."},{"id":"scope","statement":"Everything the service does for the business, it does while serving one signed-in user at a time. Anything made during that work counts as that user's data. Records the framework keeps count as the data of the user they were made for."},{"id":"sign-in-first","statement":"You count as you only once you have signed in successfully. Before that there is no you for the service to send anything to, and nothing of yours is sent anywhere."},{"id":"marks-stick","statement":"Once data counts as yours, it stays yours. It is kept as yours while it is stored, and if it is picked up later while serving someone else, it still counts as yours, not as theirs."},{"id":"shared-data","statement":"Data made from several users' data at once counts as all of theirs together. It may not be sent to any one of them, and it may go out only under an exception listed for it."},{"id":"sealed-storage","statement":"A sealed copy of your data may be stored outside. That sending is a real way out and is always counted, never invisible. What decides whether it counts as giving your data away is who holds the key that opens it: while the key stays inside, or is made from your own password, the outside store holds bytes it cannot read, and nothing has been given away. If the store, or anyone else outside, holds the key, it counts as given to them, and it must be listed as an exception."},{"id":"sealed-binding","statement":"Sealing changes a thing's shape, not its owner. The stored copy carries whose it is as part of what the seal checks: a swapped copy, or one carrying the wrong name, will not open. When the right copy opens, what is inside is yours again, exactly as it was before it left."},{"id":"sealed-disposition","statement":"What comes back can be sent to you, or used only inside, or both, and each way is judged on its own. Sending it to you is the ordinary case. Using it inside is not a sending at all, and what that use makes counts by its own content, not by the standing of the secret that was used: a signature made with a key counts by the message it signs, and opening a sealed copy inside gives back the thing itself, with its own standing. Anything sent on to someone else is judged by the exception rules."},{"id":"exits","statement":"There are six ways anything can leave: replies to the user being served, the deployment's own store, the business's files, requests to outside services (first form only), sealed copies sent to an outside store (first form only), and signed tokens. There is no seventh way."},{"id":"owner-only","statement":"Your data only ever comes back to you. It is never sent to anyone else, except for the exceptions listed below."},{"id":"exceptions-are-all","statement":"The exceptions listed for a deployment are the whole list. Anything not listed there does not happen."},{"id":"framework-keys","statement":"The framework's own keys are given to no one. Only what is made with a key may go out, and what is made with it belongs to the person it was made for."},{"id":"premise-session","statement":"All of this holds while your sign-in and your session stay yours. If someone else gets hold of your session, the service cannot tell them apart from you."},{"id":"premise-signature","statement":"One thing this spec takes as given, alongside the workings of login and sessions: a signature does not give away the key that made it. What is signed can be checked by anyone, and the key stays secret."},{"id":"premise-patterns","statement":"Whoever runs the machine this runs on can see when it is used, how often, and how much data moves. This document promises things about the data itself, not about those patterns."}],"declassification":{"fields":["data","recipient","trigger"],"statement":"An exception says three things, in plain words: what data goes out, who it goes to, and what you do that makes it go. A deployment with no exceptions has an empty list, and an empty list means nothing of yours is sent to anyone else."},"egress":[{"forms":["first","second"],"id":"client-reply","recipients":"the signed-in user being served","statement":"The reply to the person being served goes to that person. A reply may carry that person's own data back to them."},{"forms":["first","second"],"id":"node-store","recipients":"the deployment itself, inside the boundary","statement":"The service's own store sits inside the boundary, on the deployment's own nodes. Writing there is not sending out, and what is written keeps the name of the user it belongs to."},{"forms":["first","second"],"id":"business-files","recipients":"the deployment itself, inside the boundary","statement":"The files the service keeps for the business sit inside the boundary, in the deployment's own data area. Writing there is not sending out."},{"forms":["first"],"id":"outbound-requests","recipients":"the outside service the business logic names","statement":"In the first form the service can make requests to outside services. This is the one way a user's data could reach someone else, and it may carry a user's data only under an exception listed for this deployment."},{"forms":["first","second"],"id":"signed-tokens","recipients":"the business logic, in the flow of the identity the token was issued for","statement":"The framework signs tokens and hands them to the business logic. A token counts as the data of the identity it was issued for, and it is handed over only in that identity's flow."},{"forms":["first"],"id":"sealed-storage","recipients":"The outside store the business logic names, holding bytes it cannot read while the key stays inside. If the store holds the key, the store is a real recipient, and the sending must be a declared exception.","statement":"Sealed copies sent to an outside store: your data may be kept outside in sealed form and fetched back for use. The key that opens it is not outside. Each such sending is declared with where it is stored, who holds the key, how its record says whose it is, and how it is fetched back."}],"frameworkStores":[{"class":"user-bound","name":"session records","statement":"Each record was made for one signed-in user and counts as that user's data."},{"class":"framework-common-secret","name":"the issuer signing key state","statement":"The key the node signs its tokens with, kept as shared state of the deployment's nodes. The key itself never goes out. The public document that goes with it is public, and each token it signs belongs to the identity it was signed for."},{"class":"framework-common-secret","name":"the node identity key","statement":"The key one node proves itself with to the other nodes. It is kept in memory only and never goes out."},{"class":"framework-common-secret","name":"the node identity file and the configuration cache","statement":"What a node keeps in its own data area to know who it is and what it last agreed to run. It stays on that node."},{"class":"public","name":"configuration read from the contract","statement":"Read from the public chain, where anyone can read the same."}],"generatedSecrets":{"forms":[{"determination":"determined","form":"framework-capability","statement":"When the framework itself makes a secret for you, as it does when it signs a token, the framework writes down that it is yours, and it only ever comes out into your own flow, or by a handle you hold."},{"determination":"presumed","form":"business-code","statement":"When business code makes a secret while working for you, it counts as yours because the work was yours. That counting is a presumption, not something anyone checked: what business code passes from hand to hand inside its own memory cannot be seen from outside."}],"rule":"The class of a secret made on the spot is fixed by the scope of the event that made it and by the custody path of the product afterwards, never by the secret's bytes."},"sealedStorage":{"binding":"The stored record carries its binding, the owner identity or the artifact id, as authenticated metadata: the seal uses the binding as AEAD additional data. A swapped or misattributed ciphertext fails to open, or fails the binding check on return. On opening, the plaintext resumes its original class. Sealing is a transformation, not a re-birth.","blindCustodian":"While the key is held only inside the enclave, or is derived from the owner's own credential, the store is a blind custodian: the transfer is not a disclosure and needs no exception entry.","declarationFields":["destination store","key holder class","binding metadata form","retrieval path"],"disclosure":"If the store operator or any other third party holds the key, the transfer is a disclosure and must appear in the deployment's exception list.","disposition":"After a sealed artifact is fetched back and opened, it may be sent to its owner, used inside the enclave, or both. The opened data resumes its class, and each disposition is judged by the ordinary rules: return to the owner is the normal recipient case; use in place is not an egress, and the products of an in-place use are classed by their own content, not by the used secret's class (a signature's class is the signed message's class; a decryption performed inside yields plaintext carrying the plaintext's own original class). Any leg toward a non-owner falls back to the exception rules.","keyHolderClasses":["enclave-only","owner-credential","store-operator","third-party"],"rule":"A sealed copy is classed by who holds the key that opens it, never by where the bytes sit.","statement":"Your things can be stored outside in sealed form and brought back when needed. The key that opens them is not outside, so the copy outside can be read by nobody, and what comes back is still yours. It can be sent to you, or used only inside, or both. What a use inside makes counts by its own content, not by the key's standing."},"specId":"ratls-universal-data-handling","specVersion":"1"}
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
