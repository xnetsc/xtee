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
#     the entry program; lib/node.manifest.template,
#     lib/program.manifest.template and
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
#   run        run one arbitrary program in an enclave under
#              the same supervisor: run /path/to/program
#              [args...]. The program's dependency closure is
#              the directory it sits in (the program and the
#              files staged alongside it); the entry mirrors
#              that directory into its program run location,
#              enumerates it into the rendered program
#              manifest's trusted files, sets the manifest's
#              entrypoint to the program and its argv to the
#              program plus the given arguments, signs with
#              the same operator key the node flow signs with,
#              and supervises the enclave exactly as it
#              supervises the node's (stop, status and the
#              boot autostart apply unchanged; rollback does
#              not apply to a program target). The launch
#              records the program's exit code: a program
#              that exits 0 has completed and is left
#              completed, a program that exits nonzero is
#              relaunched, as a failed node is. The program
#              manifest also carries the default allow set
#              (RUN_DEFAULT_ALLOWED below): the resolver and
#              clock files, readable but not measured, so the
#              program's name resolution works out of the
#              box. The CA root bundle is not in that set: it
#              is the trust root, so it is rendered into the
#              trusted files instead (see
#              render_and_sign_run).
#              A run makes the program the entry's target,
#              taking over from whatever ran before; a later
#              start makes the node the target again.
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
PROG_TEMPLATE=${RATLS_HOST_PROG_TEMPLATE:-$LIB_DIR/program.manifest.template}
if [ -f "$LIB_DIR/gen-trusted-files.py" ]; then
  GEN_TRUSTED=$LIB_DIR/gen-trusted-files.py
elif [ -f "$SELF_DIR/../../docker/gen-trusted-files.py" ]; then
  GEN_TRUSTED=$SELF_DIR/../../docker/gen-trusted-files.py
else
  GEN_TRUSTED=$LIB_DIR/gen-trusted-files.py
fi

CONFIG_FILE=${RATLS_HOST_CONFIG:-/etc/ratls-host/config.env}
# Call-time values win over the configuration file for the
# deployment set: the deployment system passes the bootstrap
# configuration with the start command (in its environment),
# and the file is the host's standing default for whatever a
# call does not carry. Snapshot the call's values first, read
# the file, then put the call's values back.
CALLTIME_KEYS="REGISTRY_RPC CONTRACT_ADDR CHAIN_ID NODES RATLS_RAFT_ADV GOOGLE_IDS APPLE_IDS GOOGLE_JWKS_URL APPLE_JWKS_URL DEMO_IDS DEMO_JWKS_URL DEMO_ISSUER TCB_POLICY COLLATERAL_URL PCCS_URL NTP_SERVERS PLUGIN_SHA256 RATLS_HOST_PLUGIN_MECHANISM"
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
PROG_LOG=$RUN_DIR/program.log
F_PROG_EXIT=$RUN_DIR/program.exit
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

# The run target's records: which kind of target the
# supervisor serves (absent: the node; "run": a program named
# by the run records), the staged closure's directory, the
# main program's name inside it, and its arguments, one per
# line (the arguments file is written and read verbatim,
# never through read_rec: arguments may contain spaces).
F_MODE=$STATE_DIR/target.mode
F_RUN_SRC=$STATE_DIR/run.source
F_RUN_MAIN=$STATE_DIR/run.main
F_RUN_ARGS=$STATE_DIR/run.args
PROG_DIR=$STATE_DIR/program

# The run verb's default allow set: the resolver and clock
# files an arbitrary program needs for working DNS, rendered
# into the program manifest's sgx.allowed_files verbatim
# (see render_and_sign_run). These files only steer
# connections and the clock; they never decide whom to
# trust, and a forged answer they produce still has to
# present a certificate chaining to the pinned CA bundle, so
# they are readable inside the enclave but never measured.
# The CA root bundle is deliberately absent: it is the trust
# root, and a bundle the host could swap would let a fake
# site pass, so it goes into the trusted files instead (see
# render_and_sign_run). A directory entry ends in a slash
# and covers the whole directory.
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
  # The node's pristine local CA bundle is staged into the
  # payload under its renamed name: the manifest carries it in
  # trusted files at /app/ca-bundle.local.pem, a path no TLS
  # library searches (the system CA location inside the
  # enclave serves the merged bundle from the encrypted CA
  # directory instead; see the manifest template's CA layout
  # note). The host's bundle file itself never enters the
  # enclave under its own path.
  cp -f "$CA_BUNDLE" "$APP_DIR/ca-bundle.local.pem" || {
    log "error: staging the local CA bundle into the payload as ca-bundle.local.pem failed"
    return 1
  }
  trusted=$(python3 "$GEN_TRUSTED" --runtime-dir "$rt" --app-dir "$APP_DIR" --ca-bundle "$APP_DIR/ca-bundle.local.pem") || {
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
  log "rendered and signed the manifest for the payload in $APP_DIR (measurement $(measurement_of "$RUN_DIR/node.sig"))"
}

toml_str() {
  # toml_str <string>: print the string as a TOML basic
  # string (quoted and escaped), for the rendered argv
  # array. JSON string escaping is a subset of TOML's.
  python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$1"
}

# ---------------------------------------------------------------------------
# Render and sign for the run verb's program target. The
# manifest is rendered from the installed program template
# against the closure as mirrored in the program run
# location: the entrypoint is the main program, the argv is
# the program plus the recorded arguments, and the trusted
# files are the closure's full dependency closure as the
# trusted-file generator computes it, with every regular
# file of the closure added (a library the program opens by
# path is covered even when nothing links it). The launch's
# CA root bundle joins the trusted files through the same
# generator flag the node flow uses: the closure's own
# bundle when it stages one (a ca-certificates.crt at its
# root), else the host's ($CA_BUNDLE); the entry copies the
# chosen bundle to the run directory's bundle file, the
# template mounts that file at the standard path
# /etc/ssl/certs/ca-certificates.crt, and the generator
# hashes it into the trusted set, so the trust root is
# pinned per launch and a bundle swapped after signing
# fails the enclave's hash check. Signing is the
# deployment's existing channel: the same operator key
# ($SIGN_KEY, from the same configuration) the node flow
# signs with. The rendered and signed files live beside the
# node's in the state run directory, under the program name.
# ---------------------------------------------------------------------------
render_and_sign_run() {
  local rt trusted extra argv allowed entrypoint f rel rp a args_line bundle
  [ -e /dev/sgx_enclave ] || { log "error: /dev/sgx_enclave is not present; this entry runs programs on SGX hardware only"; return 1; }
  [ -f "$PROG_DIR/$RUN_MAIN" ] || { log "error: $PROG_DIR/$RUN_MAIN is missing; the staged closure must hold the main program $RUN_MAIN"; return 1; }
  [ -r "$SIGN_KEY" ] || { log "error: the signing key $SIGN_KEY is not readable; ratls-node-host.sh installs one, or point SIGN_KEY at the operator key"; return 1; }
  [ -f "$PROG_TEMPLATE" ] || { log "error: the program manifest template $PROG_TEMPLATE is missing; run deploy/host/ratls-node-host.sh to install the environment"; return 1; }
  [ -f "$GEN_TRUSTED" ] || { log "error: the trusted-file generator $GEN_TRUSTED is missing; run deploy/host/ratls-node-host.sh to install the environment"; return 1; }
  if [ -f "$PROG_DIR/ca-certificates.crt" ]; then
    bundle=$PROG_DIR/ca-certificates.crt
  elif [ -f "$CA_BUNDLE" ]; then
    bundle=$CA_BUNDLE
  else
    log "error: no CA root bundle for the launch: the closure stages none ($PROG_DIR/ca-certificates.crt) and the host bundle $CA_BUNDLE is missing; install the ca-certificates package or stage a bundle at the closure's root"
    return 1
  fi
  mkdir -p "$RUN_DIR"
  cp -f "$bundle" "$RUN_DIR/ca-certificates.crt" || {
    log "error: copying the CA root bundle $bundle into the run directory failed"
    return 1
  }
  rt=$(runtime_dir) || { log "error: no Gramine runtime directory found under /usr; run deploy/host/ratls-node-host.sh to install the patched Gramine"; return 1; }
  trusted=$(python3 "$GEN_TRUSTED" --runtime-dir "$rt" --app-dir "$PROG_DIR" --program "$RUN_MAIN" --ca-bundle "$RUN_DIR/ca-certificates.crt") || {
    log "error: computing the trusted files for the closure in $PROG_DIR failed (see above)"
    return 1
  }
  extra=$( ( cd "$PROG_DIR" && find . \( -type f -o -type l \) -print0 | LC_ALL=C sort -z | \
    while IFS= read -r -d '' f; do
      rel=${f#./}
      printf '"file:%s",\n' "$PROG_DIR/$rel"
      rp=$(readlink -f "$PROG_DIR/$rel" 2>/dev/null || true)
      case "$rp" in
        "$PROG_DIR"/*) [ "$rp" != "$PROG_DIR/$rel" ] && printf '"file:%s",\n' "$rp" ;;
      esac
    done ) )
  trusted=$(printf '%s\n%s\n' "$trusted" "$extra" | sed '/^$/d' | LC_ALL=C sort -u)
  entrypoint="/app/$RUN_MAIN"
  argv=$(toml_str "$entrypoint")
  args_line=""
  if [ -f "$F_RUN_ARGS" ]; then
    while IFS= read -r a; do
      argv="$argv, $(toml_str "$a")"
      args_line="${args_line:+$args_line }$a"
    done < "$F_RUN_ARGS"
  fi
  allowed=$(for f in "${RUN_DEFAULT_ALLOWED[@]}"; do printf '"file:%s",\n' "$f"; done)
  mkdir -p "$RUN_DIR"
  gramine-manifest \
    -Dentrypoint="$entrypoint" \
    -Dargv="$argv" \
    -Dapp_dir="$PROG_DIR" \
    -Dbundle_file="$RUN_DIR/ca-certificates.crt" \
    -Darch_libdir="$ARCH_LIBDIR" \
    -Dtrusted_files="$trusted" \
    -Dallowed_files="$allowed" \
    "$PROG_TEMPLATE" "$RUN_DIR/program.manifest" || {
    log "error: rendering the program manifest from $PROG_TEMPLATE failed (see above)"
    return 1
  }
  {
    printf 'TARGET=run\n'
    printf 'PROGRAM=%s\n' "$entrypoint"
    printf 'SOURCE=%s\n' "$RUN_SRC"
    printf 'ARGUMENTS=%s\n' "$args_line"
  } > "$F_CONFIG.tmp.$$" && mv -f "$F_CONFIG.tmp.$$" "$F_CONFIG"
  gramine-sgx-sign --manifest "$RUN_DIR/program.manifest" --key "$SIGN_KEY" \
    --output "$RUN_DIR/program.manifest.sgx" || {
    log "error: signing the rendered program manifest failed (see above)"
    return 1
  }
  log "rendered and signed the program manifest for $entrypoint (measurement $(measurement_of "$RUN_DIR/program.sig"))"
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
  mkdir -p "$DATA_DIR/db" "$DATA_DIR/ca" "$QCNL_DIR" "$RUN_DIR"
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

# start_enclave_run: the run target's enclave start, the
# same detached-session shape as the node's, for the signed
# program manifest. The node's configuration gates do not
# apply: the program carries its whole configuration in its
# rendered argv.
start_enclave_run() {
  local pid waited
  if [ ! -S /var/run/aesmd/aesm.socket ]; then
    log "error: /var/run/aesmd/aesm.socket is missing; the host AESM service is not running (ratls-node-host.sh enables it)"
    return 1
  fi
  mkdir -p "$RUN_DIR"
  rm -f "$F_PROG_EXIT"
  # The enclave gets its own session, like the node's, so
  # the recorded pid (the session's shell) names the whole
  # process group the stop path signals as a unit; the shell
  # stays alive exactly as long as gramine-sgx does and then
  # records the program's exit code in $F_PROG_EXIT, which is
  # how the supervisor tells a program that ran to completion
  # (exit 0, left completed) from one that failed (restarted,
  # as the node is).
  ( cd "$RUN_DIR" || exit 1
    exec setsid env PROG_LOG="$PROG_LOG" PROG_EXIT="$F_PROG_EXIT" \
      bash -c 'gramine-sgx program >>"$PROG_LOG" 2>&1; echo $? >"$PROG_EXIT"' ) &
  pid=$!
  write_rec "$F_ENC_PID" "$pid"
  write_rec "$F_ENC_START" "$(proc_start "$pid")"
  waited=0
  while [ "$waited" -lt "$START_SETTLE_SECONDS" ]; do
    if ! enclave_alive; then
      if [ "$(read_rec "$F_PROG_EXIT")" = "0" ]; then
        log "the program ran to completion during its first $START_SETTLE_SECONDS seconds (exit 0)"
        rm -f "$F_ENC_PID" "$F_ENC_START"
        return 0
      fi
      log "error: the program enclave exited during its first $START_SETTLE_SECONDS seconds; the last program log lines:"
      tail -n 20 "$PROG_LOG" >&2 2>/dev/null || true
      rm -f "$F_ENC_PID" "$F_ENC_START"
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "the program enclave is up (loader pid $pid)"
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

# ---------------------------------------------------------------------------
# One reconciliation pass for the run target: make the
# enclave match the staged closure the run records name.
# The hash decides, as for the node: the staged directory's
# content hash against the recorded one. A changed set is
# mirrored into the program run location and hash-verified
# before anything is touched; only then is the old enclave
# stopped and the new set rendered, signed and started.
# There is no snapshot and no rollback for a program target.
# ---------------------------------------------------------------------------
RUN_SRC=""
RUN_MAIN=""

ensure_cycle_run() {
  RUN_SRC=$(read_rec "$F_RUN_SRC")
  RUN_MAIN=$(read_rec "$F_RUN_MAIN")
  [ -n "$RUN_SRC" ] && [ -n "$RUN_MAIN" ] || {
    log "error: the run target records are incomplete (source '${RUN_SRC:-}', main '${RUN_MAIN:-}'); a run call writes them"
    return 1
  }
  local recorded current src_hash
  recorded=$(read_rec "$F_HASH")
  src_hash=$(drop_state "$RUN_SRC") || {
    log "error: the staged program set at $RUN_SRC is not usable (see above)"
    return 1
  }
  current=""
  if [ -d "$PROG_DIR" ]; then
    current=$(payload_hash "$PROG_DIR" 2>/dev/null || true)
  fi
  if enclave_alive; then
    if [ "$src_hash" = "$recorded" ] && [ "$current" = "$recorded" ]; then
      OWN_ENC_PID=$(read_rec "$F_ENC_PID")
      OWN_ENC_START=$(read_rec "$F_ENC_START")
      write_rec "$F_STARTED" "${SUP_TOKEN:-$(read_rec "$F_SUP_ID")}"
      return 0
    fi
    log "the staged program set changed (recorded ${recorded:-none}, staged $src_hash); replacing it"
    stop_enclave || return 1
  fi
  if [ "$(read_rec "$F_PROG_EXIT")" = "0" ] && [ "$src_hash" = "$recorded" ] \
     && [ -f "$RUN_DIR/program.manifest.sgx" ]; then
    # The recorded launch of this exact program set already
    # ran to completion (exit 0): a finished program is left
    # completed, not restarted. A nonzero exit falls through
    # and is relaunched, as a failed node is.
    write_rec "$F_STARTED" "${SUP_TOKEN:-$(read_rec "$F_SUP_ID")}"
    log "the program $RUN_MAIN already ran to completion (exit 0) from $RUN_SRC; leaving it completed"
    return 0
  fi
  if [ "$current" != "$src_hash" ]; then
    local tmp=$STATE_DIR/program.tmp.$$
    rm -rf "$tmp"
    mkdir -p "$tmp"
    copy_tree "$RUN_SRC" "$tmp" || {
      rm -rf "$tmp"
      log "error: mirroring the staged program set from $RUN_SRC failed; nothing was changed"
      return 1
    }
    if [ "$(payload_hash "$tmp")" != "$src_hash" ]; then
      rm -rf "$tmp"
      log "error: the mirrored program set does not hash to $src_hash; nothing was changed"
      return 1
    fi
    rm -rf "$PROG_DIR"
    mv "$tmp" "$PROG_DIR"
    render_and_sign_run || return 1
  elif [ ! -f "$RUN_DIR/program.manifest.sgx" ]; then
    render_and_sign_run || return 1
  fi
  start_enclave_run || return 1
  OWN_ENC_PID=$(read_rec "$F_ENC_PID")
  OWN_ENC_START=$(read_rec "$F_ENC_START")
  write_rec "$F_HASH" "$src_hash"
  write_rec "$F_MEAS" "$(measurement_of "$RUN_DIR/program.sig")"
  write_rec "$F_MEAS_TIME" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  write_rec "$F_STARTED" "${SUP_TOKEN:-$(read_rec "$F_SUP_ID")}"
  log "the program $RUN_MAIN is running from $RUN_SRC with hash $src_hash, measurement $(read_rec "$F_MEAS")"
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
TARGET_MODE=""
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
  TARGET_MODE=$(read_rec "$F_MODE")
  if [ "$TARGET_MODE" = "run" ]; then
    SOURCE_DIR=$(read_rec "$F_RUN_SRC")
  else
    TARGET_MODE=""
    SOURCE_DIR=$(resolve_source "$source")
  fi
  write_rec "$F_SOURCE" "$SOURCE_DIR"
  write_rec "$F_SUP_PID" "$$"
  write_rec "$F_SUP_ID" "$token"
  write_rec "$F_SUP_START" "$(proc_start "$$")"
  rm -f "$F_STARTED"
  if [ "$TARGET_MODE" = "run" ]; then
    log "supervisor $token running (pid $$), target run, source $SOURCE_DIR, program location $PROG_DIR, state $STATE_DIR"
  else
    log "supervisor $token running (pid $$), source $SOURCE_DIR, run location $APP_DIR, state $STATE_DIR"
  fi
  register_boot_autostart
  pccs_seed
  trap 'STOP=1' TERM INT
  while [ "$STOP" = "0" ]; do
    if [ "$(read_rec "$F_CLAIM")" != "$token" ]; then
      log "the claim record names a newer instance; this supervisor exits"
      break
    fi
    if [ "$TARGET_MODE" = "run" ]; then
      ensure_cycle_run || log "the reconciliation pass failed; retrying next cycle"
    else
      ensure_cycle || log "the reconciliation pass failed; retrying next cycle"
    fi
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
    if [ "$(read_rec "$F_MODE")" = "run" ] \
       && [ "$(read_rec "$F_STARTED")" = "$token" ] \
       && [ "$(read_rec "$F_PROG_EXIT")" = "0" ]; then
      # A program target that already ran to completion
      # (exit 0) is up in the only sense it will ever be:
      # the enclave is gone precisely because it finished.
      print_measurement_block
      log "the program ran to completion; measurement $(read_rec "$F_MEAS") (also recorded in $F_MEAS)"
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
  # A start makes the node the entry's target again: any
  # program target a run recorded is cleared here, before
  # anything launches (the takeover below stops the recorded
  # instance, of either kind, exactly as it does a node's).
  rm -f "$F_MODE" "$F_RUN_SRC" "$F_RUN_MAIN" "$F_RUN_ARGS" "$F_PROG_EXIT"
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
# run: make one arbitrary staged program the entry's target
# and start it under a supervisor, the node's takeover shape
# exactly: claim the state, stop the recorded instance (of
# either kind), launch the new supervisor, and return once
# the program is up, printing the measurement block. The
# identical target already running under a live supervisor
# is verified and left alone.
# ---------------------------------------------------------------------------
cmd_run() {
  # run <program> [args...]
  if [ $# -lt 1 ]; then
    log "error: run needs the main program's path: ratls-node-host run /path/to/program [args...]"
    exit 2
  fi
  local prog=$1
  shift
  [ -f "$prog" ] || die "run: $prog is not a file; stage the program and its dependency closure in one directory and name the program"
  [ -x "$prog" ] || die "run: $prog is not executable"
  local abs src main
  abs=$(readlink -f "$prog" 2>/dev/null) || die "run: cannot resolve $prog"
  src=$(dirname "$abs")
  main=$(basename "$abs")
  mkdir -p "$STATE_DIR" "$RUN_DIR"
  local args_tmp=$STATE_DIR/run.args.new.$$
  if [ $# -gt 0 ]; then
    printf '%s\n' "$@" > "$args_tmp"
  else
    : > "$args_tmp"
  fi
  if [ "$(read_rec "$F_MODE")" = "run" ] && supervisor_alive && enclave_alive \
     && [ "$(read_rec "$F_RUN_SRC")" = "$src" ] && [ "$(read_rec "$F_RUN_MAIN")" = "$main" ] \
     && cmp -s "$args_tmp" "$F_RUN_ARGS" 2>/dev/null; then
    rm -f "$args_tmp"
    print_measurement_block
    log "the program $main from $src is already running under supervisor $(read_rec "$F_SUP_PID"); verified, nothing to do"
    return 0
  fi
  mv -f "$args_tmp" "$F_RUN_ARGS"
  write_rec "$F_MODE" "run"
  write_rec "$F_RUN_SRC" "$src"
  write_rec "$F_RUN_MAIN" "$main"
  # An explicit run call always relaunches: drop the
  # previous launch's exit record and rendered program
  # manifest, so the supervisor re-renders and re-signs with
  # this call's arguments even when the closure is unchanged.
  rm -f "$F_PROG_EXIT" "$RUN_DIR/program.manifest" \
    "$RUN_DIR/program.manifest.sgx" "$RUN_DIR/program.sig" \
    "$RUN_DIR/program.pagelist"
  local token old_sup old_enc
  token=$(new_token)
  old_sup=$(read_rec "$F_SUP_PID")
  old_enc=$(read_rec "$F_ENC_PID")
  if supervisor_alive || enclave_alive; then
    log "a recorded instance is alive (supervisor ${old_sup:-none}, enclave ${old_enc:-none}); this launch takes over"
  fi
  write_rec "$F_CLAIM" "$token"
  stop_recorded_instance || \
    die "the previous instance (supervisor ${old_sup:-none}, enclave ${old_enc:-none}) did not exit; refusing to start a second instance"
  setsid nohup "$SELF_PATH" supervise --token "$token" >> "$SUP_LOG" 2>&1 < /dev/null &
  local sup_launcher=$!
  log "supervisor $token launched (launcher pid $sup_launcher) for the program $main from $src; waiting for it to come up"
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
  if [ "$(read_rec "$F_MODE")" = "run" ]; then
    local before_run
    before_run=$(read_rec "$F_ENC_PID")
    if ensure_cycle_run; then
      if [ "$(read_rec "$F_ENC_PID")" != "$before_run" ] || [ -n "$before_run" ]; then
        print_measurement_block
      fi
      return 0
    fi
    return 1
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
  if [ "$(read_rec "$F_MODE")" = "run" ]; then
    die "the current target is a program run; rollback restores node payload snapshots and does not apply to it (stop, then start the node payload)"
  fi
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
  local sup enc h recorded mode
  sup=$(read_rec "$F_SUP_PID")
  enc=$(read_rec "$F_ENC_PID")
  recorded=$(read_rec "$F_HASH")
  mode=$(read_rec "$F_MODE")
  if [ "$mode" = "run" ]; then
    h=$(payload_hash "$PROG_DIR" 2>/dev/null || echo unavailable)
    printf 'target:        run (program %s, staged at %s)\n' "$(read_rec "$F_RUN_MAIN")" "$(read_rec "$F_RUN_SRC")"
    printf 'run location:  %s (resolved: %s)\n' "$PROG_DIR" "$(readlink -f "$PROG_DIR" 2>/dev/null || echo missing)"
  else
    h=$(payload_hash 2>/dev/null || echo unavailable)
    printf 'run location:  %s (resolved: %s)\n' "$APP_DIR" "$(readlink -f "$APP_DIR" 2>/dev/null || echo missing)"
  fi
  printf 'source dir:    %s\n' "$(read_rec "$F_SOURCE")"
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
  if [ "$mode" = "run" ] && [ -f "$F_PROG_EXIT" ]; then
    printf 'program exit:  code %s (recorded in %s)\n' "$(read_rec "$F_PROG_EXIT")" "$F_PROG_EXIT"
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
  run        run one staged program in an enclave under the
             supervisor: run /path/to/program [args...].
             The program's directory is its dependency
             closure (the program and the files staged
             alongside it); the entry renders a program
             manifest with that directory's files as the
             trusted set, the program as the entrypoint and
             the given arguments as its argv, signs it with
             the host's operator key, and prints the
             measurement block like start. The manifest
             carries a default allow set of resolver and
             clock files (/etc/resolv.conf, /etc/hosts,
             /etc/nsswitch.conf, /etc/localtime), readable
             and not measured, so name resolution works out
             of the box; the launch's CA root bundle is
             rendered into the trusted files instead, pinned
             per launch, so TLS verification inside the
             enclave chains to a measured trust root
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
    run) shift; cmd_run "$@" ;;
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
#   - the node's TLS root set has two halves with two different
#     protections (see the CA layout note at the end of this
#     file): the pristine local bundle ships in trusted_files
#     under a renamed path no TLS library searches, measured
#     like the program files; the system CA directory
#     (/etc/ssl/certs) is a dedicated directory on the
#     encrypted data volume, mounted over the image's own CA
#     directory, holding the merged bundle the framework
#     writes there (the local roots plus the contract's
#     adopted bundle). What a program reading the standard CA
#     path sees is that merged bundle, never the image's real
#     CA directory,
#   - the writable paths are /data, an encrypted mount holding
#     the database data (in /data/db, which also holds the node's
#     one configuration cache file and the database Unix socket),
#     sealed with the MRENCLAVE key, and the CA directory above,
#     a second encrypted mount backed inside the same volume,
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
# enclave's loader resolves it, and the deployment's
# pristine local CA bundle under its renamed path, the one
# file the runtime opens beyond that closure; nothing
# else). When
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
  { path = "/lib", uri = "file:{{ gramine.runtimedir() }}" },
  { path = "{{ arch_libdir }}", uri = "file:{{ arch_libdir }}" },
  { path = "/lib64", uri = "file:/lib64" },
  { path = "/usr/lib", uri = "file:/usr/lib" },
  { path = "/app", uri = "file:/app" },
{% if env.get('DATA_KEY_MODE') == 'plain' %}
  { path = "/etc/ssl/certs", uri = "file:/data/ca" },
{% else %}
  { type = "encrypted", path = "/etc/ssl/certs", uri = "file:/data/ca", key_name = "_sgx_mrenclave" },
{% endif %}
  { path = "/etc/resolv.conf", uri = "file:/etc/resolv.conf" },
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
  "file:/etc/resolv.conf",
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
#     mounted at /etc/ssl/certs above. At startup the
#     framework merges the two pristine sources (the local
#     bundle alone until a contract bundle is adopted),
#     deduplicated by certificate, writes the result as
#     /etc/ssl/certs/ca-certificates.crt inside that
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
#     per-launch choice.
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
# arch_libdir, trusted_files and allowed_files (the exact
# entries for this launch, generated by the entry).

libos.entrypoint = "{{ entrypoint }}"
loader.log_level = "error"

# The enclave's dynamic linker finds the runtime's own
# libraries (its libc above all) in the runtime directory,
# mounted at /lib; the directory must be named here, or a
# conventionally linked program starts with no libc. (The
# combined node's entrypoint is a Go binary and never needs
# this; a plain C program does, as the Gramine patch tests'
# manifests show.)
loader.env.LD_LIBRARY_PATH = "/lib"

loader.argv = [ {{ argv }} ]

fs.mounts = [
  { path = "/lib", uri = "file:{{ gramine.runtimedir() }}" },
  { path = "{{ arch_libdir }}", uri = "file:{{ arch_libdir }}" },
  { path = "/lib64", uri = "file:/lib64" },
  { path = "/usr/lib", uri = "file:/usr/lib" },
  { path = "/app", uri = "file:{{ app_dir }}" },
  { path = "/etc/ssl/certs/ca-certificates.crt", uri = "file:{{ bundle_file }}" },
  { path = "/etc/resolv.conf", uri = "file:/etc/resolv.conf" },
  { path = "/etc/hosts", uri = "file:/etc/hosts" },
  { path = "/etc/nsswitch.conf", uri = "file:/etc/nsswitch.conf" },
  { path = "/etc/localtime", uri = "file:/etc/localtime" },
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
# Paths are printed as image host paths, because the trusted-file
# check matches a file's host URI after mount translation; for
# the Gramine runtime directory (mounted at /lib in the enclave)
# the caller passes the image path of that directory.
#
# Usage:
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       [--ca-bundle PATH] [--extra PATH ...]
#
# --ca-bundle is required by the node's callers and by the
# host entry's run verb alike; it is optional only in form,
# for a caller with no bundle to pin.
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
    # The CA root bundle, when one is named: trusted, but not
    # an ELF root, so it is added to the set without entering
    # the closure walk.
    if args.ca_bundle is not None:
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
# manifest templates and the trusted-file generator are
# embedded in this file and written out at the fixed
# location, the entry linked into PATH so the deployment
# system can call it by its bare name.
# ---------------------------------------------------------------------------
mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/lib"
write_entry "$INSTALL_DIR/bin/ratls-node-host"
chmod 0755 "$INSTALL_DIR/bin/ratls-node-host"
write_template "$INSTALL_DIR/lib/node.manifest.template"
write_program_template "$INSTALL_DIR/lib/program.manifest.template"
write_gen_trusted "$INSTALL_DIR/lib/gen-trusted-files.py"
chmod 0755 "$INSTALL_DIR/lib/gen-trusted-files.py"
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
