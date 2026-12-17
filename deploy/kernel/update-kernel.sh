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
