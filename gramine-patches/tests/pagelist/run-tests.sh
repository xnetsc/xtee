#!/bin/bash
# Run the per-page manifest loading test cases for one mode.
#
# Usage: run-tests.sh <mode>
#   native  run the binary directly on the host kernel (no trusted files
#           exist there: the manifest-specific cases are skipped with a
#           PINFO line, the path-based cases run against the host files)
#   direct  run under gramine-direct with the rendered manifest
#   sgx     run under gramine-sgx with the signed manifest (EDMM on)
#   sgx1    run under gramine-sgx with the EDMM-off signed manifest
#           (basename pagelist1; the PAL lazy-fill gate stays closed and
#           pristine behavior is the expected result)
#
# Prerequisite (every mode except native): the rendered manifest files for
# base name "pagelist" (and "pagelist1" for sgx1) must already exist in this
# directory: <base>.manifest for direct, plus <base>.manifest.sgx and
# <base>.sig for the SGX modes, plus the merged page list <base>.pagelist
# emitted by gramine-manifest next to the rendered manifest. Render, sign and
# tamper on the stage machine first (see README.md); the data files under
# data/ must already be in their post-signing (tampered/replaced) state.
# The sgx mode additionally runs the list_root_tamper case against
# BADLIST_DIR, a manifest directory whose pagelist.pagelist was tampered
# with after signing (see README.md).
#
# Environment:
#   GRAMINE      path to the gramine-direct / gramine-sgx binary
#                (default: found on PATH)
#   MANIFEST_DIR directory holding the rendered manifests (default: this dir)
#   BADLIST_DIR  directory holding the tampered-list manifest set for the
#                list_root_tamper case (default: badlist-manifest)
#
# Output: the PCASE/PINFO lines of every case, then a summary line
#   PAGELIST-<MODE>: <passed>/<total> PASS
# Exit status is 0 iff every case that ran printed PASS.

set -u
cd "$(dirname "$0")"

MODE="${1:?usage: run-tests.sh <native|direct|sgx|sgx1>}"
GRAMINE="${GRAMINE:-}"
MANIFEST_DIR="${MANIFEST_DIR:-.}"
BADLIST_DIR="${BADLIST_DIR:-badlist-manifest}"

case "$MODE" in
    native) BASE="";;
    direct) BASE="pagelist";;
    sgx)    BASE="pagelist";;
    sgx1)   BASE="pagelist1";;
    *) echo "unknown mode: $MODE" >&2; exit 2;;
esac

if [ "$MODE" != "native" ]; then
    if [ -z "$GRAMINE" ]; then
        if [ "$MODE" = "direct" ]; then GRAMINE="$(command -v gramine-direct || true)";
        else GRAMINE="$(command -v gramine-sgx || true)"; fi
    fi
    [ -n "$GRAMINE" ] || { echo "gramine binary not found (set GRAMINE)" >&2; exit 2; }
fi

# case -> data file (in-Gramine path / native host path)
run_case() {
    local case_name="$1" file_name="$2"
    local path out
    if [ "$MODE" = "native" ]; then
        path="data/$file_name"
        out="$(./pagelist_test "$case_name" "$path" 2>&1)"
    else
        path="/data/$file_name"
        # Gramine takes the program from the manifest's libos.entrypoint; the
        # words after the manifest basename are the program's argv[1:].
        out="$("$GRAMINE" "$MANIFEST_DIR/$BASE" "$case_name" "$path" 2>&1)"
    fi
    printf '%s\n' "$out"
    TOTAL=$((TOTAL + 1))
    if printf '%s\n' "$out" | grep -q "^PCASE $case_name: PASS"; then
        PASSED=$((PASSED + 1))
    fi
}

skip_case() {
    echo "PINFO $1 skipped in native mode (no trusted files on native Linux)"
}

# The page list's root hash is verified at startup only when the per-page
# mechanism is active (sgx mode): a tampered list must refuse the whole
# enclave start, so no case of the test program ever runs.
run_root_tamper() {
    local out rc
    out="$("$GRAMINE" "$BADLIST_DIR/$BASE" demand_fill /data/demand.bin 2>&1)" && rc=0 || rc=$?
    printf '%s\n' "$out"
    TOTAL=$((TOTAL + 1))
    if [ "$rc" -ne 0 ] && ! printf '%s\n' "$out" | grep -q "^PCASE"; then
        echo "PCASE list_root_tamper: PASS"
        PASSED=$((PASSED + 1))
    else
        echo "PCASE list_root_tamper: FAIL enclave started with a tampered page list (rc=$rc)"
    fi
}

TOTAL=0
PASSED=0

run_case demand_fill demand.bin
if [ "$MODE" = "native" ]; then skip_case tamper_fault; else run_case tamper_fault tamper.bin; fi
if [ "$MODE" = "native" ]; then skip_case list_mismatch; else run_case list_mismatch mismatch.bin; fi
run_case no_evict noevict.bin
run_case read_verify read.bin
if [ "$MODE" = "native" ]; then skip_case read_tamper; else run_case read_tamper readtamper.bin; fi
if [ "$MODE" = "sgx" ]; then run_root_tamper;
elif [ "$MODE" = "native" ]; then skip_case list_root_tamper;
else echo "PINFO list_root_tamper skipped in $MODE mode (page list root is verified only when the mechanism is active)"; fi

echo "PAGELIST-$(echo "$MODE" | tr 'a-z' 'A-Z'): $PASSED/$TOTAL PASS"
[ "$PASSED" -eq "$TOTAL" ]
