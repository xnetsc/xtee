#!/bin/sh
# Run the page-cache comparison cases of pagecache_test.c in one mode and print
# the PCASE verdict lines.
#
# Usage:
#   run-tests.sh native <workdir>   run the host binary directly (the Linux truth)
#   run-tests.sh direct <workdir>   run under gramine-direct (scaffold only: the
#                                   page cache is gated off without EDMM, so this
#                                   exercises the pristine emulated paths)
#   run-tests.sh sgx <workdir>      run under gramine-sgx with the EDMM manifest
#                                   (the real verdict for the gap list)
#   run-tests.sh sgx1 <workdir>     run under gramine-sgx with an SGX1 manifest
#                                   (same manifest but sgx.edmm_enable and
#                                   sgx.use_exinfo false; every case must show
#                                   the unpatched behavior, recorded as the
#                                   expected SGX1 result, not as a failure)
#
# <workdir> must contain: the compiled `pagecache_test` binary and, for the
# gramine modes, the rendered manifest files for base name `pagecache`
# (pagecache.manifest, plus pagecache.manifest.sgx and pagecache.sig for SGX).
# The encrypted mount's host directory `tmp_enc` is created inside <workdir>.
#
# Cases write at most 1 MiB each and the manifest caps the page cache at 64
# pages, so a run puts no meaningful memory pressure on the host.
set -u

MODE=${1:?usage: run-tests.sh <native|direct|sgx|sgx1> <workdir>}
WORKDIR=${2:?usage: run-tests.sh <native|direct|sgx|sgx1> <workdir>}
CASES="demand_paging coherence_map_first coherence_syscall_first map_write_persists past_eof sigbus_eof refill_nonzero ro_store_faults ro_pwrite_visible"

cd "$WORKDIR" || exit 2
mkdir -p tmp_enc

for case_name in $CASES; do
    case "$MODE" in
        native)
            ./pagecache_test "$case_name" "./tmp_enc/$case_name.bin"
            ;;
        direct)
            gramine-direct pagecache "$case_name" "/tmp_enc/$case_name.bin"
            ;;
        sgx|sgx1)
            gramine-sgx pagecache "$case_name" "/tmp_enc/$case_name.bin"
            ;;
        *)
            echo "unknown mode: $MODE" >&2
            exit 2
            ;;
    esac
done
