#!/bin/sh
# Run the truncate/mmap semantics comparison program in one mode and print
# its CASE verdict lines.
#
# Usage:
#   run-tests.sh native <workdir>   run the host binary directly (the Linux truth)
#   run-tests.sh direct <workdir>   run under gramine-direct (emulated mapping
#                                   path; a real verdict for patch 0004, which
#                                   covers that path)
#   run-tests.sh sgx <workdir>      run under gramine-sgx with the EDMM manifest
#                                   (page-cache path; the other real verdict)
#   run-tests.sh sgx1 <workdir>     run under gramine-sgx with an SGX1 manifest
#                                   (same manifest but sgx.edmm_enable and
#                                   sgx.use_exinfo false; emulated path)
#
# <workdir> must contain: the compiled `tsem` binary and, for the gramine
# modes, the rendered manifest files for base name `tsem` (tsem.manifest,
# plus tsem.manifest.sgx and tsem.sig for SGX). The encrypted mount's host
# directory `tmp_enc` is created inside <workdir> and must start empty for
# the gramine modes (it holds protected files, not plaintext).
set -u

MODE=${1:?usage: run-tests.sh <native|direct|sgx|sgx1> <workdir>}
WORKDIR=${2:?usage: run-tests.sh <native|direct|sgx|sgx1> <workdir>}

cd "$WORKDIR" || exit 2
mkdir -p tmp_enc

case "$MODE" in
    native)
        ./tsem ./tmp_enc
        ;;
    direct|sgx|sgx1)
        if [ "$MODE" = direct ]; then
            gramine-direct tsem /tmp_enc
        else
            gramine-sgx tsem /tmp_enc
        fi
        ;;
    *)
        echo "unknown mode: $MODE" >&2
        exit 2
        ;;
esac
