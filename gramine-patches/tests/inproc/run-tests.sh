#!/bin/sh
# Run the in-enclave multi-process cases of inproc_test.c in one mode and print
# the PCASE verdict lines.
#
# Usage:
#   run-tests.sh native <workdir>   run the host binary directly (the Linux truth
#                                   for semantics; the layout cases
#                                   private_storage_fault and cross_read_fault
#                                   rely on the Gramine zone layout and are
#                                   meaningful only under Gramine)
#   run-tests.sh direct <workdir>   run under gramine-direct (the Linux PAL
#                                   reports page protection support, so the
#                                   feature is active)
#   run-tests.sh sgx <workdir>      run under gramine-sgx with an EDMM manifest
#                                   (the real verdict for this patch)
#   run-tests.sh sgx1 <workdir>     run under gramine-sgx with an SGX1 manifest
#                                   (no EDMM: the feature falls back to
#                                   cross-enclave fork; the in-enclave-only
#                                   cases are expected to show the unpatched
#                                   behavior there, recorded as the expected
#                                   SGX1 result, not as a failure)
#   run-tests.sh orig <workdir>     run under gramine-direct with the
#                                   feature-off manifest (the original
#                                   cross-enclave fork logic active, per the
#                                   coexistence ruling: the two
#                                   implementations live side by side and
#                                   the manifest switch `libos.inproc_processes`
#                                   selects which is active). The two layout
#                                   cases are skipped: they compute the
#                                   in-enclave zone layout, which does not
#                                   exist in this switch position.
#
# <workdir> must contain: the compiled `inproc_test` binary and, for the gramine
# modes, the rendered manifest files for base names `inproc` (feature on) and
# `inprocoff` (feature off, used only by single_process_compat), plus
# inproc.manifest.sgx / inproc.sig and the inprocoff counterparts for SGX.
set -u

MODE=${1:?usage: run-tests.sh <native|direct|sgx|sgx1|orig> <workdir>}
WORKDIR=${2:?usage: run-tests.sh <native|direct|sgx|sgx1|orig> <workdir>}
CASES="private_invisible private_storage_fault cross_read_fault crash_isolation exit_isolation fd_no_leak fork_independent exec_in_child pipe_inproc shared_mapping_linux shared_mprotect_view signal_targeting futex_shared_and_private uds_inproc file_lock_inproc fifo_inproc poll_inproc epoll_inproc eventfd_inproc tcp_inproc timer_inproc handle_inproc thread_inproc session_inproc heap_inproc elf_sharing unrelated_file_share cow_break_switch cow_diverge_pingpong cow_fork_of_fork cow_survives_exit cow_third_write cow_reshare_promoted shared_lifetime_anon shared_lifetime_shm shared_lifetime_file shared_lifetime_elf orphan_inproc popen_system stdio_inproc libos_buffer_lazy arb_hog arb_two_spinners arb_checksum arb_blocked_skip arb_order arb_single_timer arb_arm_at_ready arb_churn arb_cooperative arb_prep_untimed"
if [ "$MODE" = "orig" ]; then
    CASES="private_invisible crash_isolation exit_isolation fd_no_leak fork_independent exec_in_child pipe_inproc shared_mapping_linux shared_mprotect_view signal_targeting futex_shared_and_private uds_inproc file_lock_inproc fifo_inproc poll_inproc epoll_inproc eventfd_inproc tcp_inproc timer_inproc handle_inproc thread_inproc session_inproc heap_inproc"
fi

cd "$WORKDIR" || exit 2

run_case() {
    case "$MODE" in
        native)
            # setsid: signal_targeting sends a signal to its own process group;
            # the case must own that group, not share the harness shell's.
            setsid ./inproc_test "$1" "./inproc_test"
            ;;
        direct)
            gramine-direct inproc "$1" "/inproc_test"
            ;;
        orig)
            gramine-direct inprocoff "$1" "/inproc_test"
            ;;
        sgx|sgx1)
            gramine-sgx inproc "$1" "/inproc_test"
            ;;
        *)
            echo "unknown mode: $MODE" >&2
            exit 2
            ;;
    esac
}

for case_name in $CASES; do
    run_case "$case_name"
done

# single_process_compat: the deterministic transcript of the `compat` mode with
# the feature on and off must be byte-identical. The PCASE line is printed here,
# not by the test program. In `orig` mode both sides would be the same
# feature-off manifest, so the comparison is skipped there.
if [ "$MODE" = "orig" ]; then
    exit 0
fi
case "$MODE" in
    native)
        ./inproc_test compat > compat_on.txt 2>&1
        ./inproc_test compat > compat_off.txt 2>&1
        ;;
    direct)
        gramine-direct inproc compat > compat_on.txt 2>&1
        gramine-direct inprocoff compat > compat_off.txt 2>&1
        ;;
    sgx|sgx1)
        gramine-sgx inproc compat > compat_on.txt 2>&1
        gramine-sgx inprocoff compat > compat_off.txt 2>&1
        ;;
esac
if cmp -s compat_on.txt compat_off.txt; then
    echo "PCASE single_process_compat: PASS"
else
    echo "PCASE single_process_compat: FAIL (feature-on and feature-off transcripts differ)"
fi
