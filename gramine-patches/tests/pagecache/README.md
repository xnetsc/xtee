# Page-cache comparison tests

Tests for the encrypted-filesystem page cache (patch
`0002-libos-page-cache-encrypted-mmap.patch`): whether mmap on an
encrypted (protected-file) filesystem behaves like mmap on Linux.

- `pagecache_test.c` is one small, static-friendly C program (own memory
  footprint small and predictable, no large runtime) with one subcommand
  per case. Each case prints one verdict line, `PCASE <case>: PASS` or
  `PCASE <case>: FAIL <detail>`, plus `PINFO` evidence lines.
- The cases map one-to-one onto the measured gap list of the page-cache
  iteration (eager copy-in instead of demand paging; mapping writes not
  taking effect on encrypted files; mapping/syscall coherence by explicit
  reload; SIGBUS past EOF only approximate), plus `refill_nonzero` for
  eviction and refill under a small cache cap.
- Acceptance is comparison, not assertion: run the same binary on native
  Linux and under the patched Gramine (`run-tests.sh native|sgx`), and
  compare outputs and memory occupancy item for item. A gap item closes
  only when the two runs agree. The SGX1 leg (`run-tests.sh sgx1`, same
  manifest with EDMM off) must show the unpatched behavior on every case;
  that is the expected SGX1 result, not a failure.
- `pagecache.manifest.template` renders the test manifest. It sets
  `libos.page_cache_pages = 64` so eviction triggers at toy scale (the
  largest case touches 256 pages) and keeps the enclave small (256M,
  4 threads) for small SGX machines; a full run writes at most a few MiB
  and must not put real memory pressure on the test box.
- `run-tests.sh direct` runs the cases under gramine-direct as a
  scaffold: without EDMM the page cache is gated off, so this only proves
  the program and the pristine paths work; it is not a verdict.
