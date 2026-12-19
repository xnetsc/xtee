# Truncate/mmap semantics comparison tests

Tests for patch `0004-libos-truncate-mapped-file-races-and-semantics.patch`:
whether `truncate`/`ftruncate` on a mapped encrypted file behaves like
Linux, case by case, on both mapping paths of the patched Gramine (the
page-cache path under EDMM and the emulated path used on SGX1 and in
direct mode).

- `tsem.c` is one small C program that runs a fixed list of cases against
  a file in a directory argument (the encrypted mount point under
  Gramine). Each case prints one verdict line, `CASE <name>: PASS` or
  `CASE <name>: FAIL`, and the program exits nonzero if any case fails.
  The cases: access (read and write) to a page wholly past the new end of
  file after a shrink raises SIGBUS; the partial last page keeps its
  content up to the end of file and reads as zeros past it; a store into
  the partial page persists through msync; msync over the whole mapping
  succeeds across a shrink; after re-extension the dropped region reads
  as zeros (never as the pre-truncate contents) and the head content
  survives; a store through the mapping in the regrown region persists;
  a syscall write after a shrink is visible through the mapping.
- Acceptance is comparison, not assertion: run the same binary on native
  Linux and under the patched Gramine (`run-tests.sh native|direct|sgx`,
  plus `sgx1` for the emulated path inside SGX), and compare the verdict
  lines item for item. With patch 0004 applied, native, direct and sgx
  (EDMM) must agree on every case. The sgx1 leg must agree on every case
  except the two past-EOF SIGBUS cases: under SGX1 the PAL cannot revoke
  access to a committed page (PalVirtualMemoryProtect is a no-op there
  and enclave memory cannot be unmapped), so a touch past the truncated
  end of file generates no fault and no signal can be delivered for it.
  Those two cases are the recorded SGX1 exception, with that mechanism
  as the reason.
- The concurrency acceptance for the same patch is the mtpc RWXT battery
  (phase X races pwrite writers, pread/mapping readers and a truncate
  thread on mapped encrypted files): the full battery must pass,
  including phase X, on the patched stack. mtpc is a separate stress
  carrier, not part of this directory.
