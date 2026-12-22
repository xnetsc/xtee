# In-enclave multi-process tests (Gramine patch 0005)

Dedicated test program for the in-enclave multi-process patch: `inproc_test.c`
(one case per invocation, verdict lines of the form `PCASE <name>: PASS`),
`inproc.manifest.template`, and `run-tests.sh`. The cases are listed in section
12 of the design document (`INENCLAVE-PROCESS-DESIGN.md`). The same program,
with the same verdict lines, runs in three environments: native Linux (the
truth baseline), Gramine direct mode, and a real SGX enclave, each in both
switch positions where the environment supports it.

Build the test binary:

```sh
gcc -O2 -Wall -pthread -o inproc_test inproc_test.c
```

Render the manifests (feature on as `inproc`, feature off as `inprocoff`) into
a work directory containing the binary. Render after the final test-binary
build: the manifests embed the binary's trusted-file hash, and a stale hash
makes the direct and SGX mounts refuse the entrypoint.

```sh
cd <workdir>
gramine-manifest -Dlibc=glibc -Dentrypoint=inproc_test -Dexecdir=<workdir> \
    -Dinproc_processes=true \
    <testdir>/inproc.manifest.template inproc.manifest
gramine-manifest -Dlibc=glibc -Dentrypoint=inproc_test -Dexecdir=<workdir> \
    -Dinproc_processes=false \
    <testdir>/inproc.manifest.template inprocoff.manifest
```

For SGX, sign both manifests with `gramine-sgx-sign` as usual. The SGX1
comparison leg uses the same renders with `sgx.edmm_enable = false` and
`sgx.use_exinfo = false` in the manifest.

Run:

```sh
<testdir>/run-tests.sh native <workdir>
<testdir>/run-tests.sh direct <workdir>
<testdir>/run-tests.sh orig <workdir>
<testdir>/run-tests.sh sgx <workdir>
<testdir>/run-tests.sh sgx1 <workdir>
```

`orig` is the original-position battery: the same case list on the
feature-off manifest, minus the two layout cases, plus Gramine's own
multi-process regression coverage in the original mode. Its verdicts are
judged against a pre-0005 baseline build, not against the new mode.

## Cases

Layout and isolation:

- `private_invisible`: a child's private writes are invisible to the parent
  after the switch round trip, and the parent's are invisible to the child.
- `private_storage_fault`: a process that writes into another process's
  storage area dies of the memory fault; the owner is unaffected.
- `cross_read_fault`: a process that tries to read a sibling's private page
  through the window faults instead of seeing the data.
- `crash_isolation`: a child killed by a fatal signal leaves the parent able
  to reap it with the signalled status and keep working.
- `exit_isolation`: a child's exit does not disturb the parent's state; the
  orphan is adopted inside the instance.
- `heap_inproc`: the parent's heap survives a full switch round trip
  byte-for-byte, including the pages holding the heap top chunk; after the
  child has run and exited, the parent verifies two pattern blocks written
  before the fork and then extends the heap. Pins the rule that every
  process's stored image stays inside its own storage slot, independent of
  where the loader placed its VMAs.

Fork, exec, identity:

- `fork_independent`: parent and child proceed independently after fork,
  each with its own copies of private state.
- `exec_in_child`: a child replaces its image with exec; the parent and the
  confinement of the new image are unaffected.
- `fd_no_leak`: a descriptor number freed before fork is not resurrected in
  the child.
- `session_inproc`: the child creates its own session without changing the
  parent's session or group; the parent's setpgid on the child resolves
  through the instance registry (prints REGISTRY) instead of failing as the
  stock code does (prints STOCK_ESRCH where the registry path is absent).
- `timer_inproc`: itimers and alarm are per-process. The parent's one-hour
  timer is still armed after the child arms and receives its own one-second
  SIGALRM; the parent's handler never runs. The two phases are separate
  because Linux implements alarm() through ITIMER_REAL.

Handles and threads:

- `handle_inproc`: inherited handles share the file offset and status flags
  across fork; a dup2 made in the parent after the fork is invisible to the
  child (EBADF); a cloexec descriptor is gone after exec while a plain one
  survives (checked by the program's own exec_fd_probe mode); an SCM_RIGHTS
  leg reports which branch the stack takes (prints ENOSYS on Gramine, where
  descriptor passing is a stock non-implementation in both switch positions,
  and PASSED_FD where the transfer works, as on native Linux).
- `thread_inproc`: while a child process exists and is parked, the parent
  creates a thread, joins it (the join completes through the exiting
  thread's own clear_child_tid release), checks the thread saw the parent's
  handle table, delivers a signal to itself under the shared dispositions,
  then wakes the child, which must not see the descriptor the parent's
  thread used.

Synchronization and IPC. Cases 9, 15, 16 and 17 share one property: they run
inside a single enclave instance, so a pass is decisive for the local path.
In the original multi-process form the two endpoints live in two separate
enclave instances and the rendezvous or data path crosses the encrypted
inter-instance IPC channel; here there is no second instance for that
channel to reach, so the observed behaviour can only be the in-instance
implementation's.

- `pipe_inproc` (case 9): two processes exchange patterned data over an
  anonymous pipe in both directions; a blocking read yields the enclave to
  the writer, judged by data arrival.
- `uds_inproc` (case 15): unix-domain sockets in three legs: a socketpair,
  a bind/connect pair by abstract name, and a bind/connect pair by
  pathname, each in both directions with content and length verification,
  and the parent's blocking accept in the by-name legs yields to the
  connecting child. The by-name legs are the decisive ones: socketpair
  endpoints are inherited objects and cannot distinguish the transports,
  while a by-name rendezvous is the path that in the original form resolves
  through the leader and the encrypted IPC channel.
- `file_lock_inproc` (case 16): fcntl and flock legs on separate files
  (Gramine refuses to mix the two lock families on one file, in both switch
  positions). A nonblocking attempt under a held write lock fails with
  EWOULDBLOCK; a blocking attempt proceeds only after the holder releases;
  and when the holder exits without unlocking, the pending request is
  granted (locks cleared on holder exit, the local equivalent of the
  cross-instance lock-clear message). flock requires the manifest key
  `sys.experimental__enable_flock`, which the template sets.
- `fifo_inproc` (case 17): two processes rendezvous on a FIFO by path in
  both open orders (writer first, reader first); a blocking FIFO open
  participates in the in-enclave switch accounting, otherwise the two
  processes deadlock waiting for each other with neither scheduled. Judged
  by completion and data arrival.
- `poll_inproc`: the parent blocks in poll() on an empty pipe while the
  child produces the data; the wait is inside the switch accounting.
- `epoll_inproc`: the same shape through epoll_wait, including the
  registration surviving the child's close of its inherited copy of the
  registered descriptor.
- `eventfd_inproc`: the child signals on a pipe immediately before its
  blocking eventfd read, so the parent's counter write is what releases it;
  the counter value is then read back in the other direction.
- `tcp_inproc`: a loopback TCP connection between the two processes, with
  the parent's blocking accept yielding to the connecting child and data
  verified in both directions.
- `signal_targeting`: kill to a process, to a process group, and to an
  exited-but-unreaped and an exited-and-reaped pid (ESRCH after reaping);
  repeated runs guard the scheduler trap this case originally exposed.
- `futex_shared_and_private`: a private futex never aliases across
  processes at equal virtual addresses; a futex in an explicitly shared
  mapping is genuinely shared.
- `shared_mapping_linux`: an explicitly shared mapping (file, POSIX shared
  memory, inherited anonymous) is one copy of the pages for both processes.
- `shared_mprotect_view`: per-process permission views on a shared mapping
  are recorded and re-applied on switch-in.
- `single_process_compat`: not a program case; run-tests.sh compares the
  deterministic transcript of the program's compat mode with the feature on
  and off and requires byte equality.

## Notes

- The layout cases (`private_storage_fault`, `cross_read_fault`) compute the
  first process's storage region from the zone layout; they require
  `INPROC_REGION_SIZE` in `inproc_test.c` to match
  `libos.inproc_region_size` in the manifest (256 MiB in both). On native
  Linux there is no zone layout, and the two cases fail there in exactly
  the documented way (the storage write does not fault, the cross read does
  not fault); they are not judged natively.
- `sgx.enclave_size = "4G"` in the template is a virtual reservation; with EDMM
  the enclave commits pages on demand, so the tests put no meaningful memory
  pressure on the host.
- Under SGX1 (no EDMM) the feature stays off and fork falls back to
  cross-enclave processes; the in-enclave-only cases are expected to show the
  unpatched behavior there.
