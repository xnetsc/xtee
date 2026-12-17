# Pagelist tests (patch package iteration 3)

Dedicated tests for the per-page manifest loading of trusted files: a listed
trusted file is loaded page by page on first touch, each page is hashed at
fill time and compared against the file's segment of the one merged per-page
hash list, a filled page is never unloaded, and the plain read path verifies
per page against the same list. The list is a binary sidecar file
(`pagelist.pagelist` for this test's manifest stem) that the signer emits
next to the rendered manifest; the manifest anchors it with one root hash
(`sgx.page_list_sha256`) and locates each file's segment with the entry's
`page_offset`/`page_count` keys. At startup the whole list is read in,
verified in full against the root hash, and kept resident. See the
"Per-page manifest loading iteration" section of the design record.

## Files

- `pagelist_test.c`: the test program (cases listed in its header comment)
- `pagelist.manifest.template`: the Gramine manifest template; its
  `libos.page_cache_pages = 64` setting is what the `no_evict` case is
  measured against
- `run-tests.sh`: runs the cases for one mode and prints the summary line

## Stage flow

Build the test binary and generate the data files first; the files must
exist before the manifest is rendered, because rendering expands the
trusted files and the signer computes their page hashes from the bytes on
disk at that moment.

    gcc -O2 -Wall -o pagelist_test pagelist_test.c
    mkdir -p data
    ./pagelist_test gen data

Render and sign every manifest BEFORE any tampering: a manifest rendered
after tampering hashes the tampered bytes and the tamper cases become
no-ops. Rendering also writes `pagelist.pagelist` next to the rendered
manifest. (Pristine Gramine for the `uncovered_unchanged` comparison below;
patched Gramine for the main legs.)

    gramine-manifest -Dentrypoint=pagelist_test -Dlibc=glibc -Dexecdir=. \
        -Dedmm=true pagelist.manifest.template pagelist.manifest
    gramine-sgx-sign --manifest pagelist.manifest --output pagelist.manifest.sgx \
        --key <enclave-key.pem>
    # SGX1 baseline: same template with the EDMM switches off
    gramine-manifest -Dentrypoint=pagelist_test -Dlibc=glibc -Dexecdir=. \
        -Dedmm=false pagelist.manifest.template pagelist1.manifest
    gramine-sgx-sign --manifest pagelist1.manifest --output pagelist1.manifest.sgx \
        --key <enclave-key.pem>

Prepare the tampered-list manifest set for the `list_root_tamper` case: a
copy of the signed set whose `pagelist.pagelist` has one byte flipped. The
loader locates the list by naming convention (same stem as the manifest),
so the copy must keep the `pagelist` stem:

    mkdir badlist-manifest
    cp pagelist.manifest pagelist.manifest.sgx pagelist.sig badlist-manifest/
    cp pagelist.pagelist badlist-manifest/
    python3 -c "
    with open('badlist-manifest/pagelist.pagelist', 'r+b') as f:
        f.seek(12345); b = f.read(1)[0]
        f.seek(12345); f.write(bytes([b ^ 0xff]))
    "

Then tamper with the host copies of the data files (the manifests and the
list stay as signed). Flip one byte in page 7 of tamper.bin and one byte in
page 5 of readtamper.bin (XOR with 0xff, so the new byte always differs),
and replace mismatch.bin with a shorter file:

    python3 -c "
    for name, off in [('tamper.bin', 7*4096+123), ('readtamper.bin', 5*4096+77)]:
        with open('data/'+name, 'r+b') as f:
            f.seek(off); b = f.read(1)[0]
            f.seek(off); f.write(bytes([b ^ 0xff]))
    with open('data/mismatch.bin','wb') as f:
        for i in range(100):
            f.write(bytes((0x99 + i*31 + j*7) & 0xff for j in range(4096)))
    "

Run:

    ./run-tests.sh native
    GRAMINE=<install>/bin/gramine-direct  ./run-tests.sh direct
    GRAMINE=<install>/bin/gramine-sgx     ./run-tests.sh sgx
    GRAMINE=<install>/bin/gramine-sgx     ./run-tests.sh sgx1

## Expected results per mode

- `sgx` (mechanism active): `demand_fill` resident growth is about one page
  per touch; `tamper_fault` takes its `path=demand` branch (child killed by
  SIGSEGV or SIGBUS); `read_tamper` takes its `path=demand` branch (pread
  refused without data); `no_evict` resident growth is at least 200 pages
  although the page-cache cap is 64; `list_root_tamper` passes on the
  enclave refusing to start at all (root hash mismatch at startup, no case
  runs).
- `direct` and `sgx1` (mechanism inactive, pristine behavior): the eager
  copy-in makes `demand_fill` resident growth equal to the whole file at
  mmap time; `tamper_fault` and `read_tamper` take their `path=pristine`
  branch (open refuses the tampered file); `list_mismatch` is refused by
  the whole-file check; `no_evict` and `read_verify` pass as today;
  `list_root_tamper` is skipped (the root is verified only when the
  mechanism is active).
- `native`: `demand_fill`, `no_evict` and `read_verify` run against the
  host files; the manifest-specific cases are skipped with a PINFO line
  (there are no trusted files on native Linux).

## The uncovered-file comparison

A trusted file with no page list segment in its manifest (the pre-patch
form) behaves exactly as today: the runtime builds its chunk table at first
open and verifies per chunk. Produce such a manifest by rendering and
signing the same template with the pristine (pre-0003) signer: its
trusted-file entries carry no `page_offset`/`page_count` keys, the manifest
carries no `sgx.page_list_sha256`, and no `.pagelist` file is emitted. (The
same manifest form can also be produced from a patched signer's output by
deleting the `page_offset`/`page_count` keys and the `page_list_sha256`
line.) Run the `direct` and `sgx` modes against that manifest directory;
every case verdict is the pristine one, and `tamper_fault`/`read_tamper`
take their `path=pristine` branch even under SGX with EDMM on, because the
file has no segment to fill against.
