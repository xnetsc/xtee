/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * pagecache_test: one small C program that checks, case by case, whether mmap on an
 * encrypted (protected-file) filesystem behaves like mmap on Linux.
 *
 * Usage: pagecache_test <case> <path-on-encrypted-mount>
 *
 * Each case prints exactly one verdict line, `PCASE <case>: PASS` or
 * `PCASE <case>: FAIL <detail>`, plus `PINFO` evidence lines (e.g. resident-set
 * sizes for the demand-paging case). The same binary is run on native Linux and
 * under the patched Gramine, and the outputs are compared item for item: a case
 * is closed only when the two runs agree.
 *
 * The cases map to the measured gap list of the page-cache iteration:
 *   demand_paging          gap 1: mmap copies the whole file in, instead of
 *                          faulting pages in on first access
 *   coherence_map_first    gap 3: a store through a mapping is not visible to
 *                          pread until some explicit reload
 *   coherence_syscall_first gap 3: a pwrite is not visible through a mapping
 *                          until some explicit reload
 *   map_write_persists     gap 2: stores through a mapping of an encrypted file
 *                          do not take effect (msync/reopen loses them)
 *   past_eof               gap 2: stores beyond EOF within the last page must
 *                          live only in the mapping (Linux never writes them
 *                          back and never extends the file for them)
 *   sigbus_eof             gap 4: access to a page fully beyond EOF must raise
 *                          SIGBUS (not SIGSEGV, not a protection fault), reads
 *                          beyond EOF inside the last page must read as zero,
 *                          and a truncate shrink must turn formerly valid pages
 *                          beyond the new EOF into SIGBUS as well
 *   refill_nonzero         eviction: with a small page-cache cap, pages evicted
 *                          under pressure must refill from the backing with
 *                          their real contents, never with zeros
 *   ro_store_faults        fix-round acceptance: after a read-only mapping's
 *                          page is filled, a user store to it must still raise
 *                          SIGSEGV (the fill may widen the page only for its
 *                          own copy, never for user code)
 *   ro_pwrite_visible      fix-round acceptance: a pwrite into a file page
 *                          that is resident in a read-only mapping must become
 *                          visible through that mapping (the syscall overlay
 *                          is a LibOS store into the page, not a user store)
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE 4096

static const char* g_case;

static int fail(const char* detail) {
    printf("PCASE %s: FAIL %s\n", g_case, detail);
    return 1;
}

static int pass(void) {
    printf("PCASE %s: PASS\n", g_case);
    return 0;
}

/* Fill page `idx` of `buf` (PAGE bytes) with a deterministic pattern. */
static void fill_page(uint8_t* buf, unsigned idx, uint8_t seed) {
    for (int i = 0; i < PAGE; i++)
        buf[i] = (uint8_t)(seed + idx * 31 + i * 7);
}

static bool check_page(const uint8_t* buf, unsigned idx, uint8_t seed) {
    for (int i = 0; i < PAGE; i++)
        if (buf[i] != (uint8_t)(seed + idx * 31 + i * 7))
            return false;
    return true;
}

/* Create/truncate `path` and write `pages` pattern pages (seed) into it. */
static int make_file(const char* path, unsigned pages, uint8_t seed) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    uint8_t* buf = malloc(PAGE);
    if (!buf) {
        close(fd);
        return -1;
    }
    for (unsigned i = 0; i < pages; i++) {
        fill_page(buf, i, seed);
        if (pwrite(fd, buf, PAGE, (off_t)i * PAGE) != PAGE) {
            free(buf);
            close(fd);
            return -1;
        }
    }
    free(buf);
    return fd;
}

static long resident_pages(void) {
    FILE* f = fopen("/proc/self/statm", "r");
    if (!f)
        return -1;
    long total = 0, resident = 0;
    int n = fscanf(f, "%ld %ld", &total, &resident);
    fclose(f);
    return n == 2 ? resident : -1;
}

static int case_demand_paging(const char* path) {
    enum { PAGES = 256 };
    int fd = make_file(path, PAGES, 0x11);
    if (fd < 0)
        return fail("setup write");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");
    printf("PINFO demand_paging resident_after_mmap=%ld\n", resident_pages());

    /* Touch only the first and the last page. */
    if (!check_page(m, 0, 0x11))
        return fail("page 0 content");
    printf("PINFO demand_paging resident_after_first_touch=%ld\n", resident_pages());
    if (!check_page(m + (PAGES - 1) * PAGE, PAGES - 1, 0x11))
        return fail("last page content");
    printf("PINFO demand_paging resident_after_last_touch=%ld\n", resident_pages());

    munmap(m, PAGES * PAGE);
    close(fd);
    return pass();
}

static int case_coherence_map_first(const char* path) {
    enum { PAGES = 4 };
    int fd = make_file(path, PAGES, 0x21);
    if (fd < 0)
        return fail("setup write");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    /* Store through the mapping, then read through the syscall path *without*
     * msync: on Linux the new content is visible immediately. */
    fill_page(m + PAGE, 1, 0x99);
    uint8_t buf[PAGE];
    if (pread(fd, buf, PAGE, PAGE) != PAGE)
        return fail("pread");
    if (!check_page(buf, 1, 0x99))
        return fail("pread does not see the mapping store");

    munmap(m, PAGES * PAGE);
    close(fd);
    return pass();
}

static int case_coherence_syscall_first(const char* path) {
    enum { PAGES = 4 };
    int fd = make_file(path, PAGES, 0x31);
    if (fd < 0)
        return fail("setup write");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    /* Fault the pages in, then write through the syscall path: on Linux the
     * mapping sees the new content immediately. */
    if (!check_page(m + 2 * PAGE, 2, 0x31))
        return fail("fault-in content");
    uint8_t buf[PAGE];
    fill_page(buf, 2, 0x77);
    if (pwrite(fd, buf, PAGE, 2 * PAGE) != PAGE)
        return fail("pwrite");
    if (!check_page(m + 2 * PAGE, 2, 0x77))
        return fail("mapping does not see the syscall write");

    munmap(m, PAGES * PAGE);
    close(fd);
    return pass();
}

static int case_map_write_persists(const char* path) {
    enum { PAGES = 4 };
    int fd = make_file(path, PAGES, 0x41);
    if (fd < 0)
        return fail("setup write");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");
    fill_page(m + 3 * PAGE, 3, 0x55);
    if (msync(m, PAGES * PAGE, MS_SYNC) != 0)
        return fail("msync");
    munmap(m, PAGES * PAGE);
    close(fd);

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return fail("reopen");
    uint8_t buf[PAGE];
    if (pread(fd, buf, PAGE, 3 * PAGE) != PAGE)
        return fail("pread after reopen");
    if (!check_page(buf, 3, 0x55))
        return fail("mapping store lost after msync + reopen");
    close(fd);
    return pass();
}

static int case_past_eof(const char* path) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return fail("open");
    char hundred[100];
    memset(hundred, 'A', sizeof(hundred));
    if (write(fd, hundred, sizeof(hundred)) != (ssize_t)sizeof(hundred))
        return fail("setup write");

    char* m = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    /* Store beyond EOF (100) within the last page. Linux: the store lands in the
     * mapping, but msync must not write it back and must not extend the file. */
    m[200] = 'Z';
    if (m[200] != 'Z')
        return fail("store beyond EOF not visible in the mapping");
    if (msync(m, 2 * PAGE, MS_SYNC) != 0)
        return fail("msync");
    struct stat st;
    if (fstat(fd, &st) != 0)
        return fail("fstat");
    if (st.st_size != 100)
        return fail("msync extended the file for a beyond-EOF store");
    char c;
    if (pread(fd, &c, 1, 150) != 0)
        return fail("pread past EOF did not return EOF");

    munmap(m, 2 * PAGE);
    close(fd);
    return pass();
}

static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_sig;

static void fault_handler(int sig) {
    g_sig = sig;
    siglongjmp(g_jmp, 1);
}

/* Returns: 0 = no fault, value stored in *out; otherwise the signal number. */
static int guarded_read(volatile char* p, char* out) {
    g_sig = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        *out = *p;
        return 0;
    }
    return g_sig;
}

static int case_sigbus_eof(const char* path) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return fail("open");
    char hundred[100];
    memset(hundred, 'B', sizeof(hundred));
    if (write(fd, hundred, sizeof(hundred)) != (ssize_t)sizeof(hundred))
        return fail("setup write");

    char* m = mmap(NULL, 2 * PAGE, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fault_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGBUS, &sa, NULL) != 0 || sigaction(SIGSEGV, &sa, NULL) != 0)
        return fail("sigaction");

    char v = 0;
    /* Beyond EOF but inside the last page: no fault, reads as zero. */
    if (guarded_read(m + 300, &v) != 0)
        return fail("read beyond EOF inside last page faulted");
    if (v != 0)
        return fail("read beyond EOF inside last page not zero");

    /* A page fully beyond EOF: SIGBUS. */
    int sig = guarded_read(m + PAGE, &v);
    if (sig != SIGBUS)
        return fail("read of page fully beyond EOF not SIGBUS");

    /* Extend, touch, shrink back: the page is beyond EOF again -> SIGBUS. */
    if (ftruncate(fd, 2 * PAGE) != 0)
        return fail("ftruncate extend");
    if (guarded_read(m + PAGE + 1000, &v) != 0)
        return fail("read after extend faulted");
    if (ftruncate(fd, 100) != 0)
        return fail("ftruncate shrink");
    sig = guarded_read(m + PAGE + 1000, &v);
    if (sig != SIGBUS)
        return fail("read after shrink not SIGBUS");

    munmap(m, 2 * PAGE);
    close(fd);
    return pass();
}

static int case_refill_nonzero(const char* path) {
    enum { PAGES = 256 };
    int fd = make_file(path, PAGES, 0x00);
    if (fd < 0)
        return fail("setup write");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    /* Write a distinct pattern to every page through the mapping. With the test
     * manifest's small cache cap (64 pages), early pages are evicted (and written
     * back) while later pages are filled. */
    for (unsigned i = 0; i < PAGES; i++)
        fill_page(m + i * PAGE, i, 0x66);

    /* Re-read in order: evicted pages must refill with their real contents. */
    for (unsigned i = 0; i < PAGES; i++)
        if (!check_page(m + i * PAGE, i, 0x66))
            return fail("page content wrong after eviction/refill");

    if (msync(m, PAGES * PAGE, MS_SYNC) != 0)
        return fail("msync");
    munmap(m, PAGES * PAGE);
    close(fd);

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return fail("reopen");
    uint8_t* buf = malloc(PAGE);
    if (!buf)
        return fail("oom");
    for (unsigned i = 0; i < PAGES; i++) {
        if (pread(fd, buf, PAGE, (off_t)i * PAGE) != PAGE ||
                !check_page(buf, i, 0x66)) {
            free(buf);
            close(fd);
            return fail("page content wrong in file after reopen");
        }
    }
    free(buf);
    close(fd);
    return pass();
}

/* Returns: 0 = the store landed; otherwise the signal number it raised. */
static int guarded_store(volatile char* p, char v) {
    g_sig = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        *p = v;
        return 0;
    }
    return g_sig;
}

static int case_ro_store_faults(const char* path) {
    enum { PAGES = 4 };
    int fd = make_file(path, PAGES, 0x51);
    if (fd < 0)
        return fail("setup write");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fault_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGBUS, &sa, NULL) != 0 || sigaction(SIGSEGV, &sa, NULL) != 0)
        return fail("sigaction");

    /* Fill page 1 by reading it, then try to store through the read-only
     * mapping: the fill must not leave the page writable for user code. */
    if (!check_page(m + PAGE, 1, 0x51))
        return fail("fault-in content");
    int sig = guarded_store((volatile char*)(m + PAGE + 17), 'X');
    if (sig == 0)
        return fail("store to a read-only mapping did not fault");
    if (sig != SIGSEGV)
        return fail("store to a read-only mapping not SIGSEGV");
    if (!check_page(m + PAGE, 1, 0x51))
        return fail("mapping content changed by the faulted store");

    munmap(m, PAGES * PAGE);
    close(fd);
    return pass();
}

static int case_ro_pwrite_visible(const char* path) {
    enum { PAGES = 4 };
    int fd = make_file(path, PAGES, 0x61);
    if (fd < 0)
        return fail("setup write");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    /* Fault page 2 in through the read-only mapping, then write through the
     * syscall path: on Linux the mapping sees the new content immediately. */
    if (!check_page(m + 2 * PAGE, 2, 0x61))
        return fail("fault-in content");
    uint8_t buf[PAGE];
    fill_page(buf, 2, 0x6b);
    if (pwrite(fd, buf, PAGE, 2 * PAGE) != PAGE)
        return fail("pwrite");
    if (!check_page(m + 2 * PAGE, 2, 0x6b))
        return fail("read-only mapping does not see the syscall write");

    munmap(m, PAGES * PAGE);
    close(fd);
    return pass();
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <case> <path-on-encrypted-mount>\n", argv[0]);
        return 2;
    }
    g_case = argv[1];
    const char* path = argv[2];

    if (!strcmp(g_case, "demand_paging"))
        return case_demand_paging(path);
    if (!strcmp(g_case, "coherence_map_first"))
        return case_coherence_map_first(path);
    if (!strcmp(g_case, "coherence_syscall_first"))
        return case_coherence_syscall_first(path);
    if (!strcmp(g_case, "map_write_persists"))
        return case_map_write_persists(path);
    if (!strcmp(g_case, "past_eof"))
        return case_past_eof(path);
    if (!strcmp(g_case, "sigbus_eof"))
        return case_sigbus_eof(path);
    if (!strcmp(g_case, "refill_nonzero"))
        return case_refill_nonzero(path);
    if (!strcmp(g_case, "ro_store_faults"))
        return case_ro_store_faults(path);
    if (!strcmp(g_case, "ro_pwrite_visible"))
        return case_ro_pwrite_visible(path);

    fprintf(stderr, "unknown case: %s\n", g_case);
    return 2;
}
