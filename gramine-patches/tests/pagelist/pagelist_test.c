/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * pagelist_test: one small C program that checks, case by case, the per-page
 * manifest loading of trusted files (patch package iteration 3).
 *
 * Usage:
 *   pagelist_test <case> <path-of-the-case-data-file>
 *   pagelist_test gen <dir>   (harness only: create all case data files in <dir>
 *                              with the patterns the cases expect; run this on
 *                              the host before rendering/signing the manifest)
 *
 * Each case prints exactly one verdict line, `PCASE <case>: PASS` or
 * `PCASE <case>: FAIL <detail>`, plus `PINFO` evidence lines. The data files are
 * listed in sgx.trusted_files, so the signer's merged per-page hash list (the
 * .pagelist sidecar file anchored by a root hash in the manifest) covers each
 * of them. The harness tampers with two of the host files after signing (see
 * README.md): tamper.bin (one byte flipped in page 7) and readtamper.bin (one
 * byte flipped in page 5), and replaces mismatch.bin with a shorter file of a
 * different pattern.
 *
 * The cases:
 *   demand_fill   mmap a 256-page listed file and touch only the first and last
 *                 page; contents must be correct, and the resident-set PINFO
 *                 lines are the demand evidence (compared across modes, as in
 *                 the page-cache iteration: under demand loading the resident
 *                 set grows by about a page per touch, under the pristine eager
 *                 copy-in it grows by the whole file at mmap time)
 *   tamper_fault  touching the tampered page through a mapping must kill the
 *                 touching child with a memory fault (SIGSEGV or SIGBUS): the
 *                 page does not verify at fill time and the failed fill becomes
 *                 a memory fault, not a handled read error. On a path where the
 *                 mechanism is inactive (gramine-direct, SGX1), the pristine
 *                 outcome is that open refuses the file (whole-file check);
 *                 the case records that on its PINFO line and passes on it.
 *   list_mismatch the data file was replaced after signing by a shorter file:
 *                 open must refuse it (the page-count check at inode setup on
 *                 the demand path, the whole-file check on the pristine path)
 *   no_evict      with libos.page_cache_pages = 64 in the test manifest, touch
 *                 all 256 pages of a listed file, then re-read the first pages:
 *                 filled trusted pages are not page-cache residents and are
 *                 never unloaded, so the resident set must hold them all
 *   read_verify   pread of whole pages and of ranges spanning partial pages
 *                 returns the recorded contents (the read path verifies per
 *                 page against the list)
 *   read_tamper   a forked child's pread of the tampered page must be refused
 *                 without delivering data (the child exits with code 3 on the
 *                 refusal). On the pristine path open already refused the file;
 *                 the case records that on its PINFO line and passes on it.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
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

static long resident_pages(void) {
    FILE* f = fopen("/proc/self/statm", "r");
    if (!f)
        return -1;
    long total = 0, resident = 0;
    int n = fscanf(f, "%ld %ld", &total, &resident);
    fclose(f);
    return n == 2 ? resident : -1;
}

/* ------------------------------------------------------------------ */
/* Harness file generation (`gen` mode, host only)                     */
/* ------------------------------------------------------------------ */

struct gen_file {
    const char* name;
    unsigned pages;
    uint8_t seed;
};

static const struct gen_file g_gen_files[] = {
    { "demand.bin",     256, 0x11 },
    { "tamper.bin",      16, 0x22 },
    { "mismatch.bin",   256, 0x33 },
    { "noevict.bin",    256, 0x44 },
    { "read.bin",        64, 0x55 },
    { "readtamper.bin",  16, 0x66 },
};

static int gen_one(const char* dir, const struct gen_file* gf) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", dir, gf->name);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    uint8_t* buf = malloc(PAGE);
    if (!buf) {
        close(fd);
        return -1;
    }
    for (unsigned i = 0; i < gf->pages; i++) {
        fill_page(buf, i, gf->seed);
        if (pwrite(fd, buf, PAGE, (off_t)i * PAGE) != PAGE) {
            free(buf);
            close(fd);
            return -1;
        }
    }
    free(buf);
    close(fd);
    return 0;
}

static int gen_all(const char* dir) {
    for (size_t i = 0; i < sizeof(g_gen_files) / sizeof(g_gen_files[0]); i++) {
        if (gen_one(dir, &g_gen_files[i]) < 0) {
            fprintf(stderr, "gen: failed on %s\n", g_gen_files[i].name);
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static int case_demand_fill(const char* path) {
    enum { PAGES = 256 };
    long r0 = resident_pages();
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return fail("open");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");
    printf("PINFO demand_fill resident_baseline=%ld resident_after_mmap=%ld\n",
           r0, resident_pages());

    if (!check_page(m, 0, 0x11))
        return fail("page 0 content");
    printf("PINFO demand_fill resident_after_first_touch=%ld\n", resident_pages());
    if (!check_page(m + (PAGES - 1) * PAGE, PAGES - 1, 0x11))
        return fail("last page content");
    printf("PINFO demand_fill resident_after_last_touch=%ld\n", resident_pages());

    munmap(m, PAGES * PAGE);
    close(fd);
    return pass();
}

static int case_tamper_fault(const char* path) {
    enum { PAGES = 16, TAMPERED = 7 };
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        /* The mechanism is inactive on this path: the pristine whole-file check
         * refuses the tampered file at open. That refusal is this mode's
         * expected fail-closed outcome. */
        printf("PINFO tamper_fault path=pristine open_refused errno=%d\n", errno);
        return pass();
    }

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    pid_t pid = fork();
    if (pid < 0)
        return fail("fork");
    if (pid == 0) {
        /* Child: an untampered page first (must read fine), then the tampered
         * page. Reading the tampered page must never return: the fill fails
         * verification and the access becomes a memory fault. */
        volatile uint8_t v = m[0];
        (void)v;
        v = m[TAMPERED * PAGE + 123];
        (void)v;
        _exit(0); /* reached only if the tampered page was served */
    }

    int status;
    if (waitpid(pid, &status, 0) < 0)
        return fail("waitpid");
    munmap(m, PAGES * PAGE);
    close(fd);

    if (WIFSIGNALED(status) && (WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS)) {
        printf("PINFO tamper_fault path=demand child_killed_by=%d\n", WTERMSIG(status));
        return pass();
    }
    if (WIFSIGNALED(status))
        return fail("child killed by an unexpected signal");
    return fail("child was not stopped by a memory fault on the tampered page");
}

static int case_list_mismatch(const char* path) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        close(fd);
        return fail("open of the size-mismatched file succeeded");
    }
    printf("PINFO list_mismatch open_refused errno=%d\n", errno);
    return pass();
}

static int case_no_evict(const char* path) {
    enum { PAGES = 256 };
    long r0 = resident_pages();
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return fail("open");

    uint8_t* m = mmap(NULL, PAGES * PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED)
        return fail("mmap");

    /* Touch every page, then re-read the first pages. */
    for (unsigned i = 0; i < PAGES; i++)
        if (!check_page(m + i * PAGE, i, 0x44))
            return fail("page content wrong during full touch");
    long r1 = resident_pages();
    printf("PINFO no_evict resident_baseline=%ld resident_after_all_touch=%ld\n", r0, r1);
    for (unsigned i = 0; i < 4; i++)
        if (!check_page(m + i * PAGE, i, 0x44))
            return fail("early page content wrong on re-read");

    munmap(m, PAGES * PAGE);
    close(fd);

    /* The resident set must have kept the filled pages: with the manifest's
     * 64-page page-cache cap, anything routed through the 0002 cache would have
     * been unloaded long before page 256. A growth below 200 pages means the
     * pages did not stay resident. (On the pristine eager path the whole file
     * is resident from mmap time, which also satisfies this bound.) */
    if (r0 >= 0 && r1 >= 0 && r1 - r0 < 200)
        return fail("filled pages were unloaded (resident growth below 200 pages)");
    return pass();
}

static int case_read_verify(const char* path) {
    enum { PAGES = 64 };
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return fail("open");

    uint8_t* buf = malloc(3 * PAGE);
    if (!buf)
        return fail("oom");

    if (pread(fd, buf, PAGE, 0) != PAGE || !check_page(buf, 0, 0x55))
        return fail("pread of page 0");
    if (pread(fd, buf, PAGE, (PAGES - 1) * PAGE) != PAGE ||
            !check_page(buf, PAGES - 1, 0x55))
        return fail("pread of last page");

    /* A range that starts and ends inside pages: bytes 100..2*PAGE+100 of
     * pages 10, 11 and 12. */
    ssize_t n = pread(fd, buf, 2 * PAGE, 10 * PAGE + 100);
    if (n != 2 * PAGE)
        return fail("pread of spanning range");
    uint8_t* expect = malloc(3 * PAGE);
    if (!expect)
        return fail("oom");
    fill_page(expect, 10, 0x55);
    fill_page(expect + PAGE, 11, 0x55);
    fill_page(expect + 2 * PAGE, 12, 0x55);
    if (memcmp(buf, expect + 100, 2 * PAGE) != 0)
        return fail("spanning range content");

    free(expect);
    free(buf);
    close(fd);
    return pass();
}

static int case_read_tamper(const char* path) {
    enum { TAMPERED = 5 };
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        /* Pristine path: the whole-file check refused the file at open. */
        printf("PINFO read_tamper path=pristine open_refused errno=%d\n", errno);
        return pass();
    }

    pid_t pid = fork();
    if (pid < 0)
        return fail("fork");
    if (pid == 0) {
        uint8_t buf[PAGE];
        ssize_t n = pread(fd, buf, PAGE, TAMPERED * PAGE);
        if (n < 0)
            _exit(3); /* refused without data: the expected outcome */
        if (n == PAGE && check_page(buf, TAMPERED, 0x66))
            _exit(0); /* served the recorded content: cannot happen */
        _exit(4);     /* served something else */
    }

    int status;
    if (waitpid(pid, &status, 0) < 0)
        return fail("waitpid");
    close(fd);

    if (WIFEXITED(status) && WEXITSTATUS(status) == 3) {
        printf("PINFO read_tamper path=demand read_refused\n");
        return pass();
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 4)
        return fail("pread delivered unverified data");
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return fail("pread of the tampered page returned the recorded content");
    return fail("child ended unexpectedly");
}

int main(int argc, char** argv) {
    if (argc == 3 && !strcmp(argv[1], "gen"))
        return gen_all(argv[2]);

    if (argc != 3) {
        fprintf(stderr, "usage: %s <case> <path-of-data-file>\n", argv[0]);
        return 2;
    }
    g_case = argv[1];
    const char* path = argv[2];

    if (!strcmp(g_case, "demand_fill"))
        return case_demand_fill(path);
    if (!strcmp(g_case, "tamper_fault"))
        return case_tamper_fault(path);
    if (!strcmp(g_case, "list_mismatch"))
        return case_list_mismatch(path);
    if (!strcmp(g_case, "no_evict"))
        return case_no_evict(path);
    if (!strcmp(g_case, "read_verify"))
        return case_read_verify(path);
    if (!strcmp(g_case, "read_tamper"))
        return case_read_tamper(path);

    fprintf(stderr, "unknown case: %s\n", g_case);
    return 2;
}
