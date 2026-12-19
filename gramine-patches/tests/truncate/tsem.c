/* tsem: truncate/mmap semantics comparator.
 * Runs the same case list natively and under Gramine (encrypted mount);
 * every case prints CASE <name>: PASS/FAIL and the program exits nonzero
 * if any case fails. The verdicts must agree between the two runs.
 *
 * Usage: tsem <dir>   (dir holds the test file; under Gramine it is the
 * encrypted mount point)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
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
#define NPAGES 8

static int g_failures;

static void verdict(const char* name, int ok) {
    printf("CASE %s: %s\n", name, ok ? "PASS" : "FAIL");
    fflush(stdout);
    if (!ok)
        g_failures++;
}

static void fill_pat(uint8_t* p, unsigned page, uint8_t base) {
    for (unsigned i = 0; i < PAGE; i++)
        p[i] = (uint8_t)(base + page * 7 + (i % 251));
}

static int page_is_pat(const uint8_t* p, unsigned page, uint8_t base, unsigned from,
                       unsigned to) {
    for (unsigned i = from; i < to; i++)
        if (p[i] != (uint8_t)(base + page * 7 + (i % 251)))
            return 0;
    return 1;
}

static int range_is_zero(const uint8_t* p, unsigned from, unsigned to) {
    for (unsigned i = from; i < to; i++)
        if (p[i] != 0)
            return 0;
    return 1;
}

/* Touch `addr` with SIGBUS/SIGSEGV caught by a handler; return the signal
 * number that fired, or 0 if the access completed. mode 0: read a byte;
 * mode 1: write a byte. (In-process handler instead of a forked child:
 * process creation under test is a separate facility from the mapping
 * semantics compared here.) */
#include <setjmp.h>
static sigjmp_buf g_jmp;
static void touch_handler(int sig) {
    siglongjmp(g_jmp, sig);
}
static int child_touch(uint8_t* addr, int mode) {
    struct sigaction sa, oldbus, oldsegv;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = touch_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGBUS, &sa, &oldbus) != 0 || sigaction(SIGSEGV, &sa, &oldsegv) != 0)
        return -1;
    int sig = sigsetjmp(g_jmp, 1);
    if (sig == 0) {
        volatile uint8_t v;
        if (mode == 0) {
            v = *addr;
            (void)v;
        } else {
            *addr = 0x5a;
        }
        sigaction(SIGBUS, &oldbus, NULL);
        sigaction(SIGSEGV, &oldsegv, NULL);
        return 0;
    }
    sigaction(SIGBUS, &oldbus, NULL);
    sigaction(SIGSEGV, &oldsegv, NULL);
    return sig;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: tsem <dir>\n");
        return 2;
    }
    char path[512];
    snprintf(path, sizeof(path), "%s/tsem.bin", argv[1]);

    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror("open");
        return 2;
    }
    uint8_t* buf = malloc(PAGE);
    for (unsigned pg = 0; pg < NPAGES; pg++) {
        fill_pat(buf, pg, 0x11);
        if (pwrite(fd, buf, PAGE, (off_t)pg * PAGE) != PAGE) {
            perror("pwrite setup");
            return 2;
        }
    }

    uint8_t* m = mmap(NULL, NPAGES * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        perror("mmap");
        return 2;
    }

    /* Baseline: pattern visible through the mapping. */
    verdict("baseline-pattern", page_is_pat(m + 3 * PAGE, 3, 0x11, 0, PAGE));

    /* Shrink to 2.5 pages. */
    if (ftruncate(fd, 2 * PAGE + PAGE / 2) != 0) {
        perror("ftruncate shrink");
        return 2;
    }

    /* Pages wholly beyond the new EOF: read and write both fault SIGBUS. */
    verdict("beyond-eof-read-sigbus", child_touch(m + 5 * PAGE, 0) == SIGBUS);
    verdict("beyond-eof-write-sigbus", child_touch(m + 5 * PAGE, 1) == SIGBUS);

    /* Partial last page: content up to EOF preserved, zeros beyond EOF. */
    verdict("partial-page-head-kept",
            page_is_pat(m + 2 * PAGE, 2, 0x11, 0, PAGE / 2));
    verdict("partial-page-tail-zero",
            range_is_zero(m + 2 * PAGE, PAGE / 2, PAGE));

    /* Store into the partial page within EOF, msync, verify via pread. */
    m[2 * PAGE + 16] = 0x77;
    int msync_rc = msync(m, NPAGES * PAGE, MS_SYNC);
    uint8_t rb = 0;
    verdict("msync-full-range-after-shrink", msync_rc == 0);
    verdict("partial-page-store-persists",
            pread(fd, &rb, 1, 2 * PAGE + 16) == 1 && rb == 0x77);

    /* Re-extend to the original size: dropped region reads as zeros,
     * head content survives. */
    if (ftruncate(fd, NPAGES * PAGE) != 0) {
        perror("ftruncate regrow");
        return 2;
    }
    verdict("regrown-region-zero",
            range_is_zero(m + 3 * PAGE, 0, PAGE) && range_is_zero(m + 7 * PAGE, 0, PAGE));
    verdict("regrown-partial-tail-zero", range_is_zero(m + 2 * PAGE, PAGE / 2, PAGE));
    verdict("head-survives-regrow", page_is_pat(m + 1 * PAGE, 1, 0x11, 0, PAGE));

    /* Write through the mapping after regrowth, in the regrown region. */
    fill_pat(m + 6 * PAGE, 6, 0x42);
    msync_rc = msync(m + 6 * PAGE, PAGE, MS_SYNC);
    uint8_t* rb6 = malloc(PAGE);
    ssize_t n = pread(fd, rb6, PAGE, 6 * PAGE);
    verdict("mapping-write-after-regrow",
            msync_rc == 0 && n == PAGE && memcmp(rb6, m + 6 * PAGE, PAGE) == 0);

    /* Syscall write after shrink is visible through the mapping. */
    if (ftruncate(fd, 2 * PAGE) != 0) {
        perror("ftruncate shrink2");
        return 2;
    }
    fill_pat(buf, 1, 0x33);
    if (pwrite(fd, buf, PAGE, PAGE) != PAGE) {
        perror("pwrite after shrink");
        return 2;
    }
    verdict("pwrite-visible-after-shrink", page_is_pat(m + PAGE, 1, 0x33, 0, PAGE));

    munmap(m, NPAGES * PAGE);
    close(fd);
    free(buf);
    free(rb6);
    printf("TSEM DONE failures=%d\n", g_failures);
    return g_failures ? 1 : 0;
}
